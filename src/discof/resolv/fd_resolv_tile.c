#include "fd_resolv_tile.h"
#include "../../disco/fd_txn_m.h"
#include "../../disco/topo/fd_topo.h"
#include "../replay/fd_replay_tile.h"
#include "../../discof/fd_startup.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../../flamenco/accdb/fd_accdb.h"
#include "../../flamenco/accdb/fd_accdb_shmem.h"
#include "../../flamenco/runtime/fd_alut.h"
#include "../../flamenco/runtime/fd_runtime_const.h"
#include "../../flamenco/runtime/fd_system_ids_pp.h"
#include "../../flamenco/runtime/fd_bank.h"
#include "../../flamenco/runtime/fd_system_ids.h"
#include "../../flamenco/runtime/sysvar/fd_sysvar_slot_hashes.h"
#include "../../tango/fseq/fd_fseq.h"
#include "../../util/pod/fd_pod_format.h"
#include "../../util/fd_hash32.h"

#include <time.h>
#include <linux/futex.h>
#include "generated/fd_resolv_tile_seccomp.h"
#include "../../flamenco/accdb/fd_accdb_io_uring.h"

#if FD_HAS_AVX
#include "../../util/simd/fd_avx.h"
#endif

#define IN_KIND_DEDUP  (0)
#define IN_KIND_REPLAY (1)

#define ACCDB_IO_URING_DEPTH (128UL)

struct blockhash {
  uchar b[ 32 ];
};

typedef struct blockhash blockhash_t;

struct blockhash_map {
  blockhash_t key;
  ulong       slot;
  ulong       block_height;
  /* The map_chain variables: */
  uint        next;
  /* It's probably not worth 4 bytes of cache per element to store
     chain_prev, since the query/delete ratio is probably about 1000:1,
     but alignof is 8, so we'd just store padding here instead */
  uint        prev;
};

typedef struct blockhash_map blockhash_map_t;

/* The blockhash ring holds recent blockhashes, so we can identify when
   a transaction arrives, what slot it will expire (and can no longer be
   packed) in.  This is useful so we don't send transactions to pack
   that are no longer packable.

   Similarly, we also store the nonce version of the blockhash, which is
   stored in nonce accounts when a transaction executes in the following
   slot.  Since nonce transactions stay valid for arbitrarily long, this
   just helps us order nonce transactions that try to advance the same
   account.

   Unfortunately, poorly written transaction senders frequently send
   transactions from millions of slots ago, so we need a large ring to
   be able to determine and evict these.  The highest practically useful
   value here is around 22, which works out to 19 days of blockhash
   history.  Beyond this, the validator is likely to be restarted, and
   lose the history anyway. */

#define BLOCKHASH_LG_RING_CNT 22UL
#define BLOCKHASH_RING_LEN   (1UL<<BLOCKHASH_LG_RING_CNT)

#define MAP_NAME               map
#define MAP_ELE_T              blockhash_map_t
#define MAP_KEY_T              blockhash_t
#define MAP_IDX_T              uint
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#define MAP_KEY_EQ(k0,k1)      (!memcmp((k0)->b,(k1)->b, 32UL))
#define MAP_KEY_HASH(key,seed) ((uint)fd_hash32( (key)->b, (seed) ))

#include "../../util/tmpl/fd_map_chain.c"

typedef struct {
  union {
    ulong pool_next; /* Used when it's released */
    ulong lru_next;  /* Used when it's acquired */
  };                 /* .. so it's okay to store them in the same memory */
  ulong lru_prev;

  ulong map_next;
  ulong map_prev;

  blockhash_t * blockhash;
  uchar _[ FD_TPU_PARSED_MTU ] __attribute__((aligned(alignof(fd_txn_m_t))));
} fd_stashed_txn_m_t;

#define POOL_NAME      pool
#define POOL_T         fd_stashed_txn_m_t
#define POOL_NEXT      pool_next
#define POOL_IDX_T     ulong

#include "../../util/tmpl/fd_pool.c"

/* We'll push at the head, which means the tail is the oldest. */
#define DLIST_NAME  lru_list
#define DLIST_ELE_T fd_stashed_txn_m_t
#define DLIST_PREV  lru_prev
#define DLIST_NEXT  lru_next

#include "../../util/tmpl/fd_dlist.c"

#define MAP_NAME          map_chain
#define MAP_ELE_T         fd_stashed_txn_m_t
#define MAP_KEY_T         blockhash_t *
#define MAP_KEY           blockhash
#define MAP_IDX_T         ulong
#define MAP_NEXT          map_next
#define MAP_PREV          map_prev
#define MAP_KEY_HASH(k,s) fd_hash32( (*(k))->b, (s) )
#define MAP_KEY_EQ(k0,k1) (!memcmp((*(k0))->b, (*(k1))->b, 32UL))
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#define MAP_MULTI         1

#include "../../util/tmpl/fd_map_chain.c"

typedef struct {
  int         kind;

  fd_wksp_t * mem;
  ulong       chunk0;
  ulong       wmark;
  ulong       mtu;
} fd_resolv_in_ctx_t;

typedef struct {
  fd_wksp_t * mem;
  ulong       chunk0;
  ulong       wmark;
  ulong       chunk;
} fd_resolv_out_ctx_t;

typedef struct {
  ulong round_robin_idx;
  ulong round_robin_cnt;
  ulong map_seed;

  int   bundle_failed;
  ulong bundle_id;

  map_t * blockhash_map;
  map_t * nonce_blockhash_map;

  ulong flushing_block_height;
  ulong flush_pool_idx;

  /* In the full client, the resolv tile is passed only a rooted bank
     index from replay whenever the root is advanced.

     This is enough to query the accounts database for that bank and
     retrieve the address lookup tables.  Because of lifetime concerns
     around bank ownership, the replay tile is solely responsible for
     freeing the bank when it is no longer needed.  To facilitate this,
     the resolv tile sends a message to replay when it is done with a
     rooted bank (after exchanging it for a new rooted bank). */
  fd_banks_t * banks;
  fd_bank_t * bank;
  fd_accdb_t * accdb;
  fd_io_uring_t accdb_ring[1];

  fd_stashed_txn_m_t * pool;
  map_chain_t *        map_chain;
  lru_list_t           lru_list[1];

  fd_startup_gate_t startup_gate[1];

  ulong completed_slot;
  ulong completed_block_height;
  /* The total number of blockhashes that have been inserted in
     blockhash_ring (and since nonce_blockhash_ring is parallel, also in
     nonce_blockhash_ring. */
  ulong blockhash_ring_idx;

  /* These are the pools used the blockhash_map */
  blockhash_map_t blockhash_ring      [ BLOCKHASH_RING_LEN ];
  blockhash_map_t nonce_blockhash_ring[ BLOCKHASH_RING_LEN ];

  fd_replay_root_advanced_t  _rooted_slot_msg;
  fd_replay_slot_completed_t _completed_slot_msg;

  struct {
    ulong lut[ FD_METRICS_COUNTER_RESOLV_TXN_LUT_RESOLVE_ATTEMPTED_CNT ];
    ulong txn_dropped[ FD_METRICS_ENUM_RESOLV_TXN_DROP_REASON_CNT ];
    ulong stash_inserted;
    ulong stash_removed[ FD_METRICS_COUNTER_RESOLV_STASH_TXN_REMOVED_CNT ];
  } metrics;

  fd_resolv_in_ctx_t in[ 64UL ];

  fd_resolv_out_ctx_t out_pack[ 1UL ];
  fd_resolv_out_ctx_t out_replay[ 1UL ];

  /* Scratch buffers for fd_accdb_read_{one_nocache,nocache_batch}.  RO
     accdb joiners must use the nocache API (see fd_accdb.h), which
     writes the account data into caller-provided buffers rather than
     returning a pointer into the cache.  Reused across txns; peek_aluts
     consumes the bytes synchronously inside fd_alut_interp_next. */
  fd_accdb_nocache_out_t alut_out[ FD_TXN_ADDR_TABLE_LOOKUP_MAX ];
  uchar                  alut_owner[ 32UL ];
  uchar                  alut_data[ FD_RUNTIME_ACC_SZ_MAX ];

  /* SlotHashes sysvar of bank, refreshed when bank changes */
  ulong slot_hashes_sz;
  uchar slot_hashes_data[ FD_SYSVAR_SLOT_HASHES_BINCODE_SZ ] __attribute__((aligned(8)));
} fd_resolv_ctx_t;

FD_FN_CONST static inline ulong
scratch_align( void ) {
  ulong a = fd_ulong_max( fd_ulong_max( alignof( fd_resolv_ctx_t ), pool_align() ), fd_ulong_max( map_chain_align(), map_align() ) );
  return fd_ulong_max( a, fd_accdb_io_uring_align() );
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  /* The map is normally full, so make the chain cnt a bit bigger */
  ulong map_chain_cnt = 2UL*map_chain_cnt_est( BLOCKHASH_RING_LEN );
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof( fd_resolv_ctx_t ), sizeof( fd_resolv_ctx_t )                            );
  l = FD_LAYOUT_APPEND( l, fd_accdb_io_uring_align(), fd_accdb_io_uring_footprint( ACCDB_IO_URING_DEPTH ) );
  l = FD_LAYOUT_APPEND( l, pool_align(),               pool_footprint     ( 1UL<<16UL )                     );
  l = FD_LAYOUT_APPEND( l, map_chain_align(),          map_chain_footprint( 8192UL    )                     );
  l = FD_LAYOUT_APPEND( l, map_align(),                map_footprint( map_chain_cnt   )                     );
  l = FD_LAYOUT_APPEND( l, map_align(),                map_footprint( map_chain_cnt   )                     );
  l = FD_LAYOUT_APPEND( l, fd_accdb_align(),           fd_accdb_footprint( tile->resolv.max_live_slots, 0 ) );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static inline void
metrics_write( fd_resolv_ctx_t * ctx ) {
  FD_MCNT_ENUM_COPY( RESOLV, TXN_DROPPED,                   ctx->metrics.txn_dropped         );
  FD_MCNT_ENUM_COPY( RESOLV, TXN_LUT_RESOLVE_ATTEMPTED,     ctx->metrics.lut                 );
  FD_MCNT_SET(       RESOLV, STASH_TXN_INSERTED,            ctx->metrics.stash_inserted      );
  FD_MCNT_ENUM_COPY( RESOLV, STASH_TXN_REMOVED,             ctx->metrics.stash_removed       );

  FD_ACCDB_METRICS_WRITE_RO( RESOLV, fd_accdb_metrics( ctx->accdb ) );
}

static int
before_frag( fd_resolv_ctx_t * ctx,
             ulong             in_idx,
             ulong             seq,
             ulong             sig ) {
  fd_startup_gate_busy( ctx->startup_gate );

  if( FD_UNLIKELY( ctx->in[in_idx].kind==IN_KIND_REPLAY ) )
    return sig!=REPLAY_SIG_SLOT_COMPLETED && sig!=REPLAY_SIG_ROOT_ADVANCED;

  /* Bundle transactions (sig==1) must arrive at pack in order.  Route
     all bundle traffic to resolv:0. */
  if( FD_UNLIKELY( sig ) ) return ctx->round_robin_idx!=0UL;

  return (seq % ctx->round_robin_cnt) != ctx->round_robin_idx;
}

static inline void
during_frag( fd_resolv_ctx_t * ctx,
             ulong             in_idx,
             ulong             seq FD_PARAM_UNUSED,
             ulong             sig FD_PARAM_UNUSED,
             ulong             chunk,
             ulong             sz,
             ulong             ctl FD_PARAM_UNUSED ) {

  if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz>ctx->in[ in_idx ].mtu ) )
    FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));

  switch( ctx->in[in_idx].kind ) {
    case IN_KIND_DEDUP: {
      uchar * src = (uchar *)fd_chunk_to_laddr( ctx->in[in_idx].mem, chunk );
      uchar * dst = (uchar *)fd_chunk_to_laddr( ctx->out_pack->mem, ctx->out_pack->chunk );
      fd_memcpy( dst, src, sz );
      break;
    }
    case IN_KIND_REPLAY: {
      if( FD_UNLIKELY( sig==REPLAY_SIG_ROOT_ADVANCED ) ) {
        ctx->_rooted_slot_msg = *(fd_replay_root_advanced_t *)fd_chunk_to_laddr_const( ctx->in[in_idx].mem, chunk );
      } else if( FD_UNLIKELY( sig==REPLAY_SIG_SLOT_COMPLETED ) ) {
        ctx->_completed_slot_msg = *(fd_replay_slot_completed_t *)fd_chunk_to_laddr_const( ctx->in[in_idx].mem, chunk );
      }
      break;
    }
    default:
      FD_LOG_ERR(( "unknown in kind %d", ctx->in[in_idx].kind ));
  }
}

/* refresh_slot_hashes copies the SlotHashes sysvar of ctx->bank. */

static void
refresh_slot_hashes( fd_resolv_ctx_t * ctx ) {
  ulong lamports;
  int   executable;
  ulong data_len;
  fd_accdb_read_one_nocache( ctx->accdb, ctx->bank->accdb_fork_id, fd_sysvar_slot_hashes_id.uc,
                             &lamports, &executable, ctx->alut_owner, ctx->alut_data, &data_len );
  ctx->slot_hashes_sz = lamports ? fd_ulong_min( data_len, FD_SYSVAR_SLOT_HASHES_BINCODE_SZ ) : 0UL;
  fd_memcpy( ctx->slot_hashes_data, ctx->alut_data, ctx->slot_hashes_sz );
}

/* peek_aluts reads address lookup tables from database cache.
   Gracefully recovers from data races and missing accounts. */

static int
peek_aluts( fd_resolv_ctx_t * ctx,
            fd_txn_m_t *      txnm ) {
  /* Unpack context */
  fd_txn_t const *          txn          = fd_txn_m_txn_t_const  ( txnm );
  uchar const *             txn_payload  = fd_txn_m_payload_const( txnm );
  ulong const               alut_cnt     = txn->addr_table_lookup_cnt;
  ulong const               slot         = ctx->bank->f.slot;
  fd_slot_hashes_t slot_hashes_view[1];
  if( FD_UNLIKELY( !fd_sysvar_slot_hashes_view( slot_hashes_view, ctx->slot_hashes_data, ctx->slot_hashes_sz ) ) ) {
    ctx->metrics.lut[ FD_METRICS_ENUM_LUT_RESOLVE_RESULT_V_ACCOUNT_NOT_FOUND_IDX ]++;
    return FD_RUNTIME_TXN_ERR_ACCOUNT_NOT_FOUND;
  }

  /* Write indirect addrs into here */
  fd_acct_addr_t * indir_addrs = fd_txn_m_alut( txnm );

  /* Valid ALUTs cannot be bigger than FD_LOOKUP_TABLE_SZ_MAX, so only
     the ALUTs before the first oversized one are read.

     An account with wrong owner will return this error instead of
     FD_RUNTIME_TXN_ERR_INVALID_ADDRESS_LOOKUP_TABLE_OWNER.
     This is not consensus relevant. */
  FD_STATIC_ASSERT( FD_TXN_ADDR_TABLE_LOOKUP_MAX<=FD_ACCDB_NOCACHE_BATCH_MAX, alut_batch );
  fd_txn_acct_addr_lut_t const * addr_luts = fd_txn_get_address_tables_const( txn );
  fd_pubkey_t   alut_keys    [ FD_TXN_ADDR_TABLE_LOOKUP_MAX ];
  uchar const * alut_key_ptrs[ FD_TXN_ADDR_TABLE_LOOKUP_MAX ];
  ulong         read_cnt = 0UL;
  for( ; read_cnt<alut_cnt; read_cnt++ ) {
    alut_keys    [ read_cnt ] = FD_LOAD( fd_pubkey_t, txn_payload+addr_luts[ read_cnt ].addr_off );
    alut_key_ptrs[ read_cnt ] = alut_keys[ read_cnt ].uc;
    if( FD_UNLIKELY( fd_accdb_data_len( ctx->accdb, ctx->bank->accdb_fork_id, alut_keys[ read_cnt ].uc )>FD_LOOKUP_TABLE_SZ_MAX ) ) break;
  }

  /* https://github.com/anza-xyz/agave/blob/368ea563c423b0a85cc317891187e15c9a321521/accounts-db/src/accounts.rs#L90-L94

     The resolv tile maps accdb read-only and so must use the nocache
     read API; fd_accdb_read_one would mutate writer-only shmem.  The
     ALUTs of the txn are read as one batch (split only if they do not
     fit in alut_data). */
  int err = FD_RUNTIME_EXECUTE_SUCCESS;
  fd_alut_interp_t interp[1];
  fd_alut_interp_new( interp, indir_addrs, txn, txn_payload, slot_hashes_view, slot );
  for( ulong i=0UL; i<read_cnt && !err; ) {
    fd_accdb_nocache_out_t * out = ctx->alut_out;
    ulong n = fd_accdb_read_nocache_batch( ctx->accdb, ctx->bank->accdb_fork_id, read_cnt-i, alut_key_ptrs+i,
                                           ctx->alut_data, sizeof(ctx->alut_data), 0UL, 1UL, out );
    for( ulong j=0UL; j<n; j++ ) {
      if( FD_UNLIKELY( !out[ j ].lamports ) ) { err = FD_RUNTIME_TXN_ERR_ADDRESS_LOOKUP_TABLE_NOT_FOUND; break; }
      err = fd_alut_interp_next( interp, &alut_keys[ i+j ], out[ j ].owner, out[ j ].data, out[ j ].data_len );
      if( FD_UNLIKELY( err ) ) break;
    }
    i += n;
  }
  if( FD_UNLIKELY( !err && read_cnt<alut_cnt ) ) err = FD_RUNTIME_TXN_ERR_INVALID_ADDRESS_LOOKUP_TABLE_DATA;

  ulong ctr_idx;
  switch( err ) {
  case FD_RUNTIME_EXECUTE_SUCCESS:                            ctr_idx = FD_METRICS_ENUM_LUT_RESOLVE_RESULT_V_SUCCESS_IDX;               break;
  case FD_RUNTIME_TXN_ERR_ADDRESS_LOOKUP_TABLE_NOT_FOUND:     ctr_idx = FD_METRICS_ENUM_LUT_RESOLVE_RESULT_V_ACCOUNT_NOT_FOUND_IDX;     break;
  case FD_RUNTIME_TXN_ERR_INVALID_ADDRESS_LOOKUP_TABLE_OWNER: ctr_idx = FD_METRICS_ENUM_LUT_RESOLVE_RESULT_V_INVALID_ACCOUNT_OWNER_IDX; break;
  case FD_RUNTIME_TXN_ERR_INVALID_ADDRESS_LOOKUP_TABLE_DATA:  ctr_idx = FD_METRICS_ENUM_LUT_RESOLVE_RESULT_V_INVALID_ACCOUNT_DATA_IDX;  break;
  case FD_RUNTIME_TXN_ERR_INVALID_ADDRESS_LOOKUP_TABLE_INDEX: ctr_idx = FD_METRICS_ENUM_LUT_RESOLVE_RESULT_V_INVALID_LOOKUP_INDEX_IDX;  break;
  default:                                                    ctr_idx = FD_METRICS_ENUM_LUT_RESOLVE_RESULT_V_ACCOUNT_UNINITIALIZED_IDX; break;
  }
  ctx->metrics.lut[ ctr_idx ]++;
  return err;
}

static int
publish_txn( fd_resolv_ctx_t *          ctx,
             fd_stem_context_t *        stem,
             fd_stashed_txn_m_t const * stashed ) {
  fd_txn_m_t * txnm = fd_chunk_to_laddr( ctx->out_pack->mem, ctx->out_pack->chunk );
  fd_memcpy( txnm, stashed->_, fd_txn_m_realized_footprint( (fd_txn_m_t *)stashed->_, 1, 0 ) );

  fd_txn_t const * txnt = fd_txn_m_txn_t( txnm );

  txnm->reference_block_height = ctx->flushing_block_height;

  if( FD_UNLIKELY( txnt->addr_table_adtl_cnt ) ) {
    if( FD_UNLIKELY( !ctx->bank ) ) {
      ctx->metrics.txn_dropped[ FD_METRICS_ENUM_RESOLV_TXN_DROP_REASON_V_NO_BANK_IDX ]++;
      return 0;
    }
    int err = peek_aluts( ctx, txnm );
    if( FD_UNLIKELY( err ) ) return 0;
  }

  ulong realized_sz = fd_txn_m_realized_footprint( txnm, 1, 1 );
  ulong tspub = fd_frag_meta_ts_comp( fd_tickcount() );
  fd_stem_publish( stem, 0UL, txnm->reference_block_height, ctx->out_pack->chunk, realized_sz, 0UL, 0UL, tspub );
  ctx->out_pack->chunk = fd_dcache_compact_next( ctx->out_pack->chunk, realized_sz, ctx->out_pack->chunk0, ctx->out_pack->wmark );

  return 1;
}

static inline void
after_credit( fd_resolv_ctx_t *   ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in,
              int *               charge_busy ) {
  if( FD_UNLIKELY( !fd_startup_gate_idle( ctx->startup_gate ) ) ) return;

  if( FD_LIKELY( ctx->flush_pool_idx==ULONG_MAX ) ) return;

  *charge_busy = 1;
  *opt_poll_in = 0;

  ulong next = map_chain_idx_next_const( ctx->flush_pool_idx, ULONG_MAX, ctx->pool );
  map_chain_idx_remove_fast( ctx->map_chain, ctx->flush_pool_idx, ctx->pool );
  if( FD_LIKELY( publish_txn( ctx, stem, pool_ele( ctx->pool, ctx->flush_pool_idx ) ) ) ) {
    ctx->metrics.stash_removed[ FD_METRICS_ENUM_STASH_REMOVE_REASON_V_PUBLISHED_IDX ]++;
  } else {
    ctx->metrics.stash_removed[ FD_METRICS_ENUM_STASH_REMOVE_REASON_V_FAILED_IDX    ]++;
  }
  lru_list_idx_remove( ctx->lru_list, ctx->flush_pool_idx, ctx->pool );
  pool_idx_release( ctx->pool, ctx->flush_pool_idx );
  ctx->flush_pool_idx = next;
}

static inline void
after_frag( fd_resolv_ctx_t *   ctx,
            ulong               in_idx,
            ulong               seq,
            ulong               sig,
            ulong               sz,
            ulong               tsorig,
            ulong               _tspub,
            fd_stem_context_t * stem ) {
  (void)seq;
  (void)sz;
  (void)_tspub;

  if( FD_UNLIKELY( ctx->in[in_idx].kind==IN_KIND_REPLAY ) ) {
    switch( sig ) {
      case REPLAY_SIG_SLOT_COMPLETED: {
        fd_replay_slot_completed_t const * msg = &ctx->_completed_slot_msg;

        /* Equivocating slot with same blockhash, ignore.  See fd_txncache.h on how this is possible.
           TODO make sure matches how agave handles it */
        if( FD_UNLIKELY( map_ele_query( ctx->blockhash_map, (blockhash_t *)msg->block_hash.uc, NULL, ctx->blockhash_ring ) ) ) {
          FD_LOG_WARNING(( "slot with same blockhash, ignoring: %lu", msg->slot ));
          return;
        }

        /* if we've already inserted BLOCKHASH_RING_LEN, then we need to
           delete the one we're overwriting */
        if( FD_UNLIKELY( ctx->blockhash_ring_idx>=BLOCKHASH_RING_LEN ) ) {
          map_idx_remove_fast( ctx->blockhash_map,       ctx->blockhash_ring_idx%BLOCKHASH_RING_LEN, ctx->blockhash_ring       );
          map_idx_remove_fast( ctx->nonce_blockhash_map, ctx->blockhash_ring_idx%BLOCKHASH_RING_LEN, ctx->nonce_blockhash_ring );
        }
        blockhash_map_t * entry       = ctx->blockhash_ring      +(ctx->blockhash_ring_idx%BLOCKHASH_RING_LEN);
        blockhash_map_t * nonce_entry = ctx->nonce_blockhash_ring+(ctx->blockhash_ring_idx%BLOCKHASH_RING_LEN);

        /* See fd_durable_nonce_from_blockhash */
        struct {
          char      tag[13];
          fd_hash_t bh[1];
        } hash_buf[1] = {{ .tag = "DURABLE_NONCE", .bh = { msg->block_hash } }};

        memcpy( entry->key.b, msg->block_hash.uc, 32UL );  fd_sha256_hash( hash_buf, sizeof(hash_buf), nonce_entry->key.b );
        entry->slot         = msg->slot;                   nonce_entry->slot         = msg->slot;
        entry->block_height = msg->block_height;           nonce_entry->block_height = msg->block_height;

        map_ele_insert( ctx->blockhash_map,       entry,       ctx->blockhash_ring       );
        map_ele_insert( ctx->nonce_blockhash_map, nonce_entry, ctx->nonce_blockhash_ring );
        ctx->blockhash_ring_idx++;

        blockhash_t * hash = (blockhash_t *)msg->block_hash.uc;
        ctx->flush_pool_idx  = map_chain_idx_query_const( ctx->map_chain, &hash, ULONG_MAX, ctx->pool );
        ctx->flushing_block_height  = msg->block_height;

        ctx->completed_slot         = msg->slot;
        ctx->completed_block_height = msg->block_height;
        break;
      }
      case REPLAY_SIG_ROOT_ADVANCED: {
        fd_replay_root_advanced_t const * msg = &ctx->_rooted_slot_msg;

        /* Replace current bank with new bank */
        fd_bank_t * prev_bank = ctx->bank;

        ctx->bank = fd_banks_bank_query( ctx->banks, msg->bank_idx );
        FD_TEST( ctx->bank );
        refresh_slot_hashes( ctx );

        /* Send slot completed message back to replay, so it can
           decrement the reference count of the previous bank. */
        if( FD_LIKELY( prev_bank ) ) {
          ulong tspub = fd_frag_meta_ts_comp( fd_tickcount() );
          fd_resolv_slot_exchanged_t * slot_exchanged =
            fd_type_pun( fd_chunk_to_laddr( ctx->out_replay->mem, ctx->out_replay->chunk ) );
          slot_exchanged->bank_idx = prev_bank->idx;
          fd_stem_publish( stem, 1UL, 0UL, ctx->out_replay->chunk, sizeof(fd_resolv_slot_exchanged_t), 0UL, tsorig, tspub );
          ctx->out_replay->chunk = fd_dcache_compact_next( ctx->out_replay->chunk, sizeof(fd_resolv_slot_exchanged_t), ctx->out_replay->chunk0, ctx->out_replay->wmark );
        }

        break;
      }
      default: break;
    }
    return;
  }

  fd_txn_m_t * txnm = (fd_txn_m_t *)fd_chunk_to_laddr( ctx->out_pack->mem, ctx->out_pack->chunk );
  FD_TEST( txnm->payload_sz<=FD_TPU_MTU );
  FD_TEST( txnm->txn_t_sz<=FD_TXN_MAX_SZ );
  fd_txn_t const * txnt = fd_txn_m_txn_t( txnm );

  /* If the transaction doesn't look like a nonce transaction and we
     find the recent blockhash, life is simple.  We drop transactions
     that couldn't possibly execute any more, and forward to pack ones
     that could.

     If we can't find the recent blockhash ... it means one of three
     things,

     (1) The blockhash is really old (more than 19 days) or just
         non-existent.
     (2) The blockhash is not that old, but was created before this
         validator was started.
     (3) It's really new (we haven't seen the bank yet).

    For durable nonce transactions, we map the value in the recent
    blockhash field to a slot and its block height.  This doesn't
    immediately let us discard any transactions, but it lets pack order
    nonce transactions, which allows it to throw out old ones.

    For the other three cases ... we don't want to flood pack with what
    might be junk transactions, so we accumulate them into a local
    buffer.  If we later see the blockhash come to exist, we forward any
    buffered transactions to back. */

  if( FD_UNLIKELY( txnm->block_engine.bundle_id && (txnm->block_engine.bundle_id!=ctx->bundle_id) ) ) {
    ctx->bundle_failed = 0;
    ctx->bundle_id     = txnm->block_engine.bundle_id;
  }

  if( FD_UNLIKELY( txnm->block_engine.bundle_id && ctx->bundle_failed ) ) {
    ctx->metrics.txn_dropped[ FD_METRICS_ENUM_RESOLV_TXN_DROP_REASON_V_BUNDLE_PEER_FAILED_IDX ]++;
    return;
  }

  txnm->reference_block_height = ctx->completed_block_height;

  int is_durable_nonce = fd_disco_tpu_is_durable_nonce( txnt, fd_txn_m_payload( txnm ) );
  map_t const *           map  = fd_ptr_if( is_durable_nonce, ctx->nonce_blockhash_map, ctx->blockhash_map );
  blockhash_map_t const * pool = is_durable_nonce ? ctx->nonce_blockhash_ring : ctx->blockhash_ring;

  blockhash_t const * recent_blockhash = (blockhash_t const *)( fd_txn_m_payload( txnm )+txnt->recent_blockhash_off );

  blockhash_map_t const * blockhash = map_ele_query_const( map, recent_blockhash, NULL, pool );
  if( FD_LIKELY( blockhash ) ) {
    txnm->reference_block_height = blockhash->block_height;
    if( FD_UNLIKELY( (!is_durable_nonce) & (txnm->reference_block_height+151UL<ctx->completed_block_height) ) ) {
      if( FD_UNLIKELY( txnm->block_engine.bundle_id ) ) ctx->bundle_failed = 1;
      ctx->metrics.txn_dropped[ FD_METRICS_ENUM_RESOLV_TXN_DROP_REASON_V_BLOCKHASH_EXPIRED_IDX ]++;
      return;
    }
  }

  int is_bundle_member = !!txnm->block_engine.bundle_id;

  if( FD_UNLIKELY( !is_bundle_member && !is_durable_nonce && !blockhash ) ) {
    ulong pool_idx;
    if( FD_UNLIKELY( !pool_free( ctx->pool ) ) ) {
      pool_idx = lru_list_idx_pop_tail( ctx->lru_list, ctx->pool );
      map_chain_idx_remove_fast( ctx->map_chain, pool_idx, ctx->pool );
      ctx->metrics.stash_removed[ FD_METRICS_ENUM_STASH_REMOVE_REASON_V_EVICTED_IDX ]++;
    } else {
      pool_idx = pool_idx_acquire( ctx->pool );
    }

    fd_stashed_txn_m_t * stash_txn = pool_ele( ctx->pool, pool_idx );
    /* There's a compiler bug in GCC version 12 (at least 12.1, 12.3 and
       12.4) that cause it to think stash_txn is a null pointer.  It
       then complains that the memcpy is bad and refuses to compile the
       memcpy below.  It is possible for pool_ele to return NULL, but
       that can't happen because if pool_free is 0, then all the pool
       elements must be in the LRU list, so idx_pop_tail won't return
       IDX_NULL; and if pool_free returns non-zero, then
       pool_idx_acquire won't return POOL_IDX_NULL. */
    FD_COMPILER_FORGET( stash_txn );
    fd_memcpy( stash_txn->_, txnm, fd_txn_m_realized_footprint( txnm, 1, 0 ) );
    stash_txn->blockhash = (blockhash_t *)(fd_txn_m_payload( (fd_txn_m_t *)(stash_txn->_) ) + txnt->recent_blockhash_off);
    ctx->metrics.stash_inserted++;

    map_chain_ele_insert( ctx->map_chain, stash_txn, ctx->pool );
    lru_list_idx_push_head( ctx->lru_list, pool_idx, ctx->pool );

    return;
  }

  if( FD_UNLIKELY( txnt->addr_table_adtl_cnt ) ) {
    if( FD_UNLIKELY( !ctx->bank ) ) {
      ctx->metrics.txn_dropped[ FD_METRICS_ENUM_RESOLV_TXN_DROP_REASON_V_NO_BANK_IDX ]++;
      if( FD_UNLIKELY( txnm->block_engine.bundle_id ) ) ctx->bundle_failed = 1;
      return;
    }

    int result = peek_aluts( ctx, txnm );
    if( FD_UNLIKELY( result ) ) {
      if( FD_UNLIKELY( txnm->block_engine.bundle_id ) ) ctx->bundle_failed = 1;
      return;
    }
  }

  ulong realized_sz = fd_txn_m_realized_footprint( txnm, 1, 1 );
  ulong tspub = fd_frag_meta_ts_comp( fd_tickcount() );
  fd_stem_publish( stem, 0UL, txnm->reference_block_height, ctx->out_pack->chunk, realized_sz, 0UL, tsorig, tspub );
  ctx->out_pack->chunk = fd_dcache_compact_next( ctx->out_pack->chunk, realized_sz, ctx->out_pack->chunk0, ctx->out_pack->wmark );
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_resolv_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_resolv_ctx_t ), sizeof( fd_resolv_ctx_t ) );
  void * _accdb_ring    = FD_SCRATCH_ALLOC_APPEND( l, fd_accdb_io_uring_align(), fd_accdb_io_uring_footprint( ACCDB_IO_URING_DEPTH ) );
  FD_TEST( fd_rng_secure( &ctx->map_seed, sizeof(ctx->map_seed) ) );
#if defined(__linux__)
  if( FD_UNLIKELY( !fd_accdb_io_uring_init( ctx->accdb_ring, _accdb_ring, ACCDB_IO_URING_DEPTH, FD_ACCDB_FD_RO, 0 ) ) ) {
    FD_LOG_WARNING(( "failed to create accounts database io_uring, falling back to blocking reads" ));
  }
#else
  (void)_accdb_ring;
  ctx->accdb_ring->ioring_fd = -1;
#endif
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_resolv_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_resolv_ctx_t ), sizeof( fd_resolv_ctx_t ) );
  FD_SCRATCH_ALLOC_APPEND( l, fd_accdb_io_uring_align(), fd_accdb_io_uring_footprint( ACCDB_IO_URING_DEPTH ) );

  ctx->round_robin_cnt = fd_topo_tile_name_cnt( topo, tile->name );
  ctx->round_robin_idx = tile->kind_id;

  ctx->bundle_failed = 0;
  ctx->bundle_id     = 0UL;

  ctx->completed_slot         = 0UL;
  ctx->completed_block_height = 0UL;
  ctx->blockhash_ring_idx     = 0UL;

  ctx->flush_pool_idx = ULONG_MAX;

  ctx->pool = pool_join( pool_new( FD_SCRATCH_ALLOC_APPEND( l, pool_align(), pool_footprint( 1UL<<16UL ) ), 1UL<<16UL ) );
  FD_TEST( ctx->pool );

  ctx->map_chain = map_chain_join( map_chain_new( FD_SCRATCH_ALLOC_APPEND( l, map_chain_align(), map_chain_footprint( 8192ULL ) ), 8192UL, ctx->map_seed ) );
  FD_TEST( ctx->map_chain );

  FD_TEST( ctx->lru_list==lru_list_join( lru_list_new( ctx->lru_list ) ) );

  memset( ctx->blockhash_ring,       0, sizeof( ctx->blockhash_ring      ) );
  memset( ctx->nonce_blockhash_ring, 0, sizeof( ctx->nonce_blockhash_ring ) );
  memset( &ctx->metrics, 0, sizeof( ctx->metrics ) );

  ulong map_chain_cnt = 2UL*map_chain_cnt_est( BLOCKHASH_RING_LEN );
  ulong footprint     = map_footprint( map_chain_cnt );
  ctx->blockhash_map       = map_join( map_new( FD_SCRATCH_ALLOC_APPEND( l, map_align(), footprint ), map_chain_cnt, ctx->map_seed ) );
  ctx->nonce_blockhash_map = map_join( map_new( FD_SCRATCH_ALLOC_APPEND( l, map_align(), footprint ), map_chain_cnt, ctx->map_seed ) );
  FD_TEST( ctx->blockhash_map       );
  FD_TEST( ctx->nonce_blockhash_map );

  FD_TEST( tile->in_cnt<=sizeof( ctx->in )/sizeof( ctx->in[ 0 ] ) );
  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    fd_topo_wksp_t const * link_wksp = &topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ];

    if( FD_LIKELY(      !strcmp( link->name, "replay_slot"  ) ) ) ctx->in[ i ].kind = IN_KIND_REPLAY;
    else if( FD_LIKELY( !strcmp( link->name, "dedup_resolv" ) ) ) ctx->in[ i ].kind = IN_KIND_DEDUP;
    else FD_LOG_ERR(( "unknown in link name '%s'", link->name ));

    ctx->in[i].mem    = link_wksp->wksp;
    ctx->in[i].chunk0 = fd_dcache_compact_chunk0( ctx->in[i].mem, link->dcache );
    ctx->in[i].wmark  = fd_dcache_compact_wmark ( ctx->in[i].mem, link->dcache, link->mtu );
    ctx->in[i].mtu    = link->mtu;
  }

  ctx->out_pack->mem    = topo->workspaces[ topo->objs[ topo->links[ tile->out_link_id[ 0 ] ].dcache_obj_id ].wksp_id ].wksp;
  ctx->out_pack->chunk0 = fd_dcache_compact_chunk0( ctx->out_pack->mem, topo->links[ tile->out_link_id[ 0 ] ].dcache );
  ctx->out_pack->wmark  = fd_dcache_compact_wmark ( ctx->out_pack->mem, topo->links[ tile->out_link_id[ 0 ] ].dcache, topo->links[ tile->out_link_id[ 0 ] ].mtu );
  ctx->out_pack->chunk  = ctx->out_pack->chunk0;

  ctx->out_replay->mem    = topo->workspaces[ topo->objs[ topo->links[ tile->out_link_id[ 1 ] ].dcache_obj_id ].wksp_id ].wksp;
  ctx->out_replay->chunk0 = fd_dcache_compact_chunk0( ctx->out_replay->mem, topo->links[ tile->out_link_id[ 1 ] ].dcache );
  ctx->out_replay->wmark  = fd_dcache_compact_wmark ( ctx->out_replay->mem, topo->links[ tile->out_link_id[ 1 ] ].dcache, topo->links[ tile->out_link_id[ 1 ] ].mtu );
  ctx->out_replay->chunk  = ctx->out_replay->chunk0;

  ulong banks_obj_id = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "banks" );
  FD_TEST( banks_obj_id!=ULONG_MAX );
  ctx->banks = fd_banks_join( fd_topo_obj_laddr( topo, banks_obj_id ) );
  FD_TEST( ctx->banks );
  ctx->bank = NULL;

  /* Read-only join to accdb.  The accdb workspace is mapped PROT_READ
     in this tile (see topology); the only writable external mapping
     is our private epoch fseq.  FD_ACCDB_FD_RO is the O_RDONLY dup
     of the accdb data file. */
  void * _accdb_join = FD_SCRATCH_ALLOC_APPEND( l, fd_accdb_align(), fd_accdb_footprint( tile->resolv.max_live_slots, 0 ) );
  void * _accdb_shmem = fd_topo_obj_laddr( topo, tile->resolv.accdb_obj_id );
  fd_accdb_shmem_t * accdb_shmem_ro = fd_accdb_shmem_join( _accdb_shmem );
  FD_TEST( accdb_shmem_ro );
  ulong * epoch_fseq = fd_fseq_join( fd_topo_obj_laddr( topo, tile->resolv.accdb_epoch_fseq_obj_id ) );
  FD_TEST( epoch_fseq );
  ctx->accdb = fd_accdb_join_readonly( _accdb_join, accdb_shmem_ro, epoch_fseq, FD_ACCDB_FD_RO );
#if defined(__linux__)
  fd_accdb_attach_io_uring( ctx->accdb, ctx->accdb_ring->ioring_fd>=0 ? ctx->accdb_ring : NULL );
#endif
  FD_TEST( ctx->accdb );

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));

  fd_startup_gate_init( ctx->startup_gate, topo, tile->in_cnt );
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  fd_resolv_ctx_t const * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  populate_sock_filter_policy_fd_resolv_tile( out_cnt, out, (uint)fd_log_private_logfile_fd(), (uint)FD_ACCDB_FD_RO, (uint)ctx->accdb_ring->ioring_fd );
  return sock_filter_policy_fd_resolv_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  fd_resolv_ctx_t const * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  if( FD_UNLIKELY( out_fds_cnt<4UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  out_fds[ out_cnt++ ] = FD_ACCDB_FD_RO; /* accounts db readonly fd */
  if( ctx->accdb_ring->ioring_fd>=0 ) out_fds[ out_cnt++ ] = ctx->accdb_ring->ioring_fd; /* accounts db io_uring */
  return out_cnt;
}

#define STEM_BURST (1UL)

/* Override the depth-derived housekeeping interval. */
#define STEM_LAZY (128000L) /* 128 us */

#define STEM_CALLBACK_CONTEXT_TYPE  fd_resolv_ctx_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_resolv_ctx_t)

#define STEM_CALLBACK_METRICS_WRITE metrics_write
#define STEM_CALLBACK_AFTER_CREDIT  after_credit
#define STEM_CALLBACK_BEFORE_FRAG   before_frag
#define STEM_CALLBACK_DURING_FRAG   during_frag
#define STEM_CALLBACK_AFTER_FRAG    after_frag

#include "../../disco/stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_resolv = {
  .name                     = "resolv",
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
  .rlimit_nproc             = FD_ACCDB_IO_URING_RLIMIT_NPROC,
};
