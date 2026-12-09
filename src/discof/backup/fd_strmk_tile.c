/* The strmk tile writes fast boot streams.

   A fast boot stream is a snapshot archive that never finishes: it
   opens with the manifest of a snapshot's slot and later grows by one
   appendvec per transaction, with the accounts the transaction touched
   as they were at that slot, so that a peer can start executing before
   its own snapshot has loaded.  Replay sends this tile every
   transaction it dispatches, tells it about every snapshot that opens
   a stream, the same message the snapshot maker gets, and holds the
   published root at the snapshot's slot until the tile has opened the
   stream.  After that an account is read where the parent of the first
   block to touch it had it: nothing changed it since the snapshot's
   slot.  The snapsv tile serves the files over HTTP.

   The files are a small pool opened by run.c before the tiles start,
   like the snapshot pool.  A peer still downloading a file that is
   ended is cut off, like a peer downloading a snapshot that is
   recycled. */

#define _GNU_SOURCE
#define ZSTD_STATIC_LINKING_ONLY
#include <zstd.h>
#include <errno.h>
#include <limits.h>
#include <string.h>
#include <unistd.h>
#include <linux/futex.h>
#include <sys/syscall.h>

#include "fd_strmk_tile.h"
#include "fd_ssmanifest_writer.h"
#include "fd_txncache_writer.h"
#include "../replay/fd_replay_tile.h"
#include "../../disco/stem/fd_stem.h"
#include "../../disco/topo/fd_topo.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../../flamenco/accdb/fd_accdb.h"
#include "../../flamenco/runtime/fd_alut.h"
#include "../../flamenco/runtime/fd_bank.h"
#include "../../flamenco/runtime/fd_executor_err.h"
#include "../../flamenco/runtime/fd_system_ids.h"
#include "../../flamenco/runtime/program/fd_bpf_loader_program.h"
#include "../../flamenco/runtime/sysvar/fd_sysvar_epoch_schedule.h"
#include "../../flamenco/features/fd_features.h"
#include "../../flamenco/alpenglow/fd_alpenglow.h"
#include "../../tango/fseq/fd_fseq.h"

#include "generated/fd_strmk_tile_seccomp.h"

/* The manifest is serialized into the raw buffer, which is as big as
   the manifest writer needs.  The compressor reads it a bufferful at
   a time. */

#define STRMK_COMP_BUF_SZ (1UL<<20)

#define STRMK_WINDOW  (64UL)    /* slots a key is kept for when the pool is full */
#define STRMK_KEY_MAX (1UL<<20) /* map key capacity */

/* a transaction's account keys, lookup tables and the addresses it
   picks from them */
#define STRMK_TXN_KEYS_MAX (FD_TXN_ACCT_ADDR_MAX+FD_TXN_ADDR_TABLE_LOOKUP_MAX)

/* One account key a block touched.  While a stream is open, being in
   the set means the stream sent the key, unless only blocks past the
   stream's epoch touched it. */

struct strmk_key {
  fd_pubkey_t key;
  ulong       slot; /* newest slot that touched it, ULONG_MAX if free */
  uint        next;
};

typedef struct strmk_key strmk_key_t;

#define POOL_NAME  strmk_key_pool
#define POOL_T     strmk_key_t
#define POOL_IDX_T uint
#include "../../util/tmpl/fd_pool.c"

#define MAP_NAME               strmk_key_map
#define MAP_ELE_T              strmk_key_t
#define MAP_KEY_T              fd_pubkey_t
#define MAP_KEY                key
#define MAP_IDX_T              uint
#define MAP_KEY_EQ(k0,k1)      ( !memcmp( (k0)->uc, (k1)->uc, 32UL ) )
#define MAP_KEY_HASH(k,s)      fd_hash32( (k)->uc, (s) )
#include "../../util/tmpl/fd_map_chain.c"

/* One fast boot stream: a growing archive file. */

struct strmk_stream {
  ulong start_slot; /* the slot the stream starts at */
  ulong end_slot;   /* the last slot of its epoch */
  uchar hash[ 32 ];
  int   fd;
  ulong file_sz;

  fd_accdb_fork_id_t fork_id; /* where a new key is read */
};

typedef struct strmk_stream strmk_stream_t;

struct fd_strmk {
  uint  cur;        /* the stream being written, UINT_MAX if none */
  uint  next;       /* the pool file the next stream goes in */
  uint  stream_max; /* pool files */

  strmk_stream_t stream[ FD_STRMK_POOL_MAX ];

  /* in links, and the frag the stem callbacks hand to each other */
  fd_wksp_t * in_mem   [ FD_TOPO_MAX_TILE_IN_LINKS ];
  ulong       in_chunk0[ FD_TOPO_MAX_TILE_IN_LINKS ];
  ulong       in_wmark [ FD_TOPO_MAX_TILE_IN_LINKS ];
  ulong       in_mtu   [ FD_TOPO_MAX_TILE_IN_LINKS ];
  union {
    fd_replay_snap_start_t start;
    fd_strmk_txn_msg_t     txn;
    fd_strmk_fec_msg_t     fec;
  } frag;

  struct {
    int   sob;
    ulong mblks_rem;
    ulong txns_rem;
    ulong buf_sz;
    uchar buf[ FD_TXN_MTU+FD_SHREDDER_NORMAL_FEC_SET_PAYLOAD_SZ ];
  } leader;

  /* keys the blocks touched */
  ulong             key_seed;
  strmk_key_map_t * key_map;
  strmk_key_t *     key_pool;
  ulong             current_slot;
  ulong             pruned_slot;
  ulong             dropped_slot;

  struct {
    ulong key_cnt;
    ulong key_stored_cnt;
    ulong key_dropped_cnt;
    ulong key_skipped_cnt;
    ulong appendvec_cnt;
    ulong account_cnt;
    ulong disk_read_cnt;
    ulong tombstone_cnt;
  } metrics;

  uchar *        raw;
  ulong          raw_sz;
  uchar          comp[ STRMK_COMP_BUF_SZ ];
  ZSTD_CStream * zstd;

  fd_banks_t * banks;
  fd_accdb_t * accdb;

  fd_ssmanifest_writer_t manifest_writer[1];

  fd_txncache_t *        txncache;
  fd_txncache_writer_t   txncache_writer[1];
  void *                 txncache_arena;
  ulong                  txncache_arena_sz;

  struct {
    ulong   out_idx;
    void *  mem;
    ulong   chunk;
    ulong   chunk0;
    ulong   wmark;
    ulong * seq_prod;
  } out;

  ulong replay_out_idx;
};

typedef struct fd_strmk fd_strmk_t;

FD_FN_CONST static inline ulong
scratch_align( void ) {
  ulong a = fd_ulong_max( alignof(fd_strmk_t), fd_accdb_align() );
  a = fd_ulong_max( a, fd_txncache_align() );
  a = fd_ulong_max( a, fd_txncache_writer_arena_align() );
  return fd_ulong_max( a, 4096UL );
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_strmk_t), sizeof(fd_strmk_t)                                  );
  l = FD_LAYOUT_APPEND( l, fd_accdb_align(),    fd_accdb_footprint( tile->strmk.max_live_slots, 0 )    );
  l = FD_LAYOUT_APPEND( l, fd_txncache_align(), fd_txncache_footprint( tile->strmk.max_live_slots )    );
  l = FD_LAYOUT_APPEND( l, fd_txncache_writer_arena_align(), fd_txncache_writer_arena_sz( tile->strmk.max_txn_per_slot ) );
  l = FD_LAYOUT_APPEND( l, 4096UL,              FD_SSMANIFEST_BUF_MIN                               );
  l = FD_LAYOUT_APPEND( l, 64UL,                ZSTD_estimateCStreamSize( FD_BACKUP_ZSTD_LEVEL )    );
  l = FD_LAYOUT_APPEND( l, strmk_key_map_align(),  strmk_key_map_footprint( strmk_key_map_chain_cnt_est( STRMK_KEY_MAX ) ) );
  l = FD_LAYOUT_APPEND( l, strmk_key_pool_align(), strmk_key_pool_footprint( STRMK_KEY_MAX )                             );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

/**********************************************************************/
/* Archive writing                                                    */
/**********************************************************************/

/* zip_push compresses sz bytes into the stream file.  Every tar entry
   is one Zstandard frame, so the last call for an entry ends it. */

static void
zip_push( fd_strmk_t *      ctx,
          strmk_stream_t *  stream,
          void const *      data,
          ulong             sz,
          ZSTD_EndDirective directive ) {
  ZSTD_inBuffer  in  = { .src = data,      .size = sz,                .pos = 0UL };
  ZSTD_outBuffer out = { .dst = ctx->comp, .size = STRMK_COMP_BUF_SZ, .pos = 0UL };
  for(;;) {
    out.pos = 0UL;
    ulong ret = ZSTD_compressStream2( ctx->zstd, &out, &in, directive );
    if( FD_UNLIKELY( ZSTD_isError( ret ) ) ) {
      FD_LOG_ERR(( "ZSTD_compressStream2 failed: %s", ZSTD_getErrorName( ret ) ));
    }
    ulong wrote;
    int   err = fd_io_write( stream->fd, ctx->comp, out.pos, out.pos, &wrote );
    if( FD_UNLIKELY( err ) ) FD_LOG_ERR(( "fd_io_write failed (%i-%s)", err, fd_io_strerror( err ) ));
    stream->file_sz += wrote;
    if( FD_LIKELY( directive==ZSTD_e_end ) ) {
      if( FD_LIKELY( !ret ) ) break;
    } else if( FD_LIKELY( in.pos==in.size ) ) {
      break;
    }
  }
}

/* zip_pad ends an entry whose content was pushed in pieces, padding it
   out to a tar block. */

static void
zip_pad( fd_strmk_t *     ctx,
         strmk_stream_t * stream,
         ulong            content_sz ) {
  static uchar const zero[ FD_TAR_BLOCK_SZ ] = {0};
  zip_push( ctx, stream, zero, fd_ulong_align_up( content_sz, FD_TAR_BLOCK_SZ )-content_sz, ZSTD_e_end );
}

/* strmk_preamble writes the version file and the two directory
   entries, which carry no content of their own. */

static void
strmk_preamble( fd_strmk_t *     ctx,
                strmk_stream_t * stream ) {
  ulong sz = fd_backup_tar_preamble( ctx->raw, stream->start_slot );
  zip_push( ctx, stream, ctx->raw, sz, ZSTD_e_end );
}

/* strmk_manifest writes the snapshot manifest of the stream's start
   slot, which an initialized writer has already measured, a bufferful
   at a time.

   This is the one long call in the tile.  Block keys from replay
   queue up behind it and replay does not root until they are read;
   today it takes tens of milliseconds. */

static void
strmk_manifest( fd_strmk_t *     ctx,
                strmk_stream_t * stream ) {
  ulong manifest_sz = ctx->manifest_writer->serialized_sz;
  char  name[ FD_TAR_NAME_SZ ];
  fd_backup_manifest_name( name, stream->start_slot );

  fd_tar_meta_t meta;
  zip_push( ctx, stream, fd_backup_tar_named_hdr( &meta, name, manifest_sz ), sizeof(fd_tar_meta_t), ZSTD_e_continue );

  ulong wrote = 0UL;
  for(;;) {
    ulong chunk_sz = fd_snap_manifest_serialize( ctx->manifest_writer, ctx->raw, FD_SSMANIFEST_BUF_MIN );
    if( FD_UNLIKELY( !chunk_sz ) ) break;
    zip_push( ctx, stream, ctx->raw, chunk_sz, ZSTD_e_continue );
    wrote += chunk_sz;
  }
  FD_CHECK_CRIT( wrote==manifest_sz, "fast boot stream manifest does not match the size the writer measured" );
  zip_pad( ctx, stream, manifest_sz );
}

/* strmk_status_cache writes the status cache of the stream's start
   slot, as a snapshot has it. */

static void
strmk_status_cache( fd_strmk_t *     ctx,
                    strmk_stream_t * stream,
                    fd_bank_t *      bank ) {
  ulong slot_history_lamports;
  int   slot_history_exec;
  uchar slot_history_owner[ 32UL ];
  ulong slot_history_sz = 0UL;
  fd_accdb_read_one_nocache( ctx->accdb, bank->accdb_fork_id, fd_sysvar_slot_history_id.uc,
                             &slot_history_lamports, &slot_history_exec, slot_history_owner,
                             ctx->raw, &slot_history_sz );
  if( FD_UNLIKELY( !slot_history_lamports ) ) slot_history_sz = 0UL;
  fd_txncache_writer_init( ctx->txncache_writer, ctx->txncache, bank->f.slot, ctx->raw, slot_history_sz, ctx->txncache_arena, ctx->txncache_arena_sz );
  ulong status_cache_sz = fd_txncache_writer_serialized_sz( ctx->txncache_writer );

  fd_tar_meta_t meta;
  zip_push( ctx, stream, fd_backup_tar_named_hdr( &meta, "snapshots/status_cache", status_cache_sz ), sizeof(fd_tar_meta_t), ZSTD_e_continue );
  ulong written = 0UL;
  for(;;) {
    ulong chunk_sz = fd_txncache_writer_serialize( ctx->txncache_writer, ctx->raw, FD_SSMANIFEST_BUF_MIN );
    if( !chunk_sz ) break;
    zip_push( ctx, stream, ctx->raw, chunk_sz, ZSTD_e_continue );
    written += chunk_sz;
  }
  FD_CHECK_CRIT( written==status_cache_sz, "status cache size does not match its tar header" );
  zip_pad( ctx, stream, status_cache_sz );
}

/**********************************************************************/
/* Stream pool                                                        */
/**********************************************************************/

/* strmk_announce tells the file server a stream file is ready to serve
   (FD_STRMK_MSG_OPEN) or is no longer served (FD_STRMK_MSG_CLOSE), the
   way the snapshot maker announces its files. */

static void
strmk_announce( fd_strmk_t *        ctx,
                fd_stem_context_t * stem,
                uint                idx,
                ulong               msg_type ) {
  strmk_stream_t * stream = &ctx->stream[ idx ];
  fd_strmk_msg_t * msg    = fd_chunk_to_laddr( ctx->out.mem, ctx->out.chunk );
  msg->slot = stream->start_slot;
  msg->idx  = idx;
  memcpy( msg->hash, stream->hash, 32UL );
  ulong tspub = fd_frag_meta_ts_comp( fd_tickcount() );
  fd_stem_publish( stem, ctx->out.out_idx, msg_type, ctx->out.chunk, sizeof(fd_strmk_msg_t), 0UL, 0UL, tspub );
  ctx->out.chunk     = fd_dcache_compact_next( ctx->out.chunk, sizeof(fd_strmk_msg_t), ctx->out.chunk0, ctx->out.wmark );

  /* The file server sleeps in io_uring and does not poll. */
  fd_mcache_seq_update( ctx->out.seq_prod, stem->seqs[ ctx->out.out_idx ] );
  if( FD_UNLIKELY( -1==syscall( SYS_futex, (uint *)ctx->out.seq_prod, FUTEX_WAKE, INT_MAX, NULL, NULL, 0 ) ) ) {
    FD_LOG_ERR(( "FUTEX_WAKE failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
}

/* strmk_done tells replay the tile is finished reading the snapshot
   bank, so the published root can move on. */

static void
strmk_done( fd_strmk_t *        ctx,
            fd_stem_context_t * stem ) {
  fd_stem_publish( stem, ctx->replay_out_idx, 0UL, 0UL, 0UL, 0UL, 0UL, 0UL );
}

/* strmk_stream_close ends the stream being written.  A peer still
   downloading it is cut off when the file server sees the close. */

static void
strmk_stream_close( fd_strmk_t *        ctx,
                    fd_stem_context_t * stem ) {
  if( FD_UNLIKELY( ctx->cur==UINT_MAX ) ) return;
  strmk_stream_t * stream = &ctx->stream[ ctx->cur ];
  static uchar const end[ 2UL*FD_TAR_BLOCK_SZ ] = {0};
  zip_push( ctx, stream, end, sizeof(end), ZSTD_e_end );
  FD_LOG_INFO(( "closing the fast boot stream at slot %lu (%lu bytes)", stream->start_slot, stream->file_sz ));

  strmk_announce( ctx, stem, ctx->cur, FD_STRMK_MSG_CLOSE );
  ctx->cur = UINT_MAX;
}

/**********************************************************************/
/* Account keys                                                       */
/**********************************************************************/

/* strmk_key_prune frees the keys last touched at or below slot. */

static void
strmk_key_prune( fd_strmk_t * ctx,
                 ulong        slot ) {
  for( ulong i=0UL; i<STRMK_KEY_MAX; i++ ) {
    strmk_key_t * key = strmk_key_pool_ele( ctx->key_pool, i );
    if( key->slot==ULONG_MAX || key->slot>slot ) continue;
    strmk_key_map_ele_remove( ctx->key_map, &key->key, NULL, ctx->key_pool );
    key->slot = ULONG_MAX;
    strmk_key_pool_ele_release( ctx->key_pool, key );
  }
}

/**********************************************************************/
/* Stream body                                                        */
/**********************************************************************/

/* strmk_appendvec_flush writes the staged records as one appendvec
   entry. */

static void
strmk_appendvec_flush( fd_strmk_t *     ctx,
                       strmk_stream_t * stream ) {
  char name[ FD_TAR_NAME_SZ ];
  FD_TEST( fd_cstr_printf_check( name, sizeof(name), NULL, "accounts/%lu.0", ctx->current_slot ) );
  fd_tar_meta_t meta;
  zip_push( ctx, stream, fd_backup_tar_named_hdr( &meta, name, ctx->raw_sz ), sizeof(fd_tar_meta_t), ZSTD_e_continue );
  zip_push( ctx, stream, ctx->raw, ctx->raw_sz, ZSTD_e_continue );
  zip_pad ( ctx, stream, ctx->raw_sz );
  ctx->raw_sz = 0UL;
  ctx->metrics.appendvec_cnt++;
}

static void
strmk_send_key( fd_strmk_t *        ctx,
                fd_pubkey_t const * key,
                ulong               slot );

/* strmk_appendvec_add reads a key and stages its record, flushing
   first if the biggest account would not fit.  A key that does not
   exist is a record with no lamports.  An upgradeable program is
   loaded with its program data account, so that key is sent too. */

static void
strmk_appendvec_add( fd_strmk_t *        ctx,
                     strmk_stream_t *    stream,
                     fd_pubkey_t const * key ) {
  if( FD_UNLIKELY( ctx->raw_sz+sizeof(snap_acc_hdr_t)+FD_RUNTIME_ACC_SZ_MAX>FD_SSMANIFEST_BUF_MIN ) ) strmk_appendvec_flush( ctx, stream );

  snap_acc_hdr_t * hdr = (snap_acc_hdr_t *)( ctx->raw+ctx->raw_sz );
  memset( hdr, 0, sizeof(snap_acc_hdr_t) );
  hdr->pubkey = *key;

  ulong lamports   = 0UL;
  ulong data_len   = 0UL;
  int   executable = 0;
  int   source = fd_accdb_read_one_nocache( ctx->accdb, stream->fork_id, key->uc, &lamports, &executable, hdr->owner.uc, (uchar *)( hdr+1 ), &data_len );
  FD_CHECK_CRIT( data_len<=FD_RUNTIME_ACC_SZ_MAX, "accdb returned an oversized account" );
  hdr->lamports   = lamports;
  hdr->executable = (uchar)!!executable;
  hdr->data_len   = data_len;

  ulong data_pad = fd_ulong_align_up( data_len, 8UL )-data_len;
  memset( (uchar *)( hdr+1 )+data_len, 0, data_pad );
  ctx->raw_sz += sizeof(snap_acc_hdr_t)+data_len+data_pad;
  ctx->metrics.account_cnt   += source!=FD_ACCDB_READ_ONE_NOCACHE_MISS;
  ctx->metrics.disk_read_cnt += source==FD_ACCDB_READ_ONE_NOCACHE_DISK;
  ctx->metrics.tombstone_cnt += source==FD_ACCDB_READ_ONE_NOCACHE_MISS;

  if( FD_UNLIKELY( source!=FD_ACCDB_READ_ONE_NOCACHE_MISS && !memcmp( hdr->owner.uc, fd_solana_bpf_loader_upgradeable_program_id.key, 32UL ) ) ) {
    fd_bpf_state_t state[1];
    if( FD_LIKELY( fd_bpf_loader_program_get_state2( (uchar const *)( hdr+1 ), data_len, state )==FD_EXECUTOR_INSTR_SUCCESS &&
                   state->discriminant==FD_BPF_STATE_PROGRAM ) ) {
      strmk_send_key( ctx, &state->inner.program.programdata_address, stream->start_slot );
    }
  }
}

/* strmk_send_key sends key to the current stream (if one is open).
   Ignores duplicate insertions. */

static void
strmk_send_key( fd_strmk_t *        ctx,
                fd_pubkey_t const * key,
                ulong               slot ) {
  strmk_stream_t * stream = ctx->cur!=UINT_MAX ? &ctx->stream[ ctx->cur ] : NULL;
  strmk_key_t *    ele    = strmk_key_map_ele_query( ctx->key_map, key, NULL, ctx->key_pool );

  /* Keys of blocks past the stream's epoch are stored, not sent. */
  if( FD_UNLIKELY( stream && slot>stream->end_slot ) ) stream = NULL;

  if( FD_LIKELY( ele ) ) {
    ele->slot = fd_ulong_max( ele->slot, slot );
    ctx->metrics.key_skipped_cnt += !!stream;
    return;
  }

  /* Evict older entries in the very rare case that the pool fills up. */
  if( FD_UNLIKELY( !strmk_key_pool_free( ctx->key_pool ) ) ) {
    ulong old = fd_ulong_sat_sub( ctx->current_slot, STRMK_WINDOW );
    if( old>ctx->pruned_slot ) {
      strmk_key_prune( ctx, old );
      ctx->pruned_slot = old;
    }
  }

  if( FD_LIKELY( strmk_key_pool_free( ctx->key_pool ) ) ) {
    ele = strmk_key_pool_ele_acquire( ctx->key_pool );
    ele->key  = *key;
    ele->slot = slot;
    strmk_key_map_ele_insert( ctx->key_map, ele, ctx->key_pool );
    ctx->metrics.key_stored_cnt++;
  } else {
    ctx->metrics.key_dropped_cnt++;
    ctx->dropped_slot = fd_ulong_max( ctx->dropped_slot, slot );
  }

  if( stream ) strmk_appendvec_add( ctx, stream, key );
}

/* strmk_catch_up sends the keys touched above the stream start:
   blocks that ran before the stream opened touched them. */

static void
strmk_catch_up( fd_strmk_t *     ctx,
                strmk_stream_t * stream ) {
  for( ulong i=0UL; i<STRMK_KEY_MAX; i++ ) {
    strmk_key_t * key = strmk_key_pool_ele( ctx->key_pool, i );
    if( key->slot!=ULONG_MAX && key->slot>stream->start_slot ) {
      strmk_appendvec_add( ctx, stream, &key->key );
    }
  }

  if( ctx->raw_sz ) strmk_appendvec_flush( ctx, stream );
}

/* strmk_runtime_keys sends runtime-wide accounts (e.g. sysvars,
   feature gates, vote accounts, fee collectors). */

static void
strmk_runtime_keys( fd_strmk_t *     ctx,
                    strmk_stream_t * stream,
                    fd_bank_t *      bank ) {
  ulong slot = stream->start_slot;

  fd_pubkey_t const * sysvar[] = {
    &fd_sysvar_recent_block_hashes_id, &fd_sysvar_clock_id,          &fd_sysvar_slot_history_id,
    &fd_sysvar_slot_hashes_id,         &fd_sysvar_epoch_schedule_id, &fd_sysvar_epoch_rewards_id,
    &fd_sysvar_fees_id,                &fd_sysvar_rent_id,           &fd_sysvar_stake_history_id,
    &fd_sysvar_last_restart_slot_id,   &fd_sysvar_incinerator_id,
  };
  for( ulong i=0UL; i<sizeof(sysvar)/sizeof(sysvar[0]); i++ ) strmk_send_key( ctx, sysvar[ i ], slot );

  char const * seed[] = { "carlgration", "alpenclock", "vote_reward_account" };
  for( ulong i=0UL; i<sizeof(seed)/sizeof(seed[0]); i++ ) {
    fd_pubkey_t key;
    fd_alpenglow_pda( seed[ i ], &key );
    strmk_send_key( ctx, &key, slot );
  }

  for( fd_feature_id_t const * id = fd_feature_iter_init(); !fd_feature_iter_done( id ); id = fd_feature_iter_next( id ) ) {
    strmk_send_key( ctx, &id->id, slot );
  }

  fd_vote_stakes_t * vote_stakes = fd_bank_vote_stakes( bank );
  ushort             fork_id     = bank->vote_stakes_fork_id;
  uchar __attribute__((aligned(FD_VOTE_STAKES_ITER_ALIGN))) iter_mem[ FD_VOTE_STAKES_ITER_FOOTPRINT ];
  for( int kind=FD_VOTE_STAKES_ITER_T_1; kind<=FD_VOTE_STAKES_ITER_T_5; kind++ ) {
    for( fd_vote_stakes_iter_t * iter = fd_vote_stakes_iter_init( vote_stakes, fork_id, kind, iter_mem );
         !fd_vote_stakes_iter_done( vote_stakes, fork_id, kind, iter );
         fd_vote_stakes_iter_next( vote_stakes, fork_id, kind, iter ) ) {
      fd_vote_stakes_ele_t ele[1];
      fd_vote_stakes_iter_ele( vote_stakes, fork_id, kind, iter, ele );
      strmk_send_key( ctx, &ele->pubkey,              slot );
      strmk_send_key( ctx, &ele->node_account,        slot );
      strmk_send_key( ctx, &ele->block_collector,     slot );
      strmk_send_key( ctx, &ele->inflation_collector, slot );
    }
  }

  if( ctx->raw_sz ) strmk_appendvec_flush( ctx, stream );
}

/* strmk_store_keys records the keys of one transaction and sends the
   new ones to the open stream. */

static void
strmk_store_keys( fd_strmk_t *        ctx,
                  ulong               slot,
                  fd_pubkey_t const * keys,
                  ulong               key_cnt ) {
  ctx->metrics.key_cnt += key_cnt;
  ctx->current_slot = fd_ulong_max( ctx->current_slot, slot );

  strmk_stream_t * stream = ctx->cur!=UINT_MAX ? &ctx->stream[ ctx->cur ] : NULL;

  for( ulong i=0UL; i<key_cnt; i++ ) {
    strmk_send_key( ctx, &keys[ i ], slot );
  }

  if( ctx->raw_sz ) strmk_appendvec_flush( ctx, stream );
}

/* strmk_alut_keys writes the addresses a transaction picks from one
   lookup table, read at fork_id, and returns how many.  A table that
   cannot be read gives none: the transaction fails to load.  The raw
   buffer is empty between frags, so the table is read there. */

static ulong
strmk_alut_keys( fd_strmk_t *                   ctx,
                 fd_accdb_fork_id_t             fork_id,
                 uchar const *                  payload,
                 fd_txn_acct_addr_lut_t const * lut,
                 fd_pubkey_t *                  keys ) {
  ulong lamports   = 0UL;
  ulong data_len   = 0UL;
  int   executable = 0;
  uchar owner[ 32 ];
  int source = fd_accdb_read_one_nocache( ctx->accdb, fork_id, payload+lut->addr_off, &lamports, &executable, owner, ctx->raw, &data_len );
  if( FD_UNLIKELY( source==FD_ACCDB_READ_ONE_NOCACHE_MISS || data_len<FD_LOOKUP_TABLE_META_SIZE || data_len>FD_LOOKUP_TABLE_SZ_MAX ||
                   memcmp( owner, fd_solana_address_lookup_table_program_id.key, 32UL ) ) ) return 0UL;

  fd_pubkey_t const * addrs    = (fd_pubkey_t const *)( ctx->raw+FD_LOOKUP_TABLE_META_SIZE );
  ulong               addr_cnt = ( data_len-FD_LOOKUP_TABLE_META_SIZE )/sizeof(fd_pubkey_t);
  uchar const *       writable = payload+lut->writable_off;
  uchar const *       readonly = payload+lut->readonly_off;
  ulong cnt = 0UL;
  for( ulong i=0UL; i<lut->writable_cnt; i++ ) if( FD_LIKELY( writable[ i ]<addr_cnt ) ) keys[ cnt++ ] = addrs[ writable[ i ] ];
  for( ulong i=0UL; i<lut->readonly_cnt; i++ ) if( FD_LIKELY( readonly[ i ]<addr_cnt ) ) keys[ cnt++ ] = addrs[ readonly[ i ] ];
  return cnt;
}

/* strmk_store_txn records the accounts one transaction touches: its
   account keys, its lookup tables and the addresses it picks from
   them.  The tables and the new keys are read as the block's parent
   had them.  Keys of blocks at or below the stream start are in the
   snapshot, so those are skipped. */

static void
strmk_store_txn( fd_strmk_t *               ctx,
                 fd_strmk_txn_msg_t const * msg ) {
  /* While this node's own snapshots load, a lookup table may not be
     there yet and the keys picked from it are missed. */
  if( FD_UNLIKELY( fd_accdb_snapshot_still_loading( ctx->accdb ) ) ) {
    ctx->dropped_slot = fd_ulong_max( ctx->dropped_slot, msg->slot );
  }

  if( ctx->cur!=UINT_MAX ) {
    strmk_stream_t * stream = &ctx->stream[ ctx->cur ];
    if( msg->slot<=stream->start_slot ) return;
    stream->fork_id = msg->parent_fork_id;
  }

  fd_txn_t const * txn     = TXN( msg->txn );
  uchar const *    payload = msg->txn->payload;

  fd_pubkey_t keys[ STRMK_TXN_KEYS_MAX ];
  ulong       cnt = txn->acct_addr_cnt;
  memcpy( keys, payload+txn->acct_addr_off, cnt*sizeof(fd_pubkey_t) );

  fd_txn_acct_addr_lut_t const * luts = fd_txn_get_address_tables_const( txn );
  for( ulong i=0UL; i<txn->addr_table_lookup_cnt; i++ ) {
    memcpy( keys[ cnt++ ].uc, payload+luts[ i ].addr_off, sizeof(fd_pubkey_t) );
    cnt += strmk_alut_keys( ctx, msg->parent_fork_id, payload, &luts[ i ], keys+cnt );
  }

  strmk_store_keys( ctx, msg->slot, keys, cnt );
}

static void
strmk_leader_fec( fd_strmk_t *               ctx,
                  fd_strmk_fec_msg_t const * msg,
                  ulong                      data_sz ) {
  if( msg->first || ctx->leader.sob ) {
    ctx->leader.sob       = 1;
    ctx->leader.mblks_rem = 0UL;
    ctx->leader.txns_rem  = 0UL;
    ctx->leader.buf_sz    = 0UL;
  }

  uchar * buf = ctx->leader.buf;
  ulong   sz  = ctx->leader.buf_sz+data_sz;
  ulong   off = 0UL;
  memcpy( buf+ctx->leader.buf_sz, msg->data, data_sz );
  for(;;) {
    ulong rem = sz-off;
    if( ctx->leader.txns_rem ) {
      fd_strmk_txn_msg_t txn[1];
      ulong              pay_sz = 0UL;
      if( !fd_txn_parse_core( buf+off, rem, TXN( txn->txn ), NULL, &pay_sz ) ) break;
      txn->slot           = msg->slot;
      txn->parent_fork_id = msg->parent_fork_id;
      memcpy( txn->txn->payload, buf+off, pay_sz );
      strmk_store_txn( ctx, txn );
      off += pay_sz;
      ctx->leader.txns_rem--;
    } else if( ctx->leader.mblks_rem ) {
      if( rem<sizeof(fd_microblock_hdr_t) ) break;
      ctx->leader.txns_rem = FD_LOAD( fd_microblock_hdr_t, buf+off ).txn_cnt;
      off += sizeof(fd_microblock_hdr_t);
      ctx->leader.mblks_rem--;
    } else if( ctx->leader.sob ) {
      if( rem<sizeof(ulong) ) break;
      ctx->leader.mblks_rem = FD_LOAD( ulong, buf+off );
      off += sizeof(ulong);
      ctx->leader.sob = 0;
    } else {
      off = sz;
      break;
    }
  }

  ctx->leader.buf_sz = fd_ulong_min( sz-off, FD_TXN_MTU );
  memmove( buf, buf+off, ctx->leader.buf_sz );
  if( msg->eob ) ctx->leader.sob = 1;
}

/**********************************************************************/
/* Message handling                                                   */
/**********************************************************************/

/* strmk_stream_start starts the next stream.  It runs on replay's
   snapshot start message: a snapshot starts a stream in the next pool
   file, with the version entry, the manifest and the keys of the
   blocks above the snapshot slot.  Replay keeps the published root at
   that slot until this is done, and says which snapshots start a
   stream. */

static void
strmk_stream_start( fd_strmk_t *                   ctx,
                    fd_stem_context_t *            stem,
                    fd_replay_snap_start_t const * msg ) {
  /* A key the store lost above the snapshot slot would be read at a
     later block, with a later value.  This snapshot gets no stream. */
  ulong lost_slot = fd_ulong_max( ctx->pruned_slot, ctx->dropped_slot );
  if( FD_UNLIKELY( lost_slot>msg->slot ) ) {
    FD_LOG_WARNING(( "no fast boot stream at slot %lu: keys up to slot %lu were lost", msg->slot, lost_slot ));
    return;
  }

  /* the next file: the file server dropped the closed stream in it
     when it saw the last CLOSE */
  uint idx = ctx->next;
  ctx->next = ( idx+1U )%ctx->stream_max;

  fd_bank_t * bank = fd_banks_bank_query( ctx->banks, msg->bank_idx );
  FD_CHECK_CRIT( bank && bank->f.slot==msg->slot, "snapshot bank is not the one replay named" );

  long now = fd_log_wallclock();
  strmk_stream_t * stream = &ctx->stream[ idx ];
  stream->start_slot = msg->slot;
  stream->end_slot   = fd_epoch_slot0( &bank->f.epoch_schedule, bank->f.epoch+1UL )-1UL;
  stream->file_sz    = 0UL;
  fd_blake3_hash( bank->f.lthash.bytes, FD_LTHASH_LEN_BYTES, stream->hash );

  if( FD_UNLIKELY( -1==ftruncate( stream->fd, 0L ) ) ) {
    FD_LOG_ERR(( "ftruncate(fast boot stream) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  if( FD_UNLIKELY( -1==lseek( stream->fd, 0L, SEEK_SET ) ) ) {
    FD_LOG_ERR(( "lseek(fast boot stream) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  ulong zst_err = ZSTD_CCtx_reset( ctx->zstd, ZSTD_reset_session_only );
  if( FD_UNLIKELY( ZSTD_isError( zst_err ) ) ) {
    FD_LOG_ERR(( "ZSTD_CCtx_reset failed: %s", ZSTD_getErrorName( zst_err ) ));
  }

  fd_ssmanifest_writer_init( ctx->manifest_writer, bank, &msg->leader, ctx->accdb, bank->accdb_fork_id, ctx->raw );
  strmk_preamble( ctx, stream );
  strmk_manifest( ctx, stream );
  strmk_status_cache( ctx, stream, bank );
  ctx->cur = idx;

  stream->fork_id = bank->accdb_fork_id;
  /* the snapshot has the keys at or below its slot */
  strmk_key_prune( ctx, stream->start_slot );
  ctx->pruned_slot = fd_ulong_max( ctx->pruned_slot, stream->start_slot );
  strmk_runtime_keys( ctx, stream, bank );
  strmk_catch_up( ctx, stream );

  /* A full pool that freed keys while the stream opened lost them
     for it too. */
  if( FD_UNLIKELY( ctx->pruned_slot>stream->start_slot ) ) {
    FD_LOG_WARNING(( "no fast boot stream at slot %lu: keys up to slot %lu were lost", stream->start_slot, ctx->pruned_slot ));
    ctx->cur  = UINT_MAX;
    ctx->next = idx;
    return;
  }

  FD_LOG_NOTICE(( "fast boot stream at slot %lu opened in %ld millis (%lu bytes)",
                  stream->start_slot, ( fd_log_wallclock()-now )/(1000L*1000L), stream->file_sz ));

  strmk_announce( ctx, stem, idx, FD_STRMK_MSG_OPEN );
}

static void
during_frag( fd_strmk_t * ctx,
             ulong        in_idx,
             ulong        seq,
             ulong        sig,
             ulong        chunk,
             ulong        sz,
             ulong        ctl ) {
  (void)seq; (void)sig; (void)ctl;
  FD_CHECK_CRIT( chunk>=ctx->in_chunk0[ in_idx ] &&
                 chunk<=ctx->in_wmark [ in_idx ] &&
                 sz   <=ctx->in_mtu   [ in_idx ], "input frag is out-of-bounds" );
  fd_memcpy( &ctx->frag, fd_chunk_to_laddr_const( ctx->in_mem[ in_idx ], chunk ), sz );
}

static void
after_frag( fd_strmk_t *        ctx,
            ulong               in_idx,
            ulong               seq,
            ulong               sig,
            ulong               sz,
            ulong               tsorig,
            ulong               tspub,
            fd_stem_context_t * stem ) {
  (void)in_idx; (void)seq; (void)tsorig; (void)tspub;

  switch( sig ) {
  case REPLAY_SIG_STREAM_TXN:
    FD_CHECK_CRIT( sz==sizeof(fd_strmk_txn_msg_t), "bad transaction message" );
    strmk_store_txn( ctx, &ctx->frag.txn );
    break;
  case REPLAY_SIG_STREAM_STOP:
    strmk_stream_close( ctx, stem );
    break;
  case REPLAY_SIG_SNAP_START:
    strmk_stream_close( ctx, stem );
    strmk_stream_start( ctx, stem, &ctx->frag.start );
    strmk_done( ctx, stem );
    break;
  case REPLAY_SIG_STREAM_FEC:
    FD_CHECK_CRIT( sz-offsetof( fd_strmk_fec_msg_t, data )<=sizeof(ctx->frag.fec.data), "bad FEC set message" );
    strmk_leader_fec( ctx, &ctx->frag.fec, sz-offsetof( fd_strmk_fec_msg_t, data ) );
    break;
  }
}

static void
metrics_write( fd_strmk_t * ctx ) {
  FD_MCNT_SET  ( STRMK, KEY_RECEIVED,      ctx->metrics.key_cnt         );
  FD_MCNT_SET  ( STRMK, KEY_STORED,        ctx->metrics.key_stored_cnt  );
  FD_MCNT_SET  ( STRMK, KEY_DROPPED,       ctx->metrics.key_dropped_cnt );
  FD_MCNT_SET  ( STRMK, KEY_SKIPPED,       ctx->metrics.key_skipped_cnt );
  FD_MCNT_SET  ( STRMK, APPENDVEC_WRITTEN, ctx->metrics.appendvec_cnt   );
  FD_MCNT_SET  ( STRMK, ACCOUNT_WRITTEN,   ctx->metrics.account_cnt     );
  FD_MCNT_SET  ( STRMK, ACCOUNT_DISK_READ, ctx->metrics.disk_read_cnt   );
  FD_MCNT_SET  ( STRMK, TOMBSTONE_WRITTEN, ctx->metrics.tombstone_cnt   );
  FD_MGAUGE_SET( STRMK, KEY_COUNT,         strmk_key_pool_used( ctx->key_pool ) );
}

/**********************************************************************/
/* Tile setup                                                         */
/**********************************************************************/

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  (void)topo;
  if( FD_UNLIKELY( out_fds_cnt<5UL+tile->strmk.stream_max ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));
  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  out_fds[ out_cnt++ ] = FD_ACCDB_FD_RO;
  out_fds[ out_cnt++ ] = FD_VOTE_STAKES_FD; /* vote stakes disk spill */
  out_fds[ out_cnt++ ] = FD_TXNCACHE_FD; /* txncache disk spill */
  for( ulong i=0UL; i<tile->strmk.stream_max; i++ ) out_fds[ out_cnt++ ] = FD_STRMK_FD( i );
  return out_cnt;
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  (void)topo;
  populate_sock_filter_policy_fd_strmk_tile(
      out_cnt, out,
      (uint)fd_log_private_logfile_fd(),
      (uint)FD_STRMK_FD( 0 ), (uint)FD_STRMK_FD( tile->strmk.stream_max-1UL ),
      (uint)FD_ACCDB_FD_RO,
      (uint)FD_VOTE_STAKES_FD,
      (uint)FD_TXNCACHE_FD );
  return sock_filter_policy_fd_strmk_tile_instr_cnt;
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  FD_SCRATCH_ALLOC_INIT( l, fd_topo_obj_laddr( topo, tile->tile_obj_id ) );
  fd_strmk_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_strmk_t), sizeof(fd_strmk_t) );
  memset( ctx, 0, sizeof(fd_strmk_t) );
  FD_TEST( fd_rng_secure( &ctx->key_seed, sizeof(ulong) ) );
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  ulong  zst_sz  = ZSTD_estimateCStreamSize( FD_BACKUP_ZSTD_LEVEL );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_strmk_t * ctx    = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_strmk_t), sizeof(fd_strmk_t) );
  void *       _accdb = FD_SCRATCH_ALLOC_APPEND( l, fd_accdb_align(),    fd_accdb_footprint( tile->strmk.max_live_slots, 0 ) );
  void *       _txnc  = FD_SCRATCH_ALLOC_APPEND( l, fd_txncache_align(), fd_txncache_footprint( tile->strmk.max_live_slots ) );
  void *       _arena = FD_SCRATCH_ALLOC_APPEND( l, fd_txncache_writer_arena_align(), fd_txncache_writer_arena_sz( tile->strmk.max_txn_per_slot ) );
  void *       _raw   = FD_SCRATCH_ALLOC_APPEND( l, 4096UL,              FD_SSMANIFEST_BUF_MIN );
  void *       _zst   = FD_SCRATCH_ALLOC_APPEND( l, 64UL,                zst_sz );
  void *       _map   = FD_SCRATCH_ALLOC_APPEND( l, strmk_key_map_align(),  strmk_key_map_footprint( strmk_key_map_chain_cnt_est( STRMK_KEY_MAX ) ) );
  void *       _pool  = FD_SCRATCH_ALLOC_APPEND( l, strmk_key_pool_align(), strmk_key_pool_footprint( STRMK_KEY_MAX ) );
  ulong end = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  FD_CHECK_CRIT( end==(ulong)scratch + scratch_footprint( tile ), "bug when calculating tile memory layout" );

  ctx->cur       = UINT_MAX;
  ctx->next      = 0U;
  ctx->raw       = _raw;

  ctx->zstd = ZSTD_initStaticCStream( _zst, zst_sz );
  FD_TEST( ctx->zstd );
  ulong zst_err = ZSTD_CCtx_setParameter( ctx->zstd, ZSTD_c_compressionLevel, FD_BACKUP_ZSTD_LEVEL );
  if( FD_UNLIKELY( ZSTD_isError( zst_err ) ) ) {
    FD_LOG_ERR(( "ZSTD_CCtx_setParameter failed: %s", ZSTD_getErrorName( zst_err ) ));
  }

  ctx->stream_max = (uint)tile->strmk.stream_max;
  for( uint i=0U; i<ctx->stream_max; i++ ) ctx->stream[ i ].fd = FD_STRMK_FD( i );

  ctx->current_slot = 0UL;
  ctx->pruned_slot  = 0UL;
  ctx->dropped_slot = 0UL;
  ctx->key_map  = strmk_key_map_join( strmk_key_map_new( _map, strmk_key_map_chain_cnt_est( STRMK_KEY_MAX ), ctx->key_seed ) );
  ctx->key_pool = strmk_key_pool_join( strmk_key_pool_new( _pool, STRMK_KEY_MAX ) );
  FD_TEST( ctx->key_map && ctx->key_pool );
  for( ulong i=0UL; i<STRMK_KEY_MAX; i++ ) strmk_key_pool_ele( ctx->key_pool, i )->slot = ULONG_MAX;

  ctx->banks = fd_banks_join( fd_topo_obj_laddr( topo, tile->strmk.banks_obj_id ) );
  FD_TEST( ctx->banks );

  fd_txncache_shmem_t * tc_shmem = fd_txncache_shmem_join( fd_topo_obj_laddr( topo, tile->strmk.txncache_obj_id ) );
  FD_TEST( tc_shmem );
  ctx->txncache = fd_txncache_join( fd_txncache_new( _txnc, tc_shmem, FD_TXNCACHE_FD ) );
  FD_TEST( ctx->txncache );
  ctx->txncache_arena    = _arena;
  ctx->txncache_arena_sz = fd_txncache_writer_arena_sz( tile->strmk.max_txn_per_slot );

  /* Read-only join to accdb.  The epoch fseq tells the accdb tile
     which epoch this tile reads so that compaction does not reclaim
     partitions mid-read. */
  fd_accdb_shmem_t * accdb_shmem = fd_accdb_shmem_join( fd_topo_obj_laddr( topo, tile->strmk.accdb_obj_id ) );
  FD_TEST( accdb_shmem );
  ulong * epoch_fseq = fd_fseq_join( fd_topo_obj_laddr( topo, tile->strmk.accdb_epoch_obj_id ) );
  FD_TEST( epoch_fseq );
  ctx->accdb = fd_accdb_join_readonly( _accdb, accdb_shmem, epoch_fseq, FD_ACCDB_FD_RO );
  FD_TEST( ctx->accdb );

  FD_CHECK_ERR( fd_topo_find_tile_in_link( topo, tile, "replay_strmk", 0UL )!=ULONG_MAX, "missing replay_strmk link" );
  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    if( FD_UNLIKELY( strcmp( link->name, "replay_strmk" ) ) ) FD_LOG_ERR(( "unexpected input link \"%s\"", link->name ));
    FD_TEST( link->dcache );
    ctx->in_mem   [ i ] = fd_wksp_containing( link->dcache );
    FD_TEST( ctx->in_mem[ i ] );
    ctx->in_chunk0[ i ] = fd_dcache_compact_chunk0( ctx->in_mem[ i ], link->dcache );
    ctx->in_wmark [ i ] = fd_dcache_compact_wmark ( ctx->in_mem[ i ], link->dcache, link->mtu );
    ctx->in_mtu   [ i ] = link->mtu;
    FD_CHECK_ERR( link->mtu<=sizeof(ctx->frag), "input link MTU too large" );
  }

  /* The tile gives banks back to replay on strmk_replay and tells the
     file server about stream files on strmk_out. */
  ctx->replay_out_idx = fd_topo_find_tile_out_link( topo, tile, "strmk_replay", 0UL );
  FD_CHECK_ERR( ctx->replay_out_idx!=ULONG_MAX, "missing strmk_replay link" );
  ulong out_idx = fd_topo_find_tile_out_link( topo, tile, "strmk_out", 0UL );
  FD_CHECK_ERR( out_idx!=ULONG_MAX, "missing strmk_out link" );
  fd_topo_link_t const * out_link = &topo->links[ tile->out_link_id[ out_idx ] ];
  FD_CHECK_ERR( out_link->mtu>=sizeof(fd_strmk_msg_t), "strmk_out link MTU too small" );
  ctx->out.out_idx  = out_idx;
  ctx->out.mem      = fd_wksp_containing( out_link->dcache );
  ctx->out.chunk0   = fd_dcache_compact_chunk0( ctx->out.mem, out_link->dcache );
  ctx->out.wmark    = fd_dcache_compact_wmark ( ctx->out.mem, out_link->dcache, out_link->mtu );
  ctx->out.chunk    = ctx->out.chunk0;
  ctx->out.seq_prod = fd_mcache_seq_laddr( out_link->mcache );
}

/* One frag can close a stream, open the next and give the bank
   back. */

#define STEM_BURST (4UL)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_strmk_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_strmk_t)
#define STEM_CALLBACK_DURING_FRAG   during_frag
#define STEM_CALLBACK_AFTER_FRAG    after_frag
#define STEM_CALLBACK_METRICS_WRITE metrics_write

#include "../../disco/stem/fd_stem.c"

#ifndef FD_TILE_TEST
fd_topo_run_tile_t fd_tile_strmk = {
  .name                     = "strmk",
  .populate_allowed_fds     = populate_allowed_fds,
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run
};
#endif
