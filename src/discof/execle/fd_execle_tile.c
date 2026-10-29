#include "fd_execle_err.h"

#include "../../disco/tiles.h"
#include "../../disco/pack/fd_pack.h"
#include "../../disco/pack/fd_pack_cost.h"
#include "../../ballet/blake3/fd_blake3.h"
#include "../../ballet/bmtree/fd_bmtree.h"
#include "../../flamenco/vm/transpile/fd_vm_jit.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../../disco/events/generated/fd_event_gen.h"
#include "../../util/pod/fd_pod_format.h"
#include "../../disco/pack/fd_pack_rebate_sum.h"
#include "../../disco/metrics/generated/fd_metrics_enums.h"
#include "../../discof/fd_startup.h"
#include "../../flamenco/runtime/fd_runtime.h"
#include "../../flamenco/runtime/fd_bank.h"
#include "../../flamenco/progcache/fd_progcache_user.h"
#include "../../flamenco/log_collector/fd_log_collector_base.h"
#include <time.h>
#include <linux/futex.h>
#include "generated/fd_execle_tile_seccomp.h"

#define REBATE_BATCH_IDLE_LOOPS      (128UL)
#define REBATE_BATCH_MAX_MICROBLOCKS (16UL)

FD_STATIC_ASSERT( REBATE_BATCH_MAX_MICROBLOCKS*FD_PACK_REBATE_MAX_ENTRIES<=FD_PACK_REBATE_SUM_CAPACITY,
                  rebate_batch_fits_rebater );

struct fd_execle_out {
  ulong       idx;
  fd_wksp_t * mem;
  ulong       chunk0;
  ulong       wmark;
  ulong       chunk;
};

typedef struct fd_execle_out fd_execle_out_t;

struct fd_execle_tile {
  ulong kind_id;

  fd_startup_gate_t startup_gate[1];

  fd_blake3_t * blake3;
  void * bmtree;

  ulong _bank_idx;
  ulong _bank_seq;
  ulong _pack_idx;
  ulong _txn_idx;
  int _is_bundle;
  fd_acct_addr_t _alt_accts[MAX_TXN_PER_MICROBLOCK][FD_TXN_ALT_ADDR_MAX];

  ulong * busy_fseq;

  fd_wksp_t * pack_in_mem;
  ulong       pack_in_chunk0;
  ulong       pack_in_wmark;

  fd_execle_out_t out_poh[1];
  fd_execle_out_t out_pack[1];

  ulong                rebates_for_bank_seq; /* rebates go to pack keyed by bank, a slot can switch bank (fast leader handover) */
  ulong                rebate_tsorig;
  ulong                rebate_microblock_cnt;
  ulong                rebate_idle_loop_cnt;
  int                  rebate_draining;
  int                  enable_rebates;
  ulong                rebate_seed;
  fd_pack_rebate_sum_t rebater[ 1 ];

  fd_banks_t * banks;
  fd_accdb_t * accdb;

  fd_progcache_t  progcache[1];
  fd_bpf_frames_t * bpf_frames;

  fd_runtime_t runtime[1];

  /* For bundle execution, we need to execute each transaction against
     a separate transaction context and a set of accounts, but the exec
     stack can be reused.  We will also use these same memory regions
     for non-bundle execution. */
  fd_txn_in_t  txn_in[ FD_PACK_MAX_TXN_PER_BUNDLE ];
  fd_txn_out_t txn_out[ FD_PACK_MAX_TXN_PER_BUNDLE ];

  fd_log_collector_t log_collector[ 1 ];

  float ns_per_tick;

  struct {
    /* Ticks spent loading txn accounts */
    ulong txn_load_cum_ticks;

    /* Ticks spent validating txn invariants (e.g. status cache, fee payer) */
    ulong txn_check_cum_ticks;

    /* Ticks spent executing a txn (includes any VM time) */
    ulong txn_exec_cum_ticks;

    /* Ticks spent committing a txn (database writes) */
    ulong txn_commit_cum_ticks;
  } metrics;

};

typedef struct fd_execle_tile fd_execle_tile_t;

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return 128UL;
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof( fd_execle_tile_t ), sizeof( fd_execle_tile_t ) );
  l = FD_LAYOUT_APPEND( l, FD_BLAKE3_ALIGN,             FD_BLAKE3_FOOTPRINT );
  l = FD_LAYOUT_APPEND( l, FD_BMTREE_COMMIT_ALIGN,      FD_BMTREE_COMMIT_FOOTPRINT(0) );
  l = FD_LAYOUT_APPEND( l, fd_txncache_align(),         fd_txncache_footprint( tile->execle.max_live_slots ) );
  l = FD_LAYOUT_APPEND( l, fd_accdb_align(),            fd_accdb_footprint( tile->execle.max_live_slots, 0 ) );
  l = FD_LAYOUT_APPEND( l, FD_PROGCACHE_SCRATCH_ALIGN,  FD_PROGCACHE_SCRATCH_FOOTPRINT );
  l = FD_LAYOUT_APPEND( l, fd_bpf_frames_align(),       fd_bpf_frames_footprint() );
#if FD_VM_JIT_SUPPORTED
  if( tile->execle.jit_arena_sz ) l = FD_LAYOUT_APPEND( l, fd_vm_jit_align(), fd_vm_jit_footprint() );
#endif
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static inline void
metrics_write( fd_execle_tile_t * ctx ) {
  fd_accdb_flush_metrics( ctx->accdb );

  FD_MCNT_SET( EXECLE, INSTRUCTION_EXECUTED,   ctx->runtime->metrics.instr_cum );
  FD_MCNT_SET( EXECLE, CPI_EXECUTED,           ctx->runtime->metrics.cpi_cum   );
  FD_MCNT_SET( EXECLE, TRANSPILED_EXECUTED,    ctx->runtime->metrics.transpiled_exec_cnt );
  FD_MCNT_SET( EXECLE, TRANSPILED_BAILED,      ctx->runtime->metrics.transpiled_bail_cnt );
  FD_MCNT_SET( EXECLE, ACCOUNT_LTHASH_SKIPPED, ctx->runtime->metrics.lthash_unchanged_cnt );
  FD_MCNT_SET( EXECLE, BANK_SWITCHED,          ctx->runtime->metrics.bank_switch_cnt );

  FD_MCNT_SET( EXECLE, CU_CONSUMED, ctx->runtime->metrics.cu_cum );

  FD_MCNT_SET( EXECLE, TXN_REGIME_DURATION_NANOS_LOAD,    ctx->metrics.txn_check_cum_ticks+ctx->metrics.txn_load_cum_ticks );
  FD_MCNT_SET( EXECLE, TXN_REGIME_DURATION_NANOS_EXECUTE, ctx->metrics.txn_exec_cum_ticks   );
  FD_MCNT_SET( EXECLE, TXN_REGIME_DURATION_NANOS_COMMIT,  ctx->metrics.txn_commit_cum_ticks );

  fd_runtime_t const * runtime = ctx->runtime;
  ulong cpi_ticks  = runtime->metrics.cpi_setup_cum_ticks + runtime->metrics.cpi_commit_cum_ticks;
  ulong exec_ticks = fd_ulong_sat_sub( runtime->metrics.vm_exec_cum_ticks, cpi_ticks );
  FD_MCNT_SET( EXECLE, VM_REGIME_DURATION_NANOS_SETUP,       runtime->metrics.vm_setup_cum_ticks   );
  FD_MCNT_SET( EXECLE, VM_REGIME_DURATION_NANOS_COMMIT,      runtime->metrics.vm_commit_cum_ticks  );
  FD_MCNT_SET( EXECLE, VM_REGIME_DURATION_NANOS_SETUP_CPI,   runtime->metrics.cpi_setup_cum_ticks  );
  FD_MCNT_SET( EXECLE, VM_REGIME_DURATION_NANOS_COMMIT_CPI,  runtime->metrics.cpi_commit_cum_ticks );
  FD_MCNT_SET( EXECLE, VM_REGIME_DURATION_NANOS_INTERPRETER, exec_ticks                            );

  FD_PROGCACHE_METRICS_WRITE( EXECLE, ctx->progcache->metrics );

  fd_txncache_join_metrics_t const * txncache = fd_txncache_join_metrics( ctx->runtime->status_cache );
  FD_MCNT_SET  ( EXECLE, TXNCACHE_QUERY_MISS,             txncache->query_miss_cnt  );
  FD_MCNT_SET  ( EXECLE, TXNCACHE_INSERT_MISS,            txncache->insert_miss_cnt );
  FD_MCNT_SET  ( EXECLE, TXNCACHE_OPERATION_STALLED,      txncache->stalled_cnt     );
  FD_MHIST_COPY( EXECLE, TXNCACHE_QUERY_DURATION_NANOS,   txncache->query_ticks     );
  FD_MHIST_COPY( EXECLE, TXNCACHE_INSERT_DURATION_NANOS,  txncache->insert_ticks    );

  FD_ACCDB_METRICS_WRITE( EXECLE, fd_accdb_metrics( ctx->accdb ) );
}

static inline int
prevent_park( fd_execle_tile_t * ctx ) {
  /* A deferred rebate batch counts loops, not time, never park on it */
  return ctx->enable_rebates && !!ctx->rebate_microblock_cnt;
}

static inline void
after_credit( fd_execle_tile_t *  ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in,
              int *               charge_busy ) {
  fd_startup_gate_idle( ctx->startup_gate, stem->caught_up );

  if( FD_UNLIKELY( !ctx->enable_rebates || !ctx->rebate_microblock_cnt ) ) return;

  if( FD_LIKELY( !ctx->rebate_draining ) ) {
    if( FD_LIKELY( ctx->rebate_microblock_cnt<REBATE_BATCH_MAX_MICROBLOCKS &&
                   ctx->rebate_idle_loop_cnt<REBATE_BATCH_IDLE_LOOPS &&
                   !ctx->rebater->ib_result ) ) {
      ctx->rebate_idle_loop_cnt++;
      return;
    }
    ctx->rebate_draining = 1;
  }

  ulong written_sz = fd_pack_rebate_sum_report( ctx->rebater, fd_chunk_to_laddr( ctx->out_pack->mem, ctx->out_pack->chunk ) );
  if( FD_UNLIKELY( written_sz ) ) {
    ulong tspub = (ulong)fd_frag_meta_ts_comp( fd_tickcount() );
    fd_stem_publish( stem, ctx->out_pack->idx, ctx->rebates_for_bank_seq, ctx->out_pack->chunk, written_sz, 0UL, ctx->rebate_tsorig, tspub );
    ctx->out_pack->chunk = fd_dcache_compact_next( ctx->out_pack->chunk, written_sz, ctx->out_pack->chunk0, ctx->out_pack->wmark );
    *opt_poll_in = 0;
    *charge_busy = 1;
  } else {
    ctx->rebate_microblock_cnt = 0UL;
    ctx->rebate_idle_loop_cnt  = 0UL;
    ctx->rebate_draining       = 0;
  }
}

static int
before_frag( fd_execle_tile_t * ctx,
             ulong              in_idx,
             ulong              seq,
             ulong              sig ) {
  (void)in_idx; (void)seq;

  /* Pack also outputs "leader slot done" which we can ignore. */
  if( FD_UNLIKELY( fd_disco_poh_sig_pkt_type( sig )!=POH_PKT_TYPE_MICROBLOCK ) ) return 1;

  ulong target_execle_kind_id = fd_disco_poh_sig_execle_tile( sig );
  if( FD_UNLIKELY( target_execle_kind_id!=ctx->kind_id ) ) return 1;

  return 0;
}

static inline void
during_frag( fd_execle_tile_t * ctx,
             ulong              in_idx,
             ulong              seq,
             ulong              sig,
             ulong              chunk,
             ulong              sz,
             ulong              ctl ) {
  (void)in_idx; (void)seq; (void)sig; (void)ctl;

  uchar * src = (uchar *)fd_chunk_to_laddr( ctx->pack_in_mem, chunk );
  uchar * dst = (uchar *)fd_chunk_to_laddr( ctx->out_poh->mem, ctx->out_poh->chunk );

  if( FD_UNLIKELY( chunk<ctx->pack_in_chunk0 || chunk>ctx->pack_in_wmark || sz>USHORT_MAX ) )
    FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->pack_in_chunk0, ctx->pack_in_wmark ));

  /* Pack sends fd_txn_e_t (with ALT accounts), but PoH expects fd_txn_p_t.
     We copy the fd_txn_p_t portion to the PoH output buffer, and copy the
     ALT accounts to the tile context for rebates. */
  ulong txn_cnt = (sz-sizeof(fd_microblock_execle_trailer_t))/sizeof(fd_txn_e_t);
  fd_txn_e_t const * src_txn_e = (fd_txn_e_t const *)src;
  fd_txn_p_t       * dst_txn_p = (fd_txn_p_t       *)dst;
  for( ulong i=0UL; i<txn_cnt; i++ ) {
    fd_txn_p_t const * s = src_txn_e[i].txnp;
    fd_txn_p_t *       d = dst_txn_p + i;
    fd_txn_t const *   t = TXN( s );
    ulong payload_sz = fd_ulong_min( s->payload_sz, FD_TPU_MTU );
    ulong txn_sz     = fd_ulong_min( fd_txn_footprint( t->instr_cnt, t->addr_table_lookup_cnt ), FD_TXN_MAX_SZ );
    fd_memcpy( d->payload,     s->payload,     payload_sz );
    fd_memcpy( &d->payload_sz, &s->payload_sz, offsetof(fd_txn_p_t, _)-offsetof(fd_txn_p_t, payload_sz) );
    fd_memcpy( d->_,           s->_,           txn_sz );
    ulong alt_cnt = fd_ulong_min( fd_ulong_min( (ulong)t->addr_table_adtl_cnt, FD_TXN_ALT_ADDR_MAX ), (FD_TPU_MTU-payload_sz)/sizeof(fd_acct_addr_t) );
    fd_memcpy( ctx->_alt_accts[i], s->payload+payload_sz, alt_cnt * sizeof(fd_acct_addr_t) );
  }

  fd_microblock_execle_trailer_t * trailer = (fd_microblock_execle_trailer_t *)( src+sz-sizeof(fd_microblock_execle_trailer_t) );
  ctx->_bank_idx  = trailer->bank_idx;
  ctx->_bank_seq  = trailer->bank_seq;
  ctx->_pack_idx  = trailer->pack_idx;
  ctx->_txn_idx   = trailer->pack_txn_idx;
  ctx->_is_bundle = trailer->is_bundle;
}

static void
hash_transactions( void *       mem,
                   fd_txn_p_t * txns,
                   ulong        txn_cnt,
                   uchar *      mixin ) {
  fd_bmtree_commit_t * bmtree = fd_bmtree_commit_init( mem, 32UL, 1UL, 0UL );
  for( ulong i=0UL; i<txn_cnt; i++ ) {
    fd_txn_p_t * _txn = txns + i;
    if( FD_UNLIKELY( !(_txn->flags & FD_TXN_P_FLAGS_EXECUTE_SUCCESS) ) ) continue;

    fd_txn_t * txn = TXN(_txn);
    for( ulong j=0; j<txn->signature_cnt; j++ ) {
      fd_bmtree_node_t node[1];
      fd_bmtree_hash_leaf( node, _txn->payload+txn->signature_off+64UL*j, 64UL, 1UL );
      fd_bmtree_commit_append( bmtree, node, 1UL );
    }
  }
  if( FD_LIKELY( fd_bmtree_commit_leaf_cnt( bmtree ) ) ) {
    uchar * root = fd_bmtree_commit_fini( bmtree );
    fd_memcpy( mixin, root, 32UL );
  } else {
    fd_memset( mixin, 0, 32UL );
    /* If FD_HAS_MSAN, poison so we can detect if this is ever accessed upstream, even though it should never be.  In production, this is a no-op. */
    fd_msan_poison( mixin, 32UL );
  }
}

static inline void
handle_microblock( fd_execle_tile_t *  ctx,
                   ulong               seq,
                   ulong               sig,
                   ulong               sz,
                   ulong               begin_tspub,
                   fd_stem_context_t * stem ) {
  uchar * dst = (uchar *)fd_chunk_to_laddr( ctx->out_poh->mem, ctx->out_poh->chunk );

  ulong slot = fd_disco_poh_sig_slot( sig );
  ulong txn_cnt = (sz-sizeof(fd_microblock_execle_trailer_t))/sizeof(fd_txn_e_t);

  fd_bank_t * bank = fd_banks_bank_query( ctx->banks, ctx->_bank_idx );
  FD_TEST( bank );
  ulong bank_slot = bank->f.slot;
  FD_TEST( bank_slot==slot );

  fd_microblock_trailer_t * trailer = (fd_microblock_trailer_t *)( dst + txn_cnt*sizeof(fd_txn_p_t) );
  trailer->txn_ns_dt        = (fd_txn_ns_dt_t){0};
  trailer->bank_seq         = bank->bank_seq;
  trailer->exec_end_ticks   = LONG_MAX;

  /* exec_start_ticks is the first transaction's load_start_ticks (an
     empty microblock reads the clock itself); microblock_start_ticks
     stays pack's publish time, decompressed against it. */
  long exec_start_ticks       = txn_cnt ? 0L : fd_tickcount();
  long microblock_start_ticks = txn_cnt ? 0L : fd_frag_meta_ts_decomp( begin_tspub, exec_start_ticks );
  long last_ticks             = exec_start_ticks;

  for( ulong i=0UL; i<txn_cnt; i++ ) {
    fd_txn_p_t *   txn     = (fd_txn_p_t *)( dst + (i*sizeof(fd_txn_p_t)) );
    fd_txn_in_t *  txn_in  = &ctx->txn_in[ 0 ];
    fd_txn_out_t * txn_out = &ctx->txn_out[ 0 ];

    uint const requested_exec_plus_acct_data_cus = txn->pack_cu.requested_exec_plus_acct_data_cus;
    uint const non_execution_cus                 = txn->pack_cu.non_execution_cus;

    /* Assume failure, set below if success.  If it doesn't land in the
       block, rebate the non-execution CUs too. */
    txn->execle_cu.actual_consumed_cus = 0U;
    txn->execle_cu.rebated_cus = requested_exec_plus_acct_data_cus + non_execution_cus;
    txn->flags &= ~FD_TXN_P_FLAGS_SANITIZE_SUCCESS;
    txn->flags &= ~FD_TXN_P_FLAGS_EXECUTE_SUCCESS;

    txn_in->bundle.is_bundle = 0;
    txn_in->txn              = txn;
    txn_in->index_in_slot    = ctx->_txn_idx + i;

    fd_runtime_prepare_and_execute_txn( ctx->runtime, bank, txn_in, txn_out );

    if( FD_UNLIKELY( !i ) ) {
      exec_start_ticks       = txn_out->details.load_start_ticks;
      microblock_start_ticks = fd_frag_meta_ts_decomp( begin_tspub, exec_start_ticks );
      last_ticks             = exec_start_ticks;
    }

    /* Stash the result in the flags value so that pack can inspect it. */
    txn->flags = (txn->flags & 0x00FFFFFFU) | ((uint)(-txn_out->err.txn_err)<<24);

    /* Drop no-op transactions, we don't want to include these as they
       charge no fees. */
    if( FD_UNLIKELY( txn_out->err.is_noop ) ) {
      txn_out->err.is_committable = 0;
    }

    fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED_BY_VERSION )+fd_execle_version_from_txn( TXN( txn ) ) ]++;

    if( FD_UNLIKELY( !txn_out->err.is_committable ) ) {
      FD_TEST( !txn_out->err.is_fees_only );
      fd_runtime_cancel_txn( ctx->runtime, bank, txn_in, txn_out );
      /* Use pre-resolved ALT accounts for rebates even for unlanded transactions */
      fd_acct_addr_t const * writable_alt = ctx->_alt_accts[i];
      if( FD_LIKELY( ctx->enable_rebates ) ) fd_pack_rebate_sum_add_txn( ctx->rebater, txn, &writable_alt, 1UL );
      fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED_BY_LANDING )+FD_METRICS_ENUM_TXN_LANDING_RESULT_V_DROPPED_IDX ]++;
      fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED )+(ulong)fd_execle_err_from_runtime_err( txn_out->err.txn_err ) ]++;
      last_ticks = fd_tickcount();
      continue;
    }

    /* Check for FeesOnly transactions where actual CUs exceed
       requested.  This can happen for durable nonce transactions
       with oversized nonce accounts.  Skip the commit to prevent
       underflow in the rebate computation.  The transaction keeps its
       default full rebate set at the top of the loop. */
    if( FD_UNLIKELY( txn_out->err.is_fees_only ) ) {
      uint fee_only_actual_exec_cus = (uint)(txn_out->details.compute_budget.compute_unit_limit - txn_out->details.compute_budget.compute_meter);
      uint fee_only_actual_data_cus = (uint)(txn_out->details.txn_cost.transaction.loaded_accounts_data_size_cost);
      if( FD_UNLIKELY( fee_only_actual_exec_cus + fee_only_actual_data_cus > requested_exec_plus_acct_data_cus ) ) {
        FD_LOG_WARNING(( "FeesOnly txn actual CUs (%u+%u) exceed requested (%u), dropping",
                         fee_only_actual_exec_cus, fee_only_actual_data_cus, requested_exec_plus_acct_data_cus ));
        txn_out->err.is_committable = 0;
        fd_runtime_cancel_txn( ctx->runtime, bank, txn_in, txn_out );
        /* txn->execle_cu already initialized to full rebate at top of loop */
        fd_acct_addr_t const * writable_alt = ctx->_alt_accts[i];
        if( FD_LIKELY( ctx->enable_rebates ) ) fd_pack_rebate_sum_add_txn( ctx->rebater, txn, &writable_alt, 1UL );
        fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED_BY_LANDING )+FD_METRICS_ENUM_TXN_LANDING_RESULT_V_DROPPED_IDX ]++;
        fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED )+(ulong)fd_execle_err_from_runtime_err( txn_out->err.txn_err ) ]++;
        /* FD_TXN_P_FLAGS_EXECUTE_SUCCESS = 0 ensures txn won't be
           mixed-in by POH */
        last_ticks = fd_tickcount();
        continue;
      }
    }

    if( FD_UNLIKELY( txn_out->err.is_fees_only ) ) fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED_BY_LANDING )+FD_METRICS_ENUM_TXN_LANDING_RESULT_V_FEES_ONLY_IDX ]++;
    else if( FD_UNLIKELY( txn_out->err.txn_err ) ) fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED_BY_LANDING )+FD_METRICS_ENUM_TXN_LANDING_RESULT_V_FAILED_IDX ]++;
    else                                           fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED_BY_LANDING )+FD_METRICS_ENUM_TXN_LANDING_RESULT_V_SUCCESS_IDX ]++;

    /* TXN_P_FLAGS_EXECUTE_SUCCESS means that it should be included in
       the block.  It's a bit of a misnomer now that there are fee-only
       transactions. */
    txn->flags |= FD_TXN_P_FLAGS_EXECUTE_SUCCESS | FD_TXN_P_FLAGS_SANITIZE_SUCCESS;
    fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED )+(ulong)fd_execle_err_from_runtime_err( txn_out->err.txn_err ) ]++;

    /* Commit must succeed so no failure path.  Once commit is called,
       the transactions MUST be mixed into the PoH otherwise we will
       fork and diverge, so the link from here til PoH mixin must be
       completely reliable with nothing dropped.

       fd_runtime_commit_txn checks if the transaction fits into the
       block with the cost tracker.  If it doesn't fit, flags is set to
       zero.  A key invariant of the leader pipeline is that pack
       ensures all transactions must fit already, so it is a fatal error
       if that happens.  We cannot reject the transaction here as there
       would be no way to undo the partially applied changes to the bank
       in finalize anyway. */
    fd_runtime_commit_txn( ctx->runtime, bank, txn_in, txn_out );

    long const txn_end_ticks = fd_tickcount();
    last_ticks = txn_end_ticks;

    ulong const load_ticks_dt   = fd_ulong_if( txn_out->details.check_start_ticks==LONG_MAX  || txn_out->details.load_start_ticks==LONG_MAX,   0UL, (ulong)( txn_out->details.check_start_ticks  - txn_out->details.load_start_ticks   ) );
    ulong const check_ticks_dt  = fd_ulong_if( txn_out->details.exec_start_ticks==LONG_MAX   || txn_out->details.check_start_ticks==LONG_MAX,  0UL, (ulong)( txn_out->details.exec_start_ticks   - txn_out->details.check_start_ticks  ) );
    ulong const exec_ticks_dt   = fd_ulong_if( txn_out->details.commit_start_ticks==LONG_MAX || txn_out->details.exec_start_ticks==LONG_MAX,   0UL, (ulong)( txn_out->details.commit_start_ticks - txn_out->details.exec_start_ticks   ) );
    ulong const commit_ticks_dt = fd_ulong_if( txn_end_ticks==LONG_MAX                       || txn_out->details.commit_start_ticks==LONG_MAX, 0UL, (ulong)( txn_end_ticks                       - txn_out->details.commit_start_ticks ) );

    ctx->metrics.txn_load_cum_ticks   += load_ticks_dt;
    ctx->metrics.txn_check_cum_ticks  += check_ticks_dt;
    ctx->metrics.txn_exec_cum_ticks   += exec_ticks_dt;
    ctx->metrics.txn_commit_cum_ticks += commit_ticks_dt;

    trailer->txn_ns_dt.load_start   = fd_float_if( txn_out->details.load_start_ticks==LONG_MAX,   0.,                              (float)fd_long_max( 0L, txn_out->details.load_start_ticks   - microblock_start_ticks ) * ctx->ns_per_tick );
    trailer->txn_ns_dt.check_start  = fd_float_if( txn_out->details.check_start_ticks==LONG_MAX,  trailer->txn_ns_dt.load_start,   (float)fd_long_max( 0L, txn_out->details.check_start_ticks  - microblock_start_ticks ) * ctx->ns_per_tick );
    trailer->txn_ns_dt.exec_start   = fd_float_if( txn_out->details.exec_start_ticks==LONG_MAX,   trailer->txn_ns_dt.check_start,  (float)fd_long_max( 0L, txn_out->details.exec_start_ticks   - microblock_start_ticks ) * ctx->ns_per_tick );
    trailer->txn_ns_dt.commit_start = fd_float_if( txn_out->details.commit_start_ticks==LONG_MAX, trailer->txn_ns_dt.exec_start,   (float)fd_long_max( 0L, txn_out->details.commit_start_ticks - microblock_start_ticks ) * ctx->ns_per_tick );
    trailer->txn_ns_dt.commit_end   = fd_float_if( txn_end_ticks==LONG_MAX,                       trailer->txn_ns_dt.commit_start, (float)fd_long_max( 0L, txn_end_ticks                       - microblock_start_ticks ) * ctx->ns_per_tick );
    trailer->exec_end_ticks         = txn_end_ticks;

    if( FD_UNLIKELY( !txn_out->err.is_committable ) ) {
      /* If the transaction failed to fit into the block, we need to
         updated the transaction flag with the error code. */
      txn->flags = (txn->flags & 0x00FFFFFFU) | ((uint)(-txn_out->err.txn_err)<<24);
      fd_cost_tracker_t * cost_tracker = fd_cost_tracker_store_peek( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id );
      uchar * signature = (uchar *)txn_in->txn->payload + TXN( txn_in->txn )->signature_off;
      int err = fd_cost_tracker_try_add_cost( cost_tracker, txn_out );
      FD_LOG_HEXDUMP_WARNING(( "txn", txn->payload, txn->payload_sz ));
      FD_BASE58_ENCODE_64_BYTES( signature, signature_b58 );
      FD_LOG_CRIT(( "transaction %s failed to fit into block despite pack guaranteeing it would "
                    "(res=%d) [block_cost=%lu, allocated_accounts_data_size=%lu, "
                    "block_cost_limit=%lu, account_cost_limit=%lu]",
                    signature_b58, err, cost_tracker->block_cost,
                    cost_tracker->allocated_accounts_data_size,
                    cost_tracker->block_cost_limit,
                    cost_tracker->account_cost_limit ));
    }

    uint actual_execution_cus = (uint)(txn_out->details.compute_budget.compute_unit_limit - txn_out->details.compute_budget.compute_meter);
    uint actual_acct_data_cus = (uint)(txn_out->details.txn_cost.transaction.loaded_accounts_data_size_cost);

    /* The VM will stop executing and fail an instruction immediately if
       it exceeds its requested CUs.  A transaction which requests less
       account data than it actually consumes will fail in the account
       loading stage. */
    if( FD_UNLIKELY( actual_execution_cus + actual_acct_data_cus > requested_exec_plus_acct_data_cus ) ) {
      uchar * _signature = (uchar *)txn->payload + TXN( txn )->signature_off;
      FD_BASE58_ENCODE_64_BYTES( _signature, _signature_b58 );
      fd_cost_tracker_t const * _ct = fd_cost_tracker_store_peek( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id );
      FD_LOG_HEXDUMP_WARNING(( "txn", txn->payload, txn->payload_sz ));
      FD_LOG_ERR(( "transaction %s actual CUs (%u+%u) exceeded requested (%u) despite pack guaranteeing it would fit "
                   "[is_fees_only=%i, block_cost=%lu, block_cost_limit=%lu, account_cost_limit=%lu]",
                   _signature_b58, actual_execution_cus, actual_acct_data_cus, requested_exec_plus_acct_data_cus,
                   txn_out->err.is_fees_only, _ct->block_cost, _ct->block_cost_limit, _ct->account_cost_limit ));
    }

    txn->execle_cu.rebated_cus         = requested_exec_plus_acct_data_cus - (actual_execution_cus + actual_acct_data_cus);
    txn->execle_cu.actual_consumed_cus = non_execution_cus + actual_execution_cus + actual_acct_data_cus;

    /* Use ALT accounts copied in during_frag for rebates.
       These were resolved by resolv_tile and are needed because the LUT
       may be deactivated by the time we get here. */
    fd_acct_addr_t const * writable_alt = ctx->_alt_accts[i];
    if( FD_LIKELY( ctx->enable_rebates ) ) fd_pack_rebate_sum_add_txn( ctx->rebater, txn, &writable_alt, 1UL );
  }

  /* Indicate to pack tile we are done processing the transactions so
     it can pack new microblocks using these accounts. */
  fd_fseq_update( ctx->busy_fseq, seq );

  /* Now produce the merkle hash of the transactions for inclusion
     (mixin) to the PoH hash.  This is done on the execle tile because
     it shards / scales horizontally here, while PoH does not. */
  hash_transactions( ctx->bmtree, (fd_txn_p_t*)dst, txn_cnt, trailer->hash );
  trailer->pack_txn_idx     = ctx->_txn_idx;
  trailer->tips             = ctx->txn_out[ 0 ].details.tips;
  trailer->exec_start_ticks = exec_start_ticks;

  /* When sending MAX_TXN_PER_MICROBLOCK transactions as fd_txn_p_t to PoH,
     there's always extra bytes at the end to stash the trailer. */
  FD_STATIC_ASSERT( MAX_MICROBLOCK_SZ-(MAX_TXN_PER_MICROBLOCK*sizeof(fd_txn_p_t))>=sizeof(fd_microblock_trailer_t), poh_shred_mtu );
  FD_STATIC_ASSERT( MAX_MICROBLOCK_SZ-(MAX_TXN_PER_MICROBLOCK*sizeof(fd_txn_p_t))>=sizeof(fd_microblock_execle_trailer_t), poh_shred_mtu );

  ulong execle_sig = fd_disco_execle_sig( slot, ctx->_pack_idx );

  /* We always need to publish, even if there are no successfully executed
     transactions so the PoH tile can keep an accurate count of microblocks
     it has seen.  PoH ignores tspub and the GUI takes it as the end of
     execution, which every path through the loop leaves in last_ticks. */
  ulong new_sz = txn_cnt*sizeof(fd_txn_p_t) + sizeof(fd_microblock_trailer_t);
  fd_stem_publish( stem, ctx->out_poh->idx, execle_sig, ctx->out_poh->chunk, new_sz, 0UL, (ulong)fd_frag_meta_ts_comp( microblock_start_ticks ), (ulong)fd_frag_meta_ts_comp( last_ticks ) );
  ctx->out_poh->chunk = fd_dcache_compact_next( ctx->out_poh->chunk, new_sz, ctx->out_poh->chunk0, ctx->out_poh->wmark );
}

static inline void
handle_bundle( fd_execle_tile_t *  ctx,
               ulong               seq,
               ulong               sig,
               ulong               sz,
               ulong               begin_tspub,
               fd_stem_context_t * stem ) {
  long const bundle_start_ticks     = fd_tickcount();
  long const microblock_start_ticks = fd_frag_meta_ts_decomp( begin_tspub, bundle_start_ticks );

  fd_txn_p_t * txns = (fd_txn_p_t *)fd_chunk_to_laddr( ctx->out_poh->mem, ctx->out_poh->chunk );

  ulong slot = fd_disco_poh_sig_slot( sig );
  ulong txn_cnt = (sz-sizeof(fd_microblock_execle_trailer_t))/sizeof(fd_txn_e_t);

  fd_bank_t * bank = fd_banks_bank_query( ctx->banks, ctx->_bank_idx );
  FD_TEST( bank );
  ulong bank_slot = bank->f.slot;
  FD_TEST( bank_slot==slot );

  fd_acct_addr_t const * writable_alt [ MAX_TXN_PER_MICROBLOCK ];
  ulong                  tips         [ MAX_TXN_PER_MICROBLOCK ] = { 0U };
  long                   txn_end_ticks[ MAX_TXN_PER_MICROBLOCK ];
  for( ulong i=0UL; i<MAX_TXN_PER_MICROBLOCK; i++ ) txn_end_ticks[ i ] = LONG_MAX;

  /* Pre-populate ALT accounts for all transactions for rebates.
     These were copied in during_frag from the source fd_txn_e_t,
     resolved by fd_resolv_tile. */
  for( ulong i=0UL; i<txn_cnt; i++ ) {
    writable_alt[i]                   = ctx->_alt_accts[i];
    ctx->txn_in[ i ].txn              = &txns[ i ];
    ctx->txn_in[ i ].bundle.is_bundle = 1;
    ctx->txn_in[ i ].index_in_slot    = ctx->_txn_idx + i;
    ctx->txn_out[ i ].err.txn_err     = FD_RUNTIME_EXECUTE_SUCCESS;
  }

  /* Acquire all accdb resources in order to execute the bundle. */
  int const setup_bundle = fd_runtime_prepare_bundle_accounts( ctx->runtime, bank, ctx->txn_in, ctx->txn_out, txn_cnt )==FD_RUNTIME_EXECUTE_SUCCESS;
  ulong failed_idx = ULONG_MAX;
  if( FD_UNLIKELY( !setup_bundle ) ) {
    for( ulong i=0UL; i<txn_cnt; i++ ) {
      if( ctx->txn_out[ i ].err.txn_err==FD_RUNTIME_EXECUTE_SUCCESS ) continue;
      failed_idx = i;
      break;
    }
    FD_TEST( failed_idx!=ULONG_MAX );
  }

  /* Every transaction in the bundle should be executed in order against
     different transaction contexts. */
  for( ulong i=0UL; i<txn_cnt; i++ ) {

    fd_txn_p_t *   txn     = &txns[ i ];
    fd_txn_in_t *  txn_in  = &ctx->txn_in[ i ];
    fd_txn_out_t * txn_out = &ctx->txn_out[ i ];

    txn->flags &= ~(FD_TXN_P_FLAGS_SANITIZE_SUCCESS | FD_TXN_P_FLAGS_EXECUTE_SUCCESS);

    if( failed_idx!=ULONG_MAX ) continue;

    fd_runtime_prepare_and_execute_txn( ctx->runtime, bank, txn_in, txn_out );

    txn->flags = (txn->flags & 0x00FFFFFFU) | ((uint)(-txn_out->err.txn_err)<<24);
    if( FD_UNLIKELY( !txn_out->err.is_committable || txn_out->err.txn_err!=FD_RUNTIME_EXECUTE_SUCCESS ) ) failed_idx = i;
  }

  /* If all of the transactions in the bundle executed successfully, we
     can commit the transactions in order.  At this point, we can also
     accumulate unused CUs to the rebate.  Otherwise, if any transaction
     fails, we need to exclude all the bundle transactions and rebate
     all of the CUs. */
  if( FD_LIKELY( failed_idx==ULONG_MAX ) ) {
    for( ulong i=0UL; i<txn_cnt; i++ ) {

      fd_txn_in_t *  txn_in    = &ctx->txn_in[ i ];
      fd_txn_out_t * txn_out   = &ctx->txn_out[ i ];
      uchar *        signature = (uchar *)txn_in->txn->payload + TXN( txn_in->txn )->signature_off;

      fd_runtime_commit_txn( ctx->runtime, bank, txn_in, txn_out );

      txn_end_ticks[ i ] = fd_tickcount();

      if( FD_UNLIKELY( !txn_out->err.is_committable ) ) {
        txns[ i ].flags = (txns[ i ].flags & 0x00FFFFFFU) | ((uint)(-txn_out->err.txn_err)<<24);
        fd_cost_tracker_t * cost_tracker = fd_cost_tracker_store_peek( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id );
        int err = fd_cost_tracker_try_add_cost( cost_tracker, txn_out );
        FD_LOG_HEXDUMP_WARNING(( "txn", txns[ i ].payload, txns[ i ].payload_sz ));
        FD_BASE58_ENCODE_64_BYTES( signature, signature_b58 );
        FD_LOG_CRIT(( "transaction %s failed to fit into block despite pack guaranteeing it would "
                      "(res=%d) [block_cost=%lu, allocated_accounts_data_size=%lu, "
                      "block_cost_limit=%lu, account_cost_limit=%lu]",
                      signature_b58, err, cost_tracker->block_cost,
                      cost_tracker->allocated_accounts_data_size,
                      cost_tracker->block_cost_limit, cost_tracker->account_cost_limit ));
      }

      uint actual_execution_cus              = (uint)(txn_out->details.compute_budget.compute_unit_limit - txn_out->details.compute_budget.compute_meter);
      uint actual_acct_data_cus              = (uint)(txn_out->details.txn_cost.transaction.loaded_accounts_data_size_cost);
      uint non_execution_cus                 = txns[ i ].pack_cu.non_execution_cus;
      uint requested_exec_plus_acct_data_cus = txns[ i ].pack_cu.requested_exec_plus_acct_data_cus;

      if( FD_UNLIKELY( actual_execution_cus + actual_acct_data_cus > requested_exec_plus_acct_data_cus ) ) {
        FD_BASE58_ENCODE_64_BYTES( signature, signature_b58 );
        fd_cost_tracker_t const * _ct = fd_cost_tracker_store_peek( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id );
        FD_LOG_HEXDUMP_WARNING(( "txn", txns[ i ].payload, txns[ i ].payload_sz ));
        FD_LOG_ERR(( "transaction %s actual CUs (%u+%u) exceeded requested (%u) despite pack guaranteeing it would "
                     "fit [block_cost=%lu, block_cost_limit=%lu, account_cost_limit=%lu]",
                     signature_b58, actual_execution_cus, actual_acct_data_cus, requested_exec_plus_acct_data_cus,
                     _ct->block_cost, _ct->block_cost_limit, _ct->account_cost_limit ));
      }
      txns[ i ].execle_cu.rebated_cus         = requested_exec_plus_acct_data_cus - (actual_execution_cus + actual_acct_data_cus);
      txns[ i ].execle_cu.actual_consumed_cus = non_execution_cus + actual_execution_cus + actual_acct_data_cus;

      txns[ i ].flags                        |= FD_TXN_P_FLAGS_EXECUTE_SUCCESS | FD_TXN_P_FLAGS_SANITIZE_SUCCESS;
      tips[ i ]                               = txn_out->details.tips;

      fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED_BY_LANDING )+FD_METRICS_ENUM_TXN_LANDING_RESULT_V_SUCCESS_IDX ]++;
      fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED )+FD_METRICS_ENUM_TXN_RESULT_V_SUCCESS_IDX ]++;
      fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED_BY_VERSION )+fd_execle_version_from_txn( TXN( &txns[ i ] ) ) ]++;
    }
  } else {
    /* A failed bundle is dropped in its entirety: every transaction is
       marked non-committable and none of them land in the block. We
       intentionally do NOT emit runtime_txn events here */
    for( ulong i=0UL; i<txn_cnt; i++ ) {

      ctx->txn_out[ i ].err.is_committable = 0;

      if( !setup_bundle || i>failed_idx ) {
        ctx->txn_out[ i ].details.load_start_ticks   = LONG_MAX;
        ctx->txn_out[ i ].details.check_start_ticks  = LONG_MAX;
        ctx->txn_out[ i ].details.exec_start_ticks   = LONG_MAX;
        ctx->txn_out[ i ].details.commit_start_ticks = LONG_MAX;
      }

      uint requested_exec_plus_acct_data_cus  = txns[ i ].pack_cu.requested_exec_plus_acct_data_cus;
      uint non_execution_cus                  = txns[ i ].pack_cu.non_execution_cus;
      txns[ i ].execle_cu.actual_consumed_cus = 0U;
      txns[ i ].execle_cu.rebated_cus         = requested_exec_plus_acct_data_cus + non_execution_cus;
      tips[ i ]                               = 0UL;
      int txn_err = ctx->txn_out[ i ].err.txn_err;
      if( i!=failed_idx || txn_err==FD_RUNTIME_EXECUTE_SUCCESS ) txn_err = FD_RUNTIME_TXN_ERR_BUNDLE_PEER;
      txns[ i ].flags = (txns[ i ].flags & 0x00FFFFFFU) | ((uint)(-txn_err)<<24);

      fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED_BY_LANDING )+FD_METRICS_ENUM_TXN_LANDING_RESULT_V_DROPPED_IDX ]++;
      if( i==failed_idx ) fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED )+(ulong)fd_execle_err_from_runtime_err( ctx->txn_out[ i ].err.txn_err ) ]++;
      else                fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED )+FD_METRICS_ENUM_TXN_RESULT_V_BUNDLE_PEER_IDX ]++;
      fd_metrics_tl[ MIDX( COUNTER, EXECLE, TXN_PROCESSED_BY_VERSION )+fd_execle_version_from_txn( TXN( &txns[ i ] ) ) ]++;
    }
  }

  if( FD_LIKELY( setup_bundle ) ) fd_runtime_fini_bundle( ctx->runtime );

  if( FD_LIKELY( ctx->enable_rebates ) ) fd_pack_rebate_sum_add_txn( ctx->rebater, txns, writable_alt, txn_cnt );

  for( ulong i=0UL; i<txn_cnt; i++ ) {
    fd_txn_out_t const * txn_out = &ctx->txn_out[ i ];

    ctx->metrics.txn_load_cum_ticks   += fd_ulong_if( txn_out->details.check_start_ticks==LONG_MAX  || txn_out->details.load_start_ticks==LONG_MAX,   0UL, (ulong)( txn_out->details.check_start_ticks  - txn_out->details.load_start_ticks   ) );
    ctx->metrics.txn_check_cum_ticks  += fd_ulong_if( txn_out->details.exec_start_ticks==LONG_MAX   || txn_out->details.check_start_ticks==LONG_MAX,  0UL, (ulong)( txn_out->details.exec_start_ticks   - txn_out->details.check_start_ticks  ) );
    ctx->metrics.txn_exec_cum_ticks   += fd_ulong_if( txn_out->details.commit_start_ticks==LONG_MAX || txn_out->details.exec_start_ticks==LONG_MAX,   0UL, (ulong)( txn_out->details.commit_start_ticks - txn_out->details.exec_start_ticks   ) );
    ctx->metrics.txn_commit_cum_ticks += fd_ulong_if( txn_end_ticks[ i ]==LONG_MAX                  || txn_out->details.commit_start_ticks==LONG_MAX, 0UL, (ulong)( txn_end_ticks[ i ]                  - txn_out->details.commit_start_ticks ) );
  }

  /* Indicate to pack tile we are done processing the transactions so
     it can pack new microblocks using these accounts. */
  fd_fseq_update( ctx->busy_fseq, seq );

  /* We need to publish each transaction separately into its own
     microblock, so make a temporary copy on the stack so we can move
     all the data around. */
  fd_txn_p_t bundle_txn_temp[ 5UL ];
  for( ulong i=0UL; i<txn_cnt; i++ ) {
    bundle_txn_temp[ i ] = txns[ i ];
  }

  for( ulong i=0UL; i<txn_cnt; i++ ) {
    fd_txn_out_t * txn_out   = &ctx->txn_out[ i ];

    uchar * dst = (uchar *)fd_chunk_to_laddr( ctx->out_poh->mem, ctx->out_poh->chunk );
    fd_memcpy( dst, bundle_txn_temp+i, sizeof(fd_txn_p_t) );

    fd_microblock_trailer_t * trailer = (fd_microblock_trailer_t *)( dst+sizeof(fd_txn_p_t) );
    hash_transactions( ctx->bmtree, (fd_txn_p_t*)dst, 1UL, trailer->hash );
    trailer->pack_txn_idx     = ctx->_txn_idx + i;
    trailer->tips             = tips[ i ];
    trailer->bank_seq         = bank->bank_seq;
    trailer->exec_start_ticks = bundle_start_ticks;
    trailer->exec_end_ticks   = txn_end_ticks[ i ];

    ulong execle_sig = fd_disco_execle_sig( slot, ctx->_pack_idx+i );

    trailer->txn_ns_dt.load_start   = fd_float_if( txn_out->details.load_start_ticks==LONG_MAX,   0.,                              (float)fd_long_max( 0L, txn_out->details.load_start_ticks   - microblock_start_ticks ) * ctx->ns_per_tick );
    trailer->txn_ns_dt.check_start  = fd_float_if( txn_out->details.check_start_ticks==LONG_MAX,  trailer->txn_ns_dt.load_start,   (float)fd_long_max( 0L, txn_out->details.check_start_ticks  - microblock_start_ticks ) * ctx->ns_per_tick );
    trailer->txn_ns_dt.exec_start   = fd_float_if( txn_out->details.exec_start_ticks==LONG_MAX,   trailer->txn_ns_dt.check_start,  (float)fd_long_max( 0L, txn_out->details.exec_start_ticks   - microblock_start_ticks ) * ctx->ns_per_tick );
    trailer->txn_ns_dt.commit_start = fd_float_if( txn_out->details.commit_start_ticks==LONG_MAX, trailer->txn_ns_dt.exec_start,   (float)fd_long_max( 0L, txn_out->details.commit_start_ticks - microblock_start_ticks ) * ctx->ns_per_tick );
    trailer->txn_ns_dt.commit_end   = fd_float_if( txn_end_ticks[ i ]==LONG_MAX,                  trailer->txn_ns_dt.commit_start, (float)fd_long_max( 0L, txn_end_ticks[ i ]                  - microblock_start_ticks ) * ctx->ns_per_tick );

    ulong new_sz = sizeof(fd_txn_p_t) + sizeof(fd_microblock_trailer_t);
    fd_stem_publish( stem, ctx->out_poh->idx, execle_sig, ctx->out_poh->chunk, new_sz, 0UL, (ulong)fd_frag_meta_ts_comp( microblock_start_ticks ), (ulong)fd_frag_meta_ts_comp( fd_tickcount() ) );
    ctx->out_poh->chunk = fd_dcache_compact_next( ctx->out_poh->chunk, new_sz, ctx->out_poh->chunk0, ctx->out_poh->wmark );
  }
}

static inline void
after_frag( fd_execle_tile_t *  ctx,
            ulong               in_idx,
            ulong               seq,
            ulong               sig,
            ulong               sz,
            ulong               tsorig,
            ulong               tspub,
            fd_stem_context_t * stem ) {
  if( FD_LIKELY( ctx->enable_rebates ) ) {
    if( FD_UNLIKELY( ctx->_bank_seq!=ctx->rebates_for_bank_seq ) ) {
      /* If pack has already moved on to a new bank, the rebates are no
         longer useful.  Keyed by bank, not slot: a slot that switches
         parent goes on on a new bank, and pack has reset its accounting
         for it. */
      fd_pack_rebate_sum_clear( ctx->rebater );
      ctx->rebate_microblock_cnt = 0UL;
      ctx->rebate_idle_loop_cnt  = 0UL;
      ctx->rebate_draining       = 0;
      ctx->rebates_for_bank_seq  = ctx->_bank_seq;
    }
    if( FD_UNLIKELY( !ctx->rebate_microblock_cnt ) ) {
      ctx->rebate_tsorig = tsorig;
    }
    ctx->rebate_idle_loop_cnt = 0UL;
  }

  if( FD_UNLIKELY( ctx->_is_bundle ) ) handle_bundle( ctx, seq, sig, sz, tspub, stem );
  else                                 handle_microblock( ctx, seq, sig, sz, tspub, stem );
  if( FD_LIKELY( ctx->enable_rebates ) ) {
    ulong txn_cnt = (sz-sizeof(fd_microblock_execle_trailer_t))/sizeof(fd_txn_e_t);
    ctx->rebate_microblock_cnt += fd_ulong_if( ctx->_is_bundle, txn_cnt, 1UL );
  }

  /* Return the pack_execle credit now rather than at housekeeping, so
     the link can be shallow enough for pack to keep it in cache. */
  fd_stem_credit_return( stem, in_idx, seq+1UL );
}

static inline fd_execle_out_t
out1( fd_topo_t const *      topo,
      fd_topo_tile_t const * tile,
      char const *           name ) {
  ulong idx = ULONG_MAX;

  for( ulong i=0UL; i<tile->out_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->out_link_id[ i ] ];
    if( !strcmp( link->name, name ) ) {
      if( FD_UNLIKELY( idx!=ULONG_MAX ) ) FD_LOG_ERR(( "tile %s:%lu had multiple output links named %s but expected one", tile->name, tile->kind_id, name ));
      idx = i;
    }
  }

  if( FD_UNLIKELY( idx==ULONG_MAX ) ) return (fd_execle_out_t){ .idx = ULONG_MAX, .mem = NULL, .chunk0 = 0, .wmark = 0, .chunk = 0 };

  void * mem = topo->workspaces[ topo->objs[ topo->links[ tile->out_link_id[ idx ] ].dcache_obj_id ].wksp_id ].wksp;
  ulong chunk0 = fd_dcache_compact_chunk0( mem, topo->links[ tile->out_link_id[ idx ] ].dcache );
  ulong wmark  = fd_dcache_compact_wmark ( mem, topo->links[ tile->out_link_id[ idx ] ].dcache, topo->links[ tile->out_link_id[ idx ] ].mtu );

  return (fd_execle_out_t){ .idx = idx, .mem = mem, .chunk0 = chunk0, .wmark = wmark, .chunk = chunk0 };
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_execle_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_execle_tile_t), sizeof(fd_execle_tile_t) );
  FD_TEST( fd_rng_secure( &ctx->rebate_seed, sizeof(ctx->rebate_seed) ) );
#if FD_VM_JIT_SUPPORTED
  if( tile->execle.jit_arena_sz ) {
    FD_SCRATCH_ALLOC_APPEND( l, FD_BLAKE3_ALIGN,            FD_BLAKE3_FOOTPRINT );
    FD_SCRATCH_ALLOC_APPEND( l, FD_BMTREE_COMMIT_ALIGN,     FD_BMTREE_COMMIT_FOOTPRINT(0) );
    FD_SCRATCH_ALLOC_APPEND( l, fd_txncache_align(),        fd_txncache_footprint( tile->execle.max_live_slots ) );
    FD_SCRATCH_ALLOC_APPEND( l, fd_accdb_align(),           fd_accdb_footprint( tile->execle.max_live_slots, 0 ) );
    FD_SCRATCH_ALLOC_APPEND( l, FD_PROGCACHE_SCRATCH_ALIGN, FD_PROGCACHE_SCRATCH_FOOTPRINT );
    FD_SCRATCH_ALLOC_APPEND( l, fd_bpf_frames_align(),      fd_bpf_frames_footprint() );
    void * _jit = FD_SCRATCH_ALLOC_APPEND( l, fd_vm_jit_align(), fd_vm_jit_footprint() );
    if( FD_UNLIKELY( !fd_vm_jit_new( _jit, tile->execle.jit_arena_sz ) ) ) FD_LOG_ERR(( "fd_vm_jit_new failed" ));
  }
#endif
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_execle_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_execle_tile_t),  sizeof(fd_execle_tile_t) );
  void * blake3          = FD_SCRATCH_ALLOC_APPEND( l, FD_BLAKE3_ALIGN,            FD_BLAKE3_FOOTPRINT );
  void * bmtree          = FD_SCRATCH_ALLOC_APPEND( l, FD_BMTREE_COMMIT_ALIGN,     FD_BMTREE_COMMIT_FOOTPRINT(0) );
  void * _txncache       = FD_SCRATCH_ALLOC_APPEND( l, fd_txncache_align(),        fd_txncache_footprint( tile->execle.max_live_slots ) );
  void * _accdb          = FD_SCRATCH_ALLOC_APPEND( l, fd_accdb_align(),           fd_accdb_footprint( tile->execle.max_live_slots, 0 ) );
  void * pc_scratch      = FD_SCRATCH_ALLOC_APPEND( l, FD_PROGCACHE_SCRATCH_ALIGN, FD_PROGCACHE_SCRATCH_FOOTPRINT );
  void * _bpf_frames     = FD_SCRATCH_ALLOC_APPEND( l, fd_bpf_frames_align(),      fd_bpf_frames_footprint() );
  void * _jit            = NULL;
#if FD_VM_JIT_SUPPORTED
  if( tile->execle.jit_arena_sz ) _jit = FD_SCRATCH_ALLOC_APPEND( l, fd_vm_jit_align(), fd_vm_jit_footprint() );
#endif

#define NONNULL( x ) (__extension__({                                        \
      __typeof__((x)) __x = (x);                                             \
      if( FD_UNLIKELY( !__x ) ) FD_LOG_ERR(( #x " was unexpectedly NULL" )); \
      __x; }))

  ctx->kind_id   = tile->kind_id;
  ctx->blake3    = NONNULL( fd_blake3_join( fd_blake3_new( blake3 ) ) );
  ctx->bmtree    = NONNULL( bmtree );

  NONNULL( fd_pack_rebate_sum_join( fd_pack_rebate_sum_new( ctx->rebater, ctx->rebate_seed ) ) );
  ctx->rebates_for_bank_seq  = 0UL;
  ctx->rebate_microblock_cnt = 0UL;
  ctx->rebate_idle_loop_cnt  = 0UL;
  ctx->rebate_draining       = 0;

  FD_TEST( fd_progcache_join( ctx->progcache,
      fd_topo_obj_laddr( topo, tile->execle.progcache_obj_id ),
      pc_scratch, FD_PROGCACHE_SCRATCH_FOOTPRINT ) );
  FD_TEST( (ctx->bpf_frames = fd_bpf_frames_join( _bpf_frames, fd_topo_obj_laddr( topo, tile->execle.bpf_frames_obj_id ) )) );

  void * _txncache_shmem = fd_topo_obj_laddr( topo, tile->execle.txncache_obj_id );
  fd_txncache_shmem_t * txncache_shmem = fd_txncache_shmem_join( _txncache_shmem );
  FD_TEST( txncache_shmem );
  fd_txncache_t * txncache = fd_txncache_join( fd_txncache_new( _txncache, txncache_shmem, FD_TXNCACHE_FD ) );
  FD_TEST( txncache );
  fd_txncache_join_metrics_t * txncache_metrics = fd_txncache_join_metrics( txncache );
  fd_histf_join( fd_metrics_histf_new_ns( txncache_metrics->query_ticks,  FD_MHIST_EDGES_NS( EXECLE, TXNCACHE_QUERY_DURATION_NANOS  ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( txncache_metrics->insert_ticks, FD_MHIST_EDGES_NS( EXECLE, TXNCACHE_INSERT_DURATION_NANOS ) ) );

  void * _accdb_shmem = fd_topo_obj_laddr( topo, tile->execle.accdb_obj_id );
  fd_accdb_shmem_t * accdb_shmem = fd_accdb_shmem_join( _accdb_shmem );
  FD_TEST( accdb_shmem );
  fd_sleep_t * accdb_sleep = topo->sleep_obj_id!=ULONG_MAX ? fd_sleep_join( fd_topo_obj_laddr( topo, topo->sleep_obj_id ) ) : NULL;
  ctx->accdb = fd_accdb_join( fd_accdb_new( _accdb, accdb_shmem, FD_ACCDB_FD_RW, -1, 0UL, NULL, accdb_sleep, fd_topo_find_tile( topo, "accdb", 0UL ), 0, -1, -1, NULL ) );
  FD_TEST( ctx->accdb );
  fd_accdb_park_init( ctx->accdb, accdb_sleep, tile->id ); /* park on residual index waits */

  for( ulong i=0UL; i<FD_PACK_MAX_TXN_PER_BUNDLE; i++ ) {
    ctx->txn_in[ i ].bundle.prev_txn_cnt = i;
    for( ulong j=0UL; j<i; j++ ) ctx->txn_in[ i ].bundle.prev_txn_outs[ j ] = &ctx->txn_out[ j ];
  }

  ctx->runtime->accdb                    = ctx->accdb;
  ctx->runtime->sysvar_bank_seq          = 0UL;
  ctx->runtime->progcache                = ctx->progcache;
  ctx->runtime->bpf_frames               = ctx->bpf_frames;
  ctx->runtime->jit                      = _jit ? fd_vm_jit_join( _jit ) : NULL; /* arena mapped in privileged_init */
  ctx->runtime->status_cache             = txncache;
  memset( &ctx->runtime->log, 0, sizeof(ctx->runtime->log) );
  ctx->runtime->log.log_collector        = ctx->log_collector;
  ctx->runtime->fuzz.enabled             = 0;
  ctx->runtime->fuzz.reclaim_accounts    = 0;
  ctx->runtime->accounts.executable_cnt  = 0UL;
  ctx->runtime->accounts.account_cnt     = 0UL;

  ulong banks_obj_id = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "banks" );
  FD_TEST( banks_obj_id!=ULONG_MAX );
  ctx->banks = fd_banks_join( fd_topo_obj_laddr( topo, banks_obj_id ) );
  NONNULL( ctx->banks );

  ulong busy_obj_id = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "execle_busy.%lu", tile->kind_id );
  FD_TEST( busy_obj_id!=ULONG_MAX );
  ctx->busy_fseq = fd_fseq_join( fd_topo_obj_laddr( topo, busy_obj_id ) );
  if( FD_UNLIKELY( !ctx->busy_fseq ) ) FD_LOG_ERR(( "execle tile %lu has no busy flag", tile->kind_id ));

  memset( &ctx->metrics,          0, sizeof( ctx->metrics )          );
  memset( &ctx->runtime->metrics, 0, sizeof( ctx->runtime->metrics ) );

  ctx->pack_in_mem = topo->workspaces[ topo->objs[ topo->links[ tile->in_link_id[ 0UL ] ].dcache_obj_id ].wksp_id ].wksp;
  ctx->pack_in_chunk0 = fd_dcache_compact_chunk0( ctx->pack_in_mem, topo->links[ tile->in_link_id[ 0UL ] ].dcache );
  ctx->pack_in_wmark  = fd_dcache_compact_wmark ( ctx->pack_in_mem, topo->links[ tile->in_link_id[ 0UL ] ].dcache, topo->links[ tile->in_link_id[ 0UL ] ].mtu );

  *ctx->out_poh = out1( topo, tile, "execle_poh" ); FD_TEST( ctx->out_poh->idx!=ULONG_MAX );
  ulong pack_in_mtu  = topo->links[ tile->in_link_id[ 0UL ] ].mtu;
  ulong mblk_txn_max = fd_ulong_min( (fd_ulong_max( pack_in_mtu, sizeof(fd_microblock_execle_trailer_t) )-sizeof(fd_microblock_execle_trailer_t))/sizeof(fd_txn_e_t), MAX_TXN_PER_MICROBLOCK );
  FD_TEST( mblk_txn_max>=1UL );
  FD_TEST( topo->links[ tile->out_link_id[ ctx->out_poh->idx ] ].mtu>=FD_EXECLE_POH_MTU_TXN( mblk_txn_max ) );
  *ctx->out_pack = out1( topo, tile, "execle_pack" );

  ctx->enable_rebates = ctx->out_pack->idx!=ULONG_MAX;

  ctx->ns_per_tick = 1.f / (float)fd_tempo_tick_per_ns( NULL );

  fd_startup_gate_init( ctx->startup_gate, topo );

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  (void)topo;
  (void)tile;

  populate_sock_filter_policy_fd_execle_tile( out_cnt, out, (uint)fd_log_private_logfile_fd(), FD_ACCDB_FD_RW, FD_STAKE_DELEGATIONS_FD, FD_VOTE_STAKES_FD, (uint)FD_TXNCACHE_FD );
  return sock_filter_policy_fd_execle_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  (void)topo;
  (void)tile;

  if( FD_UNLIKELY( out_fds_cnt<6UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  out_fds[ out_cnt++ ] = FD_ACCDB_FD_RW; /* accounts db */
  out_fds[ out_cnt++ ] = FD_STAKE_DELEGATIONS_FD; /* stake delegation disk spill */
  out_fds[ out_cnt++ ] = FD_VOTE_STAKES_FD; /* vote stakes disk spill */
  out_fds[ out_cnt++ ] = FD_TXNCACHE_FD; /* transaction cache spill */

  return out_cnt;
}

/* For a bundle, one bundle might burst into at most 5 separate PoH mixins, since the
   microblocks cannot be conflicting. */

#define STEM_BURST (5UL)

/* See explanation in fd_pack */
#define STEM_LAZY  (128L*3000L)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_execle_tile_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_execle_tile_t)

#define STEM_CALLBACK_METRICS_WRITE metrics_write
#define STEM_CALLBACK_AFTER_CREDIT  after_credit
#define STEM_CALLBACK_PREVENT_PARK  prevent_park
#define STEM_CALLBACK_BEFORE_FRAG   before_frag
#define STEM_CALLBACK_DURING_FRAG   during_frag
#define STEM_CALLBACK_AFTER_FRAG    after_frag

#include "../../disco/stem/fd_stem.c"

static ulong
max_event_sz( fd_topo_tile_t const * tile ) {
  /* execle emits accdb_partition_added, plus runtime_txn when diffs are on. */
  ulong sz = sizeof(fd_event_accdb_partition_added_t);
  if( tile->execle.report_runtime_diffs && sizeof(fd_event_runtime_txn_t)>sz ) sz = sizeof(fd_event_runtime_txn_t);
  return sz;
}

fd_topo_run_tile_t fd_tile_execle = {
  .name                     = "execle",
  .max_event_sz             = max_event_sz,
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
