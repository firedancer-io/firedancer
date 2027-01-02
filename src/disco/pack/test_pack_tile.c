#define FD_TILE_TEST
#include "fd_pack_tile.c"
#include "../../ballet/txn/fd_txn.h"
#include <stdlib.h>

static uchar metrics_scratch[ FD_METRICS_FOOTPRINT( 0 ) ] __attribute__((aligned(FD_METRICS_ALIGN)));
static fd_pack_ctx_t test_ctx[1];
static void *        pack_mem;
static uchar         resolv_dcache[ 65536 ] __attribute__((aligned(FD_CHUNK_ALIGN)));
static ulong         active_fseq[ FD_FSEQ_FOOTPRINT/sizeof(ulong) ] __attribute__((aligned(FD_FSEQ_ALIGN)));

static ulong
test_histf_cnt_tot( fd_histf_t const * hist ) {
  ulong tot = 0UL;
  for( ulong b=0UL; b<FD_HISTF_BUCKET_CNT; b++ ) tot += fd_histf_cnt( hist, b );
  return tot;
}

static void
test_pack_tile_init( fd_pack_ctx_t * ctx ) {
  memset( ctx, 0, sizeof(*ctx) );
  static fd_rng_t _rng[1];
  fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 1U, 0UL ) );
  ctx->rng = rng;
  fd_pack_limits_t lim[1] = {{
    .max_cost_per_block           = FD_PACK_MAX_COST_PER_BLOCK_LOWER_BOUND,
    .max_write_cost_per_acct      = FD_PACK_MAX_WRITE_COST_PER_ACCT_LOWER_BOUND,
    .max_data_bytes_per_block     = 10000000UL,
    .max_txn_per_microblock       = 1UL,
    .max_microblocks_per_block    = 4096UL,
    .max_allocated_data_per_block = 100000000UL,
    .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS_V0,
  }};
  ulong footprint = fd_pack_footprint( 64UL, BUNDLE_META_SZ, 1UL, lim );
  if( !pack_mem ) pack_mem = aligned_alloc( fd_pack_align(), fd_ulong_align_up( footprint, fd_pack_align() ) );
  FD_TEST( pack_mem );
  ctx->pack = fd_pack_join( fd_pack_new( pack_mem, 64UL, BUNDLE_META_SZ, 1UL, lim, NULL, 0UL, rng ) );
  FD_TEST( ctx->pack );
  fd_pack_set_initializer_bundles_ready( ctx->pack, 1 );
  fd_pack_set_rotation_end_ns( ctx->pack, LONG_MAX );
  ctx->limits.slot_max_cost                     = lim->max_cost_per_block;
  ctx->limits.slot_max_write_cost_per_acct      = lim->max_write_cost_per_acct;
  ctx->limits.slot_max_allocated_data_per_block = lim->max_allocated_data_per_block;
  fd_histf_join( fd_metrics_histf_new_ns( ctx->insert_duration,              FD_MHIST_EDGES_NS( PACK, TXN_INSERT_DURATION_NANOS          ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->block_engine_first_txn_delay, FD_MHIST_EDGES_NS( PACK, BLOCK_ENGINE_FIRST_TXN_DELAY_NANOS ) ) );
  fd_clock_tile_init( ctx->clock );
  ctx->in_kind[ 0 ] = IN_KIND_RESOLV;
  ctx->in[ 0 ].mem    = (fd_wksp_t *)resolv_dcache;
  ctx->in[ 0 ].chunk0 = 0UL;
  ctx->in[ 0 ].wmark  = 16UL;
  ctx->builder->engine_active_fseq = fd_fseq_join( fd_fseq_new( active_fseq, 1UL ) );
  ctx->leader_slot                 = ULONG_MAX;
  ctx->slot_end_ns                 = LONG_MAX;
  ctx->bundle_out.out_idx          = ULONG_MAX;
  ctx->block_height                = 1000UL;
  ctx->builder->midpoint_tick      = LONG_MAX-1L;
  ctx->builder->local_start_tick   = LONG_MAX;
}

static void
inject_bundle_txn( fd_pack_ctx_t * ctx,
                   ulong           bundle_id,
                   ulong           bundle_txn_cnt,
                   ulong           min_slot,
                   ulong           max_slot,
                   uchar           atomic,
                   uchar           uniq_byte ) {
  /* Minimal valid legacy Solana txn with 1 signature, 2 accounts, and
     1 System-program-free instruction. */
  uchar payload[ 256 ] = {0};
  ulong p = 0UL;
  payload[ p++ ] = 1U;                  /* 1 signature */
  memset( payload+p, uniq_byte, 64UL ); p += 64UL;
  payload[ p++ ] = 1U;                  /* num_required_signatures */
  payload[ p++ ] = 0U;                  /* num_readonly_signed */
  payload[ p++ ] = 1U;                  /* num_readonly_unsigned */
  payload[ p++ ] = 2U;                  /* 2 accounts */
  memset( payload+p, (uchar)(0x10U+uniq_byte), 32UL ); p += 32UL; /* fee payer */
  memset( payload+p, 0x44, 32UL ); p += 32UL;                     /* program */
  memset( payload+p, 0x77, 32UL ); p += 32UL;                     /* recent_blockhash */
  payload[ p++ ] = 1U;                  /* 1 instruction */
  payload[ p++ ] = 1U;                  /* program_id_idx = 1 */
  payload[ p++ ] = 0U;                  /* 0 accounts */
  payload[ p++ ] = 0U;                  /* 0 data bytes */
  ulong payload_sz = p;
  fd_txn_m_t * txnm = (fd_txn_m_t *)fd_chunk_to_laddr( ctx->in[ 0 ].mem, 0UL );
  memset( txnm, 0, sizeof(*txnm) );
  txnm->payload_sz                  = (ushort)payload_sz;
  txnm->source_tpu                  = bundle_id ? FD_TXN_M_TPU_SOURCE_BUNDLE : FD_TXN_M_TPU_SOURCE_QUIC;
  txnm->block_engine.bundle_id      = bundle_id;
  txnm->block_engine.bundle_txn_cnt = bundle_txn_cnt;
  txnm->block_engine.min_slot       = min_slot;
  txnm->block_engine.max_slot       = max_slot;
  txnm->block_engine.atomic         = atomic;
  txnm->block_engine.is_engine      = (uchar)!!max_slot;
  txnm->block_engine.commission     = uniq_byte;
  fd_memcpy( fd_txn_m_payload( txnm ), payload, payload_sz );
  fd_txn_t * txn = fd_txn_m_txn_t( txnm );
  ulong txn_t_sz = fd_txn_parse( payload, payload_sz, txn, NULL );
  FD_TEST( txn_t_sz );
  txnm->txn_t_sz = (ushort)txn_t_sz;
  ulong sz = fd_txn_m_realized_footprint( txnm, 1, 0 );
  during_frag( ctx, 0UL, 0UL, ctx->block_height, 0UL, sz, 0UL );
  after_frag ( ctx, 0UL, 0UL, ctx->block_height, sz, 0UL, 0UL, NULL );
}

/* Check that peek and schedule select the same bundle. */
static void
expect_schedule( fd_pack_ctx_t * ctx,
                 ulong           cnt,
                 ulong           bundle_id,
                 uchar           first_sig,
                 uint            bundle_flags ) {
  fd_txn_e_t out[ FD_PACK_MAX_TXN_PER_BUNDLE ];
  long now = fd_tickcount();
  int flags = builder_schedule_flags( ctx, 0, now, FD_PACK_SCHEDULE_BUNDLE | FD_PACK_SCHEDULE_TXN );
  block_builder_info_t const * meta = fd_pack_peek_bundle_meta( ctx->pack );
  if( bundle_flags & FD_TXN_P_FLAGS_INITIALIZER_BUNDLE ) FD_TEST( !meta );
  else if( bundle_flags ) FD_TEST( meta && (!(bundle_flags & FD_TXN_P_FLAGS_BLOCK_ENGINE) || meta->bundle_id==bundle_id) && meta->commission==(ulong)first_sig );
  FD_TEST( fd_pack_schedule_next_microblock( ctx->pack, CUS_PER_MICROBLOCK, 0UL, flags, out )==cnt );
  if( !cnt ) return;
  for( ulong i=0UL; i<cnt; i++ ) {
    FD_TEST( out[i].txnp->payload[1]==(uchar)(first_sig+i) );
    FD_TEST( (out[i].txnp->flags & (FD_TXN_P_FLAGS_BUNDLE | FD_TXN_P_FLAGS_INITIALIZER_BUNDLE | FD_TXN_P_FLAGS_BLOCK_ENGINE))==bundle_flags );
  }
  fd_pack_microblock_complete( ctx->pack, 0UL );
}

/* Use the preceding parsed txn as a template for a queued crank. */
static void
insert_initializer( fd_pack_ctx_t * ctx,
                    uchar           sig ) {
  fd_txn_m_t * txnm = (fd_txn_m_t *)fd_chunk_to_laddr( ctx->in[ 0 ].mem, 0UL );
  fd_txn_e_t * _bundle[1];
  fd_txn_e_t * const * bundle = fd_pack_insert_bundle_init( ctx->pack, _bundle, 1UL );
  fd_txn_p_t * txnp = bundle[0]->txnp;
  txnp->payload_sz = txnm->payload_sz;
  fd_memcpy( txnp->payload, fd_txn_m_payload( txnm ), txnm->payload_sz );
  fd_memcpy( TXN(txnp),     fd_txn_m_txn_t( txnm ),   txnm->txn_t_sz   );
  memset( txnp->payload+1UL, sig, 64UL );
  fd_memcpy( ctx->crank->last_sig, txnp->payload+1UL, 64UL );
  ulong deleted;
  FD_TEST( fd_pack_insert_bundle_fini( ctx->pack, bundle, 1UL, ctx->block_height, FD_TXN_P_FLAGS_BUNDLE | FD_TXN_P_FLAGS_INITIALIZER_BUNDLE, NULL, &deleted )>=0 );
  ctx->crank->enabled     = 1;
  ctx->crank->ib_inserted = 1;
}

static void
test_leader_state( void ) {
  FD_LOG_NOTICE(( "TEST leader state at slot start, on resume, and at the next deadline" ));
  test_pack_tile_init( test_ctx );
  fd_pack_ctx_t * ctx = test_ctx;
  fd_pack_leader_state_t state[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  union { fd_pack_resume_t resume; fd_done_packing_t done; } poh __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_frag_meta_t meta[2];
  ulong min_cr = 4UL;
  fd_stem_context_t stem = { .mcaches             = (fd_frag_meta_t *[]){ meta, meta+1 },
                             .depths              = (ulong []){ 1UL, 1UL },
                             .seqs                = (ulong []){ 0UL, 0UL },
                             .cr_avail            = (ulong []){ 4UL, 4UL },
                             .min_cr_avail        = &min_cr,
                             .cr_decrement_amount = 1U,
                             .out_reliable        = (int []){ 0, 1 } };
  ctx->bundle_out.mem       = fd_type_pun( state );
  ctx->bundle_out.out_idx   = 0UL;
  ctx->poh_out.mem          = fd_type_pun( &poh );
  ctx->poh_out.out_idx      = 1UL;
  ctx->in_kind[ 0 ]         = IN_KIND_REPLAY;
  ctx->max_cost_per_block   = ctx->limits.slot_max_cost;
  ctx->max_shreds_per_block = FD_SHRED_BLK_MAX;

  long start_ns = fd_clock_tile_now( ctx->clock )-100000000L;
  long end_ns   = start_ns+1000000000L;
  *ctx->_became_leader = (fd_became_leader_t){ .slot                    = 100UL,
                                               .slot_start_ns           = start_ns,
                                               .slot_end_ns             = end_ns,
                                               .ticks_per_slot          = 64UL,
                                               .tick_duration_ns        = 1000000UL,
                                               .max_microblocks_in_slot = 4096UL,
                                               .limits = { .slot_max_cost                     = ctx->limits.slot_max_cost,
                                                           .slot_max_write_cost_per_acct      = ctx->limits.slot_max_write_cost_per_acct,
                                                           .slot_max_allocated_data_per_block = ctx->limits.slot_max_allocated_data_per_block,
                                                           .slot_max_data_shreds              = FD_SHRED_BLK_MAX,
                                                           .slot_max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS_V0 } };
  ctx->skip_cnt = 1L;
  after_frag( ctx, 0UL, 0UL, REPLAY_SIG_BECAME_LEADER, sizeof(fd_became_leader_t), 0UL, 0UL, &stem );
  FD_TEST( !stem.seqs[0] && !stem.seqs[1] && !ctx->skip_cnt );

  /* Report on the first credit poll (begin_slot clears skip_cnt). */
  int poll_in = 1;
  int busy    = 0;
  after_credit( ctx, &stem, &poll_in, &busy );
  FD_TEST( busy && stem.seqs[0]==1UL && stem.seqs[1]==0UL );
  FD_TEST( meta[0].sig==100UL && meta[0].sz==sizeof(*state) );
  FD_TEST( state->slot==100UL && state->slot_start_ns==start_ns && state->slot_end_ns==end_ns );
  FD_TEST( state->tick==64UL && state->cus_remaining==ctx->max_cost_per_block );

  FD_TEST( ctx->builder->sched_enabled && ctx->builder->midpoint_tick!=LONG_MAX );
  ctx->builder->midpoint_tick = fd_tickcount();
  ctx->leader_state_next_tick = LONG_MAX;
  after_credit( ctx, &stem, &poll_in, &busy );
  FD_TEST( stem.seqs[0]==1UL );
  FD_TEST( !ctx->builder->sched_enabled );

  /* Resume sends the PoH marker first, then reports the new end. */
  ctx->leader_state_next_tick         = fd_tickcount();
  ctx->parent_switch                  = FD_PACK_PARENT_SWITCH_DRAINED;
  *ctx->update_parent_bank            = *ctx->_became_leader;
  ctx->update_parent_bank->slot_end_ns = end_ns+1000000000L;
  after_credit( ctx, &stem, &poll_in, &busy );
  FD_TEST( !ctx->builder->sched_enabled );
  FD_TEST( stem.seqs[0]==1UL && stem.seqs[1]==1UL && min_cr==3UL );
  FD_TEST( meta[1].sz==sizeof(poh.resume) && poh.resume.slot==100UL );
  after_credit( ctx, &stem, &poll_in, &busy );
  FD_TEST( stem.seqs[0]==2UL && stem.seqs[1]==1UL );
  FD_TEST( state->slot_start_ns==start_ns && state->slot_end_ns==end_ns+1000000000L );

  /* Force a periodic report without waiting for the interval. */
  memset( state, 0, sizeof(*state) );
  long now = fd_tickcount();
  ctx->leader_state_next_tick = now;
  FD_TEST( next_deadline( ctx )==now );
  after_credit( ctx, &stem, &poll_in, &busy );
  FD_TEST( ctx->leader_state_next_tick>now );
  FD_TEST( stem.seqs[0]==3UL && meta[0].sig==100UL );
  FD_TEST( state->slot==100UL && state->slot_start_ns==start_ns && state->slot_end_ns==end_ns+1000000000L );
  FD_TEST( state->tick==64UL && state->cus_remaining==ctx->max_cost_per_block );

  /* Queue Jito while not leader, even with an active engine.  Starting
     a builder slot drops both queued and partial bundles. */
  end_slot( ctx, &stem, fd_tickcount(), FD_PACK_END_SLOT_REASON_TIME, "time" );
  fd_pack_set_rotation_end_ns( ctx->pack, LONG_MIN );
  ctx->in_kind[ 0 ] = IN_KIND_RESOLV;
  inject_bundle_txn( ctx, 1UL, 1UL, 0UL, 0UL, 1U, 1U );
  inject_bundle_txn( ctx, 2UL, 2UL, 0UL, 0UL, 1U, 2U );
  FD_TEST( fd_pack_avail_txn_cnt( ctx->pack )==1UL && ctx->current_bundle->bundle );

  ctx->in_kind[ 0 ] = IN_KIND_REPLAY;
  ctx->_became_leader->slot++;
  after_frag( ctx, 0UL, 0UL, REPLAY_SIG_BECAME_LEADER, sizeof(fd_became_leader_t), 0UL, 0UL, &stem );
  FD_TEST( ctx->leader_slot==101UL && ctx->builder->sched_enabled );
  FD_TEST( !fd_pack_avail_txn_cnt( ctx->pack ) && !ctx->current_bundle->bundle );

  /* Report the new slot even while draining the previous one. */
  FD_TEST( ctx->drain_execle );
  after_credit( ctx, &stem, &poll_in, &busy );
  FD_TEST( stem.seqs[0]==4UL && state->slot==101UL );
  FD_TEST( meta[1].sig==FD_PACK_MSG_DONE_DRAINING );

  /* A parent switch must not rearm a cancelled midpoint timeout. */
  FD_TEST( FD_MCNT_GET( PACK, BLOCK_ENGINE_SLOT_ATTEMPTED_MIDPOINT )==1UL );
  FD_TEST( ctx->builder->midpoint_tick!=LONG_MAX );
  FD_TEST( test_histf_cnt_tot( ctx->block_engine_first_txn_delay )==0UL );
  ctx->in_kind[ 0 ] = IN_KIND_RESOLV;
  inject_bundle_txn( ctx, 3UL, 1UL, 101UL, 101UL, 1U, 3U );
  FD_TEST( ctx->builder->midpoint_tick==LONG_MAX );
  FD_TEST( test_histf_cnt_tot( ctx->block_engine_first_txn_delay )==1UL );
  begin_slot( ctx, fd_tickcount(), 1 );
  FD_TEST( ctx->builder->sched_enabled && ctx->builder->midpoint_tick==LONG_MAX );
  inject_bundle_txn( ctx, 5UL, 1UL, 101UL, 101UL, 1U, 5U );
  FD_TEST( test_histf_cnt_tot( ctx->block_engine_first_txn_delay )==1UL );

  /* Slot 101 ends cleanly on the block engine -> Completed. */
  end_slot( ctx, &stem, fd_tickcount(), FD_PACK_END_SLOT_REASON_TIME, "time" );
  FD_TEST( !ctx->builder->sched_enabled );
  FD_TEST( poh.done.block_engine_result==FD_PACK_BLOCK_ENGINE_RESULT_COMPLETED );
  FD_TEST( FD_MCNT_GET( PACK, BLOCK_ENGINE_SLOT_ATTEMPTED_COMPLETED )==1UL );

  /* Keep Jito if the engine disconnects before the next slot -> Disconnected. */
  inject_bundle_txn( ctx, 4UL, 1UL, 0UL, 0UL, 1U, 4U );
  fd_fseq_update( (ulong *)ctx->builder->engine_active_fseq, 0UL );
  ctx->in_kind[ 0 ] = IN_KIND_REPLAY;
  ctx->_became_leader->slot++;
  after_frag( ctx, 0UL, 0UL, REPLAY_SIG_BECAME_LEADER, sizeof(fd_became_leader_t), 0UL, 0UL, &stem );
  FD_TEST( !ctx->builder->sched_enabled && fd_pack_avail_txn_cnt( ctx->pack )==1UL );
  stem.cr_avail[ 1 ] = 4UL;
  min_cr             = 4UL;
  end_slot( ctx, &stem, fd_tickcount(), FD_PACK_END_SLOT_REASON_TIME, "time" );
  FD_TEST( poh.done.block_engine_result==FD_PACK_BLOCK_ENGINE_RESULT_DISCONNECTED );
  FD_TEST( FD_MCNT_GET( PACK, BLOCK_ENGINE_SLOT_ATTEMPTED_DISCONNECTED )==1UL );

  /* Starting a slot past its midpoint -> Midpoint. */
  fd_fseq_update( (ulong *)ctx->builder->engine_active_fseq, 1UL );
  ctx->_became_leader->slot++;
  ctx->_became_leader->slot_start_ns = start_ns - 2000000000L;
  ctx->_became_leader->slot_end_ns   = start_ns - 1000000000L;
  after_frag( ctx, 0UL, 0UL, REPLAY_SIG_BECAME_LEADER, sizeof(fd_became_leader_t), 0UL, 0UL, &stem );
  FD_TEST( !ctx->builder->sched_enabled );
  end_slot( ctx, &stem, fd_tickcount(), FD_PACK_END_SLOT_REASON_TIME, "time" );
  FD_TEST( poh.done.block_engine_result==FD_PACK_BLOCK_ENGINE_RESULT_MIDPOINT );
  FD_TEST( FD_MCNT_GET( PACK, BLOCK_ENGINE_SLOT_ATTEMPTED_MIDPOINT )==2UL );

  /* Mid-slot disconnect -> Disconnected. */
  ctx->_became_leader->slot++;
  ctx->_became_leader->slot_start_ns = start_ns;
  ctx->_became_leader->slot_end_ns   = end_ns;
  after_frag( ctx, 0UL, 0UL, REPLAY_SIG_BECAME_LEADER, sizeof(fd_became_leader_t), 0UL, 0UL, &stem );
  FD_TEST( ctx->builder->sched_enabled );
  fd_fseq_update( (ulong *)ctx->builder->engine_active_fseq, 0UL );
  after_credit( ctx, &stem, &poll_in, &busy );
  FD_TEST( !ctx->builder->sched_enabled );
  end_slot( ctx, &stem, fd_tickcount(), FD_PACK_END_SLOT_REASON_TIME, "time" );
  FD_TEST( FD_MCNT_GET( PACK, BLOCK_ENGINE_SLOT_ATTEMPTED_DISCONNECTED )==2UL );
}

static void
test_slot_rollover_admission( void ) {
  FD_LOG_NOTICE(( "TEST slot rollover admission and dispatch (exact vs max_slot)" ));
  test_pack_tile_init( test_ctx );
  fd_pack_ctx_t * ctx = test_ctx;
  uint const builder = FD_TXN_P_FLAGS_BUNDLE | FD_TXN_P_FLAGS_BLOCK_ENGINE;

  fd_done_packing_t done[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_frag_meta_t meta[1];
  fd_stem_context_t stem = { .mcaches      = (fd_frag_meta_t *[]){ meta },
                             .depths       = (ulong []){ 1UL },
                             .seqs         = (ulong []){ 0UL },
                             .out_reliable = (int []){ 0 } };
  ctx->poh_out.mem = fd_type_pun( done );

  /* No block-engine work while not leader; exact targets must match. */
  ulong not_ldr0   = FD_MCNT_GET( PACK, BLOCK_ENGINE_BUNDLE_DROPPED_NOT_LEADER );
  ulong out_range0 = FD_MCNT_GET( PACK, BLOCK_ENGINE_BUNDLE_DROPPED_OUT_OF_SLOT_RANGE );
  ulong be_drop0   = FD_MCNT_GET( PACK, TXN_DROPPED_BLOCK_ENGINE );
  ulong part_drop0 = FD_MCNT_GET( PACK, TXN_DROPPED_PARTIAL_BUNDLE );
  inject_bundle_txn( ctx, 1UL, 2UL, 0UL, ULONG_MAX, 1U, 1U );
  FD_TEST( !ctx->current_bundle->bundle );
  FD_TEST( FD_MCNT_GET( PACK, BLOCK_ENGINE_BUNDLE_DROPPED_NOT_LEADER )==not_ldr0+1UL );
  FD_TEST( FD_MCNT_GET( PACK, TXN_DROPPED_BLOCK_ENGINE )==be_drop0+1UL );
  ctx->leader_slot            = 100UL;
  ctx->builder->sched_enabled = 1;
  inject_bundle_txn( ctx, 1UL, 2UL, 0UL, ULONG_MAX, 1U, 2U ); /* tail of rejected bundle */
  FD_TEST( !ctx->current_bundle->bundle && !fd_pack_avail_txn_cnt( ctx->pack ) );
  FD_TEST( FD_MCNT_GET( PACK, BLOCK_ENGINE_BUNDLE_DROPPED_NOT_LEADER )==not_ldr0+1UL );
  FD_TEST( FD_MCNT_GET( PACK, TXN_DROPPED_BLOCK_ENGINE )==be_drop0+2UL );
  inject_bundle_txn( ctx, 2UL, 1UL, 101UL, 101UL, 1U, 2U );
  FD_TEST( !fd_pack_avail_txn_cnt( ctx->pack ) && ctx->builder->midpoint_tick!=LONG_MAX );
  FD_TEST( FD_MCNT_GET( PACK, BLOCK_ENGINE_BUNDLE_DROPPED_OUT_OF_SLOT_RANGE )==out_range0+1UL );
  FD_TEST( FD_MCNT_GET( PACK, TXN_DROPPED_BLOCK_ENGINE )==be_drop0+3UL );
  inject_bundle_txn( ctx, 20UL, 1UL, 0UL, 0UL, 1U, 20U ); /* regular Jito bundle while engine active */
  FD_TEST( !fd_pack_avail_txn_cnt( ctx->pack ) );
  FD_TEST( FD_MCNT_GET( PACK, TXN_DROPPED_BLOCK_ENGINE )==be_drop0+4UL );
  inject_bundle_txn( ctx, 3UL, 1UL, 100UL, 100UL, 1U, 3U );
  FD_TEST( fd_pack_avail_txn_cnt( ctx->pack )==1UL && ctx->builder->midpoint_tick==LONG_MAX );

  /* Queue ordinary and Jito work during a disconnect.  Also leave a
     partial builder submission whose [min_slot, max_slot] includes the
     next slot. */
  fd_fseq_update( (ulong *)ctx->builder->engine_active_fseq, 0UL );
  int busy = 0;
  after_credit( ctx, NULL, NULL, &busy );
  inject_bundle_txn( ctx, 4UL, 1UL,   0UL,   0UL, 1U, 4U );
  inject_bundle_txn( ctx, 0UL, 0UL,   0UL,   0UL, 1U, 5U );
  inject_bundle_txn( ctx, 6UL, 2UL,   0UL, 103UL, 1U, 6U );
  FD_TEST( fd_pack_avail_txn_cnt( ctx->pack )==3UL && ctx->current_bundle->bundle );
  end_slot( ctx, &stem, fd_tickcount(), FD_PACK_END_SLOT_REASON_TIME, "time" );
  fd_pack_set_initializer_bundles_ready( ctx->pack, 1 );
  FD_TEST( fd_pack_avail_txn_cnt( ctx->pack )==2UL && !ctx->current_bundle->bundle );
  FD_TEST( FD_MCNT_GET( PACK, TXN_DROPPED_PARTIAL_BUNDLE )==part_drop0+1UL );

  /* Keep the identical block height: it is the leader slot, not a
     change in blockhash age, that expires queued and partial work. */
  ctx->leader_slot            = 101UL;
  ctx->builder->midpoint_tick = LONG_MAX-1L;
  inject_bundle_txn( ctx, 6UL, 2UL,   0UL, 103UL, 1U, 7U ); /* old tail */
  FD_TEST( FD_MCNT_GET( PACK, TXN_DROPPED_PARTIAL_BUNDLE )==part_drop0+2UL );
  inject_bundle_txn( ctx, 7UL, 1UL, 100UL, 100UL, 1U, 8U ); /* stale exact slot */
  FD_TEST( fd_pack_avail_txn_cnt( ctx->pack )==2UL && ctx->builder->midpoint_tick!=LONG_MAX );
  expect_schedule( ctx, 1UL, 0UL, 4U, FD_TXN_P_FLAGS_BUNDLE );
  expect_schedule( ctx, 1UL, 0UL, 5U, 0U );
  inject_bundle_txn( ctx, 8UL, 1UL, 101UL, 101UL, 1U, 9U );
  expect_schedule( ctx, 1UL, 8UL, 9U, builder );

  /* Upper-bound work [0, max_slot] is admitted through max_slot,
     never after. */
  inject_bundle_txn( ctx, 9UL, 1UL,   0UL, 103UL, 1U, 10U );
  expect_schedule( ctx, 1UL, 9UL, 10U, builder );
  end_slot( ctx, &stem, fd_tickcount(), FD_PACK_END_SLOT_REASON_TIME, "time" );
  fd_pack_set_initializer_bundles_ready( ctx->pack, 1 );
  ctx->leader_slot = 103UL;
  inject_bundle_txn( ctx, 10UL, 1UL,  0UL, 103UL, 1U, 11U );
  expect_schedule( ctx, 1UL, 10UL, 11U, builder );
  end_slot( ctx, &stem, fd_tickcount(), FD_PACK_END_SLOT_REASON_TIME, "time" );
  fd_pack_set_initializer_bundles_ready( ctx->pack, 1 );
  ctx->leader_slot            = 104UL;
  ctx->builder->midpoint_tick = LONG_MAX-1L;
  inject_bundle_txn( ctx, 11UL, 1UL,  0UL, 103UL, 1U, 12U );
  expect_schedule( ctx, 0UL, 0UL, 0U, 0U );
  FD_TEST( ctx->builder->midpoint_tick!=LONG_MAX );
  FD_TEST( FD_MCNT_GET( PACK, BLOCK_ENGINE_BUNDLE_DROPPED_OUT_OF_SLOT_RANGE )==out_range0+3UL );
}

static void
test_midpoint_fallback_sticks( void ) {
  FD_LOG_NOTICE(( "TEST midpoint fallback sticks after incomplete/rejected/late bundles" ));
  test_pack_tile_init( test_ctx );
  fd_pack_ctx_t * ctx = test_ctx;
  int const normal = FD_PACK_SCHEDULE_BUNDLE | FD_PACK_SCHEDULE_TXN;

  ctx->leader_slot            = 200UL;
  ctx->builder->sched_enabled = 1;
  inject_bundle_txn( ctx, 9UL, 2UL, 200UL, 200UL, 1U, 9U ); /* only 1 of 2 fragments */
  FD_TEST( ctx->builder->midpoint_tick!=LONG_MAX );

  /* An expired bundle must not disable the midpoint timeout. */
  fd_pack_expire_before( ctx->pack, 2000UL );
  ctx->block_height = 1000UL;
  inject_bundle_txn( ctx, 10UL, 1UL, 200UL, 200UL, 1U, 10U );
  FD_TEST( ctx->builder->midpoint_tick!=LONG_MAX );

  /* A rejected Jito bundle must not start mid-bundle after fallback. */
  ctx->block_height = 3000UL;
  inject_bundle_txn( ctx, 14UL, 2UL, 0UL, 0UL, 1U, 14U );
  FD_TEST( !ctx->current_bundle->bundle );
  ctx->builder->midpoint_tick = fd_tickcount() - 1L;
  int busy = 0;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( !ctx->builder->sched_enabled );
  inject_bundle_txn( ctx, 14UL, 2UL, 0UL, 0UL, 1U, 15U );
  FD_TEST( !ctx->current_bundle->bundle && !fd_pack_avail_txn_cnt( ctx->pack ) );

  inject_bundle_txn( ctx, 12UL, 1UL, 0UL, 0UL, 1U, 12U );
  inject_bundle_txn( ctx,  0UL, 0UL, 0UL, 0UL, 1U, 13U );
  ulong late_id = 0xdedcba980000000bUL;
  inject_bundle_txn( ctx, late_id, 1UL, 200UL, 200UL, 0U, 11U );
  FD_TEST( ctx->builder->midpoint_tick!=LONG_MAX );
  FD_TEST( builder_schedule_flags( ctx, 0, fd_tickcount(), normal )==normal );
  FD_TEST( builder_schedule_flags( ctx, 1, fd_tickcount(), normal )==normal );
  expect_schedule( ctx, 1UL, 0UL,     12U, FD_TXN_P_FLAGS_BUNDLE );
  expect_schedule( ctx, 1UL, late_id, 11U, FD_TXN_P_FLAGS_BLOCK_ENGINE );
  expect_schedule( ctx, 1UL, 0UL,     13U, 0U );
  expect_schedule( ctx, 0UL, 0UL,      0U, 0U );
}

static void
test_disconnect_fallback( void ) {
  FD_LOG_NOTICE(( "TEST disconnect fallback" ));
  int const normal = FD_PACK_SCHEDULE_BUNDLE | FD_PACK_SCHEDULE_TXN;
  test_pack_tile_init( test_ctx );
  fd_pack_ctx_t * ctx    = test_ctx;
  ulong *         active = (ulong *)ctx->builder->engine_active_fseq;
  ctx->leader_slot            = 300UL;
  ctx->builder->sched_enabled = 1;
  inject_bundle_txn( ctx, 21UL, 1UL, 300UL, 300UL, 1U, 21U );
  FD_TEST( ctx->builder->midpoint_tick==LONG_MAX );
  insert_initializer( ctx, 22U );
  fd_fseq_update( active, 0UL );
  /* A frag before the credit poll still sees builder mode. */
  inject_bundle_txn( ctx, 25UL, 1UL, 0UL, 0UL, 1U, 25U );
  FD_TEST( ctx->builder->sched_enabled && fd_pack_avail_txn_cnt( ctx->pack )==2UL );
  int busy = 0;
  after_credit( ctx, NULL, NULL, &busy );
  inject_bundle_txn( ctx, 23UL, 1UL, 0UL, 0UL, 1U, 23U );
  FD_TEST( !ctx->builder->sched_enabled && ctx->crank->ib_inserted );
  fd_pack_set_rotation_end_ns( ctx->pack, LONG_MIN );
  inject_bundle_txn( ctx, 24UL, 1UL, 0UL, 0UL, 1U, 24U );
  fd_pack_set_rotation_end_ns( ctx->pack, LONG_MAX );
  inject_bundle_txn( ctx, 26UL, 2UL, 0UL, 0UL, 1U, 26U );

  /* Keep Jito in both queues, the pending crank, and partial. */
  fd_fseq_update( active, 1UL );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( !ctx->builder->sched_enabled );
  inject_bundle_txn( ctx, 26UL, 2UL, 0UL, 0UL, 1U, 27U );
  FD_TEST( ctx->crank->ib_inserted && fd_pack_avail_txn_cnt( ctx->pack )==6UL );
  FD_TEST( builder_schedule_flags( ctx, 0, fd_tickcount(), normal )==normal );
  FD_TEST( builder_schedule_flags( ctx, 1, fd_tickcount(), normal )==normal );
}

static void
test_crank_memo( void ) {
  FD_LOG_NOTICE(( "TEST crank memo follows scheduling mode at generation" ));
  test_pack_tile_init( test_ctx );
  fd_pack_ctx_t * ctx = test_ctx;
  ctx->leader_slot            = 300UL;
  ctx->slot_max_microblocks   = 4096UL;
  ctx->builder->sched_enabled = 1;
  ctx->crank->enabled         = 1;
  fd_memcpy( ctx->crank->block_engine_memo, "FBA", 4UL );

  /* The null builder pubkey makes generation fail so we can retry the
     same bundle after disconnecting. */
  inject_bundle_txn( ctx, 21UL, 1UL, 300UL, 300UL, 1U, 21U );
  int busy = 0;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->crank->metrics[ 2 ]==1UL );
  FD_TEST( fd_memeq( ctx->crank->gen->crank2->memo.memo, "FBA", 3UL ) );
  FD_TEST( fd_memeq( ctx->crank->gen->crank3->memo.memo, "FBA", 3UL ) );

  fd_fseq_update( (ulong *)ctx->builder->engine_active_fseq, 0UL );
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->crank->metrics[ 2 ]==2UL );
  FD_TEST( fd_memeq( ctx->crank->gen->crank2->memo.memo, "PRF", 3UL ) );
  FD_TEST( fd_memeq( ctx->crank->gen->crank3->memo.memo, "PRF", 3UL ) );
}

static void
test_crank_retry( void ) {
  FD_LOG_NOTICE(( "TEST failed crank clears readiness until retry" ));
  test_pack_tile_init( test_ctx );
  fd_pack_ctx_t * ctx = test_ctx;
  ctx->leader_slot          = 300UL;
  ctx->slot_max_microblocks = 4096UL;
  ctx->crank->enabled       = 1;

  /* Pack is already ready, but the next bundle's null builder pubkey
     makes crank generation fail.  The bundle must remain peekable. */
  inject_bundle_txn( ctx, 21UL, 1UL, 0UL, 0UL, 1U, 21U );
  int busy = 0;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->crank->metrics[ 2 ]==1UL );
  expect_schedule( ctx, 0UL, 0UL, 0U, 0U );
  FD_TEST( fd_pack_peek_bundle_meta( ctx->pack ) );

  /* A successful retry unblocks the original bundle. */
  insert_initializer( ctx, 22U );
  expect_schedule( ctx, 1UL, 0UL, 22U, FD_TXN_P_FLAGS_BUNDLE | FD_TXN_P_FLAGS_INITIALIZER_BUNDLE );
  expect_schedule( ctx, 0UL, 0UL,  0U, 0U );
  fd_pack_rebate_t rebate = { .ib_result=1 };
  fd_pack_rebate_cus( ctx->pack, &rebate );
  expect_schedule( ctx, 1UL, 0UL, 21U, FD_TXN_P_FLAGS_BUNDLE );
}

static void
test_builder_scheduling( void ) {
  FD_LOG_NOTICE(( "TEST builder bundle order and local scheduling thresholds" ));
  test_pack_tile_init( test_ctx );
  fd_pack_ctx_t * ctx = test_ctx;
  ctx->leader_slot            = 300UL;
  ctx->builder->sched_enabled = 1;
  int const  normal  = FD_PACK_SCHEDULE_BUNDLE | FD_PACK_SCHEDULE_TXN;
  uint const builder = FD_TXN_P_FLAGS_BUNDLE | FD_TXN_P_FLAGS_BLOCK_ENGINE;
  ulong const first  = 0xaaaaaaaa00000015UL;
  ulong const second = 0xbbbbbbbb00000017UL;
  ulong const third  = 0xcccccccc00000019UL;
  inject_bundle_txn( ctx, first, 2UL, 300UL, 300UL, 1U, 21U );
  inject_bundle_txn( ctx, first, 2UL, 300UL, 300UL, 1U, 22U );
  FD_TEST( ctx->builder->midpoint_tick==LONG_MAX );

  fd_pack_set_rotation_end_ns( ctx->pack, LONG_MIN );
  inject_bundle_txn( ctx, second, 1UL, 300UL, 300UL, 1U, 23U );
  fd_pack_set_rotation_end_ns( ctx->pack, LONG_MAX );
  inject_bundle_txn( ctx, 32UL,  2UL, 300UL, 300UL, 1U, 32U ); /* incomplete */
  inject_bundle_txn( ctx, 33UL,  1UL, 299UL, 299UL, 1U, 33U ); /* stale, but still a new bundle */
  FD_TEST( !ctx->current_bundle->bundle );
  inject_bundle_txn( ctx, third, 2UL, 300UL, 300UL, 1U, 25U );
  inject_bundle_txn( ctx,  0UL,  0UL,   0UL,   0UL, 1U, 28U );
  int busy = 0;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( builder_schedule_flags( ctx, 0, fd_tickcount(), normal )==FD_PACK_SCHEDULE_BUNDLE );
  FD_TEST( builder_schedule_flags( ctx, 1, fd_tickcount(), normal )==0 );
  inject_bundle_txn( ctx, third, 2UL, 300UL, 300UL, 1U, 26U );
  inject_bundle_txn( ctx, 27UL,  1UL,   0UL,   0UL, 1U, 27U ); /* Jito still barred */
  block_builder_info_t const * head = fd_pack_peek_bundle_meta( ctx->pack );
  FD_TEST( head && head->bundle_id==first && head->commission==21UL );
  /* A fresh crank precedes builder work, never carries a submission
     ID and must complete before any of its target bundles can run. */
  insert_initializer( ctx, 30U );
  FD_TEST( !fd_pack_peek_bundle_meta( ctx->pack ) );
  expect_schedule( ctx, 1UL, 0UL, 30U, FD_TXN_P_FLAGS_BUNDLE | FD_TXN_P_FLAGS_INITIALIZER_BUNDLE );
  expect_schedule( ctx, 0UL, 0UL,  0U, 0U );
  fd_pack_rebate_t rebate = { .ib_result=1 };
  fd_pack_rebate_cus( ctx->pack, &rebate );
  expect_schedule( ctx, 2UL, first,  21U, builder );
  expect_schedule( ctx, 1UL, second, 23U, builder );
  expect_schedule( ctx, 2UL, third,  25U, builder );
  expect_schedule( ctx, 0UL, 0UL,     0U, 0U ); /* ordinary traffic must wait */

  /* Either threshold alone can allow local transactions. */
  ctx->builder->local_cus = ctx->limits.slot_max_cost - fd_pack_current_block_cost( ctx->pack );
  FD_TEST( builder_schedule_flags( ctx, 1, fd_tickcount(), normal )==0 );
  ctx->builder->local_cus++;
  FD_TEST( builder_schedule_flags( ctx, 1, fd_tickcount(), normal )==FD_PACK_SCHEDULE_TXN );
  ctx->builder->local_cus        = 0UL;
  ctx->builder->local_start_tick = fd_tickcount() - 1L;
  ctx->builder->leader_next_slot = 1;
  FD_TEST( builder_schedule_flags( ctx, 0, fd_tickcount(), normal )==FD_PACK_SCHEDULE_BUNDLE );
  FD_TEST( builder_schedule_flags( ctx, 1, fd_tickcount(), normal )==0                       );
  ctx->builder->leader_next_slot = 0;
  FD_TEST( builder_schedule_flags( ctx, 1, fd_tickcount(), normal )==FD_PACK_SCHEDULE_TXN );
  expect_schedule( ctx, 1UL, 0UL,    28U, 0U );
  FD_TEST( !fd_pack_avail_txn_cnt( ctx->pack ) );
}

/* With room for only one more microblock, a two-member bundle cannot
   fit.  Once deferred, a smaller bundle behind it can pass whether the
   deferred bundle came from Jito or a block engine.  Peek must match
   dispatch. */
static void
test_deferred_bundle_order( void ) {
  FD_LOG_NOTICE(( "TEST deferred bundle eligibility for crank and scheduler" ));
  ulong const first  = 0xeeeeeeee00000021UL;
  ulong const second = 0xffffffff00000023UL;
  for( int first_is_builder=0; first_is_builder<=1; first_is_builder++ ) {
    test_pack_tile_init( test_ctx );
    fd_pack_ctx_t * ctx = test_ctx;
    ctx->leader_slot            = 300UL;
    ctx->builder->sched_enabled = first_is_builder;
    ulong slot = first_is_builder ? 300UL : 0UL;
    inject_bundle_txn( ctx, first,  2UL, slot,  slot,  1U, 33U );
    inject_bundle_txn( ctx, first,  2UL, slot,  slot,  1U, 34U );
    inject_bundle_txn( ctx, second, 1UL, 300UL, 300UL, 1U, 35U );
    fd_pack_limits_t lim[1];
    fd_pack_get_block_limits( ctx->pack, NULL, lim );
    lim->max_microblocks_per_block = 1UL;
    fd_pack_set_block_limits( ctx->pack, lim );
    block_builder_info_t const * head = fd_pack_peek_bundle_meta( ctx->pack );
    FD_TEST( head && head->commission==33UL );
    ulong attempts = 0UL;
    do {
      FD_TEST( ++attempts<=256UL );
      expect_schedule( ctx, 0UL, 0UL, 0U, 0U );
      head = fd_pack_peek_bundle_meta( ctx->pack );
    } while( head && head->commission==33UL );
    FD_TEST( head && head->bundle_id==second && head->commission==35UL );
    expect_schedule( ctx, 1UL, second, 35U, FD_TXN_P_FLAGS_BUNDLE | FD_TXN_P_FLAGS_BLOCK_ENGINE );
    FD_TEST( fd_pack_avail_txn_cnt( ctx->pack )==2UL );
  }
}

static void
test_unconfirmed_parent_hold( void ) {
  FD_LOG_NOTICE(( "TEST builder holds bundles until parent is confirmed" ));
  test_pack_tile_init( test_ctx );
  fd_pack_ctx_t * ctx = test_ctx;
  ctx->leader_slot             = 301UL;
  ctx->slot_max_microblocks    = 4096UL;
  ctx->builder->sched_enabled  = 1;
  ctx->slot_parent_unconfirmed = 1;
  ctx->crank->enabled          = 1;
  inject_bundle_txn( ctx, 0xaaaa000000000001UL, 1UL, 301UL, 301UL, 1U, 41U );

  int busy = 0;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( !busy && !ctx->crank->metrics[ 2 ] && fd_pack_avail_txn_cnt( ctx->pack )==1UL );

  ctx->slot_parent_unconfirmed = 0;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( busy && ctx->crank->metrics[ 2 ]==1UL );
  fd_pack_set_initializer_bundles_ready( ctx->pack, 1 );
  expect_schedule( ctx, 1UL, 0xaaaa000000000001UL, 41U, FD_TXN_P_FLAGS_BUNDLE | FD_TXN_P_FLAGS_BLOCK_ENGINE );
  FD_TEST( !fd_pack_avail_txn_cnt( ctx->pack ) );
}

static void
test_crank_failed_fallback( void ) {
  FD_LOG_NOTICE(( "TEST failed tip crank falls back to local packing" ));
  test_pack_tile_init( test_ctx );
  fd_pack_ctx_t * ctx = test_ctx;
  ctx->leader_slot             = 302UL;
  ctx->leader_bank_seq         = 7UL;
  ctx->use_consumed_cus        = 1;
  ctx->builder->sched_enabled  = 1;
  ctx->in_kind[ 1 ]            = IN_KIND_EXECLE;
  fd_pack_rebate_t rebate[1] __attribute__((aligned(FD_CHUNK_ALIGN))) = {{ .ib_result = -1 }};
  ctx->in[ 1 ].mem             = fd_type_pun( rebate );
  ctx->in[ 1 ].chunk0          = 0UL;
  ctx->in[ 1 ].wmark           = 1UL;

  inject_bundle_txn( ctx, 0UL, 0UL, 0UL, 0UL, 0U, 42U );
  FD_TEST( !(builder_schedule_flags( ctx, 0, fd_tickcount(), FD_PACK_SCHEDULE_BUNDLE | FD_PACK_SCHEDULE_TXN ) & FD_PACK_SCHEDULE_TXN) );

  during_frag( ctx, 1UL, 0UL, 7UL, 0UL, sizeof(fd_pack_rebate_t), 0UL );
  after_frag ( ctx, 1UL, 0UL, 7UL, sizeof(fd_pack_rebate_t), 0UL, 0UL, NULL );
  FD_TEST( !ctx->builder->sched_enabled );
  FD_TEST( ctx->builder->slot_result==FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_V_CRANK_FAILED_IDX );
  expect_schedule( ctx, 1UL, 0UL, 42U, 0U );

  /* Crank creation failure also falls back to local packing. */
  test_pack_tile_init( test_ctx );
  ctx->leader_slot            = 303UL;
  ctx->slot_max_microblocks   = 4096UL;
  ctx->builder->sched_enabled = 1;
  ctx->builder->slot_result   = FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_V_COMPLETED_IDX;
  ctx->crank->enabled         = 1;
  inject_bundle_txn( ctx, 43UL, 1UL, 303UL, 303UL, 1U, 43U );
  inject_bundle_txn( ctx,  0UL, 0UL,   0UL,   0UL, 0U, 44U );
  int busy = 0;
  after_credit( ctx, NULL, NULL, &busy );
  FD_TEST( ctx->crank->metrics[ 2 ]==1UL && !ctx->builder->sched_enabled );
  FD_TEST( ctx->builder->slot_result==FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_V_CRANK_FAILED_IDX );
  expect_schedule( ctx, 1UL, 0UL, 44U, 0U );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_metrics_register( (ulong *)fd_metrics_new( metrics_scratch, 0UL ) );

  test_leader_state();
  test_slot_rollover_admission();
  test_midpoint_fallback_sticks();
  test_disconnect_fallback();
  test_crank_memo();
  test_crank_retry();
  test_builder_scheduling();
  test_deferred_bundle_order();
  test_unconfirmed_parent_hold();
  test_crank_failed_fallback();
  free( pack_mem );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
