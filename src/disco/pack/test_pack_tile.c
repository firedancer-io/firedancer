#define FD_TILE_TEST
#include "fd_pack_tile.c"
#include "../../ballet/txn/fd_txn.h"
#include <stdlib.h>

static uchar metrics_scratch[ FD_METRICS_FOOTPRINT( 0 ) ] __attribute__((aligned(FD_METRICS_ALIGN)));
static fd_pack_ctx_t test_ctx[1];
static void *        pack_mem;
static uchar         resolv_dcache[ 65536 ] __attribute__((aligned(FD_CHUNK_ALIGN)));
static ulong         active_fseq[ FD_FSEQ_FOOTPRINT/sizeof(ulong) ] __attribute__((aligned(FD_FSEQ_ALIGN)));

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
  fd_pack_set_initializer_bundles_ready( ctx->pack );
  fd_pack_set_rotation_end_ns( ctx->pack, LONG_MAX );
  ctx->limits.slot_max_cost                     = lim->max_cost_per_block;
  ctx->limits.slot_max_write_cost_per_acct      = lim->max_write_cost_per_acct;
  ctx->limits.slot_max_allocated_data_per_block = lim->max_allocated_data_per_block;
  fd_histf_join( fd_metrics_histf_new_ns( ctx->insert_duration, FD_MHIST_EDGES_NS( PACK, TXN_INSERT_DURATION_NANOS ) ) );
  fd_clock_tile_init( ctx->clock );
  ctx->in_kind[ 0 ] = IN_KIND_RESOLV;
  ctx->in[ 0 ].mem    = (fd_wksp_t *)resolv_dcache;
  ctx->in[ 0 ].chunk0 = 0UL;
  ctx->in[ 0 ].wmark  = 16UL;
  ctx->builder_active        = fd_fseq_join( fd_fseq_new( active_fseq, 1UL ) );
  ctx->builder_is_exclusive  = 1;
  ctx->leader_slot           = ULONG_MAX;
  ctx->block_height          = 1000UL;
  ctx->builder_midpoint_tick = LONG_MAX;
  ctx->builder_slot_end_tick = LONG_MAX;
}

static void
inject_bundle_txn( fd_pack_ctx_t * ctx,
                   ulong           bundle_id,
                   ulong           bundle_txn_cnt,
                   ulong           min_slot,
                   ulong           max_slot,
                   uchar           atomic,
                   uchar           uniq_byte ) {
  /* Minimal valid legacy Solana transaction with 1 signature, 2 accounts,
     1 System-program-free instruction */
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

/* Check the actual selected members and the metadata returned to execle. */
static void
expect_schedule( fd_pack_ctx_t * ctx,
                 ulong           cnt,
                 ulong           bundle_id,
                 uchar           first_sig,
                 uint            bundle_flags ) {
  fd_txn_e_t out[ FD_PACK_MAX_TXN_PER_BUNDLE ];
  block_builder_info_t meta;
  memset( &meta, 0xff, sizeof(meta) );
  long now = fd_tickcount();
  builder_sync_mode( ctx, now );
  int flags = builder_schedule_flags( ctx, 0, now, FD_PACK_SCHEDULE_BUNDLE | FD_PACK_SCHEDULE_TXN );
  FD_TEST( fd_pack_schedule_next_microblock( ctx->pack, CUS_PER_MICROBLOCK, 0UL, flags, out, &meta )==cnt );
  if( !cnt ) return;
  FD_TEST( meta.bundle_id==bundle_id );
  FD_TEST( meta.commission==(bundle_flags ? (ulong)first_sig : 0UL) );
  for( ulong i=0UL; i<cnt; i++ ) {
    FD_TEST( out[i].txnp->payload[1]==(uchar)(first_sig+i) );
    FD_TEST( (out[i].txnp->flags & (FD_TXN_P_FLAGS_BUNDLE | FD_TXN_P_FLAGS_INITIALIZER_BUNDLE | FD_TXN_P_FLAGS_BLOCK_ENGINE | FD_TXN_P_FLAGS_NO_REVERT))==bundle_flags );
  }
  fd_pack_microblock_complete( ctx->pack, 0UL );
}

/* Use the preceding parsed transaction as a template for a queued crank. */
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
  block_builder_info_t meta = { .commission=sig, .bundle_id=0UL };
  ulong deleted;
  FD_TEST( fd_pack_insert_bundle_fini( ctx->pack, bundle, 1UL, ctx->block_height, 1, &meta, &deleted )>=0 );
  ctx->crank->enabled     = 1;
  ctx->crank->ib_inserted = 1;
}

static void
test_leader_state( void ) {
  FD_LOG_NOTICE(( "TEST leader state at slot start, on resume, and after an overrun" ));
  test_pack_tile_init( test_ctx );
  fd_pack_ctx_t * ctx = test_ctx;
  fd_pack_leader_state_t state[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_pack_resume_t       resume[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_frag_meta_t meta[2];
  ulong min_cr = 2UL;
  fd_stem_context_t stem = { .mcaches             = (fd_frag_meta_t *[]){ meta, meta+1 },
                             .depths              = (ulong []){ 1UL, 1UL },
                             .seqs                = (ulong []){ 0UL, 0UL },
                             .cr_avail            = (ulong []){ 2UL, 2UL },
                             .min_cr_avail        = &min_cr,
                             .cr_decrement_amount = 1U,
                             .out_reliable        = (int []){ 0, 1 } };
  ctx->bundle_out.mem       = fd_type_pun( state );
  ctx->poh_out.mem          = fd_type_pun( resume );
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
                                               .limits = { .slot_max_cost                = ctx->limits.slot_max_cost,
                                                           .slot_max_write_cost_per_acct = ctx->limits.slot_max_write_cost_per_acct,
                                                           .slot_max_data_shreds         = FD_SHRED_BLK_MAX,
                                                           .slot_max_v1_account_locks    = MAX_TX_ACCOUNT_LOCKS_V0 } };
  after_frag( ctx, 0UL, 0UL, REPLAY_SIG_BECAME_LEADER, sizeof(fd_became_leader_t), 0UL, 0UL, &stem );
  FD_TEST( stem.seqs[0]==1UL && stem.seqs[1]==0UL );
  FD_TEST( meta[0].sig==100UL && meta[0].sz==sizeof(*state) );
  FD_TEST( state->slot==100UL && state->slot_start_ns==start_ns && state->slot_end_ns==end_ns );
  FD_TEST( state->tick==64UL && state->cus_remaining==ctx->max_cost_per_block );

  /* Resume publishes the new deadline in the same callback as the PoH marker. */
  ctx->parent_switch = FD_PACK_PARENT_SWITCH_DRAINED;
  *ctx->update_parent_bank = *ctx->_became_leader;
  ctx->update_parent_bank->slot_end_ns = end_ns+1000000000L;
  int poll_in = 1;
  int busy    = 0;
  after_credit( ctx, &stem, &poll_in, &busy );
  FD_TEST( stem.seqs[0]==2UL && stem.seqs[1]==1UL && min_cr==1UL );
  FD_TEST( meta[1].sz==sizeof(*resume) && resume->slot==100UL );
  FD_TEST( state->slot_start_ns==start_ns && state->slot_end_ns==end_ns+1000000000L );

  /* An overrun can overwrite the staged replay message before a periodic update. */
  memset( ctx->_became_leader, 0, sizeof(*ctx->_became_leader) );
  memset( state, 0, sizeof(*state) );
  publish_leader_state( ctx, &stem, ctx->leader_state_next_tick );
  FD_TEST( stem.seqs[0]==3UL && meta[0].sig==100UL );
  FD_TEST( state->slot==100UL && state->slot_start_ns==start_ns && state->slot_end_ns==end_ns+1000000000L );
  FD_TEST( state->tick==64UL && state->cus_remaining==ctx->max_cost_per_block );
}

static void
test_slot_rollover_admission( void ) {
  FD_LOG_NOTICE(( "TEST slot rollover admission and dispatch (exact vs max_slot)" ));
  test_pack_tile_init( test_ctx );
  fd_pack_ctx_t * ctx = test_ctx;
  uint const builder = FD_TXN_P_FLAGS_BUNDLE | FD_TXN_P_FLAGS_BLOCK_ENGINE;

  /* No block-engine work while not leader.  Exact targets must match. */
  inject_bundle_txn( ctx, 1UL, 2UL, 0UL, ULONG_MAX, 1U, 1U );
  FD_TEST( !ctx->current_bundle->bundle );
  ctx->leader_slot = 100UL;
  inject_bundle_txn( ctx, 1UL, 2UL, 0UL, ULONG_MAX, 1U, 2U ); /* tail of rejected bundle */
  FD_TEST( !ctx->current_bundle->bundle && !fd_pack_avail_txn_cnt( ctx->pack ) );
  inject_bundle_txn( ctx, 2UL, 1UL, 101UL, 101UL, 1U, 2U );
  FD_TEST( !fd_pack_avail_txn_cnt( ctx->pack ) && !ctx->builder_seen );
  inject_bundle_txn( ctx, 3UL, 1UL, 100UL, 100UL, 1U, 3U );
  FD_TEST( fd_pack_avail_txn_cnt( ctx->pack )==1UL && ctx->builder_seen );

  /* Queue ordinary and Jito work during a disconnect.  Also leave a
     partial builder submission whose [min_slot, max_slot] includes the
     next slot. */
  fd_fseq_update( (ulong *)ctx->builder_active, 0UL );
  inject_bundle_txn( ctx, 4UL, 1UL,   0UL,   0UL, 1U, 4U );
  inject_bundle_txn( ctx, 0UL, 0UL,   0UL,   0UL, 1U, 5U );
  inject_bundle_txn( ctx, 6UL, 2UL,   0UL, 103UL, 1U, 6U );
  FD_TEST( fd_pack_avail_txn_cnt( ctx->pack )==3UL && ctx->current_bundle->bundle );
  end_leader_slot( ctx, fd_tickcount() );
  FD_TEST( fd_pack_avail_txn_cnt( ctx->pack )==2UL && !ctx->current_bundle->bundle );

  /* Keep the identical block height: it is the leader slot, not a
     change in blockhash age, that expires queued and partial work. */
  ctx->leader_slot = 101UL;
  inject_bundle_txn( ctx, 6UL, 2UL,   0UL, 103UL, 1U, 7U ); /* old tail */
  inject_bundle_txn( ctx, 7UL, 1UL, 100UL, 100UL, 1U, 8U ); /* stale exact slot */
  FD_TEST( fd_pack_avail_txn_cnt( ctx->pack )==2UL && !ctx->builder_seen );
  expect_schedule( ctx, 1UL, 0UL, 4U, FD_TXN_P_FLAGS_BUNDLE );
  expect_schedule( ctx, 1UL, 0UL, 5U, 0U );
  inject_bundle_txn( ctx, 8UL, 1UL, 101UL, 101UL, 1U, 9U );
  expect_schedule( ctx, 1UL, 8UL, 9U, builder );

  /* Upper-bound work [0, max_slot] is admitted before or at max_slot, never after. */
  inject_bundle_txn( ctx, 9UL, 1UL,   0UL, 103UL, 1U, 10U );
  expect_schedule( ctx, 1UL, 9UL, 10U, builder );
  end_leader_slot( ctx, fd_tickcount() );
  ctx->leader_slot = 103UL;
  inject_bundle_txn( ctx, 10UL, 1UL,  0UL, 103UL, 1U, 11U );
  expect_schedule( ctx, 1UL, 10UL, 11U, builder );
  end_leader_slot( ctx, fd_tickcount() );
  ctx->leader_slot = 104UL;
  inject_bundle_txn( ctx, 11UL, 1UL,  0UL, 103UL, 1U, 12U );
  expect_schedule( ctx, 0UL, 0UL, 0U, 0U );
  FD_TEST( !ctx->builder_seen );
}

static void
test_midpoint_fallback_sticks( void ) {
  FD_LOG_NOTICE(( "TEST midpoint fallback sticks after incomplete/rejected/late bundles" ));
  test_pack_tile_init( test_ctx );
  fd_pack_ctx_t * ctx = test_ctx;
  int const normal = FD_PACK_SCHEDULE_BUNDLE | FD_PACK_SCHEDULE_TXN;

  /* Case 1: incomplete multi-txn bundle before midpoint does NOT set builder_seen */
  ctx->leader_slot                 = 200UL;
  ctx->builder_midpoint_tick       = fd_tickcount() + (long)1e12;
  ctx->builder_slot_end_tick       = ctx->builder_midpoint_tick + (long)1e12;
  ctx->builder_slot_end_pack_local = 0;
  ctx->builder_seen                = 0;
  inject_bundle_txn( ctx, 9UL, 2UL, 200UL, 200UL, 1U, 9U ); /* only 1 of 2 fragments */
  FD_TEST( !ctx->builder_seen );

  /* Complete bundle rejected by pack (expired block_height) before midpoint
     also does NOT set builder_seen */
  fd_pack_expire_before( ctx->pack, 2000UL );
  ctx->block_height = 1000UL;
  inject_bundle_txn( ctx, 10UL, 1UL, 200UL, 200UL, 1U, 10U );
  FD_TEST( !ctx->builder_seen );

  /* Queue Jito and ordinary traffic during a disconnect.  A reconnect
     after midpoint cannot reclaim a slot without an on-time submission. */
  fd_fseq_update( (ulong *)ctx->builder_active, 0UL );
  ctx->block_height = 3000UL;
  inject_bundle_txn( ctx, 12UL, 1UL, 0UL, 0UL, 1U, 12U );
  inject_bundle_txn( ctx,  0UL, 0UL, 0UL, 0UL, 1U, 13U );
  ctx->builder_midpoint_tick = fd_tickcount() - 1L;
  fd_fseq_update( (ulong *)ctx->builder_active, 1UL );
  ulong late_id = 0xdedcba980000000bUL;
  inject_bundle_txn( ctx, late_id, 1UL, 200UL, 200UL, 0U, 11U );
  FD_TEST( !ctx->builder_seen );
  FD_TEST( builder_schedule_flags( ctx, 0, fd_tickcount(), normal )==normal );
  FD_TEST( builder_schedule_flags( ctx, 1, fd_tickcount(), normal )==normal );
  expect_schedule( ctx, 1UL, 0UL,     12U, FD_TXN_P_FLAGS_BUNDLE );
  expect_schedule( ctx, 1UL, late_id, 11U, FD_TXN_P_FLAGS_NO_REVERT | FD_TXN_P_FLAGS_BLOCK_ENGINE );
  expect_schedule( ctx, 1UL, 0UL,     13U, 0U );
  expect_schedule( ctx, 0UL, 0UL,      0U, 0U );

  /* A multi-txn Jito bundle whose first fragment was rejected before
     midpoint must not start a partial bundle if midpoint passes before
     the remaining fragments arrive. */
  ctx->builder_midpoint_tick = fd_tickcount() + (long)1e12;
  ctx->builder_seen          = 0;
  inject_bundle_txn( ctx, 14UL, 2UL, 0UL, 0UL, 1U, 14U );
  FD_TEST( !ctx->current_bundle->bundle );
  ctx->builder_midpoint_tick = fd_tickcount() - 1L;
  inject_bundle_txn( ctx, 14UL, 2UL, 0UL, 0UL, 1U, 15U );
  FD_TEST( !ctx->current_bundle->bundle );
  FD_TEST( !fd_pack_avail_txn_cnt( ctx->pack ) );
}

static void
test_queued_jito_purged_on_takeover( void ) {
  FD_LOG_NOTICE(( "TEST mixed pending bundles on reconnect before and after midpoint" ));
  int const  normal  = FD_PACK_SCHEDULE_BUNDLE | FD_PACK_SCHEDULE_TXN;
  uint const builder = FD_TXN_P_FLAGS_BUNDLE | FD_TXN_P_FLAGS_BLOCK_ENGINE;
  for( int late=0; late<=1; late++ ) {
    test_pack_tile_init( test_ctx );
    fd_pack_ctx_t * ctx    = test_ctx;
    ulong *         active = (ulong *)ctx->builder_active;
    ctx->leader_slot = 300UL;
    fd_memcpy( ctx->crank->block_engine_memo, "FBA", 4UL );
    ulong const first  = 0xaaaaaaaa00000015UL;
    ulong const second = 0xbbbbbbbb00000017UL;
    ulong const third  = 0xcccccccc00000019UL;
    inject_bundle_txn( ctx, first, 2UL, 300UL, 300UL, 1U, 21U );
    inject_bundle_txn( ctx, first, 2UL, 300UL, 300UL, 1U, 22U );
    FD_TEST( ctx->builder_seen );

    /* While disconnected, queue Jito on both sides of another builder
       submission, an obsolete crank, and an unfinished builder bundle. */
    fd_fseq_update( active, 0UL );
    inject_bundle_txn( ctx, 20UL,   1UL,   0UL,   0UL, 1U, 20U );
    FD_TEST( fd_memeq( ctx->crank->gen->crank2->memo.memo, "PRF", 3UL ) );
    FD_TEST( fd_memeq( ctx->crank->gen->crank3->memo.memo, "PRF", 3UL ) );
    fd_pack_set_rotation_end_ns( ctx->pack, LONG_MIN ); /* Jito goes to the tip-ranked queue; builder stays FIFO. */
    inject_bundle_txn( ctx, second, 1UL, 300UL, 300UL, 1U, 23U );
    inject_bundle_txn( ctx, 24UL,   1UL,   0UL,   0UL, 1U, 24U );
    fd_pack_set_rotation_end_ns( ctx->pack, LONG_MAX );
    inject_bundle_txn( ctx,  0UL,   0UL,   0UL,   0UL, 1U, 28U );
    insert_initializer( ctx, 29U );
    inject_bundle_txn( ctx, third,  2UL, 300UL, 300UL, 1U, 25U );
    FD_TEST( fd_pack_avail_txn_cnt( ctx->pack )==7UL );
    if( late ) ctx->builder_midpoint_tick = fd_tickcount() - 1L;
    fd_fseq_update( active, 1UL );
    builder_sync_mode( ctx, fd_tickcount() );
    FD_TEST( fd_memeq( ctx->crank->gen->crank2->memo.memo, "FBA", 3UL ) );
    FD_TEST( fd_memeq( ctx->crank->gen->crank3->memo.memo, "FBA", 3UL ) );
    FD_TEST( !ctx->crank->ib_inserted );
    FD_TEST( fd_pack_avail_txn_cnt( ctx->pack )==4UL );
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
    ctx->builder_slot_end_pack_local = 1;
    ctx->builder_slot_end_tick       = fd_tickcount() - 1L;
    ctx->leader_next_slot            = 1;
    FD_TEST( builder_schedule_flags( ctx, 0, fd_tickcount(), normal )==FD_PACK_SCHEDULE_BUNDLE );
    FD_TEST( builder_schedule_flags( ctx, 1, fd_tickcount(), normal )==0                       );
    ctx->leader_next_slot            = 0;
    FD_TEST( builder_schedule_flags( ctx, 1, fd_tickcount(), normal )==FD_PACK_SCHEDULE_TXN );
    expect_schedule( ctx, 1UL, 0UL,    28U, 0U );
    FD_TEST( !fd_pack_avail_txn_cnt( ctx->pack ) );

    /* A rejected bundle arriving mid-assembly must not clobber a valid
       in-progress bundle. */
    ulong const fourth = 0xaaaaaaaa00000027UL;
    ulong const stale  = 0xbbbbbbbb00000029UL;
    inject_bundle_txn( ctx, fourth, 2UL, 300UL, 300UL, 1U, 31U );
    inject_bundle_txn( ctx, stale,  1UL, 299UL, 299UL, 1U, 33U );
    inject_bundle_txn( ctx, fourth, 2UL, 300UL, 300UL, 1U, 32U );
    expect_schedule( ctx, 2UL, fourth, 31U, builder );
    FD_TEST( !fd_pack_avail_txn_cnt( ctx->pack ) );
  }
}

/* With room for only one more microblock, a two-member bundle cannot
   fit.  A single builder submission can pass deferred Jito, but cannot
   pass an earlier builder submission.  Peek must match dispatch. */
static void
test_deferred_bundle_order( void ) {
  FD_LOG_NOTICE(( "TEST deferred bundle eligibility for crank and scheduler" ));
  ulong const first  = 0xeeeeeeee00000021UL;
  ulong const second = 0xffffffff00000023UL;
  for( int first_is_builder=0; first_is_builder<=1; first_is_builder++ ) {
    test_pack_tile_init( test_ctx );
    fd_pack_ctx_t * ctx = test_ctx;
    ctx->leader_slot = 300UL;
    fd_fseq_update( (ulong *)ctx->builder_active, (ulong)first_is_builder );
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
    if( first_is_builder ) {
      FD_TEST( !head );
      expect_schedule( ctx, 0UL, 0UL, 0U, 0U );
      FD_TEST( fd_pack_avail_txn_cnt( ctx->pack )==3UL );
    } else {
      FD_TEST( head && head->bundle_id==second && head->commission==35UL );
      expect_schedule( ctx, 1UL, second, 35U, FD_TXN_P_FLAGS_BUNDLE | FD_TXN_P_FLAGS_BLOCK_ENGINE );
      FD_TEST( fd_pack_avail_txn_cnt( ctx->pack )==2UL );
    }
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_metrics_register( (ulong *)fd_metrics_new( metrics_scratch, 0UL ) );

  test_leader_state();
  test_slot_rollover_admission();
  test_midpoint_fallback_sticks();
  test_queued_jito_purged_on_takeover();
  test_deferred_bundle_order();
  free( pack_mem );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
