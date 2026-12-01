#define FD_TILE_TEST
#include "fd_bundle_tile.c"
#include "../../waltz/grpc/fd_grpc_client_private.h"
#include <stdlib.h>

long
fd_bundle_now( fd_bundle_tile_t const * ctx ) {
  (void)ctx;
  return 1L;
}

/* ---- minimal helpers ------------------------------------------------ */

static void *
mock_replay_wksp_new( void ) {
  ulong alloc_sz = fd_ulong_align_up( 2UL*FD_CHUNK_FOOTPRINT + fd_ulong_max( sizeof(fd_replay_next_leader_t), sizeof(fd_became_leader_t) ), FD_CHUNK_ALIGN );
  void * mem = aligned_alloc( FD_CHUNK_ALIGN, alloc_sz );
  FD_TEST( mem );
  memset( mem, 0, alloc_sz );
  return mem;
}

static fd_bundle_tile_t test_ctx[1];

static void
test_result_footprint( void ) {
  fd_topo_tile_t tile = {0};
  tile.bundle.buf_sz = 32768UL;
  ulong grpc_sz    = fd_grpc_client_footprint( tile.bundle.buf_sz );
  ulong results_sz = FD_BUNDLE_RESULT_MAX*sizeof(fd_bundle_result_t);
  struct {
    int   protocol; /* zero for Jito only */
    ulong client_sz;
    ulong transport_sz;
    ulong results_sz;
  } const cases[] = {
    { 0,                           sizeof(fd_bundle_client_t),   grpc_sz, 0UL        },
    { FD_BUNDLE_PROTOCOL_HARMONIC, sizeof(fd_harmonic_client_t), grpc_sz, 0UL        },
    { FD_BUNDLE_PROTOCOL_BAM,      sizeof(fd_bam_client_t),      grpc_sz, results_sz },
  };
  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    tile.bundle.bundle_url_len        = !cases[ i ].protocol;
    tile.bundle.block_engine_url_len  = !!cases[ i ].protocol;
    tile.bundle.block_engine_protocol = cases[ i ].protocol;
    ulong size = scratch_footprint( &tile );
    ulong used = sizeof(fd_bundle_tile_t) + cases[ i ].client_sz + cases[ i ].transport_sz + cases[ i ].results_sz;
    /* Apart from padding for the client, transport, result ring and end,
       there must be no additional scratch. */
    FD_TEST( size>=used && size-used<4UL*scratch_align() );
  }
}

static void
test_execle_feedback( void ) {
  fd_bundle_tile_t * ctx = test_ctx;
  memset( ctx, 0, sizeof(fd_bundle_tile_t) );
  ctx->results = calloc( FD_BUNDLE_RESULT_MAX, sizeof(fd_bundle_result_t) );
  FD_TEST( ctx->results );

  struct {
    fd_txn_p_t              txn;
    fd_microblock_trailer_t trailer;
  } frag = {0};
  ulong sz = sizeof(fd_txn_p_t) + sizeof(fd_microblock_trailer_t);
  ctx->in[0].kind = IN_KIND_EXECLE_POH;
  ctx->in[0].mem  = fd_type_pun( &frag );

  ulong old_id = 1UL;
  ulong new_id = old_id + FD_BUNDLE_RESULT_MAX;
  fd_bundle_result_t * res = fd_bundle_result_alloc( ctx, old_id, 2UL );
  FD_TEST( res==fd_bundle_result_alloc( ctx, new_id, 2UL ) );
  FD_TEST( ctx->metrics.result_dropped[ FD_METRICS_ENUM_BUNDLE_RESULT_DROP_REASON_V_RING_OVERWRITE_IDX ]==1UL );
  frag.txn.flags                         = FD_TXN_P_FLAGS_EXECUTE_SUCCESS;
  frag.txn.execle_cu.actual_consumed_cus = 50U;
  frag.trailer.bundle_id                 = old_id;
  frag.trailer.bundle_txn_idx            = 1U;
  during_frag( ctx, 0UL, 0UL, 0UL, 0UL, sz, 0UL );
  after_frag( ctx, 0UL, 0UL, 0UL, sz, 0UL, 0UL, NULL );
  FD_TEST( res->bundle_id==new_id && !res->executed );

  /* Overrun: the stem discards the first fragment without calling after_frag. */
  frag.trailer.bundle_id = new_id;
  during_frag( ctx, 0UL, 0UL, 0UL, 0UL, sz, 0UL );
  FD_TEST( !res->executed );
  during_frag( ctx, 0UL, 0UL, 0UL, 0UL, sz-1UL, 0UL );
  after_frag( ctx, 0UL, 0UL, 0UL, sz-1UL, 0UL, 0UL, NULL );
  FD_TEST( !res->executed );

  during_frag( ctx, 0UL, 0UL, 0UL, 0UL, sz, 0UL );
  frag.trailer.bundle_id = 0UL;
  after_frag( ctx, 0UL, 0UL, 0UL, sz, 0UL, 0UL, NULL );
  FD_TEST( res->executed==2U && res->landed==2U && res->cus[1]==50U );
  frag.trailer.bundle_txn_idx = 0U;
  during_frag( ctx, 0UL, 0UL, 0UL, 0UL, sz, 0UL );
  after_frag( ctx, 0UL, 0UL, 0UL, sz, 0UL, 0UL, NULL );
  FD_TEST( res->executed==2U );

  fd_bundle_results_reset( ctx );
  FD_TEST( !res->bundle_id );
  FD_TEST( ctx->metrics.result_dropped[ FD_METRICS_ENUM_BUNDLE_RESULT_DROP_REASON_V_SESSION_RESET_IDX ]==1UL );
  free( ctx->results );
  ctx->results = NULL;
}

static void
inject_replay_frag( fd_bundle_tile_t * ctx,
                    ulong              in_idx,
                    ulong              chunk,
                    ulong              slot,
                    ulong              next_leader_slot ) {
  fd_replay_next_leader_t * next_leader = (fd_replay_next_leader_t *)fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );
  next_leader->slot             = slot;
  next_leader->next_leader_slot = next_leader_slot;

  during_frag( ctx, in_idx, 0UL, REPLAY_SIG_NEXT_LEADER, chunk, sizeof(fd_replay_next_leader_t), 0UL );
  after_frag( ctx, in_idx, 0UL, REPLAY_SIG_NEXT_LEADER, sizeof(fd_replay_next_leader_t), 0UL, 0UL, NULL );
}

/* ---- test: during_frag + after_frag staging/commit ------------------- */

static void
test_replay_frag_ingest( void ) {
  FD_LOG_NOTICE(( "TEST replay frag ingest" ));

  fd_bundle_tile_t * ctx = test_ctx;
  memset( ctx, 0, sizeof(fd_bundle_tile_t) );

  void * wksp = mock_replay_wksp_new();

  ulong const in_idx = 0UL;
  ctx->has_replay_in       = 1;
  ctx->in[ in_idx ].kind   = IN_KIND_REPLAY_OUT;
  ctx->in[ in_idx ].mem    = wksp;
  ctx->in[ in_idx ].chunk0 = 0UL;
  ctx->in[ in_idx ].wmark  = 1UL; /* allow chunk 0 and 1 */

  ctx->next_leader_slot = ULONG_MAX;
  ctx->reset_slot       = ULONG_MAX;

  inject_replay_frag( ctx, in_idx, 0UL, 100UL, 500UL );

  FD_TEST( ctx->next_leader_slot==500UL );
  FD_TEST( ctx->reset_slot==100UL );

  /* Becoming leader resets to the parent of the leader slot, which may
     be behind the slot announced by the last next leader message. */
  inject_replay_frag( ctx, in_idx, 0UL, 1010UL, 1012UL );
  fd_became_leader_t * leader = (fd_became_leader_t *)fd_chunk_to_laddr( wksp, 1UL );
  memset( leader, 0, sizeof(fd_became_leader_t) );
  leader->slot        = 1012UL;
  leader->parent_slot = 1008UL;
  during_frag( ctx, in_idx, 0UL, REPLAY_SIG_BECAME_LEADER, 1UL, sizeof(fd_became_leader_t), 0UL );
  after_frag( ctx, in_idx, 0UL, REPLAY_SIG_BECAME_LEADER, sizeof(fd_became_leader_t), 0UL, 0UL, NULL );
  FD_TEST( ctx->next_leader_slot==1012UL );
  FD_TEST( ctx->reset_slot==1008UL );

  /* Other replay signals should be ignored */
  ulong prev_next = ctx->next_leader_slot;
  ulong prev_rst  = ctx->reset_slot;
  during_frag( ctx, in_idx, 0UL, REPLAY_SIG_SLOT_COMPLETED, 0UL, sizeof(fd_replay_slot_completed_t), 0UL );
  after_frag( ctx, in_idx, 0UL, REPLAY_SIG_SLOT_COMPLETED, sizeof(fd_replay_slot_completed_t), 0UL, 0UL, NULL );
  FD_TEST( ctx->next_leader_slot==prev_next );
  FD_TEST( ctx->reset_slot==prev_rst );

  /* A different in_idx (not replay) should be ignored */
  ctx->in[ 1 ].kind = 0;
  during_frag( ctx, 1UL, 0UL, REPLAY_SIG_NEXT_LEADER, 0UL, sizeof(fd_replay_next_leader_t), 0UL );
  after_frag( ctx, 1UL, 0UL, REPLAY_SIG_NEXT_LEADER, sizeof(fd_replay_next_leader_t), 0UL, 0UL, NULL );
  FD_TEST( ctx->next_leader_slot==prev_next );
  FD_TEST( ctx->reset_slot==prev_rst );

  free( wksp );
}

/* ---- test: maybe_sleep hysteresis ------------------------------------ */

static void
test_maybe_sleep_no_replay( void ) {
  FD_LOG_NOTICE(( "TEST maybe_sleep returns early without replay_in" ));

  fd_bundle_tile_t * ctx = test_ctx;
  memset( ctx, 0, sizeof(fd_bundle_tile_t) );
  ctx->has_replay_in = 0;
  ctx->sleep_mode    = 0;

  /* Should be a no-op when has_replay_in is 0 */
  fd_bundle_tile_maybe_sleep( ctx, 0 );
  FD_TEST( ctx->sleep_mode==0 );
}

static void
test_maybe_sleep_unknown_schedule( void ) {
  FD_LOG_NOTICE(( "TEST maybe_sleep sleeps when leader schedule unknown" ));

  fd_bundle_tile_t * ctx = test_ctx;
  memset( ctx, 0, sizeof(fd_bundle_tile_t) );

  ctx->has_replay_in  = 1;
  ctx->sleep_mode     = 0;
  ctx->sleep_check_ns = 0;

  /* next_leader_slot unknown → should enter sleep */
  ctx->next_leader_slot = ULONG_MAX;
  ctx->reset_slot       = 100UL;
  fd_bundle_tile_maybe_sleep( ctx, 1 );
  FD_TEST( ctx->sleep_mode==1 );

  /* reset_slot unknown → should stay asleep */
  ctx->sleep_mode = 0;
  ctx->sleep_check_ns = 0;
  ctx->next_leader_slot = 100UL;
  ctx->reset_slot       = ULONG_MAX;
  fd_bundle_tile_maybe_sleep( ctx, 1 );
  FD_TEST( ctx->sleep_mode==1 );

  /* Both unknown → should stay asleep */
  ctx->sleep_mode = 0;
  ctx->sleep_check_ns = 0;
  ctx->next_leader_slot = ULONG_MAX;
  ctx->reset_slot       = ULONG_MAX;
  fd_bundle_tile_maybe_sleep( ctx, 1 );
  FD_TEST( ctx->sleep_mode==1 );
}

static void
test_maybe_sleep_far_leader( void ) {
  FD_LOG_NOTICE(( "TEST maybe_sleep enters sleep when leader is far" ));

  fd_bundle_tile_t * ctx = test_ctx;
  memset( ctx, 0, sizeof(fd_bundle_tile_t) );

  ctx->has_replay_in    = 1;
  ctx->sleep_mode       = 0;
  ctx->sleep_check_ns   = 0;

  /* Leader 500 slots away (>450 threshold) → enter sleep */
  ctx->reset_slot       = 100UL;
  ctx->next_leader_slot = 600UL;
  fd_bundle_tile_maybe_sleep( ctx, 1 );
  FD_TEST( ctx->sleep_mode==1 );
}

static void
test_maybe_sleep_close_leader( void ) {
  FD_LOG_NOTICE(( "TEST maybe_sleep stays awake when leader is close" ));

  fd_bundle_tile_t * ctx = test_ctx;
  memset( ctx, 0, sizeof(fd_bundle_tile_t) );

  ctx->has_replay_in    = 1;
  ctx->sleep_mode       = 0;
  ctx->sleep_check_ns   = 0;

  /* Leader 300 slots away (<450 threshold) → stay awake */
  ctx->reset_slot       = 100UL;
  ctx->next_leader_slot = 400UL;
  fd_bundle_tile_maybe_sleep( ctx, 1 );
  FD_TEST( ctx->sleep_mode==0 );
}

static void
test_maybe_sleep_hysteresis( void ) {
  FD_LOG_NOTICE(( "TEST maybe_sleep hysteresis between thresholds" ));

  fd_bundle_tile_t * ctx = test_ctx;
  memset( ctx, 0, sizeof(fd_bundle_tile_t) );

  ctx->has_replay_in    = 1;
  ctx->sleep_mode       = 0;
  ctx->sleep_check_ns   = 0;

  /* Start awake, leader is 425 slots away.
     425 < 450 (sleep threshold) → should stay awake */
  ctx->reset_slot       = 100UL;
  ctx->next_leader_slot = 525UL;
  fd_bundle_tile_maybe_sleep( ctx, 1 );
  FD_TEST( ctx->sleep_mode==0 );

  /* Now push leader to 451 slots away (>450) → enter sleep */
  ctx->sleep_check_ns = 0;
  ctx->next_leader_slot = 551UL;
  fd_bundle_tile_maybe_sleep( ctx, 2 );
  FD_TEST( ctx->sleep_mode==1 );

  /* While sleeping, leader moves to 410 slots away.
     410 > 400 (wake threshold) → stay asleep (hysteresis) */
  ctx->sleep_check_ns = 0;
  ctx->next_leader_slot = 510UL;
  fd_bundle_tile_maybe_sleep( ctx, 3 );
  FD_TEST( ctx->sleep_mode==1 );

  /* Leader moves to 400 slots (<=400 wake threshold) → wake up */
  ctx->sleep_check_ns = 0;
  ctx->next_leader_slot = 500UL;
  fd_bundle_tile_maybe_sleep( ctx, 4 );
  FD_TEST( ctx->sleep_mode==0 );

  /* Now leader is exactly at 450 slots → stay awake (need >450) */
  ctx->sleep_check_ns = 0;
  ctx->next_leader_slot = 550UL;
  fd_bundle_tile_maybe_sleep( ctx, 5 );
  FD_TEST( ctx->sleep_mode==0 );

  /* Leader at 451 → sleep */
  ctx->sleep_check_ns = 0;
  ctx->next_leader_slot = 551UL;
  fd_bundle_tile_maybe_sleep( ctx, 6 );
  FD_TEST( ctx->sleep_mode==1 );
}

static void
test_maybe_sleep_check_interval( void ) {
  FD_LOG_NOTICE(( "TEST maybe_sleep respects check interval" ));

  fd_bundle_tile_t * ctx = test_ctx;
  memset( ctx, 0, sizeof(fd_bundle_tile_t) );

  ctx->has_replay_in    = 1;
  ctx->sleep_mode       = 0;
  ctx->sleep_check_ns   = 0;

  /* Leader far away → should sleep on first check */
  ctx->reset_slot       = 0UL;
  ctx->next_leader_slot = 1000UL;
  fd_bundle_tile_maybe_sleep( ctx, 1 );
  FD_TEST( ctx->sleep_mode==1 );

  /* sleep_check_ns should now be 1 + 5e9 */
  long expected_next = 1 + FD_BUNDLE_SLEEP_CHECK_INTERVAL_NS;
  FD_TEST( ctx->sleep_check_ns==expected_next );

  /* Calling again before interval elapses should be a no-op. */
  ctx->next_leader_slot = 10UL;
  fd_bundle_tile_maybe_sleep( ctx, 2 );
  FD_TEST( ctx->sleep_mode==1 ); /* unchanged, interval not reached */

  /* Advance past interval → check fires, leader close → wake */
  fd_bundle_tile_maybe_sleep( ctx, expected_next + 1 );
  FD_TEST( ctx->sleep_mode==0 );
}

static void
test_replay_triggers_sleep_transition( void ) {
  FD_LOG_NOTICE(( "TEST end-to-end: replay reset messages drive sleep" ));

  fd_bundle_tile_t * ctx = test_ctx;
  memset( ctx, 0, sizeof(fd_bundle_tile_t) );

  void * wksp = mock_replay_wksp_new();

  ulong const in_idx = 0UL;
  ctx->has_replay_in       = 1;
  ctx->in[ in_idx ].kind   = IN_KIND_REPLAY_OUT;
  ctx->in[ in_idx ].mem    = wksp;
  ctx->in[ in_idx ].chunk0 = 0UL;
  ctx->in[ in_idx ].wmark  = 1UL;

  /* Start asleep (mimicking has_replay_in initial state) */
  ctx->next_leader_slot  = ULONG_MAX;
  ctx->reset_slot        = ULONG_MAX;
  ctx->sleep_mode        = 1;
  ctx->sleep_check_ns    = 0;

  /* 1. Replay says: completed_slot=0, next_leader_slot=1000.
        Leader is 1000 slots away (>450) → stay asleep */
  inject_replay_frag( ctx, in_idx, 0UL, 0UL, 1000UL );
  fd_bundle_tile_maybe_sleep( ctx, 1 );
  FD_TEST( ctx->sleep_mode==1 );

  /* 2. Replay says: completed_slot=700, next_leader_slot=1000.
        Leader is 300 slots away (<=400) → wake up */
  inject_replay_frag( ctx, in_idx, 0UL, 700UL, 1000UL );
  ctx->sleep_check_ns = 0;
  fd_bundle_tile_maybe_sleep( ctx, 2 );
  FD_TEST( ctx->sleep_mode==0 );

  /* 3. Replay says: completed_slot=1004, next_leader_slot=2000.
        Leader is 996 slots away (>450) → enter sleep again */
  inject_replay_frag( ctx, in_idx, 0UL, 1004UL, 2000UL );
  ctx->sleep_check_ns = 0;
  fd_bundle_tile_maybe_sleep( ctx, 3 );
  FD_TEST( ctx->sleep_mode==1 );

  /* 4. Replay says: no upcoming leader (ULONG_MAX).
        Should stay asleep. */
  inject_replay_frag( ctx, in_idx, 0UL, 2000UL, ULONG_MAX );
  ctx->sleep_check_ns = 0;
  fd_bundle_tile_maybe_sleep( ctx, 4 );
  FD_TEST( ctx->sleep_mode==1 );

  free( wksp );
}

static void
test_boundary_thresholds( void ) {
  FD_LOG_NOTICE(( "TEST boundary threshold values" ));

  fd_bundle_tile_t * ctx = test_ctx;
  memset( ctx, 0, sizeof(fd_bundle_tile_t) );

  ctx->has_replay_in = 1;

  /* Exactly at sleep threshold (450): awake should stay awake */
  ctx->sleep_mode       = 0;
  ctx->sleep_check_ns   = 0;
  ctx->reset_slot       = 0;
  ctx->next_leader_slot = FD_BUNDLE_SLEEP_THRESHOLD_SLOTS;
  fd_bundle_tile_maybe_sleep( ctx, 1 );
  FD_TEST( ctx->sleep_mode==0 );

  /* One above sleep threshold (451): awake → sleep */
  ctx->sleep_mode       = 0;
  ctx->sleep_check_ns   = 0;
  ctx->next_leader_slot = FD_BUNDLE_SLEEP_THRESHOLD_SLOTS + 1;
  fd_bundle_tile_maybe_sleep( ctx, 2 );
  FD_TEST( ctx->sleep_mode==1 );

  /* Exactly at wake threshold (400): asleep → wake */
  ctx->sleep_mode       = 1;
  ctx->sleep_check_ns   = 0;
  ctx->next_leader_slot = FD_BUNDLE_WAKE_THRESHOLD_SLOTS;
  fd_bundle_tile_maybe_sleep( ctx, 3 );
  FD_TEST( ctx->sleep_mode==0 );

  /* One above wake threshold (401): asleep → stay asleep */
  ctx->sleep_mode       = 1;
  ctx->sleep_check_ns   = 0;
  ctx->next_leader_slot = FD_BUNDLE_WAKE_THRESHOLD_SLOTS + 1;
  fd_bundle_tile_maybe_sleep( ctx, 4 );
  FD_TEST( ctx->sleep_mode==1 );
}

static void
test_saturating_sub( void ) {
  FD_LOG_NOTICE(( "TEST saturating subtraction when reset > leader" ));

  fd_bundle_tile_t * ctx = test_ctx;
  memset( ctx, 0, sizeof(fd_bundle_tile_t) );

  ctx->has_replay_in = 1;

  /* If reset_slot > next_leader_slot, slots_until_leader saturates
     to 0.  This should wake the tile since 0 <= 400. */
  ctx->sleep_mode       = 1;
  ctx->sleep_check_ns   = 0;
  ctx->reset_slot       = 1000UL;
  ctx->next_leader_slot = 500UL;
  fd_bundle_tile_maybe_sleep( ctx, 1 );
  FD_TEST( ctx->sleep_mode==0 );
}

static void
test_block_engine_update( void ) {
  FD_LOG_NOTICE(( "TEST named block engine status" ));

  fd_bundle_tile_t * ctx = test_ctx;
  memset( ctx, 0, sizeof(fd_bundle_tile_t) );

  fd_grpc_client_t     grpc     = { .h2_hs_done = 1 };
  fd_harmonic_client_t harmonic = { .grpc = { .ctx         = ctx,
                                              .grpc_client = &grpc,
                                              .is_ssl      = 0,
                                              .sock        = { .server_fqdn     = "primary",
                                                               .server_fqdn_len = 7UL,
                                                               .server_tcp_port = 1234U,
                                                               .server_ip4_addr = FD_IP4_ADDR( 192, 0, 2, 1 ),
                                                               .connected       = 1 } },
                                    .auther.state  = FD_BUNDLE_AUTH_STATE_DONE_WAIT,
                                    .builder.avail = 1,
                                    .packets_live  = 1,
                                    .bundles_live  = 1 };
  fd_bundle_client_t   jito     = { .grpc = { .ctx         = ctx,
                                              .grpc_client = &grpc,
                                              .is_ssl      = 1,
                                              .sock        = { .server_fqdn     = "secondary",
                                                               .server_fqdn_len = 9UL,
                                                               .server_tcp_port = 443U,
                                                               .server_ip4_addr = FD_IP4_ADDR( 192, 0, 2, 2 ) } },
                                    .auther.state             = FD_BUNDLE_AUTH_STATE_DONE_WAIT,
                                    .builder.avail            = 1,
                                    .packet_subscription_live = 1,
                                    .bundle_subscription_live = 1 };
  ctx->harmonic = &harmonic;
  ctx->jito     = &jito;

  fd_bundle_block_engine_update_t update[1] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_frag_meta_t meta[1];
  fd_stem_context_t stem = { .mcaches      = (fd_frag_meta_t *[]){ meta },
                             .depths       = (ulong []){ 1UL },
                             .seqs         = (ulong []){ 0UL },
                             .out_reliable = (int   []){ 0   } };
  ctx->plugin_out.mem       = fd_type_pun( update );
  ctx->bundle_status_plugin = UCHAR_MAX;

  /* The secondary is down throughout the primary's handshake. */
  FD_TEST( fd_bundle_tile_status( ctx )==FD_BUNDLE_STATE_DISCONNECTED );
  FD_TEST( fd_bundle_tile_publish_block_engine_update( ctx, &stem ) );
  FD_TEST( meta->sz==sizeof(fd_bundle_block_engine_update_t) );
  FD_TEST( meta->sig==FD_BUNDLE_STATE_CONNECTING );
  FD_TEST( !strcmp( update->name,    "harmonic"            ) );
  FD_TEST( !strcmp( update->url,     "http://primary:1234" ) );
  FD_TEST( !strcmp( update->ip_cstr, "192.0.2.1"           ) );
  harmonic.blocks_live = 1;
  FD_TEST( fd_bundle_tile_status( ctx )==FD_BUNDLE_STATE_DISCONNECTED );
  FD_TEST( fd_bundle_tile_publish_block_engine_update( ctx, &stem ) );
  FD_TEST( meta->sig==FD_BUNDLE_STATE_CONNECTED );

  /* Bringing the secondary up must not produce a primary update. */
  jito.grpc.sock.connected = 1;
  FD_TEST( fd_bundle_tile_status( ctx )==FD_BUNDLE_STATE_CONNECTED );
  FD_TEST( !fd_bundle_tile_publish_block_engine_update( ctx, &stem ) );
  FD_TEST( stem.seqs[ 0 ]==2UL );
  harmonic.grpc.sock.connected = 0;
  FD_TEST( fd_bundle_tile_publish_block_engine_update( ctx, &stem ) );
  FD_TEST( meta->sig==FD_BUNDLE_STATE_DISCONNECTED );
  FD_TEST( !strcmp( update->name, "harmonic" ) );

  ctx->sleep_mode = 1;
  FD_TEST( fd_bundle_tile_publish_block_engine_update( ctx, &stem ) );
  FD_TEST( meta->sig==FD_BUNDLE_STATE_SLEEPING );
  ctx->sleep_mode = 0;
  FD_TEST( fd_bundle_tile_publish_block_engine_update( ctx, &stem ) );
  FD_TEST( meta->sig==FD_BUNDLE_STATE_DISCONNECTED );

  /* A Jito-only tile names Jito and publishes its own endpoint. */
  ctx->harmonic             = NULL;
  ctx->bundle_status_plugin = UCHAR_MAX;
  FD_TEST( fd_bundle_tile_publish_block_engine_update( ctx, &stem ) );
  FD_TEST( meta->sig==FD_BUNDLE_STATE_CONNECTED );
  FD_TEST( !strcmp( update->name,    "jito"                  ) );
  FD_TEST( !strcmp( update->url,     "https://secondary:443" ) );
  FD_TEST( !strcmp( update->ip_cstr, "192.0.2.2"             ) );

  /* A relayer alone is not a block engine. */
  fd_relayer_client_t relayer = {0};
  ctx->jito                 = NULL;
  ctx->relayer              = &relayer;
  ctx->bundle_status_plugin = UCHAR_MAX;
  FD_TEST( !fd_bundle_tile_publish_block_engine_update( ctx, &stem ) );
}

static void
test_tls_keylog( void ) {
  fd_bundle_tile_t * ctx = test_ctx;
  memset( ctx, 0, sizeof(fd_bundle_tile_t) );

  int pipefd[2];
  FD_TEST( !pipe( pipefd ) );
  fd_bundle_client_t jito[1]; fd_memset( jito, 0, sizeof(jito) );
  ctx->keylog_fd = pipefd[1];
  ctx->jito      = jito;
  ctx->jito->grpc.ctx = ctx;

  uchar client_random[32]; fd_memset( client_random, 0x11, sizeof(client_random) );
  uchar client_secret[32]; fd_memset( client_secret, 0x22, sizeof(client_secret) );
  uchar server_secret[32]; fd_memset( server_secret, 0x33, sizeof(server_secret) );
  fd_memcpy( ctx->jito->grpc.tls_conn->hs.base.client_random, client_random, sizeof(client_random) );

  fd_bundle_tls_keylog( &ctx->jito->grpc.tls_conn->hs, server_secret, client_secret, FD_TLS_LEVEL_HANDSHAKE );
  fd_bundle_tls_keylog( &ctx->jito->grpc.tls_conn->hs, server_secret, client_secret, FD_TLS_LEVEL_APPLICATION );
  FD_TEST( !close( pipefd[1] ) );

  char random_hex[65];
  char client_hex[65];
  char server_hex[65];
  fd_cstr_fini( fd_hex_encode( fd_cstr_init( random_hex ), client_random, sizeof(client_random) ) );
  fd_cstr_fini( fd_hex_encode( fd_cstr_init( client_hex ), client_secret, sizeof(client_secret) ) );
  fd_cstr_fini( fd_hex_encode( fd_cstr_init( server_hex ), server_secret, sizeof(server_secret) ) );

  char expected[768];
  int expected_sz = snprintf( expected, sizeof(expected),
                              "CLIENT_HANDSHAKE_TRAFFIC_SECRET %s %s\n"
                              "SERVER_HANDSHAKE_TRAFFIC_SECRET %s %s\n"
                              "CLIENT_TRAFFIC_SECRET_0 %s %s\n"
                              "SERVER_TRAFFIC_SECRET_0 %s %s\n",
                              random_hex, client_hex, random_hex, server_hex,
                              random_hex, client_hex, random_hex, server_hex );
  FD_TEST( expected_sz>0 && (ulong)expected_sz<sizeof(expected) );

  char actual[768];
  ulong actual_sz = 0UL;
  for(;;) {
    long read_sz = read( pipefd[0], actual+actual_sz, sizeof(actual)-actual_sz );
    FD_TEST( read_sz>=0L );
    if( !read_sz ) break;
    actual_sz += (ulong)read_sz;
  }
  FD_TEST( !close( pipefd[0] ) );
  FD_TEST( actual_sz==(ulong)expected_sz );
  FD_TEST( !memcmp( actual, expected, actual_sz ) );
}

/* The tile keeps the latest pack leader state message whole.  The
   sleep mode replay state is left alone. */

static void
inject_pack_leader_state( fd_bundle_tile_t *             ctx,
                          ulong                          in_idx,
                          fd_pack_leader_state_t const * state ) {
  *(fd_pack_leader_state_t *)fd_chunk_to_laddr( ctx->in[ in_idx ].mem, 0UL ) = *state;
  during_frag( ctx, in_idx, 0UL, state->slot, 0UL, sizeof(fd_pack_leader_state_t), 0UL );
  after_frag( ctx, in_idx, 0UL, state->slot, sizeof(fd_pack_leader_state_t), 0UL, 0UL, NULL );
}

static void
test_pack_leader_state( void ) {
  FD_LOG_NOTICE(( "TEST pack leader state" ));

  fd_bundle_tile_t * ctx = test_ctx;
  memset( ctx, 0, sizeof(fd_bundle_tile_t) );

  void * wksp = mock_replay_wksp_new();
  ulong const in_idx = 0UL;
  ctx->in[ in_idx ].kind   = IN_KIND_PACK_LEADER;
  ctx->in[ in_idx ].mem    = wksp;
  ctx->in[ in_idx ].chunk0 = 0UL;
  ctx->in[ in_idx ].wmark  = 1UL;
  ctx->next_leader_slot   = 500UL;
  ctx->reset_slot         = 100UL;
  ctx->leader_state->slot = ULONG_MAX;
  ctx->next_step_deadline = LONG_MAX;

  fd_pack_leader_state_t state = {
    .slot          = 500UL,
    .slot_start_ns = 1000L,
    .slot_end_ns   = 2000L,
    .tick          = 0UL,
    .cus_remaining = 48000000UL
  };

  inject_pack_leader_state( ctx, in_idx, &state );
  FD_TEST( !memcmp( ctx->leader_state, &state, sizeof(fd_pack_leader_state_t) ) );
  FD_TEST( ctx->next_step_deadline==LONG_MAX );

  /* Later updates replace the whole message */
  state.tick          = 20UL;
  state.cus_remaining = 1000000UL;
  inject_pack_leader_state( ctx, in_idx, &state );
  FD_TEST( !memcmp( ctx->leader_state, &state, sizeof(fd_pack_leader_state_t) ) );
  FD_TEST( ctx->next_leader_slot==500UL );
  FD_TEST( ctx->reset_slot==100UL );

  free( wksp );
}

int
main( int     argc,
      char ** argv ) {
  (void)next_deadline;
  (void)before_credit;
  (void)after_credit;
  (void)metrics_write;
  (void)populate_sock_filter_policy_fd_bundle_tile;

  fd_boot( &argc, &argv );

  test_result_footprint();
  test_execle_feedback();
  test_replay_frag_ingest();
  test_maybe_sleep_no_replay();
  test_maybe_sleep_unknown_schedule();
  test_maybe_sleep_far_leader();
  test_maybe_sleep_close_leader();
  test_maybe_sleep_hysteresis();
  test_maybe_sleep_check_interval();
  test_replay_triggers_sleep_transition();
  test_boundary_thresholds();
  test_saturating_sub();
  test_block_engine_update();
  test_tls_keylog();
  test_pack_leader_state();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
