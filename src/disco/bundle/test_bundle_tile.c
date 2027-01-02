#define FD_TILE_TEST
#include "fd_bundle_tile.c"
#include "test_bundle_common.c"
#include "../../ballet/pb/fd_pb_encode.h"
#include "../../util/net/fd_ip4.h"
#include "../../waltz/resolv/fd_lookup.h"
#include <stdlib.h>
#include <sys/mman.h>

static long g_clock = 1L;

long
fd_bundle_now( fd_bundle_tile_t const * ctx ) {
  (void)ctx;
  return g_clock;
}

static fd_wksp_t * wksp;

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
  ulong grpc_sz = fd_grpc_client_footprint( FD_BUNDLE_CLIENT_MSG_SZ_MAX, FD_BUNDLE_CLIENT_MSG_SZ_MAX );
  struct {
    int   protocol; /* zero for Jito only */
    ulong client_sz;
    ulong transport_sz;
  } const cases[] = {
    { 0,                           sizeof(fd_bundle_client_t),   grpc_sz },
    { FD_BUNDLE_PROTOCOL_HARMONIC, sizeof(fd_harmonic_client_t), grpc_sz },
    { FD_BUNDLE_PROTOCOL_BAM,      fd_bam_client_footprint(),    grpc_sz },
  };
  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    tile.bundle.url[ 0 ]              = cases[ i ].protocol ? '\0' : 'a';
    tile.bundle.block_engine_url[ 0 ] = cases[ i ].protocol ? 'a' : '\0';
    tile.bundle.block_engine_protocol = cases[ i ].protocol;
    ulong size = scratch_footprint( &tile );
    ulong used = sizeof(fd_bundle_tile_t) + fd_adns_footprint( FD_BUNDLE_DNS_REQ_MAX ) +
                 cases[ i ].client_sz + cases[ i ].transport_sz;
    /* Apart from padding for adns, the client, transport, and end,
       there must be no additional scratch. */
    FD_TEST( size>=used && size-used<5UL*scratch_align() );
  }
}

static void
test_execle_feedback( void ) {
  fd_bundle_tile_t * ctx = test_ctx;
  memset( ctx, 0, sizeof(fd_bundle_tile_t) );
  static fd_bam_client_t bam[1];
  memset( bam, 0, sizeof(bam) );
  bam->grpc.ctx     = ctx;
  bam->grpc.sock.fd = -1;
  ctx->bam          = bam;

  struct {
    fd_txn_p_t              txn;
    fd_microblock_trailer_t trailer;
  } frag __attribute__((aligned(FD_CHUNK_ALIGN))) = {0};
  ulong sz = sizeof(fd_txn_p_t) + sizeof(fd_microblock_trailer_t);
  ctx->in[0].kind = IN_KIND_EXECLE_POH;
  ctx->in[0].mem  = fd_type_pun( &frag );

  ulong old_id = 1UL;
  ulong new_id = old_id + FD_BUNDLE_BAM_RESULT_MAX;
  fd_bam_result_t * res = &bam->results[ old_id & (FD_BUNDLE_BAM_RESULT_MAX-1UL) ];
  *res = (fd_bam_result_t){ .bundle_id = new_id, .txn_cnt = 2U };
  frag.txn.flags                         = FD_TXN_P_FLAGS_EXECUTE_SUCCESS;
  frag.txn.execle_cu.actual_consumed_cus = 50U;
  frag.trailer.bundle_id                 = old_id;
  frag.trailer.bundle_txn_idx            = 0U;
  during_frag( ctx, 0UL, 0UL, 0UL, 0UL, sz, 0UL );
  after_frag( ctx, 0UL, 0UL, 0UL, sz, 0UL, 0UL, NULL );
  FD_TEST( res->bundle_id==new_id && !res->executed_cnt );

  /* Overrun: stem drops the first frag without calling after_frag. */
  frag.trailer.bundle_id = new_id;
  during_frag( ctx, 0UL, 0UL, 0UL, 0UL, sz, 0UL );
  FD_TEST( !res->executed_cnt );
  during_frag( ctx, 0UL, 0UL, 0UL, 0UL, sz-1UL, 0UL );
  after_frag( ctx, 0UL, 0UL, 0UL, sz-1UL, 0UL, 0UL, NULL );
  FD_TEST( !res->executed_cnt );

  /* Out-of-order txn_idx is ignored; in-order txn 0 advances count. */
  frag.trailer.bundle_txn_idx = 1U;
  during_frag( ctx, 0UL, 0UL, 0UL, 0UL, sz, 0UL );
  after_frag( ctx, 0UL, 0UL, 0UL, sz, 0UL, 0UL, NULL );
  FD_TEST( !res->executed_cnt );

  frag.trailer.bundle_txn_idx = 0U;
  during_frag( ctx, 0UL, 0UL, 0UL, 0UL, sz, 0UL );
  frag.trailer.bundle_id = 0UL;
  after_frag( ctx, 0UL, 0UL, 0UL, sz, 0UL, 0UL, NULL );
  FD_TEST( res->executed_cnt==1U && res->cus[0]==50U );
  during_frag( ctx, 0UL, 0UL, 0UL, 0UL, sz, 0UL );
  after_frag( ctx, 0UL, 0UL, 0UL, sz, 0UL, 0UL, NULL );
  FD_TEST( res->executed_cnt==1U );

  fd_bam_client_reset( bam );
  FD_TEST( !res->bundle_id );
  ctx->bam = NULL;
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
  next_leader->epoch_end_slot   = 0UL;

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
  fd_replay_next_leader_t * nl = (fd_replay_next_leader_t *)fd_chunk_to_laddr( wksp, 0UL );
  nl->slot             = 1010UL;
  nl->next_leader_slot = 1012UL;
  nl->epoch_end_slot   = 1011UL;
  during_frag( ctx, in_idx, 0UL, REPLAY_SIG_NEXT_LEADER, 0UL, sizeof(fd_replay_next_leader_t), 0UL );
  after_frag( ctx, in_idx, 0UL, REPLAY_SIG_NEXT_LEADER, sizeof(fd_replay_next_leader_t), 0UL, 0UL, NULL );
  FD_TEST( ctx->epoch_end_slot==1011UL );
  fd_became_leader_t * leader = (fd_became_leader_t *)fd_chunk_to_laddr( wksp, 1UL );
  memset( leader, 0, sizeof(fd_became_leader_t) );
  leader->slot        = 1012UL;
  leader->parent_slot = 1008UL;
  during_frag( ctx, in_idx, 0UL, REPLAY_SIG_BECAME_LEADER, 1UL, sizeof(fd_became_leader_t), 0UL );
  after_frag( ctx, in_idx, 0UL, REPLAY_SIG_BECAME_LEADER, sizeof(fd_became_leader_t), 0UL, 0UL, NULL );
  FD_TEST( ctx->next_leader_slot==1012UL );
  FD_TEST( ctx->reset_slot==1008UL );
  FD_TEST( ctx->epoch_end_slot==0UL );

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

  /* Should not sleep when a block engine is configured */
  fd_harmonic_client_t harmonic[1] = {0};
  fd_bam_client_t      bam[1]      = {0};
  ctx->has_replay_in    = 1;
  ctx->next_leader_slot = ULONG_MAX;
  ctx->reset_slot       = 100UL;
  ctx->harmonic         = harmonic;
  fd_bundle_tile_maybe_sleep( ctx, 1 );
  FD_TEST( ctx->sleep_mode==0 );
  ctx->harmonic         = NULL;
  ctx->bam              = bam;
  fd_bundle_tile_maybe_sleep( ctx, 1 );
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
                                    .packets       = FD_BUNDLE_SUB_LIVE,
                                    .bundles       = FD_BUNDLE_SUB_LIVE };
  fd_bundle_client_t   jito     = { .grpc = { .ctx         = ctx,
                                              .grpc_client = &grpc,
                                              .is_ssl      = 1,
                                              .sock        = { .server_fqdn     = "secondary",
                                                               .server_fqdn_len = 9UL,
                                                               .server_tcp_port = 443U,
                                                               .server_ip4_addr = FD_IP4_ADDR( 192, 0, 2, 2 ) } },
                                    .auther.state  = FD_BUNDLE_AUTH_STATE_DONE_WAIT,
                                    .builder.avail = 1,
                                    .packets       = FD_BUNDLE_SUB_LIVE,
                                    .bundles       = FD_BUNDLE_SUB_LIVE };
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
  harmonic.blocks = FD_BUNDLE_SUB_LIVE;
  FD_TEST( fd_bundle_tile_status( ctx )==FD_BUNDLE_STATE_CONNECTED );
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

/* Ensure that the client disconnects and halts signing while switching keys */

static void
test_bundle_keyswitch( void ) {
  FD_LOG_NOTICE(( "TEST bundle keyswitch" ));

  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );
  fd_bundle_tile_t * state = env->state;

  void * keyswitch_mem = fd_wksp_alloc_laddr( wksp, fd_keyswitch_align(), fd_keyswitch_footprint(), 1UL );
  FD_TEST( keyswitch_mem );
  state->keyswitch = fd_keyswitch_join( fd_keyswitch_new( keyswitch_mem, FD_KEYSWITCH_STATE_UNLOCKED ) );
  memset( state->identity_pubkey, 0, 32 );

  fd_bundle_tile_housekeeping( state ); /* should not switch */
  FD_TEST( !state->jito->grpc.defer_reset );

  fd_keyswitch_state( state->keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  state->keyswitch->bytes[0] = 0x01;
  fd_bundle_tile_housekeeping( state ); /* should halt and install the new public key */
  FD_TEST( state->jito->grpc.sock.fd==-1 );
  FD_TEST( state->halt_signing );
  FD_TEST( fd_keyswitch_state_query( state->keyswitch )==FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( !state->jito->grpc.defer_reset );
  FD_TEST( state->identity_pubkey[0]==0x01 );

  state->sleep_check_ns     = 1L;
  state->next_step_deadline = LONG_MAX;
  fd_keyswitch_state( state->keyswitch, FD_KEYSWITCH_STATE_UNHALT_PENDING );
  fd_bundle_tile_housekeeping( state ); /* should resume with the new public key without defer_reset on closed sock */
  FD_TEST( !state->halt_signing );
  FD_TEST( !state->jito->grpc.defer_reset );
  FD_TEST( state->jito->grpc.sock.backoff_until==0L );
  FD_TEST( state->next_step_deadline==0L );
  FD_TEST( state->sleep_check_ns==0L );
  FD_TEST( fd_keyswitch_state_query( state->keyswitch )==FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( state->identity_pubkey[0]==0x01 );

  test_bundle_env_destroy( env );
  fd_wksp_free_laddr( keyswitch_mem );
}

/* Build a minimal DNS A-record response echoing the 1-label "peer"
   question from a query packet. */

static ulong
test_craft_dns_reply( uchar *       out,
                      uchar const * query,
                      ushort        flags,
                      ushort        ancount,
                      uint          ip4_addr ) {
  ulong i = 0UL;
  out[ i++ ] = query[ 0 ]; out[ i++ ] = query[ 1 ];             /* id */
  out[ i++ ] = (uchar)(flags>>8); out[ i++ ] = (uchar)flags;    /* flags */
  out[ i++ ] = 0; out[ i++ ] = 1;                               /* qdcount */
  out[ i++ ] = (uchar)(ancount>>8); out[ i++ ] = (uchar)ancount;/* ancount */
  out[ i++ ] = 0; out[ i++ ] = 0;                               /* nscount */
  out[ i++ ] = 0; out[ i++ ] = 0;                               /* arcount */
  memcpy( out+i, query+12UL, 10UL ); i += 10UL;                 /* \x04peer\x00 + A + IN */
  if( ancount ) {
    out[ i++ ] = 0xc0; out[ i++ ] = 0x0c;                       /* name ptr */
    out[ i++ ] = 0; out[ i++ ] = 1;                             /* type A */
    out[ i++ ] = 0; out[ i++ ] = 1;                             /* class IN */
    out[ i++ ] = 0; out[ i++ ] = 0; out[ i++ ] = 0; out[ i++ ] = 60; /* ttl */
    out[ i++ ] = 0; out[ i++ ] = 4;                             /* rdlength */
    memcpy( out+i, &ip4_addr, 4UL ); i += 4UL;
  }
  return i;
}

static void
test_async_dns_nonblocking( void ) {
  FD_LOG_NOTICE(( "TEST async DNS non-blocking" ));

  /* Loopback TCP listener so connect() has a real target */
  int listen_fd = socket( AF_INET, SOCK_STREAM|SOCK_CLOEXEC, 0 );
  FD_TEST( listen_fd>=0 );
  struct sockaddr_in listen_sa = { .sin_family = AF_INET, .sin_addr = { .s_addr = FD_IP4_ADDR( 127, 0, 0, 1 ) } };
  FD_TEST( !bind( listen_fd, fd_type_pun( &listen_sa ), sizeof(listen_sa) ) );
  FD_TEST( !listen( listen_fd, 4 ) );
  socklen_t listen_sa_len = sizeof(listen_sa);
  FD_TEST( !getsockname( listen_fd, fd_type_pun( &listen_sa ), &listen_sa_len ) );
  ushort listen_port = fd_ushort_bswap( listen_sa.sin_port );

  /* Loopback mock UDP nameserver */
  int ns_fd = socket( AF_INET, SOCK_DGRAM|SOCK_CLOEXEC, 0 );
  FD_TEST( ns_fd>=0 );
  struct sockaddr_in ns_sa = { .sin_family = AF_INET, .sin_addr = { .s_addr = FD_IP4_ADDR( 127, 0, 0, 1 ) } };
  FD_TEST( !bind( ns_fd, fd_type_pun( &ns_sa ), sizeof(ns_sa) ) );
  socklen_t ns_sa_len = sizeof(ns_sa);
  FD_TEST( !getsockname( ns_fd, fd_type_pun( &ns_sa ), &ns_sa_len ) );

  int    saved_resolv_fd = fd_etc_resolv_conf_fd;
  int    saved_hosts_fd  = fd_etc_hosts_fd;
  ushort saved_ns_port   = fd_adns_ns_port;

  int resolv_fd = memfd_create( "test_bundle_resolv", 0 );
  FD_TEST( resolv_fd>=0 );
  char const * resolv_cfg = "nameserver 127.0.0.1\noptions attempts:1\n";
  FD_TEST( (long)strlen( resolv_cfg )==write( resolv_fd, resolv_cfg, strlen( resolv_cfg ) ) );
  int hosts_fd = memfd_create( "test_bundle_hosts", 0 );
  FD_TEST( hosts_fd>=0 );

  fd_etc_resolv_conf_fd = resolv_fd;
  fd_etc_hosts_fd       = hosts_fd;
  fd_adns_ns_port       = fd_ushort_bswap( ns_sa.sin_port );

  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  fd_bundle_tile_t * state = env->state;
  fd_bundle_sock_t * sock  = &state->jito->grpc.sock;
  state->so_rcvbuf = 65536;

  strcpy( sock->server_fqdn, "peer" );
  sock->server_fqdn_len = 4UL;
  sock->server_tcp_port = listen_port;
  g_clock = (long)10e9;

  /* Skip the reserved zero ID on wraparound. */
  state->dns_seq = ULONG_MAX;

  /* 1. Stepping queues async DNS without blocking; next step transmits query */
  int charge_busy = 0;
  fd_bundle_tile_step( state, &charge_busy );
  FD_TEST( charge_busy==1 );
  FD_TEST( sock->fd==-1 );
  FD_TEST( sock->resolved==0 && sock->dns_req_id==1UL );
  FD_TEST( fd_bundle_grpc_next_deadline( &state->jito->grpc, g_clock )==LONG_MAX );
  FD_TEST( fd_bundle_tile_next_deadline( state, g_clock )==0L );

  fd_bundle_tile_step( state, &charge_busy );
  FD_TEST( fd_bundle_tile_next_deadline( state, g_clock )>g_clock &&
           fd_bundle_tile_next_deadline( state, g_clock )<LONG_MAX );

  uchar query[ 512 ];
  struct sockaddr_in cli_sa;
  socklen_t cli_sa_len = sizeof(cli_sa);
  long qlen = recvfrom( ns_fd, query, sizeof(query), MSG_DONTWAIT, fd_type_pun( &cli_sa ), &cli_sa_len );
  FD_TEST( qlen>=22L );

  /* 2. Resetting while DNS is in flight ignores the stale reply */
  fd_bundle_client_reset( state->jito );
  FD_TEST( sock->resolved==0 && sock->dns_req_id==0UL );
  sock->backoff_until = g_clock + (long)60e9; /* keep idle after reset */

  uchar reply[ 512 ];
  ulong rsz = test_craft_dns_reply( reply, query, 0x8180, 1, FD_IP4_ADDR( 127, 0, 0, 1 ) );
  FD_TEST( rsz==(ulong)sendto( ns_fd, reply, rsz, 0, fd_type_pun( &cli_sa ), cli_sa_len ) );
  charge_busy = 0;
  fd_bundle_tile_step( state, &charge_busy );
  FD_TEST( sock->fd==-1 && sock->dns_req_id==0UL && sock->resolved==0 );
  FD_TEST( sock->server_ip4_addr==0U );

  /* 3. Valid async DNS reply completes and dials TCP in the same step */
  sock->backoff_until = 0L;
  charge_busy = 0;
  fd_bundle_tile_step( state, &charge_busy );
  FD_TEST( sock->dns_req_id!=0UL && sock->fd==-1 );
  fd_bundle_tile_step( state, &charge_busy );
  cli_sa_len = sizeof(cli_sa);
  qlen = recvfrom( ns_fd, query, sizeof(query), MSG_DONTWAIT, fd_type_pun( &cli_sa ), &cli_sa_len );
  FD_TEST( qlen>=22L );

  rsz = test_craft_dns_reply( reply, query, 0x8180, 1, FD_IP4_ADDR( 127, 0, 0, 1 ) );
  FD_TEST( rsz==(ulong)sendto( ns_fd, reply, rsz, 0, fd_type_pun( &cli_sa ), cli_sa_len ) );
  charge_busy = 0;
  fd_bundle_tile_step( state, &charge_busy );
  FD_TEST( charge_busy==1 );
  FD_TEST( sock->dns_req_id==0UL && sock->resolved==0 );
  FD_TEST( sock->server_ip4_addr==FD_IP4_ADDR( 127, 0, 0, 1 ) );
  FD_TEST( sock->fd>=0 );

  /* 4. NXDOMAIN triggers backoff and increments transport_fail_cnt */
  fd_bundle_client_reset( state->jito );
  sock->backoff_until = 0L;
  ulong fail_before = state->metrics.transport_fail_cnt;
  fd_bundle_tile_step( state, &charge_busy );
  FD_TEST( sock->dns_req_id!=0UL );
  fd_bundle_tile_step( state, &charge_busy );
  cli_sa_len = sizeof(cli_sa);
  qlen = recvfrom( ns_fd, query, sizeof(query), MSG_DONTWAIT, fd_type_pun( &cli_sa ), &cli_sa_len );
  FD_TEST( qlen>=22L );

  rsz = test_craft_dns_reply( reply, query, 0x8183, 0, 0U );
  FD_TEST( rsz==(ulong)sendto( ns_fd, reply, rsz, 0, fd_type_pun( &cli_sa ), cli_sa_len ) );
  fd_bundle_tile_step( state, &charge_busy );
  FD_TEST( sock->dns_req_id==0UL && sock->resolved==0 && sock->fd==-1 );
  FD_TEST( state->metrics.transport_fail_cnt==fail_before+1UL );
  FD_TEST( sock->backoff_until>=g_clock );

  /* 5. Harmonic shred receiver hostname resolves asynchronously */
  fd_harmonic_client_t harmonic[1];
  fd_memset( harmonic, 0, sizeof(harmonic) );
  harmonic->grpc.ctx                = state;
  harmonic->grpc.grpc_client        = state->jito->grpc.grpc_client;
  harmonic->grpc.sock.fd            = -1;
  harmonic->grpc.sock.backoff_until = g_clock + (long)60e9;
  state->harmonic                   = harmonic;

  uchar ep_msg[ 128 ];
  fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, ep_msg, sizeof(ep_msg) );
  FD_TEST( fd_pb_submsg_open( enc, 1U ) );
  FD_TEST( fd_pb_push_cstr( enc, 2U, "peer:20001" ) );
  FD_TEST( fd_pb_submsg_close( enc ) );
  fd_harmonic_client_grpc_callbacks.rx_msg( harmonic, ep_msg, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockEngineEndpoints );
  FD_TEST( harmonic->shred_dns_req_id!=0UL && harmonic->shred_dns_port==20001U && harmonic->shreds.cnt==0UL );
  fd_bundle_tile_step( state, &charge_busy ); /* flush query onto wire */
  cli_sa_len = sizeof(cli_sa);
  qlen = recvfrom( ns_fd, query, sizeof(query), MSG_DONTWAIT, fd_type_pun( &cli_sa ), &cli_sa_len );
  FD_TEST( qlen>=22L );
  rsz = test_craft_dns_reply( reply, query, 0x8180, 1, FD_IP4_ADDR( 10, 20, 30, 40 ) );
  FD_TEST( rsz==(ulong)sendto( ns_fd, reply, rsz, 0, fd_type_pun( &cli_sa ), cli_sa_len ) );
  fd_bundle_tile_step( state, &charge_busy );
  FD_TEST( harmonic->shred_dns_req_id==0UL );
  FD_TEST( harmonic->shreds.cnt==1UL && harmonic->shreds.ip4[ 0 ]==FD_IP4_ADDR( 10, 20, 30, 40 ) && harmonic->shreds.port[ 0 ]==20001U );
  state->harmonic = NULL;

  /* 6. IPv4 literal fast path dials TCP directly without DNS */
  strcpy( sock->server_fqdn, "127.0.0.1" );
  sock->server_fqdn_len = 9UL;
  sock->backoff_until   = 0L;
  sock->server_ip4_addr = 0U;
  fd_bundle_tile_step( state, &charge_busy );
  FD_TEST( sock->dns_req_id==0UL && sock->resolved==0 );
  FD_TEST( sock->server_ip4_addr==FD_IP4_ADDR( 127, 0, 0, 1 ) );
  FD_TEST( sock->fd>=0 );
  FD_TEST( -1==recvfrom( ns_fd, query, sizeof(query), MSG_DONTWAIT, NULL, NULL ) && errno==EAGAIN );

  fd_bundle_client_reset( state->jito );
  FD_TEST( 0==close( ns_fd ) );
  FD_TEST( 0==close( listen_fd ) );
  FD_TEST( 0==close( resolv_fd ) );
  FD_TEST( 0==close( hosts_fd ) );
  fd_etc_resolv_conf_fd = saved_resolv_fd;
  fd_etc_hosts_fd       = saved_hosts_fd;
  fd_adns_ns_port       = saved_ns_port;

  test_bundle_env_destroy( env );
  g_clock = 1L;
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
  void * mem = mock_replay_wksp_new();
  ulong const in_idx = 0UL;
  ctx->in[ in_idx ].kind   = IN_KIND_PACK_LEADER;
  ctx->in[ in_idx ].mem    = mem;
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

  fd_harmonic_client_t harmonic = { .grpc.ctx = ctx, .block_lost = 1 };
  ctx->harmonic = &harmonic;

  /* Later updates replace the whole message */
  state.tick          = 20UL;
  state.cus_remaining = 1000000UL;
  inject_pack_leader_state( ctx, in_idx, &state );
  FD_TEST( !memcmp( ctx->leader_state, &state, sizeof(fd_pack_leader_state_t) ) );
  FD_TEST( ctx->next_leader_slot==500UL );
  FD_TEST( ctx->reset_slot==100UL );
  FD_TEST( harmonic.block_lost && !harmonic.leader_pending && ctx->next_step_deadline==LONG_MAX );

  state.slot++;
  inject_pack_leader_state( ctx, in_idx, &state );
  FD_TEST( !harmonic.block_lost && harmonic.leader_pending && !ctx->next_step_deadline );
  ctx->harmonic = NULL;
  free( mem );
}

static void
test_jito_pause( void ) {
  FD_LOG_NOTICE(( "TEST Jito pause while block builder is active" ));

  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );
  fd_bundle_tile_t * ctx = env->state;
  long const now = fd_bundle_now( ctx );

  fd_bam_client_t bam[1];
  memset( bam, 0, sizeof(bam) );
  bam->grpc.ctx             = ctx;
  bam->grpc.grpc_client_mem = fd_wksp_alloc_laddr( wksp, fd_grpc_client_align(), fd_grpc_client_footprint( ctx->grpc_buf_max, ctx->grpc_buf_max ), 1UL );
  FD_TEST( bam->grpc.grpc_client_mem );
  bam->grpc.grpc_client = fd_grpc_client_new( bam->grpc.grpc_client_mem, &fd_bam_client_grpc_callbacks, bam->grpc.grpc_metrics, bam, ctx->grpc_buf_max, ctx->grpc_buf_max, 1UL );
  fd_grpc_client_h2_conn( bam->grpc.grpc_client )->flags = 0;
  bam->grpc.grpc_client->h2_hs_done = 1;
  FD_TEST( fd_keepalive_init( bam->grpc.keepalive, ctx->rng, (long)60e9, (long)60e9, now ) );
  int sp[2] = { -1, -1 };
  FD_TEST( 0==socketpair( AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK, 0, sp ) );
  bam->grpc.sock.fd         = sp[1];
  bam->grpc.sock.connected  = 1;
  bam->stream               = fd_grpc_client_stream_acquire( bam->grpc.grpc_client, FD_BUNDLE_CLIENT_REQ_Bam_InitSchedulerStream );
  FD_TEST( bam->stream );
  bam->heartbeat_seen       = 1;
  bam->heartbeat_rx         = now;
  bam->heartbeat_next       = now + (long)60e9;
  bam->builder.avail        = 1;
  bam->builder.valid_until  = now + (long)60e9;
  ctx->bam                  = bam;

  /* Active BAM pauses Jito, closes its socket, and hides it from tile
     status and deadlines. */
  FD_TEST( fd_bam_client_status( bam )==FD_BUNDLE_STATE_CONNECTED );
  FD_TEST( ctx->jito->grpc.sock.fd>=0 );
  int busy = 0;
  fd_bundle_tile_step( ctx, &busy );
  FD_TEST( ctx->jito->grpc.sock.fd==-1 && !ctx->jito->grpc.sock.connected );
  FD_TEST( fd_bundle_tile_status( ctx )==FD_BUNDLE_STATE_CONNECTED );
  FD_TEST( fd_bundle_tile_next_deadline( ctx, now )>now );

  /* Stepping again while paused must not dial Jito. */
  fd_bundle_tile_step( ctx, &busy );
  FD_TEST( ctx->jito->grpc.sock.fd==-1 && !ctx->metrics.transport_fail_cnt );

  /* Disconnecting BAM resumes Jito and includes its deadline again. */
  ctx->next_leader_slot               = ULONG_MAX;
  fd_bam_client_reset( bam );
  bam->grpc.sock.backoff_until        = now + (long)60e9;
  ctx->jito->grpc.sock.backoff_until  = now + (long)10e9;
  fd_bundle_tile_step( ctx, &busy );
  FD_TEST( fd_bundle_tile_status( ctx )==FD_BUNDLE_STATE_DISCONNECTED );
  FD_TEST( fd_bundle_tile_next_deadline( ctx, now )==now+(long)10e9 );

  ctx->bam = NULL;
  close( sp[0] );
  fd_wksp_free_laddr( bam->grpc.grpc_client_mem );
  test_bundle_env_destroy( env );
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

  ulong cpu_idx = fd_tile_cpu_id( fd_tile_idx() );
  if( cpu_idx>fd_shmem_cpu_cnt() ) cpu_idx = 0UL;
  wksp = fd_wksp_new_anonymous( FD_SHMEM_NORMAL_PAGE_SZ, 512UL, fd_shmem_cpu_idx( fd_shmem_numa_idx( cpu_idx ) ), "wksp", 16UL );
  FD_TEST( wksp );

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
  test_bundle_keyswitch();
  test_async_dns_nonblocking();
  test_pack_leader_state();
  test_jito_pause();

  fd_wksp_usage_t wksp_usage;
  FD_TEST( fd_wksp_usage( wksp, NULL, 0UL, &wksp_usage ) );
  FD_TEST( wksp_usage.free_cnt==wksp_usage.total_cnt );
  fd_wksp_delete_anonymous( wksp );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
