#include "fd_repair_tile.c"

/* Admin pauses replay before asking repair to stop signing.  A full
   repair_out must still let the last signature reach repair. */
static void
test_keyswitch_drain( void ) {
  static fd_repair_tile_t ctx[1];
  static fd_keyswitch_t   keyswitch[1];
  static uchar strat_mem[ 16UL<<20 ] __attribute__((aligned(128)));
  static uchar sign_mem [ 4096UL   ] __attribute__((aligned(128)));
  static uchar packet   [ FD_NET_MTU ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  FD_TEST( fd_repair_strat_footprint()<=sizeof(strat_mem) && sign_pool_footprint( 1UL )<=sizeof(sign_mem) );
  ctx->strat        = fd_repair_strat_join( fd_repair_strat_new( strat_mem, 42UL ) );
  ctx->sign_pool    = sign_pool_join( sign_pool_new( sign_mem, 1UL ) );
  ctx->keyswitch    = fd_keyswitch_join( fd_keyswitch_new( keyswitch, FD_KEYSWITCH_STATE_UNLOCKED ) );
  ctx->in_kind[0]   = IN_KIND_SIGN;
  ctx->in_kind[1]   = IN_KIND_SHRED;
  ctx->net_out_mem  = (fd_wksp_t *)packet;
  fd_clock_tile_init( ctx->clock );
  fd_ip4_udp_hdr_init( ctx->net_hdr, 0UL, 0U, 8000 );
  *sign_pool_ele_acquire( ctx->sign_pool ) = (sign_t){ .sz=FD_ED25519_SIG_SZ };

  static fd_frag_meta_t mcache[128];
  fd_frag_meta_t * mcaches[] = { mcache };
  ulong seq = 0UL, depth = 128UL;
  int reliable = 0;
  fd_stem_context_t stem[1] = {{ .mcaches=mcaches, .seqs=&seq, .depths=&depth, .out_reliable=&reliable }};
  int busy = 0, blocked = 1, poll_in = 1;
  check_credit( ctx, stem, &busy, &blocked );
  FD_TEST( blocked );

  fd_keyswitch_state( keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( ctx );
  FD_TEST( ctx->halt_signing && fd_keyswitch_state_query( keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING );
  check_credit( ctx, stem, &busy, &blocked );
  FD_TEST( !blocked );
  after_credit( ctx, stem, &poll_in, &busy );
  FD_TEST( poll_in && !busy && !seq );
  FD_TEST( before_frag( ctx, 1UL, 0UL, 0UL )<0 );
  FD_TEST( !before_frag( ctx, 0UL, 0UL, 0UL ) );
  handle_sign( ctx, stem, 0UL, 0UL );
  FD_TEST( seq==1UL && !sign_pool_used( ctx->sign_pool ) );

  blocked = 1;
  check_credit( ctx, stem, &busy, &blocked );
  FD_TEST( blocked );
  during_housekeeping( ctx );
  FD_TEST( fd_keyswitch_state_query( keyswitch )==FD_KEYSWITCH_STATE_COMPLETED );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  test_keyswitch_drain();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
