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

/* replay_repair is unreliable: replay may publish MISSING_FECs faster
   than repair reads them, and repair, overrun, skips to the frags still
   in the ring.  Each MISSING_FEC is the whole request, so whatever repair
   reads last leaves it armed under the newest root.  Publish more than
   the link holds, then read it as the stem does: on a polling overrun
   resume at the frag found, and drop a frag overwritten while read. */
static void
test_missing_fec_overrun( fd_wksp_t * wksp ) {
  static fd_repair_tile_t ctx[1];
  static fd_repair_t      repair[1];
  memset( ctx,    0, sizeof(ctx)    );
  memset( repair, 0, sizeof(repair) );
  ctx->repair = repair;

  ulong const depth = 16UL;
  ulong const mtu   = sizeof(fd_replay_message_t);
  ulong const in    = 0UL;
  void * mcache_mem = fd_wksp_alloc_laddr( wksp, fd_mcache_align(), fd_mcache_footprint( depth, 0UL ), 1UL );
  void * dcache_mem = fd_wksp_alloc_laddr( wksp, fd_dcache_align(), fd_dcache_footprint( fd_dcache_req_data_sz( mtu, depth, 1UL, 1 ), 0UL ), 1UL );
  FD_TEST( mcache_mem && dcache_mem );
  fd_frag_meta_t * mcache = fd_mcache_join( fd_mcache_new( mcache_mem, depth, 0UL, 0UL ) );
  uchar *          dcache = fd_dcache_join( fd_dcache_new( dcache_mem, fd_dcache_req_data_sz( mtu, depth, 1UL, 1 ), 0UL ) );
  FD_TEST( mcache && dcache );
  ctx->in_kind[ in ]    = IN_KIND_REPLAY;
  ctx->in[ in ].mem    = wksp;
  ctx->in[ in ].chunk0 = fd_dcache_compact_chunk0( wksp, dcache );
  ctx->in[ in ].wmark  = fd_dcache_compact_wmark ( wksp, dcache, mtu );
  ctx->in[ in ].mtu    = mtu;

  /* Replay drains and resends on 20 root advances while repair is not
     reading. */

  ulong const pub_cnt = 20UL;
  ulong       chunk   = ctx->in[ in ].chunk0;
  for( ulong i=0UL; i<pub_cnt; i++ ) {
    fd_replay_missing_fec_t * msg = fd_chunk_to_laddr( wksp, chunk );
    msg->root.slot = 100UL+i;
    memset( msg->root.hash.uc, (int)( 1UL+i ), sizeof(fd_block_hash_t) );
    fd_mcache_publish( mcache, depth, i, REPLAY_SIG_MISSING_FEC, chunk, sizeof(fd_replay_missing_fec_t), 0UL, 0UL, 0UL );
    chunk = fd_dcache_compact_next( chunk, sizeof(fd_replay_missing_fec_t), ctx->in[ in ].chunk0, ctx->in[ in ].wmark );
  }

  ulong seq       = 0UL;
  ulong read_cnt  = 0UL;
  ulong first_seq = ULONG_MAX;
  for(;;) {
    fd_frag_meta_t const * mline     = mcache + fd_mcache_line_idx( seq, depth );
    ulong                  seq_found = fd_frag_meta_seq_query( mline );
    long                   diff      = fd_seq_diff( seq, seq_found );
    if( diff>0L ) break;                                 /* caught up */
    if( diff<0L ) { seq = seq_found; continue; }         /* overrun: resume at the frag found */
    ulong sig = mline->sig, chunk_found = mline->chunk, sz = mline->sz;
    FD_TEST( !before_frag( ctx, in, seq, sig ) );
    during_frag( ctx, in, seq, sig, chunk_found, sz, 0UL );
    if( FD_UNLIKELY( fd_seq_ne( fd_frag_meta_seq_query( mline ), seq_found ) ) ) { seq = fd_frag_meta_seq_query( mline ); continue; }
    after_frag( ctx, in, seq, sig, sz, 0UL, 0UL, NULL );
    first_seq = fd_ulong_min( first_seq, seq );
    read_cnt++;
    seq++;
  }

  /* Repair looked for seq 0 in line 0 and found seq 16 there, so it
     skipped to 16, past 4..15 too though they were still in the ring,
     read 16..19, and is left armed under the newest root. */

  FD_TEST( first_seq==depth && read_cnt==pub_cnt-depth && seq==pub_cnt );
  FD_TEST( ctx->metrics->replay_missing_fec==pub_cnt-depth );
  FD_TEST( repair->reconsume && repair->reconsume_root.slot==100UL+pub_cnt-1UL );
  uchar newest[ sizeof(fd_block_hash_t) ]; memset( newest, (int)pub_cnt, sizeof(newest) );
  FD_TEST( !memcmp( repair->reconsume_root.hash.uc, newest, sizeof(newest) ) );

  fd_wksp_free_laddr( fd_dcache_delete( fd_dcache_leave( dcache ) ) );
  fd_wksp_free_laddr( fd_mcache_delete( fd_mcache_leave( mcache ) ) );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  fd_wksp_t * wksp = fd_wksp_new_anonymous( FD_SHMEM_NORMAL_PAGE_SZ, 4096UL, fd_shmem_cpu_idx( fd_shmem_numa_idx( 0UL ) ), "wksp", 0UL );
  FD_TEST( wksp );
  test_keyswitch_drain();
  test_missing_fec_overrun( wksp );
  fd_wksp_delete_anonymous( wksp );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
