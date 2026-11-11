#include "fd_shred_tile.c"

static fd_shred_ctx_t ctx;
static fd_shredder_t  shredder;

static void
request( fd_stem_context_t * stem,
         uint                ip4,
         ushort              port,
         ulong               type,
         int                 full ) {
  ulong sig            = fd_adminctl_shred_dest_sig( ip4, port, type );
  ulong out_idx        = ctx.admin_out_idx;
  ulong ack_seq        = stem->seqs[ out_idx ];
  ulong req_seq        = ack_seq+42UL;
  ulong leader_cnt     = ctx.adtl_dests_leader_cnt;
  ulong retransmit_cnt = ctx.adtl_dests_retransmit_cnt;

  FD_TEST( !before_frag( &ctx, 0UL, req_seq, sig ) );
  during_frag( &ctx, 0UL, req_seq, sig, 0UL, 0UL, 0UL );
  FD_TEST( ctx.adtl_dests_leader_cnt==leader_cnt && ctx.adtl_dests_retransmit_cnt==retransmit_cnt );
  FD_TEST( stem->seqs[ out_idx ]==ack_seq );
  after_frag( &ctx, 0UL, req_seq, sig, 0UL, 0UL, 0UL, stem );

  fd_frag_meta_t const * ack = stem->mcaches[ out_idx ] + fd_mcache_line_idx( ack_seq, stem->depths[ out_idx ] );
  FD_TEST( stem->seqs[ out_idx ]==ack_seq+1UL && ack->seq==ack_seq );
  FD_TEST( ack->sig==(full ? FD_ADD_SHRED_DEST_RESULT_FULL : FD_ADMINCTL_RESULT_SUCCESS) );
  FD_TEST( !ack->chunk && !ack->sz && !ack->ctl );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  fd_frag_meta_t   mcache[ 16 ];
  fd_frag_meta_t * mcaches [ 2 ] = { NULL, mcache };
  ulong            seqs    [ 2 ] = { 0UL, 0UL };
  ulong            depths  [ 2 ] = { 0UL, 16UL };
  int              reliable[ 2 ] = { 0, 1 };
  ulong            credits [ 2 ] = { 0UL, 16UL };
  ulong            min_credits   = 16UL;
  fd_stem_context_t stem = { .mcaches=mcaches, .seqs=seqs, .depths=depths, .out_reliable=reliable,
                             .cr_avail=credits, .min_cr_avail=&min_credits, .cr_decrement_amount=1UL };
  ctx.in_kind[ 0 ]  = IN_KIND_ADMIN;
  ctx.admin_out_idx = 1UL;
  ctx.shredder      = &shredder; /* Unknown shred version must not stall a request. */

  uint  ip4        = FD_IP4_ADDR( 192, 0, 2, 1 );
  uint  other_ip4  = FD_IP4_ADDR( 192, 0, 2, 2 );
  ulong leader     = FD_ADMINCTL_SHRED_DEST_TYPE_LEADER;
  ulong retransmit = FD_ADMINCTL_SHRED_DEST_TYPE_RETRANSMIT;
  ulong both       = leader | retransmit;

  request( &stem, other_ip4, 8001, retransmit, 0 );
  FD_TEST( !ctx.adtl_dests_leader_cnt && ctx.adtl_dests_retransmit_cnt==1UL );
  FD_TEST( ctx.adtl_dests_retransmit[ 0 ].ip4==other_ip4 && ctx.adtl_dests_retransmit[ 0 ].port==8001 );
  fd_shredder_set_shred_version( ctx.shredder, 1 );
  request( &stem, ip4, 8001, both, 0 );
  request( &stem, ip4, 8001, both, 0 );
  FD_TEST( ctx.adtl_dests_leader_cnt==1UL && ctx.adtl_dests_retransmit_cnt==2UL );
  FD_TEST( ctx.adtl_dests_leader    [ 0 ].ip4==ip4 && ctx.adtl_dests_leader    [ 0 ].port==8001 );
  FD_TEST( ctx.adtl_dests_retransmit[ 1 ].ip4==ip4 && ctx.adtl_dests_retransmit[ 1 ].port==8001 );
  request( &stem, ip4,       8002, leader, 0 );
  request( &stem, other_ip4, 8001, leader, 0 );
  FD_TEST( ctx.adtl_dests_leader_cnt==3UL && ctx.adtl_dests_retransmit_cnt==2UL );
  FD_TEST( ctx.adtl_dests_leader[ 1 ].ip4==ip4       && ctx.adtl_dests_leader[ 1 ].port==8002 );
  FD_TEST( ctx.adtl_dests_leader[ 2 ].ip4==other_ip4 && ctx.adtl_dests_leader[ 2 ].port==8001 );

  /* Either full stream rejects the whole request.  A match in a full
     list needs no slot, so the other stream can still add it. */
  ctx.adtl_dests_leader_cnt = FD_TOPO_ADTL_DESTS_MAX;
  request( &stem, ip4, 8003, both, 1 );
  FD_TEST( ctx.adtl_dests_leader_cnt==FD_TOPO_ADTL_DESTS_MAX && ctx.adtl_dests_retransmit_cnt==2UL );
  request( &stem, ip4, 8002, both, 0 );
  FD_TEST( ctx.adtl_dests_leader_cnt==FD_TOPO_ADTL_DESTS_MAX && ctx.adtl_dests_retransmit_cnt==3UL );
  FD_TEST( ctx.adtl_dests_retransmit[ 2 ].ip4==ip4 && ctx.adtl_dests_retransmit[ 2 ].port==8002 );
  ctx.adtl_dests_leader_cnt     = 3UL;
  ctx.adtl_dests_retransmit_cnt = FD_TOPO_ADTL_DESTS_MAX;
  request( &stem, ip4, 8003, both, 1 );
  FD_TEST( ctx.adtl_dests_leader_cnt==3UL && ctx.adtl_dests_retransmit_cnt==FD_TOPO_ADTL_DESTS_MAX );

  /* Dynamic leader destinations from the bundle tile live in their own
     list, deduplicate against configured/admin destinations and
     themselves, and are removed when added via admin. */
  ctx.adtl_dests_retransmit_cnt = 0UL;
  fd_bundle_shred_dests_t bundle_msg[ 1 ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  ctx.in_kind[ 1 ] = IN_KIND_BUNDLE;
  ctx.in     [ 1 ].mem    = fd_type_pun( bundle_msg );
  ctx.in     [ 1 ].chunk0 = 0UL;
  ctx.in     [ 1 ].wmark  = 1UL;
  uint dyn_ip4 = FD_IP4_ADDR( 192, 0, 2, 10 );
  *bundle_msg = (fd_bundle_shred_dests_t){
    .cnt  = 3UL,
    .ip4  = { ip4,  dyn_ip4, dyn_ip4 },
    .port = { 8001, 9001,    9001    },
  };
  FD_TEST( !before_frag( &ctx, 1UL, 0UL, 0UL ) );
  during_frag( &ctx, 1UL, 0UL, 0UL, 0UL, sizeof(fd_bundle_shred_dests_t), 0UL );
  after_frag ( &ctx, 1UL, 0UL, 0UL, sizeof(fd_bundle_shred_dests_t), 0UL, 0UL, &stem );
  FD_TEST( ctx.adtl_dests_leader_cnt==3UL && ctx.bundle_shred_dest_cnt==1UL );
  FD_TEST( ctx.bundle_shred_dests[ 0 ].ip4==dyn_ip4 && ctx.bundle_shred_dests[ 0 ].port==9001 );

  /* Admin add of a brand-new leader dest leaves the dynamic list intact. */
  request( &stem, dyn_ip4, 9002, leader, 0 );
  FD_TEST( ctx.adtl_dests_leader_cnt==4UL && ctx.bundle_shred_dest_cnt==1UL );
  FD_TEST( ctx.adtl_dests_leader[ 3 ].ip4==dyn_ip4 && ctx.adtl_dests_leader[ 3 ].port==9002 );
  FD_TEST( ctx.bundle_shred_dests[ 0 ].ip4==dyn_ip4 && ctx.bundle_shred_dests[ 0 ].port==9001 );

  /* Admin add of an existing dynamic dest removes it from the dynamic
     list so it is not sent twice. */
  request( &stem, dyn_ip4, 9001, leader, 0 );
  FD_TEST( ctx.adtl_dests_leader_cnt==5UL && ctx.bundle_shred_dest_cnt==0UL );
  FD_TEST( ctx.adtl_dests_leader[ 4 ].ip4==dyn_ip4 && ctx.adtl_dests_leader[ 4 ].port==9001 );

  /* Clearing dynamic destinations keeps the admin-added entry. */
  *bundle_msg = (fd_bundle_shred_dests_t){0};
  during_frag( &ctx, 1UL, 1UL, 0UL, 0UL, sizeof(fd_bundle_shred_dests_t), 0UL );
  after_frag ( &ctx, 1UL, 1UL, 0UL, sizeof(fd_bundle_shred_dests_t), 0UL, 0UL, &stem );
  FD_TEST( ctx.adtl_dests_leader_cnt==5UL && ctx.bundle_shred_dest_cnt==0UL );
  FD_TEST( has_shred_destination( ctx.adtl_dests_leader, ctx.adtl_dests_leader_cnt, dyn_ip4, 9001 ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
