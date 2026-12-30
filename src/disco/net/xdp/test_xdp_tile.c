#include <linux/if_arp.h>
#include <linux/if_link.h>
#include <stdlib.h>
#include "fd_xdp_tile.c"
#include "../test_net_tile_common.c"
#include "../../../disco/topo/fd_topob.h"
#include "../../../waltz/neigh/fd_neigh4_map.h"
#include "../../../util/net/fd_ip4.h"
#include "../../../waltz/ip/fd_fib4.h"
#include "../../../util/tmpl/fd_map.h"
#include "../../../tango/dcache/fd_dcache.h"
#include "../../../tango/mcache/fd_mcache.h"

#if defined(__GNUC__) && (__GNUC__ >= 9)
#pragma GCC diagnostic ignored "-Waddress-of-packed-member"
#endif

#define WKSP_TAG  1UL
#define SHRED_PORT ((ushort)4242)
#define SCRATCH_MAX (5242880UL) // 5MB
uchar wksp_scratch[ SCRATCH_MAX ] __attribute__((aligned((FD_SHMEM_NORMAL_PAGE_SZ))));

#define IF_IDX_LO   1U
#define IF_IDX_ETH0 7U
#define IF_IDX_ETH1 8U
#define IF_IDX_GRE0 33U
#define IF_IDX_GRE1 34U

/* Network configuration */
static uint const banned_ip              = FD_IP4_ADDR( 7,0,0,1 );      /* blackholed at the route table */
static uint const default_src_ip         = FD_IP4_ADDR( 64,130,35,241 ); /* default src ip */
static uint const random_ip              = FD_IP4_ADDR( 64,130,35,240 ); /* some random ip */
static uint const gw_ip                  = FD_IP4_ADDR( 192,168,1,1 );  /* gateway */
static uint const gre0_src_ip            = FD_IP4_ADDR( 192,168,123,1 );
static uint const gre0_dst_ip            = FD_IP4_ADDR( 192,168,123,6 );
static uint const gre0_outer_src_ip      = FD_IP4_ADDR( 10,0,0,1 );
static uint const gre0_outer_dst_ip      = FD_IP4_ADDR( 10,0,0,2 );
static uint const gre0_outer_src_ip_fake = FD_IP4_ADDR( 10,0,0,3 );
static uint const gre1_src_ip            = FD_IP4_ADDR( 193,169,123,1 );
static uint const gre1_dst_ip            = FD_IP4_ADDR( 193,169,123,6 );
static uint const gre1_outer_src_ip      = FD_IP4_ADDR( 11,1,0,1 );
static uint const gre1_outer_dst_ip      = FD_IP4_ADDR( 11,1,0,2 );

static uchar eth0_dst_mac_addr[6] = {0xa,0xb,0xc,0xd,0xe,0xf};
static uchar eth0_src_mac_addr[6] = {0x1,0x2,0x3,0x4,0x5,0x6};
static uchar eth1_dst_mac_addr[6] = {0x12,0x34,0x56,0x78,0x9a,0xbc};
static uchar eth1_src_mac_addr[6] = {0xde,0xf1,0x23,0x45,0x67,0x89};

/* Declare XDP fill and RX cons and prod sequence numbers */
static uint xdp_rx_ring_cons = 0;
static uint xdp_rx_ring_prod = 0;
static uint xdp_tx_ring_cons = 0;
static uint xdp_tx_ring_prod = 0;
static uint xdp_tx_flags     = 0;
static uint xdp_fr_ring_cons = 0;
static uint xdp_fr_ring_prod = 0;
static uint xdp_cr_ring_cons = 0;
static uint xdp_cr_ring_prod = 0;

static ulong const  rxq_depth       = 128UL;
static ulong const  txq_depth       = 128UL;
static ulong        link_depth      = 128UL;
static uint  const  ring_fr_depth   = 128U * 2; // depth for fill ring
static uint  const  xsk_rings_depth = 128U;     // depth for rx, tx, and completion ring

static void * umem_base     = wksp_scratch;
static ulong const frame_sz = 2048UL;


static void
add_neighbor( fd_neigh4_hmap_t * join,
              uint               ip4_addr,
              uchar mac0, uchar mac1, uchar mac2,
              uchar mac3, uchar mac4, uchar mac5 ) {
  fd_neigh4_entry_t * e = fd_neigh4_hmap_upsert( join, &ip4_addr );
  FD_TEST( e );
  ulong suppress_until = e->probe_suppress_until;
  fd_neigh4_entry_t to_insert = (fd_neigh4_entry_t) {
    .ip4_addr             = ip4_addr,
    .state                = FD_NEIGH4_STATE_ACTIVE,
    .mac_addr             = { mac0, mac1, mac2, mac3, mac4, mac5 },
    .probe_suppress_until = suppress_until&FD_NEIGH4_PROBE_SUPPRESS_MASK
  };
  fd_neigh4_entry_atomic_st( e, &to_insert );
}

static void
setup_routing_table( fd_net_ctx_t * ctx,
                     void * fib4_local_mem,
                     void * fib4_main_mem ) {
  /* Basic routing tables */
  fd_fib4_t * fib_local = ctx->net.router.fib_local;
  fd_fib4_t * fib_main  = ctx->net.router.fib_main;
  FD_TEST( fd_fib4_join( fib_local, fib4_local_mem ) );
  FD_TEST( fd_fib4_join( fib_main, fib4_main_mem ) );

  fd_fib4_hop_t hop1 = (fd_fib4_hop_t) {
    .if_idx  = IF_IDX_LO,
    .ip4_src = FD_IP4_ADDR( 127,0,0,1 ),
    .rtype   = FD_FIB4_RTYPE_LOCAL
  };
  fd_fib4_hop_t hop2 = (fd_fib4_hop_t) {
    .if_idx  = IF_IDX_ETH1,
    .rtype   = FD_FIB4_RTYPE_UNICAST,
    .ip4_src = default_src_ip,
    .ip4_gw  = gw_ip
  };
  fd_fib4_hop_t hop3 = (fd_fib4_hop_t) {
    .if_idx  = IF_IDX_ETH0,
    .rtype   = FD_FIB4_RTYPE_UNICAST,
    .ip4_src = gre0_outer_src_ip_fake
  };
  fd_fib4_hop_t hop4 = (fd_fib4_hop_t) {
    .if_idx  = IF_IDX_GRE0,
    .rtype   = FD_FIB4_RTYPE_UNICAST,
    .ip4_src = gre0_src_ip
  };
  fd_fib4_hop_t hop5 = (fd_fib4_hop_t) {
    .if_idx  = IF_IDX_ETH0,
    .rtype   = FD_FIB4_RTYPE_BLACKHOLE
  };
  fd_fib4_hop_t hop6 = (fd_fib4_hop_t) {
    .if_idx  = IF_IDX_GRE1,
    .rtype   = FD_FIB4_RTYPE_UNICAST,
    .ip4_src = gre1_src_ip
  };
  fd_fib4_hop_t hop7 = (fd_fib4_hop_t) {
    .if_idx  = IF_IDX_ETH1,
    .rtype   = FD_FIB4_RTYPE_UNICAST,
    .ip4_src = gre1_outer_src_ip
  };

  FD_TEST( fd_fib4_insert( fib_local, FD_IP4_ADDR( 127,0,0,1 ), 32, 0U, &hop1 ) );
  FD_TEST( fd_fib4_insert( fib_main,  FD_IP4_ADDR( 0,0,0,0 ), 0, 0U, &hop2 ) );
  FD_TEST( fd_fib4_insert( fib_main,  gre0_outer_dst_ip, 32, 0U, &hop3 ) );
  FD_TEST( fd_fib4_insert( fib_main,  gre0_dst_ip, 32, 0U, &hop4 ) );
  FD_TEST( fd_fib4_insert( fib_main,  banned_ip, 32, 0U, &hop5 ) );
  FD_TEST( fd_fib4_insert( fib_main,  gre1_dst_ip, 32, 0U, &hop6 ) );
  FD_TEST( fd_fib4_insert( fib_main,  gre1_outer_dst_ip, 32, 0U, &hop7 ) );
}

static void
append_netdev( fd_net_ctx_t * ctx,
               fd_netdev_t     netdev ) {
  ushort idx = ctx->net.router.netdev_tbl.hdr->dev_cnt;
  FD_TEST( idx < ctx->net.router.netdev_tbl.hdr->dev_max );
  ctx->net.router.netdev_tbl.dev_tbl[ idx ] = netdev;
  ctx->net.router.netdev_tbl.hdr->dev_cnt   = (ushort)(idx + (ushort)1);
}

/* Test net_tx_ready for all code paths */
static void
test_net_tx_ready( void ) {
  fd_xdp_ring_t tx_ring;
  uint tx_prod_val = 0;
  uint tx_cons_val = 0;

  fd_net_free_ring_t free_ring;
  ulong free_queue[128];

  /* Setup tx_ring */
  tx_ring.prod = &tx_prod_val;
  tx_ring.cons = &tx_cons_val;
  tx_ring.depth = 128;
  tx_ring.cached_prod = 0;
  tx_ring.cached_cons = 0;

  /* Setup free_ring */
  free_ring.queue = free_queue;
  free_ring.depth = 128;
  free_ring.prod = 0;
  free_ring.cons = 0;

  /* Both ready - should return 1 */
  tx_prod_val = tx_ring.cached_prod = 100;
  tx_cons_val = tx_ring.cached_cons = 90;
  free_ring.prod = 10;
  free_ring.cons = 5;
  FD_TEST( net_tx_ready( &tx_ring, &free_ring ) == 1 );

  /* Free ring empty (prod == cons) - should return 0 */
  tx_prod_val = tx_ring.cached_prod = 100;
  tx_cons_val = tx_ring.cached_cons = 90;
  free_ring.prod = free_ring.cons = 20; /* empty */
  FD_TEST( net_tx_ready( &tx_ring, &free_ring ) == 0 );

  /* TX ring full - should return 0 */
  tx_prod_val = tx_ring.cached_prod = 200;
  tx_cons_val = tx_ring.cached_cons = 72; /* 200 - 72 = 128, exactly depth */
  free_ring.prod = 30;
  free_ring.cons = 25;
  FD_TEST( net_tx_ready( &tx_ring, &free_ring ) == 0 );

  /* TX ring appears full with stale cache, but actually not full */
  tx_ring.cached_prod = 300;
  tx_ring.cached_cons = 172; /* 300 - 172 = 128, appears full */
  tx_prod_val = 300;
  tx_cons_val = 200; /* consumer made progress, 300 - 200 = 100 */
  free_ring.prod = 40;
  free_ring.cons = 35;
  FD_TEST( net_tx_ready( &tx_ring, &free_ring ) == 1 );
  FD_TEST( tx_ring.cached_cons == 200 ); /* verify cache was refreshed */

  /* Both blocking conditions (free empty AND tx full) */
  tx_prod_val = tx_ring.cached_prod = 500;
  tx_cons_val = tx_ring.cached_cons = 372; /* 500 - 372 = 128, full */
  free_ring.prod = free_ring.cons = 60; /* empty*/
  FD_TEST( net_tx_ready( &tx_ring, &free_ring ) == 0 );

  /* Edge case - tx ring with one slot available */
  tx_prod_val = tx_ring.cached_prod = 600;
  tx_cons_val = tx_ring.cached_cons = 473; /* 600 - 473 = 127, one slot */
  free_ring.prod = 70;
  free_ring.cons = 69;
  FD_TEST( net_tx_ready( &tx_ring, &free_ring ) == 1 );

  /* Edge case - free ring with one buffer available */
  tx_prod_val = tx_ring.cached_prod = 700;
  tx_cons_val = tx_ring.cached_cons = 690;
  free_ring.prod = 81;
  free_ring.cons = 80; /* one buffer */
  FD_TEST( net_tx_ready( &tx_ring, &free_ring ) == 1 );

  /* TX ring empty (should be ready) */
  tx_prod_val = tx_ring.cached_prod = 800;
  tx_cons_val = tx_ring.cached_cons = 800;
  free_ring.prod = 110;
  free_ring.cons = 105;
  FD_TEST( net_tx_ready( &tx_ring, &free_ring ) == 1 );

  FD_LOG_NOTICE(( "test_net_tx_ready: pass" ));
}

static void
setup_netdev_table( fd_net_ctx_t * ctx ) {
  ctx->net.router.netdev_tbl.hdr->dev_cnt = 0;

  append_netdev( ctx, (fd_netdev_t) {
    .if_idx = IF_IDX_GRE0,
    .dev_type = ARPHRD_IPGRE,
    .gre_dst_ip = gre0_outer_dst_ip,
    .gre_src_ip = gre0_outer_src_ip
  } );

  append_netdev( ctx, (fd_netdev_t) {
    .if_idx = IF_IDX_GRE1,
    .dev_type = ARPHRD_IPGRE,
    .gre_dst_ip = gre1_outer_dst_ip,
  } );
  /* Eth0 interface */
  append_netdev( ctx, (fd_netdev_t) {
    .if_idx = IF_IDX_ETH0,
    .dev_type = ARPHRD_ETHER,
    .mtu = 1500U,
  } );
  /* Eth1 interface */
  append_netdev( ctx, (fd_netdev_t) {
    .if_idx = IF_IDX_ETH1,
    .dev_type = ARPHRD_ETHER,
    .mtu = 1500U,
  } );
  /* Lo interface */
  append_netdev( ctx, (fd_netdev_t) {
    .if_idx = IF_IDX_LO,
    .dev_type = ARPHRD_LOOPBACK,
  } );
  fd_netdev_t * eth0 = fd_netdev_tbl_query( &ctx->net.router.netdev_tbl, IF_IDX_ETH0 );
  fd_netdev_t * eth1 = fd_netdev_tbl_query( &ctx->net.router.netdev_tbl, IF_IDX_ETH1 );
  FD_TEST( eth0 && eth1 );
  fd_memcpy( eth0->mac_addr, eth0_src_mac_addr, 6 );
  fd_memcpy( eth1->mac_addr, eth1_src_mac_addr, 6 );
}

/* release_tx_frame returns the frame allocated by an accepting
   before_frag to free_tx without sending it. */

static void
release_tx_frame( fd_net_ctx_t * ctx ) {
  FD_TEST( ctx->tx_op.frame );
  fd_net_free_ring_t * free = &ctx->free_tx;
  free->queue[ free->prod & (free->depth-1UL) ] = (ulong)ctx->tx_op.frame;
  free->prod       = fd_seq_inc( free->prod, 1UL );
  ctx->tx_op.frame = NULL;
}

static fd_net_ctx_t test_tile;

static uint
test_rx_submit( fd_xdp_ring_t * rx,
                ulong           addr,
                ulong           sz ) {
  uint const prod = *rx->prod;
  FD_TEST( prod==rx->cached_cons );
  rx->packet_ring[ prod & (rx->depth-1U) ] = (struct xdp_desc){ .addr=addr, .len=(uint)sz };
  *rx->prod = prod+1U;
  return prod;
}

static uchar const *
test_net_rx( fd_stem_context_t * stem,
             void const *        pkt,
             ulong               sz ) {
  fd_xsk_t * xsk = &test_tile.xsk[0];
  fd_xdp_ring_t * fill = &xsk->ring_fr;
  fd_xdp_ring_t * rx   = &xsk->ring_rx;
  uint const prod = fill->cached_prod;
  uint const cons = *fill->cons;
  FD_TEST( *fill->prod==prod && prod==cons+1U );
  ulong const off = fill->frame_ring[ cons & (fill->depth-1U) ];
  *fill->cons = cons+1U;

  /* Vary the offset across chunks while keeping the headers ushort aligned. */
  ulong const addr = off+256UL+((ulong)cons*38UL % 128UL);
  uchar * frame = (uchar *)test_tile.umem+addr;
  fd_memcpy( frame, pkt, sz );
  uint const idx = test_rx_submit( rx, addr, sz );

  ulong const seq = stem->seqs[0];
  ulong const old = stem->mcaches[0][ fd_mcache_line_idx( seq, stem->depths[0] ) ].chunk;
  int busy = 0;
  before_credit( &test_tile, stem, &busy );
  FD_TEST( busy && rx->cached_cons==idx+1U && fill->cached_prod==prod+1U );
  before_credit( &test_tile, stem, &busy );
  FD_TEST( *fill->prod==prod+1U && *rx->cons==idx+1U );
  ulong const recycled = stem->seqs[0]==seq ? off : fd_ulong_align_dn( old<<FD_CHUNK_LG_SZ, FD_NET_MTU );
  FD_TEST( fill->frame_ring[ prod & (fill->depth-1U) ]==recycled );
  return frame;
}

static uchar const *
test_net_tx( fd_stem_context_t * stem,
             ulong               sig,
             ulong               in_chunk,
             ulong               sz,
             ulong *             posted_sz ) {
  fd_xsk_t * xsk = &test_tile.xsk[0];
  fd_xdp_ring_t * tx = &xsk->ring_tx;
  fd_xdp_ring_t * cr = &xsk->ring_cr;
  fd_net_free_ring_t * free_tx = &test_tile.free_tx;
  uint const prod = tx->cached_prod;
  ulong const free_prod = free_tx->prod;
  *posted_sz = 0UL;
  if( before_frag( &test_tile, 0UL, prod, sig ) ) {
    FD_TEST( tx->cached_prod==prod && free_tx->prod-free_tx->cons==free_tx->depth );
    return NULL;
  }
  FD_TEST( test_tile.tx_op.xsk_idx==XSK_IDX_MAIN );
  uchar const * frame = test_tile.tx_op.frame;
  FD_TEST( frame );
  during_frag( &test_tile, 0UL, prod, sig, in_chunk, sz, 0UL );
  after_frag( &test_tile, 0UL, prod, sig, sz, 0UL, 0UL, stem );

  int busy = 0;
  if( tx->cached_prod!=prod ) {
    FD_TEST( tx->cached_prod==prod+1U && !test_tile.tx_op.frame );
    FD_TEST( free_tx->prod==free_prod );
    before_credit( &test_tile, stem, &busy );
    FD_TEST( *tx->prod==prod+1U );
    struct xdp_desc const * desc = tx->packet_ring+(prod & (tx->depth-1U));
    FD_TEST( (uchar const *)test_tile.umem+desc->addr==frame );
    *posted_sz = desc->len;
    *tx->cons = prod+1U;
    cr->frame_ring[ prod & (cr->depth-1U) ] = desc->addr;
    *cr->prod = prod+1U;
    before_credit( &test_tile, stem, &busy );
    FD_TEST( cr->cached_cons==prod+1U );
  } else if( test_tile.net.tx_route.routing_failure ) {
    FD_TEST( !test_tile.tx_op.frame );
  } else if( test_tile.tx_op.frame ) {
    /* A rejected frame is reclaimed on the next poll. */
    before_credit( &test_tile, stem, &busy );
  }
  FD_TEST( !test_tile.tx_op.frame && free_tx->prod==free_prod+1UL );
  FD_TEST( free_tx->prod-free_tx->cons==free_tx->depth );
  FD_TEST( free_tx->queue[ free_prod & (free_tx->depth-1UL) ]==(ulong)frame );
  FD_TEST( test_tile.metrics.tx_submit_cnt==test_tile.net.metrics.tx_pkt_cnt );
  return frame;
}

static void
test_packets( void ) {
  struct xdp_desc rx[ TEST_NET_DEPTH ] = {0};
  struct xdp_desc tx[ TEST_NET_DEPTH ] = {0};
  ulong fill[ TEST_NET_DEPTH ] = { TEST_NET_RX<<FD_CHUNK_LG_SZ };
  ulong comp[ TEST_NET_DEPTH ] = {0};
  ulong frames[ TEST_NET_DEPTH ];
  uint rx_prod = 0U, rx_cons = 0U;
  uint tx_prod = 0U, tx_cons = 0U;
  uint fr_prod = 1U, fr_cons = 0U;
  uint cr_prod = 0U, cr_cons = 0U;
  uint flags = 0U;

  fd_memset( &test_tile, 0, sizeof(test_tile) );
  test_tile.xsk_cnt = 1U;
  test_tile.umem = test_net_mem;
  test_tile.umem_sz = sizeof(test_net_mem);
  test_tile.tx_flusher[0].pending_wmark = 1UL;
  fd_xsk_t * xsk = &test_tile.xsk[0];
  xsk->ring_rx = (fd_xdp_ring_t){ .depth=TEST_NET_DEPTH, .packet_ring=rx, .prod=&rx_prod, .cons=&rx_cons };
  xsk->ring_tx = (fd_xdp_ring_t){ .depth=TEST_NET_DEPTH, .packet_ring=tx, .prod=&tx_prod, .cons=&tx_cons, .flags=&flags };
  xsk->ring_fr = (fd_xdp_ring_t){ .depth=TEST_NET_DEPTH, .frame_ring=fill, .prod=&fr_prod, .cons=&fr_cons, .cached_prod=1U, .flags=&flags };
  xsk->ring_cr = (fd_xdp_ring_t){ .depth=TEST_NET_DEPTH, .frame_ring=comp, .prod=&cr_prod, .cons=&cr_cons };
  for( uint i=0U; i<TEST_NET_DEPTH; i++ ) frames[i] = (ulong)fd_chunk_to_laddr( test_tile.umem, TEST_NET_TX+i*TEST_NET_CHUNKS );
  test_tile.free_tx = (fd_net_free_ring_t){ .depth=TEST_NET_DEPTH, .queue=frames, .prod=TEST_NET_DEPTH };

  test_net_run( &test_tile.net, NULL, /* tx_loopback_fallback */ 1 );
  metrics_write( &test_tile );
  TEST_NET_METRICS( NET, &test_tile.net );
  FD_TEST( FD_MCNT_GET( NET, PKT_TX_SUBMITTED_BYTES )==test_tile.net.metrics.tx_bytes_total );
}

/* Multi-shred RX steering test.  A net tile with three shred tiles
   whose net_shred out links are created out of kind_id order, behind a
   non-shred out link, so that no shred tile's out index equals its
   kind_id.  Every output has a tiny mcache so that the per-output seqs
   diverge and wrap quickly. */

#define REPAIR_PORT ((ushort)4243)
#define GOSSIP_PORT ((ushort)4244)

#define STEER_SHRED_CNT (3UL)
#define STEER_OUT_CNT   (4UL)  /* net_gossvf + 3 net_shred */
#define STEER_DEPTH     (4UL)  /* per-output mcache depth */
#define STEER_RING      (8U)   /* XDP RX and fill ring depth */
#define STEER_FRAME_CNT (STEER_OUT_CNT*STEER_DEPTH+STEER_RING)

/* STEER_DGRAM_MIN is the smallest shred datagram steered by its FEC
   set rather than to shred:0 */
#define STEER_DGRAM_MIN (offsetof( fd_shred_t, fec_set_idx )+sizeof(uint))

/* steer_out_of_owner[k] is the out index of the net_shred link
   consumed by shred:k */
static ulong const steer_out_of_owner[ STEER_SHRED_CNT ] = { 2UL, 3UL, 1UL };

static uchar steer_umem[ (STEER_FRAME_CNT+1UL)*FD_NET_MTU ] __attribute__((aligned(FD_NET_MTU)));
static uchar steer_mcache_mem[ STEER_OUT_CNT ][ FD_MCACHE_FOOTPRINT( STEER_DEPTH, 0UL ) ] __attribute__((aligned(FD_MCACHE_ALIGN)));

static struct {
  fd_frag_meta_t *  mcache    [ STEER_OUT_CNT ];
  ulong             seqs      [ STEER_OUT_CNT ];
  ulong             depths    [ STEER_OUT_CNT ];
  ulong             cr_avail  [ STEER_OUT_CNT ];
  int               reliable  [ STEER_OUT_CNT ];
  ulong             line_chunk[ STEER_OUT_CNT ][ STEER_DEPTH ]; /* expected mcache line chunks */
  fd_stem_context_t stem;
  struct xdp_desc   rx_ring[ STEER_RING ];
  ulong             fr_ring[ STEER_RING ];
  uint              rx_prod, rx_cons, fr_prod, fr_cons; /* kernel side */
  ulong             pkt_cnt;
} steer;

/* steer_write_pkt writes an Eth/IPv4/UDP frame to dport carrying a
   dgram_sz byte datagram.  If the datagram is large enough, it carries
   a shred header with slot, shred_idx and fec_set_idx.  Returns the
   frame size. */

static ulong
steer_write_pkt( uchar * frame,
                 ushort  dport,
                 ulong   slot,
                 uint    fec_set_idx,
                 uint    shred_idx,
                 ulong   dgram_sz ) {
  struct __attribute__((packed)) {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t ip4;
    fd_udp_hdr_t udp;
  } const hdr = {
    .eth = { .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) },
    .ip4 = {
      .verihl      = FD_IP4_VERIHL( 4, 5 ),
      .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
      .net_tot_len = fd_ushort_bswap( (ushort)(sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t)+dgram_sz) ),
      .saddr       = FD_IP4_ADDR( 198,51,100,1 )
    },
    .udp = {
      .net_len   = fd_ushort_bswap( (ushort)(sizeof(fd_udp_hdr_t)+dgram_sz) ),
      .net_sport = fd_ushort_bswap( 8001 ),
      .net_dport = fd_ushort_bswap( dport )
    }
  };
  fd_memcpy( frame, &hdr, sizeof(hdr) );
  uchar * dgram = frame+sizeof(hdr);
  for( ulong i=0UL; i<dgram_sz; i++ ) dgram[ i ] = (uchar)(shred_idx+i);
  if( dgram_sz>=STEER_DGRAM_MIN ) {
    FD_STORE( ulong, dgram+offsetof( fd_shred_t, slot        ), slot        );
    FD_STORE( uint,  dgram+offsetof( fd_shred_t, idx         ), shred_idx   );
    FD_STORE( uint,  dgram+offsetof( fd_shred_t, fec_set_idx ), fec_set_idx );
  }
  return sizeof(hdr)+dgram_sz;
}

/* steer_find_fec returns the next FEC set index at or after *cursor in
   slot that is owned by shred:owner, and advances *cursor past it. */

static uint
steer_find_fec( ulong  slot,
                uint * cursor,
                ulong  owner ) {
  uchar dgram[ STEER_DGRAM_MIN ] = {0};
  FD_STORE( ulong, dgram+offsetof( fd_shred_t, slot ), slot );
  for( ulong i=0UL; i<1024UL; i++ ) {
    uint const fec = *cursor;
    *cursor += 32U;
    FD_STORE( uint, dgram+offsetof( fd_shred_t, fec_set_idx ), fec );
    if( fd_net_shred_steer( dgram, sizeof(dgram), STEER_SHRED_CNT )==owner ) return fec;
  }
  FD_LOG_ERR(( "no FEC set in slot %lu owned by shred:%lu", slot, owner ));
}

/* steer_rx receives one packet (see steer_write_pkt) through the XDP
   RX ring and net_rx_event.  Asserts it was published only to out link
   exp_out, and that the frame returned to the fill ring is the one the
   publish displaced from exp_out's mcache line. */

static void
steer_rx( ushort dport,
          ulong  slot,
          uint   fec_set_idx,
          uint   shred_idx,
          ulong  dgram_sz,
          ulong  exp_out ) {
  fd_net_ctx_t * ctx          = &test_tile;
  fd_xsk_t *     xsk          = &ctx->xsk[ XSK_IDX_MAIN ];
  ulong const    chunk0       = ctx->net.pkt_buf_chunk0;
  ulong const    frame_chunks = FD_NET_MTU>>FD_CHUNK_LG_SZ;
  ulong const    exp_proto    = dport==SHRED_PORT ? DST_PROTO_SHRED : dport==REPAIR_PORT ? DST_PROTO_REPAIR : DST_PROTO_GOSSIP;

  /* Kernel moves a frame from FILL to RX.  Vary the packet offset
     across chunks while preserving fd_eth_hdr_t's two-byte alignment. */
  FD_TEST( steer.fr_cons!=xsk->ring_fr.cached_prod );
  ulong const pkt_off = xsk->ring_fr.frame_ring[ steer.fr_cons & (STEER_RING-1U) ] + (steer.pkt_cnt%3UL)*38UL;
  steer.fr_cons++;
  ulong const pkt_sz = steer_write_pkt( (uchar *)fd_chunk_to_laddr( ctx->net.pkt_buf_wksp_base, chunk0 )+pkt_off,
                                        dport, slot, fec_set_idx, shred_idx, dgram_sz );
  uint const rx_seq = test_rx_submit( &xsk->ring_rx, pkt_off, pkt_sz );

  ulong seqs_before[ STEER_OUT_CNT ];
  fd_memcpy( seqs_before, steer.seqs, sizeof(seqs_before) );
  ulong const seq       = steer.seqs[ exp_out ];
  ulong const line      = fd_mcache_line_idx( seq, STEER_DEPTH );
  ulong const exp_free  = steer.line_chunk[ exp_out ][ line ];
  uint  const fill_prod = xsk->ring_fr.cached_prod;

  net_rx_event( ctx, &steer.stem, xsk, rx_seq );
  FD_TEST( xsk->ring_rx.cached_cons==rx_seq+1U );

  /* Published to exp_out only */
  for( ulong o=0UL; o<STEER_OUT_CNT; o++ ) {
    FD_TEST( steer.seqs[ o ]==fd_seq_inc( seqs_before[ o ], (ulong)(o==exp_out) ) );
  }
  ulong const pkt_chunk = chunk0+(pkt_off>>FD_CHUNK_LG_SZ);
  fd_frag_meta_t const * mline = steer.mcache[ exp_out ]+line;
  FD_TEST( fd_frag_meta_seq_query( mline )==seq );
  FD_TEST( mline->chunk==pkt_chunk );
  FD_TEST( mline->ctl==(pkt_off & (FD_CHUNK_SZ-1UL)) );
  FD_TEST( mline->sz==pkt_sz );
  FD_TEST( fd_disco_netmux_sig_proto( mline->sig )==exp_proto );
  FD_TEST( fd_disco_netmux_sig_hdr_sz( mline->sig )==sizeof(fd_eth_hdr_t)+sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t) );

  /* The frame displaced from exp_out's mcache line was recycled */
  FD_TEST( xsk->ring_fr.cached_prod==fill_prod+1U );
  FD_TEST( xsk->ring_fr.frame_ring[ fill_prod & (STEER_RING-1U) ]==
           fd_ulong_align_dn( exp_free-chunk0, frame_chunks )<<FD_CHUNK_LG_SZ );
  steer.line_chunk[ exp_out ][ line ] = pkt_chunk;
  steer.pkt_cnt++;
}

static void
test_rx_shred_steer( void ) {
  memset( &steer, 0, sizeof(steer) );
  fd_memset( &test_tile, 0, sizeof(test_tile) );
  fd_net_ctx_t * ctx          = &test_tile;
  ulong const    frame_chunks = FD_NET_MTU>>FD_CHUNK_LG_SZ;
  ulong const    chunk0       = frame_chunks; /* frame 0 is unused so no chunk is 0 */

  /* Topology */
  static fd_topo_t topo[1];
  FD_TEST( fd_topob_new( topo, "test_shred_steer" ) );
  fd_topob_wksp( topo, "wksp" );
  fd_topo_tile_t * topo_tile = fd_topob_tile( topo, "net", "wksp", "wksp", 0UL, 0, 0, 0 );
  topo_tile->net.shred_listen_port         = SHRED_PORT;
  topo_tile->net.repair_client_listen_port = REPAIR_PORT;
  topo_tile->net.gossip_listen_port        = GOSSIP_PORT;
  for( ulong k=0UL; k<STEER_SHRED_CNT; k++ ) fd_topob_tile( topo, "shred", "wksp", "wksp", 0UL, 0, 0, 0 );
  fd_topob_link( topo, "net_gossvf", "wksp", STEER_DEPTH, 0UL, 1UL );
  fd_topob_tile_out( topo, "net", 0UL, "net_gossvf", 0UL );
  ulong const link_consumer[ STEER_SHRED_CNT ] = { 2UL, 0UL, 1UL };
  for( ulong k=0UL; k<STEER_SHRED_CNT; k++ ) {
    fd_topob_link( topo, "net_shred", "wksp", STEER_DEPTH, 0UL, 1UL );
    fd_topob_tile_out( topo, "net", 0UL, "net_shred", k );
    fd_topob_tile_in( topo, "shred", link_consumer[ k ], "wksp", "net_shred", k, FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
  }

  fd_net_rx_protos_init( &ctx->net, topo, topo_tile );
  FD_TEST( ctx->net.shred_out_cnt==STEER_SHRED_CNT );
  for( ulong k=0UL; k<STEER_SHRED_CNT; k++ ) FD_TEST( ctx->net.shred_out_idx[ k ]==steer_out_of_owner[ k ] );
  ulong out_idx, proto_id;
  FD_TEST( fd_net_rx_proto_lookup( &ctx->net, SHRED_PORT,  &out_idx, &proto_id ) && proto_id==DST_PROTO_SHRED  );
  FD_TEST( fd_net_rx_proto_lookup( &ctx->net, REPAIR_PORT, &out_idx, &proto_id ) && proto_id==DST_PROTO_REPAIR );
  FD_TEST( fd_net_rx_proto_lookup( &ctx->net, GOSSIP_PORT, &out_idx, &proto_id ) && proto_id==DST_PROTO_GOSSIP && out_idx==0UL );

  /* UMEM: frames [0,STEER_OUT_CNT*STEER_DEPTH) back the mcache lines,
     the rest start in the fill ring */
  ctx->net.pkt_buf_wksp_base = steer_umem;
  ctx->net.pkt_buf_chunk0    = chunk0;
  ctx->net.pkt_buf_wmark     = chunk0+(STEER_FRAME_CNT-1UL)*frame_chunks;
  ulong frame = 0UL;
  for( ulong o=0UL; o<STEER_OUT_CNT; o++ ) {
    steer.mcache[ o ] = fd_mcache_join( fd_mcache_new( steer_mcache_mem[ o ], STEER_DEPTH, 0UL, 0UL ) );
    FD_TEST( steer.mcache[ o ] );
    steer.depths  [ o ] = STEER_DEPTH;
    steer.cr_avail[ o ] = ULONG_MAX;
    for( ulong j=0UL; j<STEER_DEPTH; j++ ) {
      steer.line_chunk[ o ][ j ] = chunk0+(frame++)*frame_chunks;
      steer.mcache[ o ][ j ].chunk = (uint)steer.line_chunk[ o ][ j ];
    }
  }
  steer.stem = (fd_stem_context_t) {
    .mcaches      = steer.mcache,
    .seqs         = steer.seqs,
    .depths       = steer.depths,
    .cr_avail     = steer.cr_avail,
    .out_reliable = steer.reliable
  };

  ctx->xsk_cnt = 1U;
  fd_xsk_t * xsk = &ctx->xsk[ XSK_IDX_MAIN ];
  xsk->ring_rx.packet_ring = steer.rx_ring;
  xsk->ring_rx.depth       = STEER_RING;
  xsk->ring_rx.prod        = &steer.rx_prod;
  xsk->ring_rx.cons        = &steer.rx_cons;
  xsk->ring_fr.frame_ring  = steer.fr_ring;
  xsk->ring_fr.depth       = STEER_RING;
  xsk->ring_fr.prod        = &steer.fr_prod;
  xsk->ring_fr.cons        = &steer.fr_cons;
  for( uint i=0U; i<STEER_RING; i++ ) steer.fr_ring[ i ] = (frame++)*FD_NET_MTU;
  xsk->ring_fr.cached_prod = STEER_RING;
  FD_TEST( frame==STEER_FRAME_CNT );

  ulong const slot = 1000UL;
  ulong const sz   = 128UL;
  uint cursor = 0U;
  uint fec[ STEER_SHRED_CNT ];
  for( ulong k=0UL; k<STEER_SHRED_CNT; k++ ) fec[ k ] = steer_find_fec( slot, &cursor, k );

  /* Turbine and repair shreds reach every owner, including the
     nonzero ones, via the owner's out link.  The FEC sets share a slot
     but have different owners. */
  for( ulong k=0UL; k<STEER_SHRED_CNT; k++ ) {
    steer_rx( SHRED_PORT,  slot, fec[ k ], fec[ k ],    sz, steer_out_of_owner[ k ] );
    steer_rx( REPAIR_PORT, slot, fec[ k ], fec[ k ]+1U, sz, steer_out_of_owner[ k ] );
  }

  /* Every shred of a FEC set reaches the same owner, whether it
     arrives over turbine or repair. */
  for( uint i=0U; i<6U; i++ ) {
    steer_rx( (i&1U) ? REPAIR_PORT : SHRED_PORT, slot, fec[ 1 ], fec[ 1 ]+i, sz+i, steer_out_of_owner[ 1 ] );
  }

  /* Datagrams too short for a FEC set index go to shred:0, and one
     that just fits it is steered by FEC set. */
  steer_rx( SHRED_PORT,  slot, fec[ 2 ], 0U, 0UL,                 steer_out_of_owner[ 0 ] );
  steer_rx( SHRED_PORT,  slot, fec[ 2 ], 0U, STEER_DGRAM_MIN-1UL, steer_out_of_owner[ 0 ] );
  steer_rx( REPAIR_PORT, slot, fec[ 1 ], 0U, STEER_DGRAM_MIN-1UL, steer_out_of_owner[ 0 ] );
  steer_rx( SHRED_PORT,  slot, fec[ 2 ], 0U, STEER_DGRAM_MIN,     steer_out_of_owner[ 2 ] );
  steer_rx( REPAIR_PORT, slot, fec[ 1 ], 0U, STEER_DGRAM_MIN,     steer_out_of_owner[ 1 ] );

  /* Other protocols are not steered */
  steer_rx( GOSSIP_PORT, slot, fec[ 2 ], 0U, sz, 0UL );

  /* Uneven traffic makes the per-output seqs diverge while every
     mcache wraps at least twice, so recycling from the wrong output's
     mcache or seq is detected. */
  static uchar const pattern[] = { 0,1,1,2,1,0,1,1,2,1 };
  ulong pub_cnt[ STEER_SHRED_CNT ] = {0};
  for( ulong i=0UL; pub_cnt[0]<=2UL*STEER_DEPTH || pub_cnt[1]<=2UL*STEER_DEPTH || pub_cnt[2]<=2UL*STEER_DEPTH; i++ ) {
    FD_TEST( i<1000UL );
    ulong const owner = pattern[ i%sizeof(pattern) ];
    ulong const s     = slot+1UL+i/7UL;
    steer_rx( (i&1UL) ? REPAIR_PORT : SHRED_PORT, s, steer_find_fec( s, &cursor, owner ), (uint)i, sz, steer_out_of_owner[ owner ] );
    pub_cnt[ owner ]++;
  }
  FD_TEST( steer.seqs[ steer_out_of_owner[ 0 ] ]!=steer.seqs[ steer_out_of_owner[ 1 ] ] );

  /* Every frame is in exactly one place: an mcache line or the fill
     ring. */
  uchar seen[ STEER_FRAME_CNT ] = {0};
  for( ulong o=0UL; o<STEER_OUT_CNT; o++ ) {
    for( ulong j=0UL; j<STEER_DEPTH; j++ ) {
      FD_TEST( steer.mcache[ o ][ j ].chunk==steer.line_chunk[ o ][ j ] );
      ulong const f = (steer.line_chunk[ o ][ j ]-chunk0)/frame_chunks;
      FD_TEST( f<STEER_FRAME_CNT && !seen[ f ] );
      seen[ f ] = 1;
    }
  }
  FD_TEST( xsk->ring_fr.cached_prod-steer.fr_cons==STEER_RING );
  for( uint i=steer.fr_cons; i!=xsk->ring_fr.cached_prod; i++ ) {
    ulong const off = steer.fr_ring[ i & (STEER_RING-1U) ];
    FD_TEST( fd_ulong_is_aligned( off, FD_NET_MTU ) );
    ulong const f = off/FD_NET_MTU;
    FD_TEST( f<STEER_FRAME_CNT && !seen[ f ] );
    seen[ f ] = 1;
  }
  FD_TEST( ctx->net.metrics.rx_pkt_cnt==steer.pkt_cnt );

  FD_LOG_NOTICE(( "test_rx_shred_steer: pass" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_net_tx_ready();
  test_packets();
  test_rx_shred_steer();

  ulong cpu_idx = fd_tile_cpu_id( fd_tile_idx() );
  if( cpu_idx>fd_shmem_cpu_cnt() ) cpu_idx = 0UL;
  ulong part_max = fd_wksp_part_max_est( SCRATCH_MAX, 64UL );
  ulong data_max = fd_wksp_data_max_est( SCRATCH_MAX, part_max );
  fd_wksp_t * wksp = fd_wksp_join( fd_wksp_new( wksp_scratch, "wksp", 1234U, part_max, data_max ) );
  FD_TEST( wksp );
  fd_shmem_join_anonymous( "wksp", FD_SHMEM_JOIN_MODE_READ_WRITE, wksp, wksp_scratch, FD_SHMEM_NORMAL_PAGE_SZ, sizeof(wksp_scratch)>>FD_SHMEM_NORMAL_LG_PAGE_SZ );

  /* Mock a topology */
  static fd_topo_t topo[1];
  fd_topob_wksp( topo, "wksp" );
  fd_topo_tile_t * topo_tile = fd_topob_tile( topo, "net", "wksp", "wksp", cpu_idx, 0, 0, 0 );
  topo_tile->xdp.xdp_rx_queue_size = (uint)rxq_depth;
  topo_tile->xdp.xdp_tx_queue_size = (uint)txq_depth;
  topo_tile->xdp.free_ring_depth   = (uint)txq_depth;
  topo_tile->xdp.route_max         = 16UL;
  topo_tile->xdp.route_peer_max    = 16UL;
  topo_tile->xdp.route_peer_seed   = 12345UL;
  topo->workspaces[topo_tile->tile_obj_id].wksp = wksp;
  fd_memcpy(topo_tile->xdp.xdp_mode, "skb", 4);
  FD_TEST( topo_tile->tile_obj_id == topo->tile_cnt - 1 );

  /* Allocate tile memory */
  fd_topo_tile_t * net_tile = fd_wksp_alloc_laddr( wksp, scratch_align(), scratch_footprint( topo_tile ), WKSP_TAG );
  FD_TEST( net_tile );
  memset( net_tile, 0, sizeof(fd_topo_net_tile_t) );
  topo->objs[ topo_tile->tile_obj_id ].offset = (ulong)net_tile - (ulong)wksp;
  FD_TEST( fd_topo_obj_laddr( topo, topo_tile->tile_obj_id )==net_tile );


  /* Net tile UMEM/dcache */
  ulong const umem_dcache_depth   =
      rxq_depth +       /* RX mcache */
      ring_fr_depth +   /* XDP fill ring */
      xsk_rings_depth + /* XDP RX ring */
      xsk_rings_depth;  /* XDP TX ring */
  ulong const umem_dcache_data_sz = fd_dcache_req_data_sz( FD_NET_MTU, umem_dcache_depth, 1UL, 1 );
  void *      umem_dcache_mem     = fd_wksp_alloc_laddr( wksp, fd_dcache_align(), fd_dcache_footprint( umem_dcache_data_sz, 0UL ), WKSP_TAG );
  FD_TEST( fd_dcache_join( fd_dcache_new( umem_dcache_mem, umem_dcache_data_sz, 0UL ) ) );
  fd_topo_obj_t * umem_dcache_obj          = fd_topob_obj( topo, "dcache", "wksp" );
  topo->objs[ umem_dcache_obj->id ].offset = (ulong)umem_dcache_mem - (ulong)wksp;
  topo_tile->net.umem_dcache_obj_id   = umem_dcache_obj->id;
  FD_TEST( fd_topo_obj_laddr( topo, umem_dcache_obj->id )==umem_dcache_mem );

  /* Mock an RX link */
  fd_topo_link_t * const rx_link = fd_topob_link( topo, "net_shred", "wksp", rxq_depth, FD_NET_MTU, 1UL );
  FD_TEST( rx_link->id == topo->link_cnt - 1 );
  void * rx_mcache_mem = fd_wksp_alloc_laddr( wksp, fd_mcache_align(), fd_mcache_footprint( rxq_depth, 0UL ), WKSP_TAG );
  rx_link->mcache      = fd_mcache_join( fd_mcache_new( rx_mcache_mem, rxq_depth, 0UL, 0UL ) );
  FD_TEST( rx_link->mcache );
  topo->objs[ rx_link->mcache_obj_id ].offset = (ulong)rx_mcache_mem - (ulong)wksp;
  rx_link->dcache_obj_id = umem_dcache_obj->id;

  /* Mock a TX link */
  fd_topo_link_t * const tx_link = fd_topob_link( topo, "shred_net", "wksp", txq_depth, FD_NET_MTU, 1UL );
  void *  tx_mcache_mem  = fd_wksp_alloc_laddr( wksp, fd_mcache_align(), fd_mcache_footprint( txq_depth, 0UL ), WKSP_TAG );
  FD_TEST( tx_mcache_mem );
  tx_link->mcache = fd_mcache_join( fd_mcache_new( tx_mcache_mem, txq_depth, 0UL, 0UL ) );
  FD_TEST( tx_link->mcache );
  ulong  app_tx_dcache_data_sz = fd_dcache_req_data_sz( FD_NET_MTU, txq_depth, 1UL, 1 );
  void * app_tx_dcache_mem     = fd_wksp_alloc_laddr( wksp, fd_dcache_align(), fd_dcache_footprint( app_tx_dcache_data_sz, 0UL ), WKSP_TAG );
  tx_link->dcache = fd_dcache_join( fd_dcache_new( app_tx_dcache_mem, app_tx_dcache_data_sz, 0UL ) );
  FD_TEST( tx_link->dcache );

  ulong       tx_seq    = 0UL;
  ulong const tx_chunk0 = fd_dcache_compact_chunk0( fd_wksp_containing( app_tx_dcache_mem ), tx_link->dcache );
  ulong const tx_wmark  = fd_dcache_compact_wmark( fd_wksp_containing( app_tx_dcache_mem ), tx_link->dcache, FD_NET_MTU );

  /* Fib4 Routing Table setup */
  ulong const fib4_max      = 16UL;
  void * fib4_local_mem     = fd_wksp_alloc_laddr( wksp, fd_fib4_align(), fd_fib4_footprint( fib4_max,fib4_max  ), WKSP_TAG );
  void * fib4_main_mem      = fd_wksp_alloc_laddr( wksp, fd_fib4_align(), fd_fib4_footprint( fib4_max, fib4_max ), WKSP_TAG );
  FD_TEST( fd_fib4_new( fib4_local_mem, fib4_max, fib4_max, 12345UL ) );
  FD_TEST( fd_fib4_new( fib4_main_mem,  fib4_max, fib4_max, 12345UL ) );
  /* Neigh4 table setup */
  ulong const neigh4_ele_max   = 16UL;
  ulong const neigh4_probe_max =  8UL;
  void      * neigh4_hmap_mem = fd_wksp_alloc_laddr( wksp, fd_neigh4_hmap_align(), fd_neigh4_hmap_footprint( neigh4_ele_max ), WKSP_TAG );
  FD_TEST( fd_neigh4_hmap_new( neigh4_hmap_mem, neigh4_ele_max, 1 ) );
  fd_topo_obj_t * topo_neigh4_hmap = fd_topob_obj( topo, "neigh4_hmap", "wksp" );
  topo_neigh4_hmap->offset      = (ulong)neigh4_hmap_mem - (ulong)wksp;
  topo_tile->xdp.neigh4_obj_id  = topo_neigh4_hmap->id;
  fd_neigh4_hmap_t neigh4_hmap[1];
  FD_TEST( fd_neigh4_hmap_join( neigh4_hmap, neigh4_hmap_mem, neigh4_ele_max, neigh4_probe_max, 123456UL ) );

  /* Netdev table shared object setup */
  void * netdev_tbl_mem = fd_wksp_alloc_laddr( wksp, fd_netdev_tbl_align(), fd_netdev_tbl_footprint( NETDEV_MAX, BOND_MASTER_MAX ), WKSP_TAG );
  FD_TEST( netdev_tbl_mem );
  FD_TEST( fd_netdev_tbl_new( netdev_tbl_mem, NETDEV_MAX, BOND_MASTER_MAX ) );
  fd_topo_obj_t * topo_netdev_tbl_obj = fd_topob_obj( topo, "netdev_tbl", "wksp" );
  topo->objs[ topo_netdev_tbl_obj->id ].offset = (ulong)netdev_tbl_mem - (ulong)wksp;
  topo_tile->xdp.netdev_tbl_obj_id = topo_netdev_tbl_obj->id;

  /* Dummy shred tile consuming net_shred (fd_topo_net_shred_outs
     requires every net_shred link to have a shred consumer) */
  fd_topob_tile( topo, "shred", "wksp", "wksp", cpu_idx, 0, 0, 0 );

  /* Attach links to tile */
  fd_topob_tile_out( topo, "net", 0UL, "net_shred", 0UL );
  fd_topob_tile_in( topo, "shred", 0UL, "wksp", "net_shred", 0UL, FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
  fd_topob_tile_in( topo, "net", 0UL, "wksp", "shred_net", 0UL, 0, 1 );

  /* Manual "privileged_init/unprivileged init" */
  void * scratch      = fd_topo_obj_laddr( topo, topo_tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_net_ctx_t * ctx  = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_net_ctx_t ), sizeof( fd_net_ctx_t ) );
  fd_memset( ctx, 0, sizeof(fd_net_ctx_t) );
  ctx->net.tile_cnt = 1UL;
  ctx->free_tx.queue  = FD_SCRATCH_ALLOC_APPEND( l, alignof(ulong), topo_tile->xdp.free_ring_depth * sizeof(ulong) );
  ctx->free_tx.depth  = topo_tile->xdp.free_ring_depth;
  void * netdev_tbl_local = FD_SCRATCH_ALLOC_APPEND( l, fd_netdev_tbl_align(), fd_netdev_tbl_footprint( NETDEV_MAX, BOND_MASTER_MAX ) );
  init_device_table( ctx, netdev_tbl_mem, netdev_tbl_local );
  for( ulong i=0UL; i<2UL; i++ ) (void)FD_SCRATCH_ALLOC_APPEND( l, fd_fib4_align(), fd_fib4_footprint( 16UL, 16UL ) );

  FD_TEST( fd_topo_obj_laddr( topo, topo_tile->net.umem_dcache_obj_id )==umem_dcache_mem );
  void * const umem          = fd_dcache_join( umem_dcache_mem );
  FD_TEST( umem );
  ulong  const umem_frame_sz = 2048UL;

  ulong umem_sz = fd_ulong_align_dn( umem_dcache_data_sz, umem_frame_sz );

  ulong  const umem_chunk0    = ( (ulong)umem - (ulong)umem_base )>>FD_CHUNK_LG_SZ;

  ctx->umem                 = umem;
  ctx->umem_sz              = umem_sz;
  ctx->net.pkt_buf_wksp_base = umem_base;
  ctx->net.pkt_buf_chunk0    = umem_chunk0;
  ctx->net.pkt_buf_wmark     = umem_chunk0 + ((umem_sz-umem_frame_sz)>>FD_CHUNK_LG_SZ);

  topo_tile->net.shred_listen_port = SHRED_PORT;
  fd_net_rx_protos_init( &ctx->net, topo, topo_tile );

  /* Initialize out link mcache chunks (RX links) */
  ulong frame_off = 0UL;
  for( ulong j=0UL; j<fd_mcache_depth( rx_link->mcache ); j++ ) {
    rx_link->mcache[ j ].chunk = (uint)( ctx->net.pkt_buf_chunk0 + (frame_off>>FD_CHUNK_LG_SZ) );
    frame_off += frame_sz;
  }

  /* Initialize the free_tx ring */
  ulong const tx_depth  = ctx->free_tx.depth;
  for( ulong j=0; j<tx_depth; j++ ) {
    ctx->free_tx.queue[ j ] = (ulong)ctx->umem + frame_off;
    frame_off += frame_sz;
  }
  ctx->free_tx.prod = tx_depth;
  ctx->xsk_cnt = 1U;
  fd_xsk_t * xsk = &ctx->xsk[0];

  /* Initialize xsk rx_ring */
  xsk->ring_rx.packet_ring = fd_wksp_alloc_laddr( wksp, alignof(struct xdp_desc), xsk_rings_depth * sizeof(struct xdp_desc), WKSP_TAG );;
  FD_TEST( xsk->ring_rx.packet_ring );
  fd_memset( xsk->ring_rx.packet_ring, 0, xsk_rings_depth * sizeof(struct xdp_desc) );
  xsk->ring_rx.prod        = &xdp_rx_ring_prod;
  xsk->ring_rx.cons        = &xdp_rx_ring_cons;
  xsk->ring_rx.cached_prod = xdp_rx_ring_prod;
  xsk->ring_rx.cached_cons = xdp_rx_ring_cons;

  /* Initialize xsk tx ring */
  xsk->ring_tx.packet_ring = fd_wksp_alloc_laddr( wksp, alignof(struct xdp_desc), xsk_rings_depth * sizeof(struct xdp_desc), WKSP_TAG );
  FD_TEST( xsk->ring_tx.packet_ring );
  fd_memset( xsk->ring_tx.packet_ring, 0, xsk_rings_depth * sizeof(struct xdp_desc) );
  xsk->ring_tx.prod  = &xdp_tx_ring_prod;
  xsk->ring_tx.cons  = &xdp_tx_ring_cons;
  xsk->ring_tx.flags = &xdp_tx_flags;       // turn off tx flushing
  xsk->ring_tx.depth = xsk_rings_depth;

  /* Initialize xsk fill ring */
  xsk->ring_fr.frame_ring       = fd_wksp_alloc_laddr( wksp, alignof(ulong), ring_fr_depth * sizeof(ulong), WKSP_TAG );
  FD_TEST( xsk->ring_fr.frame_ring );
  fd_memset( xsk->ring_fr.frame_ring, 0, ring_fr_depth * sizeof(ulong) );
  xsk->ring_fr.depth            = ring_fr_depth;
  xsk->ring_fr.cached_prod      = 0;
  xsk->ring_fr.cached_cons      = 0;
  xsk->ring_fr.prod             = &xdp_fr_ring_prod;
  xsk->ring_fr.cons             = &xdp_fr_ring_cons;
  ulong * fr_frame_ring         = xsk->ring_fr.frame_ring;
  /* Allocate free frames for fill ring */
  for( ulong j=0UL; j<(ring_fr_depth/2UL); j++ ) {
    fr_frame_ring[ j ] = frame_off;
    frame_off         += frame_sz;
  }
  xdp_fr_ring_prod         += (ring_fr_depth/2U);
  xsk->ring_fr.cached_prod += (ring_fr_depth/2U);

  /* Initialize completion ring */
  xsk->ring_cr.frame_ring = fd_wksp_alloc_laddr( wksp, alignof(ulong), xsk_rings_depth * sizeof(ulong), WKSP_TAG );
  FD_TEST( xsk->ring_cr.frame_ring );
  fd_memset( xsk->ring_cr.frame_ring, 0, xsk_rings_depth * sizeof(ulong) );
  xsk->ring_cr.depth = xsk_rings_depth;
  xsk->ring_cr.prod  = &xdp_cr_ring_prod;
  xsk->ring_cr.cons  = &xdp_cr_ring_cons;

  /* Routing table */
  setup_routing_table( ctx, fib4_local_mem, fib4_main_mem );

  /* Ensure initial (fake) device table is valid */
  fd_net_gre_tunnels_refresh( &ctx->net, &ctx->net.router.netdev_tbl );
  for( ulong i=0UL; i<FD_NET_GRE_MAX; i++ ) FD_TEST( ctx->net.gre_tunnel_ip[i]==0U );
  FD_TEST( fd_net_tx_route( &ctx->net, FD_IP4_ADDR( 1,1,1,1 ), &ctx->net.tx_route )==0 );
  FD_TEST( ctx->net.tx_route.routing_failure );
  ctx->net.tx_route = (fd_net_tx_route_t){0};

  /* Neighbor table */
  add_neighbor( neigh4_hmap, gre0_outer_dst_ip, eth0_dst_mac_addr[0], eth0_dst_mac_addr[1], eth0_dst_mac_addr[2], eth0_dst_mac_addr[3], eth0_dst_mac_addr[4], eth0_dst_mac_addr[5] );
  add_neighbor( neigh4_hmap, gre1_outer_dst_ip, eth1_dst_mac_addr[0], eth1_dst_mac_addr[1], eth1_dst_mac_addr[2], eth1_dst_mac_addr[3], eth1_dst_mac_addr[4], eth1_dst_mac_addr[5] );
  add_neighbor( neigh4_hmap, gw_ip,     eth1_dst_mac_addr[0], eth1_dst_mac_addr[1], eth1_dst_mac_addr[2], eth1_dst_mac_addr[3], eth1_dst_mac_addr[4], eth1_dst_mac_addr[5] );
  FD_TEST( fd_neigh4_hmap_join( ctx->net.router.neigh4, fd_topo_obj_laddr( topo, topo_tile->xdp.neigh4_obj_id ), neigh4_ele_max, neigh4_probe_max, 123456UL ) );

  /* Netdev table */
  setup_netdev_table( ctx );
  fd_net_gre_tunnels_refresh( &ctx->net, &ctx->net.router.netdev_tbl );
  FD_TEST( ctx->net.gre_tunnel_ip[0]==gre0_outer_dst_ip );
  FD_TEST( ctx->net.gre_tunnel_ip[1]==gre1_outer_dst_ip );
  for( ulong i=2UL; i<FD_NET_GRE_MAX; i++ ) FD_TEST( ctx->net.gre_tunnel_ip[i]==0U );

  /* GRE routes require an inner source IP and a remote tunnel endpoint. */
  {
    ctx->net.router.if_virt = IF_IDX_ETH0;
    fd_netdev_t * gre0 = fd_netdev_tbl_query( &ctx->net.router.netdev_tbl, IF_IDX_GRE0 );
    FD_TEST( gre0 );
    ulong * fail_cnt = &ctx->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_GRE_NO_ROUTE_IDX ];
    ulong   before   = *fail_cnt;

    gre0->gre_dst_ip = 0U;
    FD_TEST( fd_net_tx_route( &ctx->net, gre0_dst_ip, &ctx->net.tx_route )==0 );
    FD_TEST( *fail_cnt==before+1UL );
    gre0->gre_dst_ip = gre0_outer_dst_ip;

    fd_fib4_hop_t hop = { .if_idx=IF_IDX_GRE0, .rtype=FD_FIB4_RTYPE_UNICAST };
    FD_TEST( fd_fib4_insert( ctx->net.router.fib_main, gre0_dst_ip, 32, 0U, &hop ) );
    FD_TEST( fd_net_tx_route( &ctx->net, gre0_dst_ip, &ctx->net.tx_route )==0 );
    FD_TEST( *fail_cnt==before+2UL );

    hop.ip4_src = gre0_src_ip;
    FD_TEST( fd_fib4_insert( ctx->net.router.fib_main, gre0_dst_ip, 32, 0U, &hop ) );
    FD_TEST( fd_net_tx_route( &ctx->net, gre0_dst_ip, &ctx->net.tx_route )==1 );
    FD_TEST( *fail_cnt==before+2UL );

    /* A loopback outer route is rejected before allocating a TX buffer. */
    gre0->gre_dst_ip = FD_IP4_ADDR( 127,0,0,1 );
    ulong const free_cons = ctx->free_tx.cons;
    ulong sig = 0UL;
    for( ushort port=1U; ; port++ ) {
      sig = fd_disco_netmux_sig( 0U, port, gre0_dst_ip, DST_PROTO_OUTGOING, 42UL );
      if( fd_disco_netmux_sig_hash( sig )%2UL==1UL ) break;
    }
    ctx->net.tile_cnt = 2UL;
    for( ulong kind_id=0UL; kind_id<2UL; kind_id++ ) {
      ctx->net.kind_id = kind_id;
      FD_TEST( before_frag( ctx, 0UL, 0UL, sig )==1 );
      FD_TEST( *fail_cnt==before+2UL+kind_id );
    }
    FD_TEST( ctx->free_tx.cons==free_cons );

    /* A GRE outer route is rejected rather than adding another tunnel. */
    gre0->gre_dst_ip = gre1_dst_ip;
    for( ulong kind_id=0UL; kind_id<2UL; kind_id++ ) {
      ctx->net.kind_id = kind_id;
      FD_TEST( before_frag( ctx, 0UL, 0UL, sig )==1 );
      FD_TEST( *fail_cnt==before+3UL+kind_id );
    }
    FD_TEST( ctx->free_tx.cons==free_cons );
    gre0->gre_dst_ip = gre0_outer_dst_ip;
    ctx->net.kind_id  = 0UL;
    ctx->net.tile_cnt = 1UL;
  }

  /* TX routes to non-XDP or non-Ethernet interfaces count as
     unsupported_interface */
  {
    ulong * fail_cnt = ctx->net.metrics.tx_slow_path_reason_cnt;
    ulong   before   = fail_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_UNSUPPORTED_INTERFACE_IDX ];

    ctx->net.router.if_virt = IF_IDX_ETH0;
    FD_TEST( fd_net_tx_route( &ctx->net, random_ip, &ctx->net.tx_route )==0 );
    FD_TEST( fail_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_UNSUPPORTED_INTERFACE_IDX ]==before+1UL );
    FD_TEST( ctx->net.tx_route.routing_failure );
    FD_TEST( ctx->net.tx_route.src_ip==default_src_ip );
    ctx->net.tx_route = (fd_net_tx_route_t){0};

    ctx->net.router.if_virt = IF_IDX_ETH1;
    fd_netdev_t * eth1 = fd_netdev_tbl_query( &ctx->net.router.netdev_tbl, IF_IDX_ETH1 );
    eth1->dev_type = ARPHRD_NONE;
    FD_TEST( fd_net_tx_route( &ctx->net, random_ip, &ctx->net.tx_route )==0 );
    FD_TEST( fail_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_UNSUPPORTED_INTERFACE_IDX ]==before+2UL );
    FD_TEST( ctx->net.tx_route.routing_failure );
    FD_TEST( ctx->net.tx_route.src_ip==default_src_ip );
    ctx->net.tx_route = (fd_net_tx_route_t){0};
    eth1->dev_type = ARPHRD_ETHER;

    /* TX binding overrides the preferred source address from the route. */
    ctx->net.bind_address = FD_IP4_ADDR( 192,0,2,1 );
    FD_TEST( fd_net_tx_route( &ctx->net, random_ip, &ctx->net.tx_route )==1 );
    FD_TEST( ctx->net.tx_route.src_ip==ctx->net.bind_address );
    ctx->net.bind_address = 0U;
    FD_TEST( fd_net_tx_route( &ctx->net, random_ip, &ctx->net.tx_route )==1 );
    FD_TEST( ctx->net.tx_route.src_ip==default_src_ip );

    ulong metrics[ FD_METRICS_TOTAL_SZ/sizeof(ulong) ] = {0};
    volatile ulong * saved_metrics = fd_metrics_tl;
    fd_metrics_tl = metrics;
    metrics_write( ctx );
    FD_TEST( fd_metrics_tl[ FD_METRICS_COUNTER_NET_PKT_TX_SLOW_PATH_ROUTED_UNSUPPORTED_INTERFACE_OFF ]==before+2UL );
    fd_metrics_tl = saved_metrics;
  }

  /* Loopback TX always targets tile 0.  A non-owning tile must not
     count it as unsupported_interface, while tile 0 must if it lacks
     the loopback XSK, and then accepts it for the socket fallback. */
  {
    ulong * fail_cnt = ctx->net.metrics.tx_slow_path_reason_cnt;
    ulong   before   = fail_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_UNSUPPORTED_INTERFACE_IDX ];
    FD_TEST( ctx->xsk_cnt==1U );

    ctx->net.tile_cnt = 2UL;
    ushort port = 1U;
    ulong  sig  = 0UL;
    for( ; ; port++ ) {
      sig = fd_disco_netmux_sig( 0U, port, banned_ip, DST_PROTO_OUTGOING, 42UL );
      if( fd_disco_netmux_sig_hash( sig )%2UL==1UL ) break;
    }

    ulong const route_fail_before = fail_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_UNSUPPORTED_ROUTE_IDX ];
    ulong const free_cons = ctx->free_tx.cons;
    for( ulong kind_id=0UL; kind_id<2UL; kind_id++ ) {
      ctx->net.kind_id = kind_id;
      int const rc = before_frag( ctx, 0UL, 0UL, sig );
      FD_TEST( rc==(int)(kind_id==0UL) );
      if( !rc ) release_tx_frame( ctx );
      FD_TEST( fail_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_UNSUPPORTED_ROUTE_IDX ]==route_fail_before+kind_id );
    }
    FD_TEST( ctx->free_tx.cons==free_cons+1UL );

    /* Only tile 0 counts a missing loopback XSK. */
    sig = fd_disco_netmux_sig( 0U, port, FD_IP4_ADDR( 127,0,0,1 ), DST_PROTO_OUTGOING, 42UL );
    ctx->net.kind_id = 1UL;
    FD_TEST( before_frag( ctx, 0UL, 0UL, sig )==1 );
    FD_TEST( fail_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_UNSUPPORTED_INTERFACE_IDX ]==before );

    ctx->net.kind_id = 0UL;
    FD_TEST( before_frag( ctx, 0UL, 0UL, sig )==0 );
    FD_TEST( fail_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_UNSUPPORTED_INTERFACE_IDX ]==before+1UL );
    FD_TEST( ctx->net.tx_route.routing_failure );
    FD_TEST( ctx->tx_op.xsk_idx==XSK_IDX_MAIN );
    release_tx_frame( ctx );

    /* Loopback as the configured XDP interface also selects tile 0. */
    uint const if_virt = ctx->net.router.if_virt;
    ulong const select_free_cons = ctx->free_tx.cons;
    ctx->net.router.if_virt = IF_IDX_LO;
    FD_TEST( fd_net_tx_select( &ctx->net, sig ) );
    ctx->net.kind_id = 1UL;
    FD_TEST( !fd_net_tx_select( &ctx->net, sig ) );
    FD_TEST( ctx->net.tx_route.use_loopback );
    FD_TEST( ctx->net.tx_route.if_idx==IF_IDX_LO );
    FD_TEST( ctx->free_tx.cons==select_free_cons );
    ctx->net.router.if_virt = if_virt;
    ctx->net.kind_id = 0UL;
    ctx->net.tile_cnt = 1UL;
  }

  /* ctx->net.in_dcache_ctx */
  ctx->net.in_dcache_ctx[ 0 ].wksp_base = fd_wksp_containing( app_tx_dcache_mem );
  ctx->net.in_dcache_ctx[ 0 ].chunk0    = tx_chunk0;
  ctx->net.in_dcache_ctx[ 0 ].wmark     = tx_wmark;

  /* Start testing */

  /* Stem publish context for RX */
  ulong rx_seq       = 0UL;
  ulong cr_avail     = ULONG_MAX;
  int   out_reliable = 0;
  fd_stem_context_t stem[1] = {{
    .mcaches             = &rx_link->mcache,
    .seqs                = &rx_seq,
    .depths              = &link_depth,
    .cr_avail            = &cr_avail,
    .out_reliable        = &out_reliable,
    .cr_decrement_amount = 0UL
  }};

  /* Socket fallback for packets that fail userland routing */
  {
    uint const fb_default_ip    = FD_IP4_ADDR( 203,0,113,88 ); /* default source address */
    uint const fb_no_route_ip   = FD_IP4_ADDR( 7,30,0,1 );     /* explicitly has no matching route */
    uint const fb_neigh_miss_ip = FD_IP4_ADDR( 7,50,0,1 );     /* missing a neighbor table entry */
    ctx->net.router.default_address = fb_default_ip;
    fd_fib4_hop_t hop = { .rtype=FD_FIB4_RTYPE_THROW };
    FD_TEST( fd_fib4_insert( ctx->net.router.fib_main, fb_no_route_ip, 32, 0U, &hop ) );
    hop = (fd_fib4_hop_t) { .if_idx=IF_IDX_ETH1, .rtype=FD_FIB4_RTYPE_UNICAST, .ip4_src=default_src_ip };
    FD_TEST( fd_fib4_insert( ctx->net.router.fib_main, fb_neigh_miss_ip, 32, 0U, &hop ) );

    /* Fallback packets share the main XSK's TX frame accounting, so they
       are dropped when no free TX frame is available. */
    {
      fd_net_free_ring_t * free           = &ctx->free_tx;
      ulong const          full_before    = ctx->metrics.tx_full_fail_cnt;
      ulong const          free_cons      = free->cons;
      free->cons = free->prod;
      FD_TEST( 1==before_frag( ctx, 0UL, tx_seq,
               fd_disco_netmux_sig( 0U, SHRED_PORT, fb_no_route_ip, DST_PROTO_OUTGOING, 0UL ) ) );
      free->cons = free_cons;
      FD_TEST( ctx->metrics.tx_full_fail_cnt==full_before+1UL );
    }

    /* Only the hash-target tile accepts a fallback packet. */
    {
      ulong const fb_sig    = fd_disco_netmux_sig( 0U, SHRED_PORT, fb_no_route_ip, DST_PROTO_OUTGOING, 0UL );
      ulong const fb_target = fd_disco_netmux_sig_hash( fb_sig ) % 2UL;
      ctx->net.tile_cnt = 2UL;
      for( ulong kind_id=0UL; kind_id<2UL; kind_id++ ) {
        ctx->net.kind_id = kind_id;
        int const rc = before_frag( ctx, 0UL, tx_seq, fb_sig );
        FD_TEST( rc==(int)(kind_id!=fb_target) );
        if( !rc ) release_tx_frame( ctx );
      }
      ctx->net.kind_id  = 0UL;
      ctx->net.tile_cnt = 1UL;
    }

    /* Only the hash-target tile counts a missing neighbor and requests
       its address from netlink. */
    {
      ulong fb_sig = fd_disco_netmux_sig( 0U, SHRED_PORT, fb_neigh_miss_ip, DST_PROTO_OUTGOING, 0UL );
      for( ushort port=SHRED_PORT; 0UL==fd_disco_netmux_sig_hash( fb_sig )%2UL; port++ ) {
        FD_TEST( port<SHRED_PORT+1000U );
        fb_sig = fd_disco_netmux_sig( 0U, port, fb_neigh_miss_ip, DST_PROTO_OUTGOING, 0UL );
      }

      ulong route_fail_before[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_CNT ];
      fd_memcpy( route_fail_before, ctx->net.metrics.tx_slow_path_reason_cnt, sizeof(route_fail_before) );
      ulong const neigh_fail_before = ctx->net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_NO_NEIGHBOR_IDX ];
      uint  const solicit_before    = ctx->net.router.solicit_ip;

      ctx->net.tile_cnt = 2UL;
      ctx->net.kind_id  = 0UL;
      FD_TEST( 1==before_frag( ctx, 0UL, tx_seq, fb_sig ) );
      FD_TEST( 0==memcmp( route_fail_before, ctx->net.metrics.tx_slow_path_reason_cnt, sizeof(route_fail_before) ) );
      FD_TEST( ctx->net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_NO_NEIGHBOR_IDX ]==neigh_fail_before );
      FD_TEST( ctx->net.router.solicit_ip==solicit_before );

      ctx->net.kind_id  = 1UL;
      FD_TEST( 0==before_frag( ctx, 0UL, tx_seq, fb_sig ) );
      release_tx_frame( ctx );
      route_fail_before[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_NO_NEIGHBOR_IDX ]++;
      FD_TEST( 0==memcmp( route_fail_before, ctx->net.metrics.tx_slow_path_reason_cnt, sizeof(route_fail_before) ) );
      FD_TEST( ctx->net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_NO_NEIGHBOR_IDX ]==neigh_fail_before+1UL );

      FD_TEST( ctx->net.router.solicit_ip==fb_neigh_miss_ip );
      ctx->net.router.solicit_ip = solicit_before;
      ctx->net.kind_id  = 0UL;
      ctx->net.tile_cnt = 1UL;
    }

    ctx->net.router.default_address = 0U;
  }

  /* Route deltas and flushes are applied on the net tile's Stem thread. */
  ctx->net.in_kind[7] = FD_NET_IN_KIND_IPROUTE;
  ctx->net.iproute_msg = (fd_iproute_msg_t) {
    .hop={ .rtype=FD_FIB4_RTYPE_UNICAST, .if_idx=77U },
    .dst_addr=FD_IP4_ADDR( 203,0,113,7 ), .table_id=RT_TABLE_MAIN,
    .op=FD_IPROUTE_OP_UPSERT, .prefix=32U
  };
  after_frag( ctx, 7UL, 0UL, 0UL, sizeof(fd_iproute_msg_t), 0UL, 0UL, NULL );
  FD_TEST( fd_fib4_lookup( ctx->net.router.fib_main, FD_IP4_ADDR( 203,0,113,7 ), 0UL ).if_idx==77U );
  ulong route_cnt = fd_fib4_cnt( ctx->net.router.fib_main );

  /* UPSERT mirrors NLM_F_REPLACE semantics.  A different metric creates a
     second route, while the same metric updates the existing route. */
  ctx->net.iproute_msg.prio       = 100U;
  ctx->net.iproute_msg.hop.if_idx = 88U;
  after_frag( ctx, 7UL, 0UL, 0UL, sizeof(fd_iproute_msg_t), 0UL, 0UL, NULL );
  FD_TEST( fd_fib4_lookup( ctx->net.router.fib_main, FD_IP4_ADDR( 203,0,113,7 ), 0UL ).if_idx==77U );
  FD_TEST( fd_fib4_cnt( ctx->net.router.fib_main )==route_cnt+1UL );
  ctx->net.iproute_msg.prio       = 0U;
  ctx->net.iproute_msg.hop.if_idx = 99U;
  after_frag( ctx, 7UL, 0UL, 0UL, sizeof(fd_iproute_msg_t), 0UL, 0UL, NULL );
  FD_TEST( fd_fib4_lookup( ctx->net.router.fib_main, FD_IP4_ADDR( 203,0,113,7 ), 0UL ).if_idx==99U );
  FD_TEST( fd_fib4_cnt( ctx->net.router.fib_main )==route_cnt+1UL );

  ctx->net.iproute_msg = (fd_iproute_msg_t){ .op=FD_IPROUTE_OP_FLUSH };
  after_frag( ctx, 7UL, 0UL, 0UL, sizeof(fd_iproute_msg_t), 0UL, 0UL, NULL );
  FD_TEST( fd_fib4_lookup( ctx->net.router.fib_main, FD_IP4_ADDR( 203,0,113,7 ), 0UL ).if_idx!=77U );
  ctx->net.iproute_msg = (fd_iproute_msg_t) {
    .hop={ .rtype=FD_FIB4_RTYPE_UNICAST, .if_idx=88U },
    .dst_addr=FD_IP4_ADDR( 198,51,100,8 ), .table_id=RT_TABLE_MAIN,
    .op=FD_IPROUTE_OP_UPSERT, .prefix=32U
  };
  after_frag( ctx, 7UL, 0UL, 0UL, sizeof(fd_iproute_msg_t), 0UL, 0UL, NULL );
  FD_TEST( fd_fib4_lookup( ctx->net.router.fib_main, FD_IP4_ADDR( 198,51,100,8 ), 0UL ).if_idx==88U );

  ulong netlink_req_depth = 8UL;
  void * netlink_req_mem = fd_wksp_alloc_laddr( wksp, fd_mcache_align(), fd_mcache_footprint( netlink_req_depth, 0UL ), WKSP_TAG );
  FD_TEST( netlink_req_mem );
  fd_frag_meta_t * netlink_mcache = fd_mcache_join( fd_mcache_new( netlink_req_mem, netlink_req_depth, 0UL, 0UL ) );
  FD_TEST( netlink_mcache );
  ulong netlink_seq          = 0UL;
  ulong netlink_cr_avail     = ULONG_MAX;
  int   netlink_out_reliable = 0;
  fd_stem_context_t netlink_stem[1] = {{
    .mcaches             = &netlink_mcache,
    .seqs                = &netlink_seq,
    .depths              = &netlink_req_depth,
    .cr_avail            = &netlink_cr_avail,
    .out_reliable        = &netlink_out_reliable,
    .cr_decrement_amount = 0UL
  }};
  ctx->net.router.netlnk_out_idx = 0UL;

  ctx->net.iproute_msg = (fd_iproute_msg_t){ .op=FD_IPROUTE_OP_FLUSH };
  after_frag( ctx, 7UL, 0UL, 0UL, sizeof(fd_iproute_msg_t), 0UL, 0UL, netlink_stem );
  for( uint i=0U; i<16U; i++ ) {
    ctx->net.iproute_msg = (fd_iproute_msg_t) {
      .hop={ .rtype=FD_FIB4_RTYPE_UNICAST, .if_idx=88U },
      .dst_addr=FD_IP4_ADDR( 198,18,0,i ), .table_id=RT_TABLE_MAIN,
      .op=FD_IPROUTE_OP_UPSERT, .prefix=32U
    };
    after_frag( ctx, 7UL, 0UL, 0UL, sizeof(fd_iproute_msg_t), 0UL, 0UL, netlink_stem );
  }
  ctx->net.iproute_msg.dst_addr = FD_IP4_ADDR( 198,18,0,16 );
  ctx->net.kind_id = 1UL;
  after_frag( ctx, 7UL, 0UL, 0UL, sizeof(fd_iproute_msg_t), 0UL, 0UL, netlink_stem );
  FD_TEST( netlink_seq==0UL );

  ctx->net.kind_id = 0UL;
  after_frag( ctx, 7UL, 0UL, 0UL, sizeof(fd_iproute_msg_t), 0UL, 0UL, netlink_stem );
  FD_TEST( netlink_seq==1UL );
  FD_TEST( netlink_mcache[ fd_mcache_line_idx( 0UL, netlink_req_depth ) ].sig==FD_NETLINK_ROUTE4_SYNC_SIG );

  /* Recycle the last UMEM frame with XDP_PACKET_HEADROOM. */
  {
    ulong const last_frame_off = umem_sz-FD_NET_MTU;
    uint const  rx_seq         = xsk->ring_rx.cached_cons;
    uint const  fill_prod      = xsk->ring_fr.cached_prod;
    xsk->ring_rx.packet_ring[ rx_seq & (xsk->ring_rx.depth-1U) ] = (struct xdp_desc){ .addr=last_frame_off+256UL, .len=0U };
    net_rx_event( ctx, stem, xsk, rx_seq );
    FD_TEST( xsk->ring_rx.cached_cons==rx_seq+1U );
    FD_TEST( xsk->ring_fr.cached_prod==fill_prod+1U );
    FD_TEST( xsk->ring_fr.frame_ring[ fill_prod & (xsk->ring_fr.depth-1U) ]==last_frame_off );
  }

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
}
