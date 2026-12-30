#include <linux/if_arp.h>
#include <linux/if_link.h>
#include <stdlib.h>
#include "fd_xdp_tile.c"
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

/* recv_vlan_pkt receives one VLAN-tagged UDP packet to SHRED_PORT
   through the XDP RX ring and before_credit.  inner_type is the
   Ethertype carried in the VLAN tag (host order).  The packet is
   expected to be published iff inner_type is IPv4.  Asserts the RX
   ring entry was consumed and one frame was returned to the fill ring.
   If published, asserts the mline points at the frame with the tag
   stripped in place.  If dropped, asserts nothing was published.
   Returns the size of the tagged frame received. */

static ulong
recv_vlan_pkt( fd_net_ctx_t *         ctx,
               fd_stem_context_t *    stem,
               fd_frag_meta_t const * mcache,
               ushort                 inner_type ) {
  struct __attribute__((packed)) {
    fd_eth_hdr_t  eth;
    fd_vlan_tag_t vlan;
    fd_ip4_hdr_t  ip4;
    fd_udp_hdr_t  udp;
    uchar         data[3];
  } vlan_pkt = {
    .eth = {
      .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_VLAN ),
    },
    .vlan = {
      .net_vid  = fd_ushort_bswap( 100 ),
      .net_type = fd_ushort_bswap( inner_type )
    },
    .ip4 = {
      .verihl      = FD_IP4_VERIHL( 4, 5 ),
      .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
      .net_tot_len = fd_ushort_bswap( 31 )
    },
    .udp = {
      .net_len   = fd_ushort_bswap( 11 ),
      .net_dport = fd_ushort_bswap( SHRED_PORT )
    },
    .data = {0xAA, 0xBB, 0xCC}
  };
  fd_memcpy( vlan_pkt.eth.dst, eth1_src_mac_addr, 6 );
  fd_memcpy( vlan_pkt.eth.src, eth1_dst_mac_addr, 6 );
  ulong const vlan_pkt_sz = sizeof(vlan_pkt);

  /* The expected published frame: the same packet without the tag */
  struct __attribute__((packed)) {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t ip4;
    fd_udp_hdr_t udp;
    uchar        data[3];
  } stripped_pkt;
  stripped_pkt.eth          = vlan_pkt.eth;
  stripped_pkt.eth.net_type = vlan_pkt.vlan.net_type;
  stripped_pkt.ip4          = vlan_pkt.ip4;
  stripped_pkt.udp          = vlan_pkt.udp;
  fd_memcpy( stripped_pkt.data, vlan_pkt.data, sizeof(stripped_pkt.data) );
  FD_TEST( sizeof(vlan_pkt)==sizeof(stripped_pkt)+sizeof(fd_vlan_tag_t) );

  int const expect_publish = inner_type==FD_ETH_HDR_TYPE_IP;

  fd_xsk_t * xsk            = &ctx->xsk[ XSK_IDX_MAIN ];
  uint       rx_cons_before = xsk->ring_rx.cached_cons;
  uint       fr_prod_before = xsk->ring_fr.cached_prod;
  ulong      seq_before     = stem->seqs[0];

  /* Pop frame off FILL ring */
  FD_TEST( xdp_fr_ring_prod!=xdp_fr_ring_cons );
  ulong const rx_frame_off = xsk->ring_fr.frame_ring[ xdp_fr_ring_cons & (ring_fr_depth-1) ];
  xdp_fr_ring_cons++;

  /* Write packet into frame */
  uchar * rx_ring_pkt = (uchar *)ctx->umem + rx_frame_off;
  fd_memcpy( rx_ring_pkt, &vlan_pkt, vlan_pkt_sz );

  /* Push frame into RX ring */
  xsk->ring_rx.packet_ring[ xdp_rx_ring_prod ].addr = rx_frame_off;
  xsk->ring_rx.packet_ring[ xdp_rx_ring_prod ].len  = (uint)vlan_pkt_sz;
  xdp_rx_ring_prod++;

  fd_frag_meta_t const * mline = mcache + fd_mcache_line_idx( seq_before, fd_mcache_depth( mcache ) );
  int charge_busy = 1;
  before_credit( ctx, stem, &charge_busy );

  /* The RX entry was consumed and a frame went back to the fill ring */
  FD_TEST( xsk->ring_rx.cached_cons==rx_cons_before+1U );
  FD_TEST( xsk->ring_fr.cached_prod==fr_prod_before+1U );

  if( expect_publish ) {
    FD_TEST( fd_frag_meta_seq_query( mline )==seq_before );
    FD_TEST( stem->seqs[0]==fd_seq_inc( seq_before, 1UL ) );

    /* The tag was stripped in place, so the frame starts 4 bytes in */
    uchar const * rx_mline_frame = (uchar const *)fd_chunk_to_laddr_const( umem_base, mline->chunk ) + mline->ctl;
    FD_TEST( (ulong)rx_mline_frame==(ulong)rx_ring_pkt+sizeof(fd_vlan_tag_t) );
    FD_TEST( mline->sz==sizeof(stripped_pkt) );
    FD_TEST( fd_disco_netmux_sig_hdr_sz( mline->sig )==sizeof(fd_eth_hdr_t)+sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t) );
    FD_TEST( fd_memeq( rx_mline_frame, &stripped_pkt, sizeof(stripped_pkt) ) );
  } else {
    FD_TEST( stem->seqs[0]==seq_before );
  }

  return vlan_pkt_sz;
}

/* Mock net.sock ops.  mock_sock records the most recent sendto call.
   If short_write is set, sendto reports one byte fewer than requested
   to simulate a failed send. */

#define MOCK_SOCK_FD (3)

static struct {
  ulong              sendto_cnt;
  void const *       buf;
  ulong              len;
  int                flags;
  struct sockaddr_in addr;
  int                short_write;
} mock_sock;

static int
mock_socket( int domain,
             int type,
             int protocol ) {
  (void)domain; (void)type; (void)protocol;
  return MOCK_SOCK_FD;
}

static long
mock_sendto( int                     sock,
             void const *            buf,
             ulong                   len,
             int                     flags,
             struct sockaddr const * addr,
             socklen_t               addr_len ) {
  FD_TEST( sock==MOCK_SOCK_FD );
  FD_TEST( addr_len==sizeof(struct sockaddr_in) );
  mock_sock.sendto_cnt++;
  mock_sock.buf   = buf;
  mock_sock.len   = len;
  mock_sock.flags = flags;
  memcpy( &mock_sock.addr, addr, sizeof(struct sockaddr_in) );
  return mock_sock.short_write ? (long)len-1L : (long)len;
}

static fd_net_sock_ops_t const mock_sock_ops = {
  .socket = mock_socket,
  .sendto = mock_sendto
};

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

/* send_fallback_pkt sends one UDP packet to dst_ip through before_frag,
   during_frag and after_frag, using the TX input link position *tx_seq
   / *tx_chunk (both advanced on return).  dst_ip must fail userland
   routing.  If send_fail is non-zero, the mock sendto reports a short
   write.  Asserts the behavior common to a successful and a failed
   send: one sendto from the IPv4 header in the UMEM frame to dst_ip
   with source address exp_src_ip, nothing submitted to the XSK TX
   ring, and the frame returned to free_tx.  Returns the size of the
   packet sent. */

static ulong
send_fallback_pkt( fd_net_ctx_t * ctx,
                   ulong *        tx_seq,
                   ulong *        tx_chunk,
                   uint           dst_ip,
                   uint           exp_src_ip,
                   int            send_fail ) {
  struct __attribute__((packed)) {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t ip4;
    fd_udp_hdr_t udp;
    uchar        data[3];
  } pkt = {
    .eth = {
      .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ),
    },
    .ip4 = {
      .verihl      = FD_IP4_VERIHL( 4, 5 ),
      .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
      .net_tot_len = fd_ushort_bswap( 31 ),
      .daddr       = dst_ip
    },
    .udp = {
      .net_len   = fd_ushort_bswap( 11 ),
      .net_dport = fd_ushort_bswap( SHRED_PORT )
    },
    .data = {0xAA, 0xBB, (uchar)send_fail}
  };
  ulong const pkt_sz = sizeof(pkt);

  fd_xsk_t *           xsk          = &ctx->xsk[ XSK_IDX_MAIN ];
  fd_net_free_ring_t * free         = &ctx->free_tx;
  uint const           tx_prod_before = xsk->ring_tx.cached_prod;
  ulong const          free_cnt_before = free->prod-free->cons;

  memset( &mock_sock, 0, sizeof(mock_sock) );
  mock_sock.short_write = send_fail;

  ulong sig = fd_disco_netmux_sig( 0, SHRED_PORT, dst_ip, DST_PROTO_OUTGOING, pkt_sz );
  FD_TEST( before_frag( ctx, 0UL, *tx_seq, sig )==0 );
  FD_TEST( ctx->net.tx_route.routing_failure );
  FD_TEST( ctx->net.tx_route.src_ip==exp_src_ip );
  FD_TEST( ctx->tx_op.xsk_idx==XSK_IDX_MAIN );
  uchar * frame = ctx->tx_op.frame;
  FD_TEST( frame );

  fd_memcpy( fd_chunk_to_laddr( ctx->net.in_dcache_ctx[ 0 ].wksp_base, *tx_chunk ), &pkt, pkt_sz );
  during_frag( ctx, 0UL, *tx_seq, sig, *tx_chunk, pkt_sz, 0UL );
  after_frag ( ctx, 0UL, *tx_seq, sig, pkt_sz, 0UL, 0UL, NULL );

  /* Sent once, from the IPv4 header in the UMEM frame */
  FD_TEST( mock_sock.sendto_cnt==1UL );
  FD_TEST( mock_sock.buf==frame+sizeof(fd_eth_hdr_t) );
  FD_TEST( mock_sock.len==pkt_sz-sizeof(fd_eth_hdr_t) );
  FD_TEST( mock_sock.flags==MSG_DONTWAIT );
  FD_TEST( mock_sock.addr.sin_family==AF_INET );
  FD_TEST( mock_sock.addr.sin_addr.s_addr==dst_ip );

  /* fd_net_tx_pkt_prep filled the source address and checksum */
  fd_ip4_hdr_t const * sent_ip4 = (fd_ip4_hdr_t const *)mock_sock.buf;
  FD_TEST( sent_ip4->saddr==exp_src_ip );
  FD_TEST( fd_ip4_hdr_check( sent_ip4 )==0 );

  /* Nothing was submitted to the XSK TX ring */
  FD_TEST( xsk->ring_tx.cached_prod==tx_prod_before );

  /* The frame was returned to free_tx */
  FD_TEST( !ctx->tx_op.frame );
  FD_TEST( free->prod-free->cons==free_cnt_before );
  FD_TEST( free->queue[ (free->prod-1UL) & (free->depth-1UL) ]==(ulong)frame );

  mock_sock.short_write = 0;
  (*tx_seq)++;
  *tx_chunk = fd_dcache_compact_next( *tx_chunk, pkt_sz,
                                      ctx->net.in_dcache_ctx[ 0 ].chunk0,
                                      ctx->net.in_dcache_ctx[ 0 ].wmark );
  return pkt_sz;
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
  fd_net_ctx_t      ctx;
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
  fd_net_ctx_t * ctx          = &steer.ctx;
  fd_xsk_t *     xsk          = &ctx->xsk[ XSK_IDX_MAIN ];
  ulong const    chunk0       = ctx->net.pkt_buf_chunk0;
  ulong const    frame_chunks = FD_NET_MTU>>FD_CHUNK_LG_SZ;
  ulong const    exp_proto    = dport==SHRED_PORT ? DST_PROTO_SHRED : dport==REPAIR_PORT ? DST_PROTO_REPAIR : DST_PROTO_GOSSIP;

  /* Kernel moves a frame from FILL to RX.  Exercise packets starting
     partway into the frame. */
  FD_TEST( steer.fr_cons!=xsk->ring_fr.cached_prod );
  ulong const pkt_off = xsk->ring_fr.frame_ring[ steer.fr_cons & (STEER_RING-1U) ] + (steer.pkt_cnt%3UL)*37UL;
  steer.fr_cons++;
  ulong const pkt_sz = steer_write_pkt( (uchar *)fd_chunk_to_laddr( ctx->net.pkt_buf_wksp_base, chunk0 )+pkt_off,
                                        dport, slot, fec_set_idx, shred_idx, dgram_sz );
  uint const rx_seq = xsk->ring_rx.cached_cons;
  xsk->ring_rx.packet_ring[ rx_seq & (STEER_RING-1U) ] = (struct xdp_desc){ .addr=pkt_off, .len=(uint)pkt_sz };
  steer.rx_prod = rx_seq+1U;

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
  fd_net_ctx_t * ctx          = &steer.ctx;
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
  ulong       tx_chunk  = tx_chunk0;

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
  FD_TEST( fd_net_sock_init_ops( &ctx->net.sock, &mock_sock_ops )==&ctx->net.sock );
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

  struct __attribute__((packed)) {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t outer_ip4;
    fd_gre_hdr_t gre;
    fd_ip4_hdr_t inner_ip4;
    fd_udp_hdr_t udp;
    uchar        data[3];
  } rx_pkt_gre = {
    .eth = {
      .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ),
    },
    .outer_ip4 = {
      .verihl      = FD_IP4_VERIHL( 4, 5 ),
      .protocol    = FD_IP4_HDR_PROTOCOL_GRE,
      .net_tot_len = fd_ushort_bswap( 55 )
    },
    .gre = {
      .flags_version = FD_GRE_HDR_FLG_VER_BASIC,
      .protocol      = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP )
    },
    .inner_ip4 = {
      .verihl      = FD_IP4_VERIHL( 4, 5 ),
      .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
      .net_tot_len = fd_ushort_bswap( 31 )
    },
    .udp = {
      .net_len   = fd_ushort_bswap( 11 ),
      .net_dport = fd_ushort_bswap( SHRED_PORT )
    },
    .data = {0xFF, 0xFF, 0}
  };

  struct __attribute__((packed)) {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t inner_ip4;
    fd_udp_hdr_t udp;
    uchar        data[3];
  } rx_pkt = {
    .eth = {
      .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ),
    },
    .inner_ip4 = {
      .verihl      = FD_IP4_VERIHL( 4, 5 ),
      .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
      .net_tot_len = fd_ushort_bswap( 31 )
    },
    .udp = {
      .net_len   = fd_ushort_bswap( 11 ),
      .net_dport = fd_ushort_bswap( SHRED_PORT )
    },
    .data = {0xFF, 0xFF, 0}
  };

  uchar eth_mac_addrs_before_frag_gre[12];
  uchar eth_mac_addrs_before_frag[12];
  fd_memcpy( eth_mac_addrs_before_frag,     eth1_dst_mac_addr, 6 );
  fd_memcpy( eth_mac_addrs_before_frag + 6, eth1_src_mac_addr, 6 );

  struct __attribute__((packed)) {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t inner_ip4;
    fd_udp_hdr_t udp;
    uchar        data[3];
  } tx_pkt_before_frag_gre = {
    .eth = {
      .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ),
    },
    .inner_ip4 = {
      .verihl      = FD_IP4_VERIHL( 4, 5 ),
      .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
      .net_tot_len = fd_ushort_bswap( 31 ),
      .daddr       = gre0_dst_ip
    },
    .udp = {
      .net_len   = fd_ushort_bswap( 11 ),
      .net_dport = fd_ushort_bswap( SHRED_PORT )
    },
    .data = {0xFF, 0xFF, 0}
  };

  struct __attribute__((packed)) {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t ip4;
    fd_udp_hdr_t udp;
    uchar        data[3];
  } tx_pkt_before_during_frag = {
    .eth = {
      .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ),
      .dst      = {0xff,0xff,0xff,0xff,0xff,0xff},
      .src      = {0xff,0xff,0xff,0xff,0xff,0xff}
    },
    .ip4 = {
      .verihl      = FD_IP4_VERIHL( 4, 5 ),
      .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
      .net_tot_len = fd_ushort_bswap( 31 ),
      .daddr       = random_ip
    },
    .udp = {
      .net_len   = fd_ushort_bswap( 11 ),
      .net_dport = fd_ushort_bswap( SHRED_PORT )
    },
    .data = {0xFF, 0xFF, 0}
  };

  struct __attribute__((packed)) {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t outer_ip4;
    fd_gre_hdr_t gre;
    fd_ip4_hdr_t inner_ip4;
    fd_udp_hdr_t udp;
    uchar        data[3];
  } tx_pkt_after_frag_gre = {
    .eth = {
      .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP )
    },
    .outer_ip4 = {
      .verihl       = FD_IP4_VERIHL( 4, 5 ),
      .ttl          = 64,
      .protocol     = FD_IP4_HDR_PROTOCOL_GRE,
      .net_tot_len  = fd_ushort_bswap( sizeof(fd_ip4_hdr_t) + sizeof(fd_gre_hdr_t) + 31 ),
      .net_frag_off = fd_ushort_bswap( FD_IP4_HDR_FRAG_OFF_DF ),
      .saddr        = gre0_outer_src_ip,
      .daddr        = gre0_outer_dst_ip
    },
    .gre = {
      .flags_version = FD_GRE_HDR_FLG_VER_BASIC,
      .protocol      = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP )
    },
    .inner_ip4 = {
      .verihl      = FD_IP4_VERIHL( 4, 5 ),
      .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
      .net_tot_len = fd_ushort_bswap( 31 ),
      .saddr       = gre0_src_ip,
      .daddr       = gre0_dst_ip
    },
    .udp = {
      .net_len   = fd_ushort_bswap( 11 ),
      .net_dport = fd_ushort_bswap( SHRED_PORT )
    },
    .data = {0xFF, 0xFF, 0}
  };

  struct __attribute__((packed)) {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t ip4;
    fd_udp_hdr_t udp;
    uchar        data[3];
  } tx_pkt_after_frag = {
    .eth = {
      .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ),
    },
    .ip4 = {
      .verihl      = FD_IP4_VERIHL( 4, 5 ),
      .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
      .net_tot_len = fd_ushort_bswap( 31 ),
      .saddr       = default_src_ip,
      .daddr       = random_ip
    },
    .udp = {
      .net_len   = fd_ushort_bswap( 11 ),
      .net_dport = fd_ushort_bswap( SHRED_PORT )
    },
    .data = {0xFF, 0xFF, 0}
  };
  fd_memcpy( tx_pkt_after_frag.eth.dst, eth1_dst_mac_addr, 6 );
  fd_memcpy( tx_pkt_after_frag.eth.src, eth1_src_mac_addr, 6 );
  FD_STORE( ushort, &tx_pkt_after_frag.ip4.check, fd_ip4_hdr_check( &tx_pkt_after_frag.ip4 ) );

  /*
    The test loop tests the XDP tile's packet processing during before_credit,
    before_frag, during_frag, and after_frag. The loop runs 6 iterations,
    cycling through 3 different packet configurations twice:
    - Case 0 (GRE tunnel 0): ETH0 interface with GRE encapsulation
    - Case 1 (GRE tunnel 1): ETH1 interface with GRE encapsulation
    - Case 2 (Non-GRE): ETH1 interface with standard packet processing
  */

  for( uint i=0; i<6; ++i ) {
    int charge_busy            = 1;
    ctx->rr_idx = 0U;

    rx_pkt_gre.data[2]                = (uchar)i;
    rx_pkt.data[2]                    = (uchar)i;
    tx_pkt_before_frag_gre.data[2]    = (uchar)i;
    tx_pkt_before_during_frag.data[2] = (uchar)i;
    tx_pkt_after_frag_gre.data[2]     = (uchar)i;
    tx_pkt_after_frag.data[2]         = (uchar)i;

    /* before_credit */
    void * before_credit_input;
    ulong  before_credit_input_sz;
    void * before_credit_expected;
    ulong  before_credit_expected_sz;

    uint   before_frag_dst_ip;
    ulong  before_frag_hdr_sz;
    void * before_frag_expected_mac_addr;
    uint   before_frag_expected_src_ip;

    ulong gre_outer_src_ip = 0;
    ulong gre_outer_dst_ip = 0;
    ulong use_gre = 0;

    void * during_frag_src;
    ulong  during_frag_src_sz;

    void * after_frag_expected;
    ulong  after_frag_expected_sz;


    switch (i % 3) {
      case 0: { // gre0
        fd_memcpy( eth_mac_addrs_before_frag_gre,     eth0_dst_mac_addr, 6 );
        fd_memcpy( eth_mac_addrs_before_frag_gre + 6, eth0_src_mac_addr, 6 );

        xsk->if_idx = ctx->net.router.if_virt = IF_IDX_ETH0;
        rx_pkt_gre.outer_ip4.saddr = gre0_outer_dst_ip;
        rx_pkt_gre.outer_ip4.daddr = gre0_outer_src_ip;
        before_credit_input       = &rx_pkt_gre;
        before_credit_input_sz    = sizeof(rx_pkt_gre);
        before_credit_expected    = &rx_pkt;
        before_credit_expected_sz = sizeof(rx_pkt);

        tx_pkt_before_frag_gre.inner_ip4.daddr = gre0_dst_ip;
        before_frag_dst_ip                     = gre0_dst_ip;
        before_frag_hdr_sz                     = sizeof(tx_pkt_before_frag_gre);
        before_frag_expected_mac_addr          = eth_mac_addrs_before_frag_gre;
        before_frag_expected_src_ip            = gre0_src_ip;
        gre_outer_src_ip                       = gre0_outer_src_ip;
        gre_outer_dst_ip                       = gre0_outer_dst_ip;
        use_gre                                = 1;

        during_frag_src                        = &tx_pkt_before_frag_gre;
        during_frag_src_sz                     = sizeof(tx_pkt_before_frag_gre);

        after_frag_expected    = &tx_pkt_after_frag_gre;
        after_frag_expected_sz = sizeof(tx_pkt_after_frag_gre);
        tx_pkt_after_frag_gre.inner_ip4.saddr = gre0_src_ip;
        tx_pkt_after_frag_gre.inner_ip4.daddr = gre0_dst_ip;
        tx_pkt_after_frag_gre.outer_ip4.saddr = gre0_outer_src_ip;
        tx_pkt_after_frag_gre.outer_ip4.daddr = gre0_outer_dst_ip;
        tx_pkt_after_frag_gre.inner_ip4.check = 0;
        tx_pkt_after_frag_gre.outer_ip4.check = 0;
        fd_memcpy( tx_pkt_after_frag_gre.eth.dst, eth0_dst_mac_addr, 6 );
        fd_memcpy( tx_pkt_after_frag_gre.eth.src, eth0_src_mac_addr, 6 );

        FD_STORE( ushort, &tx_pkt_after_frag_gre.outer_ip4.check, fd_ip4_hdr_check_fast( &tx_pkt_after_frag_gre.outer_ip4 ) );
        FD_STORE( ushort, &tx_pkt_after_frag_gre.inner_ip4.check, fd_ip4_hdr_check( &tx_pkt_after_frag_gre.inner_ip4 ) );
        break;
      }
      case 1: { // gre1
        fd_memcpy( eth_mac_addrs_before_frag_gre,     eth1_dst_mac_addr, 6 );
        fd_memcpy( eth_mac_addrs_before_frag_gre + 6, eth1_src_mac_addr, 6 );

        xsk->if_idx = ctx->net.router.if_virt = IF_IDX_ETH1;
        rx_pkt_gre.outer_ip4.saddr = gre1_outer_dst_ip;
        rx_pkt_gre.outer_ip4.daddr = gre1_outer_src_ip;

        before_credit_input       = &rx_pkt_gre;
        before_credit_input_sz    = sizeof(rx_pkt_gre);
        before_credit_expected    = &rx_pkt;
        before_credit_expected_sz = sizeof(rx_pkt);

        tx_pkt_before_frag_gre.inner_ip4.daddr = gre1_dst_ip;
        before_frag_dst_ip                     = gre1_dst_ip;
        before_frag_hdr_sz                     = sizeof(tx_pkt_before_frag_gre);
        before_frag_expected_mac_addr          = eth_mac_addrs_before_frag_gre;
        before_frag_expected_src_ip            = gre1_src_ip;
        gre_outer_src_ip                       = gre1_outer_src_ip;
        gre_outer_dst_ip                       = gre1_outer_dst_ip;
        use_gre                                = 1;

        during_frag_src                        = &tx_pkt_before_frag_gre;
        during_frag_src_sz                     = sizeof(tx_pkt_before_frag_gre);

        after_frag_expected                   = &tx_pkt_after_frag_gre;
        after_frag_expected_sz                = sizeof(tx_pkt_after_frag_gre);
        tx_pkt_after_frag_gre.inner_ip4.saddr = gre1_src_ip;
        tx_pkt_after_frag_gre.inner_ip4.daddr = gre1_dst_ip;
        tx_pkt_after_frag_gre.outer_ip4.saddr = gre1_outer_src_ip;
        tx_pkt_after_frag_gre.outer_ip4.daddr = gre1_outer_dst_ip;
        tx_pkt_after_frag_gre.inner_ip4.check = 0;
        tx_pkt_after_frag_gre.outer_ip4.check = 0;
        fd_memcpy( tx_pkt_after_frag_gre.eth.dst, eth1_dst_mac_addr, 6 );
        fd_memcpy( tx_pkt_after_frag_gre.eth.src, eth1_src_mac_addr, 6 );

        FD_STORE( ushort, &tx_pkt_after_frag_gre.outer_ip4.check, fd_ip4_hdr_check_fast( &tx_pkt_after_frag_gre.outer_ip4 ) );
        FD_STORE( ushort, &tx_pkt_after_frag_gre.inner_ip4.check, fd_ip4_hdr_check( &tx_pkt_after_frag_gre.inner_ip4 ) );
        break;
      }
      case 2: { // non-gre
        xsk->if_idx = ctx->net.router.if_virt = IF_IDX_ETH1;

        before_credit_input       = &rx_pkt;
        before_credit_input_sz    = sizeof(rx_pkt);
        before_credit_expected    = &rx_pkt;
        before_credit_expected_sz = sizeof(rx_pkt);

        before_frag_dst_ip            = random_ip;
        before_frag_hdr_sz            = sizeof(tx_pkt_before_during_frag);
        before_frag_expected_mac_addr = eth_mac_addrs_before_frag;
        before_frag_expected_src_ip   = default_src_ip;
        use_gre                       = 0;

        during_frag_src         = &tx_pkt_before_during_frag;
        during_frag_src_sz      = sizeof(tx_pkt_before_during_frag);

        after_frag_expected    = &tx_pkt_after_frag;
        after_frag_expected_sz = sizeof(tx_pkt_after_frag);
        break;
      }
      default: FD_LOG_CRIT(( "invalid test case" ));
    }

    /* before credit -  test rx path ***********************************

       When the NIC receives a packet, the kernel moves a frame from
       FILL to RX.  Then the net tile before_credit callback moves the
       frame from RX to mcache. */

    /* Pop frame off FILL ring */
    FD_TEST( xdp_fr_ring_prod!=xdp_fr_ring_cons );
    ulong const rx_frame_off = fr_frame_ring[ xdp_fr_ring_cons & (ring_fr_depth-1) ] + (ulong)i*37UL; /* exercise unaligned offsets */
    xdp_fr_ring_cons++;

    /* Write packet into frame */
    uchar * rx_ring_pkt = (uchar *)ctx->umem + rx_frame_off;
    fd_memcpy( rx_ring_pkt, before_credit_input, before_credit_input_sz );

    /* Push frame into RX ring */
    xsk->ring_rx.packet_ring[ xdp_rx_ring_prod ].addr = rx_frame_off;
    xsk->ring_rx.packet_ring[ xdp_rx_ring_prod ].len  = (uint)before_credit_input_sz;
    xdp_rx_ring_prod++;

    /* Get net tile to move RX frame->mline */
    ulong const seq_before = stem->seqs[0];
    fd_frag_meta_t const * mline = rx_link->mcache + fd_mcache_line_idx( seq_before, fd_mcache_depth( rx_link->mcache ) );
    before_credit( ctx, stem, &charge_busy );
    FD_TEST( fd_frag_meta_seq_query( mline )==seq_before );
    FD_TEST( stem->seqs[0]==fd_seq_inc( seq_before, 1UL ) );

    /* Validate produced mline:  Check that the mline points to the same
       frame as the XDP packet we fed in.  The pointer might move
       a few bytes up, as we remove the GRE header. */
    uchar const * rx_mline_frame = (uchar const *)fd_chunk_to_laddr_const( umem_base, mline->chunk ) + mline->ctl;
    if( use_gre ) {
      /* Accounting for 24 byte GRE overhead removed */
      rx_ring_pkt += 24;
    }
    FD_TEST( (ulong)rx_mline_frame == (ulong)rx_ring_pkt );
    FD_TEST( mline->sz==before_credit_expected_sz );
    FD_TEST( fd_memeq( rx_mline_frame, before_credit_expected, before_credit_expected_sz ) );

    /* before_frag - test tx routing **********************************/

    ulong sig = fd_disco_netmux_sig( 0, SHRED_PORT, before_frag_dst_ip, DST_PROTO_OUTGOING, before_frag_hdr_sz );
    ulong const fast_before = ctx->net.metrics.tx_route_result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ];
    ulong const slow_before = ctx->net.metrics.tx_route_result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ];
    FD_TEST( before_frag( ctx, 0, tx_seq, sig ) == 0 ) ;
    FD_TEST( ctx->tx_op.frame );
    FD_TEST( ctx->net.metrics.tx_route_result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ]==fast_before+1UL );
    FD_TEST( ctx->net.metrics.tx_route_result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ]==slow_before     );
    FD_TEST( ctx->net.tx_route.if_idx==xsk->if_idx );
    FD_TEST( fd_memeq( ctx->net.tx_route.mac_addrs, before_frag_expected_mac_addr, 12 ) );
    FD_TEST( ctx->net.tx_route.src_ip==before_frag_expected_src_ip );
    FD_TEST( ctx->net.tx_route.use_gre == use_gre                  );
    FD_TEST( ctx->net.tx_route.mtu==1500U );
    if( use_gre ) {
      FD_TEST( ctx->net.tx_route.gre_outer_src_ip==gre_outer_src_ip  );
      FD_TEST( ctx->net.tx_route.gre_outer_dst_ip==gre_outer_dst_ip  );
    }

    /* during_frag */
    uchar * src = fd_chunk_to_laddr( ctx->net.in_dcache_ctx[ 0 ].wksp_base, tx_chunk );
    fd_memcpy( src, during_frag_src, during_frag_src_sz );
    during_frag( ctx, 0, tx_seq, 0, tx_chunk, during_frag_src_sz, 0 );

    /* Outer GRE headers must not count toward the inner IPv4 header bounds. */
    if( i==0U ) {
      ulong const ip_off = sizeof(fd_eth_hdr_t)+sizeof(fd_ip4_hdr_t)+sizeof(fd_gre_hdr_t);
      fd_ip4_hdr_t * ip4 = (fd_ip4_hdr_t *)( (uchar *)ctx->tx_op.frame + ip_off );
      ip4->verihl = FD_IP4_VERIHL( 4,10 );
      uint  tx_prod_before    = xsk->ring_tx.cached_prod;
      ulong tx_invalid_before = ctx->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_INVALID_IDX ];
      after_frag( ctx, 0, tx_seq, 0, during_frag_src_sz, 0, 0, NULL );
      FD_TEST( xsk->ring_tx.cached_prod==tx_prod_before );
      FD_TEST( ctx->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_INVALID_IDX ]==tx_invalid_before+1UL );
      during_frag( ctx, 0, tx_seq, 0, tx_chunk, during_frag_src_sz, 0 );

      /* Reject GRE over the outer MTU, then accept the exact boundary. */
      ctx->net.tx_route.mtu = (ushort)(after_frag_expected_sz-sizeof(fd_eth_hdr_t)-1UL);
      after_frag( ctx, 0, tx_seq, 0, during_frag_src_sz, 0, 0, NULL );
      FD_TEST( xsk->ring_tx.cached_prod==tx_prod_before );
      FD_TEST( ctx->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_INVALID_IDX ]==tx_invalid_before+2UL );
      during_frag( ctx, 0, tx_seq, 0, tx_chunk, during_frag_src_sz, 0 );
      ctx->net.tx_route.mtu++;
    }

    /* after_frag */
    ulong tx_metric_before = ctx->metrics.tx_submit_cnt;
    after_frag( ctx, 0, tx_seq, 0, during_frag_src_sz, 0, 0, NULL );
    ulong tx_metric_after  = ctx->metrics.tx_submit_cnt;
    FD_TEST( tx_metric_before+1==tx_metric_after ); /* assert that XDP tile published a TX frame */
    ulong tx_prod = xsk->ring_tx.cached_prod;
    struct xdp_desc * tx_ring_entry = &xsk->ring_tx.packet_ring[tx_prod-1];
    FD_TEST( tx_ring_entry->len==after_frag_expected_sz );
    void * after_frag_output = (void *)((ulong)tx_ring_entry->addr + (ulong)ctx->umem);
    FD_TEST( fd_memeq( after_frag_output, after_frag_expected, after_frag_expected_sz ) );
    tx_seq++;
    tx_chunk = fd_dcache_compact_next( tx_chunk, during_frag_src_sz, tx_chunk0, tx_wmark );
  }

  /* Socket fallback for packets that fail userland routing */
  {
    uint const fb_default_ip    = FD_IP4_ADDR( 203,0,113,88 ); /* default source address */
    uint const fb_no_route_ip   = FD_IP4_ADDR( 7,30,0,1 );     /* explicitly has no matching route */
    uint const fb_missing_if_ip = FD_IP4_ADDR( 7,40,0,1 );     /* route names an absent interface */
    uint const fb_neigh_miss_ip = FD_IP4_ADDR( 7,50,0,1 );     /* missing a neighbor table entry */
    ctx->net.router.default_address = fb_default_ip;
    fd_fib4_hop_t hop = { .rtype=FD_FIB4_RTYPE_THROW };
    FD_TEST( fd_fib4_insert( ctx->net.router.fib_main, fb_no_route_ip, 32, 0U, &hop ) );
    hop = (fd_fib4_hop_t) { .if_idx=999U, .rtype=FD_FIB4_RTYPE_UNICAST };
    FD_TEST( fd_fib4_insert( ctx->net.router.fib_main, fb_missing_if_ip, 32, 0U, &hop ) );
    hop = (fd_fib4_hop_t) { .if_idx=IF_IDX_ETH1, .rtype=FD_FIB4_RTYPE_UNICAST, .ip4_src=default_src_ip };
    FD_TEST( fd_fib4_insert( ctx->net.router.fib_main, fb_neigh_miss_ip, 32, 0U, &hop ) );

    /* Packets that fail userland routing are sent on net.sock and
       counted as submitted.  Each case exercises a different failure
       path. */
    {
      struct { uint dst_ip; uint src_ip; uint if_virt; } const cases[] = {
        { fb_no_route_ip,           fb_default_ip,            IF_IDX_ETH1 }, /* no route         */
        { banned_ip,                fb_default_ip,            IF_IDX_ETH1 }, /* unsupported type */
        { fb_missing_if_ip,         fb_default_ip,            IF_IDX_ETH1 }, /* missing iface    */
        { random_ip,                default_src_ip,           IF_IDX_ETH0 }, /* iface!=if_virt   */
        { fb_neigh_miss_ip,         default_src_ip,           IF_IDX_ETH1 }, /* neighbor miss    */
        { FD_IP4_ADDR( 127,0,0,1 ), FD_IP4_ADDR( 127,0,0,1 ), IF_IDX_ETH1 }, /* no loopback XSK  */
      };
      for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
        xsk->if_idx = ctx->net.router.if_virt = cases[ i ].if_virt;
        ulong * drop_cnt         = ctx->net.metrics.tx_drop_cnt;
        ulong * result_cnt       = ctx->net.metrics.tx_route_result_cnt;
        ulong   submit_before    = ctx->metrics.tx_submit_cnt;
        ulong   pkt_before       = ctx->net.metrics.tx_pkt_cnt;
        ulong   bytes_before     = ctx->net.metrics.tx_bytes_total;
        ulong   sock_before      = ctx->net.metrics.tx_slow_path_submit_cnt;
        ulong   sock_fail_before = drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOCKET_SEND_FAILURE_IDX ];
        ulong   fast_before      = result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ];
        ulong   slow_before      = result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ];

        ulong pkt_sz = send_fallback_pkt( ctx, &tx_seq, &tx_chunk,
                                          cases[ i ].dst_ip, cases[ i ].src_ip, /*send_fail=*/0 );

        FD_TEST( ctx->metrics.tx_submit_cnt               ==submit_before+1UL   );
        FD_TEST( ctx->net.metrics.tx_pkt_cnt              ==pkt_before+1UL      );
        FD_TEST( ctx->net.metrics.tx_bytes_total          ==bytes_before+pkt_sz );
        FD_TEST( ctx->net.metrics.tx_slow_path_submit_cnt ==sock_before+1UL     );
        FD_TEST( drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOCKET_SEND_FAILURE_IDX ]==sock_fail_before );
        FD_TEST( result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ]==fast_before     );
        FD_TEST( result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ]==slow_before+1UL );
      }
      /* The neighbor miss still requests a solicitation */
      FD_TEST( ctx->net.router.solicit_ip==fb_neigh_miss_ip );
      ctx->net.router.solicit_ip = 0U;
      xsk->if_idx = ctx->net.router.if_virt = IF_IDX_ETH1;
    }

    /* A failed socket send is counted as a SocketSendFailure drop, and
       no success metrics are counted. */
    {
      ulong * drop_cnt         = ctx->net.metrics.tx_drop_cnt;
      ulong   submit_before    = ctx->metrics.tx_submit_cnt;
      ulong   pkt_before       = ctx->net.metrics.tx_pkt_cnt;
      ulong   bytes_before     = ctx->net.metrics.tx_bytes_total;
      ulong   sock_before      = ctx->net.metrics.tx_slow_path_submit_cnt;
      ulong   sock_fail_before = drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOCKET_SEND_FAILURE_IDX ];
      ulong   slow_before      = ctx->net.metrics.tx_route_result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ];

      send_fallback_pkt( ctx, &tx_seq, &tx_chunk, fb_no_route_ip, fb_default_ip, /*send_fail=*/1 );

      FD_TEST( ctx->metrics.tx_submit_cnt               ==submit_before );
      FD_TEST( ctx->net.metrics.tx_pkt_cnt              ==pkt_before    );
      FD_TEST( ctx->net.metrics.tx_bytes_total          ==bytes_before  );
      FD_TEST( ctx->net.metrics.tx_slow_path_submit_cnt ==sock_before   );
      FD_TEST( drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOCKET_SEND_FAILURE_IDX ]==sock_fail_before+1UL );
      /* Routed to the slow path even though the send then failed */
      FD_TEST( ctx->net.metrics.tx_route_result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ]==slow_before+1UL );
    }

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

    /* A GRE route whose outer endpoint fails routing is encapsulated in
       userland and sent on net.sock to the outer endpoint.  The outer
       source is the GRE device's source, else the fallback source of
       the failed outer route.  The outer routes fail because they use
       an interface other than if_virt. */
    {
      struct {
        uint inner_dst_ip; uint inner_src_ip;
        uint outer_dst_ip; uint outer_src_ip;
        uint if_virt;
      } const cases[] = {
        { gre0_dst_ip, gre0_src_ip, gre0_outer_dst_ip, gre0_outer_src_ip, IF_IDX_ETH1 }, /* device source */
        { gre1_dst_ip, gre1_src_ip, gre1_outer_dst_ip, gre1_outer_src_ip, IF_IDX_ETH0 }, /* route source  */
      };
      for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
        xsk->if_idx = ctx->net.router.if_virt = cases[ i ].if_virt;

        struct __attribute__((packed)) {
          fd_eth_hdr_t eth;
          fd_ip4_hdr_t ip4;
          fd_udp_hdr_t udp;
          uchar        data[2];
        } const inner_pkt = {
          .eth = { .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) },
          .ip4 = {
            .verihl      = FD_IP4_VERIHL( 4, 5 ),
            .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
            .net_tot_len = fd_ushort_bswap( 30 ),
            .daddr       = cases[ i ].inner_dst_ip
          },
          .udp  = { .net_len = fd_ushort_bswap( 10 ), .net_dport = fd_ushort_bswap( SHRED_PORT ) },
          .data = { 0x11, 0x22 }
        };
        ulong const inner_sz    = sizeof(inner_pkt);
        ulong const inner_ip_sz = inner_sz-sizeof(fd_eth_hdr_t);

        ulong const gre_before    = ctx->net.metrics.tx_gre_cnt;
        ulong const sock_before   = ctx->net.metrics.tx_slow_path_submit_cnt;
        ulong const submit_before = ctx->metrics.tx_submit_cnt;
        ulong const pkt_before    = ctx->net.metrics.tx_pkt_cnt;
        uint  const tx_prod_before = xsk->ring_tx.cached_prod;
        memset( &mock_sock, 0, sizeof(mock_sock) );

        ulong const sig = fd_disco_netmux_sig( 0U, SHRED_PORT, cases[ i ].inner_dst_ip, DST_PROTO_OUTGOING, 0UL );
        FD_TEST( 0==before_frag( ctx, 0UL, tx_seq, sig ) );
        FD_TEST( ctx->net.tx_route.use_gre && ctx->net.tx_route.routing_failure );
        uchar const * frame = ctx->tx_op.frame;
        fd_memcpy( fd_chunk_to_laddr( ctx->net.in_dcache_ctx[ 0 ].wksp_base, tx_chunk ), &inner_pkt, inner_sz );
        during_frag( ctx, 0UL, tx_seq, sig, tx_chunk, inner_sz, 0UL );
        after_frag ( ctx, 0UL, tx_seq, sig, inner_sz, 0UL, 0UL, NULL );

        /* Sent once: outer IPv4 + GRE + inner, to the tunnel endpoint */
        ulong const outer_ip_sz = sizeof(fd_ip4_hdr_t)+sizeof(fd_gre_hdr_t)+inner_ip_sz;
        FD_TEST( mock_sock.sendto_cnt==1UL );
        FD_TEST( mock_sock.buf==frame+sizeof(fd_eth_hdr_t) );
        FD_TEST( mock_sock.len==outer_ip_sz );
        FD_TEST( mock_sock.flags==MSG_DONTWAIT );
        FD_TEST( mock_sock.addr.sin_addr.s_addr==cases[ i ].outer_dst_ip );

        fd_ip4_hdr_t const * outer = (fd_ip4_hdr_t const *)mock_sock.buf;
        fd_gre_hdr_t const * gre   = (fd_gre_hdr_t const *)(outer+1);
        fd_ip4_hdr_t const * inner = (fd_ip4_hdr_t const *)(gre+1);
        FD_TEST( outer->protocol==FD_IP4_HDR_PROTOCOL_GRE );
        FD_TEST( outer->saddr==cases[ i ].outer_src_ip );
        FD_TEST( outer->daddr==cases[ i ].outer_dst_ip );
        FD_TEST( fd_ushort_bswap( outer->net_tot_len )==outer_ip_sz );
        FD_TEST( fd_ip4_hdr_check( outer )==0 );
        FD_TEST( gre->flags_version==FD_GRE_HDR_FLG_VER_BASIC );
        FD_TEST( gre->protocol==fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) );
        FD_TEST( inner->saddr==cases[ i ].inner_src_ip && inner->daddr==cases[ i ].inner_dst_ip );
        FD_TEST( fd_ip4_hdr_check( inner )==0 );

        /* Nothing was submitted to the XSK TX ring, and the frame was
           returned to free_tx */
        FD_TEST( xsk->ring_tx.cached_prod==tx_prod_before );
        FD_TEST( !ctx->tx_op.frame );

        FD_TEST( ctx->net.metrics.tx_gre_cnt              ==gre_before+1UL    );
        FD_TEST( ctx->net.metrics.tx_slow_path_submit_cnt ==sock_before+1UL   );
        FD_TEST( ctx->metrics.tx_submit_cnt               ==submit_before+1UL );
        FD_TEST( ctx->net.metrics.tx_pkt_cnt              ==pkt_before+1UL    );

        tx_seq++;
        tx_chunk = fd_dcache_compact_next( tx_chunk, inner_sz, tx_chunk0, tx_wmark );
      }

      /* A nested tunnel (outer route is itself GRE) is still dropped. */
      xsk->if_idx = ctx->net.router.if_virt = IF_IDX_ETH1;
      fd_netdev_t * gre0 = fd_netdev_tbl_query( &ctx->net.router.netdev_tbl, IF_IDX_GRE0 );
      FD_TEST( gre0 );
      ulong const nested_before = ctx->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_GRE_NO_ROUTE_IDX ];
      gre0->gre_dst_ip = gre1_dst_ip;
      FD_TEST( 1==before_frag( ctx, 0UL, tx_seq,
               fd_disco_netmux_sig( 0U, SHRED_PORT, gre0_dst_ip, DST_PROTO_OUTGOING, 0UL ) ) );
      FD_TEST( ctx->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_GRE_NO_ROUTE_IDX ]==nested_before+1UL );
      gre0->gre_dst_ip = gre0_outer_dst_ip;
    }

    ulong metrics[ FD_METRICS_TOTAL_SZ/sizeof(ulong) ] = {0};
    volatile ulong * saved_metrics = fd_metrics_tl;
    fd_metrics_tl = metrics;
    metrics_write( ctx );
    FD_TEST( FD_MCNT_GET( NET, PKT_TX_SLOW_PATH_SUBMITTED )==ctx->net.metrics.tx_slow_path_submit_cnt );
    FD_TEST( FD_MCNT_GET( NET, GRE_PKT_TX_SUBMITTED       )==ctx->net.metrics.tx_gre_cnt              );
    FD_TEST( fd_metrics_tl[ FD_METRICS_COUNTER_NET_PKT_TX_ROUTED_SLOW_PATH_OFF ]==
             ctx->net.metrics.tx_route_result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ] );
    FD_TEST( fd_metrics_tl[ FD_METRICS_COUNTER_NET_PKT_TX_ROUTED_FAST_PATH_OFF ]==
             ctx->net.metrics.tx_route_result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ] );
    FD_TEST( ctx->net.metrics.tx_slow_path_submit_cnt==8UL );
    FD_TEST( fd_metrics_tl[ FD_METRICS_COUNTER_NET_PKT_TX_DROPPED_SOCKET_SEND_FAILURE_OFF ]==
             ctx->net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOCKET_SEND_FAILURE_IDX ] );
    fd_metrics_tl = saved_metrics;

    ctx->net.router.default_address = 0U;
  }

  /* GRE packets from invalid source dropped before decapsulation */
  ulong gre_invalid_before = ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_GRE_INVALID_IDX ];
  ulong seq_before         = stem->seqs[0];

  FD_TEST( xdp_fr_ring_prod!=xdp_fr_ring_cons );
  ulong const rx_frame_off = fr_frame_ring[ xdp_fr_ring_cons & (ring_fr_depth-1) ];
  xdp_fr_ring_cons++;

  rx_pkt_gre.outer_ip4.saddr = gre0_outer_src_ip_fake;
  rx_pkt_gre.outer_ip4.daddr = gre0_outer_src_ip;
  uchar * rx_ring_pkt = (uchar *)ctx->umem + rx_frame_off;
  fd_memcpy( rx_ring_pkt, &rx_pkt_gre, sizeof(rx_pkt_gre) );

  xsk->ring_rx.packet_ring[ xdp_rx_ring_prod ].addr = rx_frame_off;
  xsk->ring_rx.packet_ring[ xdp_rx_ring_prod ].len  = (uint)sizeof(rx_pkt_gre);
  xdp_rx_ring_prod++;

  int charge_busy = 1;
  before_credit( ctx, stem, &charge_busy );
  FD_TEST( ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_GRE_INVALID_IDX ]==gre_invalid_before+1UL );
  FD_TEST( stem->seqs[0]==seq_before );

  /* GRE packets whose inner IP total length overruns the frame are
     dropped after decapsulation */
  {
    ulong malformed_before = ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ];
    seq_before             = stem->seqs[0];

    FD_TEST( xdp_fr_ring_prod!=xdp_fr_ring_cons );
    ulong const frame_off = fr_frame_ring[ xdp_fr_ring_cons & (ring_fr_depth-1) ];
    xdp_fr_ring_cons++;

    rx_pkt_gre.outer_ip4.saddr       = gre0_outer_dst_ip;
    rx_pkt_gre.outer_ip4.daddr       = gre0_outer_src_ip;
    rx_pkt_gre.inner_ip4.net_tot_len = fd_ushort_bswap( 100 );
    fd_memcpy( (uchar *)ctx->umem + frame_off, &rx_pkt_gre, sizeof(rx_pkt_gre) );

    xsk->ring_rx.packet_ring[ xdp_rx_ring_prod ].addr = frame_off;
    xsk->ring_rx.packet_ring[ xdp_rx_ring_prod ].len  = (uint)sizeof(rx_pkt_gre);
    xdp_rx_ring_prod++;

    before_credit( ctx, stem, &charge_busy );
    FD_TEST( ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]==malformed_before+1UL );
    FD_TEST( stem->seqs[0]==seq_before );

    rx_pkt_gre.inner_ip4.net_tot_len = fd_ushort_bswap( 31 );
  }

  /* A VLAN-tagged packet is published with the tag stripped and
     counted as a VLAN packet. */
  {
    ulong vlan_before  = ctx->net.metrics.rx_vlan_cnt;
    ulong pkt_before   = ctx->net.metrics.rx_pkt_cnt;
    ulong bytes_before = ctx->net.metrics.rx_bytes_total;

    ulong vlan_pkt_sz = recv_vlan_pkt( ctx, stem, rx_link->mcache, FD_ETH_HDR_TYPE_IP );

    FD_TEST( ctx->net.metrics.rx_vlan_cnt   ==vlan_before+1UL                                );
    FD_TEST( ctx->net.metrics.rx_pkt_cnt    ==pkt_before+1UL                                 );
    FD_TEST( ctx->net.metrics.rx_bytes_total==bytes_before+vlan_pkt_sz-sizeof(fd_vlan_tag_t) );
  }

  /* A VLAN-tagged packet with a non-IPv4 inner Ethertype is dropped as
     malformed and not counted as a VLAN packet. */
  {
    ulong vlan_before      = ctx->net.metrics.rx_vlan_cnt;
    ulong pkt_before       = ctx->net.metrics.rx_pkt_cnt;
    ulong malformed_before = ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ];

    recv_vlan_pkt( ctx, stem, rx_link->mcache, FD_ETH_HDR_TYPE_ARP );

    FD_TEST( ctx->net.metrics.rx_vlan_cnt==vlan_before );
    FD_TEST( ctx->net.metrics.rx_pkt_cnt ==pkt_before  );
    FD_TEST( ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ]==malformed_before+1UL );
  }
  FD_TEST( ctx->net.metrics.rx_vlan_cnt==1UL );

  /* Test invalid network headers */

  typedef struct __attribute__((packed)) {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t ip4;
    fd_udp_hdr_t udp;
    uchar        data[3];
  } test_net_hdrs_t;

  #define NET_LEN_TOO_SHORT 0
  #define NET_LEN_TOO_LONG  1
  #define MULTICAST_SOURCE  2
  #define INVALIDS_CNT      3
  test_net_hdrs_t invalids[INVALIDS_CNT];
  invalids[NET_LEN_TOO_SHORT] = (test_net_hdrs_t){
    .eth = {
      .net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ),
    },
    .ip4 = {
      .verihl      = FD_IP4_VERIHL( 4, 5 ),
      .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
      .net_tot_len = fd_ushort_bswap( 31 )
    },
    .udp = {
      .net_len   = fd_ushort_bswap( 5 ),  /* Invalid: less than 8 bytes */
      .net_dport = fd_ushort_bswap( SHRED_PORT )
    },
    .data = {0xAA, 0xBB, 0xCC}
  };
  invalids[NET_LEN_TOO_LONG] = invalids[NET_LEN_TOO_SHORT];
  invalids[NET_LEN_TOO_LONG].udp.net_len = fd_ushort_bswap( 100 );
  invalids[MULTICAST_SOURCE] = invalids[NET_LEN_TOO_SHORT];
  invalids[MULTICAST_SOURCE].udp.net_len = fd_ushort_bswap( 11 );
  invalids[MULTICAST_SOURCE].ip4.saddr = FD_IP4_ADDR( 224,0,0,1 );

  for( uint test_case=NET_LEN_TOO_SHORT; test_case<INVALIDS_CNT; test_case++ ) {

    ulong malformed_before = ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ];
    ulong seq_before       = stem->seqs[0];

    /* Pop frame off FILL ring */
    FD_TEST( xdp_fr_ring_prod!=xdp_fr_ring_cons );
    ulong const rx_frame_off = fr_frame_ring[ xdp_fr_ring_cons & (ring_fr_depth-1) ];
    xdp_fr_ring_cons++;

    /* Write packet into frame */
    uchar * rx_ring_pkt = (uchar *)ctx->umem + rx_frame_off;
    fd_memcpy( rx_ring_pkt, &invalids[test_case], sizeof(invalids[test_case]) );

    /* Push frame into RX ring */
    xsk->ring_rx.packet_ring[ xdp_rx_ring_prod ].addr = rx_frame_off;
    xsk->ring_rx.packet_ring[ xdp_rx_ring_prod ].len  = (uint)sizeof(invalids[test_case]);
    xdp_rx_ring_prod++;

    /* Process packet */
    int charge_busy = 1;
    before_credit( ctx, stem, &charge_busy );

    /* Verify packet was dropped */
    FD_TEST( ctx->net.metrics.rx_drop_cnt[ FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX ] == malformed_before + 1 );
    FD_TEST( stem->seqs[0] == seq_before );  /* No sequence advancement */
  }

  /* Route deltas and flushes are applied on the net tile's Stem thread. */
  ctx->net.in_kind[7] = FD_NET_IN_KIND_IPROUTE;
  FD_TEST(  before_frag( ctx, 7UL, 0UL, fd_netlink_bond_sig( 3U ) ) );
  FD_TEST( !before_frag( ctx, 7UL, 0UL, 0UL ) );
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

  ulong metrics[ FD_METRICS_TOTAL_SZ/sizeof(ulong) ] = {0};
  volatile ulong * saved_metrics = fd_metrics_tl;
  fd_metrics_tl = metrics;
  metrics_write( ctx );
  FD_TEST( FD_MCNT_GET( NET, PKT_RX             )==ctx->net.metrics.rx_pkt_cnt         );
  FD_TEST( FD_MCNT_GET( NET, PKT_RX_BYTES       )==ctx->net.metrics.rx_bytes_total     );
  for( ulong r=0UL; r<FD_METRICS_ENUM_PKT_RX_DROP_REASON_CNT; r++ ) {
    FD_TEST( fd_metrics_tl[ MIDX( COUNTER, NET, PKT_RX_DROPPED )+r ]==ctx->net.metrics.rx_drop_cnt[ r ] );
  }
  FD_TEST( FD_MCNT_GET( NET, GRE_PKT_RX         )==ctx->net.metrics.rx_gre_cnt         );
  FD_TEST( FD_MCNT_GET( NET, VLAN_PKT_RX        )==ctx->net.metrics.rx_vlan_cnt        );
  fd_metrics_tl = saved_metrics;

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
