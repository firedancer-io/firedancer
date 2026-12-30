/* Shared packet tests for the XDP, mlx5 and IAVF tiles.  Each tile test
   supplies the two queue operations below. */

#include "fd_net_tile_private.h"

/* Inject one packet, poll RX and check which buffer was reposted.
   Return the start of the original frame. */
static uchar const *
test_net_rx( fd_stem_context_t * stem,
             void const *        pkt,
             ulong               sz );

/* Run the TX callbacks and complete any posted descriptor.  Return the
   selected buffer or NULL if before_frag rejected the fragment.  Socket
   sends and drops set posted_sz to zero. */
static uchar const *
test_net_tx( fd_stem_context_t * stem,
             ulong               sig,
             ulong               in_chunk,
             ulong               sz,
             ulong *             posted_sz );

/* Start with one posted RX buffer and a free TX ring.  The first four
   frames belong to the output mcache.  Chunk zero is reserved. */

#define TEST_NET_DEPTH  (4U)
#define TEST_NET_CHUNKS (FD_NET_MTU>>FD_CHUNK_LG_SZ)
#define TEST_NET_RX     ((TEST_NET_DEPTH+1U)*TEST_NET_CHUNKS)
#define TEST_NET_TX     (TEST_NET_RX+TEST_NET_CHUNKS)

static uchar test_net_mem[ (2UL*TEST_NET_DEPTH+2UL)*FD_NET_MTU ] __attribute__((aligned(FD_NET_MTU)));

#define TEST_NET_COUNTERS( group, name, values ) do {                                                      \
    for( ulong i=0UL; i<sizeof(values)/sizeof(ulong); i++ ) {                                              \
      FD_TEST( fd_metrics_tl[ MIDX( COUNTER, group, name )+i ]==(values)[i] );                             \
    }                                                                                                      \
  } while(0)

#define TEST_NET_METRICS( group, net ) do {                                                                \
    FD_TEST( FD_MCNT_GET( group, PKT_RX                     )==(net)->metrics.rx_pkt_cnt              );   \
    FD_TEST( FD_MCNT_GET( group, PKT_RX_BYTES               )==(net)->metrics.rx_bytes_total          );   \
    FD_TEST( FD_MCNT_GET( group, GRE_PKT_RX                 )==(net)->metrics.rx_gre_cnt              );   \
    FD_TEST( FD_MCNT_GET( group, VLAN_PKT_RX                )==(net)->metrics.rx_vlan_cnt             );   \
    FD_TEST( FD_MCNT_GET( group, PKT_TX_COMPLETED           )==(net)->metrics.tx_pkt_cnt              );   \
    FD_TEST( FD_MCNT_GET( group, GRE_PKT_TX_SUBMITTED       )==(net)->metrics.tx_gre_cnt              );   \
    FD_TEST( FD_MCNT_GET( group, PKT_TX_SLOW_PATH_SUBMITTED )==(net)->metrics.tx_slow_path_submit_cnt );   \
    TEST_NET_COUNTERS( group, PKT_RX_DROPPED,          (net)->metrics.rx_drop_cnt             );           \
    TEST_NET_COUNTERS( group, PKT_TX_DROPPED,          (net)->metrics.tx_drop_cnt             );           \
    TEST_NET_COUNTERS( group, PKT_TX_ROUTED,           (net)->metrics.tx_route_result_cnt     );           \
    TEST_NET_COUNTERS( group, PKT_TX_SLOW_PATH_ROUTED, (net)->metrics.tx_slow_path_reason_cnt );           \
  } while(0)

#define TEST_NET_SHRED_PORT (4242U)

typedef struct __attribute__((packed)) {
  fd_ip4_hdr_t ip4;
  fd_udp_hdr_t udp;
  uchar        data[3];
} datagram_t;

typedef struct __attribute__((packed)) {
  fd_eth_hdr_t eth;
  datagram_t   inner;
} frame_t;

typedef struct __attribute__((packed)) {
  fd_eth_hdr_t eth;
  fd_ip4_hdr_t outer;
  fd_gre_hdr_t gre;
  datagram_t   inner;
} gre_frame_t;

static uint const local_ip    = FD_IP4_ADDR( 192,0,2,1 );
static uint const peer_ip     = FD_IP4_ADDR( 192,0,2,2 );
static uint const tunnel_ip   = FD_IP4_ADDR( 10,0,0,1 );
static uint const remote_ip   = FD_IP4_ADDR( 10,0,0,2 );
static uint const tunnel2_ip  = FD_IP4_ADDR( 10,0,1,1 );
static uint const second_ip   = FD_IP4_ADDR( 10,0,1,2 );
static uint const outer_ip    = FD_IP4_ADDR( 198,51,100,1 );
static uint const endpoint    = FD_IP4_ADDR( 198,51,100,2 );
static uint const endpoint2   = FD_IP4_ADDR( 203,0,113,2 );
static uint const missing_ip  = FD_IP4_ADDR( 192,0,2,3 );
static uint const no_route_ip = FD_IP4_ADDR( 192,0,2,4 );
static uint const blackhole_ip = FD_IP4_ADDR( 192,0,2,5 );
static uint const no_dev_ip   = FD_IP4_ADDR( 192,0,2,6 );
static uint const default_ip  = FD_IP4_ADDR( 192,0,2,7 );
static uint const loopback    = FD_IP4_ADDR( 127,0,0,1 );

static fd_eth_hdr_t const eth = {
  .dst = { 2,3,4,5,6,7 },
  .src = { 8,9,10,11,12,13 }
};

static frame_t
udp_frame( uint src,
           uint dst ) {
  frame_t pkt = {
    .eth = eth,
    .inner = {
      .ip4 = { .verihl=FD_IP4_VERIHL( 4,5 ), .protocol=FD_IP4_HDR_PROTOCOL_UDP,
               .net_tot_len=fd_ushort_bswap( sizeof(datagram_t) ), .saddr=src, .daddr=dst },
      .udp = { .net_sport=fd_ushort_bswap( 4321U ), .net_dport=fd_ushort_bswap( TEST_NET_SHRED_PORT ),
               .net_len=fd_ushort_bswap( sizeof(fd_udp_hdr_t)+3U ) },
      .data = { 0xaa,0xbb,0xcc }
    }
  };
  pkt.eth.net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP );
  fd_ip4_hdr_t ip4 = pkt.inner.ip4;
  pkt.inner.ip4.check = fd_ip4_hdr_check( &ip4 );
  return pkt;
}

static gre_frame_t
gre_frame( frame_t pkt,
           uint    src,
           uint    dst ) {
  gre_frame_t frame = {
    .eth   = pkt.eth,
    .outer = { .verihl=FD_IP4_VERIHL( 4,5 ), .protocol=FD_IP4_HDR_PROTOCOL_GRE,
               .net_tot_len=fd_ushort_bswap( sizeof(gre_frame_t)-sizeof(fd_eth_hdr_t) ),
               .net_frag_off=fd_ushort_bswap( FD_IP4_HDR_FRAG_OFF_DF ), .ttl=64U, .saddr=src, .daddr=dst },
    .gre   = { .flags_version=FD_GRE_HDR_FLG_VER_BASIC, .protocol=fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) },
    .inner = pkt.inner
  };
  fd_ip4_hdr_t ip4 = frame.outer;
  frame.outer.check = fd_ip4_hdr_check( &ip4 );
  return frame;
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
  FD_TEST( domain==AF_INET && type==(SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK) && protocol==IPPROTO_RAW );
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

static void
setup_routes( fd_net_tile_t * net ) {
  static uchar local[ 262144 ] __attribute__((aligned(FD_FIB4_ALIGN)));
  static uchar main_tbl[ 262144 ] __attribute__((aligned(FD_FIB4_ALIGN)));
  static fd_neigh4_entry_t neigh[ 256 ] __attribute__((aligned(128)));
  static fd_netdev_tbl_hdr_t hdr;
  static fd_netdev_t devs[5];
  fd_net_router_t * router = &net->router;
  router->if_virt         = 2U;
  router->default_address = default_ip;
  hdr.dev_cnt = 5U;
  devs[0] = (fd_netdev_t){ .if_idx=1U, .dev_type=ARPHRD_LOOPBACK };
  devs[1] = (fd_netdev_t){ .if_idx=2U, .dev_type=ARPHRD_ETHER, .mtu=1500U };
  devs[2] = (fd_netdev_t){ .if_idx=3U, .dev_type=ARPHRD_ETHER, .mtu=1500U };
  devs[3] = (fd_netdev_t){ .if_idx=4U, .dev_type=ARPHRD_IPGRE, .gre_src_ip=outer_ip, .gre_dst_ip=endpoint };
  devs[4] = (fd_netdev_t){ .if_idx=5U, .dev_type=ARPHRD_IPGRE, .gre_dst_ip=endpoint2 };
  fd_memcpy( devs[1].mac_addr, eth.src, 6UL );
  fd_memcpy( devs[2].mac_addr, eth.dst, 6UL );
  router->netdev_tbl = (fd_netdev_tbl_join_t){ .hdr=&hdr, .dev_tbl=devs };
  fd_net_gre_tunnels_refresh( net, &router->netdev_tbl );
  FD_TEST( net->gre_tunnel_ip[0]==endpoint && net->gre_tunnel_ip[1]==endpoint2 );

  FD_TEST( fd_fib4_footprint( 16UL, 16UL )<=sizeof(local) );
  FD_TEST( fd_fib4_join( router->fib_local, fd_fib4_new( local,    16UL, 16UL, 1UL ) ) );
  FD_TEST( fd_fib4_join( router->fib_main,  fd_fib4_new( main_tbl, 16UL, 16UL, 1UL ) ) );
  fd_fib4_hop_t lo = { .rtype=FD_FIB4_RTYPE_LOCAL, .if_idx=1U, .ip4_src=loopback };
  FD_TEST( fd_fib4_insert( router->fib_local, loopback, 32, 0U, &lo ) );
  struct { uint dst; uint src; uint if_idx; uchar type; } const routes[] = {
    { peer_ip,     local_ip,  2U, FD_FIB4_RTYPE_UNICAST   },
    { remote_ip,   tunnel_ip, 4U, FD_FIB4_RTYPE_UNICAST   },
    { second_ip,   tunnel2_ip,5U, FD_FIB4_RTYPE_UNICAST   },
    { endpoint,    local_ip,  2U, FD_FIB4_RTYPE_UNICAST   },
    { endpoint2,   local_ip,  3U, FD_FIB4_RTYPE_UNICAST   },
    { missing_ip,  local_ip,  2U, FD_FIB4_RTYPE_UNICAST   },
    { no_route_ip, 0U,        0U, FD_FIB4_RTYPE_THROW     },
    { blackhole_ip, 0U,        0U, FD_FIB4_RTYPE_BLACKHOLE },
    { no_dev_ip,   0U,       99U, FD_FIB4_RTYPE_UNICAST   }
  };
  for( ulong i=0UL; i<sizeof(routes)/sizeof(routes[0]); i++ ) {
    fd_fib4_hop_t hop = { .rtype=routes[i].type, .if_idx=routes[i].if_idx, .ip4_src=routes[i].src };
    FD_TEST( fd_fib4_insert( router->fib_main, routes[i].dst, 32, 0U, &hop ) );
  }

  FD_TEST( fd_neigh4_hmap_footprint( 16UL )<=sizeof(neigh) );
  FD_TEST( fd_neigh4_hmap_new( neigh, 16UL, 1 ) );
  FD_TEST( fd_neigh4_hmap_join( router->neigh4, neigh, 16UL, 8UL, 1UL ) );
  uint const peers[] = { peer_ip, endpoint, endpoint2 };
  for( ulong i=0UL; i<sizeof(peers)/sizeof(peers[0]); i++ ) {
    fd_neigh4_entry_t * entry = fd_neigh4_hmap_upsert( router->neigh4, &peers[i] );
    FD_TEST( entry );
    fd_neigh4_entry_t value = { .ip4_addr=peers[i], .state=FD_NEIGH4_STATE_ACTIVE };
    fd_memcpy( value.mac_addr, peers[i]==endpoint2 ? eth.src : eth.dst, 6UL );
    fd_neigh4_entry_atomic_st( entry, &value );
  }
}

typedef struct {
  fd_net_tile_t *     net;
  fd_stem_context_t * stem;
  ulong               in_chunk;
  ulong const *       non_fd_pkt_cnt;
} test_net_t;

#define RX_DROP(reason) FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_##reason##_IDX
#define RX_NON_FD       FD_METRICS_ENUM_PKT_RX_DROP_REASON_CNT

/* Check the fragment as a downstream tile sees it, including the offset
   within the original receive buffer after stripping VLAN and GRE. */
static void
check_rx( test_net_t *    test,
          void const *    pkt,
          ulong           sz,
          frame_t const * expected,
          ulong           reason ) {
  fd_net_tile_t * net = test->net;
  fd_stem_context_t * stem = test->stem;
  ulong const seq = stem->seqs[0];
  ulong const non_fd = test->non_fd_pkt_cnt ? *test->non_fd_pkt_cnt : 0UL;
  __typeof__(net->metrics) before = net->metrics;
  uchar const * frame = test_net_rx( stem, pkt, sz );

  ulong const published = !!expected;
  FD_TEST( stem->seqs[0]==seq+published );
  FD_TEST( net->metrics.rx_pkt_cnt==before.rx_pkt_cnt+published );
  FD_TEST( net->metrics.rx_bytes_total==before.rx_bytes_total+published*sizeof(frame_t) );
  fd_eth_hdr_t const hdr = FD_LOAD( fd_eth_hdr_t, pkt );
  int const vlan = hdr.net_type==fd_ushort_bswap( FD_ETH_HDR_TYPE_VLAN );
  FD_TEST( net->metrics.rx_gre_cnt==before.rx_gre_cnt+(expected && sz>=sizeof(gre_frame_t)) );
  FD_TEST( net->metrics.rx_vlan_cnt==before.rx_vlan_cnt+(expected && vlan) );
  for( ulong i=0UL; i<FD_METRICS_ENUM_PKT_RX_DROP_REASON_CNT; i++ ) {
    FD_TEST( net->metrics.rx_drop_cnt[i]==before.rx_drop_cnt[i]+(!expected && i==reason) );
  }
  if( test->non_fd_pkt_cnt ) FD_TEST( *test->non_fd_pkt_cnt==non_fd+(!expected && reason==RX_NON_FD) );
  if( !expected ) return;

  fd_frag_meta_t const * meta = stem->mcaches[0]+fd_mcache_line_idx( seq, stem->depths[0] );
  uint const src = expected->inner.ip4.saddr;
  FD_TEST( meta->seq==seq && meta->sz==sizeof(frame_t) );
  FD_TEST( meta->sig==fd_disco_netmux_sig( src, 4321U, src, DST_PROTO_SHRED, offsetof(frame_t,inner.data) ) );
  fd_net_rx_bounds_t bounds = { .base=(ulong)test_net_mem, .pkt_lo=(ulong)test_net_mem,
                                .pkt_hi=(ulong)test_net_mem+sizeof(test_net_mem) };
  void const * data = fd_net_rx_translate_frag( &bounds, meta->chunk, meta->ctl, meta->sz );
  FD_TEST( data==frame+(sz-sizeof(frame_t)) );
  FD_TEST( !memcmp( data, expected, sizeof(frame_t) ) );
}

static void
test_rx( test_net_t * test ) {
  fd_net_tile_t * net = test->net;
  int const iavf = !!test->non_fd_pkt_cnt;
  frame_t pkt = udp_frame( peer_ip, local_ip );
  check_rx( test, &pkt, sizeof(pkt), &pkt, 0UL );
  struct __attribute__((packed)) {
    fd_eth_hdr_t  eth;
    fd_vlan_tag_t tag;
    datagram_t    inner;
  } vlan = { .eth=eth, .tag={ .net_vid=fd_ushort_bswap( 100U ), .net_type=pkt.eth.net_type }, .inner=pkt.inner };
  vlan.eth.net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_VLAN );
  check_rx( test, &vlan, sizeof(vlan), &pkt, 0UL );
  vlan.tag.net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_ARP );
  check_rx( test, &vlan, sizeof(vlan), NULL, iavf ? RX_NON_FD : RX_DROP(MALFORMED) );

  /* Bind to the inner address.  The two outer destinations differ. */
  net->bind_address = tunnel_ip;
  frame_t first  = udp_frame( remote_ip, tunnel_ip );
  frame_t second = udp_frame( second_ip, tunnel_ip );
  gre_frame_t gre  = gre_frame( first,  endpoint,  outer_ip );
  gre_frame_t gre2 = gre_frame( second, endpoint2, local_ip );
  check_rx( test, &gre,  sizeof(gre),  &first,  0UL );
  check_rx( test, &gre2, sizeof(gre2), &second, 0UL );

  struct __attribute__((packed)) {
    fd_eth_hdr_t  eth;
    fd_vlan_tag_t tag;
    fd_ip4_hdr_t  outer;
    fd_gre_hdr_t  gre;
    datagram_t    inner;
  } tagged = { .eth=vlan.eth, .tag={ .net_type=pkt.eth.net_type }, .outer=gre.outer, .gre=gre.gre, .inner=first.inner };
  check_rx( test, &tagged, sizeof(tagged), &first, 0UL );

  net->bind_address = outer_ip;
  check_rx( test, &gre, sizeof(gre), NULL, iavf ? RX_NON_FD : RX_DROP(DST_IP_MISMATCH) );
  net->bind_address = 0U;
  gre_frame_t bad = gre_frame( first, peer_ip, outer_ip );
  check_rx( test, &bad, sizeof(bad), NULL, RX_DROP(GRE_INVALID) );
  bad = gre;
  bad.gre.flags_version = fd_ushort_bswap( 0x2000U );
  check_rx( test, &bad, sizeof(bad), NULL, RX_DROP(GRE_INVALID) );
  bad = gre;
  bad.gre.protocol = fd_ushort_bswap( FD_ETH_HDR_TYPE_ARP );
  check_rx( test, &bad, sizeof(bad), NULL, RX_DROP(GRE_INVALID) );
  bad = gre;
  bad.inner.ip4.net_tot_len = fd_ushort_bswap( sizeof(datagram_t)+1U );
  check_rx( test, &bad, sizeof(bad), NULL, RX_DROP(MALFORMED) );

  fd_netdev_tbl_join_t * tbl = &net->router.netdev_tbl;
  tbl->hdr->dev_cnt = 3U;
  fd_net_gre_tunnels_refresh( net, tbl );
  check_rx( test, &gre, sizeof(gre), NULL, iavf ? RX_NON_FD : RX_DROP(GRE_UNCONFIGURED) );
  tbl->hdr->dev_cnt = 5U;
  fd_net_gre_tunnels_refresh( net, tbl );
  check_rx( test, &gre2, sizeof(gre2), &second, 0UL );

  net->rx_out_link_idx[0] = ULONG_MAX;
  check_rx( test, &pkt, sizeof(pkt), NULL, RX_DROP(DST_PORT_UNBOUND) );
  net->rx_out_link_idx[0] = 0UL;
  pkt.inner.udp.net_dport = fd_ushort_bswap( TEST_NET_SHRED_PORT+1U );
  check_rx( test, &pkt, sizeof(pkt), NULL, iavf ? RX_NON_FD : RX_DROP(DST_PORT_UNBOUND) );
  pkt = udp_frame( peer_ip, local_ip );
  pkt.inner.udp.net_len = fd_ushort_bswap( 7U );
  check_rx( test, &pkt, sizeof(pkt), NULL, RX_DROP(MALFORMED) );
  pkt.inner.udp.net_len = fd_ushort_bswap( 12U );
  check_rx( test, &pkt, sizeof(pkt), NULL, RX_DROP(MALFORMED) );
  pkt = udp_frame( peer_ip, local_ip );
  pkt.inner.ip4.net_tot_len = fd_ushort_bswap( sizeof(datagram_t)-1U );
  check_rx( test, &pkt, sizeof(pkt), NULL, RX_DROP(MALFORMED) );
  pkt.inner.ip4.net_tot_len = fd_ushort_bswap( sizeof(datagram_t)+1U );
  check_rx( test, &pkt, sizeof(pkt), NULL, RX_DROP(MALFORMED) );
  pkt = udp_frame( peer_ip, local_ip );
  pkt.inner.ip4.verihl = FD_IP4_VERIHL( 6,5 );
  check_rx( test, &pkt, sizeof(pkt), NULL, RX_DROP(MALFORMED) );
  pkt = udp_frame( peer_ip, local_ip );
  pkt.eth.net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_ARP );
  check_rx( test, &pkt, sizeof(pkt), NULL, iavf ? RX_NON_FD : RX_DROP(MALFORMED) );
  pkt = udp_frame( FD_IP4_ADDR( 224,0,0,1 ), local_ip );
  check_rx( test, &pkt, sizeof(pkt), NULL, RX_DROP(MALFORMED) );

  /* Reject IPv4 options even when the UDP header follows the options
     and both lengths and the IPv4 checksum are valid. */
  pkt = udp_frame( peer_ip, local_ip );
  struct {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t ip4;
    uchar        options[4];
    fd_udp_hdr_t udp;
  } options = { .eth=pkt.eth, .ip4=pkt.inner.ip4, .options={ 1U,1U,1U,1U }, .udp=pkt.inner.udp };
  options.ip4.verihl = FD_IP4_VERIHL( 4,6 );
  options.ip4.net_tot_len = fd_ushort_bswap( sizeof(options)-sizeof(fd_eth_hdr_t) );
  options.udp.net_len = fd_ushort_bswap( sizeof(fd_udp_hdr_t) );
  options.ip4.check = 0U;
  options.ip4.check = fd_ip4_hdr_check( &options.ip4 );
  check_rx( test, &options, sizeof(options), NULL, RX_DROP(MALFORMED) );
}

#define SLOW(reason) FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_##reason##_IDX
#define FAST         FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_CNT
#define TX_DROP(reason) FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_##reason##_IDX
#define TX_OK           FD_METRICS_ENUM_PKT_TX_DROP_REASON_CNT

/* Check a complete transmit, from the input fragment through completion
   or a synchronous socket send.  The expected packet includes Ethernet
   even for a socket send, where the kernel supplies that header. */
static uchar const *
check_tx( test_net_t * test,
          frame_t      pkt,
          void const * expected,
          ulong        sz,
          ulong        path,
          ulong        drop ) {
  fd_net_tile_t * net = test->net;
  uint const dst = pkt.inner.ip4.daddr;
  ulong const sig = fd_disco_netmux_sig( 0U, TEST_NET_SHRED_PORT, dst, DST_PROTO_OUTGOING, 0UL );
  int const slow = path!=FAST;
  int const accepted = drop!=TX_DROP(GRE_NO_ROUTE);
  int const sent = drop==TX_OK;
  int const gre = sz==sizeof(gre_frame_t);
  __typeof__(net->metrics) before = net->metrics;
  fd_memset( pkt.eth.dst, 0xff, 6UL );
  fd_memset( pkt.eth.src, 0xff, 6UL );
  fd_net_in_dcache_ctx_t const * input = &net->in_dcache_ctx[0];
  ulong const chunk = test->in_chunk;
  fd_memcpy( fd_chunk_to_laddr( input->wksp_base, chunk ), &pkt, sizeof(pkt) );
  test->in_chunk = fd_dcache_compact_next( chunk, sizeof(pkt), input->chunk0, input->wmark );
  fd_memset( &mock_sock, 0, sizeof(mock_sock) );
  mock_sock.short_write = drop==TX_DROP(SOCKET_SEND_FAILURE);

  ulong posted_sz;
  uchar const * frame = test_net_tx( test->stem, sig, chunk, sizeof(pkt), &posted_sz );
  FD_TEST( !!frame==accepted );
  FD_TEST( posted_sz==(sent && !slow ? sz : 0UL) );
  FD_TEST( mock_sock.sendto_cnt==(ulong)slow );
  if( slow ) {
    uchar const * payload = (uchar const *)expected+sizeof(fd_eth_hdr_t);
    fd_ip4_hdr_t const ip4 = FD_LOAD( fd_ip4_hdr_t, payload );
    FD_TEST( mock_sock.buf==frame+sizeof(fd_eth_hdr_t) );
    FD_TEST( mock_sock.len==sz-sizeof(fd_eth_hdr_t) );
    FD_TEST( mock_sock.flags==MSG_DONTWAIT );
    FD_TEST( mock_sock.addr.sin_family==AF_INET && !mock_sock.addr.sin_port );
    FD_TEST( mock_sock.addr.sin_addr.s_addr==ip4.daddr );
    FD_TEST( !memcmp( mock_sock.buf, payload, mock_sock.len ) );
  } else if( sent ) {
    FD_TEST( net->tx_route.if_idx==net->router.if_virt );
    FD_TEST( net->tx_route.mtu==fd_netdev_tbl_query( &net->router.netdev_tbl, net->router.if_virt )->mtu );
    FD_TEST( !memcmp( frame, expected, sz ) );
  }

  if( expected ) {
    fd_ip4_hdr_t const * ip4 = (fd_ip4_hdr_t const *)(frame+sizeof(fd_eth_hdr_t));
    FD_TEST( !fd_ip4_hdr_check( ip4 ) );
    if( gre ) FD_TEST( !fd_ip4_hdr_check( (fd_ip4_hdr_t const *)(frame+offsetof(gre_frame_t,inner)) ) );
  }
  FD_TEST( net->metrics.tx_pkt_cnt==before.tx_pkt_cnt+(ulong)sent );
  FD_TEST( net->metrics.tx_bytes_total==before.tx_bytes_total+(sent ? sz : 0UL) );
  FD_TEST( net->metrics.tx_gre_cnt==before.tx_gre_cnt+(sent && gre) );
  FD_TEST( net->metrics.tx_slow_path_submit_cnt==before.tx_slow_path_submit_cnt+(sent && slow) );
  for( ulong i=0UL; i<FD_METRICS_ENUM_PKT_TX_DROP_REASON_CNT; i++ ) {
    FD_TEST( net->metrics.tx_drop_cnt[i]==before.tx_drop_cnt[i]+(i==drop) );
  }
  for( ulong i=0UL; i<FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_CNT; i++ ) {
    FD_TEST( net->metrics.tx_slow_path_reason_cnt[i]==before.tx_slow_path_reason_cnt[i]+(i==path) );
  }
  ulong const fast_idx = FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX;
  ulong const slow_idx = FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX;
  FD_TEST( net->metrics.tx_route_result_cnt[fast_idx]==before.tx_route_result_cnt[fast_idx]+(accepted && !slow) );
  FD_TEST( net->metrics.tx_route_result_cnt[slow_idx]==before.tx_route_result_cnt[slow_idx]+(accepted &&  slow) );
  return frame;
}

static void
test_tx( test_net_t * test,
         int          tx_loopback_fallback ) {
  fd_net_router_t * router = &test->net->router;
  frame_t plain = udp_frame( local_ip, peer_ip );
  frame_t first = udp_frame( 0U, remote_ip );
  frame_t second = udp_frame( 0U, second_ip );
  gre_frame_t gre = gre_frame( udp_frame( tunnel_ip, remote_ip ), outer_ip, endpoint );
  gre_frame_t gre2 = gre_frame( udp_frame( tunnel2_ip, second_ip ), local_ip, endpoint2 );
  fd_memcpy( gre2.eth.dst, eth.src, 6UL );
  fd_memcpy( gre2.eth.src, eth.dst, 6UL );

  /* Wrap the TX rings with both tunnels and ordinary traffic. */
  for( ulong i=0UL; i<2UL; i++ ) {
    frame_t input = udp_frame( 0U, peer_ip );
    input.inner.data[2] = plain.inner.data[2] = (uchar)i;
    first.inner.data[2] = gre.inner.data[2]   = (uchar)(i+2UL);
    second.inner.data[2] = gre2.inner.data[2] = (uchar)(i+4UL);
    check_tx( test, input, &plain, sizeof(plain), FAST, TX_OK );
    check_tx( test, first, &gre, sizeof(gre), FAST, TX_OK );
    router->if_virt = 3U;
    check_tx( test, second, &gre2, sizeof(gre2), FAST, TX_OK );
    router->if_virt = 2U;
  }

  /* Deliver the transmitted frame to the far end of the tunnel. */
  fd_netdev_t * tunnel = fd_netdev_tbl_query( &router->netdev_tbl, 4U );
  frame_t inner = udp_frame( tunnel_ip, remote_ip );
  first = udp_frame( 0U, remote_ip );
  gre = gre_frame( inner, outer_ip, endpoint );
  uchar const * wire = check_tx( test, first, &gre, sizeof(gre), FAST, TX_OK );
  tunnel->gre_dst_ip = outer_ip;
  fd_net_gre_tunnels_refresh( test->net, &router->netdev_tbl );
  test->net->bind_address = remote_ip;
  check_rx( test, wire, sizeof(gre), &inner, 0UL );
  test->net->bind_address = 0U;
  tunnel->gre_dst_ip = endpoint;
  fd_net_gre_tunnels_refresh( test->net, &router->netdev_tbl );

  /* The outer headers cannot contribute to the inner header length. */
  frame_t bad = first;
  bad.inner.ip4.verihl = FD_IP4_VERIHL( 4,10 );
  check_tx( test, bad, NULL, 0UL, FAST, TX_DROP(INVALID) );
  bad = first;
  bad.inner.ip4.net_tot_len = fd_ushort_bswap( sizeof(datagram_t)-1U );
  check_tx( test, bad, NULL, 0UL, FAST, TX_DROP(INVALID) );
  bad.inner.ip4.net_tot_len = fd_ushort_bswap( sizeof(datagram_t)+1U );
  check_tx( test, bad, NULL, 0UL, FAST, TX_DROP(INVALID) );

  fd_netdev_t * dev = fd_netdev_tbl_query( &router->netdev_tbl, 2U );
  dev->mtu = sizeof(gre)-sizeof(fd_eth_hdr_t)-1U;
  check_tx( test, first, NULL, 0UL, FAST, TX_DROP(INVALID) );
  dev->mtu++;
  check_tx( test, first, &gre, sizeof(gre), FAST, TX_OK );
  dev->mtu = 1500U;

  struct { uint dst; uint src; ulong reason; } const cases[] = {
    { no_route_ip, default_ip, SLOW(NO_ROUTE)              },
    { blackhole_ip, default_ip, SLOW(UNSUPPORTED_ROUTE)     },
    { no_dev_ip,   default_ip, SLOW(INTERFACE_MISSING)     },
    { endpoint2,   local_ip,   SLOW(UNSUPPORTED_INTERFACE) },
    { missing_ip,  local_ip,   SLOW(NO_NEIGHBOR)           }
  };
  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    frame_t expected = udp_frame( cases[i].src, cases[i].dst );
    check_tx( test, udp_frame( 0U, cases[i].dst ), &expected, sizeof(expected), cases[i].reason, TX_OK );
  }
  FD_TEST( router->solicit_ip==missing_ip && router->solicit_if_idx==2U );
  router->solicit_ip = 0U;
  if( tx_loopback_fallback ) {
    frame_t lo = udp_frame( loopback, loopback );
    check_tx( test, udp_frame( 0U, loopback ), &lo, sizeof(lo), SLOW(UNSUPPORTED_INTERFACE), TX_OK );
  }
  frame_t fallback = udp_frame( default_ip, no_route_ip );
  check_tx( test, udp_frame( 0U, no_route_ip ), &fallback, sizeof(fallback), SLOW(NO_ROUTE), TX_DROP(SOCKET_SEND_FAILURE) );

  /* Route the outer endpoint via a different interface, then remove
     its route.  Exercise both explicit and inferred tunnel sources. */
  check_tx( test, second, &gre2, sizeof(gre2), SLOW(UNSUPPORTED_INTERFACE), TX_OK );
  router->if_virt = 3U;
  check_tx( test, first, &gre, sizeof(gre), SLOW(UNSUPPORTED_INTERFACE), TX_OK );
  router->if_virt = 2U;
  tunnel->gre_dst_ip = no_route_ip;
  gre = gre_frame( udp_frame( tunnel_ip, remote_ip ), outer_ip, no_route_ip );
  check_tx( test, first, &gre, sizeof(gre), SLOW(NO_ROUTE), TX_OK );
  tunnel->gre_src_ip = 0U;
  gre = gre_frame( udp_frame( tunnel_ip, remote_ip ), default_ip, no_route_ip );
  check_tx( test, first, &gre, sizeof(gre), SLOW(NO_ROUTE), TX_OK );
  check_tx( test, first, &gre, sizeof(gre), SLOW(NO_ROUTE), TX_DROP(SOCKET_SEND_FAILURE) );

  tunnel->gre_dst_ip = second_ip;
  check_tx( test, first, NULL, 0UL, FAST, TX_DROP(GRE_NO_ROUTE) );
  tunnel->gre_dst_ip = loopback;
  check_tx( test, first, NULL, 0UL, FAST, TX_DROP(GRE_NO_ROUTE) );
  tunnel->gre_dst_ip = 0U;
  check_tx( test, first, NULL, 0UL, FAST, TX_DROP(GRE_NO_ROUTE) );
}

static void
test_net_run( fd_net_tile_t * net,
              ulong const *   non_fd_pkt_cnt,
              int             tx_loopback_fallback ) {
  static uchar metrics_mem[ FD_METRICS_FOOTPRINT( 0UL ) ] __attribute__((aligned(FD_METRICS_ALIGN)));
  FD_TEST( fd_metrics_register( fd_metrics_new( metrics_mem, 0UL ) ) );
  fd_memset( test_net_mem, 0, sizeof(test_net_mem) );
  uchar input[ 2UL*FD_NET_MTU ] __attribute__((aligned(FD_CHUNK_ALIGN))) = {0};
  net->tile_cnt = 1UL;
  net->pkt_buf_wksp_base = test_net_mem;
  net->pkt_buf_wmark = (sizeof(test_net_mem)-FD_NET_MTU)>>FD_CHUNK_LG_SZ;
  net->in_dcache_ctx[0] = (fd_net_in_dcache_ctx_t){ .wksp_base=input, .chunk0=2UL, .wmark=2UL*TEST_NET_DEPTH };
  net->rx_proto_cnt = net->rx_out_cnt = net->shred_out_cnt = 1UL;
  net->rx_listen_ports[0] = TEST_NET_SHRED_PORT;
  net->rx_proto_ids[0] = DST_PROTO_SHRED;
  FD_TEST( fd_net_sock_init_ops( &net->sock, &mock_sock_ops )==&net->sock );
  setup_routes( net );

  fd_frag_meta_t lines[ TEST_NET_DEPTH ] __attribute__((aligned(FD_MCACHE_ALIGN))) = {0};
  fd_frag_meta_t * mcache = lines;
  for( uint i=0U; i<TEST_NET_DEPTH; i++ ) lines[i].chunk = (i+1U)*TEST_NET_CHUNKS;
  ulong seq = 0UL;
  ulong depth = TEST_NET_DEPTH;
  ulong cr_avail = ULONG_MAX;
  int reliable = 0;
  fd_stem_context_t stem = { .mcaches=&mcache, .seqs=&seq, .depths=&depth,
                             .cr_avail=&cr_avail, .out_reliable=&reliable };
  test_net_t test = { .net=net, .stem=&stem, .in_chunk=net->in_dcache_ctx[0].chunk0, .non_fd_pkt_cnt=non_fd_pkt_cnt };
  test_rx( &test );
  test_tx( &test, tx_loopback_fallback );
  FD_LOG_NOTICE(( "test_net_run pass" ));
}

#undef RX_DROP
#undef RX_NON_FD
#undef SLOW
#undef FAST
#undef TX_DROP
#undef TX_OK
