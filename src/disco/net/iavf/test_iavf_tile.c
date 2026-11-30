#define _GNU_SOURCE
#include "fd_iavf_private.h"
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

static uint test_vf_cnt;
static char const * test_vf_drivers[4];
static int test_vf_driver_err;
static int     test_vf_open( char const * path, int flags );
static ssize_t test_vf_readlink( char const * path, char * buf, size_t bufsz );

#define open     test_vf_open
#define readlink test_vf_readlink
#include "fd_iavf.c"
#undef open
#undef readlink

#define FD_TILE_TEST 1
#include "fd_iavf_tile.c"

static int
test_vf_open( char const * path,
              int          flags ) {
  if( 0!=strcmp( path, "/sys/class/net/testpf/device/sriov_numvfs" ) ) return open( path, flags );
  int fd = memfd_create( "iavf-numvfs", MFD_CLOEXEC );
  FD_TEST( fd>=0 && dprintf( fd, "%u\n", test_vf_cnt )>0 );
  FD_TEST( lseek( fd, 0L, SEEK_SET )==0L );
  return fd;
}

static ssize_t
test_vf_readlink( char const * path,
                  char *       buf,
                  size_t       bufsz ) {
  uint vf_idx;
  int end = 0;
  if( sscanf( path, "/sys/class/net/testpf/device/virtfn%u%n", &vf_idx, &end )!=1 ) return readlink( path, buf, bufsz );
  FD_TEST( vf_idx<test_vf_cnt && vf_idx<4U );
  FD_TEST( !path[end] || 0==strcmp( path+end, "/driver" ) );
  char pci[ FD_IAVF_PCI_ADDR_SZ ];
  FD_TEST( fd_cstr_printf_check( pci, sizeof(pci), NULL, "0000:01:01.%u", vf_idx ) );
  char const * target = path[end] ? test_vf_drivers[vf_idx] : pci;
  if( path[end] && test_vf_driver_err ) { errno = test_vf_driver_err; return -1; }
  if( !target ) { errno = ENOENT; return -1; }
  ulong sz = strlen( target );
  FD_TEST( sz<=bufsz );
  fd_memcpy( buf, target, sz );
  return (ssize_t)sz;
}

static void
test_vf_lookup( void ) {
  struct {
    uint numvfs;
    char const * drivers[4];
    int vfio_only;
    int expected_idx;
    int driver_err;
  } const cases[] = {
    { 0U, { NULL },                                    0, -ENOENT, 0   },
    { 0U, { NULL },                                    1, -ENOENT, 0   },
    { 1U, { NULL },                                    0,  0,      0   },
    { 1U, { NULL },                                    1, -ENOENT, 0   },
    { 1U, { "vfio-pci" },                              1,  0,      0   },
    { 4U, { "vfio-pci", "vfio-pci", NULL, "iavf" },     0,  3,      0   },
    { 4U, { "vfio-pci", "vfio-pci", NULL, "iavf" },     1,  1,      0   },
    { 4U, { "vfio-pci", NULL, NULL, "vfio-pci" },        1,  3,      0   },
    { 4U, { "vfio-pci", NULL, NULL, "vfio-pci-extra" },  1,  0,      0   },
    { 4U, { NULL, NULL, NULL, "iavf" },                 1, -ENOENT, 0   },
    { 4U, { "vfio-pci", NULL, NULL, "iavf" },           1, -EIO,    EIO }
  };
  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    test_vf_cnt = cases[i].numvfs;
    fd_memcpy( test_vf_drivers, cases[i].drivers, sizeof(test_vf_drivers) );
    test_vf_driver_err = cases[i].driver_err;
    uint vf_idx = UINT_MAX;
    char pci[ FD_IAVF_PCI_ADDR_SZ ];
    int result = fd_iavf_get_last_vf( "testpf", &vf_idx, pci, cases[i].vfio_only );
    if( cases[i].expected_idx<0 ) {
      FD_TEST( result==-1 && errno==-cases[i].expected_idx );
    } else {
      char expected[ FD_IAVF_PCI_ADDR_SZ ];
      FD_TEST( fd_cstr_printf_check( expected, sizeof(expected), NULL, "0000:01:01.%u", (uint)cases[i].expected_idx ) );
      FD_TEST( !result && vf_idx==(uint)cases[i].expected_idx && 0==strcmp( pci, expected ) );
    }
  }
}

/* test_adminq_memory uses Intel's descriptor pages followed by per-entry buffers. */
static struct {
  uint  send_desc[ FD_IAVF_PAGE_SZ/sizeof(uint) ];
  uint  recv_desc[ FD_IAVF_PAGE_SZ/sizeof(uint) ];
  uchar send_buf[ 32 ][ 4096 ];
  uchar recv_buf[ 32 ][ 4096 ];
} test_adminq_memory __attribute__((aligned(FD_IAVF_PAGE_SZ)));
static uint test_adminq_regs[ FD_IAVF_BAR0_MAP_SZ/sizeof(uint) ];

static void
test_adminq_init( fd_iavf_vfio_t *   vfio,
                  fd_iavf_adminq_t * adminq ) {
  FD_TEST( sizeof(test_adminq_memory)==fd_iavf_adminq_footprint() );
  fd_memset( &test_adminq_memory, 0, sizeof(test_adminq_memory) );
  fd_memset( test_adminq_regs, 0, sizeof(test_adminq_regs) );
  *vfio   = (fd_iavf_vfio_t) { .bar0=(volatile uchar *)test_adminq_regs };
  *adminq = (fd_iavf_adminq_t) { .dma_memory=&test_adminq_memory };
  test_adminq_regs[ 0x8800UL/sizeof(uint) ] = 2U;      /* IAVF_VFGEN_RSTAT, VIRTCHNL_VFR_VFACTIVE */
  test_adminq_regs[ 0x6800UL/sizeof(uint) ] = 1U<<31;  /* IAVF_VF_ATQLEN1_ATQENABLE_MASK */
  test_adminq_regs[ 0x8000UL/sizeof(uint) ] = 1U<<31;  /* IAVF_VF_ARQLEN1_ARQENABLE_MASK */
  test_adminq_regs[ 0x6400UL/sizeof(uint) ] = 1U;      /* IAVF_VF_ATQH1 */
}

static void
test_adminq_reply( uint         op,
                   int          status,
                   void const * message,
                   ulong        message_sz ) {
  uint * head = &test_adminq_regs[ 0x7400UL/sizeof(uint) ]; /* IAVF_VF_ARQH1 */
  FD_TEST( *head<31U && message_sz<=sizeof(test_adminq_memory.recv_buf[0]) );
  uint * desc = test_adminq_memory.recv_desc+8UL*(*head);
  desc[0] = 0x08020000U; /* iavf_aqc_opc_send_msg_to_vf */
  desc[1] = (uint)message_sz;
  desc[2] = op;
  desc[3] = (uint)status;
  if( 0!=message_sz ) fd_memcpy( test_adminq_memory.recv_buf[*head], message, message_sz );
  (*head)++;
}

static void
test_adminq_resources( int legacy ) {
  /* Linux virtchnl_vf_resource and one SR-IOV virtchnl_vsi_resource.
     The legacy length includes a second zero VSI entry. */
  uint resources[ 13 ] = {
    0x00010001U, (2048U<<16)|2U, 1U|(1U<<5)|(1U<<19), 52U, 64U,
    0x00010001U, 6U, 0x00020000U, 0U
  };
  test_adminq_reply( 3U, 0, resources, legacy ? 52UL : 36UL ); /* VIRTCHNL_OP_GET_VF_RESOURCES */
}

static void
test_virtchnl_setup( void ) {
  fd_iavf_vfio_t   vfio;
  fd_iavf_adminq_t adminq;
  fd_iavf_vf_info_t info;
  uint event[4] = { 1U, 100000U, 1U, 0U }; /* virtchnl_pf_event */
  uint version[2] = {1U,1U};

  /* A link report arriving during negotiation must survive resource discovery. */
  test_adminq_init( &vfio, &adminq );
  test_adminq_reply( 17U, 0, event, 16UL ); /* VIRTCHNL_OP_EVENT */
  test_adminq_reply( 1U, 0, version, sizeof(version) ); /* VIRTCHNL_OP_VERSION */
  FD_TEST( 0==fd_iavf_virtchnl_version( &vfio, &adminq ) );
  uint requested_version[2];
  fd_memcpy( requested_version, test_adminq_memory.send_buf[0], sizeof(requested_version) );
  FD_TEST( requested_version[0]==1U && requested_version[1]==1U );
  test_adminq_regs[ 0x6400UL/sizeof(uint) ] = 2U;
  test_adminq_resources( 0 );
  FD_TEST( 0==fd_iavf_virtchnl_get_resources( &vfio, &adminq, &info ) );
  FD_TEST( info.link_usable );
  FD_TEST( info.vsi_id==1U && info.queue_pair_cnt==1U && info.vector_cnt==2U && info.max_mtu==2048U );
  FD_TEST( info.rss_key_sz==52U && info.rss_lut_sz==64U && info.mac_addr[0]==2U );
  FD_TEST( info.wb_on_itr );
  uint requested_caps;
  fd_memcpy( &requested_caps, test_adminq_memory.send_buf[1], sizeof(requested_caps) );
  FD_TEST( requested_caps==(1U|(1U<<5)|(1U<<19)) );

  int changed = -1;
  event[2] = 0U;
  test_adminq_reply( 17U, 0, event, 16UL );
  FD_TEST( 0==fd_iavf_virtchnl_poll_link( &vfio, &adminq, &info, &changed ) );
  FD_TEST( changed && !info.link_usable );
  event[2] = 1U;
  test_adminq_reply( 17U, 0, event, 16UL );
  FD_TEST( 0==fd_iavf_virtchnl_poll_link( &vfio, &adminq, &info, &changed ) );
  FD_TEST( changed && info.link_usable );
  FD_TEST( 0==fd_iavf_virtchnl_poll_link( &vfio, &adminq, &info, &changed ) && !changed && info.link_usable );

  /* WB_ON_ITR is optional when the PF provides L2 and RSS. */
  test_adminq_init( &vfio, &adminq );
  test_adminq_resources( 0 );
  uint const unsupported_caps = 1U|(1U<<19);
  fd_memcpy( test_adminq_memory.recv_buf[0]+8UL, &unsupported_caps, sizeof(unsupported_caps) );
  FD_TEST( 0==fd_iavf_virtchnl_get_resources( &vfio, &adminq, &info ) );
  FD_TEST( !info.wb_on_itr );

  test_adminq_init( &vfio, &adminq );
  version[1] = 0U;
  test_adminq_reply( 1U, 0, version, sizeof(version) );
  FD_TEST( -1==fd_iavf_virtchnl_version( &vfio, &adminq ) && errno==EPROTONOSUPPORT );
}

static void
test_virtchnl_initial_link( void ) {
  fd_iavf_vfio_t    vfio;
  fd_iavf_adminq_t  adminq;
  fd_iavf_vf_info_t info;
  uint const down[4] = { 1U, 0U, 0U, 0U }; /* virtchnl_pf_event */
  uint const up[4]   = { 1U, 0U, 1U, 0U };
  int changed;

  /* An initial down report must leave the later up report for runtime polling. */
  for( int legacy=0; legacy<2; legacy++ ) {
    test_adminq_init( &vfio, &adminq );
    test_adminq_resources( legacy );
    test_adminq_reply( 17U, 0, down, sizeof(down) );
    test_adminq_reply( 17U, 0, up, sizeof(up) );
    FD_TEST( 0==fd_iavf_virtchnl_get_resources( &vfio, &adminq, &info ) );
    FD_TEST( !info.link_usable );
    FD_TEST( 0==fd_iavf_virtchnl_poll_link( &vfio, &adminq, &info, &changed ) );
    FD_TEST( changed && info.link_usable );
  }

  /* Resource discovery succeeds without a link event, leaving the VF unusable. */
  test_adminq_init( &vfio, &adminq );
  test_adminq_resources( 0 );
  FD_TEST( 0==fd_iavf_virtchnl_get_resources( &vfio, &adminq, &info ) && !info.link_usable );
}

static void
test_virtchnl_shutdown( void ) {
  fd_iavf_vfio_t    vfio;
  fd_iavf_adminq_t  adminq;
  fd_iavf_vf_info_t info = {0};
  uint const version[2] = {1U,1U};
  uint event[4] = { 2U, 0U, 0U, 0U }; /* VIRTCHNL_EVENT_RESET_IMPENDING */

  /* A reset must abort the request even when a successful reply follows it. */
  test_adminq_init( &vfio, &adminq );
  test_adminq_reply( 17U, 0, event, sizeof(event) );
  test_adminq_reply( 1U, 0, version, sizeof(version) );
  FD_TEST( -1==fd_iavf_virtchnl_version( &vfio, &adminq ) && errno==ECONNRESET );

  /* A later link-up report must not hide the PF driver closing. */
  test_adminq_init( &vfio, &adminq );
  event[0] = 3U; /* VIRTCHNL_EVENT_PF_DRIVER_CLOSE */
  test_adminq_reply( 17U, 0, event, sizeof(event) );
  event[0] = 1U;
  event[2] = 1U;
  test_adminq_reply( 17U, 0, event, sizeof(event) );
  int changed;
  FD_TEST( -1==fd_iavf_virtchnl_poll_link( &vfio, &adminq, &info, &changed ) && errno==ESHUTDOWN );
  FD_TEST( !info.link_usable );
}

static void
test_queue_mapping_failure( void ) {
  static uchar memory[ 3UL*FD_IAVF_PAGE_SZ ] __attribute__((aligned(FD_IAVF_PAGE_SZ)));
  fd_iavf_vfio_t vfio = {
    .container_fd = INT_MAX,
    .bar0         = (volatile uchar *)test_adminq_regs,
    .iova_pgsizes = FD_IAVF_PAGE_SZ
  };
  fd_iavf_adminq_t  adminq    = {0};
  fd_iavf_vf_info_t resources = { .queue_pair_cnt=1U, .vector_cnt=2U, .max_mtu=2048U };
  fd_iavf_queue_t tx_queue = { .depth=64U };
  fd_iavf_queue_t rx_queue = { .depth=64U };
  fd_iavf_vfio_tile_t tile = {
    .tx_queue        = &tx_queue,
    .rx_queue        = &rx_queue,
    .queue_memory    = memory,
    .queue_memory_sz = sizeof(memory)
  };
  /* A mapping failure must leave descriptor memory and queue state untouched. */
  fd_memset( memory, 0xa5, sizeof(memory) );
  FD_TEST( -1==fd_iavf_virtchnl_configure_queues( &vfio, &adminq, &resources, &tile,
                                                 1U, 4096UL, 2048U, 2048U ) && errno==EBADF );
  for( ulong i=0UL; i<sizeof(memory); i++ ) FD_TEST( memory[i]==0xa5 );
  FD_TEST( NULL==tx_queue.ring && NULL==rx_queue.ring );
}

static void
test_invalid_inputs( void ) {
  char const * invalid_pci[] = {
    "", "01:00.0", "0000:01:00.8", "0000:01:20.0", "0000:01:0g.0",
    "0000:01:00.0/", "0000/01:00.0"
  };
  fd_iavf_pci_info_t info;
  for( ulong i=0UL; i<sizeof(invalid_pci)/sizeof(invalid_pci[0]); i++ ) {
    fd_memset( &info, 0xff, sizeof(info) );
    FD_TEST( -1==fd_iavf_pci_probe( &info, invalid_pci[i] ) && errno==EINVAL );
    fd_iavf_pci_info_t empty = {0};
    FD_TEST( 0==memcmp( &info, &empty, sizeof(info) ) );
  }
  FD_TEST( -1==fd_iavf_pci_probe( NULL, "0000:01:00.0" ) && errno==EINVAL );
  FD_TEST( -1==fd_iavf_pci_probe( &info, NULL ) && errno==EINVAL );

  fd_iavf_vfio_t vfio = { .container_fd=-1, .iova_pgsizes=4096UL };
  FD_TEST( -1==fd_iavf_vfio_dma_map( &vfio, (void *)4096UL, 4096UL, 4096UL ) && errno==EINVAL );
  vfio.container_fd = -2;
  FD_TEST( -1==fd_iavf_vfio_dma_map( &vfio, NULL, 4096UL, 4096UL ) && errno==EINVAL );
  vfio.container_fd = 0;
  FD_TEST( -1==fd_iavf_vfio_dma_map( &vfio, (void *)4097UL, 4096UL, 4096UL ) && errno==EINVAL );
  FD_TEST( -1==fd_iavf_vfio_dma_map( &vfio, (void *)4096UL, 4097UL, 4096UL ) && errno==EINVAL );
  FD_TEST( -1==fd_iavf_vfio_dma_map( &vfio, (void *)4096UL, 4096UL, ULONG_MAX-4095UL ) && errno==EINVAL );

  FD_TEST( 0==fd_iavf_queue_footprint( 0U, 64U ) );
  FD_TEST( 0==fd_iavf_queue_footprint( 63U, 64U ) );
  FD_TEST( 0==fd_iavf_queue_footprint( 65U, 64U ) );
  FD_TEST( 0==fd_iavf_queue_footprint( 64U, 8192U ) );
  for( uint depth=64U; depth<=4096U; depth*=2U ) {
    ulong footprint = fd_iavf_queue_footprint( depth, depth );
    FD_TEST( footprint>=(ulong)depth*56UL );
    FD_TEST( fd_ulong_is_aligned( footprint, 4096UL ) );
  }
}

static fd_iavf_tile_t test_tile;
static fd_netdev_tbl_hdr_t test_netdev_hdr;
static fd_netdev_t test_netdevs[ 2 ];

static void
test_vfs_init( void ) {
  fd_memset( &test_tile, 0, sizeof(test_tile) );
  test_netdev_hdr                 = (fd_netdev_tbl_hdr_t) { .dev_cnt=2U };
  test_tile.net.router.netdev_tbl = (fd_netdev_tbl_join_t) { .hdr=&test_netdev_hdr, .dev_tbl=test_netdevs };
  test_tile.net.router.if_virt    = 4U;
  test_tile.net.tile_cnt          = 1UL;
  test_tile.vf_cnt                = 2UL;
  test_netdevs[0]                 = (fd_netdev_t) {
    .if_idx=4U, .dev_type=ARPHRD_ETHER, .oper_status=FD_OPER_STATUS_UP, .mtu=1500U, .mac_addr={ 2,3,4,5,6,7 }
  };
  for( ulong i=0UL; i<2UL; i++ ) {
    test_tile.vfs[i].vf_info.link_usable = 1;
    test_tile.vfs[i].tx_queue.depth      = 64U;
  }
  test_netdevs[1] = (fd_netdev_t) { .if_idx=7U, .dev_type=ARPHRD_ETHER, .oper_status=FD_OPER_STATUS_UP };
}

static void
test_vf_selection( void ) {
  test_vfs_init();
  test_tile.net.router.netdev_tbl = (fd_netdev_tbl_join_t) {0};
  for( ulong i=0UL; i<64UL; i++ ) {
    FD_TEST( fd_iavf_tile_select_tx_vf( &test_tile, i)==i%2UL );
  }
  test_tile.vfs[0].vf_info.link_usable = 0;
  for( ulong i=0UL; i<64UL; i++ ) FD_TEST( fd_iavf_tile_select_tx_vf( &test_tile, i)==1UL );
  test_tile.vfs[1].vf_info.link_usable = 0;
  FD_TEST( fd_iavf_tile_select_tx_vf( &test_tile, 0UL )==ULONG_MAX );
  test_tile.vfs[0].vf_info.link_usable = 1;
  FD_TEST( 0==fd_iavf_tile_select_tx_vf( &test_tile, 0UL ) );

  test_tile.vf_cnt = 1UL;
  FD_TEST( 0==fd_iavf_tile_select_tx_vf( &test_tile, 0UL ) );
  test_tile.vfs[0].vf_info.link_usable = 0;
  FD_TEST( fd_iavf_tile_select_tx_vf( &test_tile, 0UL )==ULONG_MAX );
}

static void
test_bond_route( void ) {
  static uchar fib_local[ 262144 ] __attribute__((aligned(FD_FIB4_ALIGN)));
  static uchar fib_main [ 262144 ] __attribute__((aligned(FD_FIB4_ALIGN)));
  static fd_neigh4_entry_t neigh[ 256 ] __attribute__((aligned(128)));
  test_vfs_init();
  FD_TEST( NULL!=fd_fib4_join( test_tile.net.router.fib_local, fd_fib4_new( fib_local, 16UL, 16UL, 1UL ) ) );
  FD_TEST( NULL!=fd_fib4_join( test_tile.net.router.fib_main, fd_fib4_new( fib_main, 16UL, 16UL, 1UL ) ) );
  FD_TEST( fd_neigh4_hmap_footprint( 16UL )<=sizeof(neigh) );
  FD_TEST( NULL!=fd_neigh4_hmap_new( neigh, 16UL, 1 ) );
  FD_TEST( NULL!=fd_neigh4_hmap_join( test_tile.net.router.neigh4, neigh, 16UL, 8UL, 1UL ) );
  uint                gw    = FD_IP4_ADDR( 10,0,0,1 );
  fd_neigh4_entry_t * entry = fd_neigh4_hmap_upsert( test_tile.net.router.neigh4, &gw );
  FD_TEST( NULL!=entry );
  fd_neigh4_entry_t neighbor = { .ip4_addr=gw, .state=FD_NEIGH4_STATE_ACTIVE, .mac_addr={ 2,7,6,5,4,3 } };
  fd_neigh4_entry_atomic_st( entry, &neighbor );
  fd_fib4_hop_t hop = { .rtype=FD_FIB4_RTYPE_UNICAST, .if_idx=4U, .ip4_gw=gw, .ip4_src=FD_IP4_ADDR( 10,0,0,2 ) };
  FD_TEST( fd_fib4_insert( test_tile.net.router.fib_main, 0U, 0, 0U, &hop ) );
  uint  dst = FD_IP4_ADDR( 10,181,80,14 );
  ulong sig = fd_disco_netmux_sig( dst, 9000U, dst, DST_PROTO_OUTGOING, 0UL );
  FD_TEST( !before_frag( &test_tile, 0UL, 0UL, sig ) );
  FD_TEST( test_tile.net.tx_route.if_idx==4U );
  FD_TEST( 0==memcmp( test_tile.net.tx_route.mac_addrs, neighbor.mac_addr, 6UL ) );
  FD_TEST( 0==memcmp( test_tile.net.tx_route.mac_addrs+6UL, test_netdevs[0].mac_addr, 6UL ) );
  for( ulong tile_cnt=1UL; tile_cnt<=FD_IAVF_TILE_MAX; tile_cnt++ ) {
    test_tile.net.tile_cnt = tile_cnt;
    for( ushort port=9000U; port<9256U; port++ ) {
      ulong multi_sig = fd_disco_netmux_sig( dst, port, dst, DST_PROTO_OUTGOING, 0UL );
      ulong target    = fd_disco_netmux_sig_hash( multi_sig )%tile_cnt;
      ulong accepted  = 0UL;
      for( ulong tile_idx=0UL; tile_idx<tile_cnt; tile_idx++ ) {
        test_tile.net.kind_id = tile_idx;
        if( !before_frag( &test_tile, 0UL, 0UL, multi_sig ) ) {
          FD_TEST( tile_idx==target );
          accepted++;
        }
      }
      FD_TEST( accepted==1UL );
    }
  }
  test_tile.net.kind_id  = 0UL;
  test_tile.net.tile_cnt = 1UL;
  ulong * result_cnt  = test_tile.net.metrics.tx_route_result_cnt;
  ulong   fast_before = result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ];
  ulong   slow_before = result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ];
  FD_TEST( !before_frag( &test_tile, 0UL, 0UL, sig ) );
  FD_TEST( result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ]==fast_before+1UL );
  FD_TEST( result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ]==slow_before     );
  ulong chosen = test_tile.tx_vf_idx;
  FD_TEST( !before_frag( &test_tile, 0UL, 0UL, sig ) && test_tile.tx_vf_idx==chosen );
  test_tile.vfs[chosen].vf_info.link_usable = 0;
  FD_TEST( !before_frag( &test_tile, 0UL, 0UL, sig ) && test_tile.tx_vf_idx==1UL-chosen );
  test_tile.vfs[1UL-chosen].vf_info.link_usable = 0;
  ulong const fast_no_link_before = result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ];
  FD_TEST( before_frag( &test_tile, 0UL, 0UL, sig ) );
  FD_TEST( test_tile.metrics.tx_no_link_cnt==1UL );
  /* before_frag rejected the job, so it has no route result */
  FD_TEST( result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ]==fast_no_link_before );
  /* A routing failure falls back to the kernel socket, but still needs a
     usable VF to stage the packet, so with no link it is dropped there. */
  hop.if_idx = 7U;
  FD_TEST( fd_fib4_insert( test_tile.net.router.fib_main, dst, 32, 0U, &hop ) );
  FD_TEST( before_frag( &test_tile, 0UL, 0UL, sig ) );
  FD_TEST( test_tile.net.tx_route.routing_failure );
  FD_TEST( test_tile.net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_UNSUPPORTED_INTERFACE_IDX ]==1UL );
  FD_TEST( test_tile.metrics.tx_no_link_cnt==2UL );

  /* One failed job must count once even when tile 0 probes for loopback. */
  fd_fib4_clear( test_tile.net.router.fib_main );
  test_tile.net.tile_cnt = 2UL;
  for( ushort port=9000U; 0==(fd_disco_netmux_sig_hash( sig )%2UL); port++ ) {
    FD_TEST( port<10000U );
    sig = fd_disco_netmux_sig( dst, port, dst, DST_PROTO_OUTGOING, 0UL );
  }
  for( ulong tile_idx=0UL; tile_idx<2UL; tile_idx++ ) {
    test_tile.net.kind_id = tile_idx;
    FD_TEST( before_frag( &test_tile, 0UL, 0UL, sig ) );
  }
  FD_TEST( test_tile.net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_NO_ROUTE_IDX ]==1UL );

  /* An unroutable GRE outer endpoint is counted once, as NoRoute */
  test_netdevs[1].dev_type   = ARPHRD_IPGRE;
  test_netdevs[1].gre_dst_ip = FD_IP4_ADDR( 192,0,2,1 );
  FD_TEST( fd_fib4_insert( test_tile.net.router.fib_main, dst, 32, 0U, &hop ) );
  for( ulong tile_idx=0UL; tile_idx<2UL; tile_idx++ ) {
    test_tile.net.kind_id = tile_idx;
    FD_TEST( before_frag( &test_tile, 0UL, 0UL, sig ) );
    FD_TEST( test_tile.net.metrics.tx_slow_path_reason_cnt[ FD_METRICS_ENUM_PKT_TX_SLOW_PATH_REASON_V_NO_ROUTE_IDX ]==1UL+tile_idx );
  }
  FD_TEST( test_tile.net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_GRE_NO_ROUTE_IDX ]==0UL );

  test_tile.net.tile_cnt = 2UL;
  test_netdevs[1] = (fd_netdev_t) { .if_idx=1U, .dev_type=ARPHRD_LOOPBACK };
  hop.rtype = FD_FIB4_RTYPE_LOCAL;
  FD_TEST( fd_fib4_insert( test_tile.net.router.fib_local, dst, 32, 0U, &hop ) );
  for( ulong tile_idx=0UL; tile_idx<2UL; tile_idx++ ) {
    test_tile.net.kind_id = tile_idx;
    FD_TEST( before_frag( &test_tile, 0UL, 0UL, sig )==(int)(tile_idx!=0UL) );
  }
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

#define FB_PKT_MEM_SZ  (64UL*FD_NET_MTU)
#define FB_IN_CHUNK    (1UL)
#define FB_TX_DEPTH    (64U)

/* fb_* is the fixture for the socket fallback tests.  TX descriptor
   buffers and the TX input link share fb_pkt_mem: input link frames
   start at chunk FB_IN_CHUNK, and TX descriptor i owns the chunk at
   i*FD_NET_MTU past the input area. */

static uchar fb_pkt_mem[ FB_PKT_MEM_SZ+(FB_TX_DEPTH+1UL)*FD_NET_MTU ] __attribute__((aligned(FD_CHUNK_ALIGN)));
static uint  fb_tx_chunks[ FB_TX_DEPTH ];

/* send_fallback_pkt sends one UDP packet to dst_ip through before_frag,
   during_frag and after_frag.  dst_ip must fail userland routing.  If
   send_fail is non-zero, the mock sendto reports a short write.
   Asserts the behavior common to a successful and a failed send: one
   sendto from the IPv4 header in the TX descriptor buffer to dst_ip
   with source address exp_src_ip, no descriptor submitted to the TX
   queue, and the buffer left in the TX slot.  Returns the size of the
   packet sent. */

static ulong
send_fallback_pkt( uint dst_ip,
                   uint exp_src_ip,
                   int  send_fail ) {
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
      .net_dport = fd_ushort_bswap( 9000U )
    },
    .data = {0xAA, 0xBB, (uchar)send_fail}
  };
  ulong const pkt_sz = sizeof(pkt);

  memset( &mock_sock, 0, sizeof(mock_sock) );
  mock_sock.short_write = send_fail;

  ulong sig = fd_disco_netmux_sig( 0, 9000U, dst_ip, DST_PROTO_OUTGOING, pkt_sz );
  FD_TEST( before_frag( &test_tile, 0UL, 0UL, sig )==0 );
  FD_TEST( test_tile.net.tx_route.routing_failure );
  FD_TEST( test_tile.net.tx_route.src_ip==exp_src_ip );

  fd_iavf_queue_t const * tx_queue    = &test_tile.vfs[ test_tile.tx_vf_idx ].tx_queue;
  ulong const             prod_before = tx_queue->prod;
  ulong const             chunk_before = fd_iavf_tile_tx_chunk( &test_tile, prod_before );
  uchar *                 frame        = fd_chunk_to_laddr( test_tile.net.pkt_buf_wksp_base, chunk_before );

  fd_memcpy( fd_chunk_to_laddr( fb_pkt_mem, FB_IN_CHUNK ), &pkt, pkt_sz );
  during_frag( &test_tile, 0UL, 0UL, sig, FB_IN_CHUNK, pkt_sz, 0UL );
  after_frag ( &test_tile, 0UL, 0UL, sig, pkt_sz, 0UL, 0UL, NULL );

  /* Sent once, from the IPv4 header in the TX descriptor buffer */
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

  /* Nothing was submitted to the TX queue */
  FD_TEST( tx_queue->prod==prod_before );

  /* The buffer stays in the TX slot */
  FD_TEST( fd_iavf_tile_tx_chunk( &test_tile, tx_queue->prod )==chunk_before );

  mock_sock.short_write = 0;
  return pkt_sz;
}

static void
test_tx_sock_fallback( void ) {
  static uchar fib_local[ 262144 ] __attribute__((aligned(FD_FIB4_ALIGN)));
  static uchar fib_main [ 262144 ] __attribute__((aligned(FD_FIB4_ALIGN)));
  static fd_neigh4_entry_t neigh[ 256 ] __attribute__((aligned(128)));
  static uchar metrics_mem[ FD_METRICS_FOOTPRINT( 0UL ) ] __attribute__((aligned(FD_METRICS_ALIGN)));
  FD_TEST( fd_metrics_register( fd_metrics_new( metrics_mem, 0UL ) ) );

  test_vfs_init();
  test_tile.vf_cnt = 1UL;
  FD_TEST( fd_net_sock_init_ops( &test_tile.net.sock, &mock_sock_ops )==&test_tile.net.sock );

  /* Packet memory: TX input link and TX descriptor buffers */
  test_tile.net.pkt_buf_wksp_base           = fb_pkt_mem;
  test_tile.net.in_dcache_ctx[0].wksp_base  = fb_pkt_mem;
  test_tile.net.in_dcache_ctx[0].chunk0     = FB_IN_CHUNK;
  test_tile.net.in_dcache_ctx[0].wmark      = FB_IN_CHUNK;
  test_tile.net.in_kind[0]                  = FD_NET_IN_KIND_TX;
  for( uint i=0U; i<FB_TX_DEPTH; i++ ) {
    fb_tx_chunks[i] = (uint)fd_laddr_to_chunk( fb_pkt_mem, fb_pkt_mem+FB_PKT_MEM_SZ+(ulong)i*FD_NET_MTU );
  }
  fd_iavf_tile_vf_t * vf = &test_tile.vfs[0];
  vf->tx_desc_buf_chunk = fb_tx_chunks;
  vf->tx_queue.depth    = FB_TX_DEPTH;

  /* Network configuration */
  uint const public_ip4_addr     = FD_IP4_ADDR( 203,0,113,88 ); /* our default source address */
  uint const site_ip4_addr       = FD_IP4_ADDR( 203,0,113,89 ); /* our site address */
  uint const banned_ip4_addr     = FD_IP4_ADDR( 7,0,0,1 );      /* blackholed at the route table */
  uint const path2_ip4_addr      = FD_IP4_ADDR( 7,20,0,1 );     /* routed via a different interface */
  uint const no_route_ip4_addr   = FD_IP4_ADDR( 7,30,0,1 );     /* explicitly has no matching route */
  uint const missing_if_ip4_addr = FD_IP4_ADDR( 7,40,0,1 );     /* route names an absent interface */
  uint const neigh1_ip4_addr     = FD_IP4_ADDR( 192,168,1,11 ); /* missing a neighbor table entry */
  uint const gre_inner_src_ip    = FD_IP4_ADDR( 10,0,0,1 );
  test_tile.net.router.default_address = public_ip4_addr;

  FD_TEST( NULL!=fd_fib4_join( test_tile.net.router.fib_local, fd_fib4_new( fib_local, 16UL, 16UL, 1UL ) ) );
  FD_TEST( NULL!=fd_fib4_join( test_tile.net.router.fib_main,  fd_fib4_new( fib_main,  16UL, 16UL, 1UL ) ) );
  FD_TEST( fd_neigh4_hmap_footprint( 16UL )<=sizeof(neigh) );
  FD_TEST( NULL!=fd_neigh4_hmap_new( neigh, 16UL, 1 ) );
  FD_TEST( NULL!=fd_neigh4_hmap_join( test_tile.net.router.neigh4, neigh, 16UL, 8UL, 1UL ) );
  fd_fib4_hop_t hop = { .if_idx=4U, .rtype=FD_FIB4_RTYPE_BLACKHOLE };
  FD_TEST( fd_fib4_insert( test_tile.net.router.fib_main, banned_ip4_addr, 32, 0U, &hop ) );
  hop = (fd_fib4_hop_t) { .if_idx=7U, .rtype=FD_FIB4_RTYPE_UNICAST, .ip4_src=gre_inner_src_ip };
  FD_TEST( fd_fib4_insert( test_tile.net.router.fib_main, path2_ip4_addr, 32, 0U, &hop ) );
  hop = (fd_fib4_hop_t) { .rtype=FD_FIB4_RTYPE_THROW };
  FD_TEST( fd_fib4_insert( test_tile.net.router.fib_main, no_route_ip4_addr, 32, 0U, &hop ) );
  hop = (fd_fib4_hop_t) { .if_idx=999U, .rtype=FD_FIB4_RTYPE_UNICAST };
  FD_TEST( fd_fib4_insert( test_tile.net.router.fib_main, missing_if_ip4_addr, 32, 0U, &hop ) );
  hop = (fd_fib4_hop_t) { .if_idx=4U, .rtype=FD_FIB4_RTYPE_UNICAST, .ip4_src=site_ip4_addr };
  FD_TEST( fd_fib4_insert( test_tile.net.router.fib_main, FD_IP4_ADDR( 192,168,1,0 ), 24, 0U, &hop ) );

  /* Packets that fail userland routing are sent on net.sock and counted
     as transmitted.  Each case exercises a different failure path. */
  {
    struct { uint dst_ip; uint src_ip; } const cases[] = {
      { no_route_ip4_addr,   public_ip4_addr  }, /* no route         */
      { banned_ip4_addr,     public_ip4_addr  }, /* unsupported type */
      { missing_if_ip4_addr, public_ip4_addr  }, /* missing iface    */
      { path2_ip4_addr,      gre_inner_src_ip }, /* iface!=if_virt   */
      { neigh1_ip4_addr,     site_ip4_addr    }, /* neighbor miss    */
    };
    for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
      ulong * drop_cnt         = test_tile.net.metrics.tx_drop_cnt;
      ulong * result_cnt       = test_tile.net.metrics.tx_route_result_cnt;
      ulong   pkt_before       = test_tile.net.metrics.tx_pkt_cnt;
      ulong   bytes_before     = test_tile.net.metrics.tx_bytes_total;
      ulong   sock_before      = test_tile.net.metrics.tx_slow_path_submit_cnt;
      ulong   sock_fail_before = drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOCKET_SEND_FAILURE_IDX ];
      ulong   fast_before      = result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ];
      ulong   slow_before      = result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ];

      ulong pkt_sz = send_fallback_pkt( cases[ i ].dst_ip, cases[ i ].src_ip, /*send_fail=*/0 );

      FD_TEST( test_tile.net.metrics.tx_pkt_cnt             ==pkt_before+1UL      );
      FD_TEST( test_tile.net.metrics.tx_bytes_total         ==bytes_before+pkt_sz );
      FD_TEST( test_tile.net.metrics.tx_slow_path_submit_cnt==sock_before+1UL     );
      FD_TEST( drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOCKET_SEND_FAILURE_IDX ]==sock_fail_before );
      FD_TEST( result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ]==fast_before     );
      FD_TEST( result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ]==slow_before+1UL );
    }
    /* The neighbor miss still requests a solicitation */
    FD_TEST( test_tile.net.router.solicit_ip==neigh1_ip4_addr );
  }

  /* A failed socket send is counted as a SocketSendFailure drop, and no
     success metrics are counted. */
  {
    ulong * drop_cnt         = test_tile.net.metrics.tx_drop_cnt;
    ulong   pkt_before       = test_tile.net.metrics.tx_pkt_cnt;
    ulong   bytes_before     = test_tile.net.metrics.tx_bytes_total;
    ulong   sock_before      = test_tile.net.metrics.tx_slow_path_submit_cnt;
    ulong   sock_fail_before = drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOCKET_SEND_FAILURE_IDX ];
    ulong   slow_before      = test_tile.net.metrics.tx_route_result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ];

    send_fallback_pkt( no_route_ip4_addr, public_ip4_addr, /*send_fail=*/1 );

    FD_TEST( test_tile.net.metrics.tx_pkt_cnt             ==pkt_before   );
    FD_TEST( test_tile.net.metrics.tx_bytes_total         ==bytes_before );
    FD_TEST( test_tile.net.metrics.tx_slow_path_submit_cnt==sock_before  );
    FD_TEST( drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOCKET_SEND_FAILURE_IDX ]==sock_fail_before+1UL );
    /* Routed to the slow path even though the send then failed */
    FD_TEST( test_tile.net.metrics.tx_route_result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ]==slow_before+1UL );
  }

  /* Fallback packets share the TX queue buffer accounting, so they are
     dropped when no TX descriptor is available. */
  {
    ulong const fb_no_buffer_before = test_tile.metrics.tx_no_buffer_cnt;
    ulong const fb_prod             = vf->tx_queue.prod;
    vf->tx_queue.prod = vf->tx_queue.cons+vf->tx_queue.depth-1UL;
    FD_TEST( 1==before_frag( &test_tile, 0UL, 0UL,
             fd_disco_netmux_sig( 0U, 9000U, no_route_ip4_addr, DST_PROTO_OUTGOING, 0UL ) ) );
    vf->tx_queue.prod = fb_prod;
    FD_TEST( test_tile.metrics.tx_no_buffer_cnt==fb_no_buffer_before+1UL );
  }

  /* Only the hash-target tile accepts a fallback packet. */
  {
    ulong const fb_sig    = fd_disco_netmux_sig( 0U, 9000U, no_route_ip4_addr, DST_PROTO_OUTGOING, 0UL );
    ulong const fb_target = fd_disco_netmux_sig_hash( fb_sig ) % 2UL;
    test_tile.net.tile_cnt = 2UL;
    for( ulong kind_id=0UL; kind_id<2UL; kind_id++ ) {
      test_tile.net.kind_id = kind_id;
      FD_TEST( (int)(kind_id!=fb_target)==before_frag( &test_tile, 0UL, 0UL, fb_sig ) );
    }
    test_tile.net.kind_id  = 0UL;
    test_tile.net.tile_cnt = 1UL;
  }

  /* A GRE route whose outer endpoint fails routing is encapsulated in
     userland and sent on net.sock to the outer endpoint.  The outer
     source is the GRE device's source, else the fallback source of the
     failed outer route (here the default address). */
  {
    fd_netdev_t * gre_dev = &test_netdevs[1];
    gre_dev->dev_type   = ARPHRD_IPGRE;
    gre_dev->gre_dst_ip = no_route_ip4_addr;

    struct { uint gre_src_ip; uint exp_outer_src_ip; } const cases[] = {
      { FD_IP4_ADDR( 203,0,113,90 ), FD_IP4_ADDR( 203,0,113,90 ) }, /* device source  */
      { 0U,                          public_ip4_addr             }, /* default source */
    };
    for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
      gre_dev->gre_src_ip = cases[ i ].gre_src_ip;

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
          .daddr       = path2_ip4_addr
        },
        .udp  = { .net_len = fd_ushort_bswap( 10 ), .net_dport = fd_ushort_bswap( 9000U ) },
        .data = { 0x11, 0x22 }
      };
      ulong const inner_sz    = sizeof(inner_pkt);
      ulong const inner_ip_sz = inner_sz-sizeof(fd_eth_hdr_t);

      ulong const gre_before  = test_tile.net.metrics.tx_gre_cnt;
      ulong const sock_before = test_tile.net.metrics.tx_slow_path_submit_cnt;
      ulong const pkt_before  = test_tile.net.metrics.tx_pkt_cnt;
      memset( &mock_sock, 0, sizeof(mock_sock) );

      ulong const sig = fd_disco_netmux_sig( 0U, 9000U, path2_ip4_addr, DST_PROTO_OUTGOING, 0UL );
      FD_TEST( 0==before_frag( &test_tile, 0UL, 0UL, sig ) );
      FD_TEST( test_tile.net.tx_route.use_gre && test_tile.net.tx_route.routing_failure );
      ulong const   prod_before = vf->tx_queue.prod;
      uchar const * frame       = fd_chunk_to_laddr_const( test_tile.net.pkt_buf_wksp_base,
                                                           fd_iavf_tile_tx_chunk( &test_tile, prod_before ) );
      fd_memcpy( fd_chunk_to_laddr( fb_pkt_mem, FB_IN_CHUNK ), &inner_pkt, inner_sz );
      during_frag( &test_tile, 0UL, 0UL, sig, FB_IN_CHUNK, inner_sz, 0UL );
      after_frag ( &test_tile, 0UL, 0UL, sig, inner_sz, 0UL, 0UL, NULL );

      /* Sent once: outer IPv4 + GRE + inner, to the tunnel endpoint */
      ulong const outer_ip_sz = sizeof(fd_ip4_hdr_t)+sizeof(fd_gre_hdr_t)+inner_ip_sz;
      FD_TEST( mock_sock.sendto_cnt==1UL );
      FD_TEST( mock_sock.buf==frame+sizeof(fd_eth_hdr_t) );
      FD_TEST( mock_sock.len==outer_ip_sz );
      FD_TEST( mock_sock.flags==MSG_DONTWAIT );
      FD_TEST( mock_sock.addr.sin_addr.s_addr==no_route_ip4_addr );

      fd_ip4_hdr_t const * outer = (fd_ip4_hdr_t const *)mock_sock.buf;
      fd_gre_hdr_t const * gre   = (fd_gre_hdr_t const *)(outer+1);
      fd_ip4_hdr_t const * inner = (fd_ip4_hdr_t const *)(gre+1);
      FD_TEST( outer->protocol==FD_IP4_HDR_PROTOCOL_GRE );
      FD_TEST( outer->saddr==cases[ i ].exp_outer_src_ip );
      FD_TEST( outer->daddr==no_route_ip4_addr );
      FD_TEST( fd_ushort_bswap( outer->net_tot_len )==outer_ip_sz );
      FD_TEST( fd_ip4_hdr_check( outer )==0 );
      FD_TEST( gre->flags_version==FD_GRE_HDR_FLG_VER_BASIC );
      FD_TEST( gre->protocol==fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) );
      FD_TEST( inner->saddr==gre_inner_src_ip && inner->daddr==path2_ip4_addr );
      FD_TEST( fd_ip4_hdr_check( inner )==0 );

      /* Nothing was submitted to the TX queue */
      FD_TEST( vf->tx_queue.prod==prod_before );

      FD_TEST( test_tile.net.metrics.tx_gre_cnt             ==gre_before+1UL  );
      FD_TEST( test_tile.net.metrics.tx_slow_path_submit_cnt==sock_before+1UL );
      FD_TEST( test_tile.net.metrics.tx_pkt_cnt             ==pkt_before+1UL  );
    }

    /* A nested tunnel (outer route is itself GRE) is still dropped. */
    ulong const nested_before = test_tile.net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_GRE_NO_ROUTE_IDX ];
    gre_dev->gre_src_ip = FD_IP4_ADDR( 203,0,113,90 );
    gre_dev->gre_dst_ip = path2_ip4_addr;
    FD_TEST( 1==before_frag( &test_tile, 0UL, 0UL,
             fd_disco_netmux_sig( 0U, 9000U, path2_ip4_addr, DST_PROTO_OUTGOING, 0UL ) ) );
    FD_TEST( test_tile.net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_GRE_NO_ROUTE_IDX ]==nested_before+1UL );

    gre_dev->gre_src_ip = 0U;
    gre_dev->gre_dst_ip = 0U;
    gre_dev->dev_type   = ARPHRD_ETHER;
  }

  metrics_write( &test_tile );
  FD_TEST( FD_MCNT_GET( IAVF, PKT_TX_SLOW_PATH_SUBMITTED )==test_tile.net.metrics.tx_slow_path_submit_cnt );
  FD_TEST( FD_MCNT_GET( IAVF, GRE_PKT_TX_SUBMITTED       )==test_tile.net.metrics.tx_gre_cnt              );
  FD_TEST( fd_metrics_tl[ FD_METRICS_COUNTER_IAVF_PKT_TX_ROUTED_SLOW_PATH_OFF ]==
           test_tile.net.metrics.tx_route_result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_SLOW_PATH_IDX ] );
  FD_TEST( fd_metrics_tl[ FD_METRICS_COUNTER_IAVF_PKT_TX_ROUTED_FAST_PATH_OFF ]==
           test_tile.net.metrics.tx_route_result_cnt[ FD_METRICS_ENUM_PKT_TX_ROUTE_RESULT_V_FAST_PATH_IDX ] );
  FD_TEST( test_tile.net.metrics.tx_slow_path_submit_cnt==7UL );
  FD_TEST( fd_metrics_tl[ FD_METRICS_COUNTER_IAVF_PKT_TX_DROPPED_SOCKET_SEND_FAILURE_OFF ]==
           test_tile.net.metrics.tx_drop_cnt[ FD_METRICS_ENUM_PKT_TX_DROP_REASON_V_SOCKET_SEND_FAILURE_IDX ] );

  fd_fib4_delete( fd_fib4_leave( test_tile.net.router.fib_local ) );
  fd_fib4_delete( fd_fib4_leave( test_tile.net.router.fib_main  ) );
}

static void
test_inactive_rx( void ) {
  test_vfs_init();
  fd_iavf_rx_desc_t desc[ 2 ][ 128 ] = {0};
  uint chunks[ 128 ]                    = { 1U, 2U };
  uint tail                             = 0U;
  test_tile.batch_size               = 1U;
  test_tile.net.pkt_buf_chunk0       = 1UL;
  test_tile.net.pkt_buf_wmark        = 64UL;
  for( ulong i=0UL; i<2UL; i++ ) {
    test_tile.vfs[i].rx_queue = (fd_iavf_queue_t) { .ring=desc[i], .depth=128U, .enabled=1 };
  }
  fd_iavf_tile_vf_t * vf = &test_tile.vfs[0];
  vf->rx_queue.prod          = vf->rx_queue.posted = 2UL;
  vf->rx_queue.tail          = &tail;
  vf->rx_desc_buf_chunk      = chunks;
  vf->vf_info.link_usable    = 0;
  desc[0][0].qword[1]        = FD_IAVF_RX_DESC_DONE | (2048UL<<FD_IAVF_RX_DESC_LENGTH_SHIFT);
  desc[0][1].qword[1]        = FD_IAVF_RX_DESC_DONE | FD_IAVF_RX_DESC_END_OF_PACKET | (64UL<<FD_IAVF_RX_DESC_LENGTH_SHIFT);
  FD_TEST( fd_iavf_tile_poll_rx( &test_tile, NULL ) );
  FD_TEST( 0==test_tile.metrics.rx_no_link_cnt && vf->rx_queue.cons==1UL );
  FD_TEST( fd_iavf_tile_poll_rx( &test_tile, NULL ) );
  FD_TEST( test_tile.metrics.rx_no_link_cnt==1UL && 0==test_tile.net.metrics.rx_pkt_cnt );
  FD_TEST( vf->rx_queue.cons==2UL && vf->rx_queue.prod==4UL && tail==4U );
  FD_TEST( chunks[2]==1U && chunks[3]==2U );
  FD_TEST( desc[0][2].qword[0]==64UL && desc[0][3].qword[0]==128UL );
  FD_TEST( !fd_iavf_tile_poll_rx( &test_tile, NULL ) );
}

static void
test_rx_non_fd_packets( void ) {
  struct {
    ushort dst_port;
    ushort udp_sz;
    ulong  out_idx;
    int    published;
    int    non_fd;
    ulong  drop_reason;
  } const cases[] = {
    { .dst_port=80U,   .udp_sz=8U, .non_fd=1 },
    { .dst_port=9000U, .udp_sz=8U, .published=1 },
    { .dst_port=9000U, .udp_sz=7U, .drop_reason=FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_MALFORMED_IDX },
    { .dst_port=9000U, .udp_sz=8U, .out_idx=ULONG_MAX, .drop_reason=FD_METRICS_ENUM_PKT_RX_DROP_REASON_V_DST_PORT_UNBOUND_IDX }
  };
  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    test_vfs_init();
    test_tile.vf_cnt                 = 1UL;
    test_tile.batch_size             = 1U;
    test_tile.net.rx_proto_cnt       = 1UL;
    test_tile.net.rx_listen_ports[0] = 9000U;
    test_tile.net.rx_proto_ids[0]    = DST_PROTO_SHRED;
    test_tile.net.rx_out_link_idx[0] = cases[i].out_idx;
    test_tile.net.rx_out_cnt         = 1UL;
    test_tile.net.pkt_buf_chunk0     = 1UL;
    test_tile.net.pkt_buf_wmark      = 33UL;
    uchar packet_memory[ 4096 ] __attribute__((aligned(64))) = {0};
    test_tile.net.pkt_buf_wksp_base = packet_memory;
    fd_eth_hdr_t * eth = fd_chunk_to_laddr( packet_memory, 1UL );
    eth->net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP );
    fd_ip4_hdr_t * ip4 = (fd_ip4_hdr_t *)(eth+1);
    *ip4 = (fd_ip4_hdr_t) {
      .verihl=FD_IP4_VERIHL( 4,5 ), .protocol=FD_IP4_HDR_PROTOCOL_UDP,
      .net_tot_len=fd_ushort_bswap( 28U ), .saddr=FD_IP4_ADDR( 198,51,100,1 )
    };
    fd_udp_hdr_t * udp = (fd_udp_hdr_t *)(ip4+1);
    *udp = (fd_udp_hdr_t) { .net_sport=fd_ushort_bswap( 4321U ),
                           .net_dport=fd_ushort_bswap( cases[i].dst_port ), .net_len=fd_ushort_bswap( cases[i].udp_sz ) };

    fd_frag_meta_t mcache[ 128 ] __attribute__((aligned(128))) = {0};
    mcache[0].chunk = 33U;
    fd_frag_meta_t * mcaches[] = { mcache };
    ulong seq=0UL, depth=128UL;
    int reliable=0;
    fd_stem_context_t stem = { .mcaches=mcaches, .seqs=&seq, .depths=&depth, .out_reliable=&reliable };
    fd_iavf_rx_desc_t desc[ 128 ] = {0};
    uint chunks[ 128 ] = { 1U };
    uint tail = 0U;
    fd_iavf_tile_vf_t * vf = &test_tile.vfs[0];
    vf->rx_queue = (fd_iavf_queue_t) { .ring=desc, .depth=128U, .tail=&tail, .prod=1UL, .posted=1UL };
    vf->rx_desc_buf_chunk = chunks;
    desc[0].qword[1] = FD_IAVF_RX_DESC_DONE | FD_IAVF_RX_DESC_END_OF_PACKET | (42UL<<FD_IAVF_RX_DESC_LENGTH_SHIFT);
    FD_TEST( fd_iavf_tile_poll_rx( &test_tile, &stem ) );
    FD_TEST( test_tile.metrics.non_fd_pkt_cnt==(ulong)cases[i].non_fd );
    FD_TEST( test_tile.net.metrics.rx_pkt_cnt==(ulong)cases[i].published && seq==(ulong)cases[i].published );
    FD_TEST( chunks[1]==(cases[i].published ? 33U : 1U) );
    for( ulong r=0UL; r<FD_METRICS_ENUM_PKT_RX_DROP_REASON_CNT; r++ ) {
      FD_TEST( test_tile.net.metrics.rx_drop_cnt[r]==(ulong)(!cases[i].published && !cases[i].non_fd && r==cases[i].drop_reason) );
    }
  }
}

/* recv_vlan_pkt receives one VLAN-tagged UDP packet. inner_type is the
   VLAN tag's Ethertype in host order.  Asserts the RX descriptor was
   consumed, no drop reason was counted, and the right buffer was recycled.
   If published, asserts the mline points at the frame with the tag
   stripped in place.  If not, asserts nothing was published.  Returns
   the size of the tagged frame received. */

static ulong
recv_vlan_pkt( ushort inner_type ) {
  test_vfs_init();
  test_tile.vf_cnt                 = 1UL;
  test_tile.batch_size             = 1U;
  test_tile.net.rx_proto_cnt       = 1UL;
  test_tile.net.rx_listen_ports[0] = 9000U;
  test_tile.net.rx_proto_ids[0]    = DST_PROTO_SHRED;
  test_tile.net.rx_out_link_idx[0] = 0UL;
  test_tile.net.rx_out_cnt         = 1UL;
  test_tile.net.pkt_buf_chunk0     = 1UL;
  test_tile.net.pkt_buf_wmark      = 33UL;
  uchar packet_memory[ 4096 ] __attribute__((aligned(64))) = {0};
  test_tile.net.pkt_buf_wksp_base = packet_memory;

  struct __attribute__((packed)) {
    fd_eth_hdr_t  eth;
    fd_vlan_tag_t vlan;
    fd_ip4_hdr_t  ip4;
    fd_udp_hdr_t  udp;
  } const vlan_pkt = {
    .eth  = { .dst={ 2,3,4,5,6,7 }, .src={ 8,9,10,11,12,13 },
              .net_type=fd_ushort_bswap( FD_ETH_HDR_TYPE_VLAN ) },
    .vlan = { .net_vid=fd_ushort_bswap( 100 ), .net_type=fd_ushort_bswap( inner_type ) },
    .ip4  = { .verihl=FD_IP4_VERIHL( 4,5 ), .protocol=FD_IP4_HDR_PROTOCOL_UDP,
              .net_tot_len=fd_ushort_bswap( 28U ), .saddr=FD_IP4_ADDR( 198,51,100,1 ) },
    .udp  = { .net_sport=fd_ushort_bswap( 4321U ), .net_dport=fd_ushort_bswap( 9000U ),
              .net_len=fd_ushort_bswap( 8U ) }
  };

  /* The expected published frame: the same packet without the tag */
  struct __attribute__((packed)) {
    fd_eth_hdr_t eth;
    fd_ip4_hdr_t ip4;
    fd_udp_hdr_t udp;
  } stripped_pkt;
  stripped_pkt.eth          = vlan_pkt.eth;
  stripped_pkt.eth.net_type = vlan_pkt.vlan.net_type;
  stripped_pkt.ip4          = vlan_pkt.ip4;
  stripped_pkt.udp          = vlan_pkt.udp;
  FD_TEST( sizeof(vlan_pkt)==sizeof(stripped_pkt)+sizeof(fd_vlan_tag_t) );

  uchar * rx_frame = fd_chunk_to_laddr( packet_memory, 1UL );
  fd_memcpy( rx_frame, &vlan_pkt, sizeof(vlan_pkt) );

  fd_frag_meta_t mcache[ 128 ] __attribute__((aligned(128))) = {0};
  mcache[0].chunk = 33U;
  fd_frag_meta_t * mcaches[] = { mcache };
  ulong seq=0UL, depth=128UL;
  int reliable=0;
  fd_stem_context_t stem = { .mcaches=mcaches, .seqs=&seq, .depths=&depth, .out_reliable=&reliable };
  fd_iavf_rx_desc_t desc[ 128 ] = {0};
  uint chunks[ 128 ] = { 1U };
  uint tail = 0U;
  fd_iavf_tile_vf_t * vf = &test_tile.vfs[0];
  vf->rx_queue = (fd_iavf_queue_t) { .ring=desc, .depth=128U, .tail=&tail, .prod=1UL, .posted=1UL };
  vf->rx_desc_buf_chunk = chunks;
  desc[0].qword[1] = FD_IAVF_RX_DESC_DONE | FD_IAVF_RX_DESC_END_OF_PACKET |
                     ((ulong)sizeof(vlan_pkt)<<FD_IAVF_RX_DESC_LENGTH_SHIFT);
  FD_TEST( fd_iavf_tile_poll_rx( &test_tile, &stem ) );

  /* The RX descriptor was consumed and no drop reason was counted */
  FD_TEST( vf->rx_queue.cons==1UL );
  for( ulong r=0UL; r<FD_METRICS_ENUM_PKT_RX_DROP_REASON_CNT; r++ ) FD_TEST( !test_tile.net.metrics.rx_drop_cnt[ r ] );

  if( inner_type==FD_ETH_HDR_TYPE_IP ) {
    FD_TEST( seq==1UL );

    /* The tag was stripped in place, so the frame starts 4 bytes in */
    FD_TEST( mcache[0].chunk==1U );
    FD_TEST( mcache[0].ctl==sizeof(fd_vlan_tag_t) );
    FD_TEST( mcache[0].sz==sizeof(stripped_pkt) );
    FD_TEST( 0==memcmp( rx_frame+mcache[0].ctl, &stripped_pkt, sizeof(stripped_pkt) ) );

    /* The buffer previously held by the mline was recycled */
    FD_TEST( chunks[1]==33U );
  } else {
    FD_TEST( seq==0UL );
    FD_TEST( chunks[1]==1U );
  }

  return sizeof(vlan_pkt);
}

static void
test_rx_vlan( void ) {
  /* A VLAN-tagged IPv4 packet is published with the tag stripped and
     counted as a VLAN packet. */
  {
    ulong vlan_pkt_sz = recv_vlan_pkt( FD_ETH_HDR_TYPE_IP );
    FD_TEST( test_tile.net.metrics.rx_vlan_cnt   ==1UL                               );
    FD_TEST( test_tile.net.metrics.rx_pkt_cnt    ==1UL                               );
    FD_TEST( test_tile.net.metrics.rx_bytes_total==vlan_pkt_sz-sizeof(fd_vlan_tag_t) );
    FD_TEST( test_tile.metrics.non_fd_pkt_cnt    ==0UL                               );
  }

  /* A VLAN-tagged packet with a non-IPv4 inner Ethertype is not for
     Firedancer: it is counted as non-FD, not published, and not
     counted as a VLAN packet. */
  {
    recv_vlan_pkt( FD_ETH_HDR_TYPE_ARP );
    FD_TEST( test_tile.net.metrics.rx_vlan_cnt==0UL );
    FD_TEST( test_tile.net.metrics.rx_pkt_cnt ==0UL );
    FD_TEST( test_tile.metrics.non_fd_pkt_cnt ==1UL );
  }
}

static void
test_tx_ring( void ) {
  fd_iavf_tx_desc_t desc[ 64 ] = {0};
  ulong endpoints[ 64 ]        = {0};
  uint chunks[ 64 ]            = {0};
  ushort frame_sz[ 64 ]        = {0};
  uint tail                    = 0U;
  fd_memset( &test_tile, 0, sizeof(test_tile) );
  ulong const packet_iova = 0x100001000UL;
  fd_iavf_tile_vf_t * vf = &test_tile.vfs[0];
  vf->tx_desc_buf_chunk      = chunks;
  vf->tx_desc_frame_sz       = frame_sz;
  vf->tx_queue = (fd_iavf_queue_t) {
    .ring      = desc, .comp_ring=endpoints, .depth=64U, .tail=&tail,
    .prod      = 65598UL, .posted=65598UL, .cons=65598UL,
    .comp_prod = 63UL, .comp_cons=63UL, .enabled=1
  };
  fd_iavf_queue_t * tx_queue = &vf->tx_queue;
  for( uint cycle=0U; cycle<256U; cycle++ ) {
    ulong start = tx_queue->prod;
    uint old_tail = tail;
    for( ulong i=0UL; i<63UL; i++ ) {
      chunks[ (start+i) & 63UL ] = (uint)((packet_iova+i*2048UL)>>FD_CHUNK_LG_SZ);
      fd_iavf_hw_tx_enqueue( vf, 60UL+i );
      fd_iavf_tx_desc_t const * entry = &desc[ (start+i) & 63UL ];
      FD_TEST( entry->buffer_iova==packet_iova+i*2048UL );
      FD_TEST( (entry->cmd_type_offset_buffer_sz & 0xffUL)==0x50UL );
      FD_TEST( (entry->cmd_type_offset_buffer_sz>>34)==60UL+i );
      FD_TEST( frame_sz[ (start+i) & 63UL ]==60UL+i );
      if( i==30UL ) {
        FD_TEST( tx_queue->posted==start && tail==old_tail );
        fd_iavf_hw_tx_flush( tx_queue );
        FD_TEST( tail==((start+31UL) & 63UL) );
      }
    }
    fd_iavf_hw_tx_flush( tx_queue );
    FD_TEST( tail==(tx_queue->prod & 63UL) );
    FD_TEST( (desc[ (start+30UL) & 63UL ].cmd_type_offset_buffer_sz & 0xffUL)==0x70UL );
    FD_TEST( (desc[ (start+62UL) & 63UL ].cmd_type_offset_buffer_sz & 0xffUL)==0x70UL );
    ulong comp_bytes = ULONG_MAX;
    FD_TEST( 0==fd_iavf_hw_poll_tx( vf, &comp_bytes ) && 0==comp_bytes );
    desc[ (start+62UL) & 63UL ].cmd_type_offset_buffer_sz = 0xfUL;
    FD_TEST( 0==fd_iavf_hw_poll_tx( vf, &comp_bytes ) && 0==comp_bytes );
    FD_TEST( tx_queue->cons==start );
    desc[ (start+30UL) & 63UL ].cmd_type_offset_buffer_sz = 0xfUL;
    FD_TEST( fd_iavf_hw_poll_tx( vf, &comp_bytes )==31UL && comp_bytes==2325UL );
    FD_TEST( tx_queue->cons==start+31UL );
    FD_TEST( tx_queue->comp_cons+1UL==tx_queue->comp_prod );
    FD_TEST( fd_iavf_hw_poll_tx( vf, &comp_bytes )==32UL && comp_bytes==3408UL );
    FD_TEST( tx_queue->cons==tx_queue->prod );
    FD_TEST( tx_queue->comp_cons==tx_queue->comp_prod );
    FD_TEST( 0==fd_iavf_hw_poll_tx( vf, &comp_bytes ) && 0==comp_bytes );
  }
}

static void
test_tx_poll( void ) {
  fd_iavf_tx_desc_t desc[ 64 ] = {0};
  ulong endpoints[ 64 ]        = {0};
  uint chunks[ 64 ]            = {0};
  ushort frame_sz[ 64 ]        = {0};
  uint tail                    = 0U;
  fd_memset( &test_tile, 0, sizeof(test_tile) );
  test_tile.batch_size                 = FD_IAVF_BATCH_SIZE;
  test_tile.net.metrics.tx_pkt_cnt     = 10UL;
  test_tile.net.metrics.tx_bytes_total = 100UL;
  fd_iavf_tile_vf_t * vf = &test_tile.vfs[0];
  vf->tx_desc_buf_chunk = chunks;
  vf->tx_desc_frame_sz  = frame_sz;
  vf->tx_queue = (fd_iavf_queue_t) { .ring=desc, .comp_ring=endpoints, .depth=64U, .tail=&tail, .enabled=1 };
  fd_iavf_queue_t * tx_queue = &vf->tx_queue;
  FD_TEST( !fd_iavf_tile_poll_tx( &test_tile, vf ) );
  FD_TEST( test_tile.net.metrics.tx_pkt_cnt==10UL && test_tile.net.metrics.tx_bytes_total==100UL );
  for( uint batch_idx=0U; batch_idx<3U; batch_idx++ ) {
    for( uint i=0U; i<3U; i++ ) fd_iavf_hw_tx_enqueue( vf, 64UL );
    fd_iavf_hw_tx_flush( tx_queue );
    desc[ tx_queue->prod-1UL ].cmd_type_offset_buffer_sz = FD_IAVF_TX_DESC_DONE;
  }

  FD_TEST( fd_iavf_tile_poll_tx( &test_tile, vf ) );
  FD_TEST( tx_queue->cons==3UL && tx_queue->comp_cons==1UL && tx_queue->comp_prod==3UL );
  FD_TEST( test_tile.net.metrics.tx_pkt_cnt==13UL && test_tile.net.metrics.tx_bytes_total==100UL+3UL*64UL );
  FD_TEST( fd_iavf_tile_poll_tx( &test_tile, vf ) );
  FD_TEST( tx_queue->cons==6UL && tx_queue->comp_cons==2UL && tx_queue->comp_prod==3UL );
  FD_TEST( test_tile.net.metrics.tx_pkt_cnt==16UL && test_tile.net.metrics.tx_bytes_total==100UL+6UL*64UL );
  FD_TEST( fd_iavf_tile_poll_tx( &test_tile, vf ) );
  FD_TEST( tx_queue->cons==9UL && tx_queue->comp_cons==tx_queue->comp_prod );
  FD_TEST( test_tile.net.metrics.tx_pkt_cnt==19UL && test_tile.net.metrics.tx_bytes_total==100UL+9UL*64UL );
  FD_TEST( !fd_iavf_tile_poll_tx( &test_tile, vf ) );
  FD_TEST( test_tile.net.metrics.tx_pkt_cnt==19UL && test_tile.net.metrics.tx_bytes_total==100UL+9UL*64UL );
}

static void
test_loopback_send( void ) {
  fd_memset( &test_tile, 0, sizeof(test_tile) );
  int sockets[2];
  FD_TEST( 0==socketpair( AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC, 0, sockets ) );
  uchar data = 0x5a;
  for( uint i=0U; i<3U; i++ ) {
    test_tile.lo_tx_iov[i] = (struct iovec) { .iov_base=i==1U ? NULL : &data, .iov_len=1UL };
    test_tile.lo_tx_msg[i].msg_hdr = (struct msghdr) { .msg_iov=&test_tile.lo_tx_iov[i], .msg_iovlen=1UL };
  }
  /* A bad second buffer makes sendmmsg accept only the first packet */
  test_tile.lo_tx_sock = sockets[0];
  test_tile.lo_tx_cnt  = 3U;
  fd_iavf_tile_lo_tx_flush( &test_tile );
  FD_TEST( 0==test_tile.lo_tx_cnt && test_tile.metrics.tx_loopback_fail_cnt==2UL );
  FD_TEST( test_tile.net.metrics.tx_pkt_cnt==1UL && test_tile.net.metrics.tx_bytes_total==sizeof(fd_eth_hdr_t)+1UL );
  uchar received;
  FD_TEST( recv( sockets[1], &received, 1UL, MSG_DONTWAIT )==1L && received==data );
  FD_TEST( -1L==recv( sockets[1], &received, 1UL, MSG_DONTWAIT ) && errno==EAGAIN );

  test_tile.lo_tx_sock = -1;
  test_tile.lo_tx_cnt  = 3U;
  fd_iavf_tile_lo_tx_flush( &test_tile );
  FD_TEST( 0==test_tile.lo_tx_cnt && test_tile.metrics.tx_loopback_fail_cnt==5UL );
  FD_TEST( test_tile.net.metrics.tx_pkt_cnt==1UL && test_tile.net.metrics.tx_bytes_total==sizeof(fd_eth_hdr_t)+1UL );
  FD_TEST( 0==close( sockets[0] ) && 0==close( sockets[1] ) );
}

static void
test_rx_ring( void ) {
  fd_iavf_rx_desc_t desc[ 128 ] = {0};
  uint chunks[ 128 ]               = {0};
  uint tail                        = 0U;
  fd_memset( &test_tile, 0, sizeof(test_tile) );
  ulong const packet_iova = 0x200001000UL;
  test_tile.net.pkt_buf_chunk0 = packet_iova>>FD_CHUNK_LG_SZ;
  test_tile.batch_size         = FD_IAVF_BATCH_SIZE;
  fd_iavf_tile_vf_t * vf = &test_tile.vfs[0];
  vf->rx_desc_buf_chunk      = chunks;
  vf->rx_queue = (fd_iavf_queue_t) {
    .ring = desc, .depth=128U, .tail=&tail, .enabled=1,
    .prod = 65535UL, .posted=65535UL, .cons=65535UL
  };
  fd_iavf_queue_t * rx_queue = &vf->rx_queue;
  fd_iavf_tile_rx_comp_t comp[ 64 ];
  for( uint cycle=0U; cycle<256U; cycle++ ) {
    ulong start = rx_queue->prod;
    uint old_tail = tail;
    for( ulong i=0UL; i<127UL; i++ ) {
      fd_iavf_tile_rx_recycle( &test_tile, vf, (packet_iova+i*2048UL)>>FD_CHUNK_LG_SZ );
      if( i==62UL ) FD_TEST( rx_queue->prod==start && tail==old_tail && vf->rx_pending_cnt==63U );
      if( i==63UL ) FD_TEST( rx_queue->prod==start+64UL && tail==((start+64UL) & 127UL) && 0==vf->rx_pending_cnt );
    }
    FD_TEST( rx_queue->prod==start+64UL && vf->rx_pending_cnt==63U );
    FD_TEST( 0==fd_iavf_hw_rx_enqueue( vf, vf->rx_pending_cnt ) );
    vf->rx_pending_cnt = 0U;
    FD_TEST( tail==(rx_queue->prod & 127UL) && rx_queue->posted==start+127UL );
    fd_iavf_rx_desc_t unused = desc[ (start+127UL) & 127UL ];
    uint unused_chunk = chunks[ (start+127UL) & 127UL ];
    FD_TEST( -1==fd_iavf_hw_rx_enqueue( vf, 1U ) && errno==ENOSPC );
    FD_TEST( rx_queue->prod==start+127UL && rx_queue->posted==start+127UL && tail==((start+127UL) & 127UL) );
    FD_TEST( 0==memcmp( &unused, &desc[ (start+127UL) & 127UL ], sizeof(unused) ) );
    FD_TEST( chunks[ (start+127UL) & 127UL ]==unused_chunk );
    FD_TEST( 0==fd_iavf_hw_poll_rx( vf, comp, 64U ) );
    for( ulong i=0UL; i<127UL; i++ ) {
      uint desc_idx = (uint)((start+i) & 127UL);
      FD_TEST( desc[desc_idx].qword[0]==packet_iova+i*2048UL );
      FD_TEST( 0==desc[desc_idx].qword[1] && 0==desc[desc_idx].qword[2] && 0==desc[desc_idx].qword[3] );
      FD_TEST( chunks[desc_idx]==(packet_iova+i*2048UL)>>FD_CHUNK_LG_SZ );
      desc[ (start+i) & 127UL ].qword[1] = 3UL | ((60UL+i)<<38);
    }
    ulong comp_cnt = 0UL;
    while( comp_cnt<127UL ) {
      int count = fd_iavf_hw_poll_rx( vf, comp, 64U );
      FD_TEST( count>0 && count<=64 );
      for( int i=0; i<count; i++ ) {
        FD_TEST( comp[i].chunk==(packet_iova+comp_cnt*2048UL)>>FD_CHUNK_LG_SZ );
        FD_TEST( comp[i].frame_sz==60UL+comp_cnt && !comp[i].discard );
        comp_cnt++;
      }
    }
    FD_TEST( rx_queue->cons==rx_queue->prod );
  }

  ulong start = rx_queue->prod;
  for( uint i=0U; i<5U; i++ ) vf->rx_pending_chunk[i] = (uint)((packet_iova+(ulong)i*2048UL)>>FD_CHUNK_LG_SZ);
  FD_TEST( 0==fd_iavf_hw_rx_enqueue( vf, 5U ) );
  desc[ (start+0UL) & 127UL ].qword[1] = 3UL | (1UL<<20) | (64UL<<38);
  desc[ (start+1UL) & 127UL ].qword[1] = 3UL | (1UL<<19) | (64UL<<38);
  desc[ (start+2UL) & 127UL ].qword[1] = 1UL | (2048UL<<38);
  desc[ (start+3UL) & 127UL ].qword[1] = 3UL | (64UL<<38);
  desc[ (start+4UL) & 127UL ].qword[1] = 3UL | (64UL<<38);
  FD_TEST( fd_iavf_hw_poll_rx( vf, comp, 3U )==3 );
  FD_TEST( !comp[0].discard && comp[1].discard && comp[2].discard );
  FD_TEST( fd_iavf_hw_poll_rx( vf, comp, 3U )==2 );
  FD_TEST( comp[0].discard && !comp[1].discard );
}

static void
test_vf_batches( void ) {
  fd_iavf_rx_desc_t desc[ 2 ][ 128 ] = {0};
  uint chunks[ 2 ][ 128 ]               = {0};
  uint tail[ 2 ]                        = {0};
  test_vfs_init();
  test_tile.net.pkt_buf_chunk0 = 1UL;
  test_tile.batch_size         = FD_IAVF_BATCH_SIZE;
  for( ulong i=0UL; i<2UL; i++ ) {
    fd_iavf_tile_vf_t * vf = &test_tile.vfs[i];
    vf->rx_desc_buf_chunk      = chunks[i];
    vf->rx_queue = (fd_iavf_queue_t) { .ring=desc[i], .depth=128U, .tail=&tail[i] };
    for( ulong j=0UL; j<63UL; j++ ) {
      fd_iavf_tile_rx_recycle( &test_tile, vf, 1UL+((j*2048UL)>>FD_CHUNK_LG_SZ) );
    }
    FD_TEST( vf->rx_pending_cnt==63U && 0==tail[i] && 0==vf->rx_queue.prod );
  }
  for( ulong i=0UL; i<2UL; i++ ) {
    fd_iavf_tile_vf_t * vf = &test_tile.vfs[i];
    fd_iavf_tile_rx_recycle( &test_tile, vf, 1UL+((63UL*2048UL)>>FD_CHUNK_LG_SZ) );
    FD_TEST( 0==vf->rx_pending_cnt && tail[i]==64U && vf->rx_queue.posted==64UL );
    FD_TEST( desc[i][0].qword[0]==64UL );
    FD_TEST( desc[i][63].qword[0]==64UL+63UL*2048UL );
    if( 0==i ) FD_TEST( 0==tail[1] && test_tile.vfs[1].rx_pending_cnt==63U );
  }
}

static void
test_shared_links( void ) {
  static fd_iavf_tile_t reader;
  test_vfs_init();
  reader                       = test_tile;
  reader.net.kind_id           = 1UL;
  reader.vf_link_usable_shared = test_tile.vf_link_usable;
  for( ulong i=0UL; i<test_tile.vf_cnt; i++ ) {
    fd_iavf_tile_publish_vf_link( &test_tile, i );
  }
  fd_iavf_tile_vf_housekeeping( &reader );
  FD_TEST( 0==fd_iavf_tile_select_tx_vf( &reader, 0UL ) );
  test_tile.vfs[0].vf_info.link_usable = 0;
  fd_iavf_tile_publish_vf_link( &test_tile, 0UL );
  FD_TEST( 0==fd_iavf_tile_select_tx_vf( &reader, 0UL ) );
  fd_iavf_tile_vf_housekeeping( &reader );
  FD_TEST( fd_iavf_tile_select_tx_vf( &reader, 0UL )==1UL );
  FD_TEST( !reader.vfs[0].vf_info.link_usable );
  test_tile.vfs[1].vf_info.link_usable = 0;
  fd_iavf_tile_publish_vf_link( &test_tile, 1UL );
  fd_iavf_tile_vf_housekeeping( &reader );
  FD_TEST( fd_iavf_tile_select_tx_vf( &reader, 0UL )==ULONG_MAX );
  test_tile.vfs[0].vf_info.link_usable = 1;
  fd_iavf_tile_publish_vf_link( &test_tile, 0UL );
  fd_iavf_tile_vf_housekeeping( &reader );
  FD_TEST( 0==fd_iavf_tile_select_tx_vf( &reader, 0UL ) );
  FD_TEST( NULL==reader.vfs[0].adminq.dma_memory && NULL==reader.vfs[0].vfio.bar0 );

  test_tile.vf_housekeeping_deadline_ticks = LONG_MAX;
  fd_iavf_tile_vf_housekeeping( &test_tile );
  FD_TEST( test_tile.vf_housekeeping_deadline_ticks==LONG_MAX );

  test_tile.vf_cnt = 1UL;
  test_adminq_init( &test_tile.vfs[0].vfio, &test_tile.vfs[0].adminq );
  test_tile.vf_housekeeping_interval_ticks = (long)(FD_IAVF_VF_HOUSEKEEPING_INTERVAL_NS*fd_tempo_tick_per_ns( NULL ));
  test_tile.vf_housekeeping_deadline_ticks = 0L;
  long const now = fd_tickcount();
  fd_iavf_tile_vf_housekeeping( &test_tile );
  FD_TEST( test_tile.vf_housekeeping_deadline_ticks>=now+test_tile.vf_housekeeping_interval_ticks );
}

static void
test_packet_memory( void ) {
  ulong cpu_idx = fd_tile_cpu_id( fd_tile_idx() );
  if( cpu_idx>=fd_shmem_cpu_cnt() ) cpu_idx = 0UL;
  fd_wksp_t * wksp = fd_wksp_new_anonymous( FD_SHMEM_NORMAL_PAGE_SZ, 512UL, cpu_idx, "iavf-packets", 0UL );
  FD_TEST( NULL!=wksp );
  static fd_topo_t topo;
  fd_memset( &topo, 0, sizeof(topo) );
  topo.workspaces[0].wksp = wksp;

  ulong packet_end = 0UL;
  for( ulong i=0UL; i<FD_IAVF_TILE_MAX; i++ ) {
    ulong const data_sz = (65UL+2UL*i)*FD_NET_MTU+17UL;
    ulong const footprint = fd_dcache_footprint( data_sz, 0UL );
    void * packet_dcache_memory = fd_wksp_alloc_laddr( wksp, fd_dcache_align(), footprint, 1UL );
    FD_TEST( NULL!=packet_dcache_memory );
    void * packet_dcache = fd_dcache_join( fd_dcache_new( packet_dcache_memory, data_sz, 0UL ) );
    FD_TEST( NULL!=packet_dcache );
    topo.objs[i] = (fd_topo_obj_t) { .id=i, .wksp_id=0UL, .offset=(ulong)packet_dcache_memory-(ulong)wksp };
    topo.tiles[i].net.umem_dcache_obj_id = i;
    fd_memset( &test_tile, 0, sizeof(test_tile) );

    void * packet_memory;
    ulong packet_memory_sz;
    ulong packet_iova;
    fd_iavf_tile_join_pkt_bufs( &topo, &topo.tiles[i], &test_tile, &packet_memory, &packet_memory_sz, &packet_iova );
    FD_TEST( packet_memory==packet_dcache );
    FD_TEST( fd_ulong_is_aligned( packet_iova, FD_IAVF_PAGE_SZ ) );
    FD_TEST( fd_ulong_is_aligned( packet_memory_sz, FD_IAVF_PAGE_SZ ) );
    FD_TEST( (ulong)packet_memory+packet_memory_sz<=(ulong)packet_dcache_memory+footprint );
    FD_TEST( packet_iova>=packet_end );
    packet_end = packet_iova+packet_memory_sz;

    for( ulong member=0UL; member<2UL; member++ ) {
      fd_iavf_rx_desc_t rx_desc[4] = {0};
      fd_iavf_tx_desc_t tx_desc[4]    = {0};
      uint rx_chunks[4]               = {0};
      uint tx_chunks[4]               = { (uint)test_tile.net.pkt_buf_chunk0, (uint)test_tile.net.pkt_buf_wmark };
      ushort frame_sz[4]              = {0};
      uint tail                       = 0U;
      fd_iavf_tile_vf_t * vf = &test_tile.vfs[member];
      vf->rx_queue = (fd_iavf_queue_t) { .ring=rx_desc, .depth=4U, .tail=&tail };
      vf->tx_queue = (fd_iavf_queue_t) { .ring=tx_desc, .depth=4U };
      vf->rx_desc_buf_chunk = rx_chunks;
      vf->tx_desc_buf_chunk = tx_chunks;
      vf->tx_desc_frame_sz  = frame_sz;
      vf->rx_pending_chunk[0] = tx_chunks[0];
      vf->rx_pending_chunk[1] = tx_chunks[1];
      FD_TEST( 0==fd_iavf_hw_rx_enqueue( vf, 2U ) );
      FD_TEST( 0==vf->tx_queue.prod && 0==vf->tx_queue.posted && 0==vf->tx_queue.cons );
      for( uint j=0U; j<2U; j++ ) {
        fd_iavf_hw_tx_enqueue( vf, FD_NET_MTU );
        ulong const frame_iova = tx_desc[j].buffer_iova;
        FD_TEST( rx_desc[j].qword[0]==frame_iova );
        FD_TEST( frame_iova>=packet_iova && frame_iova+FD_NET_MTU<=packet_end );
        FD_TEST( (uchar *)packet_memory+(frame_iova-packet_iova)==fd_chunk_to_laddr( wksp, tx_chunks[j] ) );
      }
      FD_TEST( vf->rx_queue.prod==2UL && vf->rx_queue.posted==2UL && 0==vf->rx_queue.cons && tail==2U );
      FD_TEST( vf->tx_queue.prod==2UL && 0==vf->tx_queue.posted && 0==vf->tx_queue.cons );
    }
    fd_iavf_tile_join_pkt_bufs( &topo, &topo.tiles[i], &test_tile, NULL, NULL, NULL );
    FD_TEST( test_tile.net.pkt_buf_wksp_base==wksp );
  }
  fd_wksp_delete_anonymous( wksp );
}

static void
test_split_tx( void ) {
  static uchar fib_local[ 262144 ] __attribute__((aligned(FD_FIB4_ALIGN)));
  static uchar fib_main [ 262144 ] __attribute__((aligned(FD_FIB4_ALIGN)));
  static fd_neigh4_entry_t neigh[ 256 ] __attribute__((aligned(128)));
  static fd_iavf_tx_desc_t tx_ring[ 8 ];
  static ulong             comp_ring[ 8 ];
  static ushort            frame_sz_ring[ 8 ];
  static uint              tx_chunks[ 8 ];
  static uchar             pay_buf[ 4096 ] __attribute__((aligned(64UL)));

  test_vfs_init();
  test_tile.vf_cnt        = 1UL;
  test_tile.batch_size    = 64U;
  test_tile.pay_wksp_iova = 0x40000000UL;
  FD_TEST( fd_net_sock_init_ops( &test_tile.net.sock, &mock_sock_ops )==&test_tile.net.sock );

  memset( tx_ring, 0, sizeof(tx_ring) );
  memset( comp_ring, 0, sizeof(comp_ring) );
  memset( frame_sz_ring, 0, sizeof(frame_sz_ring) );
  for( ulong i=0UL; i<sizeof(pay_buf); i++ ) pay_buf[ i ] = (uchar)(0x3cU ^ i);

  uint tail_reg = 0U;
  fd_iavf_tile_vf_t * vf = &test_tile.vfs[ 0 ];
  vf->tx_queue = (fd_iavf_queue_t) {
    .ring      = tx_ring,
    .depth     = 8U,
    .tail      = &tail_reg,
    .comp_ring = comp_ring,
  };
  for( uint i=0U; i<8U; i++ ) {
    tx_chunks[ i ] = (uint)fd_laddr_to_chunk( fb_pkt_mem, fb_pkt_mem + FB_PKT_MEM_SZ + (ulong)i*FD_NET_MTU );
  }
  vf->tx_desc_buf_chunk = tx_chunks;
  vf->tx_desc_frame_sz  = frame_sz_ring;

  test_tile.net.pkt_buf_wksp_base = fb_pkt_mem;
  test_tile.net.in_kind[ 0 ]      = FD_NET_IN_KIND_TX;
  test_tile.net.in_dcache_ctx[ 0 ] = (fd_net_in_dcache_ctx_t) {
    .wksp_base    = fb_pkt_mem,
    .chunk0       = FB_IN_CHUNK,
    .wmark        = FB_IN_CHUNK,
    .pay_base     = pay_buf,
    .pay_sz       = sizeof(pay_buf),
    .pay_base_off = 0x1000UL,
  };

  FD_TEST( fd_fib4_join( test_tile.net.router.fib_local, fd_fib4_new( fib_local, 16UL, 16UL, 1UL ) ) );
  FD_TEST( fd_fib4_join( test_tile.net.router.fib_main,  fd_fib4_new( fib_main,  16UL, 16UL, 1UL ) ) );
  FD_TEST( fd_neigh4_hmap_new( neigh, 16UL, 1 ) );
  FD_TEST( fd_neigh4_hmap_join( test_tile.net.router.neigh4, neigh, 16UL, 8UL, 1UL ) );

  uint const dst_ip = FD_IP4_ADDR( 10,0,0,9 );
  fd_neigh4_entry_t * e = fd_neigh4_hmap_upsert( test_tile.net.router.neigh4, &dst_ip );
  fd_neigh4_entry_t n = { .ip4_addr=dst_ip, .state=FD_NEIGH4_STATE_ACTIVE, .mac_addr={ 9,8,7,6,5,4 } };
  fd_neigh4_entry_atomic_st( e, &n );
  fd_fib4_hop_t hop = { .rtype=FD_FIB4_RTYPE_UNICAST, .if_idx=4U, .ip4_src=FD_IP4_ADDR( 10,0,0,2 ) };
  FD_TEST( fd_fib4_insert( test_tile.net.router.fib_main, dst_ip, 32, 0U, &hop ) );

  /* Position ring at index 7 so the 2-descriptor packet wraps (7 -> 0) */
  vf->tx_queue.prod   = 7UL;
  vf->tx_queue.posted = 7UL;
  vf->tx_queue.cons   = 7UL;

  ulong const pay_off  = 256UL;
  ulong const pay_len  = 1228UL;
  ulong const pkt_sz   = sizeof(fd_ip4_udp_hdrs_t) + pay_len;
  ulong const sig      = fd_disco_netmux_sig( dst_ip, 8001U, dst_ip, DST_PROTO_OUTGOING, sizeof(fd_ip4_udp_hdrs_t) );
  fd_net_tx_split_desc_t * desc = (fd_net_tx_split_desc_t *)fd_chunk_to_laddr( fb_pkt_mem, FB_IN_CHUNK );
  memset( desc, 0, sizeof(*desc) );
  fd_ip4_udp_hdrs_t * hdr = (fd_ip4_udp_hdrs_t *)desc->hdr;
  fd_ip4_udp_hdr_init( hdr, pay_len, 0U, 8001U );
  hdr->ip4->daddr   = dst_ip;
  hdr->ip4->check   = fd_ip4_hdr_check_fast( hdr->ip4 );
  desc->payload_off = pay_off;
  desc->payload_sz  = (ushort)pay_len;
  desc->hdr_sz      = (ushort)sizeof(fd_ip4_udp_hdrs_t);

  /* With 1 free slot left (prod-cons == depth-2 == 6), split TX must backpressure */
  vf->tx_queue.cons = 1UL;
  FD_TEST( 1==before_frag( &test_tile, 0UL, 0UL, sig ) );
  vf->tx_queue.cons = 7UL;

  FD_TEST( 0==before_frag( &test_tile, 0UL, 0UL, sig ) );
  during_frag( &test_tile, 0UL, 0UL, sig, FB_IN_CHUNK, pkt_sz, FD_NET_TX_CTL_SPLIT );
  after_frag ( &test_tile, 0UL, 0UL, sig, pkt_sz, 0UL, 0UL, NULL );
  FD_TEST( vf->tx_queue.prod==9UL );

  /* Descriptor 7 is header (ICRC, no EOP); Descriptor 0 is payload (EOP|ICRC) */
  FD_TEST( tx_ring[ 7 ].buffer_iova==((ulong)tx_chunks[ 7 ]<<FD_CHUNK_LG_SZ) );
  FD_TEST( tx_ring[ 7 ].cmd_type_offset_buffer_sz==( (FD_IAVF_TX_DESC_CMD_ICRC<<FD_IAVF_TX_DESC_CMD_SHIFT) | (42UL<<FD_IAVF_TX_DESC_BUFFER_SHIFT) ) );
  FD_TEST( frame_sz_ring[ 7 ]==0U );

  FD_TEST( tx_ring[ 0 ].buffer_iova==(test_tile.pay_wksp_iova + 0x1000UL + pay_off) );
  FD_TEST( tx_ring[ 0 ].cmd_type_offset_buffer_sz==( ((FD_IAVF_TX_DESC_CMD_EOP|FD_IAVF_TX_DESC_CMD_ICRC)<<FD_IAVF_TX_DESC_CMD_SHIFT) | (pay_len<<FD_IAVF_TX_DESC_BUFFER_SHIFT) ) );
  FD_TEST( frame_sz_ring[ 0 ]==(ushort)pkt_sz );

  fd_iavf_hw_tx_flush( &vf->tx_queue );
  FD_TEST( tail_reg==1U );
  FD_TEST( 0UL!=(tx_ring[ 0 ].cmd_type_offset_buffer_sz & (FD_IAVF_TX_DESC_CMD_REPORT_STATUS<<FD_IAVF_TX_DESC_CMD_SHIFT)) );

  /* Complete batch and verify 1 packet (not 2!) and exact bytes are counted */
  tx_ring[ 0 ].cmd_type_offset_buffer_sz = FD_IAVF_TX_DESC_DONE;
  ulong comp_bytes = 0UL;
  FD_TEST( fd_iavf_hw_poll_tx( vf, &comp_bytes )==1UL );
  FD_TEST( comp_bytes==pkt_sz );
  FD_TEST( vf->tx_queue.cons==9UL );
}

static void
test_queue_join( void ) {
  fd_topo_tile_t tile = {0};
  tile.iavf.member_cnt     = 2UL;
  tile.iavf.tx_queue_size  = 64U;
  tile.iavf.rx_queue_size  = 128U;
  tile.iavf.route_max      = 16UL;
  tile.iavf.route_peer_max = 16UL;
  for( ulong kind_id=0UL; kind_id<2UL; kind_id++ ) {
    tile.kind_id = kind_id;
    ulong footprint = scratch_footprint( &tile );
    void * memory;
    FD_TEST( 0!=footprint && 0==posix_memalign( &memory, scratch_align(), footprint ) );
    fd_memset( memory, 0, footprint );
    fd_iavf_tile_t * ctx = memory;
    void * end = fd_iavf_hw_join_queues( ctx, &tile );
    FD_TEST( (ulong)end<=(ulong)memory+footprint );
    for( ulong i=0UL; i<tile.iavf.member_cnt; i++ ) {
      fd_iavf_tile_vf_t * vf = &ctx->vfs[i];
      FD_TEST( (NULL!=vf->adminq.dma_memory)==(0==kind_id) );
      FD_TEST( vf->tx_queue.ring==vf->queue_memory );
      FD_TEST( (ulong)vf->rx_queue.ring>=(ulong)vf->tx_queue.ring+64UL*sizeof(fd_iavf_tx_desc_t) );
      FD_TEST( (ulong)vf->tx_queue.comp_ring>=(ulong)vf->rx_queue.ring+128UL*sizeof(fd_iavf_rx_desc_t) );
      FD_TEST( (ulong)(vf->tx_queue.comp_ring+64UL)<=(ulong)vf->queue_memory+fd_iavf_queue_footprint( 64U, 128U ) );
      FD_TEST( vf->rx_queue.depth==128U && vf->tx_queue.depth==64U );
      vf->rx_queue.prod      = 127UL;
      vf->rx_queue.posted    = 127UL;
      vf->rx_queue.enabled   = 1;
      vf->tx_queue.prod      = 31UL;
      vf->tx_queue.posted    = 31UL;
      vf->tx_queue.comp_prod = 1UL;
      vf->tx_queue.enabled   = 1;
    }
    FD_TEST( fd_iavf_hw_join_queues( ctx, &tile )==end );
    for( ulong i=0UL; i<tile.iavf.member_cnt; i++ ) {
      fd_iavf_tile_vf_t const * vf = &ctx->vfs[i];
      FD_TEST( vf->rx_queue.depth==128U && vf->rx_queue.prod==127UL && vf->rx_queue.posted==127UL && vf->rx_queue.enabled );
      FD_TEST( vf->tx_queue.depth==64U && vf->tx_queue.prod==31UL && vf->tx_queue.posted==31UL && vf->tx_queue.comp_prod==1UL && vf->tx_queue.enabled );
    }
    free( memory );
  }
}

static void
test_hardware( char const * pci_addr,
                uint         queue_cnt ) {
  fd_iavf_vfio_t     vfio;
  fd_iavf_adminq_t   adminq = {0};
  fd_iavf_vf_info_t  info;
  FD_TEST( 0!=queue_cnt && queue_cnt<=FD_IAVF_TILE_MAX );
  ulong cpu_idx = fd_tile_cpu_id( fd_tile_idx() );
  if( cpu_idx>=fd_shmem_cpu_cnt() ) cpu_idx = 0UL;
  fd_wksp_t * wksp = fd_wksp_new_anonymous( FD_SHMEM_NORMAL_PAGE_SZ, 512UL, cpu_idx, "iavf-hardware", 0UL );
  FD_TEST( NULL!=wksp );
  static fd_topo_t topo;
  fd_memset( &topo, 0, sizeof(topo) );
  topo.workspaces[0].wksp = wksp;
  static fd_iavf_tile_t tiles[ FD_IAVF_TILE_MAX ];
  fd_iavf_vfio_tile_t queues[ FD_IAVF_TILE_MAX ];
  uint chunks[ FD_IAVF_TILE_MAX ][ 64 ];
  ulong const queue_sz = fd_iavf_queue_footprint( 64U, 64U );
  for( uint i=0U; i<queue_cnt; i++ ) {
    fd_memset( &tiles[i], 0, sizeof(tiles[i]) );
    ulong data_sz = 64UL*FD_NET_MTU;
    void * packet_dcache_memory = fd_wksp_alloc_laddr( wksp, fd_dcache_align(), fd_dcache_footprint( data_sz, 0UL ), 1UL );
    FD_TEST( NULL!=fd_dcache_new( packet_dcache_memory, data_sz, 0UL ) );
    topo.objs[i] = (fd_topo_obj_t) { .id=i, .wksp_id=0UL, .offset=(ulong)packet_dcache_memory-(ulong)wksp };
    topo.tiles[i].net.umem_dcache_obj_id = i;
    fd_iavf_tile_vf_t * vf = &tiles[i].vfs[0];
    vf->tx_queue.depth    = 64U;
    vf->rx_queue.depth    = 64U;
    vf->rx_desc_buf_chunk = chunks[i];
    void * queue_memory;
    FD_TEST( 0==posix_memalign( &queue_memory, FD_IAVF_PAGE_SZ, queue_sz ) );
    queues[i] = (fd_iavf_vfio_tile_t) {
      .tx_queue        = &vf->tx_queue,
      .rx_queue        = &vf->rx_queue,
      .queue_memory    = queue_memory,
      .queue_memory_sz = queue_sz
    };
    fd_iavf_tile_join_pkt_bufs( &topo, &topo.tiles[i], &tiles[i],
                                &queues[i].packet_memory, &queues[i].packet_memory_sz, &queues[i].packet_iova );
  }
  FD_TEST( 0==posix_memalign( &adminq.dma_memory, FD_IAVF_PAGE_SZ, fd_iavf_adminq_footprint() ) );
  FD_TEST( 0==fd_iavf_init( &vfio, &adminq, &info, queues, queue_cnt, pci_addr, 2048U, 2048U ) );
  FD_LOG_NOTICE(( "VF %s, VSI %hu, queue pairs %hu, vectors %hu, RSS key %u, RSS table %u",
                  pci_addr, info.vsi_id, info.queue_pair_cnt, info.vector_cnt,
                  info.rss_key_sz, info.rss_lut_sz ));

  for( uint i=0U; i<queue_cnt; i++ ) {
    fd_iavf_tile_vf_t * vf = &tiles[i].vfs[0];
    for( uint j=0U; j<63U; j++ ) {
      vf->rx_pending_chunk[j] = (uint)(tiles[i].net.pkt_buf_chunk0+(((ulong)j*2048UL)>>FD_CHUNK_LG_SZ));
    }
    FD_TEST( 0==fd_iavf_hw_rx_enqueue( vf, 63U ) );
    FD_LOG_NOTICE(( "queue %u packet IOVA %#lx, size %lu, first descriptor %#lx",
                    i, queues[i].packet_iova, queues[i].packet_memory_sz, ((fd_iavf_rx_desc_t *)vf->rx_queue.ring)[0].qword[0] ));
  }
  FD_TEST( 0==fd_iavf_virtchnl_enable_queues( &vfio, &adminq, &info, queues, queue_cnt ) );
  FD_LOG_NOTICE(( "%u queues enabled with RSS delivery and the PF-assigned MAC", queue_cnt ));

  FD_TEST( 0==fd_iavf_vfio_unmap_bar( &vfio ) );
  FD_TEST( 0==close( vfio.device_fd ) );
  FD_TEST( 0==close( vfio.group_fd ) );
  FD_TEST( 0==close( vfio.container_fd ) );
  for( uint i=0U; i<queue_cnt; i++ ) {
    free( queues[i].queue_memory );
  }
  free( adminq.dma_memory );
  fd_wksp_delete_anonymous( wksp );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  test_vf_lookup();
  test_invalid_inputs();
  test_virtchnl_setup();
  test_virtchnl_initial_link();
  test_virtchnl_shutdown();
  test_queue_mapping_failure();
  test_tx_ring();
  test_tx_poll();
  test_loopback_send();
  test_rx_ring();
  test_vf_selection();
  test_bond_route();
  test_tx_sock_fallback();
  test_inactive_rx();
  test_rx_non_fd_packets();
  test_rx_vlan();
  test_vf_batches();
  test_shared_links();
  test_packet_memory();
  test_split_tx();
  test_queue_join();

  (void)fd_env_strip_cmdline_cstr ( &argc, &argv, "--page-sz",  NULL, NULL );
  (void)fd_env_strip_cmdline_ulong( &argc, &argv, "--page-cnt", NULL, 0UL  );
  (void)fd_env_strip_cmdline_ulong( &argc, &argv, "--numa-idx", NULL, 0UL  );
  if( argc>=2 ) {
    uint queue_cnt = 1U;
    if( argc==3 ) {
      char * end;
      ulong count = strtoul( argv[2], &end, 10 );
      FD_TEST( 0==*end && 0!=count && count<=FD_IAVF_TILE_MAX );
      queue_cnt = (uint)count;
    }
    FD_TEST( argc<=3 );
    test_hardware( argv[1], queue_cnt );
  }
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
