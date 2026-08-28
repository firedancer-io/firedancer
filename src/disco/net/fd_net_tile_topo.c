/* Topology support routines for the net tile */

#define _GNU_SOURCE
#include "fd_net_tile.h"
#include "../topo/fd_topob.h"
#include "../netlink/fd_netlink_tile.h"
#include "../../app/shared/fd_config.h" /* FIXME layering violation */
#include "../../util/pod/fd_pod_format.h"
#include "fd_linux_bond.h"
#include "iavf/fd_iavf.h"
#include "../../waltz/ip/fd_iproute.h"

#include <errno.h>
#include <limits.h>
#include <net/if.h>
#include <unistd.h>

static void
fd_net_read_device_driver( char *       driver,
                           ulong        driver_sz,
                           char const * if_name ) {
  FD_TEST( driver && driver_sz>=4UL );
  char path[ PATH_MAX ], target[ PATH_MAX ];
  fd_memcpy( driver, "n/a", 4UL );
  if( FD_UNLIKELY( !fd_cstr_printf_check( path, sizeof(path), NULL,
                                         "/sys/class/net/%s/device/driver", if_name ) ) ) {
    FD_LOG_WARNING(( "cannot read driver for interface `%s`: sysfs path too long", if_name ));
    return;
  }

  long n = readlink( path, target, sizeof(target)-1UL );
  if( FD_UNLIKELY( n<0L ) ) {
    if( errno!=ENOENT ) FD_LOG_WARNING(( "readlink(%s) failed (%i-%s)", path, errno, fd_io_strerror( errno ) ));
    return;
  }
  if( FD_UNLIKELY( (ulong)n==sizeof(target)-1UL ) ) {
    FD_LOG_WARNING(( "device driver link `%s` is too long", path ));
    return;
  }
  target[ n ] = '\0';

  char const * base = strrchr( target, '/' );
  base = base ? base+1 : target;
  if( FD_UNLIKELY( !base[0] ) ) {
    FD_LOG_WARNING(( "device driver link `%s` has an empty driver name", path ));
    return;
  }
  ulong name_sz = strlen( base )+1UL;
  if( FD_UNLIKELY( name_sz>driver_sz ) ) {
    FD_LOG_WARNING(( "driver name in `%s` exceeds output buffer size %lu", path, driver_sz ));
    return;
  }
  fd_memcpy( driver, base, name_sz );
}

void
fd_net_get_driver( char *       driver,
                   ulong        driver_sz,
                   char const * if_name ) {
  FD_TEST( driver && driver_sz>=4UL );
  if( !fd_bonding_is_master( if_name ) ) {
    fd_net_read_device_driver( driver, driver_sz, if_name );
    return;
  }

  driver[0] = '\0';
  fd_bonding_slave_iter_t iter[1];
  for( fd_bonding_slave_iter_init( iter, if_name );
       !fd_bonding_slave_iter_done( iter );
       fd_bonding_slave_iter_next( iter ) ) {
    char member_driver[ NAME_MAX+1UL ];
    fd_net_read_device_driver( member_driver, fd_ulong_min( sizeof(member_driver), driver_sz ),
                               fd_bonding_slave_iter_ele( iter ) );
    if( FD_UNLIKELY( !strcmp( member_driver, "n/a" ) || ( driver[0] && strcmp( driver, member_driver ) ) ) ) {
      driver[0] = '\0';
      break;
    }
    fd_cstr_ncpy( driver, member_driver, driver_sz );
  }
  if( FD_UNLIKELY( !driver[0] ) ) fd_memcpy( driver, "n/a", 4UL );
}

void
fd_net_rx_protos_list( fd_net_rx_proto_t          out[ FD_NET_RX_PROTO_CNT ],
                       fd_topo_net_tile_t const * net ) {
  fd_net_rx_proto_t const protos[ FD_NET_RX_PROTO_CNT ] = {
    { DST_PROTO_TPU_UDP,      "net_quic",   net->legacy_transaction_listen_port, 1 },
    { DST_PROTO_TPU_QUIC,     "net_quic",   net->quic_transaction_listen_port,   1 },
    { DST_PROTO_SHRED,        "net_shred",  net->shred_listen_port,              1 },
    { DST_PROTO_GOSSIP,       "net_gossvf", net->gossip_listen_port,             1 },
    { DST_PROTO_REPAIR,       "net_shred",  net->repair_client_listen_port,      1 },
    { DST_PROTO_RSERVE,       "net_rserve", net->repair_serve_listen_port,       0 },
    { DST_PROTO_VOTOR_CLIENT, "net_votor",  net->votor_quic_client_listen_port,  1 },
    { DST_PROTO_VOTOR_SERVER, "net_votor",  net->votor_quic_server_listen_port,  1 }
  };
  fd_memcpy( out, protos, sizeof(protos) );
}

char const *
fd_net_tile_name( char const * provider ) {
  if( 0==strcmp( provider, "xdp" ) ) {
    return "net";
  } else if( 0==strcmp( provider, "mlx5" ) ) {
    return "mlx5";
  } else if( 0==strcmp( provider, "iavf" ) ) {
    return "iavf";
  } else if( 0==strcmp( provider, "socket" ) ) {
    return "sock";
  }
  FD_LOG_ERR(( "invalid net provider: %s", provider ));
}

static void
setup_mlx5_tile( fd_topo_t *             topo,
                 ulong                   tile_kind_id,
                 fd_topo_tile_t *        netlink_tile,
                 ulong const *           tile_to_cpu,
                 fd_config_net_t const * net_cfg,
                 ulong                   route_max,
                 ulong                   route_peer_max ) {
  fd_topo_tile_t * tile = fd_topob_tile( topo, "mlx5", "mlx5", "metric_in", tile_to_cpu[ topo->tile_cnt ], 0, 0, 0 );
  tile->sleep_eventfd = topo->sleep_obj_id!=ULONG_MAX;
  fd_topob_link( topo, "net_netlnk", "net_netlnk", 128UL, 0UL, 0UL );
  fd_topob_tile_in(  topo, "netlnk", 0UL,         "metric_in", "net_netlnk", tile_kind_id, FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
  fd_topob_tile_out( topo, "mlx5", tile_kind_id,               "net_netlnk", tile_kind_id );
  fd_topob_tile_in(  topo, "mlx5", tile_kind_id, "metric_in", "iproute_out", 0UL, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
  fd_netlink_topo_join( topo, netlink_tile, tile );

  fd_topo_obj_t * umem_obj = fd_topob_obj( topo, "dcache", "net_umem" );
  fd_topob_tile_uses( topo, tile, umem_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  fd_pod_insertf_ulong( topo->props, umem_obj->id, "net.%lu.umem", tile_kind_id );

  FD_STATIC_ASSERT( sizeof(tile->mlx5.if_name)==IF_NAMESIZE, str_bounds );
  fd_cstr_ncpy( tile->mlx5.if_name, net_cfg->interface, IF_NAMESIZE );

  tile->mlx5.net.bind_address = net_cfg->bind_address_parsed;
  tile->mlx5.rx_queue_size    = net_cfg->mlx5.rx_queue_size;
  tile->mlx5.tx_queue_size    = net_cfg->mlx5.tx_queue_size;
  tile->mlx5.batch_size       = FD_MLX5_BATCH_SIZE;

  tile->net.umem_dcache_obj_id = umem_obj->id;
  tile->mlx5.netdev_tbl_obj_id = netlink_tile->netlink.netdev_tbl_obj_id;
  tile->mlx5.route_max         = route_max;
  tile->mlx5.route_peer_max    = route_peer_max;
  tile->mlx5.route_peer_seed   = 1UL + tile_kind_id;
  tile->mlx5.neigh4_obj_id     = netlink_tile->netlink.neigh4_obj_id;
}

static void
setup_iavf_tile( fd_topo_t *             topo,
                 ulong                   tile_kind_id,
                 fd_topo_tile_t *        netlink_tile,
                 ulong const *           tile_to_cpu,
                 fd_config_net_t const * net_cfg,
                 ulong                   route_max,
                 ulong                   route_peer_max ) {
  fd_topo_tile_t * tile = fd_topob_tile( topo, "iavf", "iavf", "metric_in", tile_to_cpu[ topo->tile_cnt ], 0, 0, 0 );
  fd_topo_tile_t const * first_tile = NULL;
  if( 0!=tile_kind_id ) {
    ulong first_tile_id = fd_topo_find_tile( topo, "iavf", 0UL );
    FD_TEST( first_tile_id!=ULONG_MAX );
    first_tile = &topo->tiles[ first_tile_id ];
    /* Only tile 0 consumes PF link events from the VF Admin Queues.
       The other iavf tiles copy its vf_link_usable array to track each
       VF's link state. */
    fd_topob_tile_uses( topo, tile, &topo->objs[ first_tile->tile_obj_id ], FD_SHMEM_JOIN_MODE_READ_ONLY );
  }
  fd_topob_link( topo, "net_netlnk", "net_netlnk", 128UL, 0UL, 0UL );
  fd_topob_tile_in(  topo, "netlnk", 0UL,         "metric_in", "net_netlnk", tile_kind_id, FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
  fd_topob_tile_out( topo, "iavf", tile_kind_id,               "net_netlnk", tile_kind_id );
  fd_topob_tile_in(  topo, "iavf", tile_kind_id, "metric_in", "iproute_out", 0UL, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
  fd_netlink_topo_join( topo, netlink_tile, tile );

  fd_topo_obj_t * umem_obj = fd_topob_obj( topo, "dcache", "net_umem" );
  fd_topob_tile_uses( topo, tile, umem_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  fd_pod_insertf_ulong( topo->props, umem_obj->id, "net.%lu.umem", tile_kind_id );

  FD_STATIC_ASSERT( sizeof(tile->iavf.if_name)==IF_NAMESIZE, str_bounds );
  fd_cstr_ncpy( tile->iavf.if_name, net_cfg->interface, IF_NAMESIZE );

  if( first_tile!=NULL ) {
    tile->iavf.member_cnt = first_tile->iavf.member_cnt;
    fd_memcpy( tile->iavf.members, first_tile->iavf.members, sizeof(tile->iavf.members) );
  } else if( FD_UNLIKELY( -1==fd_iavf_member_interfaces( net_cfg->interface, tile->iavf.members, &tile->iavf.member_cnt ) ) ) {
    FD_LOG_ERR(( "IAVF member discovery failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  tile->iavf.net.bind_address = net_cfg->bind_address_parsed;
  tile->iavf.vf_index         = net_cfg->iavf.vf_index;
  tile->iavf.rx_queue_size    = net_cfg->iavf.rx_queue_size;
  tile->iavf.tx_queue_size    = net_cfg->iavf.tx_queue_size;

  tile->net.umem_dcache_obj_id = umem_obj->id;
  tile->iavf.netdev_tbl_obj_id = netlink_tile->netlink.netdev_tbl_obj_id;
  tile->iavf.route_max         = route_max;
  tile->iavf.route_peer_max    = route_peer_max;
  tile->iavf.route_peer_seed   = 1UL + tile_kind_id;
  tile->iavf.neigh4_obj_id     = netlink_tile->netlink.neigh4_obj_id;
}

static void
setup_xdp_tile( fd_topo_t *             topo,
                ulong                   tile_kind_id,
                fd_topo_tile_t *        netlink_tile,
                ulong const *           tile_to_cpu,
                fd_config_net_t const * net_cfg,
                ulong                   route_max,
                ulong                   route_peer_max,
                char const *            if_phys,
                ulong                   if_queue ) {
  fd_topo_tile_t * tile = fd_topob_tile( topo, "net", "net", "metric_in", tile_to_cpu[ topo->tile_cnt ], 0, 0, topo->sleep_obj_id!=ULONG_MAX );
  fd_topob_link( topo, "net_netlnk", "net_netlnk", 128UL, 0UL, 0UL );
  fd_topob_tile_in(  topo, "netlnk", 0UL, "metric_in", "net_netlnk", tile_kind_id, FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
  fd_topob_tile_out( topo, "net",    tile_kind_id,                "net_netlnk", tile_kind_id );
  fd_topob_tile_in(  topo, "net", tile_kind_id, "metric_in", "iproute_out", 0UL, FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
  fd_netlink_topo_join( topo, netlink_tile, tile );

  fd_topo_obj_t * umem_obj = fd_topob_obj( topo, "dcache", "net_umem" );
  fd_topob_tile_uses( topo, tile, umem_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  fd_pod_insertf_ulong( topo->props, umem_obj->id, "net.%lu.umem", tile_kind_id );

  FD_STATIC_ASSERT( sizeof(tile->xdp.if_virt)==IF_NAMESIZE, str_bounds );
  fd_cstr_ncpy( tile->xdp.if_virt, net_cfg->interface, IF_NAMESIZE );
  tile->net.bind_address = net_cfg->bind_address_parsed;

  FD_STATIC_ASSERT( sizeof(tile->xdp.if_phys)==IF_NAMESIZE, str_bounds );
  fd_cstr_ncpy( tile->xdp.if_phys, if_phys, IF_NAMESIZE );
  tile->xdp.if_queue = (uint)if_queue;

  tile->xdp.tx_flush_timeout_ns = (long)net_cfg->xdp.flush_timeout_micros * 1000L;
  tile->xdp.xdp_rx_queue_size   = net_cfg->xdp.xdp_rx_queue_size;
  tile->xdp.xdp_tx_queue_size   = net_cfg->xdp.xdp_tx_queue_size;
  tile->xdp.zero_copy           = net_cfg->xdp.xdp_zero_copy;
  fd_cstr_ncpy( tile->xdp.xdp_mode, net_cfg->xdp.xdp_mode, sizeof(tile->xdp.xdp_mode) );

  fd_cstr_ncpy( tile->xdp.poll_mode, net_cfg->xdp.poll_mode, sizeof(tile->xdp.poll_mode) );

  tile->xdp.net.umem_dcache_obj_id = umem_obj->id;
  tile->xdp.netdev_tbl_obj_id      = netlink_tile->netlink.netdev_tbl_obj_id;
  tile->xdp.route_max              = route_max;
  tile->xdp.route_peer_max         = route_peer_max;
  tile->xdp.route_peer_seed        = 1UL + tile_kind_id;
  tile->xdp.neigh4_obj_id          = netlink_tile->netlink.neigh4_obj_id;

  /* Allocate free ring.  Sized to the seeded TX frame count: the TX
     free ring is shared between the physical and loopback XSKs, and
     fd_xdp_tile only ever seeds and indexes xdp_tx_queue_size
     entries. */

  tile->xdp.free_ring_depth = tile->xdp.xdp_tx_queue_size;
}

static void
setup_sock_tile( fd_topo_t *             topo,
                 ulong const *           tile_to_cpu,
                 fd_config_net_t const * net_cfg ) {
  fd_topo_tile_t * tile = fd_topob_tile( topo, "sock", "sock", "metric_in", tile_to_cpu[ topo->tile_cnt ], 0, 0, 0 );
  tile->sleep_eventfd = topo->sleep_obj_id!=ULONG_MAX;
  tile->sock.net.bind_address = net_cfg->bind_address_parsed;

  if( FD_UNLIKELY( net_cfg->socket.receive_buffer_size>INT_MAX ) ) FD_LOG_ERR(( "invalid [net.socket.receive_buffer_size]" ));
  if( FD_UNLIKELY( net_cfg->socket.send_buffer_size   >INT_MAX ) ) FD_LOG_ERR(( "invalid [net.socket.send_buffer_size]" ));
  tile->sock.so_rcvbuf = (int)net_cfg->socket.receive_buffer_size;
  tile->sock.so_sndbuf = (int)net_cfg->socket.send_buffer_size   ;
}

void
fd_topos_net_tiles( fd_topo_t *             topo,
                    ulong                   net_tile_cnt,
                    fd_config_net_t const * net_cfg,
                    ulong                   netlnk_max_routes,
                    ulong                   netlnk_max_peer_routes,
                    ulong                   netlnk_max_neighbors,
                    ulong const             tile_to_cpu[ FD_TILE_MAX ] ) {
  /* net_umem: Packet buffers */
  fd_topob_wksp( topo, "net_umem" );

  fd_pod_insert_cstr( topo->props, "net.provider",  net_cfg->provider );

  /* Create workspaces */

  if( 0==strcmp( net_cfg->provider, "xdp" ) ) {

    /* net: private working memory of the net tiles */
    fd_topob_wksp( topo, "net" );
    /* netlnk: private working memory of the netlnk tile */
    fd_topob_wksp( topo, "netlnk" );
    /* netbase: shared network config (config plane) */
    fd_topob_wksp( topo, "netbase" );
    /* net_netlnk: net->netlnk ARP requests */
    fd_topob_wksp( topo, "net_netlnk" );
    fd_topob_wksp( topo, "iproute" );

    fd_topo_tile_t * netlink_tile = fd_topob_tile( topo, "netlnk", "netlnk", "metric_in", tile_to_cpu[ topo->tile_cnt ], 0, 0, 1 );
    /* Keep room for one complete dump in addition to an already
       outstanding complete dump. */
    ulong iproute_depth = fd_ulong_pow2_up( 4UL*(netlnk_max_routes+netlnk_max_peer_routes)+8UL );
    fd_topob_link( topo, "iproute_out", "iproute", iproute_depth, sizeof(fd_iproute_msg_t), 1UL );
    fd_topob_tile_out( topo, "netlnk", 0UL, "iproute_out", 0UL );
    fd_netlink_topo_create( netlink_tile, topo, netlnk_max_routes, netlnk_max_peer_routes, netlnk_max_neighbors, net_cfg->interface );

    /* Enumerate network devices to attach to */
    uint devices[ FD_NET_BOND_SLAVE_MAX ] = {0};
    uint device_cnt = 1U;
    if( net_cfg->xdp.native_bond && fd_bonding_is_master( net_cfg->interface ) ) {
      fd_bonding_slave_iter_t iter_[1];
      fd_bonding_slave_iter_t * iter = fd_bonding_slave_iter_init( iter_, net_cfg->interface );
      uint slave_cnt;
      for( slave_cnt=0U;
           /*         */ !fd_bonding_slave_iter_done( iter );
           slave_cnt++,  fd_bonding_slave_iter_next( iter ) ) {
        if( FD_UNLIKELY( slave_cnt>=FD_NET_BOND_SLAVE_MAX ) ) {
          FD_LOG_ERR(( "bond interface %s has too many slave devices; max is %u (see [net.xdp.native_bond])",
                       net_cfg->interface, FD_NET_BOND_SLAVE_MAX ));
        }
        uint if_idx = if_nametoindex( fd_bonding_slave_iter_ele( iter ) );
        if( FD_UNLIKELY( !if_idx ) ) FD_LOG_ERR(( "if_nametoindex(%s) failed", fd_bonding_slave_iter_ele( iter ) ));
        devices[ slave_cnt ] = if_idx;
      }
      if( slave_cnt==0 ) {
        FD_LOG_ERR(( "no bond slave devices detected on interface %s (see [net.xdp.native_bond])", net_cfg->interface ));
      }
      device_cnt = (uint)slave_cnt;
    } else {
      devices[ 0 ] = if_nametoindex( net_cfg->interface );
      if( FD_UNLIKELY( !devices[ 0 ] ) ) FD_LOG_ERR(( "unsupported [net.interface]: `%s`", net_cfg->interface ));
      device_cnt = 1U;
    }

    /* Verify that net_tile_cnt is a multiple of device_cnt */
    if( FD_UNLIKELY( net_tile_cnt%device_cnt!=0 ) ) {
      FD_LOG_ERR(( "net tile count %lu must be a multiple of the number of slave devices %u (incompatible settings [layout.net_tile_count] and [net.xdp.native_bond])", net_tile_cnt, device_cnt ));
    }
    uint dev_queue_cnt = (uint)net_tile_cnt/device_cnt;

    /* Assign XDP tiles to device queues */
    ulong tile_kind_id = 0UL;
    for( uint i=0UL; i<device_cnt; i++ ) {
      char if_name[ IF_NAMESIZE ];
      if( FD_UNLIKELY( !if_indextoname( devices[ i ], if_name ) ) ) {
        FD_LOG_ERR(( "error initializing network stack: if_indextoname(%u) failed (try disabling [net.xdp.native_bond]?)", i ));
      }
      for( ulong j=0UL; j<dev_queue_cnt; j++ ) {
        setup_xdp_tile( topo, tile_kind_id++, netlink_tile, tile_to_cpu, net_cfg, netlnk_max_routes, netlnk_max_peer_routes, if_name, (uint)j );
      }
    }
    FD_TEST( tile_kind_id==net_tile_cnt );

  } else if( 0==strcmp( net_cfg->provider, "socket" ) ) {

    /* sock: private working memory of the sock tiles */
    fd_topob_wksp( topo, "sock" );

    for( ulong i=0UL; i<net_tile_cnt; i++ ) {
      setup_sock_tile( topo, tile_to_cpu, net_cfg );
    }
  } else if( 0==strcmp( net_cfg->provider, "mlx5" ) ) {

    /* mlx5: private working memory of the mlx5 tiles */
    fd_topob_wksp( topo, "mlx5" );
    /* netlnk: private working memory of the netlnk tile */
    fd_topob_wksp( topo, "netlnk" );
    /* netbase: shared network config (config plane) */
    fd_topob_wksp( topo, "netbase" );
    /* net_netlnk: net->netlnk ARP requests */
    fd_topob_wksp( topo, "net_netlnk" );
    fd_topob_wksp( topo, "iproute" );

    fd_topo_tile_t * netlink_tile = fd_topob_tile( topo, "netlnk", "netlnk", "metric_in", tile_to_cpu[ topo->tile_cnt ], 0, 0, 1 );
    ulong iproute_depth = fd_ulong_pow2_up( 4UL*(netlnk_max_routes+netlnk_max_peer_routes)+8UL );
    fd_topob_link( topo, "iproute_out", "iproute", iproute_depth, sizeof(fd_iproute_msg_t), 1UL );
    fd_topob_tile_out( topo, "netlnk", 0UL, "iproute_out", 0UL );
    fd_netlink_topo_create( netlink_tile, topo, netlnk_max_routes, netlnk_max_peer_routes, netlnk_max_neighbors, net_cfg->interface );

    for( ulong i=0UL; i<net_tile_cnt; i++ ) {
      setup_mlx5_tile( topo, i, netlink_tile, tile_to_cpu, net_cfg, netlnk_max_routes, netlnk_max_peer_routes );
    }

  } else if( 0==strcmp( net_cfg->provider, "iavf" ) ) {

    /* iavf: private working memory of the iavf tiles */
    fd_topob_wksp( topo, "iavf" );
    /* netlnk: private working memory of the netlnk tile */
    fd_topob_wksp( topo, "netlnk" );
    /* netbase: shared network config (config plane) */
    fd_topob_wksp( topo, "netbase" );
    /* net_netlnk: net->netlnk ARP requests */
    fd_topob_wksp( topo, "net_netlnk" );
    fd_topob_wksp( topo, "iproute" );

    fd_topo_tile_t * netlink_tile = fd_topob_tile( topo, "netlnk", "netlnk", "metric_in", tile_to_cpu[ topo->tile_cnt ], 0, 0, 1 );
    ulong iproute_depth = fd_ulong_pow2_up( 4UL*(netlnk_max_routes+netlnk_max_peer_routes)+8UL );
    fd_topob_link( topo, "iproute_out", "iproute", iproute_depth, sizeof(fd_iproute_msg_t), 1UL );
    fd_topob_tile_out( topo, "netlnk", 0UL, "iproute_out", 0UL );
    fd_netlink_topo_create( netlink_tile, topo, netlnk_max_routes, netlnk_max_peer_routes, netlnk_max_neighbors, net_cfg->interface );

    if( FD_UNLIKELY( 0==net_tile_cnt || net_tile_cnt>FD_IAVF_TILE_MAX ) ) {
      FD_LOG_ERR(( "IAVF net tile count %lu must be in [1,%lu]", net_tile_cnt, FD_IAVF_TILE_MAX ));
    }
    for( ulong i=0UL; i<net_tile_cnt; i++ ) {
      setup_iavf_tile( topo, i, netlink_tile, tile_to_cpu, net_cfg, netlnk_max_routes, netlnk_max_peer_routes );
    }

  } else {
    FD_LOG_ERR(( "invalid `net.provider`" ));
  }
}

static fd_topo_link_t *
add_umem_rx_link( fd_topo_t *  topo,
                  char const * link_name,
                  ulong        net_kind_id,
                  ulong        depth,
                  ulong        burst ) {
  if( FD_UNLIKELY( !topo || !link_name  ) ) FD_LOG_ERR(( "NULL args" ));
  if( FD_UNLIKELY( strlen( link_name )>=sizeof(topo->links[ topo->link_cnt ].name ) ) ) FD_LOG_ERR(( "link name too long: %s", link_name ));
  if( FD_UNLIKELY( topo->link_cnt>=FD_TOPO_MAX_LINKS ) ) FD_LOG_ERR(( "too many links" ));

  ulong kind_id = 0UL;
  for( ulong i=0UL; i<topo->link_cnt; i++ ) {
    if( !strcmp( topo->links[ i ].name, link_name ) ) kind_id++;
  }

  fd_topo_link_t * link = &topo->links[ topo->link_cnt ];
  strncpy( link->name, link_name, sizeof(link->name) );
  link->id       = topo->link_cnt;
  link->kind_id  = kind_id;
  link->depth    = depth;
  link->mtu      = FD_NET_MTU;
  link->burst    = burst;

  fd_topo_obj_t * obj = fd_topob_obj( topo, "mcache", "net_umem" );
  link->mcache_obj_id = obj->id;
  FD_TEST( fd_pod_insertf_ulong( topo->props, depth, "obj.%lu.depth", obj->id ) );

  link->dcache_obj_id = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "net.%lu.umem", net_kind_id );
  if( FD_UNLIKELY( link->dcache_obj_id==ULONG_MAX ) ) FD_LOG_ERR(( "umem dcache not found for net %lu", net_kind_id ));

  topo->link_cnt++;
  return link;
}

/* net_rx_link creates one net->app RX link named link_name for the
   configured net provider, registers it as an out link of net tile
   net_kind_id, and returns it.  Returns NULL if the provider is not
   recognized. */

static fd_topo_link_t *
net_rx_link( fd_topo_t *  topo,
             char const * link_name,
             ulong        net_kind_id,
             ulong        depth ) {
  char const * provider = fd_pod_query_cstr( topo->props, "net.provider", "" );
  if( 0==strcmp( provider, "xdp" ) ) {
    fd_topo_link_t * link = add_umem_rx_link( topo, link_name, net_kind_id, depth, 0UL );
    fd_topob_tile_out( topo, "net", net_kind_id, link_name, link->kind_id );
    return link;
  } else if( 0==strcmp( provider, "mlx5" ) ) {
    ulong tile_id = fd_topo_find_tile( topo, "mlx5", net_kind_id );
    if( FD_UNLIKELY( tile_id==ULONG_MAX ) ) FD_LOG_ERR(( "tile mlx5:%lu not found", net_kind_id ));
    fd_topo_link_t * link = add_umem_rx_link( topo, link_name, net_kind_id, depth, topo->tiles[ tile_id ].mlx5.batch_size );
    fd_topob_tile_out( topo, "mlx5", net_kind_id, link_name, link->kind_id );
    return link;
  } else if( 0==strcmp( provider, "iavf" ) ) {
    ulong tile_id = fd_topo_find_tile( topo, "iavf", net_kind_id );
    if( FD_UNLIKELY( tile_id==ULONG_MAX ) ) FD_LOG_ERR(( "tile iavf:%lu not found", net_kind_id ));
    fd_topo_link_t * link = add_umem_rx_link( topo, link_name, net_kind_id, depth, topo->tiles[ tile_id ].iavf.member_cnt*FD_IAVF_BATCH_SIZE );
    fd_topob_tile_out( topo, "iavf", net_kind_id, link_name, link->kind_id );
    return link;
  } else if( 0==strcmp( provider, "socket" ) ) {
    fd_topo_link_t * link = fd_topob_link( topo, link_name, "net_umem", depth, FD_NET_MTU, 64 );
    fd_topob_tile_out( topo, "sock", net_kind_id, link_name, link->kind_id );
    return link;
  }
  return NULL;
}

void
fd_topos_net_rx_link( fd_topo_t *  topo,
                      char const * link_name,
                      ulong        net_kind_id,
                      ulong        depth ) {
  net_rx_link( topo, link_name, net_kind_id, depth );
}

void
fd_topos_net_shred_rx_link( fd_topo_t *  topo,
                            ulong        net_kind_id,
                            ulong        shred_kind_id,
                            char const * fseq_wksp,
                            ulong        depth ) {
  if( FD_UNLIKELY( fd_topo_find_tile( topo, "shred", shred_kind_id )==ULONG_MAX ) ) {
    FD_LOG_ERR(( "tile shred:%lu must be created before its net_shred links", shred_kind_id ));
  }

  fd_topo_link_t * link = net_rx_link( topo, "net_shred", net_kind_id, depth );
  if( FD_UNLIKELY( !link ) ) FD_LOG_ERR(( "unknown net provider, cannot create net_shred link for net %lu", net_kind_id ));

  /* No reliable consumers of networking fragments, may be dropped or
     overrun */
  fd_topob_tile_in( topo, "shred", shred_kind_id, fseq_wksp, "net_shred", link->kind_id, FD_TOPOB_UNRELIABLE, FD_TOPOB_POLLED );
}

ulong
fd_topo_net_shred_outs( fd_topo_t const *      topo,
                        fd_topo_tile_t const * net_tile,
                        ulong                  out_idx[ FD_NET_SHRED_OUT_MAX ] ) {
  FD_STATIC_ASSERT( FD_NET_SHRED_OUT_MAX<=64UL, seen_bits );
  ulong seen = 0UL; /* bit k set if out_idx[ k ] was filled */
  ulong cnt  = 0UL;
  /* Loop is O(net tile out linke * num tiles) which will both be
     small and this is only run at boot time. */
  for( ulong i=0UL; i<net_tile->out_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ net_tile->out_link_id[ i ] ];
    if( strcmp( link->name, "net_shred" ) ) continue;

    /* Find the shred tile consuming this link */
    ulong shred_kind_id = ULONG_MAX;
    for( ulong t=0UL; t<topo->tile_cnt; t++ ) {
      fd_topo_tile_t const * shred = &topo->tiles[ t ];
      /* We only care about shred tiles. */
      if( strcmp( shred->name, "shred" ) ) continue;
      for( ulong j=0UL; j<shred->in_cnt; j++ ) {
        if( shred->in_link_id[ j ]!=link->id ) continue;
        if( FD_UNLIKELY( shred_kind_id!=ULONG_MAX ) ) {
          FD_LOG_ERR(( "%s:%lu net_shred:%lu is consumed by multiple shred tiles", net_tile->name, net_tile->kind_id, link->kind_id ));
        }
        shred_kind_id = shred->kind_id;
      }
    }
    if( FD_UNLIKELY( shred_kind_id==ULONG_MAX ) ) {
      FD_LOG_ERR(( "%s:%lu net_shred:%lu has no shred consumer", net_tile->name, net_tile->kind_id, link->kind_id ));
    }
    if( FD_UNLIKELY( shred_kind_id>=FD_NET_SHRED_OUT_MAX ) ) {
      FD_LOG_ERR(( "%s:%lu net_shred:%lu consumer shred:%lu exceeds max of %lu shred tiles",
                   net_tile->name, net_tile->kind_id, link->kind_id, shred_kind_id, FD_NET_SHRED_OUT_MAX ));
    }
    if( FD_UNLIKELY( seen & (1UL<<shred_kind_id) ) ) {
      FD_LOG_ERR(( "%s:%lu has multiple net_shred links to shred:%lu", net_tile->name, net_tile->kind_id, shred_kind_id ));
    }
    seen |= 1UL<<shred_kind_id;
    out_idx[ shred_kind_id ] = i;
    cnt++;
  }

  if( FD_UNLIKELY( !cnt && ( net_tile->net.shred_listen_port || net_tile->net.repair_client_listen_port ) ) ) {
    FD_LOG_ERR(( "%s:%lu listens for shreds but has no net_shred link", net_tile->name, net_tile->kind_id ));
  }

  /* Shred kind_ids are dense, so with unique destinations this implies
     out_idx[0,cnt) is fully populated. */
  ulong shred_cnt = fd_topo_tile_name_cnt( topo, "shred" );
  if( FD_UNLIKELY( cnt && cnt!=shred_cnt ) ) {
    FD_LOG_ERR(( "%s:%lu has %lu net_shred links, expected one per shred tile (%lu)",
                 net_tile->name, net_tile->kind_id, cnt, shred_cnt ));
  }

  return cnt;
}

void
fd_topos_tile_in_net( fd_topo_t *  topo,
                      char const * fseq_wksp,
                      char const * link_name,
                      ulong        link_kind_id,
                      int          reliable,
                      int          polled ) {
  for( ulong j=0UL; j<(topo->tile_cnt); j++ ) {
    if( 0==strcmp( topo->tiles[ j ].name, "net"   ) ||
        0==strcmp( topo->tiles[ j ].name, "sock"  ) ||
        0==strcmp( topo->tiles[ j ].name, "mlx5" ) ||
        0==strcmp( topo->tiles[ j ].name, "iavf" ) ) {
      fd_topob_tile_in( topo, topo->tiles[ j ].name, topo->tiles[ j ].kind_id, fseq_wksp, link_name, link_kind_id, reliable, polled );
    }
  }
}

static void
fd_topos_xdp_setup_mem( fd_topo_t *      topo,
                        fd_topo_tile_t * net_tile ) {
  /* Exact fit to the tile's runtime frame consumption, which is a
     closed set (fd_xdp_tile.c unprivileged_init): xdp_tx_queue_size
     frames seeded into the shared TX free ring, one frame per out
     link mcache line, and per-XSK FILL ring seeds (xdp_rx_queue_size
     for the physical XSK, FD_NET_LO_RING_DEPTH for the loopback XSK).
     Tile 0 is provisioned for the loopback XSK unconditionally: it
     hosts one unless the main interface already is loopback, which
     the topo build cannot know (over-provisioning is the safe
     direction there).  RX strictly recycles each frame through its
     own link mcache one-in-one-out and TX recycles free->tx->
     completion with a capacity check, so frames beyond the seeded set
     are never referenced; if this ever under-counts, the "UMEM is too
     small" boot check in fd_xdp_tile.c fails loudly. */
  ulong lo_fill = fd_ulong_if( net_tile->kind_id==0UL, FD_NET_LO_RING_DEPTH, 0UL );
  ulong cum_frame_cnt = net_tile->xdp.xdp_tx_queue_size + net_tile->xdp.xdp_rx_queue_size + lo_fill;

  /* Count up the depth of all RX mcaches */

  for( ulong j=0UL; j<(net_tile->out_cnt); j++ ) {
    ulong link_id       = net_tile->out_link_id[ j ];
    ulong mcache_obj_id = topo->links[ link_id ].mcache_obj_id;
    ulong depth = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "obj.%lu.depth", mcache_obj_id );
    if( FD_UNLIKELY( depth==ULONG_MAX ) ) FD_LOG_ERR(( "Didn't find depth for mcache %s", topo->links[ link_id ].name ));
    cum_frame_cnt += depth + 1UL;
  }

  /* Create a dcache object */

  ulong umem_obj_id = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "net.%lu.umem", net_tile->kind_id );
  FD_TEST( umem_obj_id!=ULONG_MAX );

  FD_TEST( net_tile->net.umem_dcache_obj_id > 0 );
  fd_pod_insertf_ulong( topo->props, cum_frame_cnt, "obj.%lu.depth", umem_obj_id );
  fd_pod_insertf_ulong( topo->props, 2UL,           "obj.%lu.burst", umem_obj_id ); /* 4096 byte padding */
  fd_pod_insertf_ulong( topo->props, 2048UL,        "obj.%lu.mtu",   umem_obj_id );
}

void
fd_topo_install_xdp( fd_topo_t const * topo,
                     fd_xdp_fds_t *    fds,
                     uint *            fds_cnt,
                     uint              bind_addr,
                     int               dry_run ) {
  uint fds_max = *fds_cnt;
  memset( fds, 0, fds_max*sizeof(fd_xdp_fds_t) );

  uint if_cnt = 0U;
# define ADD_IF_IDX( idx_ ) do {                      \
    uint idx = (idx_);                                \
    int found = 0;                                    \
    for( uint i=0U; i<if_cnt; i++ ) {                 \
      if( fds[ i ].if_idx==idx ) {                    \
        found = 1;                                    \
        break;                                        \
      }                                               \
    }                                                 \
    if( !found ) {                                    \
      FD_TEST( if_cnt<FD_NET_BOND_SLAVE_MAX+1 );      \
      fds[ if_cnt++ ].if_idx = idx;                   \
    }                                                 \
  } while(0)

  /* Create a list of unique fds */

  ulong net_tile_cnt = fd_topo_tile_name_cnt( topo, "net" );
  for( ulong tile_kind_id=0UL; tile_kind_id<net_tile_cnt; tile_kind_id++ ) {
    ulong net_tile_id = fd_topo_find_tile( topo, "net", tile_kind_id );
    FD_TEST( net_tile_id!=ULONG_MAX );
    fd_topo_tile_t const * tile = &topo->tiles[ net_tile_id ];
    uint if_idx = if_nametoindex( tile->xdp.if_phys ); FD_TEST( if_idx );
    ADD_IF_IDX( if_idx );
  }

  /* Add loopback unless found */

  uint lo_idx = if_nametoindex( "lo" ); FD_TEST( lo_idx );
  ADD_IF_IDX( lo_idx );

  /* Done with config discovery */

  *fds_cnt = if_cnt;
  int next_fd = 123462;
  for( uint i=0U; i<if_cnt; i++ ) {
    fds[ i ].xsk_map_fd   = next_fd++;
    fds[ i ].prog_link_fd = next_fd++;
  }
  if( dry_run ) return;

  /* Install */

  ulong net0_tile_idx = fd_topo_find_tile( topo, "net", 0UL );
  FD_TEST( net0_tile_idx!=ULONG_MAX );
  fd_topo_tile_t const * net0_tile = &topo->tiles[ net0_tile_idx ];

  /* Get UDP ports to listen on */
  fd_net_rx_proto_t protos[ FD_NET_RX_PROTO_CNT ];
  fd_net_rx_protos_list( protos, &net0_tile->net );
  ushort udp_port_candidates[ FD_NET_RX_PROTO_CNT ];
  for( ulong i=0UL; i<FD_NET_RX_PROTO_CNT; i++ ) udp_port_candidates[ i ] = protos[ i ].listen_port;

  for( uint i=0U; i<if_cnt; i++ ) {
    /* Override XDP mode for loopback */
    char const * xdp_mode = net0_tile->xdp.xdp_mode;
    if( fds[ i ].if_idx==1U ) xdp_mode = "skb";

    fd_xdp_fds_t xdp_fds = fd_xdp_install(
        fds[ i ].if_idx,
        bind_addr,
        FD_NET_RX_PROTO_CNT,
        udp_port_candidates,
        xdp_mode );
    if( FD_UNLIKELY( -1==dup2( xdp_fds.xsk_map_fd, fds[ i ].xsk_map_fd ) ) ) {
      FD_LOG_ERR(( "dup2() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    if( FD_UNLIKELY( -1==close( xdp_fds.xsk_map_fd ) ) ) {
      FD_LOG_ERR(( "close() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    if( FD_UNLIKELY( -1==dup2( xdp_fds.prog_link_fd, fds[ i ].prog_link_fd ) ) ) {
      FD_LOG_ERR(( "dup2() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    if( FD_UNLIKELY( -1==close( xdp_fds.prog_link_fd ) ) ) {
      FD_LOG_ERR(( "close() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
  }
}

# undef ADD_IF_IDX

void
fd_topos_sock_lo( fd_topo_t *            topo,
                  fd_topo_tile_t const * net_tile ) {
  fd_topob_wksp( topo, "sock" );
  fd_topo_tile_t * sock = fd_topob_tile( topo, "sock", "sock", "metric_in", ULONG_MAX, 0, 0, 0 );
  sock->sleep_eventfd = topo->sleep_obj_id!=ULONG_MAX;
  sock->net = net_tile->net;
  sock->sock.only_recv_lo = 1;
  sock->sock.so_rcvbuf    = 32*1024*1024;
  sock->sock.net_tile_id  = net_tile->id;

  for( ulong i=0UL; i<net_tile->out_cnt; i++ ) {
    fd_topo_link_t const * net_out_link = &topo->links[ net_tile->out_link_id[ i ] ];

    /* Which links of net to duplicate */
    if( 0!=strncmp( net_out_link->name, "net_", 4UL ) || 0==strcmp( net_out_link->name, "net_netlnk" ) ) continue;

    /* Duplicate link (lo is local best-effort traffic) */
    fd_topo_link_t * sock_out_link = fd_topob_link( topo, net_out_link->name, "sock", 1024UL, FD_NET_MTU, 64UL );
    fd_topob_tile_out( topo, "sock", sock->kind_id, sock_out_link->name, sock_out_link->kind_id );

    /* Loop through all tiles, check their in links for net */
    for( ulong j=0UL; j<topo->tile_cnt; j++ ) {
      fd_topo_tile_t * consumer = &topo->tiles[ j ];
      ulong const in_cnt = consumer->in_cnt;
      for( ulong k=0UL; k<in_cnt; k++ ) {
        if( consumer->in_link_id[ k ]!=net_out_link->id ) continue;

        /* Add as sock link consumer */
        char const * fseq_wksp = topo->workspaces[ topo->objs[ consumer->in_link_fseq_obj_id[ k ] ].wksp_id ].name;
        fd_topob_tile_in( topo, consumer->name, consumer->kind_id, fseq_wksp, sock_out_link->name, sock_out_link->kind_id,
                          consumer->in_link_reliable[ k ], consumer->in_link_poll[ k ] );
      }
    }
  }
}

ulong
sock_lo_net_tile_id( fd_topo_tile_t const * tile ) {
  if( 0==strcmp( tile->name, "sock" ) && tile->sock.only_recv_lo ) return tile->sock.net_tile_id;
  return ULONG_MAX;
}

void
sock_lo_set_affinity( fd_topo_t * topo ) {
  for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
    fd_topo_tile_t * tile = &topo->tiles[ i ];
    ulong net_tile_id = sock_lo_net_tile_id( tile );
    if( net_tile_id==ULONG_MAX ) continue;
    FD_TEST( net_tile_id<topo->tile_cnt );
    fd_topo_tile_t const * net_tile = &topo->tiles[ net_tile_id ];
    tile->cpu_idx = net_tile->cpu_idx;
    tile->floats  = net_tile->floats;
  }
}

static void
fd_topos_mlx5_setup_mem( fd_topo_t *      topo,
                         fd_topo_tile_t * mlx5_tile ) {
  ulong cum_frame_cnt = 0UL;

  ulong const rx_depth = mlx5_tile->mlx5.rx_queue_size;
  ulong const tx_depth = mlx5_tile->mlx5.tx_queue_size;
  cum_frame_cnt += rx_depth + tx_depth;

  /* Count up the depth of all RX mcaches */

  for( ulong j=0UL; j<(mlx5_tile->out_cnt); j++ ) {
    ulong link_id       = mlx5_tile->out_link_id[ j ];
    ulong mcache_obj_id = topo->links[ link_id ].mcache_obj_id;
    ulong depth = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "obj.%lu.depth", mcache_obj_id );
    if( FD_UNLIKELY( depth==ULONG_MAX ) ) FD_LOG_ERR(( "Didn't find depth for mcache %s", topo->links[ link_id ].name ));
    cum_frame_cnt += depth + 1UL;
  }

  /* Create a dcache object */

  ulong umem_obj_id = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "net.%lu.umem", mlx5_tile->kind_id );
  FD_TEST( umem_obj_id!=ULONG_MAX );

  FD_TEST( mlx5_tile->net.umem_dcache_obj_id > 0 );
  fd_pod_insertf_ulong( topo->props, cum_frame_cnt, "obj.%lu.depth", umem_obj_id );
  fd_pod_insertf_ulong( topo->props, 2UL,           "obj.%lu.burst", umem_obj_id ); /* 4096 byte padding */
  fd_pod_insertf_ulong( topo->props, FD_NET_MTU,    "obj.%lu.mtu",   umem_obj_id );
}

static void
fd_topos_iavf_setup_mem( fd_topo_t *      topo,
                         fd_topo_tile_t * iavf_tile ) {
  ulong cum_frame_cnt = 0UL;

  ulong const rx_depth = iavf_tile->iavf.rx_queue_size;
  ulong const tx_depth = iavf_tile->iavf.tx_queue_size;
  cum_frame_cnt += iavf_tile->iavf.member_cnt*(rx_depth + tx_depth);

  /* Count up the depth of all RX mcaches */

  for( ulong j=0UL; j<(iavf_tile->out_cnt); j++ ) {
    ulong link_id       = iavf_tile->out_link_id[ j ];
    ulong mcache_obj_id = topo->links[ link_id ].mcache_obj_id;
    ulong depth = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "obj.%lu.depth", mcache_obj_id );
    if( FD_UNLIKELY( depth==ULONG_MAX ) ) FD_LOG_ERR(( "Didn't find depth for mcache %s", topo->links[ link_id ].name ));
    cum_frame_cnt += depth + 1UL;
  }

  /* Create a dcache object */

  ulong umem_obj_id = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "net.%lu.umem", iavf_tile->kind_id );
  FD_TEST( umem_obj_id!=ULONG_MAX );

  FD_TEST( iavf_tile->net.umem_dcache_obj_id > 0 );
  fd_pod_insertf_ulong( topo->props, cum_frame_cnt, "obj.%lu.depth", umem_obj_id );
  fd_pod_insertf_ulong( topo->props, 2UL,           "obj.%lu.burst", umem_obj_id ); /* 4096 byte padding */
  fd_pod_insertf_ulong( topo->props, FD_NET_MTU,    "obj.%lu.mtu",   umem_obj_id );
}

void
fd_topos_net_tile_finish( fd_topo_t * topo,
                          ulong       net_kind_id ) {
  char const * provider = fd_pod_query_cstr( topo->props, "net.provider", "" );
  if( 0==strcmp( provider, "xdp" ) ) {
    ulong tile_id = fd_topo_find_tile( topo, "net", net_kind_id );
    if( FD_UNLIKELY( tile_id==ULONG_MAX ) ) {
      FD_LOG_ERR(( "tile net:%lu not found", net_kind_id ));
    }
    fd_topos_xdp_setup_mem( topo, &topo->tiles[ tile_id ] );
  } else if( 0==strcmp( provider, "mlx5" ) ) {
    ulong tile_id = fd_topo_find_tile( topo, "mlx5", net_kind_id );
    if( FD_UNLIKELY( tile_id==ULONG_MAX ) ) {
      FD_LOG_ERR(( "tile mlx5:%lu not found", net_kind_id ));
    }
    fd_topos_mlx5_setup_mem( topo, &topo->tiles[ tile_id ] );
  } else if( 0==strcmp( provider, "iavf" ) ) {
    ulong tile_id = fd_topo_find_tile( topo, "iavf", net_kind_id );
    if( FD_UNLIKELY( tile_id==ULONG_MAX ) ) {
      FD_LOG_ERR(( "tile iavf:%lu not found", net_kind_id ));
    }
    fd_topos_iavf_setup_mem( topo, &topo->tiles[ tile_id ] );
  } else {
    return;
  }
}
