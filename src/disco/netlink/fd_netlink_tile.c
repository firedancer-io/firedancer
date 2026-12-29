#include "fd_netlink_tile_private.h"
#include "../topo/fd_topo.h"
#include "../topo/fd_topob.h"
#include "../metrics/fd_metrics.h"
#include "../waker/fd_waker.h"
#include "../../waltz/ip/fd_fib4_netlink.h"
#include "../../waltz/mib/fd_netdev_netlink.h"
#include "../../waltz/neigh/fd_neigh4_netlink.h"
#include "../../util/pod/fd_pod_format.h"
#include "../../util/log/fd_dtrace.h"
#include "fd_netlink_tile.h"

#include <errno.h>
#include <net/if.h>
#include <netinet/in.h> /* MSG_DONTWAIT */
#include <sys/epoll.h>
#include <sys/socket.h> /* SOL_{...} */
#include <sys/random.h> /* getrandom */
#include <sys/time.h> /* struct timeval */
#include <time.h> /* CLOCK_REALTIME for seccomp filter */
#include <linux/rtnetlink.h> /* RTM_{...} */
#include <linux/if_arp.h> /* ARPHRD_ETHER */
#include <linux/if_bonding.h>

#define FD_SOCKADDR_IN_SZ sizeof(struct sockaddr_in)
#include <linux/futex.h>
#include "generated/netlink_seccomp.h"

void
fd_netlink_topo_create( fd_topo_tile_t * netlink_tile,
                        fd_topo_t *      topo,
                        ulong            netlnk_max_routes,
                        ulong            netlnk_max_peer_routes,
                        ulong            netlnk_max_neighbors,
                        char const *     bind_interface ) {
  fd_topo_obj_t * netdev_tbl_obj = fd_topob_obj( topo, "netdev_tbl",  "netbase" );
  fd_topo_obj_t * neigh4_obj     = fd_topob_obj( topo, "neigh4_hmap", "netbase" );

  fd_topob_tile_uses( topo, netlink_tile, netdev_tbl_obj, FD_SHMEM_JOIN_MODE_READ_WRITE );
  fd_topob_tile_uses( topo, netlink_tile, neigh4_obj,     FD_SHMEM_JOIN_MODE_READ_WRITE );

  /* Configure netdev table */
  FD_TEST( fd_pod_insertf_ulong( topo->props, NETDEV_MAX,      "obj.%lu.dev_max",  netdev_tbl_obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, BOND_MASTER_MAX, "obj.%lu.bond_max", netdev_tbl_obj->id ) );

  netlink_tile->netlink.route_max      = netlnk_max_routes;
  netlink_tile->netlink.route_peer_max = netlnk_max_peer_routes;

  /* Configure neighbor hashmap */
  FD_TEST( fd_pod_insertf_ulong( topo->props, netlnk_max_neighbors, "obj.%lu.ele_max", neigh4_obj->id ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, 16UL, "obj.%lu.probe_max", neigh4_obj->id ) );
  ulong neigh4_seed;
  FD_TEST( 8UL==getrandom( &neigh4_seed, sizeof(ulong), 0 ) );
  FD_TEST( fd_pod_insertf_ulong( topo->props, neigh4_seed, "obj.%lu.seed", neigh4_obj->id ) );

  netlink_tile->netlink.netdev_tbl_obj_id = netdev_tbl_obj->id;
  memcpy( netlink_tile->netlink.neigh_if, bind_interface, sizeof(netlink_tile->netlink.neigh_if) );
  netlink_tile->netlink.neigh4_obj_id     = neigh4_obj->id;
}

void
fd_netlink_topo_join( fd_topo_t *      topo,
                      fd_topo_tile_t * netlink_tile,
                      fd_topo_tile_t * join_tile ) {
  fd_topob_tile_uses( topo, join_tile, &topo->objs[ netlink_tile->netlink.netdev_tbl_obj_id ], FD_SHMEM_JOIN_MODE_READ_ONLY );
  fd_topob_tile_uses( topo, join_tile, &topo->objs[ netlink_tile->netlink.neigh4_obj_id     ], FD_SHMEM_JOIN_MODE_READ_ONLY );
}

/* Begin tile methods */

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return alignof(fd_netlink_tile_ctx_t);
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  (void)tile;
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_netlink_tile_ctx_t), sizeof(fd_netlink_tile_ctx_t) );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  fd_netlink_tile_ctx_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_TEST( ctx->magic==FD_NETLINK_TILE_CTX_MAGIC );
  uint epoll_inner_fd = (uint)FD_WAKER_INNER_FD( tile->waker_client_idx );
  uint epoll_outer_fd = (uint)FD_WAKER_OUTER_FD;

  populate_sock_filter_policy_netlink( out_cnt, out, (uint)fd_log_private_logfile_fd(), (uint)ctx->nl_monitor->fd, (uint)ctx->nl_req->fd, (uint)ctx->prober->sock_fd, epoll_inner_fd, epoll_outer_fd );
  return sock_filter_policy_netlink_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  fd_netlink_tile_ctx_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_TEST( ctx->magic==FD_NETLINK_TILE_CTX_MAGIC );

  if( FD_UNLIKELY( out_fds_cnt<7UL ) ) FD_LOG_ERR(( "out_fds_cnt too low (%lu)", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  out_fds[ out_cnt++ ] = ctx->nl_monitor->fd;
  out_fds[ out_cnt++ ] = ctx->nl_req->fd;
  out_fds[ out_cnt++ ] = ctx->prober->sock_fd;
  out_fds[ out_cnt++ ] = FD_WAKER_OUTER_FD; /* waker outer epoll fd (rearm) */
  out_fds[ out_cnt++ ] = FD_WAKER_INNER_FD( tile->waker_client_idx ); /* waker inner epoll fd */
  return out_cnt;
}

static void
bond_request( fd_netlink_tile_ctx_t * ctx ) {
  struct {
    struct nlmsghdr  nlh;
    struct ifinfomsg ifi;
  } req[ 1UL+FD_TOPO_BOND_MEMBER_MAX ] = {0};
  uint cnt = 1U+ctx->bond.member_cnt;
  ctx->nl_monitor->seq += 1U+(uint)FD_TOPO_BOND_MEMBER_MAX;
  for( uint i=0U; i<cnt; i++ ) {
    req[i].nlh = (struct nlmsghdr){ .nlmsg_len=sizeof(req[i]), .nlmsg_type=RTM_GETLINK,
                                    .nlmsg_flags=NLM_F_REQUEST, .nlmsg_seq=ctx->nl_monitor->seq+i };
    req[i].ifi.ifi_index = (int)ctx->bond.links[i].ifindex;
  }
  ulong sz = cnt*sizeof(req[0]);
  long n;
  do { n = sendto( ctx->nl_monitor->fd, req, sz, 0, NULL, 0 ); } while( n<0 && errno==EINTR );
  if( FD_UNLIKELY( n!=(long)sz ) ) FD_LOG_ERR(( "Querying bond ifindex %u failed (%i-%s)", ctx->bond.links[0].ifindex, errno, fd_io_strerror( errno ) ));
  ctx->bond.pending_reply_mask  = (1U<<cnt)-1U;
  ctx->bond.query_needed        = 0;
  ctx->bond.query_deadline_tick = fd_tickcount()+ctx->bond.query_timeout_ticks;
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  if( FD_UNLIKELY( tile->kind_id!=0 ) ) {
    FD_LOG_ERR(( "Topology contains more than one netlink tile" ));
  }

  uint const neigh_if_idx = if_nametoindex( tile->netlink.neigh_if );
  if( FD_UNLIKELY( !neigh_if_idx ) ) FD_LOG_ERR(( "if_nametoindex(%.16s) failed (%i-%s)", tile->netlink.neigh_if, errno, fd_io_strerror( errno ) ));

  fd_netlink_tile_ctx_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  fd_memset( ctx, 0, sizeof(fd_netlink_tile_ctx_t) );
  ctx->magic = FD_NETLINK_TILE_CTX_MAGIC;
  ctx->neigh4_ifidx = neigh_if_idx;

  if( FD_UNLIKELY( !fd_netlink_init( ctx->nl_monitor, 1000U ) ) ) {
    FD_LOG_ERR(( "Failed to connect to rtnetlink" ));
  }
  if( FD_UNLIKELY( !fd_netlink_init( ctx->nl_req, 9000000U ) ) ) {
    FD_LOG_ERR(( "Failed to connect to rtnetlink" ));
  }

  union {
    struct sockaddr    sa;
    struct sockaddr_nl sanl;
  } sa;
  sa.sanl = (struct sockaddr_nl) {
    .nl_family = AF_NETLINK,
    .nl_groups = RTMGRP_LINK | RTMGRP_NEIGH | RTMGRP_IPV4_ROUTE
  };
  if( FD_UNLIKELY( 0!=bind( ctx->nl_monitor->fd, &sa.sa, sizeof(struct sockaddr_nl) ) ) ) {
    FD_LOG_ERR(( "bind(sock,RT_NETLINK,RTMGRP_{LINK,NEIGH,IPV4_ROUTE}) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  float const max_probes_per_second =   3.f;
  ulong const max_probe_burst       = 128UL;
  float const probe_delay_seconds   =  15.f;
  fd_neigh4_prober_init( ctx->prober, max_probes_per_second, max_probe_burst, probe_delay_seconds );

  ctx->waker_client_idx = tile->waker_client_idx;
  FD_TEST( ctx->waker_client_idx!=ULONG_MAX );

  struct epoll_event ev = { .events = EPOLLIN, .data.fd = ctx->nl_monitor->fd };
  if( FD_UNLIKELY( -1==epoll_ctl( FD_WAKER_INNER_FD( ctx->waker_client_idx ), EPOLL_CTL_ADD, ctx->nl_monitor->fd, &ev ) ) )
    FD_LOG_ERR(( "epoll_ctl(ADD,nl_monitor) failed (%i-%s)", errno, fd_io_strerror( errno ) ));

  if( tile->netlink.bond_member_cnt ) {
    FD_TEST( tile->netlink.bond_member_cnt<=FD_TOPO_BOND_MEMBER_MAX );
    ctx->bond.member_cnt       = (uint)tile->netlink.bond_member_cnt;
    ctx->bond.links[0].ifindex = neigh_if_idx;
    for( uint i=0U; i<ctx->bond.member_cnt; i++ ) {
      char const * name = tile->netlink.bond_members[i];
      ctx->bond.links[i+1U].ifindex = if_nametoindex( name );
      if( FD_UNLIKELY( !ctx->bond.links[i+1U].ifindex ) ) FD_LOG_ERR(( "Looking up bond member %s failed (%i-%s)", name, errno, fd_io_strerror( errno ) ));
    }
    ctx->bond.query_timeout_ticks = (long)(100e6*fd_tempo_tick_per_ns( NULL ));
    socklen_t addr_sz = sizeof(sa.sanl);
    FD_TEST( !getsockname( ctx->nl_monitor->fd, &sa.sa, &addr_sz ) );
    ctx->bond.nl_port_id = sa.sanl.nl_pid;
    bond_request( ctx );
  }
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  FD_SCRATCH_ALLOC_INIT( l, fd_topo_obj_laddr( topo, tile->tile_obj_id ) );
  fd_netlink_tile_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_netlink_tile_ctx_t), sizeof(fd_netlink_tile_ctx_t) );
  FD_TEST( ctx->magic==FD_NETLINK_TILE_CTX_MAGIC );

  FD_TEST( ctx->waker_client_idx!=ULONG_MAX );
  ctx->waker_fseq = fd_fseq_join( fd_topo_obj_laddr( topo, tile->waker_fseq_obj_id ) );
  FD_TEST( ctx->waker_fseq );

  FD_TEST( tile->netlink.netdev_tbl_obj_id );
  FD_TEST( tile->netlink.neigh4_obj_id     );
  ctx->route_max      = tile->netlink.route_max;
  ctx->route_peer_max = tile->netlink.route_peer_max;

  FD_TEST( fd_netdev_tbl_join( ctx->netdev_tbl, fd_topo_obj_laddr( topo, tile->netlink.netdev_tbl_obj_id ) ) );

  ulong neigh4_obj_id = tile->netlink.neigh4_obj_id;
  ulong neigh_ele_max   = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "obj.%lu.ele_max",   neigh4_obj_id );
  ulong neigh_probe_max = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "obj.%lu.probe_max", neigh4_obj_id );
  ulong neigh_seed      = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "obj.%lu.seed",      neigh4_obj_id );
  FD_TEST( neigh_ele_max!=ULONG_MAX && neigh_probe_max!=ULONG_MAX && neigh_seed!=ULONG_MAX );
  FD_TEST( fd_neigh4_hmap_join( ctx->neigh4, fd_topo_obj_laddr( topo, neigh4_obj_id ), neigh_ele_max, neigh_probe_max, neigh_seed ) );

  FD_TEST( tile->out_cnt==1UL );
  fd_topo_link_t const * out = &topo->links[ tile->out_link_id[0] ];
  ctx->out_mem    = topo->workspaces[ topo->objs[ out->dcache_obj_id ].wksp_id ].wksp;
  ctx->out_chunk0 = fd_dcache_compact_chunk0( ctx->out_mem, out->dcache );
  ctx->out_wmark  = fd_dcache_compact_wmark( ctx->out_mem, out->dcache, out->mtu );
  ctx->out_chunk  = ctx->out_chunk0;


  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    if( FD_UNLIKELY( link->mtu!=0UL ) ) FD_LOG_ERR(( "netlink solicit links must have an MTU of zero" ));
  }

  ctx->action |= FD_NET_TILE_ACTION_LINK_UPDATE;
  ctx->action |= FD_NET_TILE_ACTION_ROUTE4_UPDATE;
  ctx->action |= FD_NET_TILE_ACTION_NEIGH_UPDATE;

  ctx->update_backoff = (long)( fd_tempo_tick_per_ns( NULL ) * 500e6 ); /* 500ms */
}

/* Begin stem methods */

static inline void
metrics_write( fd_netlink_tile_ctx_t * ctx ) {
  ctx->metrics.neigh_probe[ FD_METRICS_ENUM_NEIGHBOR_PROBE_RESULT_V_HOST_RATE_LIMITED_IDX   ] = ctx->prober->local_rate_limited_cnt;
  ctx->metrics.neigh_probe[ FD_METRICS_ENUM_NEIGHBOR_PROBE_RESULT_V_GLOBAL_RATE_LIMITED_IDX ] = ctx->prober->global_rate_limited_cnt;
  FD_MCNT_SET(       NETLNK, RX_BUFFER_OVERFLOWED,     fd_netlink_enobufs_cnt         );
  FD_MCNT_SET(       NETLNK, LINK_TABLE_SYNCED,        ctx->metrics.link_full_syncs   );
  FD_MCNT_SET(       NETLNK, ROUTE_TABLE_SYNCED,       ctx->metrics.route_full_syncs  );
  FD_MCNT_ENUM_COPY( NETLNK, UPDATE_PROCESSED,         ctx->metrics.update_cnt        );
  FD_MGAUGE_SET(     NETLNK, INTERFACE_COUNT,          ctx->netdev_tbl->hdr->dev_cnt  );
  FD_MCNT_ENUM_COPY( NETLNK, NEIGHBOR_PROBE_REQUESTED, ctx->metrics.neigh_probe       );
}

static void
iproute_publish( fd_netlink_tile_ctx_t * ctx,
                 fd_stem_context_t *     stem,
                 fd_iproute_msg_t const * msg ) {
  fd_memcpy( fd_chunk_to_laddr( ctx->out_mem, ctx->out_chunk ), msg, sizeof(*msg) );
  fd_stem_publish( stem, 0UL, 0UL, ctx->out_chunk, sizeof(*msg), 0UL, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ) );
  ctx->out_chunk = fd_dcache_compact_next( ctx->out_chunk, sizeof(*msg), ctx->out_chunk0, ctx->out_wmark );
}

/* iproute_dump_begin starts a multipart RTM_GETROUTE request.  The
   response iterator remains in ctx so subsequent calls can consume it
   one netlink message at a time. */

static int
iproute_dump_begin( fd_netlink_tile_ctx_t * ctx,
                    uint                    table_id ) {
  uint seq = ctx->nl_req->seq++;
  struct {
    struct nlmsghdr nlh;
    struct rtmsg    rtm;
    struct rtattr   rta;
    uint            table_id;
  } request = {
    .nlh = {
      .nlmsg_type  = RTM_GETROUTE,
      .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
      .nlmsg_len   = sizeof(request),
      .nlmsg_seq   = seq,
    },
    .rtm = { .rtm_family = AF_INET },
    .rta = {
      .rta_type = RTA_TABLE,
      .rta_len  = RTA_LENGTH( sizeof(uint) ),
    },
    .table_id = table_id,
  };
  long send_res = sendto( ctx->nl_req->fd, &request, sizeof(request), 0, NULL, 0 );
  if( FD_UNLIKELY( send_res<0L ) ) {
    FD_LOG_WARNING(( "netlink send(%d,RTM_GETROUTE,NLM_F_REQUEST|NLM_F_DUMP) failed (%d-%s)", ctx->nl_req->fd, errno, fd_io_strerror( errno ) ));
    return FD_FIB_NETLINK_ERR_IO;
  }
  if( FD_UNLIKELY( send_res!=(long)sizeof(request) ) ) {
    FD_LOG_WARNING(( "netlink send(%d,RTM_GETROUTE,NLM_F_REQUEST|NLM_F_DUMP) failed (short write)", ctx->nl_req->fd ));
    return FD_FIB_NETLINK_ERR_IO;
  }
  fd_netlink_iter_init( ctx->dump_iter, ctx->nl_req, ctx->dump_buf, sizeof(ctx->dump_buf) );
  ctx->dump_active  = 1;
  ctx->dump_advance = 0;
  ctx->dump_intr    = 0;
  return FD_FIB_NETLINK_SUCCESS;
}

#define FD_NETLINK_DUMP_NEXT_ROUTE    (1)
#define FD_NETLINK_DUMP_NEXT_PROGRESS (2)

/* iproute_dump_next consumes at most one netlink message. */

static int
iproute_dump_next( fd_netlink_tile_ctx_t * ctx,
                   fd_iproute_msg_t *      route ) {
  if( ctx->dump_advance ) {
    fd_netlink_iter_next( ctx->dump_iter, ctx->nl_req );
    ctx->dump_advance = 0;
  }
  if( fd_netlink_iter_done( ctx->dump_iter ) ) {
    if( ctx->dump_iter->err==0 ) {
      struct nlmsghdr const * done = fd_netlink_iter_msg( ctx->dump_iter );
      if( FD_UNLIKELY( done->nlmsg_flags & NLM_F_DUMP_INTR ) ) ctx->dump_intr = 1;
    }
    int err = FD_FIB_NETLINK_SUCCESS;
    if( FD_UNLIKELY( ctx->dump_iter->err>0 ) ) err = FD_FIB_NETLINK_ERR_IO;
    else if( FD_UNLIKELY( ctx->dump_intr ) )   err = FD_FIB_NETLINK_ERR_INTR;
    else if( FD_UNLIKELY( ctx->dump_overflow ) ) err = FD_FIB_NETLINK_ERR_SPACE;
    ctx->dump_active = 0;
    return -err;
  }

  struct nlmsghdr const * nlh = fd_netlink_iter_msg( ctx->dump_iter );
  ctx->dump_advance = 1;
  if( FD_UNLIKELY( nlh->nlmsg_flags & NLM_F_DUMP_INTR ) ) ctx->dump_intr = 1;
  if( FD_UNLIKELY( nlh->nlmsg_type==NLMSG_ERROR ) ) {
    struct nlmsgerr const * err = NLMSG_DATA( nlh );
    int nl_err = -err->error;
    FD_LOG_WARNING(( "netlink RTM_GETROUTE,NLM_F_REQUEST|NLM_F_DUMP failed (%d-%s)", nl_err, fd_io_strerror( nl_err ) ));
    ctx->dump_active = 0;
    return -FD_FIB_NETLINK_ERR_IO;
  }
  if( FD_UNLIKELY( nlh->nlmsg_type!=RTM_NEWROUTE ) ) {
    FD_LOG_DEBUG(( "unexpected nlmsg_type %u", nlh->nlmsg_type ));
    return FD_NETLINK_DUMP_NEXT_PROGRESS;
  }
  if( FD_UNLIKELY( ctx->dump_overflow ) ) return FD_NETLINK_DUMP_NEXT_PROGRESS;
  if( !fd_fib4_netlink_translate( nlh, ctx->dump_table_id, route ) ) return FD_NETLINK_DUMP_NEXT_PROGRESS;

  ulong table_idx = ctx->dump_table_id==RT_TABLE_LOCAL ? 0UL : 1UL;
  if( route->prefix==32U && route->dst_addr ) {
    if( FD_UNLIKELY( ctx->dump_peer_cnt[ table_idx ]>=ctx->route_peer_max ) ) ctx->dump_overflow = 1;
    else ctx->dump_peer_cnt[ table_idx ]++;
  } else {
    /* fd_fib4 reserves one non-peer slot for its dummy throw route. */
    if( FD_UNLIKELY( ctx->dump_route_cnt[ table_idx ]+1UL>=ctx->route_max ) ) ctx->dump_overflow = 1;
    else ctx->dump_route_cnt[ table_idx ]++;
  }
  return ctx->dump_overflow ? FD_NETLINK_DUMP_NEXT_PROGRESS : FD_NETLINK_DUMP_NEXT_ROUTE;
}

/* Net tiles receive TX eligibility over iproute_out.  The TX path
   still reads the bond's MAC address and MTU from the netdev table. */

static int
netdev_dump_needed( fd_netlink_tile_ctx_t * ctx,
                    struct nlmsghdr const * nlh ) {
  if( !ctx->bond.member_cnt || nlh->nlmsg_type==RTM_DELLINK ) return 1;
  if( nlh->nlmsg_len<NLMSG_LENGTH( sizeof(struct ifinfomsg) ) ) return 1;
  struct ifinfomsg const * ifi = NLMSG_DATA( nlh );
  if( ifi->ifi_family!=AF_UNSPEC || ifi->ifi_type!=ARPHRD_ETHER ) return 1;

  fd_netdev_t const * dev = fd_netdev_tbl_query( ctx->netdev_tbl, (uint)ifi->ifi_index );
  if( !dev || dev->dev_type!=ifi->ifi_type ) return 1;

  uint bond     = ctx->bond.links[0].ifindex;
  uint master   = 0U;
  int  same_mac = 0;
  int  same_mtu = 0;
  long sz = (long)IFLA_PAYLOAD( nlh );
  for( struct rtattr const * a=IFLA_RTA( ifi ); RTA_OK( a, sz ); a=RTA_NEXT( a, sz ) ) {
    void const * data = RTA_DATA( a );
    ulong len = RTA_PAYLOAD( a );
    switch( a->rta_type ) {
    case IFLA_MASTER:
      if( len!=sizeof(uint) ) return 1;
      master = FD_LOAD( uint, data );
      break;
    case IFLA_ADDRESS:
      same_mac = len==sizeof(dev->mac_addr) && !memcmp( data, dev->mac_addr, len );
      break;
    case IFLA_MTU:
      same_mtu = len==sizeof(uint) && fd_uint_min( FD_LOAD( uint, data ), USHORT_MAX )==dev->mtu;
      break;
    case IFLA_IFNAME:
      if( len!=strlen( dev->name )+1UL || memcmp( data, dev->name, len ) ) return 1;
      break;
    }
  }
  if( sz ) return 1;
  if( dev->if_idx==bond ) return !same_mac || !same_mtu;

  /* Linux omits IFLA_MASTER when a member leaves the bond. */
  if( master ) return master!=bond;
  return (uint)dev->master_idx!=bond;
}

/* bond_sig sets a bit for each bond member eligible to transmit. */
static ulong
bond_sig( fd_netlink_tile_ctx_t const * ctx ) {
  fd_netdev_bond_link_t const * bond = &ctx->bond.links[0].state;
  if( !bond->bond_up ) return fd_netlink_bond_sig( 0U );
  ushort tx = 0U;
  for( uint i=0U; i<ctx->bond.member_cnt; i++ ) {
    ushort bit = (ushort)(1U<<i);
    if( bond->mode==BOND_MODE_ACTIVEBACKUP ) {
      if( ctx->bond.links[i+1U].ifindex==bond->active_ifindex ) return fd_netlink_bond_sig( bit );
      continue;
    }
    fd_netdev_bond_link_t const * member = &ctx->bond.links[i+1U].state;
    /* Linux bond_xmit_broadcast checks link status even for backup members.
       The other modes use bond_slave_can_tx, which also requires ACTIVE. */
    if( !member->member_up ) continue;
    if( bond->mode!=BOND_MODE_BROADCAST && !member->active ) continue;
    if( bond->mode==BOND_MODE_8023AD &&
        (!bond->has_aggregator || !member->has_aggregator || member->aggregator_id!=bond->aggregator_id) ) continue;
    tx |= bit;
  }
  return fd_netlink_bond_sig( tx );
}

static int
bond_notify( fd_netlink_tile_ctx_t * ctx,
             struct nlmsghdr const * nlh ) {
  if( nlh->nlmsg_len<NLMSG_LENGTH( sizeof(struct ifinfomsg) ) ) return -1;
  struct ifinfomsg const * ifi = NLMSG_DATA( nlh );
  if( ifi->ifi_family!=AF_UNSPEC ) return 0;

  uint slot = 0U;
  while( slot<=ctx->bond.member_cnt && ctx->bond.links[slot].ifindex!=(uint)ifi->ifi_index ) slot++;
  if( slot>ctx->bond.member_cnt ) return 0;

  uint ifindex = ctx->bond.links[slot].ifindex;
  fd_netdev_bond_link_t * bond = &ctx->bond.links[0].state;
  fd_netdev_bond_link_t * link = &ctx->bond.links[slot].state;
  fd_netdev_bond_link_t prev = *link;
  if( nlh->nlmsg_type==RTM_DELLINK ) {
    *link = (fd_netdev_bond_link_t){0};
  } else if( fd_netdev_netlink_bond_link( nlh, ifindex, ctx->bond.links[0].ifindex, link )<0 ) {
    return -1;
  }

  /* Linux may reassign an ACTIVE port during LACP negotiation without
     sending RTM_NEWLINK. Recheck its aggregator ID two seconds after link-up. */
  if( bond->mode==BOND_MODE_8023AD && link->member_up!=prev.member_up ) {
    ctx->bond.links[slot].lacp_recheck_tick = link->member_up ? fd_tickcount()+(long)(2e9*fd_tempo_tick_per_ns( NULL )) : 0L;
  }

  /* A reply still in flight could overwrite this change. */
  if( ctx->bond.pending_reply_mask ) return -1;

  if( !slot ) {
    /* When the member that owns the aggregator leaves, bond_3ad_unbind_slave
       moves the remaining ports without sending RTM_NEWLINK for them. */
    if( prev.has_aggregator && bond->has_aggregator && prev.aggregator_id!=bond->aggregator_id ) ctx->bond.query_needed = 1;
    return 1;
  }
  if( !bond->bond_up ) return 1;
  if( bond->mode==BOND_MODE_8023AD ) {
    /* Linux can enable a member in a new aggregator without notifying the bond. */
    if( link->has_aggregator && (!prev.has_aggregator || prev.aggregator_id!=link->aggregator_id) ) {
      bond->aggregator_id  = link->aggregator_id;
      bond->has_aggregator = 1;
    }
  } else if( bond->mode==BOND_MODE_ACTIVEBACKUP && (link->active || bond->active_ifindex==ifindex) ) {
    bond->active_ifindex = link->active ? ifindex : 0U;
  }
  return 1;
}

static int
bond_reply( fd_netlink_tile_ctx_t * ctx,
            struct nlmsghdr const * nlh ) {
  uint slot = nlh->nlmsg_seq-ctx->nl_monitor->seq;
  if( slot>ctx->bond.member_cnt || !(ctx->bond.pending_reply_mask & (1U<<slot)) ) return 0;

  fd_netdev_bond_link_t * link = &ctx->bond.links[slot].state;
  if( nlh->nlmsg_type==NLMSG_ERROR ) {
    if( nlh->nlmsg_len<NLMSG_LENGTH( sizeof(struct nlmsgerr) ) ) return -1;
    struct nlmsgerr const * err = NLMSG_DATA( nlh );
    if( err->error!=-ENODEV ) return -1;
    *link = (fd_netdev_bond_link_t){0};
  } else if( fd_netdev_netlink_bond_link( nlh, ctx->bond.links[slot].ifindex, ctx->bond.links[0].ifindex, link )<0 ) {
    return -1;
  }
  ctx->bond.pending_reply_mask &= ~(1U<<slot);
  return 1;
}

static void
bond_resync( fd_netlink_tile_ctx_t * ctx ) {
  ctx->bond.pending_reply_mask = 0U;
  ctx->bond.query_needed       = !!ctx->bond.member_cnt;
}

/* netlink_monitor_read processes at most one netlink message.  Returns
   2 if it published a route or bond update, 1 if it consumed a message
   without publishing, and 0 if the socket was empty. */

static int
netlink_monitor_read( fd_netlink_tile_ctx_t * ctx,
                      fd_stem_context_t *     stem ) {
  if( ctx->monitor_buf_off>=ctx->monitor_buf_sz ) {
    long msg_sz = recvfrom( ctx->nl_monitor->fd, ctx->monitor_buf, sizeof(ctx->monitor_buf), MSG_DONTWAIT, NULL, NULL );
    if( msg_sz<0L ) {
      if( errno==EINTR ) return 1;
      if( errno==EAGAIN ) {
        /* Drain queued notifications before retrying a bond query. */
        if( ctx->bond.query_needed ) bond_request( ctx );
        return 0;
      }
      if( errno!=ENOBUFS ) FD_LOG_ERR(( "recvfrom(nl_monitor) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
      fd_netlink_enobufs_cnt++;
      ctx->action |= FD_NET_TILE_ACTION_ROUTE4_UPDATE;
      bond_resync( ctx );
      return 0;
    }
    ctx->monitor_buf_sz  = msg_sz;
    ctx->monitor_buf_off = 0L;
  }

  long rem = ctx->monitor_buf_sz-ctx->monitor_buf_off;
  struct nlmsghdr * nlh = fd_type_pun( ctx->monitor_buf+ctx->monitor_buf_off );
  if( FD_UNLIKELY( !NLMSG_OK( nlh, rem ) ) ) {
    FD_LOG_WARNING(( "malformed netlink monitor message" ));
    ctx->monitor_buf_off = ctx->monitor_buf_sz;
    bond_resync( ctx );
    return 1;
  }
  ctx->monitor_buf_off += (long)NLMSG_ALIGN( nlh->nlmsg_len );
  FD_DTRACE_PROBE_4( netlink_update, nlh->nlmsg_seq, nlh->nlmsg_type, nlh->nlmsg_len, nlh->nlmsg_flags );
  switch( nlh->nlmsg_type ) {
    case NLMSG_OVERRUN:
      ctx->action |= FD_NET_TILE_ACTION_ROUTE4_UPDATE;
      bond_resync( ctx );
      break;
    case NLMSG_ERROR:
    case RTM_NEWLINK:
    case RTM_DELLINK: {
      int updated;
      if( ctx->bond.member_cnt && nlh->nlmsg_pid==ctx->bond.nl_port_id ) {
        updated = bond_reply( ctx, nlh );
      } else {
        if( nlh->nlmsg_type==NLMSG_ERROR ) break;
        if( netdev_dump_needed( ctx, nlh ) ) ctx->action |= FD_NET_TILE_ACTION_LINK_UPDATE;
        ctx->metrics.update_cnt[ FD_METRICS_ENUM_NETLINK_MESSAGE_TYPE_V_LINK_IDX ]++;
        if( !ctx->bond.member_cnt ) break;
        updated = bond_notify( ctx, nlh );
      }
      if( FD_UNLIKELY( updated<0 ) ) bond_resync( ctx );
      if( !updated || ctx->bond.pending_reply_mask || ctx->bond.query_needed ) break;
      ulong sig = bond_sig( ctx );
      if( sig==ctx->bond.last_published_sig ) break;
      fd_stem_publish( stem, 0UL, sig, 0UL, 0UL, 0UL, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ) );
      ctx->bond.last_published_sig = sig;
      return 2;
    }
    case RTM_NEWROUTE:
    case RTM_DELROUTE: {
      fd_iproute_msg_t route;
      if( fd_fib4_netlink_translate( nlh, RT_TABLE_LOCAL, &route ) ||
          fd_fib4_netlink_translate( nlh, RT_TABLE_MAIN,  &route ) ) {
        iproute_publish( ctx, stem, &route );
        ctx->metrics.update_cnt[ FD_METRICS_ENUM_NETLINK_MESSAGE_TYPE_V_IPV4_ROUTE_IDX ]++;
        return 2;
      }
      ctx->metrics.update_cnt[ FD_METRICS_ENUM_NETLINK_MESSAGE_TYPE_V_IPV4_ROUTE_IDX ]++;
      break;
    }
    case RTM_NEWNEIGH:
    case RTM_DELNEIGH: {
      fd_neigh4_netlink_ingest_message( ctx->neigh4, nlh, ctx->neigh4_ifidx );
      ctx->metrics.update_cnt[ FD_METRICS_ENUM_NETLINK_MESSAGE_TYPE_V_NEIGHBOR_IDX ]++;
      break;
    }
    default:
      FD_LOG_INFO(( "Received unexpected netlink message type %u", nlh->nlmsg_type ));
      break;
  }
  return 1;
}

static void
during_housekeeping( fd_netlink_tile_ctx_t * ctx ) {
  long now = fd_tickcount();
  if( ctx->bond.pending_reply_mask && now>=ctx->bond.query_deadline_tick ) {
    ctx->bond.query_needed = 1;
  }
  for( uint i=1U; i<=ctx->bond.member_cnt; i++ ) {
    long deadline = ctx->bond.links[i].lacp_recheck_tick;
    if( deadline && now>=deadline ) {
      ctx->bond.links[i].lacp_recheck_tick = 0L;
      ctx->bond.query_needed = 1;
    }
  }
  if( !ctx->dump_table_id && (ctx->action & FD_NET_TILE_ACTION_LINK_UPDATE) ) {
    if( now < ctx->link_update_ts ) return;
    ctx->action &= ~FD_NET_TILE_ACTION_LINK_UPDATE;
    fd_seqlock_write_lock( &ctx->netdev_tbl->hdr->seqlock );
    fd_netdev_netlink_load_table( ctx->netdev_tbl, ctx->nl_req );
    fd_seqlock_write_unlock( &ctx->netdev_tbl->hdr->seqlock );
    ctx->link_update_ts = now+ctx->update_backoff;
    ctx->metrics.link_full_syncs++;
  }
  if( !ctx->dump_table_id && (ctx->action & FD_NET_TILE_ACTION_NEIGH_UPDATE) ) {
    ctx->action &= ~FD_NET_TILE_ACTION_NEIGH_UPDATE;
    fd_neigh4_netlink_request_dump( ctx->nl_req, ctx->neigh4_ifidx );
    uchar buf[ 4096 ];
    fd_netlink_iter_t iter[1];
    for( fd_netlink_iter_init( iter, ctx->nl_req, buf, sizeof(buf) );
        !fd_netlink_iter_done( iter );
        fd_netlink_iter_next( iter, ctx->nl_req ) ) {
      fd_neigh4_netlink_ingest_message( ctx->neigh4, fd_netlink_iter_msg( iter ), ctx->neigh4_ifidx );
    }
  }
}

/* after_credit is called once per loop iteration when Stem has at least
   one credit available. */

static void
after_credit( fd_netlink_tile_ctx_t * ctx,
              fd_stem_context_t *     stem,
              int *                   opt_poll_in,
              int *                   charge_busy ) {

  long now = fd_tickcount();

  if( !ctx->dump_table_id && (ctx->action & FD_NET_TILE_ACTION_ROUTE4_UPDATE) && now>=ctx->route4_update_ts ) {
    ctx->action &= ~FD_NET_TILE_ACTION_ROUTE4_UPDATE;
    fd_iproute_msg_t flush = { .op=FD_IPROUTE_OP_FLUSH };
    iproute_publish( ctx, stem, &flush );
    fd_memset( ctx->dump_route_cnt, 0, sizeof(ctx->dump_route_cnt) );
    fd_memset( ctx->dump_peer_cnt,  0, sizeof(ctx->dump_peer_cnt)  );
    ctx->dump_overflow = 0;
    ctx->dump_table_id = RT_TABLE_LOCAL;
    *charge_busy = 1;
    *opt_poll_in = 0;
    return;
  }

  if( ctx->dump_table_id ) {
    if( !ctx->dump_active ) {
      int err = iproute_dump_begin( ctx, ctx->dump_table_id );
      if( FD_UNLIKELY( err ) ) {
        ctx->dump_table_id = 0U;
        ctx->action |= FD_NET_TILE_ACTION_ROUTE4_UPDATE;
        ctx->route4_update_ts = now+ctx->update_backoff;
        *charge_busy = 1;
        return;
      }
    }

    fd_iproute_msg_t route;
    int dump_res = iproute_dump_next( ctx, &route );
    if( dump_res==FD_NETLINK_DUMP_NEXT_ROUTE ) {
      iproute_publish( ctx, stem, &route );
      *charge_busy = 1;
      *opt_poll_in = 0;
      return;
    }
    if( dump_res==FD_NETLINK_DUMP_NEXT_PROGRESS ) {
      *charge_busy = 1;
      return;
    }
    if( FD_UNLIKELY( dump_res<0 ) ) {
      if( dump_res==-FD_FIB_NETLINK_ERR_SPACE ) FD_LOG_WARNING(( "routing table exceeds configured netlink route capacity" ));
      ctx->dump_table_id = 0U;
      ctx->action |= FD_NET_TILE_ACTION_ROUTE4_UPDATE;
      ctx->route4_update_ts = now+ctx->update_backoff;
      *charge_busy = 1;
      return;
    }

    if( ctx->dump_table_id==RT_TABLE_LOCAL ) {
      ctx->dump_table_id = RT_TABLE_MAIN;
    } else {
      ctx->dump_table_id = 0U;
      ctx->route4_update_ts = now+ctx->update_backoff;
      ctx->metrics.route_full_syncs++;
    }
    *charge_busy = 1;
    return;
  }

  int published = 0;
  int woke = fd_fseq_query( ctx->waker_fseq )==1UL;
  if( FD_UNLIKELY( woke || ctx->monitor_buf_off<ctx->monitor_buf_sz || ctx->bond.query_needed ) ) {
    if( woke ) fd_fseq_update( ctx->waker_fseq, 0UL );
    for(;;) {
      int read_res = netlink_monitor_read( ctx, stem );
      if( !read_res ) break;
      *charge_busy = 1;
      if( read_res==2 ) {
        published = 1;
        break;
      }
    }
    if( woke ) fd_waker_client_rearm( ctx->waker_client_idx );
    ctx->idle_cnt = -1L;
  }

  ctx->idle_cnt++;
  if( FD_UNLIKELY( !published && ctx->idle_cnt>=128L && !stem->sleep ) )
    fd_log_sleep( (long)1e6 );

  if( FD_UNLIKELY( published ) ) *opt_poll_in = 0;
}

/* after_poll_overrun is called when fd_stem.c was overrun while
   checking for new fragments: producers are hot, stay hot. */

static void
after_poll_overrun( fd_netlink_tile_ctx_t * ctx ) {
  ctx->idle_cnt = -1L;
}

/* after_frag handles a neighbor solicit request */

static void
after_frag( fd_netlink_tile_ctx_t * ctx,
            ulong                   in_idx,
            ulong                   seq,
            ulong                   sig,
            ulong                   sz,
            ulong                   tsorig,
            ulong                   tspub,
            fd_stem_context_t *     stem ) {
  (void)in_idx; (void)seq; (void)tsorig; (void)tspub; (void)stem;

  ctx->idle_cnt = -1L;
  long now = fd_tickcount();

  /* Parse request (fully contained in sig field) */

  if( FD_UNLIKELY( sz!=0UL ) ) {
    FD_LOG_WARNING(( "unexpected sz %lu", sz ));
  }
  if( FD_UNLIKELY( sig==FD_NETLINK_ROUTE4_SYNC_SIG ) ) {
    ctx->action |= FD_NET_TILE_ACTION_ROUTE4_UPDATE;
    return;
  }
  uint if_idx   = (uint)(sig>>32);
  uint ip4_addr = (uint)sig;
  if( FD_UNLIKELY( if_idx!=ctx->neigh4_ifidx ) ) {
    FD_LOG_ERR(( "received neighbor solicit request for invalid interface index %u", if_idx ));
    return;
  }

  /* Drop if the kernel is already working on the request */
  if( fd_neigh4_hmap_query( ctx->neigh4, &ip4_addr ) ) {
    ctx->metrics.neigh_probe[ FD_METRICS_ENUM_NEIGHBOR_PROBE_RESULT_V_IN_FLIGHT_IDX ]++;
    return;
  }

  /* Insert placeholder (take above branch next time) */

  fd_neigh4_entry_t * ele = fd_neigh4_hmap_insert( ctx->neigh4, &ip4_addr );
  if( FD_UNLIKELY( !ele ) ) {
    ctx->metrics.neigh_probe[ FD_METRICS_ENUM_NEIGHBOR_PROBE_RESULT_V_TABLE_FULL_IDX ]++;
    return;
  }
  /* Atomically write the entry, initializing MAC and probe suppression timestamp to 0 */
  fd_neigh4_entry_t to_insert = (fd_neigh4_entry_t) {
    .ip4_addr = ip4_addr,
    .state    = FD_NEIGH4_STATE_INCOMPLETE,
  };
  fd_neigh4_entry_atomic_st( ele, &to_insert );

  /* Trigger neighbor solicit via netlink */

  int probe_res = fd_neigh4_probe_rate_limited( ctx->prober, ele, ip4_addr, now );
  if( probe_res==0 ) {
    ctx->metrics.neigh_probe[ FD_METRICS_ENUM_NEIGHBOR_PROBE_RESULT_V_SENT_IDX ]++;
  } else {
    fd_neigh4_hmap_remove( ctx->neigh4, ele );
    if( probe_res>0 ) ctx->metrics.neigh_probe[ FD_METRICS_ENUM_NEIGHBOR_PROBE_RESULT_V_SEND_FAILED_IDX ]++;
  }

}

#define STEM_BURST (1UL)
#define STEM_LAZY ((ulong)13e6) /* 13ms */

#define STEM_CALLBACK_CONTEXT_TYPE  fd_netlink_tile_ctx_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_netlink_tile_ctx_t)

#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_AFTER_POLL_OVERRUN  after_poll_overrun
#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping
#define STEM_CALLBACK_AFTER_CREDIT        after_credit
#define STEM_CALLBACK_AFTER_FRAG          after_frag

#include "../stem/fd_stem.c"

/* End stem methods */

fd_topo_run_tile_t fd_tile_netlnk = {
  .name                     = "netlnk",
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run
};
