#define _GNU_SOURCE /* dup3 */
#include "fd_sock_tile_private.h"
#include "../fd_net_tile.h"
#include "../../fd_disco_base.h"
#include "../../sleep/fd_sleep.h"
#include "../../topo/fd_topo.h"
#include "../../../util/net/fd_eth.h"
#include "../../../util/net/fd_ip4.h"
#include "../../../util/net/fd_udp.h"

#include <stdalign.h> /* alignof */
#include <errno.h>
#include <fcntl.h> /* fcntl */
#include <unistd.h> /* dup3, close */
#include <netinet/in.h> /* sockaddr_in */
#include <net/if.h> /* if_nametoindex */
#include <linux/filter.h> /* SO_ATTACH_FILTER */
#include <sys/epoll.h>
#include <sys/socket.h> /* socket */
#include "../../metrics/fd_metrics.h"

#include "generated/fd_sock_tile_seccomp.h"

/* recv/sendmmsg packet count in batch and tango burst depth
   FIXME make configurable in the future?
   FIXME keep in sync with fd_net_tile_topo.c */
#define STEM_BURST (64UL)

#define FD_SOCK_TX_IDLE_LIMIT (512U)

/* Place RX socket file descriptors in contiguous integer range. */
#define RX_SOCK_FD_MIN (128)

/* Controls max ancillary data size.
   Must be aligned by alignof(struct cmsghdr) */
#define FD_SOCK_CMSG_MAX (64UL)

/* Musl's CMSG_NXTHDR macro compares size_t against ptrdiff_t,
   triggering -Wsign-compare. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wsign-conversion"
static inline struct cmsghdr *
fd_cmsg_nxthdr( struct msghdr *   mhdr,
                struct cmsghdr * cmsg ) {
  return CMSG_NXTHDR( mhdr, cmsg );
}
#pragma GCC diagnostic pop

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  FD_SCRATCH_ALLOC_INIT( l, fd_topo_obj_laddr( topo, tile->tile_obj_id ) );
  fd_sock_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_sock_tile_t), sizeof(fd_sock_tile_t) );

  populate_sock_filter_policy_fd_sock_tile( out_cnt, out, (uint)fd_log_private_logfile_fd(), (uint)ctx->tx_sock, RX_SOCK_FD_MIN, RX_SOCK_FD_MIN+(uint)ctx->sock_cnt, (uint)ctx->epoll_fd );
  return sock_filter_policy_fd_sock_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_sock_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_sock_tile_t), sizeof(fd_sock_tile_t) );

  ulong sock_cnt = ctx->sock_cnt;
  if( FD_UNLIKELY( out_fds_cnt<sock_cnt+3UL+(tile->sleep_eventfd ? 2UL : 0UL) ) ) {
    FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));
  }

  ulong out_cnt = 0UL;

  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) ) {
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  }
  if( -1!=ctx->tx_sock ) out_fds[ out_cnt++ ] = ctx->tx_sock;
  for( ulong j=0UL; j<sock_cnt; j++ ) {
    out_fds[ out_cnt++ ] = ctx->pollfd[ j ].fd;
  }
  if( tile->sleep_eventfd ) {
    out_fds[ out_cnt++ ] = ctx->epoll_fd;
    out_fds[ out_cnt++ ] = FD_SLEEP_EVENTFD( tile->id );
  }
  return out_cnt;
}

FD_FN_CONST static inline ulong
tx_scratch_footprint( void ) {
  return STEM_BURST * fd_ulong_align_up( FD_NET_MTU, FD_CHUNK_ALIGN );
}

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return 4096UL;
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_sock_tile_t),     sizeof(fd_sock_tile_t)                );
  l = FD_LAYOUT_APPEND( l, alignof(struct iovec),       STEM_BURST*sizeof(struct iovec)       );
  l = FD_LAYOUT_APPEND( l, alignof(struct cmsghdr),     STEM_BURST*FD_SOCK_CMSG_MAX           );
  l = FD_LAYOUT_APPEND( l, alignof(struct sockaddr_in), STEM_BURST*sizeof(struct sockaddr_in) );
  l = FD_LAYOUT_APPEND( l, alignof(struct mmsghdr),     STEM_BURST*sizeof(struct mmsghdr)     );
  l = FD_LAYOUT_APPEND( l, alignof(ulong),              STEM_BURST*sizeof(ulong)              );
  if( !tile->sock.only_recv_lo ) l = FD_LAYOUT_APPEND( l, FD_CHUNK_ALIGN, tx_scratch_footprint() );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

/* create_udp_socket creates and configures a new UDP socket for the
   sock tile at the given file descriptor ID. */

static void
create_udp_socket( int    sock_fd,
                   uint   bind_addr,
                   ushort listen_port,
                   int    so_rcvbuf,
                   uint   lo_ifindex ) {

  if( fcntl( sock_fd, F_GETFD, 0 )!=-1 ) {
    FD_LOG_ERR(( "file descriptor %d already exists", sock_fd ));
  } else if( errno!=EBADF ) {
    FD_LOG_ERR(( "fcntl(F_GETFD) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  int orig_fd = socket( AF_INET, SOCK_DGRAM, IPPROTO_UDP );
  if( FD_UNLIKELY( orig_fd<0 ) ) {
    FD_LOG_ERR(( "socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  int reuseport = 1;
  if( FD_UNLIKELY( setsockopt( orig_fd, SOL_SOCKET, SO_REUSEPORT, &reuseport, sizeof(int) )<0 ) ) {
    FD_LOG_ERR(( "setsockopt(SOL_SOCKET,SO_REUSEPORT,1) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  int ip_pktinfo = 1;
  if( FD_UNLIKELY( setsockopt( orig_fd, IPPROTO_IP, IP_PKTINFO, &ip_pktinfo, sizeof(int) )<0 ) ) {
    FD_LOG_ERR(( "setsockopt(IPPROTO_IP,IP_PKTINFO,1) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  if( FD_UNLIKELY( 0!=setsockopt( orig_fd, SOL_SOCKET, SO_RCVBUF, &so_rcvbuf, sizeof(int) ) ) ) {
    FD_LOG_ERR(( "setsockopt(SOL_SOCKET,SO_RCVBUF,%i) failed (%i-%s)", so_rcvbuf, errno, fd_io_strerror( errno ) ));
  }

  struct sockaddr_in saddr = {
    .sin_family      = AF_INET,
    .sin_addr.s_addr = bind_addr,
    .sin_port        = fd_ushort_bswap( listen_port ),
  };
  if( lo_ifindex ) {
    /* SKF_AD_IFINDEX identifies the receive device, including local
       traffic addressed to a non loopback interface's IP address. */
    struct sock_filter filter[] = {
      BPF_STMT( BPF_LD|BPF_W|BPF_ABS, (uint)(SKF_AD_OFF+SKF_AD_IFINDEX) ),
      BPF_JUMP( BPF_JMP|BPF_JEQ|BPF_K, lo_ifindex, 0, 1 ),
      BPF_STMT( BPF_RET|BPF_K, UINT_MAX ),
      BPF_STMT( BPF_RET|BPF_K, 0 )
    };
    struct sock_fprog prog = { .len = 4, .filter = filter };
    if( FD_UNLIKELY( 0!=setsockopt( orig_fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog) ) ) ) {
      FD_LOG_ERR(( "setsockopt(SO_ATTACH_FILTER) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
  }
  if( FD_UNLIKELY( 0!=bind( orig_fd, fd_type_pun_const( &saddr ), sizeof(struct sockaddr_in) ) ) ) {
    FD_LOG_ERR(( "bind(0.0.0.0:%i) failed (%i-%s)", listen_port, errno, fd_io_strerror( errno ) ));
  }

  if( orig_fd==sock_fd ) {
    if( FD_UNLIKELY( fcntl( sock_fd, F_SETFD, FD_CLOEXEC ) ) ) {
      FD_LOG_ERR(( "fcntl(F_SETFD) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    return;
  }
  int dup_res = dup3( orig_fd, sock_fd, O_CLOEXEC );
  if( FD_UNLIKELY( dup_res!=sock_fd ) ) {
    FD_LOG_ERR(( "dup3 returned %i (%i-%s)", dup_res, errno, fd_io_strerror( errno ) ));
  }

  if( FD_UNLIKELY( 0!=close( orig_fd ) ) ) {
    FD_LOG_ERR(( "close(%d) failed (%i-%s)", orig_fd, errno, fd_io_strerror( errno ) ));
  }
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_sock_tile_t *     ctx        = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_sock_tile_t),     sizeof(fd_sock_tile_t)                );
  struct iovec   *     batch_iov  = FD_SCRATCH_ALLOC_APPEND( l, alignof(struct iovec),       STEM_BURST*sizeof(struct iovec)       );
  void *               batch_cmsg = FD_SCRATCH_ALLOC_APPEND( l, alignof(struct cmsghdr),     STEM_BURST*FD_SOCK_CMSG_MAX           );
  struct sockaddr_in * batch_sa   = FD_SCRATCH_ALLOC_APPEND( l, alignof(struct sockaddr_in), STEM_BURST*sizeof(struct sockaddr_in) );
  struct mmsghdr *     batch_msg  = FD_SCRATCH_ALLOC_APPEND( l, alignof(struct mmsghdr),     STEM_BURST*sizeof(struct mmsghdr)     );
  ulong *              batch_fsz  = FD_SCRATCH_ALLOC_APPEND( l, alignof(ulong),              STEM_BURST*sizeof(ulong)              );
  ulong                tx_sz      = tile->sock.only_recv_lo ? 0UL : tx_scratch_footprint();
  uchar *              tx_scratch = FD_SCRATCH_ALLOC_APPEND( l, FD_CHUNK_ALIGN,              tx_sz );
  FD_DCHECK_CRIT( scratch==ctx, "invalid layout" );

  fd_memset( ctx,       0, sizeof(fd_sock_tile_t)                );
  fd_memset( batch_iov, 0, STEM_BURST*sizeof(struct iovec)       );
  fd_memset( batch_sa,  0, STEM_BURST*sizeof(struct sockaddr_in) );
  fd_memset( batch_msg, 0, STEM_BURST*sizeof(struct mmsghdr)     );

  ctx->batch_cnt   = 0UL;
  ctx->batch_iov   = batch_iov;
  ctx->batch_cmsg  = batch_cmsg;
  ctx->batch_sa    = batch_sa;
  ctx->batch_msg   = batch_msg;
  ctx->batch_frame_sz = batch_fsz;
  ctx->tx_scratch0 = tx_scratch;
  ctx->tx_scratch1 = tx_scratch + tx_sz;
  ctx->tx_ptr      = tx_scratch;
  ctx->tx_sock = -1;
  ctx->epoll_fd = -1;
  ctx->bind_address = tile->sock.net.bind_address;
  ctx->tick_per_ns  = fd_tempo_tick_per_ns( NULL );
  if( tile->sock.only_recv_lo ) {
    ctx->lo_ifindex = if_nametoindex( "lo" );
    if( FD_UNLIKELY( !ctx->lo_ifindex ) ) {
      FD_LOG_ERR(( "if_nametoindex(lo) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
  }

  /* Create receive sockets.  Incrementally assign them to file
     descriptors starting at sock_fd_min. */

  int sock_fd_min = RX_SOCK_FD_MIN;
  fd_net_rx_proto_t protos[ FD_NET_RX_PROTO_CNT ];
  fd_net_rx_protos_list( protos, &tile->net );
  for( ulong proto_idx=0UL; proto_idx<FD_NET_RX_PROTO_CNT; proto_idx++ ) {
    if( !protos[ proto_idx ].listen_port ) continue;
    uint sock_idx = ctx->sock_cnt;
    if( sock_idx>=FD_SOCK_TILE_MAX_SOCKETS ) FD_LOG_ERR(( "too many sockets" ));
    ushort listen_port = protos[ proto_idx ].listen_port;

    char const * target_link = protos[ proto_idx ].out_link;
    ctx->link_rx_map[ sock_idx ] = 0xFF;
    for( ulong j=0UL; j<(tile->out_cnt); j++ ) {
      if( 0==strcmp( topo->links[ tile->out_link_id[ j ] ].name, target_link ) ) {
        ctx->proto_id       [ sock_idx ] = (uchar)protos[ proto_idx ].proto_id;
        ctx->link_rx_map    [ sock_idx ] = (uchar)j;
        ctx->rx_listen_ports[ sock_idx ] = (ushort)listen_port;
        break;
      }
    }
    if( ctx->link_rx_map[ sock_idx ]==0xFF ) {
      /* listen port number has no associated links,
         i.e. the repair server is disabled, then no net_rserve link. */
      continue;
    }

    int sock_fd = sock_fd_min + (int)sock_idx;
    create_udp_socket( sock_fd, tile->sock.net.bind_address, listen_port, tile->sock.so_rcvbuf, ctx->lo_ifindex );
    ctx->pollfd[ sock_idx ].fd     = sock_fd;
    ctx->pollfd[ sock_idx ].events = POLLIN;
    ctx->sock_cnt++;
  }

  if( tile->sock.only_recv_lo ) return;

  if( tile->sleep_eventfd ) {
    ctx->epoll_fd = epoll_create1( EPOLL_CLOEXEC );
    if( FD_UNLIKELY( ctx->epoll_fd<0 ) ) {
      FD_LOG_ERR(( "epoll_create1() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    struct epoll_event doorbell_ev = { .events = EPOLLIN|EPOLLET, .data.u64 = FD_SLEEP_EPOLL_DOORBELL };
    if( FD_UNLIKELY( -1==epoll_ctl( ctx->epoll_fd, EPOLL_CTL_ADD, FD_SLEEP_EVENTFD( tile->id ), &doorbell_ev ) ) ) {
      FD_LOG_ERR(( "epoll_ctl(ADD,sleep_eventfd) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    for( uint j=0U; j<ctx->sock_cnt; j++ ) {
      int fd = ctx->pollfd[ j ].fd;
      struct epoll_event rx_ev = { .events = EPOLLIN, .data.u64 = (ulong)fd };
      if( FD_UNLIKELY( -1==epoll_ctl( ctx->epoll_fd, EPOLL_CTL_ADD, fd, &rx_ev ) ) ) {
        FD_LOG_ERR(( "epoll_ctl(ADD,%d) failed (%i-%s)", fd, errno, fd_io_strerror( errno ) ));
      }
    }
  }

  /* Create transmit socket */

  int tx_sock = socket( AF_INET, SOCK_RAW|SOCK_CLOEXEC, FD_IP4_HDR_PROTOCOL_UDP );
  if( FD_UNLIKELY( tx_sock<0 ) ) {
    FD_LOG_ERR(( "socket(AF_INET,SOCK_RAW|SOCK_CLOEXEC,17) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  if( FD_UNLIKELY( 0!=setsockopt( tx_sock, SOL_SOCKET, SO_SNDBUF, &tile->sock.so_sndbuf, sizeof(int) ) ) ) {
    FD_LOG_ERR(( "setsockopt(SOL_SOCKET,SO_SNDBUF,%i) failed (%i-%s)", tile->sock.so_sndbuf, errno, fd_io_strerror( errno ) ));
  }

  uchar mcast_ttl = 64;
  if( FD_UNLIKELY( 0!=setsockopt( tx_sock, IPPROTO_IP, IP_MULTICAST_TTL, &mcast_ttl, sizeof(mcast_ttl) ) ) ) {
    FD_LOG_ERR(( "setsockopt(IPPROTO_IP,IP_MULTICAST_TTL,%u) failed (%i-%s)", (uint)mcast_ttl, errno, fd_io_strerror( errno ) ));
  }

  ctx->tx_sock      = tx_sock;
  ctx->bind_address = tile->sock.net.bind_address;
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  fd_sock_tile_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  if( FD_UNLIKELY( tile->out_cnt > MAX_NET_OUTS ) ) {
    FD_LOG_ERR(( "sock tile has %lu out links which exceeds the max (%lu)", tile->out_cnt, MAX_NET_OUTS ));
  }

  ctx->link_rx_cnt = tile->out_cnt;
  for( ulong i=0UL; i<(tile->out_cnt); i++ ) {
    if( 0!=strncmp( topo->links[ tile->out_link_id[ i ] ].name, "net_", 4 ) ) {
      FD_LOG_ERR(( "out link %lu is not a net RX link", i ));
    }
    fd_topo_link_t const * link = &topo->links[ tile->out_link_id[ i ] ];
    ctx->link_rx[ i ].base   = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
    ctx->link_rx[ i ].chunk0 = fd_dcache_compact_chunk0( ctx->link_rx[ i ].base, link->dcache );
    ctx->link_rx[ i ].wmark  = fd_dcache_compact_wmark(  ctx->link_rx[ i ].base, link->dcache, link->mtu );
    ctx->link_rx[ i ].chunk  = ctx->link_rx[ i ].chunk0;
    if( FD_UNLIKELY( link->burst < STEM_BURST ) ) {
      FD_LOG_ERR(( "link %lu dcache burst is too low (%lu<%lu)",
                   tile->out_link_id[ i ], link->burst, STEM_BURST ));
    }
  }

  ctx->shred_rx_cnt = fd_topo_net_shred_outs( topo, tile, ctx->shred_rx );

  FD_CHECK_ERR( tile->in_cnt<=MAX_NET_INS, "too many input links" );

  /* The loopback-only sock tile has no TX links and is not counted */
  ctx->tx_tile_idx = 0UL;
  ctx->tx_tile_cnt = 0UL;
  for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
    fd_topo_tile_t const * t = &topo->tiles[ i ];
    if( strcmp( t->name, "sock" ) || t->sock.only_recv_lo ) continue;
    if( t->id==tile->id ) ctx->tx_tile_idx = ctx->tx_tile_cnt;
    ctx->tx_tile_cnt++;
  }
  ctx->tx_tile_cnt = fd_ulong_max( ctx->tx_tile_cnt, 1UL );

  for( ulong i=0UL; i<(tile->in_cnt); i++ ) {
    if( !strstr( topo->links[ tile->in_link_id[ i ] ].name, "_net" ) ) {
      FD_LOG_ERR(( "in link %lu is not a net TX link", i ));
    }
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    ctx->link_tx[ i ].base   = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
    ctx->link_tx[ i ].chunk0 = fd_dcache_compact_chunk0( ctx->link_tx[ i ].base, link->dcache );
    ctx->link_tx[ i ].wmark  = fd_dcache_compact_wmark(  ctx->link_tx[ i ].base, link->dcache, link->mtu );
  }

}

/* RX PATH (socket->tango) ********************************************/

/* FIXME Pace RX polling and interleave it with TX jobs to reduce TX
         tail latency */

/* poll_rx_socket does one recvmmsg batch receive on the given socket
   index.  Returns the number of packets returned by recvmmsg. */

static ulong
poll_rx_socket( fd_sock_tile_t *    ctx,
                fd_stem_context_t * stem,
                uint                sock_idx,
                int                 sock_fd,
                ushort              proto_id ) {
  ulong  hdr_sz      = sizeof(fd_eth_hdr_t) + sizeof(fd_ip4_hdr_t) + sizeof(fd_udp_hdr_t);
  ulong  payload_max = FD_NET_MTU-hdr_sz;
  uchar  rx_link     = ctx->link_rx_map[ sock_idx ];
  ushort listen_port = ctx->rx_listen_ports[ sock_idx ];

  fd_sock_link_rx_t * link = ctx->link_rx + rx_link;
  void * const base       = link->base;
  ulong  const chunk0     = link->chunk0;
  ulong  const wmark      = link->wmark;
  ulong        chunk_next = link->chunk;
  uchar *      cmsg_next  = ctx->batch_cmsg;

  for( ulong j=0UL; j<STEM_BURST; j++ ) {
    ctx->batch_iov[ j ].iov_base = (uchar *)fd_chunk_to_laddr( base, chunk_next ) + hdr_sz;
    ctx->batch_iov[ j ].iov_len  = payload_max;
    ctx->batch_msg[ j ].msg_hdr  = (struct msghdr) {
      .msg_iov        = ctx->batch_iov+j,
      .msg_iovlen     = 1,
      .msg_name       = ctx->batch_sa+j,
      .msg_namelen    = sizeof(struct sockaddr_in),
      .msg_control    = cmsg_next,
      .msg_controllen = FD_SOCK_CMSG_MAX,
    };
    cmsg_next += FD_SOCK_CMSG_MAX;
    /* Speculatively prepare all chunk indexes for a receive.
       At function exit, chunks into which a packet was received are
       committed, all others are freed. */
    chunk_next = fd_dcache_compact_next( chunk_next, FD_NET_MTU, chunk0, wmark );
  }

  int msg_cnt = recvmmsg( sock_fd, ctx->batch_msg, STEM_BURST, MSG_DONTWAIT, NULL );
  if( FD_UNLIKELY( msg_cnt<0 ) ) {
    if( FD_UNLIKELY( errno==EINTR ) ) return 0UL;
    if( FD_LIKELY( errno==EAGAIN ) ) return 0UL;
    /* unreachable if socket is in a valid state */
    FD_LOG_ERR(( "recvmmsg failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  long ts = fd_tickcount();
  ctx->metrics.sys_recvmmsg_cnt++;

  if( FD_UNLIKELY( msg_cnt==0 ) ) return 0UL;

  /* Only frags published to a link consume its dcache space: dropped
     or steered packets leave a hole in rx_link's, so later packets are
     compacted down to link->chunk. */

  for( ulong j=0; j<(ulong)msg_cnt; j++ ) {
    uchar * payload         = ctx->batch_iov[ j ].iov_base;
    ulong   payload_sz      = ctx->batch_msg[ j ].msg_len;
    struct sockaddr_in * sa = ctx->batch_msg[ j ].msg_hdr.msg_name;
    ulong frame_sz          = payload_sz + hdr_sz;
    if( FD_UNLIKELY( ctx->batch_msg[ j ].msg_hdr.msg_flags & (MSG_TRUNC|MSG_CTRUNC) ) ) continue;
    ctx->metrics.rx_bytes_total += frame_sz;
    if( FD_UNLIKELY( sa->sin_family!=AF_INET ) ) {
      /* unreachable */
      FD_LOG_ERR(( "Received packet with unexpected sin_family %i", sa->sin_family ));
    }

    long daddr = -1;
    struct cmsghdr * cmsg = CMSG_FIRSTHDR( &ctx->batch_msg[ j ].msg_hdr );
    if( FD_LIKELY( cmsg ) ) {
      do {
        if( FD_LIKELY( (cmsg->cmsg_level==IPPROTO_IP) &
                       (cmsg->cmsg_type ==IP_PKTINFO) ) ) {
          struct in_pktinfo const * pi = (struct in_pktinfo const *)CMSG_DATA( cmsg );
          daddr = pi->ipi_addr.s_addr;
        }
        cmsg = fd_cmsg_nxthdr( &ctx->batch_msg[ j ].msg_hdr, cmsg );
      } while( FD_UNLIKELY( cmsg ) ); /* optimize for 1 cmsg */
    }
    if( FD_UNLIKELY( daddr<0L ) ) {
      /* unreachable because IP_PKTINFO was set */
      FD_LOG_ERR(( "Missing IP_PKTINFO on incoming packet" ));
    }

    fd_eth_hdr_t * eth_hdr    = (fd_eth_hdr_t *)( payload-42UL );
    fd_ip4_hdr_t * ip_hdr     = (fd_ip4_hdr_t *)( payload-28UL );
    fd_udp_hdr_t * udp_hdr    = (fd_udp_hdr_t *)( payload- 8UL );
    memset( eth_hdr->dst, 0, 6 );
    memset( eth_hdr->src, 0, 6 );
    eth_hdr->net_type = fd_ushort_bswap( FD_ETH_HDR_TYPE_IP );
    *ip_hdr = (fd_ip4_hdr_t) {
      .verihl      = FD_IP4_VERIHL( 4, 5 ),
      .net_tot_len = fd_ushort_bswap( (ushort)( payload_sz+28UL ) ),
      .ttl         = 1,
      .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
    };
    uint daddr_ = (uint)(ulong)daddr;
    memcpy( ip_hdr->saddr_c, &sa->sin_addr.s_addr, 4 );
    memcpy( ip_hdr->daddr_c, &daddr_,              4 );
    *udp_hdr = (fd_udp_hdr_t) {
      .net_sport = sa->sin_port,
      .net_dport = (ushort)fd_ushort_bswap( (ushort)listen_port ),
      .net_len   = (ushort)fd_ushort_bswap( (ushort)( payload_sz+8UL ) ),
      .check     = 0
    };

    ctx->metrics.rx_pkt_cnt++;
    ulong sig   = fd_disco_netmux_sig( sa->sin_addr.s_addr, fd_ushort_bswap( sa->sin_port ), sa->sin_addr.s_addr, proto_id, hdr_sz );
    ulong tspub = fd_frag_meta_ts_comp( ts );

    ulong out = rx_link;
    if( proto_id==DST_PROTO_SHRED || proto_id==DST_PROTO_REPAIR ) {
      out = ctx->shred_rx[ fd_net_shred_steer( payload, payload_sz, ctx->shred_rx_cnt ) ];
    }

    fd_sock_link_rx_t * dst = ctx->link_rx + out;
    uchar * dst_buf = fd_chunk_to_laddr( dst->base, dst->chunk );
    if( FD_UNLIKELY( dst_buf!=(uchar *)eth_hdr ) ) memcpy( dst_buf, eth_hdr, frame_sz );
    fd_stem_publish( stem, out, sig, dst->chunk, frame_sz, 0UL, 0UL, tspub );
    dst->chunk = fd_dcache_compact_next( dst->chunk, FD_NET_MTU, dst->chunk0, dst->wmark );
  }

  return (ulong)msg_cnt;
}

static ulong
poll_rx( fd_sock_tile_t *    ctx,
         fd_stem_context_t * stem ) {
  ulong pkt_cnt = 0UL;
  if( FD_UNLIKELY( ctx->batch_cnt ) ) {
    FD_LOG_ERR(( "Batch is not clean" ));
  }
  ctx->tx_idle_cnt = 0; /* restart TX polling */
  long wait_ns = ctx->lo_ifindex ? (long)((double)fd_long_max( stem->then-fd_tickcount(), 0L )/ctx->tick_per_ns) : 0L;
  struct timespec ts = { .tv_sec = wait_ns/1000000000L, .tv_nsec = wait_ns%1000000000L };
  if( FD_UNLIKELY( ppoll( ctx->pollfd, ctx->sock_cnt, &ts, NULL )<0 ) ) {
    if( FD_UNLIKELY( errno==EINTR ) ) return 0UL;
    FD_LOG_ERR(( "ppoll failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  for( uint j=0U; j<ctx->sock_cnt; j++ ) {
    if( ctx->pollfd[ j ].revents & (POLLIN|POLLERR) ) {
      pkt_cnt += poll_rx_socket(
        ctx,
        stem,
        j,
        ctx->pollfd[ j ].fd,
        ctx->proto_id[ j ]
      );
    }
    ctx->pollfd[ j ].revents = 0;
  }
  return pkt_cnt;
}

/* TX PATH (tango->socket) ********************************************/

static void
flush_tx_batch( fd_sock_tile_t * ctx ) {
  ulong batch_cnt = ctx->batch_cnt;
  for( int j = 0; j < (int)batch_cnt; /* incremented in loop */ ) {
    int remain   = (int)batch_cnt - j;
    int send_cnt = sendmmsg( ctx->tx_sock, ctx->batch_msg + j, (uint)remain, MSG_DONTWAIT );
    if( send_cnt>=0 ) {
      ctx->metrics.sys_sendmmsg_cnt[ FD_METRICS_ENUM_SENDMMSG_RESULT_V_SUCCESS_IDX ]++;
    }
    if( FD_UNLIKELY( send_cnt < remain ) ) {
      ctx->metrics.tx_drop_cnt++;
      if( FD_UNLIKELY( send_cnt < 0 ) ) {
        switch( errno ) {
        case EAGAIN:
        case ENOBUFS:
          ctx->metrics.sys_sendmmsg_cnt[ FD_METRICS_ENUM_SENDMMSG_RESULT_V_BUFFER_FULL_IDX ]++;
          break;
        case EPERM:
          ctx->metrics.sys_sendmmsg_cnt[ FD_METRICS_ENUM_SENDMMSG_RESULT_V_PERMISSION_IDX ]++;
          break;
        case ENETUNREACH:
        case EHOSTUNREACH:
          ctx->metrics.sys_sendmmsg_cnt[ FD_METRICS_ENUM_SENDMMSG_RESULT_V_UNREACHABLE_IDX ]++;
          break;
        case ENONET:
        case ENETDOWN:
        case EHOSTDOWN:
          ctx->metrics.sys_sendmmsg_cnt[ FD_METRICS_ENUM_SENDMMSG_RESULT_V_DOWN_IDX ]++;
          break;
        default:
          ctx->metrics.sys_sendmmsg_cnt[ FD_METRICS_ENUM_SENDMMSG_RESULT_V_OTHER_IDX ]++;
          /* log with NOTICE, since flushing has a significant negative performance impact */
          FD_LOG_NOTICE(( "sendmmsg failed (%i-%s)", errno, fd_io_strerror( errno ) ));
        }

        /* first message failed, so skip failing message and continue */
        j++;
      } else {
        /* send_cnt succeeded, so skip those and also the failing message */
        j += send_cnt + 1;

        /* add the successful count */
        ctx->metrics.tx_pkt_cnt += (ulong)send_cnt;
        for( int k=j-send_cnt-1; k<j-1; k++ ) ctx->metrics.tx_bytes_total += ctx->batch_frame_sz[ k ];
      }

      continue;
    }

    /* send_cnt == batch_cnt, so we sent everything */
    ctx->metrics.tx_pkt_cnt += (ulong)send_cnt;
    for( int k=j; k<j+send_cnt; k++ ) ctx->metrics.tx_bytes_total += ctx->batch_frame_sz[ k ];
    break;
  }

  ctx->tx_ptr = ctx->tx_scratch0;
  ctx->batch_cnt = 0;
}

/* before_frag is called when a new frag has been detected.  Every sock
   tile reads every TX link, so each sends only its share of packets. */

static inline int
before_frag( fd_sock_tile_t * ctx,
             ulong            in_idx FD_PARAM_UNUSED,
             ulong            seq    FD_PARAM_UNUSED,
             ulong            sig ) {
  ulong proto_id = fd_disco_netmux_sig_proto( sig );
  if( FD_UNLIKELY( proto_id!=DST_PROTO_OUTGOING ) ) return 1;
  if( fd_disco_netmux_sig_hash( sig )%ctx->tx_tile_cnt!=ctx->tx_tile_idx ) return 1;
  return 0; /* continue */
}

/* during_frag is called when a new frag passed early filtering.
   Speculatively copies data into a sendmmsg buffer.  (If all tiles
   respect backpressure could eliminate this copy) */

static inline void
during_frag( fd_sock_tile_t * ctx,
             ulong            in_idx,
             ulong            seq FD_PARAM_UNUSED,
             ulong            sig,
             ulong            chunk,
             ulong            sz,
             ulong            ctl FD_PARAM_UNUSED ) {
  if( FD_UNLIKELY( chunk<ctx->link_tx[ in_idx ].chunk0 || chunk>ctx->link_tx[ in_idx ].wmark || sz>FD_NET_MTU ) ) {
    FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->link_tx[ in_idx ].chunk0, ctx->link_tx[ in_idx ].wmark ));
  }

  ctx->parsed.invalid = 0;

  ulong const hdr_min = sizeof(fd_eth_hdr_t)+sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t);
  if( FD_UNLIKELY( sz<hdr_min ) ) {
    /* FIXME support ICMP messages in the future?
       Defer the error to after_frag, where we know we weren't
       overrun. */
    ctx->parsed.invalid = 1;
    return;
  }

  uchar const * frame   = fd_chunk_to_laddr_const( ctx->link_tx[ in_idx ].base, chunk );
  ulong         hdr_sz  = fd_disco_netmux_sig_hdr_sz( sig );
  uchar const * payload = frame+hdr_sz;
  if( FD_UNLIKELY( hdr_sz>sz || hdr_sz<hdr_min ) ) {
    FD_LOG_ERR(( "packet from in_idx=%lu corrupt: hdr_sz=%lu total_sz=%lu",
                 in_idx, hdr_sz, sz ));
  }
  ulong payload_sz = sz-hdr_sz;

  fd_ip4_hdr_t const * ip_hdr  = (fd_ip4_hdr_t const *)( frame  +sizeof(fd_eth_hdr_t) );
  fd_udp_hdr_t const * udp_hdr = (fd_udp_hdr_t const *)( payload-sizeof(fd_udp_hdr_t) );
  ctx->parsed.ip_version  = FD_IP4_GET_VERSION( *ip_hdr );
  ctx->parsed.ip_protocol = ip_hdr->protocol;
  if( FD_UNLIKELY( ( ctx->parsed.ip_version !=4                       ) |
                   ( ctx->parsed.ip_protocol!=FD_IP4_HDR_PROTOCOL_UDP ) ) ) {
    /* sock tile only supports IPv4 UDP for now.  Defer the error to
       after_frag, where we know we weren't overrun. */
    ctx->parsed.invalid = 1;
    return;
  }

  ulong msg_sz = sizeof(fd_udp_hdr_t) + payload_sz;

  ulong batch_idx = ctx->batch_cnt;
  FD_DCHECK_CRIT( batch_idx<STEM_BURST, "flow control error" );
  struct mmsghdr *     msg  = ctx->batch_msg + batch_idx;
  struct sockaddr_in * sa   = ctx->batch_sa  + batch_idx;
  struct iovec   *     iov  = ctx->batch_iov + batch_idx;
  struct cmsghdr *     cmsg = (void *)( (ulong)ctx->batch_cmsg + batch_idx*FD_SOCK_CMSG_MAX );
  uchar *              buf  = ctx->tx_ptr;

  *iov = (struct iovec) {
    .iov_base = buf,
    .iov_len  = msg_sz,
  };
  sa->sin_family      = AF_INET;
  sa->sin_addr.s_addr = FD_LOAD( uint, ip_hdr->daddr_c );
  sa->sin_port        = 0; /* ignored */

  cmsg->cmsg_level = IPPROTO_IP;
  cmsg->cmsg_type  = IP_PKTINFO;
  cmsg->cmsg_len   = CMSG_LEN( sizeof(struct in_pktinfo) );
  struct in_pktinfo * pi = (struct in_pktinfo *)CMSG_DATA( cmsg );
  pi->ipi_ifindex         = 0;
  pi->ipi_addr.s_addr     = 0;
  pi->ipi_spec_dst.s_addr = fd_uint_if( !!ip_hdr->saddr, ip_hdr->saddr, ctx->bind_address );

  *msg = (struct mmsghdr) {
    .msg_hdr = {
      .msg_name       = sa,
      .msg_namelen    = sizeof(struct sockaddr_in),
      .msg_iov        = iov,
      .msg_iovlen     = 1,
      .msg_control    = cmsg,
      .msg_controllen = CMSG_LEN( sizeof(struct in_pktinfo) )
    }
  };

  memcpy( buf, udp_hdr, sizeof(fd_udp_hdr_t) );
  fd_memcpy( buf+sizeof(fd_udp_hdr_t), payload, payload_sz );
  ctx->batch_frame_sz[ batch_idx ] = sz;
}

/* after_frag is called when a frag was copied into a sendmmsg buffer. */

static void
after_frag( fd_sock_tile_t *    ctx,
            ulong               in_idx,
            ulong               seq    FD_PARAM_UNUSED,
            ulong               sig    FD_PARAM_UNUSED,
            ulong               sz,
            ulong               tsorig FD_PARAM_UNUSED,
            ulong               tspub  FD_PARAM_UNUSED,
            fd_stem_context_t * stem   FD_PARAM_UNUSED ) {
  /* Commit the packet added in during_frag.  during_frag defers fatal
     errors to here (where we know we weren't overrun) by setting the
     invalid flag. */

  if( FD_UNLIKELY( ctx->parsed.invalid ) ) {
    ulong const hdr_min = sizeof(fd_eth_hdr_t)+sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t);
    if( FD_UNLIKELY( sz<hdr_min ) ) {
      /* FIXME support ICMP messages in the future? */
      FD_LOG_ERR(( "packet too small %lu (in_idx=%lu)", sz, in_idx ));
    }
    if( FD_UNLIKELY( ( ctx->parsed.ip_version !=4                       ) |
                     ( ctx->parsed.ip_protocol!=FD_IP4_HDR_PROTOCOL_UDP ) ) ) {
      FD_LOG_ERR(( "packet from in_idx=%lu: sock tile only supports IPv4 UDP for now", in_idx ));
    }
  }

  ctx->tx_idle_cnt = 0;
  ctx->batch_cnt++;
  /* Technically leaves a gap.  sz is always larger than the payload
     written to tx_ptr because Ethernet & IPv4 headers were stripped. */
  ctx->tx_ptr += fd_ulong_align_up( sz, FD_CHUNK_ALIGN );

  if( ctx->batch_cnt >= STEM_BURST ) {
    flush_tx_batch( ctx );
  }
}

/* End TX path ********************************************************/

static void
metrics_write( fd_sock_tile_t * ctx ) {
  FD_MCNT_SET( SOCK, SYSCALL_RX,              ctx->metrics.sys_recvmmsg_cnt     );
  FD_MCNT_ENUM_COPY( SOCK, SYSCALL_TX,        ctx->metrics.sys_sendmmsg_cnt     );
  FD_MCNT_SET( SOCK, PKT_RX,                  ctx->metrics.rx_pkt_cnt           );
  FD_MCNT_SET( SOCK, PKT_TX,                  ctx->metrics.tx_pkt_cnt           );
  FD_MCNT_SET( SOCK, PKT_TX_FAILED,           ctx->metrics.tx_drop_cnt          );
  FD_MCNT_SET( SOCK, PKT_TX_BYTES,            ctx->metrics.tx_bytes_total       );
  FD_MCNT_SET( SOCK, PKT_RX_BYTES,            ctx->metrics.rx_bytes_total       );
}

/* after_credit is called every stem iteration when there are enough
   flow control credits to publish a burst of fragments. */

static inline void
after_credit( fd_sock_tile_t *    ctx,
              fd_stem_context_t * stem,
              int *               poll_in FD_PARAM_UNUSED,
              int *               charge_busy ) {
  if( ctx->lo_ifindex ) {
    /* Housekeeping cannot publish progress while the tile sleeps. */
    FD_COMPILER_MFENCE();
    metrics_write( ctx );
    FD_MGAUGE_SET( TILE, HEARTBEAT_TIME, (ulong)fd_log_wallclock() );
    for( ulong i=0UL; i<ctx->link_rx_cnt; i++ ) {
      fd_mcache_seq_update( fd_mcache_seq_laddr( stem->mcaches[ i ] ), stem->seqs[ i ] );
    }
    FD_COMPILER_MFENCE();
    *charge_busy |= poll_rx( ctx, stem )!=0UL;
    return;
  }
  if( ctx->tx_idle_cnt>FD_SOCK_TX_IDLE_LIMIT ) {
    if( ctx->batch_cnt ) {
      flush_tx_batch( ctx );
    }
    ulong pkt_cnt = poll_rx( ctx, stem );
    *charge_busy = pkt_cnt!=0;
  }
  ctx->tx_idle_cnt++;
}

static inline int
prevent_park( fd_sock_tile_t * ctx ) {
  if( ctx->lo_ifindex ) return 1; /* The loopback tile already waits in ppoll. */
  if( ctx->batch_cnt ) flush_tx_batch( ctx );
  return 0;
}

static inline int
park_wait( fd_sock_tile_t * ctx,
           ulong *          word,
           long             deadline,
           double           tick_per_ns ) {
  /* One ready socket alongside the doorbell is enough.  poll_rx checks
     all sockets on the next iteration. */
  struct epoll_event evs[ 2 ];
  int ev_cnt;
  int cause = fd_sleep_park_wait_epoll( ctx->epoll_fd, word, evs, 2, &ev_cnt, deadline, tick_per_ns );
  for( int i=0; i<ev_cnt; i++ ) {
    if( evs[ i ].data.u64!=FD_SLEEP_EPOLL_DOORBELL ) ctx->tx_idle_cnt = FD_SOCK_TX_IDLE_LIMIT+1U;
  }
  return cause;
}

static ulong
rlimit_file_cnt( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  fd_sock_tile_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  return RX_SOCK_FD_MIN + ctx->sock_cnt;
}

#define STEM_CALLBACK_CONTEXT_TYPE  fd_sock_tile_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_sock_tile_t)

#define STEM_LAZY ((long)10e6) /* 10ms */

#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_AFTER_CREDIT        after_credit
#define STEM_CALLBACK_BEFORE_FRAG         before_frag
#define STEM_CALLBACK_DURING_FRAG         during_frag
#define STEM_CALLBACK_AFTER_FRAG          after_frag
#define STEM_CALLBACK_PREVENT_PARK        prevent_park
#define STEM_CALLBACK_PARK_WAIT           park_wait

#include "../../stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_sock = {
  .name                     = "sock",
  .rlimit_file_cnt_fn       = rlimit_file_cnt,
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
