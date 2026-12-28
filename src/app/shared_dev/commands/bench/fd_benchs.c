/* _GNU_SOURCE for recvmmsg and sendmmsg */
#define _GNU_SOURCE

#include "../../../../disco/metrics/fd_metrics.h"
#include "../../../../disco/fd_clock_tile.h"
#include "../../../../disco/topo/fd_topo.h"
#include "../fd_slow_cli.h"

#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>

#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/* max number of buffers batched for receive */
#define IO_VEC_CNT 128

/* longest time a transaction waits for its QUIC packet to fill */
#define QUIC_COALESCE_NS (100000L)

typedef struct {
  ulong round_robin_cnt;
  ulong round_robin_id;

  ulong packet_cnt;

  ulong         conn_cnt;
  int           conn_fd[ 128UL ];
  struct pollfd poll_fd[ 128UL ];

  int              no_quic;
  uint             quic_ip;
  ushort           quic_port;
  fd_slow_cli_t    cli[1];
  int              hs_complete; /* logged handshake completion? */
  long             flush_ts;    /* seal the packet being filled at this time */
  uchar            stream_buf[ FD_SLOW_UDP_PAYLOAD_MAX ]; /* STREAM frames of the packet being filled */
  ulong            stream_buf_used;
  ulong            stream_data_sz; /* transaction bytes in stream_buf */
  ulong            dropped_cnt;
  uint             service_ratio_idx;

  long            now;  /* current time in ns */
  fd_clock_tile_t clock[1];

  /* vector receive members */
  struct mmsghdr rx_msgs[IO_VEC_CNT];
  struct mmsghdr tx_msgs[IO_VEC_CNT];
  struct iovec   rx_iovecs[IO_VEC_CNT];
  struct iovec   tx_iovecs[IO_VEC_CNT];
  uchar          rx_bufs[IO_VEC_CNT][ 2048UL + FD_SLOW_BUF_PAD ];
  uchar          tx_bufs[IO_VEC_CNT][2048];

  ulong tx_idx;

  fd_wksp_t * mem;
} fd_benchs_ctx_t;

static void
quic_tx_service( fd_benchs_ctx_t * ctx,
                 long              now );

static void
service_quic( fd_benchs_ctx_t * ctx,
              long              now ) {

  if( !ctx->no_quic ) {
    /* receive from socket, and pass to quic */
    int poll_rc = poll( ctx->poll_fd, ctx->conn_cnt, 0 );
    if( FD_UNLIKELY( poll_rc == -1 ) ) {
      if( FD_UNLIKELY( errno == EINTR ) ) return; /* will try later */
      FD_LOG_ERR(( "Error occurred during poll: %d %s", errno,
            strerror( errno ) ));
    }

    for( ulong j = 0; j < ctx->conn_cnt; ++j ) {
      int revents = ctx->poll_fd[j].revents;
      if( FD_LIKELY( revents & POLLIN ) ) {
        /* data available - receive up to IO_VEC_CNT buffers */
        struct timespec timeout = {0};
        int retval = recvmmsg( ctx->poll_fd[j].fd, ctx->rx_msgs, IO_VEC_CNT, 0, &timeout );
        if( FD_UNLIKELY( retval < 0 ) ) {
          FD_LOG_ERR(( "Error occurred on recvmmsg: %d %s", errno, strerror( errno ) ));
        }
        /* pass buffers to QUIC */
        for( ulong k = 0; k < (ulong)retval; k++ ) {
          fd_slow_cli_rx( ctx->cli, ctx->rx_bufs[k], ctx->rx_msgs[k].msg_len, now );
        }
      } else if( FD_UNLIKELY( revents & POLLERR ) ) {
        int error = 0;
        socklen_t errlen = sizeof(error);

        if( getsockopt( ctx->poll_fd[j].fd, SOL_SOCKET, SO_ERROR, (void *)&error, &errlen ) == -1 ) {
          FD_LOG_ERR(( "Unknown error on socket" ));
        } else {
          FD_LOG_ERR(( "Error on socket: %d %s", error, strerror( error ) ));
        }
      }
    }

    quic_tx_service( ctx, now );
  }
}

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return alignof( fd_benchs_ctx_t );
}

static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  (void)tile;
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof( fd_benchs_ctx_t ), sizeof( fd_benchs_ctx_t ) );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static inline void
metrics_write( fd_benchs_ctx_t * ctx ) {
  FD_MCNT_SET( BENCHS, TXN_TX,      ctx->packet_cnt );
  FD_MCNT_SET( BENCHS, TXN_DROPPED, ctx->dropped_cnt );
}

static void
quic_tx_send( fd_benchs_ctx_t * ctx ) {
  if( FD_LIKELY( ctx->tx_idx ) ) {
    int rtn = sendmmsg( ctx->conn_fd[0], ctx->tx_msgs, (uint)ctx->tx_idx, 0 );
    if( FD_UNLIKELY( rtn < 0 ) ) {
      FD_LOG_NOTICE(( "Error occurred in sendmmsg. Error: %d %s",
          errno, strerror( errno ) ));
    }
    ctx->tx_idx = 0;
  }
}

/* quic_tx_push queues the first sz bytes of tx_bufs[ tx_idx ] for
   sending. */

static void
quic_tx_push( fd_benchs_ctx_t * ctx,
              ulong             sz ) {
  ulong tx_idx = ctx->tx_idx;
  ctx->tx_iovecs[tx_idx] = (struct iovec) {
    .iov_base = ctx->tx_bufs[tx_idx],
    .iov_len  = sz
  };
  ctx->tx_msgs[tx_idx] = (struct mmsghdr) {
    .msg_hdr = {
      .msg_iov    = &ctx->tx_iovecs[tx_idx],
      .msg_iovlen = 1,
    }
  };
  ctx->tx_idx = tx_idx+1UL;
}

/* quic_tx_buf returns the buffer that the next quic_tx_push sends.  Its
   size is at least FD_SLOW_UDP_PAYLOAD_MAX. */

static uchar *
quic_tx_buf( fd_benchs_ctx_t * ctx ) {
  if( FD_UNLIKELY( ctx->tx_idx==IO_VEC_CNT ) ) quic_tx_send( ctx );
  return ctx->tx_bufs[ ctx->tx_idx ];
}

/* stream_buf_reset discards the packet being filled. */

static void
stream_buf_reset( fd_benchs_ctx_t * ctx ) {
  ctx->stream_buf_used = 0UL;
  ctx->stream_data_sz  = 0UL;
  ctx->flush_ts        = LONG_MAX;
}

/* stream_buf_append adds a fragment of the next transaction to the
   packet being filled.  Returns 1 on success, or 0 if out of space. */

static int
stream_buf_append( fd_benchs_ctx_t * ctx,
                   uchar const *     txn,
                   ulong             off,
                   ulong             sz,
                   int               fin ) {
  ulong stream_id = ctx->cli->conn->tx_next_uni_stream_id;
  ulong free_sz   = fd_ulong_sat_sub( fd_slow_cli_frame_max( ctx->cli ), ctx->stream_buf_used );
  ulong frame_sz  = fd_slow_enc_stream( ctx->stream_buf + ctx->stream_buf_used, free_sz,
                                        stream_id, off, txn + off, sz, fin, 1 );
  if( FD_UNLIKELY( !frame_sz ) ) return 0;

  ctx->stream_buf_used += frame_sz;
  ctx->stream_data_sz  += sz;
  if( ctx->flush_ts==LONG_MAX ) ctx->flush_ts = ctx->now + QUIC_COALESCE_NS;
  return 1;
}

/* stream_buf_seal encrypts the packet being filled and queues it for
   sending. */

static void
stream_buf_seal( fd_benchs_ctx_t * ctx ) {
  if( FD_UNLIKELY( !ctx->stream_buf_used ) ) return;
  ulong pkt_sz = fd_slow_cli_tx_stream( ctx->cli, ctx->stream_buf, ctx->stream_buf_used, ctx->stream_data_sz,
                                        quic_tx_buf( ctx ), FD_SLOW_UDP_PAYLOAD_MAX, ctx->now );
  if( FD_LIKELY( pkt_sz ) ) quic_tx_push( ctx, pkt_sz );
  stream_buf_reset( ctx );
}

/* quic_tx_service services QUIC timers and sends all pending handshake
   and control packets. */

static void
quic_tx_service( fd_benchs_ctx_t * ctx,
                 long              now ) {
  for(;;) {
    ulong pkt_sz = fd_slow_cli_tx_next( ctx->cli, quic_tx_buf( ctx ), FD_SLOW_UDP_PAYLOAD_MAX, now );
    if( !pkt_sz ) break;
    quic_tx_push( ctx, pkt_sz );
  }
  quic_tx_send( ctx );

  uint state = ctx->cli->conn->state;
  if( FD_UNLIKELY( state==FD_SLOW_CONN_STATE_ACTIVE && !ctx->hs_complete ) ) {
    ctx->hs_complete = 1;
    FD_LOG_NOTICE(( "client handshake complete" ));
  }
  if( FD_UNLIKELY( state==FD_SLOW_CONN_STATE_INVALID ) ) {
    ctx->hs_complete = 0;
    stream_buf_reset( ctx );
  }
}

/* quic_tx_flush seals the packet of coalesced transactions and sends
   all queued packets. */

static void
quic_tx_flush( fd_benchs_ctx_t * ctx ) {
  stream_buf_seal( ctx );
  quic_tx_send( ctx );
}

static inline int
before_frag( fd_benchs_ctx_t * ctx,
             ulong             in_idx,
             ulong             seq,
             ulong             sig ) {
  (void)in_idx;
  (void)sig;

  ctx->now = fd_clock_tile_now( ctx->clock );

  return (int)( (seq%ctx->round_robin_cnt)!=ctx->round_robin_id );
}

static inline void
during_frag( fd_benchs_ctx_t * ctx,
             ulong             in_idx FD_PARAM_UNUSED,
             ulong             seq    FD_PARAM_UNUSED,
             ulong             sig    FD_PARAM_UNUSED,
             ulong             chunk,
             ulong             sz,
             ulong             ctl    FD_PARAM_UNUSED ) {
  if( ctx->no_quic ) {

    if( FD_UNLIKELY( -1==send( ctx->conn_fd[ ctx->packet_cnt % ctx->conn_cnt ], fd_chunk_to_laddr( ctx->mem, chunk ), sz, 0 ) ) )
      FD_LOG_ERR(( "send() failed (%i-%s)", errno, fd_io_strerror( errno ) ));

    ctx->packet_cnt++;
  } else {
    /* allows to accumulate multiple transactions before creating a UDP datagram */
    /* make this configurable */
    if( FD_UNLIKELY( ctx->service_ratio_idx++ == 8 ) ) {
      ctx->service_ratio_idx = 0;
      quic_tx_send( ctx );
      service_quic( ctx, ctx->now );
    }

    fd_slow_conn_t * conn = ctx->cli->conn;
    if( FD_UNLIKELY( conn->state==FD_SLOW_CONN_STATE_INVALID ) ) {
      ctx->dropped_cnt++;

      /* try to connect, or try later if that fails */
      if( FD_LIKELY( !fd_slow_cli_connect( ctx->cli, ctx->quic_ip, ctx->quic_port, ctx->now ) ) ) {
        FD_LOG_NOTICE(( "connection created on port %hu", ctx->quic_port ));
      }
      service_quic( ctx, ctx->now );
      return;
    }

    /* drop if the peer has not granted enough stream credit */
    ulong data_sz = conn->tx_data_sent + ctx->stream_data_sz + sz;
    if( FD_UNLIKELY( conn->state!=FD_SLOW_CONN_STATE_ACTIVE ||
                     (conn->tx_next_uni_stream_id>>2)>=conn->tx_max_streams_uni ||
                     sz>conn->tx_init_max_stream_data_uni ||
                     data_sz>conn->tx_max_data ) ) {
      ctx->dropped_cnt++;
      quic_tx_flush( ctx );
      service_quic( ctx, ctx->now );
      return;
    }

    uchar const * txn = fd_chunk_to_laddr( ctx->mem, chunk );
    if( !stream_buf_append( ctx, txn, 0UL, sz, 1 ) ) {
      stream_buf_seal( ctx );

      /* split the transaction if it is too large for one packet */
      ulong frag_max = fd_slow_cli_frame_max( ctx->cli ) - FD_SLOW_CLI_STREAM_HDR_MAX;
      ulong off      = 0UL;
      while( FD_UNLIKELY( sz-off>frag_max ) ) {
        stream_buf_append( ctx, txn, off, frag_max, 0 );
        stream_buf_seal( ctx );
        off += frag_max;
      }
      stream_buf_append( ctx, txn, off, sz-off, 1 );
    }
    conn->tx_next_uni_stream_id += 4UL;
    ctx->packet_cnt++;
  }
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  /* call wallclock so glibc loads VDSO, which requires calling mmap while
     privileged */
  fd_log_wallclock();

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_benchs_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_benchs_ctx_t ), sizeof( fd_benchs_ctx_t ) );
  fd_memset( ctx, 0, sizeof(fd_benchs_ctx_t) );

  int no_quic = ctx->no_quic = tile->benchs.no_quic;
  ushort port = 12000;

  ulong quic_cnt = tile->benchs.conn_cnt; /* [layout] quic_tile_count */
  ctx->conn_cnt = quic_cnt;
  if( !no_quic ) ctx->conn_cnt = 1;
  FD_TEST( ctx->conn_cnt <=sizeof(ctx->conn_fd)/sizeof(*ctx->conn_fd) );
  ctx->quic_ip   = tile->benchs.send_to_ip_addr;
  ctx->quic_port = tile->benchs.send_to_port;
  for( ulong i=0UL; i<ctx->conn_cnt ; i++ ) {
    int conn_fd = socket( AF_INET, SOCK_DGRAM, 0 );
    if( FD_UNLIKELY( -1==conn_fd ) ) FD_LOG_ERR(( "socket() failed (%i-%s)", errno, fd_io_strerror( errno ) ));

    int recvbuff = 8<<20;

    // Set the buffer size
    if( setsockopt( conn_fd, SOL_SOCKET, SO_RCVBUF, &recvbuff, sizeof(recvbuff) ) < 0 ) {
	    FD_LOG_ERR(( "Error setting receive buffer size. Error: %d %s", errno, strerror( errno ) ));
    }

    int sendbuff = 8<<20;
    if( setsockopt( conn_fd, SOL_SOCKET, SO_SNDBUF, &sendbuff, sizeof(sendbuff) ) < 0 ) {
	    FD_LOG_ERR(( "Error setting transmit buffer size. Error: %d %s", errno, strerror( errno ) ));
    }

    ulong  quic_idx   = (tile->kind_id*ctx->conn_cnt + i)%quic_cnt;
    ushort found_port = 0;
    for( ; port<65535; port++ ) {
      if( fd_disco_netmux_sig_hash( fd_disco_netmux_sig( ctx->quic_ip, port, 0U, 0UL, 42UL ) )%quic_cnt!=quic_idx ) continue;
      struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = fd_ushort_bswap( port ),
        .sin_addr.s_addr = fd_uint_bswap( INADDR_ANY ),
      };
      if( FD_UNLIKELY( -1!=bind( conn_fd, fd_type_pun( &addr ), sizeof(addr) ) ) ) {
        found_port = port;
        break;
      }
      if( FD_UNLIKELY( EADDRINUSE!=errno ) ) FD_LOG_ERR(( "bind() failed (%i-%s)", errno, fd_io_strerror( errno ) ) );
    }
    if( FD_UNLIKELY( !found_port ) ) FD_LOG_ERR(( "bind() failed to find a src port" ));
    FD_LOG_INFO(( "src port %hu -> quic tile %lu", found_port, quic_idx ));

    struct sockaddr_in addr = {
      .sin_family = AF_INET,
      .sin_port = fd_ushort_bswap( tile->benchs.send_to_port ),
      .sin_addr.s_addr = tile->benchs.send_to_ip_addr,
    };
    if( FD_UNLIKELY( -1==connect( conn_fd, fd_type_pun( &addr ), sizeof(addr) ) ) ) FD_LOG_ERR(( "connect() failed (%i-%s)", errno, fd_io_strerror( errno ) ));

    ctx->conn_fd[ i ]      = conn_fd;
    if( !no_quic ) {
      ctx->poll_fd[i].fd     = conn_fd;
      ctx->poll_fd[i].events = POLLIN;
    }
    port++;
  }
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_benchs_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_benchs_ctx_t ), sizeof( fd_benchs_ctx_t ) );

  ctx->packet_cnt = 0UL;

  ctx->round_robin_id = tile->kind_id;
  ctx->round_robin_cnt = fd_topo_tile_name_cnt( topo, "benchs" );

  ctx->mem = topo->workspaces[ topo->objs[ topo->links[ tile->in_link_id[ 0UL ] ].dcache_obj_id ].wksp_id ].wksp;

  if( !ctx->no_quic ) {
    if( FD_UNLIKELY( !fd_slow_cli_init( ctx->cli, "solana-tpu" ) ) ) {
      FD_LOG_ERR(( "fd_slow_cli_init failed" ));
    }
    ctx->tx_idx = 0UL;
    stream_buf_reset( ctx );

    for( ulong i = 0; i < IO_VEC_CNT; i++ ) {
      /* leave space for padding */
      ctx->rx_iovecs[i] = (struct iovec) {
        .iov_base = ctx->rx_bufs[i],
        .iov_len  = sizeof(ctx->rx_bufs[i]) - FD_SLOW_BUF_PAD
      };
      ctx->rx_msgs[i] = (struct mmsghdr) {
        .msg_hdr = {
          .msg_iov    = &ctx->rx_iovecs[i],
          .msg_iovlen = 1
        }
      };
    }
  }

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, 1UL );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));

  fd_clock_tile_t * clock = ctx->clock;
  fd_clock_tile_init( clock );
  ctx->now = fd_clock_tile_now( clock );
}

static void
during_housekeeping( fd_benchs_ctx_t * ctx ) {
  if( !ctx->no_quic ) {
    long now = fd_clock_tile_now( ctx->clock );
    ctx->now = now;
    if( now >= ctx->flush_ts ) quic_tx_flush( ctx );
    service_quic( ctx, now );
  }
  if( FD_UNLIKELY( fd_clock_tile_recal_due( ctx->clock ) ) ) {
    fd_clock_tile_recal( ctx->clock );
  }
}

#define STEM_BURST (1UL)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_benchs_ctx_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_benchs_ctx_t)

#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_BEFORE_FRAG         before_frag
#define STEM_CALLBACK_DURING_FRAG         during_frag
#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping

#include "../../../../disco/stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_benchs = {
  .name                     = "benchs",
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
