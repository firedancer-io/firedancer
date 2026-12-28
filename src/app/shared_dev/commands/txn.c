#include "../../shared/fd_config.h"
#include "../../shared/fd_action.h"

#include "../../platform/fd_sys_util.h"
#include "../../platform/fd_net_util.h"
#include "../../shared/commands/ready.h"
#include "../../../ballet/base64/fd_base64.h"
#include "../../../ballet/txn/fd_txn.h"
#include "../../../util/net/fd_ip4.h"
#include "fd_slow_cli.h"

#include <errno.h>
#include <poll.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>

FD_IMPORT_BINARY(sample_transaction, "src/app/shared_dev/commands/quic_txn.bin");

#define MAX_TXN_COUNT    (128)
#define TXN_SEND_WAIT_NS (5000000000L) /* max time to send one transaction */
#define TXN_ACK_WAIT_NS  (5000000000L) /* max time to wait for final ACKs */

struct txn_payload {
  uchar const * buf;
  ulong         buf_sz;
};

void
txn_cmd_args( int *    pargc,
              char *** pargv,
              args_t * args ) {
  args->txn.payload_base64 = fd_env_strip_cmdline_cstr( pargc, pargv, "--payload-base64-encoded", NULL, NULL );
  args->txn.count = fd_env_strip_cmdline_ulong( pargc, pargv, "--count", NULL, 1 );
  if( FD_UNLIKELY( !args->txn.count || args->txn.count > MAX_TXN_COUNT ) )
    FD_LOG_ERR(( "count must be between 1 and %d", MAX_TXN_COUNT ));

  args->txn.dst_ip = fd_env_strip_cmdline_cstr( pargc, pargv, "--dst-ip", NULL, 0 );
  args->txn.dst_port = fd_env_strip_cmdline_ushort( pargc, pargv, "--dst-port", NULL, 0 );
}

static void
txn_send_pkt( int           sock_fd,
              uchar const * pkt,
              ulong         pkt_sz ) {
  if( FD_UNLIKELY( send( sock_fd, pkt, pkt_sz, 0 ) < 0 && errno != EAGAIN ) ) {
    FD_LOG_WARNING(( "send() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
}

/* txn_service sends pending QUIC packets, then waits up to poll_ms for
   packets from the peer and processes them. */

static void
txn_service( fd_slow_cli_t * cli,
             int             sock_fd,
             int             poll_ms ) {
  long now = fd_log_wallclock();
  for(;;) {
    uchar tx_buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
    ulong tx_sz = fd_slow_cli_tx_next( cli, tx_buf, sizeof(tx_buf), now );
    if( !tx_sz ) break;
    txn_send_pkt( sock_fd, tx_buf, tx_sz );
  }

  struct pollfd pfd = { .fd = sock_fd, .events = POLLIN };
  if( FD_UNLIKELY( poll( &pfd, 1, poll_ms ) < 0 && errno != EINTR ) ) {
    FD_LOG_ERR(( "poll() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  for(;;) {
    uchar   rx_buf[ FD_SLOW_UDP_PAYLOAD_MAX + FD_SLOW_BUF_PAD ] = {0};
    ssize_t rx_sz = recv( sock_fd, rx_buf, FD_SLOW_UDP_PAYLOAD_MAX, 0 );
    if( rx_sz < 0 ) {
      /* The peer may not be listening yet */
      if( FD_LIKELY( errno == EAGAIN || errno == EINTR || errno == ECONNREFUSED ) ) break;
      FD_LOG_ERR(( "recv() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
    fd_slow_cli_rx( cli, rx_buf, (ulong)rx_sz, fd_log_wallclock() );
  }
}

/* txn_can_send returns 1 if flow and congestion control permit sending
   sz bytes of stream data, and 0 otherwise. */

static int
txn_can_send( fd_slow_cli_t const * cli,
              ulong                 sz ) {
  fd_slow_conn_t const * conn = cli->conn;
  return conn->tx_data_sent + sz <= conn->tx_max_data &&
         fd_slow_cc_can_send( &conn->cc, FD_SLOW_UDP_PAYLOAD_MAX ) &&
         fd_slow_inflight_avail( &conn->inflight, cli->inflight_pool, conn->inflight_page_cnt,
                                 FD_SLOW_CLI_INFLIGHT_PAGE_MAX, conn->tx_pktnum );
}

/* txn_send sends a transaction on a new stream, split across packets as
   needed.  Returns early if the connection dies. */

static void
txn_send( fd_slow_cli_t *            cli,
          int                        sock_fd,
          struct txn_payload const * txn ) {
  fd_slow_conn_t * conn     = cli->conn;
  long             deadline = fd_log_wallclock() + TXN_SEND_WAIT_NS;

  if( FD_UNLIKELY( txn->buf_sz > conn->tx_init_max_stream_data_uni ) ) {
    FD_LOG_ERR(( "transaction exceeds peer stream limit (%lu bytes, max %lu)",
                 txn->buf_sz, conn->tx_init_max_stream_data_uni ));
  }

  /* wait for the peer to grant the stream (MAX_STREAMS) */
  ulong stream_id = conn->tx_next_uni_stream_id;
  while( (stream_id >> 2) >= conn->tx_max_streams_uni ) {
    if( FD_UNLIKELY( fd_log_wallclock() >= deadline ) ) FD_LOG_ERR(( "timed out waiting for MAX_STREAMS" ));
    txn_service( cli, sock_fd, 1 );
    if( FD_UNLIKELY( conn->state != FD_SLOW_CONN_STATE_ACTIVE ) ) return;
  }
  conn->tx_next_uni_stream_id += 4UL;

  ulong off = 0UL;
  do {
    ulong frag_max = fd_slow_cli_frame_max( cli ) - FD_SLOW_CLI_STREAM_HDR_MAX;
    ulong frag_sz  = fd_ulong_min( txn->buf_sz - off, frag_max );
    int   fin      = off + frag_sz == txn->buf_sz;

    while( !txn_can_send( cli, frag_sz ) ) {
      if( FD_UNLIKELY( fd_log_wallclock() >= deadline ) ) {
        FD_LOG_ERR(( "timed out waiting to send transaction (%lu bytes)", txn->buf_sz ));
      }
      txn_service( cli, sock_fd, 1 );
      if( FD_UNLIKELY( conn->state != FD_SLOW_CONN_STATE_ACTIVE ) ) return;
    }

    uchar frame[ FD_SLOW_UDP_PAYLOAD_MAX ];
    ulong frame_sz = fd_slow_enc_stream( frame, sizeof(frame), stream_id, off,
                                         txn->buf + off, frag_sz, fin, 1 );

    uchar pkt[ FD_SLOW_UDP_PAYLOAD_MAX ];
    ulong pkt_sz = fd_slow_cli_tx_stream( cli, frame, frame_sz, frag_sz,
                                          pkt, sizeof(pkt), fd_log_wallclock() );
    if( FD_UNLIKELY( !pkt_sz ) ) FD_LOG_ERR(( "failed to send transaction (%lu bytes)", txn->buf_sz ));
    txn_send_pkt( sock_fd, pkt, pkt_sz );

    off += frag_sz;
  } while( off < txn->buf_sz );
}

static void
send_quic_transactions( fd_slow_cli_t *            cli,
                        int                        sock_fd,
                        ulong                      count,
                        uint                       dst_ip,
                        ushort                     dst_port,
                        struct txn_payload const * pkt ) {
  fd_slow_conn_t * conn = cli->conn;

  FD_TEST( !fd_slow_cli_connect( cli, dst_ip, dst_port, fd_log_wallclock() ) );
  while( FD_LIKELY( conn->state == FD_SLOW_CONN_STATE_HANDSHAKING ||
                    (conn->state == FD_SLOW_CONN_STATE_ACTIVE && !conn->hs_confirmed) ) ) {
    txn_service( cli, sock_fd, 1 );
  }
  if( FD_UNLIKELY( conn->state != FD_SLOW_CONN_STATE_ACTIVE ) ) {
    FD_LOG_ERR(( "unable to connect to QUIC endpoint at " FD_IP4_ADDR_FMT ":%hu, is it running? state is %u",
                 FD_IP4_ADDR_FMT_ARGS( dst_ip ), dst_port, (uint)conn->state ));
  }

  /* One stream per transaction */
  for( ulong sent=0UL; sent<count && conn->state==FD_SLOW_CONN_STATE_ACTIVE; sent++ ) {
    txn_send( cli, sock_fd, pkt + sent );
    txn_service( cli, sock_fd, 0 );
  }

  long ack_deadline = fd_log_wallclock() + TXN_ACK_WAIT_NS;
  while( FD_LIKELY( cli->stream_pkts_acked != cli->stream_pkts_sent &&
                    conn->state == FD_SLOW_CONN_STATE_ACTIVE &&
                    fd_log_wallclock() < ack_deadline ) ) {
    txn_service( cli, sock_fd, 1 );
  }
  if( FD_UNLIKELY( cli->stream_pkts_acked != cli->stream_pkts_sent ) ) {
    FD_LOG_WARNING(( "%lu of %lu packets were not acknowledged",
                     cli->stream_pkts_sent - cli->stream_pkts_acked, cli->stream_pkts_sent ));
  }

  /* close and wait for connection to complete */
  fd_slow_cli_close( cli, FD_SLOW_ERR_NO_ERROR, 0UL );
  while( conn->state != FD_SLOW_CONN_STATE_INVALID ) txn_service( cli, sock_fd, 1 );
}

/* txn_socket creates a non-blocking UDP socket connected to dst. */

static int
txn_socket( uint   dst_ip,
            ushort dst_port ) {
  int sock_fd = socket( AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0 );
  if( FD_UNLIKELY( sock_fd < 0 ) ) FD_LOG_ERR(( "socket() failed (%i-%s)", errno, fd_io_strerror( errno ) ));

  struct sockaddr_in addr = {
    .sin_family      = AF_INET,
    .sin_port        = fd_ushort_bswap( dst_port ),
    .sin_addr.s_addr = dst_ip,
  };
  if( FD_UNLIKELY( connect( sock_fd, fd_type_pun( &addr ), sizeof(addr) ) < 0 ) ) {
    FD_LOG_ERR(( "connect() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  return sock_fd;
}

void
txn_cmd_fn( args_t *   args,
            config_t * config ) {
  /* wait until validator is ready to receive txns before sending */
  args_t ready_args = {0};
  ready_cmd_fn( &ready_args, config );

  struct txn_payload pkt[ MAX_TXN_COUNT ];

  if( FD_LIKELY( !args->txn.payload_base64 ) ) {
    FD_LOG_INFO(( "Transaction payload not specified, using hardcoded sample payload" ));
    for( ulong i=0; i<args->txn.count; i++ ) {
      pkt[ i ].buf    = sample_transaction;
      pkt[ i ].buf_sz = sample_transaction_sz;
    }
  } else {
    ulong payload_b64_sz = strlen( args->txn.payload_base64 );

    static uchar buf[ 1UL << 15UL ];
    if( FD_UNLIKELY( FD_BASE64_DEC_SZ( payload_b64_sz ) > sizeof(buf) ) ) {
      FD_LOG_ERR(( "Input payload is too large (max %lu bytes)", sizeof(buf) ));
    }

    long buf_sz = fd_base64_decode( buf, args->txn.payload_base64, payload_b64_sz );
    if( FD_UNLIKELY( buf_sz<0L ) ) FD_LOG_ERR(( "bad payload input `%s`", args->txn.payload_base64 ));
    if( FD_UNLIKELY( (ulong)buf_sz > FD_TXN_MTU ) ) {
      FD_LOG_ERR(( "Transaction is too large (%ld bytes, max %lu)", buf_sz, FD_TXN_MTU ));
    }

    for( ulong i=0; i<args->txn.count; i++ ) {
      pkt[ i ].buf    = buf;
      pkt[ i ].buf_sz = (ulong)buf_sz;
    }
  }

  uint dst_ip = config->net.ip_addr;
  if( FD_UNLIKELY( args->txn.dst_ip ) )
    if( FD_UNLIKELY( !fd_cstr_to_ip4_addr( args->txn.dst_ip, &dst_ip  ) ) ) FD_LOG_ERR(( "invalid --dst-ip" ));

  ushort dst_port = config->tiles.quic.quic_transaction_listen_port;
  if( FD_UNLIKELY( args->txn.dst_port ) ) dst_port = args->txn.dst_port;

  FD_LOG_NOTICE(( "sending %lu transactions to "FD_IP4_ADDR_FMT":%hu", args->txn.count, FD_IP4_ADDR_FMT_ARGS(dst_ip), dst_port ));

  static fd_slow_cli_t cli[1];
  FD_TEST( fd_slow_cli_init( cli, "solana-tpu" ) );
  int sock_fd = txn_socket( dst_ip, dst_port );
  send_quic_transactions( cli, sock_fd, args->txn.count, dst_ip, dst_port, pkt );
  fd_slow_cli_fini( cli );
  close( sock_fd );
  fd_sys_util_exit_group( 0 );
}

action_t fd_action_txn = {
  .name = "txn",
  .args = txn_cmd_args,
  .fn   = txn_cmd_fn,
  .description = "Send a transaction to a running development validator (see the `dev` command)",
  .usage = "txn [OPTIONS]"
};
