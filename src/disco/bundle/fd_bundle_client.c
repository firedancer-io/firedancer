/* fd_bundle_client.c implements the shared TCP/gRPC transport helpers
   and the single-connection Jito block engine client. */

#define _GNU_SOURCE /* SOL_TCP */
#include "fd_bundle_tile_private.h"
#include "../waker/fd_waker.h"
#include "../fd_txn_m.h"
#include "../pack/fd_pack.h"
#include "../../waltz/h2/fd_h2_conn.h"
#include "../../waltz/http/fd_url.h" /* fd_url_unescape */
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/ed25519/fd_x25519.h"
#include "../../ballet/pb/fd_pb_tokenize.h"
#include "../../util/net/fd_ip4.h"

#include <fcntl.h>
#include <errno.h>
#include <unistd.h> /* close */
#include <poll.h> /* poll */
#include <sys/epoll.h>
#include <sys/socket.h> /* socket */
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>

#define FD_BUNDLE_CLIENT_REQUEST_TIMEOUT ((long)8e9) /* 8 seconds */
#define FD_BUNDLE_CONN_TIMEOUT_NS        ((long)3e9) /* TCP connect plus TLS and HTTP/2 setup */
#define BLOCK_ENGINE                     "/block_engine.BlockEngineValidator/"

__attribute__((weak)) long
fd_bundle_now( fd_bundle_tile_t const * ctx ) {
  return fd_clock_tile_now( ctx->clock );
}

/* Shared non-blocking TCP + epoll transport (fd_bundle_sock_t) *******/

void
fd_bundle_sock_backoff( fd_bundle_sock_t * sock,
                        fd_bundle_tile_t * ctx,
                        long               now ) {
  uint iter = sock->backoff_iter;
  if( now < sock->backoff_reset ) iter = 0U;
  iter++;

  /* FIXME proper backoff */
  long wait_ns = (long)2e9;
  wait_ns = (long)( fd_rng_ulong( ctx->rng ) & ( (1UL<<fd_ulong_find_msb_w_default( (ulong)wait_ns, 0 ))-1UL ) );

  sock->backoff_until = now +   wait_ns;
  sock->backoff_reset = now + 2*wait_ns;

  sock->backoff_iter = iter;
}

void
fd_bundle_sock_reset( fd_bundle_sock_t * sock,
                      fd_bundle_tile_t * ctx ) {
  if( FD_UNLIKELY( sock->fd>=0 ) ) {
    if( FD_UNLIKELY( 0!=close( sock->fd ) ) ) {
      FD_LOG_ERR(( "close(tcp_sock=%i) failed (%i-%s)", sock->fd, errno, fd_io_strerror( errno ) ));
    }
    sock->fd              = -1;
    sock->connected       = 0;
    sock->in_epoll        = 0;
    sock->epoll_out_armed = 0;
  }
  fd_bundle_sock_backoff( sock, ctx, fd_bundle_now( ctx ) );
}

void
fd_bundle_sock_epoll_out( fd_bundle_sock_t * sock,
                          fd_bundle_tile_t * ctx,
                          int                want ) {
  if( FD_UNLIKELY( !sock->in_epoll ) ) return;
  if( FD_LIKELY( want==(int)sock->epoll_out_armed ) ) return;
  struct epoll_event ev = { .events = EPOLLIN | (want ? EPOLLOUT : 0U), .data.fd = sock->fd };
  if( FD_UNLIKELY( -1==epoll_ctl( FD_WAKER_INNER_FD( ctx->waker_client_idx ), EPOLL_CTL_MOD, sock->fd, &ev ) ) )
    FD_LOG_ERR(( "epoll_ctl(MOD,tcp_sock) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  sock->epoll_out_armed = !!want;
}

int
fd_bundle_sock_resolve_ip4( char const * host,
                            uint *       out_ip4 ) {
  /* FIXME IPv6 support */
  fd_addrinfo_t hints = { .ai_family = AF_INET };
  fd_addrinfo_t * res = NULL;
  uchar scratch[ 4096 ];
  void * pscratch = scratch;
  int err = fd_getaddrinfo( host, &hints, &res, &pscratch, sizeof(scratch) );
  if( FD_UNLIKELY( err ) ) {
    FD_LOG_WARNING(( "fd_getaddrinfo `%s` failed (%d-%s)", host, err, fd_gai_strerror( err ) ));
    return 0;
  }
  *out_ip4 = ((struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr;
  return 1;
}

static int
fd_bundle_sock_do_connect( fd_bundle_sock_t const * sock,
                           uint                     ip4_addr ) {
  struct sockaddr_in addr = {
    .sin_family      = AF_INET,
    .sin_addr.s_addr = ip4_addr,
    .sin_port        = fd_ushort_bswap( sock->server_tcp_port )
  };
  int err = connect( sock->fd, fd_type_pun_const( &addr ), sizeof(struct sockaddr_in) );
  /* FD_LIKELY is used here as EINPROGRESS is expected even to local tcp ports */
  if( FD_LIKELY( err==-1 ) ) {
    return errno;
  }
  return 0;
}

static int
fd_bundle_sock_get_connect_result( fd_bundle_sock_t const * sock ) {
  int so_err = 0;
  socklen_t so_err_sz = sizeof(so_err);
  if( FD_UNLIKELY( getsockopt( sock->fd, SOL_SOCKET, SO_ERROR, &so_err, &so_err_sz )==-1 ) ) {
    return errno;
  }
  return so_err;
}

/* fd_bundle_sock_connect opens a non-blocking TCP socket to sock's
   endpoint, registers it with the tile's waker epoll fd, and initiates
   connect().  Returns 1 if the socket is connecting/connected, 0 on
   failure (having reset sock and incremented transport_fail_cnt). */

static int
fd_bundle_sock_connect( fd_bundle_sock_t * sock,
                        fd_bundle_tile_t * ctx,
                        char const *       scheme,
                        char const *       label,
                        ulong              label_len ) {
  if( FD_UNLIKELY( sock->fd>=0 ) ) fd_bundle_sock_reset( sock, ctx );

  uint ip4_addr = 0U;
  if( FD_UNLIKELY( !fd_bundle_sock_resolve_ip4( sock->server_fqdn, &ip4_addr ) ) ) {
    /* Start backoff after blocking DNS fails so slow resolution does
       not consume the retry delay. */
    fd_bundle_sock_backoff( sock, ctx, fd_bundle_now( ctx ) );
    ctx->metrics.transport_fail_cnt++;
    return 0;
  }
  sock->server_ip4_addr = ip4_addr;

  int tcp_sock = socket( AF_INET, SOCK_STREAM|SOCK_CLOEXEC, 0 );
  if( FD_UNLIKELY( tcp_sock<0 ) ) {
    FD_LOG_ERR(( "socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  sock->fd = tcp_sock;

  struct epoll_event ev = { .events = EPOLLIN|EPOLLOUT, .data.fd = tcp_sock };
  if( FD_UNLIKELY( -1==epoll_ctl( FD_WAKER_INNER_FD( ctx->waker_client_idx ), EPOLL_CTL_ADD, tcp_sock, &ev ) ) ) {
    FD_LOG_ERR(( "epoll_ctl(ADD,tcp_sock) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  sock->in_epoll        = 1;
  sock->epoll_out_armed = 1;

  if( FD_UNLIKELY( 0!=setsockopt( tcp_sock, SOL_SOCKET, SO_RCVBUF, &ctx->so_rcvbuf, sizeof(int) ) ) ) {
    FD_LOG_ERR(( "setsockopt(SOL_SOCKET,SO_RCVBUF,%i) failed (%i-%s)", ctx->so_rcvbuf, errno, fd_io_strerror( errno ) ));
  }

  int tcp_nodelay = 1;
  if( FD_UNLIKELY( 0!=setsockopt( tcp_sock, SOL_TCP, TCP_NODELAY, &tcp_nodelay, sizeof(int) ) ) ) {
    FD_LOG_ERR(( "setsockopt failed (%d-%s)", errno, fd_io_strerror( errno ) ));
  }

  if( FD_UNLIKELY( fcntl( tcp_sock, F_SETFL, O_NONBLOCK )==-1 ) ) {
    FD_LOG_ERR(( "fcntl(tcp_sock,F_SETFL,O_NONBLOCK) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }

  FD_LOG_INFO(( "Connecting to %s://" FD_IP4_ADDR_FMT ":%hu (%.*s)",
                scheme,
                FD_IP4_ADDR_FMT_ARGS( ip4_addr ), sock->server_tcp_port,
                (int)label_len, label ));

  int connect_err = fd_bundle_sock_do_connect( sock, ip4_addr );
  /* FD_LIKELY as EINPROGRESS is expected */
  if( FD_LIKELY( connect_err ) ) {
    if( FD_UNLIKELY( connect_err!=EINPROGRESS ) ) {
      FD_LOG_WARNING(( "connect(tcp_sock," FD_IP4_ADDR_FMT ":%u) failed (%i-%s)",
                      FD_IP4_ADDR_FMT_ARGS( ip4_addr ), sock->server_tcp_port,
                      connect_err, fd_io_strerror( connect_err ) ));
      fd_bundle_sock_reset( sock, ctx );
      ctx->metrics.transport_fail_cnt++;
      return 0;
    }
  }

  sock->conn_deadline = fd_bundle_now( ctx ) + FD_BUNDLE_CONN_TIMEOUT_NS;
  return 1;
}

/* fd_bundle_sock_step_connect drives non-blocking TCP connect (backoff
   check, dial, POLLOUT completion, and connect timeout) on sock without
   blocking other clients on the tile.  Returns:
     1: TCP socket is connected
     0: still backing off or connecting (tile wakes at next_deadline)
    -1: connect failed or timed out (caller should reset) */

int
fd_bundle_sock_step_connect( fd_bundle_sock_t * sock,
                             fd_bundle_tile_t * ctx,
                             char const *       scheme,
                             char const *       label,
                             ulong              label_len,
                             int *              charge_busy ) {
  if( FD_LIKELY( sock->connected ) ) return 1;

  if( FD_UNLIKELY( sock->fd>=0 && fd_bundle_now( ctx )>=sock->conn_deadline ) ) {
    FD_LOG_INFO(( "Bundle connect to " FD_IP4_ADDR_FMT ":%hu timed out (TCP connect)",
                  FD_IP4_ADDR_FMT_ARGS( sock->server_ip4_addr ), sock->server_tcp_port ));
    return -1;
  }

  if( FD_UNLIKELY( sock->fd<0 ) ) {
    if( FD_UNLIKELY( fd_bundle_sock_should_stall( sock, fd_bundle_now( ctx ) ) ) ) {
      return 0;
    }
    fd_bundle_sock_connect( sock, ctx, scheme, label, label_len );
    *charge_busy = 1;
    return 0;
  }

  struct pollfd pfds[1] = {
    { .fd = sock->fd, .events = POLLOUT }
  };
  int poll_res = fd_syscall_poll( pfds, 1, 0 );
  if( FD_UNLIKELY( poll_res<0 ) ) {
    FD_LOG_ERR(( "fd_syscall_poll(tcp_sock) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  if( poll_res==0 ) return 0;

  int connect_result = 0;
  if( pfds[0].revents & (POLLERR|POLLHUP) ) {
    connect_result = fd_bundle_sock_get_connect_result( sock );
  connect_failed:
    FD_LOG_INFO(( "Bundle TCP connect attempt failed (%i-%s)", connect_result, fd_io_strerror( connect_result ) ));
    return -1;
  }
  if( FD_UNLIKELY( !(pfds[0].revents & POLLOUT) ) ) return 0;
  connect_result = fd_bundle_sock_get_connect_result( sock );
  if( FD_UNLIKELY( connect_result!=0 ) ) goto connect_failed;

  FD_LOG_DEBUG(( "Bundle TCP socket connected" ));
  sock->connected = 1;
  fd_bundle_sock_epoll_out( sock, ctx, 0 );
  *charge_busy = 1;
  return 1;
}

/* Shared TLS + gRPC transport (fd_bundle_grpc_t) *********************/

void
fd_bundle_grpc_reset( fd_bundle_grpc_t * grpc ) {
  fd_bundle_sock_reset( &grpc->sock, grpc->ctx );
  fd_tlsrec_conn_fini( grpc->tls_conn );
  fd_memzero_explicit( grpc->tls->kex_private_key, 32UL );
  grpc->defer_reset = 0;
  fd_memset( grpc->rtt, 0, sizeof(fd_rtt_estimate_t) );
  if( grpc->grpc_client ) fd_grpc_client_reset( grpc->grpc_client );
}

static void
fd_bundle_grpc_init_conn( fd_bundle_grpc_t * grpc ) {
  fd_bundle_tile_t * ctx = grpc->ctx;
  if( grpc->is_ssl ) {
    fd_tls_t * tls = grpc->tls;
    ulong sni_len = strlen( grpc->server_sni );
    fd_memcpy( tls->server_name, grpc->server_sni, sni_len );
    tls->server_name[ sni_len ] = '\0';
    tls->server_name_len = (ushort)sni_len;
    if( FD_UNLIKELY( !fd_rng_secure( tls->kex_private_key, 32UL ) ) ) FD_LOG_CRIT(( "fd_rng_secure failed" ));
    fd_x25519_public( tls->kex_public_key, tls->kex_private_key );
    fd_tlsrec_conn_init( grpc->tls_conn, tls, 0 );
  }

  fd_grpc_client_reset( grpc->grpc_client );
  fd_keepalive_init( grpc->keepalive, ctx->rng, ctx->keepalive_interval, ctx->keepalive_interval, fd_bundle_now( ctx ) );
}

/* fd_bundle_grpc_io drives TCP connect, TLS/HTTP/2 I/O, and keepalive
   timeout checks on grpc.  Returns:
     1: transport is up and ready for session work
     0: still connecting, backing off, or keepalive timed out (deferred)
    -1: fatal error or timeout (caller should reset the client) */

int
fd_bundle_grpc_io( fd_bundle_grpc_t * grpc,
                   int *              charge_busy ) {
  fd_bundle_tile_t * ctx  = grpc->ctx;
  fd_bundle_sock_t * sock = &grpc->sock;

  if( FD_UNLIKELY( !sock->connected ) ) {
    char const * scheme = grpc->is_ssl ? "https" : "http";
    int rc = fd_bundle_sock_step_connect( sock, ctx, scheme, grpc->server_sni, grpc->server_sni_len, charge_busy );
    if( FD_LIKELY( rc<=0 ) ) return rc;
    fd_bundle_grpc_init_conn( grpc );
  }

  if( FD_UNLIKELY( !grpc->grpc_client ) ) return -1;

  if( FD_UNLIKELY( !fd_grpc_client_is_connected( grpc->grpc_client ) &&
                   fd_bundle_now( ctx )>=sock->conn_deadline ) ) {
    FD_LOG_INFO(( "Bundle connect to " FD_IP4_ADDR_FMT ":%hu timed out (TLS/HTTP/2 setup)",
                  FD_IP4_ADDR_FMT_ARGS( sock->server_ip4_addr ), sock->server_tcp_port ));
    return -1;
  }

  /* Did an HTTP/2 PING time out? */
  long check_ts = ctx->cached_ts = fd_bundle_now( ctx );
  if( FD_UNLIKELY( fd_keepalive_is_timeout( grpc->keepalive, check_ts ) ) ) {
    FD_LOG_WARNING(( "Bundle gRPC timed out (HTTP/2 PING went unanswered for %.2f seconds)",
                     (double)( check_ts - grpc->keepalive->ts_last_tx )/1e9 ));
    grpc->keepalive->inflight = 0;
    grpc->defer_reset = 1;
    *charge_busy = 1;
    return 0;
  }

  /* Drive I/O, SSL handshake, and any inflight requests */
  int io_err = grpc->is_ssl
      ? fd_grpc_client_rxtx_tls   ( grpc->grpc_client, grpc->tls_conn, sock->fd, check_ts, charge_busy )
      : fd_grpc_client_rxtx_socket( grpc->grpc_client,                 sock->fd, check_ts, charge_busy );
  if( FD_UNLIKELY( -1==io_err || grpc->defer_reset ) ) return -1;

  return 1;
}

int
fd_bundle_grpc_flush( fd_bundle_grpc_t * grpc ) {
  fd_bundle_sock_t * sock = &grpc->sock;
  if( FD_UNLIKELY( sock->connected && fd_grpc_client_tx_pending( grpc->grpc_client ) ) ) {
    int flush_err = grpc->is_ssl
        ? fd_grpc_client_tls_flush      ( grpc->grpc_client, sock->fd )
        : fd_grpc_client_tx_flush_socket( grpc->grpc_client, sock->fd );
    if( FD_UNLIKELY( -1==flush_err ) ) return -1;
  }

  /* Arm EPOLLOUT only on write demand: unsent HTTP/2 bytes, or a TLS
     handshake blocked on write (a permanently armed idle-writable
     socket would keep the epoll set ready forever). */
  if( FD_LIKELY( sock->connected && grpc->grpc_client ) ) {
    int want = fd_grpc_client_tx_pending( grpc->grpc_client );
    want |= grpc->is_ssl && fd_grpc_client_tls_tx_pending( grpc->grpc_client );
    fd_bundle_sock_epoll_out( sock, grpc->ctx, want );
  }
  return 0;
}

long
fd_bundle_grpc_ping_deadline( fd_bundle_grpc_t const * grpc ) {
  if( !grpc->keepalive->interval || grpc->keepalive->inflight || fd_grpc_client_h2_conn( grpc->grpc_client )->flags ) return LONG_MAX;
  return grpc->keepalive->ts_next_tx;
}

void
fd_bundle_grpc_send_ping( fd_bundle_grpc_t * grpc ) {
  if( FD_UNLIKELY( !grpc->grpc_client ) ) return;
  fd_h2_conn_t * h2_conn = fd_grpc_client_h2_conn( grpc->grpc_client );
  if( FD_UNLIKELY( !h2_conn || h2_conn->flags ) ) return;
  fd_h2_rbuf_t * rbuf_tx = fd_grpc_client_rbuf_tx( grpc->grpc_client );

  if( FD_LIKELY( fd_h2_tx_ping( h2_conn, rbuf_tx ) ) ) {
    long now = fd_bundle_now( grpc->ctx );
    fd_keepalive_tx( grpc->keepalive, grpc->ctx->rng, now );
    FD_LOG_DEBUG(( "Keepalive TX (deadline=+%gs)", (double)( grpc->keepalive->ts_deadline-now )/1e9 ));
  }
}

fd_grpc_h2_stream_t *
fd_bundle_grpc_start_req( fd_bundle_grpc_t * grpc,
                          ulong              id,
                          char const *       path,
                          void const *       msg,
                          ulong              msg_sz,
                          char const *       token,
                          ulong              token_sz,
                          int                is_streaming,
                          int                deadline_kind ) {
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( grpc->grpc_client ) ) ) return NULL;
  fd_grpc_h2_stream_t * request = fd_grpc_client_request_start(
      grpc->grpc_client,
      path, strlen( path ),
      id,
      msg, msg_sz,
      token, token_sz,
      is_streaming
  );
  if( FD_UNLIKELY( !request ) ) return NULL;
  fd_grpc_client_deadline_set( request, deadline_kind, fd_log_wallclock() + FD_BUNDLE_CLIENT_REQUEST_TIMEOUT );
  return request;
}

long
fd_bundle_grpc_next_deadline( fd_bundle_grpc_t const * grpc,
                              long                     now,
                              long                     session_deadline ) {
  fd_bundle_sock_t const * sock = &grpc->sock;

  /* Connecting: completion/failure arrives as an EPOLLOUT/EPOLLERR
     event, or the setup times out. */
  if( FD_UNLIKELY( sock->fd>=0 && !sock->connected ) ) return sock->conn_deadline;

  /* Disconnected: next action is the reconnect attempt. */
  if( FD_UNLIKELY( sock->fd<0 ) ) return fd_long_max( sock->backoff_until, now );

  /* Decrypted TLS bytes buffered in the gRPC client do not make the fd
     readable: drain now or they wait for the next unrelated event.
     Except while TX is blocked: then they are held because the HTTP/2
     rings are full behind the parked send, and only the EPOLLOUT armed
     for that send can make progress. */
  if( FD_UNLIKELY( grpc->is_ssl &&
                   fd_grpc_client_tls_rx_pending( grpc->grpc_client ) &&
                   !fd_grpc_client_tls_tx_pending( grpc->grpc_client ) ) ) return now;

  long deadline = fd_grpc_client_next_deadline( grpc->grpc_client );
  if( FD_LIKELY( grpc->keepalive->interval && grpc->keepalive->inflight ) )
    deadline = fd_long_min( deadline, grpc->keepalive->ts_deadline );
  if( FD_UNLIKELY( sock->backoff_until>now ) )
    deadline = fd_long_min( deadline, sock->backoff_until );
  if( FD_UNLIKELY( !fd_grpc_client_is_connected( grpc->grpc_client ) ) )
    deadline = fd_long_min( deadline, sock->conn_deadline );
  return fd_long_min( deadline, session_deadline );
}

int
fd_bundle_grpc_status( fd_bundle_grpc_t const * grpc ) {
  if( FD_UNLIKELY( ( !grpc->sock.connected ) |
                   ( !grpc->grpc_client    ) ) ) {
    return FD_BUNDLE_STATE_DISCONNECTED;
  }

  fd_h2_conn_t * h2_conn = fd_grpc_client_h2_conn( grpc->grpc_client );
  if( FD_UNLIKELY( !h2_conn ) ) {
    return FD_BUNDLE_STATE_DISCONNECTED;
  }
  if( FD_UNLIKELY( h2_conn->flags &
      ( FD_H2_CONN_FLAGS_DEAD |
        FD_H2_CONN_FLAGS_SEND_GOAWAY ) ) ) {
    return FD_BUNDLE_STATE_DISCONNECTED;
  }

  if( FD_UNLIKELY( h2_conn->flags &
      ( FD_H2_CONN_FLAGS_CLIENT_INITIAL      |
        FD_H2_CONN_FLAGS_WAIT_SETTINGS_ACK_0 |
        FD_H2_CONN_FLAGS_WAIT_SETTINGS_0     |
        FD_H2_CONN_FLAGS_SERVER_INITIAL ) ) ) {
    return FD_BUNDLE_STATE_CONNECTING;
  }

  if( FD_UNLIKELY( fd_keepalive_is_timeout( grpc->keepalive, fd_bundle_now( grpc->ctx ) ) ) ) {
    return FD_BUNDLE_STATE_DISCONNECTED;
  }

  if( FD_UNLIKELY( !fd_grpc_client_is_connected( grpc->grpc_client ) ) ) {
    return FD_BUNDLE_STATE_CONNECTING;
  }

  return FD_BUNDLE_STATE_CONNECTED;
}

void
fd_bundle_grpc_on_conn_dead( fd_bundle_grpc_t * grpc,
                             uint               h2_err,
                             int                closed_by ) {
  FD_LOG_INFO(( "Bundle gRPC connection closed %s (%u-%s)",
                closed_by ? "by peer" : "due to error",
                h2_err, fd_h2_strerror( h2_err ) ));
  grpc->defer_reset = 1;
}

void
fd_bundle_grpc_on_ping_ack( fd_bundle_grpc_t * grpc ) {
  fd_bundle_tile_t * ctx = grpc->ctx;
  long rtt_sample = fd_keepalive_rx( grpc->keepalive, fd_bundle_now( ctx ) );
  if( FD_LIKELY( rtt_sample ) ) {
    fd_rtt_sample( grpc->rtt, (float)rtt_sample, 0 );
    FD_LOG_DEBUG(( "Keepalive ACK" ));
  }
  ctx->metrics.ping_ack_cnt++;
}

/* Bundle publish helpers *********************************************/

static inline int
fd_bundle_txn_sz_valid( ulong txn_sz ) {
  return txn_sz && txn_sz<=FD_TXN_MTU;
}

static inline ulong
fd_bundle_tile_cr_avail( fd_bundle_tile_t const * ctx,
                         ulong                    cr_reserve ) {
  return fd_ulong_sat_sub( ctx->stem->cr_avail[ ctx->verify_out.idx ], cr_reserve );
}

/* Publishes a transaction to the verify tiles.  Assumes the caller
   checked that a credit is available.  bundle_txn_cnt is zero for a
   standalone packet (builder is NULL), else the transaction is part of
   the bundle being published. */

static void
fd_bundle_tile_publish_txn( fd_bundle_tile_t *          ctx,
                            fd_bundle_builder_t const * builder,
                            ulong                       slot,
                            int                         atomic,
                            int                         max_slot,
                            void const *                txn,
                            ulong                       txn_sz,  /* <=FD_TXN_MTU */
                            uint                        source_ipv4,
                            ulong                       bundle_txn_cnt ) {
  int is_bundle = bundle_txn_cnt>0UL;
  fd_txn_m_t * txnm = fd_chunk_to_laddr( ctx->verify_out.mem, ctx->verify_out.chunk );
  *txnm = (fd_txn_m_t) {
    .reference_block_height = 0UL,
    .payload_sz             = (ushort)txn_sz,
    .txn_t_sz               = 0U,
    .source_ipv4            = source_ipv4,
    .source_tpu             = FD_TXN_M_TPU_SOURCE_BUNDLE,
    .first_seen_nanos       = fd_bundle_now( ctx ),
    .block_engine = {
      .bundle_id      = is_bundle ? ctx->bundle_seq : 0UL,
      .bundle_txn_cnt = is_bundle ? bundle_txn_cnt : 1UL,
      .slot           = is_bundle ? slot : 0UL,
      .commission     = is_bundle ? builder->commission : (uchar)0,
      .atomic         = is_bundle ? (uchar)atomic : (uchar)0,
      .max_slot       = is_bundle ? (uchar)max_slot : (uchar)0,
    },
  };
  if( is_bundle ) fd_memcpy( txnm->block_engine.commission_pubkey, builder->pubkey, 32UL );
  else            fd_memset( txnm->block_engine.commission_pubkey, 0, 32UL );
  fd_memcpy( fd_txn_m_payload( txnm ), txn, txn_sz );

  ulong sz    = fd_txn_m_realized_footprint( txnm, 0, 0 );
  ulong tspub = (ulong)fd_frag_meta_ts_comp( fd_bundle_now( ctx ) );
  fd_stem_publish( ctx->stem, ctx->verify_out.idx, (ulong)is_bundle, ctx->verify_out.chunk, sz, 0UL, 0UL, tspub );
  ctx->verify_out.chunk = fd_dcache_compact_next( ctx->verify_out.chunk, sz, ctx->verify_out.chunk0, ctx->verify_out.wmark );
  ctx->metrics.txn_received_cnt++;
}

void
fd_bundle_batch_push( fd_bundle_batch_t * batch,
                      void const *        txn,
                      ulong               txn_sz,
                      uint                source_ipv4 ) {
  ulong idx = batch->txn_cnt++;
  if( FD_UNLIKELY( !fd_bundle_txn_sz_valid( txn_sz ) ) ) batch->invalid = 1;
  if( FD_UNLIKELY( idx>=FD_BUNDLE_CLIENT_MAX_TXN_PER_BUNDLE ) ) return;
  batch->txn[ idx ].data        = txn;
  batch->txn[ idx ].data_sz     = txn_sz;
  batch->txn[ idx ].source_ipv4 = source_ipv4;
}

FD_STATIC_ASSERT( !(FD_BUNDLE_RESULT_MAX & (FD_BUNDLE_RESULT_MAX-1UL)), result_ring_pow2 );
FD_STATIC_ASSERT( FD_BUNDLE_CLIENT_MAX_TXN_PER_BUNDLE<=8UL, result_mask_fits_uchar );

fd_bundle_result_t *
fd_bundle_result_alloc( fd_bundle_tile_t * ctx,
                        ulong              bundle_id,
                        ulong              txn_cnt ) {
  fd_bundle_result_t * res = &ctx->results[ bundle_id & (FD_BUNDLE_RESULT_MAX-1UL) ];
  if( FD_UNLIKELY( res->bundle_id ) ) ctx->metrics.result_dropped[ FD_METRICS_ENUM_BUNDLE_RESULT_DROP_REASON_V_RING_OVERWRITE_IDX ]++;
  *res = (fd_bundle_result_t){ .bundle_id=bundle_id, .txn_cnt=(uchar)txn_cnt };
  return res;
}

void
fd_bundle_results_reset( fd_bundle_tile_t * ctx ) {
  if( !ctx->results ) return;
  for( ulong i=0UL; i<FD_BUNDLE_RESULT_MAX; i++ ) {
    ctx->metrics.result_dropped[ FD_METRICS_ENUM_BUNDLE_RESULT_DROP_REASON_V_SESSION_RESET_IDX ] += !!ctx->results[ i ].bundle_id;
    ctx->results[ i ].bundle_id = 0UL;
  }
}

void
fd_bundle_tile_txn_executed( fd_bundle_tile_t * ctx,
                             ulong              bundle_id,
                             uint               txn_idx,
                             uint               flags,
                             uint               cus ) {
  if( !bundle_id ) return;
  fd_bundle_result_t * res = &ctx->results[ bundle_id & (FD_BUNDLE_RESULT_MAX-1UL) ];
  if( res->bundle_id!=bundle_id || txn_idx>=res->txn_cnt ) return;
  uchar bit = (uchar)(1U<<txn_idx);
  if( res->executed & bit ) return;

  res->txn_err[ txn_idx ] = -(int)(flags>>24);
  res->cus    [ txn_idx ] = cus;
  res->executed          |= bit;
  if( flags & FD_TXN_P_FLAGS_EXECUTE_SUCCESS ) res->landed |= bit;
  if( res->executed==(1U<<res->txn_cnt)-1U ) {
    if(      ctx->bam     ) fd_bam_client_report    ( ctx->bam,     res );
    else if( ctx->gravity ) fd_gravity_client_report( ctx->gravity, res );
    res->bundle_id = 0UL;
  }
}

ulong
fd_bundle_batch_publish( fd_bundle_tile_t *          ctx,
                         fd_bundle_builder_t const * builder,
                         fd_bundle_batch_t const *   batch,
                         ulong                       slot,
                         ulong                       cr_reserve ) {
  ulong n = batch->txn_cnt;
  if( FD_UNLIKELY( !n ) ) return 0UL;
  if( FD_UNLIKELY( batch->invalid || n>FD_BUNDLE_CLIENT_MAX_TXN_PER_BUNDLE ) ) {
    FD_LOG_DEBUG(( "Dropping a bundle with %lu transactions", n ));
    return 0UL;
  }
  if( FD_UNLIKELY( fd_bundle_tile_cr_avail( ctx, cr_reserve )<n ) ) {
    ctx->metrics.backpressure_drop_cnt += n;
    return 0UL;
  }
  ctx->bundle_seq = fd_ulong_max( ctx->bundle_seq+1UL, 1UL );
  for( ulong i=0UL; i<n; i++ ) {
    fd_bundle_tile_publish_txn( ctx, builder, slot, batch->atomic, batch->max_slot, batch->txn[ i ].data, batch->txn[ i ].data_sz, batch->txn[ i ].source_ipv4, n );
  }
  ctx->metrics.bundle_received_cnt++;
  return ctx->bundle_seq;
}

/* Protobuf decoders for Jito packet/bundle/fee messages **************/

struct fd_bundle_packet {
  uchar const * data;
  ulong         data_sz;
  int           has_meta;
  char          addr[ 256 ]; /* packet.Meta.addr, NUL terminated */
};

typedef struct fd_bundle_packet fd_bundle_packet_t;

static fd_bundle_packet_t *
fd_bundle_client_decode_packet( fd_pb_inbuf_t        in,
                                fd_bundle_packet_t * packet ) {
  packet->data     = NULL;
  packet->data_sz  = 0UL;
  packet->has_meta = 0;
  packet->addr[0]  = '\0';
  while( fd_pb_inbuf_sz( &in ) ) {
    fd_pb_tlv_t tlv[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( &in, tlv ) ) ) return NULL;
    switch( tlv->field_id ) {
    case 1: /* data */
      packet->data = fd_pb_tlv_bytes( &in, tlv );
      if( FD_UNLIKELY( !packet->data ) ) return NULL;
      packet->data_sz = tlv->len;
      break;
    case 2: { /* meta */
      fd_pb_inbuf_t meta[1];
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( &in, tlv, meta ) ) ) return NULL;
      packet->has_meta = 1;
      while( fd_pb_inbuf_sz( meta ) ) {
        fd_pb_tlv_t meta_tlv[1];
        if( FD_UNLIKELY( !fd_pb_tlv_read( meta, meta_tlv ) ) ) return NULL;
        if( meta_tlv->field_id==2U ) { /* addr */
          if( FD_UNLIKELY( !fd_pb_tlv_cstr( meta, meta_tlv, packet->addr, sizeof(packet->addr) ) ) ) return NULL;
        }
        if( FD_UNLIKELY( !fd_pb_tlv_skip( meta, meta_tlv ) ) ) return NULL;
      }
      break;
    }
    default:
      break;
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( &in, tlv ) ) ) return NULL;
  }
  return packet;
}

static long
fd_bundle_client_decode_header_ts( fd_pb_inbuf_t in ) {
  ulong seconds = 0UL;
  ulong nanos   = 0UL;
  while( fd_pb_inbuf_sz( &in ) ) {
    fd_pb_tlv_t tlv[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( &in, tlv ) ) ) return -1L;
    if( tlv->field_id==1U ) { /* ts */
      fd_pb_inbuf_t ts[1];
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( &in, tlv, ts ) ) ) return -1L;
      while( fd_pb_inbuf_sz( ts ) ) {
        fd_pb_tlv_t ts_tlv[1];
        if( FD_UNLIKELY( !fd_pb_tlv_read( ts, ts_tlv ) ) ) return -1L;
        switch( ts_tlv->field_id ) {
        case 1: /* seconds */
          if( FD_UNLIKELY( ts_tlv->wire_type!=FD_PB_WIRE_TYPE_VARINT ) ) return -1L;
          seconds = ts_tlv->varint;
          break;
        case 2: /* nanos */
          if( FD_UNLIKELY( ts_tlv->wire_type!=FD_PB_WIRE_TYPE_VARINT ) ) return -1L;
          nanos = (ulong)(uint)ts_tlv->varint;
          break;
        default:
          break;
        }
        if( FD_UNLIKELY( !fd_pb_tlv_skip( ts, ts_tlv ) ) ) return -1L;
      }
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( &in, tlv ) ) ) return -1L;
  }
  return (long)( seconds*(ulong)1e9 + nanos );
}

static void
fd_bundle_client_sample_rx_delay( fd_bundle_tile_t * ctx,
                                  long               ts ) {
  fd_histf_sample( ctx->metrics.msg_rx_delay, fd_ulong_sat_sub( (ulong)ctx->cached_ts, (ulong)ts ) );
}

static uint
fd_bundle_packet_ip4( fd_bundle_packet_t const * packet,
                      uint                       dflt ) {
  uint ip4;
  if( packet->has_meta && fd_cstr_to_ip4_addr( packet->addr, &ip4 ) ) return ip4;
  return dflt;
}

static int
fd_bundle_handle_bundle( fd_bundle_tile_t *          ctx,
                         fd_bundle_builder_t const * builder,
                         uint                        default_ip4,
                         fd_pb_inbuf_t               in,
                         ulong                       cr_reserve ) {
  fd_bundle_batch_t batch = { .atomic = 1 };
  long ts = 0L;

  while( fd_pb_inbuf_sz( &in ) ) {
    fd_pb_tlv_t tlv[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( &in, tlv ) ) ) return 0;
    switch( tlv->field_id ) {
    case 2: { /* header */
      fd_pb_inbuf_t header[1];
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( &in, tlv, header ) ) ) return 0;
      ts = fd_bundle_client_decode_header_ts( *header );
      if( FD_UNLIKELY( ts<0L ) ) return 0;
      break;
    }
    case 3: { /* packets */
      fd_pb_inbuf_t sub[1];
      fd_bundle_packet_t packet[1];
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( &in, tlv, sub ) ) ) return 0;
      if( FD_UNLIKELY( !fd_bundle_client_decode_packet( *sub, packet ) ) ) return 0;
      fd_bundle_batch_push( &batch, packet->data, packet->data_sz, fd_bundle_packet_ip4( packet, default_ip4 ) );
      break;
    }
    default:
      break;
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( &in, tlv ) ) ) return 0;
  }

  fd_bundle_batch_publish( ctx, builder, &batch, 0UL, cr_reserve );
  fd_bundle_client_sample_rx_delay( ctx, ts );
  return 1;
}

void
fd_bundle_handle_bundle_batch( fd_bundle_tile_t *          ctx,
                               fd_bundle_builder_t const * builder,
                               uint                        default_ip4,
                               fd_pb_inbuf_t               in,
                               ulong                       cr_reserve ) {
  if( FD_UNLIKELY( !builder->avail ) ) {
    ctx->metrics.missing_builder_info_fail_cnt++; /* unreachable */
    return;
  }

  while( fd_pb_inbuf_sz( &in ) ) {
    fd_pb_tlv_t tlv[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( &in, tlv ) ) ) goto fail;
    if( tlv->field_id==1U ) { /* bundles (BundleUuid) */
      fd_pb_inbuf_t uuid[1];
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( &in, tlv, uuid ) ) ) goto fail;
      fd_pb_inbuf_t bundle[1] = {{0}};
      while( fd_pb_inbuf_sz( uuid ) ) {
        fd_pb_tlv_t uuid_tlv[1];
        if( FD_UNLIKELY( !fd_pb_tlv_read( uuid, uuid_tlv ) ) ) goto fail;
        if( uuid_tlv->field_id==1U ) { /* bundle */
          if( FD_UNLIKELY( !fd_pb_tlv_submsg( uuid, uuid_tlv, bundle ) ) ) goto fail;
        }
        if( FD_UNLIKELY( !fd_pb_tlv_skip( uuid, uuid_tlv ) ) ) goto fail;
      }
      if( FD_UNLIKELY( !fd_bundle_handle_bundle( ctx, builder, default_ip4, *bundle, cr_reserve ) ) ) goto fail;
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( &in, tlv ) ) ) goto fail;
  }
  return;

fail:
  ctx->metrics.decode_fail_cnt++;
  FD_LOG_WARNING(( "Protobuf decode of (block_engine.SubscribeBundlesResponse) failed" ));
}

static void
fd_bundle_client_handle_packet( fd_bundle_tile_t *         ctx,
                                fd_bundle_packet_t const * packet,
                                ulong                      cr_reserve ) {
  if( FD_UNLIKELY( !fd_bundle_txn_sz_valid( packet->data_sz ) ) ) {
    FD_LOG_WARNING(( "Bundle server delivered a %lu byte packet, ignoring", packet->data_sz ));
    return;
  }
  if( FD_UNLIKELY( !fd_bundle_tile_cr_avail( ctx, cr_reserve ) ) ) {
    ctx->metrics.backpressure_drop_cnt++;
    return;
  }
  fd_bundle_tile_publish_txn( ctx, NULL, 0UL, 0, 0, packet->data, packet->data_sz, fd_bundle_packet_ip4( packet, 0U ), 0UL );
  ctx->metrics.packet_received_cnt++;
}

void
fd_bundle_handle_packet_batch( fd_bundle_tile_t * ctx,
                               fd_pb_inbuf_t      in,
                               uint               batch_field,
                               ulong              cr_reserve ) {
  long ts = 0L;
  while( fd_pb_inbuf_sz( &in ) ) {
    fd_pb_tlv_t tlv[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( &in, tlv ) ) ) goto fail;
    if( tlv->field_id==1U ) { /* header */
      fd_pb_inbuf_t header[1];
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( &in, tlv, header ) ) ) goto fail;
      ts = fd_bundle_client_decode_header_ts( *header );
      if( FD_UNLIKELY( ts<0L ) ) goto fail;
    } else if( tlv->field_id==batch_field ) { /* batch (PacketBatch) */
      fd_pb_inbuf_t batch[1];
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( &in, tlv, batch ) ) ) goto fail;
      while( fd_pb_inbuf_sz( batch ) ) {
        fd_pb_tlv_t batch_tlv[1];
        if( FD_UNLIKELY( !fd_pb_tlv_read( batch, batch_tlv ) ) ) goto fail;
        if( batch_tlv->field_id==1U ) { /* packets */
          fd_pb_inbuf_t sub[1];
          fd_bundle_packet_t packet[1];
          if( FD_UNLIKELY( !fd_pb_tlv_submsg( batch, batch_tlv, sub ) ) ) goto fail;
          if( FD_UNLIKELY( !fd_bundle_client_decode_packet( *sub, packet ) ) ) goto fail;
          fd_bundle_client_handle_packet( ctx, packet, cr_reserve );
        }
        if( FD_UNLIKELY( !fd_pb_tlv_skip( batch, batch_tlv ) ) ) goto fail;
      }
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( &in, tlv ) ) ) goto fail;
  }

  fd_bundle_client_sample_rx_delay( ctx, ts );
  return;

fail:
  ctx->metrics.decode_fail_cnt++;
  FD_LOG_WARNING(( "Protobuf decode of (block_engine.SubscribePacketsResponse) failed" ));
}

/* Shared protobuf field-lookup helpers */

static int
fd_bundle_pb_find( fd_pb_inbuf_t   in,
                   uint            field_id,
                   fd_pb_tlv_t *   tlv,
                   fd_pb_inbuf_t * val ) {
  int found = 0;
  while( fd_pb_inbuf_sz( &in ) ) {
    fd_pb_tlv_t cur[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( &in, cur ) ) ) return -1;
    if( cur->field_id==field_id ) {
      *tlv = *cur;
      *val = in;
      found = 1;
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( &in, cur ) ) ) return -1;
  }
  return found;
}

int
fd_bundle_pb_varint( fd_pb_inbuf_t in,
                     uint          field_id,
                     ulong *       out ) {
  fd_pb_tlv_t tlv[1] = {{0}}; fd_pb_inbuf_t val[1] = {{0}};
  int found = fd_bundle_pb_find( in, field_id, tlv, val );
  if( found<=0 ) return found;
  if( FD_UNLIKELY( tlv->wire_type!=FD_PB_WIRE_TYPE_VARINT ) ) return -1;
  *out = tlv->varint;
  return 1;
}

int
fd_bundle_pb_submsg( fd_pb_inbuf_t   in,
                     uint            field_id,
                     fd_pb_inbuf_t * out ) {
  fd_pb_tlv_t tlv[1] = {{0}}; fd_pb_inbuf_t val[1] = {{0}};
  int found = fd_bundle_pb_find( in, field_id, tlv, val );
  if( found<=0 ) return found;
  return fd_pb_tlv_submsg( val, tlv, out ) ? 1 : -1;
}

int
fd_bundle_pb_cstr( fd_pb_inbuf_t in,
                   uint          field_id,
                   char *        out,
                   ulong         out_max ) {
  fd_pb_tlv_t tlv[1] = {{0}}; fd_pb_inbuf_t val[1] = {{0}};
  int found = fd_bundle_pb_find( in, field_id, tlv, val );
  if( found<=0 ) return found;
  return fd_pb_tlv_cstr( val, tlv, out, out_max ) ? 1 : -1;
}

int
fd_bundle_decode_socket( fd_pb_inbuf_t in,
                         uint *        ip4,
                         ushort *      port ) {
  char  ip[ 64 ] = {0};
  ulong port_    = 0UL;
  if( FD_UNLIKELY( fd_bundle_pb_cstr  ( in, 1U, ip, sizeof(ip) )<0 || /* ip */
                   fd_bundle_pb_varint( in, 2U, &port_         )<0 ) ) return 0; /* port */
  if( FD_UNLIKELY( !fd_cstr_to_ip4_addr( ip, ip4 ) || !*ip4 || !port_ || port_>USHORT_MAX-6U ) ) return 0;
  *port = (ushort)port_;
  return 1;
}

int
fd_bundle_client_set_builder( fd_bundle_tile_t *    ctx,
                              fd_bundle_builder_t * builder,
                              char const *          pubkey,
                              ulong                 commission ) {
  if( FD_UNLIKELY( commission > 100 ) ) {
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "Block builder commission out of range (0-100): %lu", commission ));
    return 0;
  }

  fd_pubkey_t decoded_builder_pubkey;
  if( FD_UNLIKELY( !fd_base58_decode_32( pubkey, decoded_builder_pubkey.uc ) ||
                   fd_pubkey_check_zero( &decoded_builder_pubkey ) ) ) {
    FD_LOG_HEXDUMP_WARNING(( "Invalid block builder pubkey", pubkey, strlen( pubkey ) ));
    return 0;
  }

  builder->commission = (uchar)commission; /* Apply update atomically */
  fd_memcpy( builder->pubkey, decoded_builder_pubkey.uc, sizeof(builder->pubkey) );
  builder->avail = 1;
  return 1;
}

void
fd_bundle_handle_builder_fee_info( fd_bundle_tile_t *    ctx,
                                   fd_bundle_builder_t * builder,
                                   fd_pb_inbuf_t         in ) {
  char  pubkey[ FD_BASE58_ENCODED_32_SZ ] = {0};
  ulong commission = 0UL;
  while( fd_pb_inbuf_sz( &in ) ) {
    fd_pb_tlv_t tlv[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( &in, tlv ) ) ) goto decode_fail;
    switch( tlv->field_id ) {
    case 1: /* pubkey */
      if( FD_UNLIKELY( !fd_pb_tlv_cstr( &in, tlv, pubkey, sizeof(pubkey) ) ) ) goto decode_fail;
      break;
    case 2: /* commission */
      if( FD_UNLIKELY( tlv->wire_type!=FD_PB_WIRE_TYPE_VARINT ) ) goto decode_fail;
      commission = tlv->varint;
      break;
    default:
      break;
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( &in, tlv ) ) ) goto decode_fail;
  }
  if( FD_UNLIKELY( !fd_bundle_client_set_builder( ctx, builder, pubkey, commission ) ) ) return;

  long validity_duration_ns = (long)( 60e9 * 5. ); /* 5 minutes */
  builder->next = fd_bundle_now( ctx ) + validity_duration_ns;
  return;

decode_fail:
  ctx->metrics.decode_fail_cnt++;
  FD_LOG_WARNING(( "Protobuf decode of (block_engine.BlockBuilderFeeInfoResponse) failed" ));
}

/* Single-connection Jito client (fd_bundle_client_t) *****************/

void
fd_bundle_client_reset( fd_bundle_client_t * client ) {
  fd_bundle_grpc_reset( &client->grpc );
  fd_bundle_auther_reset( &client->auther );
  client->builder                  = (fd_bundle_builder_t){0};
  client->packet_subscription_live = 0;
  client->packet_subscription_wait = 0;
  client->bundle_subscription_live = 0;
  client->bundle_subscription_wait = 0;
}

static int
fd_bundle_client_step_session( fd_bundle_client_t * client,
                               long                 now ) {
  if( FD_UNLIKELY( !fd_bundle_grpc_may_request( &client->grpc, now ) ) ) return 0;

  /* Drive auth */
  if( FD_UNLIKELY( client->auther.needs_poll ) ) {
    fd_bundle_auther_poll( &client->auther, client->grpc.grpc_client, client->grpc.ctx->keyguard_client );
    return 1;
  }
  if( FD_UNLIKELY( client->auther.state!=FD_BUNDLE_AUTH_STATE_DONE_WAIT ) ) return 0;

  /* Request block builder fee info */
  if( FD_UNLIKELY( !client->builder.wait && (!client->builder.avail || now>=client->builder.next) ) ) {
    client->builder.wait = !!fd_bundle_grpc_start_req(
        &client->grpc, FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo,
        BLOCK_ENGINE "GetBlockBuilderFeeInfo", "", 0UL,
        client->auther.access_token, client->auther.access_token_sz,
        0, FD_GRPC_DEADLINE_RX_END );
    return 1;
  }

  if( !client->pause_subs ) {
    /* Subscribe to packets */
    if( FD_UNLIKELY( !client->packet_subscription_live && !client->packet_subscription_wait ) ) {
      if( FD_LIKELY( fd_bundle_grpc_start_req(
          &client->grpc, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets,
          BLOCK_ENGINE "SubscribePackets", "", 0UL,
          client->auther.access_token, client->auther.access_token_sz,
          0, FD_GRPC_DEADLINE_HEADER ) ) ) {
        client->packet_subscription_wait = 1;
      }
      return 1;
    }

    /* Subscribe to bundles */
    if( FD_UNLIKELY( !client->bundle_subscription_live && !client->bundle_subscription_wait ) ) {
      if( FD_LIKELY( fd_bundle_grpc_start_req(
          &client->grpc, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles,
          BLOCK_ENGINE "SubscribeBundles", "", 0UL,
          client->auther.access_token, client->auther.access_token_sz,
          0, FD_GRPC_DEADLINE_HEADER ) ) ) {
        client->bundle_subscription_wait = 1;
      }
      return 1;
    }
  }

  /* Send a PING */
  if( FD_UNLIKELY( fd_keepalive_should_tx( client->grpc.keepalive, now ) ) ) {
    fd_bundle_grpc_send_ping( &client->grpc );
    return 1;
  }

  return 0;
}

void
fd_bundle_client_step( fd_bundle_client_t * client,
                       int *                charge_busy ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;

  int rc = fd_bundle_grpc_io( &client->grpc, charge_busy );
  if( FD_UNLIKELY( rc<0 ) ) {
    fd_bundle_client_reset( client );
    ctx->metrics.transport_fail_cnt++;
    *charge_busy = 1;
    return;
  }

  if( FD_LIKELY( rc>0 ) ) {
    *charge_busy |= fd_bundle_client_step_session( client, fd_bundle_now( ctx ) );
  }

  if( FD_UNLIKELY( -1==fd_bundle_grpc_flush( &client->grpc ) ) ) {
    fd_bundle_client_reset( client );
    ctx->metrics.transport_fail_cnt++;
    *charge_busy = 1;
  }
}

long
fd_bundle_client_next_deadline( fd_bundle_client_t const * client,
                                long                       now ) {
  long session_deadline = LONG_MAX;
  if( fd_bundle_grpc_may_request( &client->grpc, now ) &&
      !client->auther.needs_poll &&
      client->auther.state==FD_BUNDLE_AUTH_STATE_DONE_WAIT ) {
    session_deadline = fd_bundle_grpc_ping_deadline( &client->grpc );
    if( client->builder.avail & !client->builder.wait ) {
      session_deadline = fd_long_min( session_deadline, client->builder.next );
    }
  }
  return fd_bundle_grpc_next_deadline( &client->grpc, now, session_deadline );
}

int
fd_bundle_client_status( fd_bundle_client_t const * client ) {
  int status = fd_bundle_grpc_status( &client->grpc );
  if( FD_UNLIKELY( status!=FD_BUNDLE_STATE_CONNECTED ) ) return status;

  if( FD_UNLIKELY( client->auther.state!=FD_BUNDLE_AUTH_STATE_DONE_WAIT ) ) {
    return FD_BUNDLE_STATE_CONNECTING;
  }
  if( FD_UNLIKELY( !client->builder.avail ) ) return FD_BUNDLE_STATE_CONNECTING;
  if( !client->pause_subs &&
      FD_UNLIKELY( ( !client->packet_subscription_live ) |
                   ( !client->bundle_subscription_live ) ) ) {
    return FD_BUNDLE_STATE_CONNECTING;
  }
  return FD_BUNDLE_STATE_CONNECTED;
}

static void
fd_bundle_client_grpc_conn_established( void * app_ctx ) {
  (void)app_ctx;
  FD_LOG_INFO(( "Bundle gRPC connection established" ));
}

static void
fd_bundle_client_grpc_conn_dead( void * app_ctx,
                                 uint   h2_err,
                                 int    closed_by ) {
  fd_bundle_client_t * client = app_ctx;
  fd_bundle_grpc_on_conn_dead( &client->grpc, h2_err, closed_by );
}

static void
fd_bundle_client_grpc_tx_complete( void * app_ctx,
                                   ulong  request_ctx ) {
  (void)app_ctx; (void)request_ctx;
}

void
fd_bundle_client_grpc_rx_start( void * app_ctx,
                                ulong  request_ctx ) {
  fd_bundle_client_t * client = app_ctx;
  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets:
    client->packet_subscription_live = 1;
    client->packet_subscription_wait = 0;
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles:
    client->bundle_subscription_live = 1;
    client->bundle_subscription_wait = 0;
    break;
  }
}

void
fd_bundle_client_grpc_rx_msg( void *       app_ctx,
                              void const * protobuf,
                              ulong        protobuf_sz,
                              ulong        request_ctx ) {
  fd_bundle_client_t * client = app_ctx;
  fd_bundle_tile_t *   ctx    = client->grpc.ctx;
  ctx->metrics.proto_received_bytes += protobuf_sz;
  fd_pb_inbuf_t in[1]; fd_pb_inbuf_init( in, protobuf, protobuf_sz );
  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge:
    if( FD_UNLIKELY( !fd_bundle_auther_handle_challenge_resp( &client->auther, protobuf, protobuf_sz ) ) ) {
      ctx->metrics.decode_fail_cnt++;
      fd_bundle_sock_backoff( &client->grpc.sock, ctx, fd_bundle_now( ctx ) );
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens:
    if( FD_UNLIKELY( !fd_bundle_auther_handle_tokens_resp( &client->auther, protobuf, protobuf_sz ) ) ) {
      ctx->metrics.decode_fail_cnt++;
      fd_bundle_sock_backoff( &client->grpc.sock, ctx, fd_bundle_now( ctx ) );
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles:
    if( FD_LIKELY( !client->pause_subs ) ) {
      fd_bundle_handle_bundle_batch( ctx, &client->builder, client->grpc.sock.server_ip4_addr, *in, fd_bundle_tile_cr_reserve( ctx ) );
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets:
    if( FD_LIKELY( !client->pause_subs ) ) {
      fd_bundle_handle_packet_batch( ctx, *in, 2U, fd_bundle_tile_cr_reserve( ctx ) );
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo:
    fd_bundle_handle_builder_fee_info( ctx, &client->builder, *in );
    break;
  default:
    FD_LOG_ERR(( "Received unexpected gRPC message (request_ctx=%lu)", request_ctx ));
  }
}

static void
fd_bundle_client_clear_request( fd_bundle_client_t * client,
                                ulong                request_ctx ) {
  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo:
    client->builder.wait = 0;
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets:
    client->packet_subscription_live = 0;
    client->packet_subscription_wait = 0;
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles:
    client->bundle_subscription_live = 0;
    client->bundle_subscription_wait = 0;
    break;
  }
}

void
fd_bundle_client_grpc_rx_end( void *                app_ctx,
                              ulong                 request_ctx,
                              fd_grpc_resp_hdrs_t * resp ) {
  fd_bundle_client_t * client = app_ctx;
  fd_bundle_tile_t *   ctx    = client->grpc.ctx;
  fd_bundle_client_clear_request( client, request_ctx );

  if( FD_UNLIKELY( resp->h2_status!=200 ) ) {
    FD_LOG_WARNING(( "gRPC request failed (HTTP status %u)", resp->h2_status ));
    fd_bundle_sock_backoff( &client->grpc.sock, ctx, fd_bundle_now( ctx ) );
    fd_bundle_auther_reset( &client->auther );
    client->grpc.defer_reset = 1;
    return;
  }

  resp->grpc_msg_len = (uint)fd_url_unescape( resp->grpc_msg, resp->grpc_msg_len );
  if( !resp->grpc_msg_len ) {
    fd_memcpy( resp->grpc_msg, "unknown error", 13 );
    resp->grpc_msg_len = 13;
  }

  if( request_ctx==FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets ||
      request_ctx==FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles ) {
    fd_bundle_sock_backoff( &client->grpc.sock, ctx, fd_bundle_now( ctx ) );
    client->grpc.defer_reset = 1;
    FD_LOG_INFO(( "%s stream failed (gRPC status %u-%s). Reconnecting ...",
                  fd_bundle_request_ctx_cstr( request_ctx ),
                  resp->grpc_status, fd_grpc_status_cstr( resp->grpc_status ) ));
    return;
  }

  if( FD_UNLIKELY( resp->grpc_status!=FD_GRPC_STATUS_OK ) ) {
    FD_LOG_INFO(( "gRPC request failed (gRPC status %u-%s): %.*s",
                  resp->grpc_status, fd_grpc_status_cstr( resp->grpc_status ),
                  (int)resp->grpc_msg_len, resp->grpc_msg ));
    fd_bundle_sock_backoff( &client->grpc.sock, ctx, fd_bundle_now( ctx ) );
    if( request_ctx==FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge ||
        request_ctx==FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens ) {
      fd_bundle_auther_handle_request_fail( &client->auther );
    }
    if( resp->grpc_status==FD_GRPC_STATUS_UNAUTHENTICATED ||
        resp->grpc_status==FD_GRPC_STATUS_PERMISSION_DENIED ) {
      fd_bundle_auther_reset( &client->auther );
    }
  }
}

void
fd_bundle_client_grpc_rx_timeout( void * app_ctx,
                                  ulong  request_ctx,
                                  int    deadline_kind ) {
  (void)deadline_kind;
  FD_LOG_WARNING(( "Request timed out: %s", fd_bundle_request_ctx_cstr( request_ctx ) ));
  fd_bundle_client_t * client = app_ctx;
  client->grpc.defer_reset = 1;
}

static void
fd_bundle_client_grpc_ping_ack( void * app_ctx ) {
  fd_bundle_client_t * client = app_ctx;
  fd_bundle_grpc_on_ping_ack( &client->grpc );
}

fd_grpc_client_callbacks_t fd_bundle_client_grpc_callbacks = {
  .conn_established = fd_bundle_client_grpc_conn_established,
  .conn_dead        = fd_bundle_client_grpc_conn_dead,
  .tx_complete      = fd_bundle_client_grpc_tx_complete,
  .rx_start         = fd_bundle_client_grpc_rx_start,
  .rx_msg           = fd_bundle_client_grpc_rx_msg,
  .rx_end           = fd_bundle_client_grpc_rx_end,
  .rx_timeout       = fd_bundle_client_grpc_rx_timeout,
  .ping_ack         = fd_bundle_client_grpc_ping_ack,
};

FD_FN_CONST char const *
fd_bundle_request_ctx_cstr( ulong request_ctx ) {
  static char const * const names[] = {
    [ FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge     ] = "GenerateAuthChallenge",
    [ FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens        ] = "GenerateAuthTokens",
    [ FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets        ] = "SubscribePackets",
    [ FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles        ] = "SubscribeBundles",
    [ FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo  ] = "GetBlockBuilderFeeInfo",
    [ FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockEngineEndpoints ] = "GetBlockEngineEndpoints",
    [ FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBlocks         ] = "SubscribeBlocks2",
    [ FD_BUNDLE_CLIENT_REQ_Bundle_SetStrategy             ] = "SetStrategy",
    [ FD_BUNDLE_CLIENT_REQ_Bundle_SubmitLeaderWindowInfo  ] = "SubmitLeaderWindowInfo",
    [ FD_BUNDLE_CLIENT_REQ_Relayer_SubscribePackets       ] = "relayer.SubscribePackets",
    [ FD_BUNDLE_CLIENT_REQ_Relayer_GetTpuConfigs          ] = "GetTpuConfigs",
    [ FD_BUNDLE_CLIENT_REQ_Bam_GetAuthChallenge           ] = "GetAuthChallenge",
    [ FD_BUNDLE_CLIENT_REQ_Bam_InitSchedulerStream        ] = "InitSchedulerStream",
    [ FD_BUNDLE_CLIENT_REQ_Bam_GetBuilderConfig           ] = "GetBuilderConfig",
  };
  if( request_ctx<sizeof(names)/sizeof(names[0]) && names[ request_ctx ] ) return names[ request_ctx ];
  return "unknown";
}
