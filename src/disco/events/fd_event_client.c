#define _GNU_SOURCE
#include "fd_event_client.h"

#include "../../waltz/resolv/fd_netdb.h"
#include "../../waltz/resolv/fd_adns.h"
#include "../../waltz/http/fd_url.h"
#include "../../waltz/grpc/fd_grpc_client.h"
#include "../../waltz/grpc/fd_grpc_client_private.h"
#include "../../ballet/pb/fd_pb_tokenize.h"
#include "../../ballet/pb/fd_pb_encode.h"
#include "../../ballet/hex/fd_hex.h"
#include "../../util/net/fd_ip4.h"
#include "../../util/log/fd_log.h"
#include "../keyguard/fd_keyguard.h"

#include "../../waltz/tlsrec/fd_tlsrec.h"
#include "../../ballet/ed25519/fd_x25519.h"

#define ZSTD_STATIC_LINKING_ONLY
#include <zstd.h>

#include <netinet/tcp.h>
#include <unistd.h>
#include <errno.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <netinet/in.h>

#define DISCONNECT_REASON_IDENTITY_CHANGED   (0)
#define DISCONNECT_REASON_CONNECT_FAILED     (1)
#define DISCONNECT_REASON_DNS_RESOLVE_FAILED (2)
#define DISCONNECT_REASON_TIMEOUT            (3)
#define DISCONNECT_REASON_TRANSPORT_FAILED   (4)
#define DISCONNECT_REASON_PEER_CLOSED        (5)
#define DISCONNECT_REASON_INVALID_CURSOR     (6)
#define DISCONNECT_REASON_AUTH_FAILED        (7)
#define DISCONNECT_REASON_INVALID_PROTOBUF   (8)

#define FD_EVENT_CLIENT_REQ_CTX_AUTHENTICATE  (1UL)
#define FD_EVENT_CLIENT_REQ_CTX_STREAM_EVENTS (2UL) /* low byte; stream generation above */

#define FD_EVENT_CLIENT_HEARTBEAT_NANOS (15L*(long)1e9)
#define FD_EVENT_CLIENT_RESPONSE_TIMEOUT_NANOS (60L*(long)1e9)

#define FD_EVENT_CLIENT_TX_BURST (256L<<10)
#define FD_EVENT_CLIENT_CREDIT_STALL_NANOS (20L*(long)1e9)
#define FD_EVENT_CLIENT_TX_DRAIN_MAX (1024UL)

/* The edge proxy fails a request after 100 MB of body.  Rotate to a new
   StreamEvents request on the same connection before that.  The server
   may override the cap in its Authenticate response. */
#define FD_EVENT_CLIENT_STREAM_BODY_CAP     (100UL*1000UL*1000UL)
#define FD_EVENT_CLIENT_STREAM_BODY_MARGIN  (64UL<<10)

/* The server only answers with an auth challenge and acknowledgements,
   a few hundred bytes at most.  So the receive side of the gRPC client
   gets small buffers, and only the send side takes the caller's
   buf_max. */
#define FD_EVENT_CLIENT_RX_BUF_MAX (1UL<<20)

/* Sent in Authenticate; servers send newer response fields only to
   clients that advertise them.  1: max_stream_body */
#define FD_EVENT_CLIENT_PROTOCOL_VERSION (1UL)

/* StreamEventsZstd has one zstd stream per call.  Each gRPC message is
   the compressor output at one flush; decompressed, the stream is
   varint(len) | StreamEventsRequest, repeated.  A flush ends a batch
   always on an event boundary. */
#define FD_EVENT_CLIENT_ZSTD_LEVEL       (3)
#define FD_EVENT_CLIENT_ZSTD_WLOG        (20)
#define FD_EVENT_CLIENT_ZSTD_BATCH       (64UL<<10)
#define FD_EVENT_CLIENT_ZSTD_FLUSH_NANOS (10L*1000L*1000L)
FD_STATIC_ASSERT( FD_EVENT_CLIENT_ZSTD_LEVEL<=3 || FD_EVENT_CLIENT_ZSTD_LEVEL>=16, zstd_level );
#define FD_EVENT_CLIENT_STREAM_DRAIN_NANOS (30L*(long)1e9)

/* The server refuses a chunk that decompresses to more than its
   ZSTD_EVENT_MAX.  A chunk holds up to a batch of earlier events and
   then one more event of any size.  test_events checks the largest
   event against this. */
#define FD_EVENT_CLIENT_ZSTD_CHUNK_MAX (32UL<<20)

#define FD_EVENT_CLIENT_TOKEN_SZ (217UL)

struct fd_event_client {
  fd_grpc_client_t * grpc_client;
  fd_grpc_client_metrics_t grpc_metrics[1];
  fd_grpc_h2_stream_t * event_stream;

  char client_version[ 10UL ];
  char commit_hash[ 41UL ];
  char action[ 16UL ];
  uchar identity_pubkey[ 32UL ];

  int       has_genesis_hash;
  fd_hash_t genesis_hash[1];

  int connect_fail_logged;

  ushort has_shred_version;
  ushort shred_version;

  ulong event_id;

  ulong instance_id;
  ulong boot_id;
  ulong machine_id;

  int defer_disconnect;
  ulong consecutive_failure_count;

  long now; /* of the current poll */

  long last_stream_send_ns;
  long last_response_ns;

  long  tx_tokens;
  long  tx_tokens_ns;
  long  tx_byte_rate;
  long  stall_since;
  ulong stall_rem;
  ulong stall_events_sent;
  ulong stall_acked_id;

  int auth_send_pending;

  ulong stream_body_max; /* rotate before a stream's request body exceeds this */

  ZSTD_CCtx *    zst;
  ZSTD_outBuffer zout;
  ulong          zbatch_raw;
  ulong          zbatch_cnt;
  long           zbatch_ns;
  int            zframe_open; /* frame started, epilogue not yet sent */

  ulong stream_gen;   /* generation of event_stream, in its request_ctx */
  ulong stream_tx_sz; /* request body bytes sent on event_stream */
  fd_grpc_h2_stream_t * drain_stream; /* half-closed stream, NULL once the server ends it */
  ulong drain_gen;    /* generation of the half-closed stream, 0 if none */
  ulong drain_last;   /* last nonce sent on the half-closed stream */
  ulong held_ack;     /* newer stream's ack held until the drain ends, ULONG_MAX if none */

  ulong state;
  union {
    struct {
      long reconnect_deadline;
    } disconnected;

    struct {
      long connect_deadline;
    } connecting;

    struct {
      long connected_timestamp;
    } connected;
  };

  int so_sndbuf;
  int sockfd;

  int epoll_fd;
  int epoll_out_armed;

  int    use_tls;
  fd_tls_t         tls[1];
  fd_chacha_rng_t  tls_rng[1];
  fd_tlsrec_conn_t tls_conn[1];

  /* wallclock deadline for auth handshake, LONG_MAX if not
     authenticating. */
  long auth_deadline;

  char   server_fqdn[ FD_FQDN_BUF_MAX ]; /* cstr */
  ulong  server_fqdn_len;
  uint   server_ip4_addr;
  int    has_server_ip4_addr; /* server_ip4_addr holds a resolved address */
  int    dns_pending;         /* a resolve of server_fqdn is in flight */
  fd_adns_t * adns;
  ushort server_tcp_port;

  fd_rng_t * rng;
  fd_circq_t * circq;
  fd_keyguard_client_t * keyguard_client;

  /* Stateless-auth bearer value: "hex(challenge_token).hex(signature)",
     built from the challenge token returned by Authenticate and our
     ed25519 signature over it.  Presented as the `authorization: Bearer
     <...>` header on the StreamEvents request. */
  char  auth_bearer[ 2UL*FD_EVENT_CLIENT_TOKEN_SZ + 1UL + 2UL*64UL + 1UL ];
  ulong auth_bearer_len;

  fd_event_client_metrics_t metrics;
};


static void
tls_init( fd_event_client_t *        client,
          fd_x509_ca_store_t const * ca_store ) {
  fd_tls_t * tls = fd_tls_join( fd_tls_new( client->tls ) );
  FD_TEST( tls );

  uchar rng_key[ FD_CHACHA_KEY_SZ ];
  if( FD_UNLIKELY( !fd_rng_secure( rng_key, sizeof(rng_key) ) ) ) FD_LOG_CRIT(( "fd_rng_secure failed" ));
  fd_chacha_rng_init( client->tls_rng, rng_key, FD_CHACHA_RNG_ALGO_CHACHA8 );
  fd_memzero_explicit( rng_key, sizeof(rng_key) );
  tls->rng = client->tls_rng;

  static uchar const alpn[] = { 2, 'h', '2' };
  fd_memcpy( tls->alpn, alpn, sizeof(alpn) );
  tls->alpn_sz = sizeof(alpn);

  if( FD_UNLIKELY( client->server_fqdn_len>=sizeof(tls->server_name) ) ) {
    FD_LOG_ERR(( "Server name is %lu bytes, longer than the %lu byte maximum: check [tiles.event.url]",
                 client->server_fqdn_len, sizeof(tls->server_name)-1UL ));
  }
  fd_memcpy( tls->server_name, client->server_fqdn, client->server_fqdn_len+1UL );
  tls->server_name_len = (ushort)client->server_fqdn_len;

  tls->ca_store = ca_store;
}

FD_FN_CONST ulong
fd_event_client_align( void ) {
  return alignof( fd_event_client_t );
}

static ulong
zstd_footprint( void ) {
  ZSTD_compressionParameters cp = ZSTD_getCParams( FD_EVENT_CLIENT_ZSTD_LEVEL, ZSTD_CONTENTSIZE_UNKNOWN, 0UL );
  cp.windowLog = FD_EVENT_CLIENT_ZSTD_WLOG;
  return ZSTD_estimateCStreamSize_usingCParams( cp );
}

ulong
fd_event_client_footprint( ulong buf_max ) {
  ulong l;
  l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_event_client_t), sizeof(fd_event_client_t)           );
  l = FD_LAYOUT_APPEND( l, fd_grpc_client_align(),     fd_grpc_client_footprint( buf_max, FD_EVENT_CLIENT_RX_BUF_MAX ) );
  l = FD_LAYOUT_APPEND( l, 64UL,                       zstd_footprint()                    );
  l = FD_LAYOUT_APPEND( l, fd_adns_align(),            fd_adns_footprint( 1UL )            );
  return FD_LAYOUT_FINI( l, alignof(fd_event_client_t) );
}

void *
fd_event_client_new( void *                     shmem,
                     fd_keyguard_client_t *     keyguard_client,
                     fd_rng_t *                 rng,
                     fd_circq_t *               circq,
                     int                        epoll_fd,
                     int                        so_sndbuf,
                     char const *               _url,
                     uchar const *              identity_pubkey,
                     char const *               client_version,
                     char const *               commit_hash,
                     char const *               action,
                     ulong                      instance_id,
                     ulong                      boot_id,
                     ulong                      machine_id,
                     ulong                      buf_max,
                     int                        use_tls,
                     fd_x509_ca_store_t const * ca_store,
                     ulong                      tx_rate_mbps ) {
  if( FD_UNLIKELY( !shmem ) ) {
    FD_LOG_WARNING(( "NULL shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, fd_event_client_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shmem" ));
    return NULL;
  }

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  fd_event_client_t * client = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_event_client_t), sizeof(fd_event_client_t)           );
  void * grpc_client_mem     = FD_SCRATCH_ALLOC_APPEND( l, fd_grpc_client_align(),     fd_grpc_client_footprint( buf_max, FD_EVENT_CLIENT_RX_BUF_MAX ) );
  void * zst_mem             = FD_SCRATCH_ALLOC_APPEND( l, 64UL,                       zstd_footprint()                    );
  void * adns_mem            = FD_SCRATCH_ALLOC_APPEND( l, fd_adns_align(),            fd_adns_footprint( 1UL )            );

  fd_url_t url[1];
  _Bool _is_ssl = 0;
  if( FD_UNLIKELY( fd_url_parse_endpoint( url,
                                          _url,
                                          strlen( _url ),
                                          &client->server_tcp_port,
                                          &_is_ssl,
                                          "[tiles.event.url]" ) ) ) {
    FD_LOG_ERR(( "Could not parse [tiles.event.url]" ));
  }
  if( FD_UNLIKELY( url->host_len>=FD_FQDN_BUF_MAX ) ) {
    FD_LOG_CRIT(( "Invalid url->host_len" )); /* unreachable */
  }
  fd_cstr_fini( fd_cstr_append_text( fd_cstr_init( client->server_fqdn ), url->host, url->host_len ) );
  client->server_fqdn_len = url->host_len;

  fd_memcpy( client->identity_pubkey, identity_pubkey, 32UL );
  fd_cstr_ncpy( client->client_version, client_version, sizeof( client->client_version ) );
  fd_cstr_fini( fd_cstr_append_text( fd_cstr_init( client->commit_hash ), commit_hash, fd_ulong_min( strlen( commit_hash ), sizeof( client->commit_hash )-1UL ) ) );
  fd_cstr_ncpy( client->action, action, sizeof( client->action ) );

  client->event_id = 0UL;

  client->instance_id = instance_id;
  client->boot_id     = boot_id;
  client->machine_id  = machine_id;

  client->has_genesis_hash = 0;
  client->has_shred_version = 0;
  client->connect_fail_logged = 0;

  client->so_sndbuf = so_sndbuf;
  client->sockfd = -1;
  FD_TEST( -1!=epoll_fd );
  client->epoll_fd = epoll_fd;
  client->adns = fd_adns_join( fd_adns_new( adns_mem, 1UL, epoll_fd ) );
  FD_TEST( client->adns );
  client->has_server_ip4_addr = 0;
  client->dns_pending         = 0;
  client->use_tls = use_tls;
  if( use_tls ) {
    if( FD_UNLIKELY( !ca_store ) ) FD_LOG_ERR(( "NULL ca_store, but [tiles.event.url] requires TLS" ));
    tls_init( client, ca_store );
  }
  client->auth_deadline = LONG_MAX;
  client->auth_send_pending = 0;
  client->stream_body_max = FD_EVENT_CLIENT_STREAM_BODY_CAP-FD_EVENT_CLIENT_STREAM_BODY_MARGIN;
  client->zst = ZSTD_initStaticCStream( zst_mem, zstd_footprint() );
  FD_TEST( client->zst );
  FD_TEST( !ZSTD_isError( ZSTD_CCtx_setParameter( client->zst, ZSTD_c_compressionLevel, FD_EVENT_CLIENT_ZSTD_LEVEL ) ) );
  FD_TEST( !ZSTD_isError( ZSTD_CCtx_setParameter( client->zst, ZSTD_c_windowLog,        FD_EVENT_CLIENT_ZSTD_WLOG  ) ) );
  client->zbatch_raw   = 0UL;
  client->zbatch_cnt   = 0UL;
  client->zframe_open  = 0;
  client->stream_gen   = 0UL;
  client->stream_tx_sz = 0UL;
  client->drain_stream = NULL;
  client->drain_gen    = 0UL;
  client->held_ack     = ULONG_MAX;
  client->state = FD_EVENT_CLIENT_STATE_DISCONNECTED;
  client->disconnected.reconnect_deadline = 0L;

  client->defer_disconnect = INT_MAX;
  client->consecutive_failure_count = 7UL; /* Start high, so if server is down we don't keep retrying on boot */
  client->now                  = 0L;
  client->last_stream_send_ns  = 0L;
  client->last_response_ns     = 0L;
  client->tx_byte_rate         = (long)( ( tx_rate_mbps ? tx_rate_mbps : FD_EVENT_CLIENT_TX_RATE_MBPS_DEFAULT )*125000UL );
  client->tx_tokens            = FD_EVENT_CLIENT_TX_BURST;
  client->tx_tokens_ns         = 0L;
  client->stall_since          = 0L;

  client->circq = circq;
  client->rng = rng;
  client->keyguard_client = keyguard_client;

  extern fd_grpc_client_callbacks_t fd_event_client_grpc_callbacks;
  client->grpc_client = fd_grpc_client_new( grpc_client_mem, &fd_event_client_grpc_callbacks, client->grpc_metrics, client, buf_max, FD_EVENT_CLIENT_RX_BUF_MAX, fd_rng_ulong( rng ) );
  FD_TEST( client->grpc_client );

  memset( &client->metrics, 0, sizeof(client->metrics) );
  memset( client->grpc_metrics, 0, sizeof(fd_grpc_client_metrics_t) );

  fd_grpc_client_set_version( client->grpc_client, client->client_version, strlen( client->client_version ) );
  fd_grpc_client_set_authority( client->grpc_client, client->server_fqdn, client->server_fqdn_len, client->server_tcp_port );
  fd_grpc_client_set_https( client->grpc_client, client->use_tls );

  return (void *)client;
}

fd_event_client_t *
fd_event_client_join( void * shec ) {
  if( FD_UNLIKELY( !shec ) ) {
    FD_LOG_WARNING(( "NULL shec" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shec, fd_event_client_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shec" ));
    return NULL;
  }

  fd_event_client_t * client = (fd_event_client_t *)shec;

  return client;
}

fd_event_client_metrics_t const *
fd_event_client_metrics( fd_event_client_t const * client ) {
  /* Update bytes from grpc metrics */
  ((fd_event_client_t *)client)->metrics.bytes_written = client->grpc_metrics->stream_chunks_tx_bytes;
  ((fd_event_client_t *)client)->metrics.bytes_read = client->grpc_metrics->stream_chunks_rx_bytes;
  return &client->metrics;
}

ulong
fd_event_client_state( fd_event_client_t const * client ) {
  return client->state;
}

ulong
fd_event_client_id_reserve( fd_event_client_t * client ) {
  return client->event_id++;
}

void
fd_event_client_init_genesis( fd_event_client_t *       client,
                              fd_genesis_meta_t const * meta ) {
  *client->genesis_hash = meta->genesis_hash;
  client->has_genesis_hash = 1;
}

void
fd_event_client_init_shred_version( fd_event_client_t * client,
                                    ushort              shred_version ) {
  client->shred_version = shred_version;
  client->has_shred_version = 1;
}

static void
backoff( fd_event_client_t * client,
         long                now ) {
  ulong backoff_base = 1UL << fd_ulong_min( client->consecutive_failure_count, 7UL ); /* max 4 mins */
  ulong backoff_jitter = fd_rng_ulong_roll( client->rng, backoff_base );
  client->disconnected.reconnect_deadline = now + (long)( backoff_base + backoff_jitter )*(long)1e9;
  if( FD_UNLIKELY( client->consecutive_failure_count < 8UL ) ) client->consecutive_failure_count++;
}

static void
disconnect( fd_event_client_t * client,
            long                now,
            int                 reason,
            int                 err,
            int                 _backoff ) {
  if( FD_LIKELY( -1!=client->sockfd ) ) {
    if( FD_UNLIKELY( -1==close( client->sockfd ) ) ) FD_LOG_ERR(( "close() failed (%d-%s)", errno, fd_io_strerror( errno ) ));
    client->sockfd = -1;
    client->epoll_out_armed = 0;
    client->state = FD_EVENT_CLIENT_STATE_DISCONNECTED;
    fd_circq_reset_cursor( client->circq );
  }

  fd_tlsrec_conn_fini( client->tls_conn );
  fd_memzero_explicit( client->tls->kex_private_key, 32UL );

  client->event_stream = NULL;
  client->defer_disconnect = INT_MAX;
  client->auth_deadline = LONG_MAX;
  client->auth_send_pending = 0;
  client->stall_since = 0L;
  client->stream_tx_sz = 0UL;
  client->zbatch_raw   = 0UL;
  client->zbatch_cnt   = 0UL;
  client->zframe_open  = 0;
  client->drain_stream = NULL;
  client->drain_gen    = 0UL;
  client->held_ack     = ULONG_MAX;

  client->auth_bearer[ 0 ] = '\0';
  client->auth_bearer_len  = 0UL;

  switch( reason ) {
    case DISCONNECT_REASON_IDENTITY_CHANGED:
      FD_LOG_INFO(( "disconnected: identity changed" ));
      break;
    case DISCONNECT_REASON_CONNECT_FAILED:
      if( FD_UNLIKELY( !client->connect_fail_logged ) ) FD_LOG_WARNING(( "connecting to telemetry server " FD_IP4_ADDR_FMT ":%u failed %s(%i-%s)%s", FD_IP4_ADDR_FMT_ARGS( client->server_ip4_addr ), client->server_tcp_port, fd_log_style_dim(), errno, fd_io_strerror( errno ), fd_log_style_normal() ));
      else                                              FD_LOG_INFO((    "connecting to telemetry server " FD_IP4_ADDR_FMT ":%u failed (%i-%s)", FD_IP4_ADDR_FMT_ARGS( client->server_ip4_addr ), client->server_tcp_port, errno, fd_io_strerror( errno ) ));
      client->connect_fail_logged = 1;
      client->metrics.transport_fail_cnt++;
      break;
    case DISCONNECT_REASON_DNS_RESOLVE_FAILED:
      if( FD_UNLIKELY( !client->connect_fail_logged ) ) FD_LOG_WARNING(( "failed to resolve telemetry server host %.*s %s(%d-%s)%s", (int)client->server_fqdn_len, client->server_fqdn, fd_log_style_dim(), err, fd_gai_strerror( err ), fd_log_style_normal() ));
      else                                              FD_LOG_INFO((    "failed to resolve telemetry server host %.*s (%d-%s)", (int)client->server_fqdn_len, client->server_fqdn, err, fd_gai_strerror( err ) ));
      client->connect_fail_logged = 1;
      client->metrics.transport_fail_cnt++;
      break;
    case DISCONNECT_REASON_TIMEOUT:
      FD_LOG_INFO(( "connection failed: timeout" ));
      client->metrics.transport_fail_cnt++;
      break;
    case DISCONNECT_REASON_TRANSPORT_FAILED:
      FD_LOG_WARNING(( "disconnected from telemetry server: transport failed %s(%d-%s)%s", fd_log_style_dim(), err, fd_io_strerror( err ), fd_log_style_normal() ));
      client->metrics.transport_fail_cnt++;
      break;
    case DISCONNECT_REASON_PEER_CLOSED:
      FD_LOG_WARNING(( "disconnected from telemetry server: peer closed connection" ));
      client->metrics.transport_fail_cnt++;
      break;
    case DISCONNECT_REASON_INVALID_CURSOR:
      FD_LOG_WARNING(( "disconnected from telemetry server: invalid cursor" ));
      client->metrics.transport_fail_cnt++;
      break;
    case DISCONNECT_REASON_AUTH_FAILED:
      FD_LOG_WARNING(( "disconnected from telemetry server: authentication failed" ));
      client->metrics.transport_fail_cnt++;
      break;
    case DISCONNECT_REASON_INVALID_PROTOBUF:
      FD_LOG_WARNING(( "disconnected from telemetry server: invalid protobuf message received" ));
      client->metrics.transport_fail_cnt++;
      break;
    default:
      FD_LOG_WARNING(( "disconnected from telemetry server: unknown reason %d", reason ));
      client->metrics.transport_fail_cnt++;
      break;
  }

  if( FD_LIKELY( _backoff ) ) backoff( client, now );
}

void
fd_event_client_set_identity( fd_event_client_t * client,
                              uchar const *       identity_pubkey ) {
  fd_memcpy( client->identity_pubkey, identity_pubkey, 32UL );
  disconnect( client, client->now, DISCONNECT_REASON_IDENTITY_CHANGED, 0, 0 );
}

static void
dns_poll( fd_event_client_t * client,
          long                now ) {
  fd_adns_result_t res[1];
  while( fd_adns_advance( client->adns, now, res ) ) {
    client->dns_pending = 0;
    if( FD_LIKELY( !res->err ) ) {
      client->server_ip4_addr     = res->addrs[ 0 ];
      client->has_server_ip4_addr = 1;
    } else if( FD_UNLIKELY( !client->has_server_ip4_addr ) ) {
      disconnect( client, now, DISCONNECT_REASON_DNS_RESOLVE_FAILED, res->err, 1 );
    }
  }
}

static void
reconnect( fd_event_client_t * client,
           long                now,
           int *               charge_busy ) {
  FD_TEST( client->state==FD_EVENT_CLIENT_STATE_DISCONNECTED );

  if( FD_UNLIKELY( now<client->disconnected.reconnect_deadline ) ) return;

  if( FD_LIKELY( !client->dns_pending ) ) {
    FD_TEST( !fd_adns_resolve( client->adns, client->server_fqdn, 0UL ) );
    client->dns_pending = 1;
    dns_poll( client, now );
  }
  if( FD_UNLIKELY( !client->has_server_ip4_addr ) ) return;

  *charge_busy = 1;
  client->metrics.connect_attempt_cnt++;

  FD_LOG_INFO(( "connecting to event server %s://%.*s:%u", client->use_tls ? "https" : "http", (int)client->server_fqdn_len, client->server_fqdn, client->server_tcp_port ));

  uint const ip4_addr = client->server_ip4_addr; /* FIXME IPv6 support */

  client->sockfd = socket( AF_INET, SOCK_STREAM|SOCK_NONBLOCK, 0 );
  if( FD_UNLIKELY( -1==client->sockfd ) ) FD_LOG_ERR(( "socket() failed (%d-%s)", errno, fd_io_strerror( errno ) ));

  struct epoll_event ev = { .events = EPOLLIN|EPOLLOUT, .data.fd = client->sockfd };
  if( FD_UNLIKELY( -1==epoll_ctl( client->epoll_fd, EPOLL_CTL_ADD, client->sockfd, &ev ) ) ) FD_LOG_ERR(( "epoll_ctl(ADD,sockfd) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  client->epoll_out_armed = 1;

  struct sockaddr_in addr;
  fd_memset( &addr, 0, sizeof( addr ) );
  addr.sin_family = AF_INET;
  addr.sin_port   = fd_ushort_bswap( client->server_tcp_port );
  addr.sin_addr.s_addr = ip4_addr;

  int tcp_nodelay = 1;
  if( FD_UNLIKELY( -1==setsockopt( client->sockfd, SOL_TCP, TCP_NODELAY, &tcp_nodelay, sizeof(int) ) ) ) FD_LOG_ERR(( "setsockopt failed (%d-%s)", errno, fd_io_strerror( errno ) ));
  if( FD_UNLIKELY( -1==setsockopt( client->sockfd, SOL_SOCKET, SO_SNDBUF, &client->so_sndbuf, sizeof(int) ) ) ) FD_LOG_ERR(( "setsockopt(SOL_SOCKET,SO_SNDBUF,%i) failed (%i-%s)", client->so_sndbuf, errno, fd_io_strerror( errno ) ));

  if( FD_UNLIKELY( -1==connect( client->sockfd, fd_type_pun_const( &addr ), sizeof(struct sockaddr_in) ) && errno!=EINPROGRESS ) ) {
    disconnect( client, now, DISCONNECT_REASON_CONNECT_FAILED, errno, 1 );
    return;
  }

  if( client->use_tls ) {
    fd_tls_t * tls = client->tls;
    if( FD_UNLIKELY( !fd_rng_secure( tls->kex_private_key, 32UL ) ) ) FD_LOG_CRIT(( "fd_rng_secure failed" ));
    fd_x25519_public( tls->kex_public_key, tls->kex_private_key );
    fd_tlsrec_conn_init( client->tls_conn, tls, 0 );
  }

  fd_grpc_client_reset( client->grpc_client );

  client->state = FD_EVENT_CLIENT_STATE_CONNECTING;
  client->connecting.connect_deadline = now+(long)1L*(long)1e9; /* 1 second to connect */
}

static int
fd_event_client_try_send_authenticate( fd_event_client_t * client,
                                       long                now ) {
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( client->grpc_client ) ) ) return 0;
  if( FD_UNLIKELY( fd_grpc_client_request_stream_busy( client->grpc_client ) ) ) return 0;

  fd_pb_encoder_t auth_req[1];
  uchar buffer[ 256UL ];
  fd_pb_encoder_init( auth_req, buffer, sizeof(buffer) );

  fd_pb_push_bytes( auth_req, 1U, client->identity_pubkey, 32UL );
  fd_pb_push_string( auth_req, 2U, client->client_version, strlen( client->client_version ) );
  fd_pb_push_string( auth_req, 3U, client->commit_hash, strlen( client->commit_hash ) );
  fd_pb_push_bytes( auth_req, 4U, client->genesis_hash, 32UL );
  fd_pb_push_uint64( auth_req, 5U, client->shred_version );
  fd_pb_push_uint64( auth_req, 6U, client->instance_id );
  fd_pb_push_uint64( auth_req, 7U, client->machine_id );
  fd_pb_push_uint64( auth_req, 8U, client->boot_id );
  fd_pb_push_string( auth_req, 9U, client->action, strlen( client->action ) );
  fd_pb_push_uint64( auth_req, 10U, FD_EVENT_CLIENT_PROTOCOL_VERSION );

  fd_grpc_h2_stream_t * stream = fd_grpc_client_request_start(
      client->grpc_client,
      "/events.v1.EventService/Authenticate", strlen("/events.v1.EventService/Authenticate"),
      FD_EVENT_CLIENT_REQ_CTX_AUTHENTICATE,
      buffer, fd_pb_encoder_out_sz( auth_req ),
      NULL, 0UL,
      0 /* not streaming */ );

  FD_TEST_CRIT( stream );

  fd_grpc_client_deadline_set( stream, FD_GRPC_DEADLINE_HEADER, now+(long)2e9 );
  fd_grpc_client_deadline_set( stream, FD_GRPC_DEADLINE_RX_END, now+(long)2e9 );

  client->auth_send_pending = 0;
  FD_LOG_INFO(( "Requesting auth challenge from event server " FD_IP4_ADDR_FMT ":%u (%.*s)",
                FD_IP4_ADDR_FMT_ARGS( client->server_ip4_addr ), client->server_tcp_port,
                (int)client->server_fqdn_len, client->server_fqdn ));
  return 1;
}

static void
fd_event_client_grpc_conn_established( void * app_ctx ) {
  fd_event_client_t * client = app_ctx;

  long now = client->now;
  client->state             = FD_EVENT_CLIENT_STATE_AUTHENTICATING;
  client->auth_deadline     = now + (long)2e9;
  client->auth_send_pending = 1;

  fd_event_client_try_send_authenticate( client, now );
}

static void
fd_event_client_handle_auth_challenge_resp( fd_event_client_t * client,
                                            void const *        protobuf,
                                            ulong               protobuf_sz ) {
  fd_pb_inbuf_t inbuf[1];
  fd_pb_inbuf_init( inbuf, protobuf, protobuf_sz );

  /* challenge (1) and optional max_stream_body (2), in any order */
  uchar const * challenge = NULL;
  ulong         body_cap  = FD_EVENT_CLIENT_STREAM_BODY_CAP;
  while( fd_pb_inbuf_sz( inbuf ) ) {
    fd_pb_tlv_t tlv;
    if( FD_UNLIKELY( !fd_pb_tlv_read( inbuf, &tlv ) ) ) {
      FD_LOG_WARNING(( "Failed to parse auth challenge response" ));
      client->defer_disconnect = DISCONNECT_REASON_AUTH_FAILED;
      return;
    }
    if( tlv.field_id==1U && tlv.wire_type==FD_PB_WIRE_TYPE_LEN ) {
      if( FD_UNLIKELY( tlv.len!=FD_EVENT_CLIENT_TOKEN_SZ || fd_pb_inbuf_sz( inbuf )<tlv.len ) ) {
        FD_LOG_WARNING(( "Invalid challenge token size: %lu bytes (expected %lu)", tlv.len, FD_EVENT_CLIENT_TOKEN_SZ ));
        client->defer_disconnect = DISCONNECT_REASON_AUTH_FAILED;
        return;
      }
      challenge = inbuf->cur;
      inbuf->cur += tlv.len;
    } else if( tlv.field_id==2U && tlv.wire_type==FD_PB_WIRE_TYPE_VARINT ) {
      body_cap = fd_ulong_min( tlv.varint, UINT_MAX );
    } else {
      FD_LOG_WARNING(( "Unexpected field in auth challenge response" ));
      client->defer_disconnect = DISCONNECT_REASON_AUTH_FAILED;
      return;
    }
  }
  if( FD_UNLIKELY( !challenge ) ) {
    FD_LOG_WARNING(( "Missing challenge in auth challenge response" ));
    client->defer_disconnect = DISCONNECT_REASON_AUTH_FAILED;
    return;
  }
  if( FD_UNLIKELY( body_cap<client->grpc_client->pb_tx_max+FD_EVENT_CLIENT_STREAM_BODY_MARGIN ) ) {
    FD_LOG_WARNING(( "telemetry server stream body cap %lu is below the largest event (%lu)", body_cap, client->grpc_client->pb_tx_max ));
    client->defer_disconnect = DISCONNECT_REASON_AUTH_FAILED;
    return;
  }
  client->stream_body_max = body_cap-FD_EVENT_CLIENT_STREAM_BODY_MARGIN;

  ulong challenge_len = FD_EVENT_CLIENT_TOKEN_SZ;
  uchar challenge_token[ FD_EVENT_CLIENT_TOKEN_SZ ];
  memcpy( challenge_token, challenge, challenge_len );

  uchar sign_request[ 100UL + FD_EVENT_CLIENT_TOKEN_SZ ];
  static char const sign_prefix[ 100 ] =
    "                                "  /* 32 spaces */
    "                                "  /* 32 spaces */
    "Firedancer event challenge-response";
  memcpy( sign_request,     sign_prefix,     sizeof(sign_prefix) );
  memcpy( sign_request+100, challenge_token, challenge_len       );

  uchar signature[ 64UL ];
  fd_keyguard_client_sign( client->keyguard_client,
                           signature,
                           sign_request, 100UL+challenge_len,
                           FD_KEYGUARD_SIGN_TYPE_ED25519 );

  /* Build "hex(challenge_token).hex(signature)" for the bearer token. */
  fd_hex_encode( client->auth_bearer, challenge_token, FD_EVENT_CLIENT_TOKEN_SZ );
  client->auth_bearer[ 2UL*FD_EVENT_CLIENT_TOKEN_SZ ] = '.';
  fd_hex_encode( client->auth_bearer + 2UL*FD_EVENT_CLIENT_TOKEN_SZ+1UL, signature, 64UL );
  client->auth_bearer_len = 2UL*FD_EVENT_CLIENT_TOKEN_SZ + 1UL + 2UL*64UL;
  client->auth_bearer[ client->auth_bearer_len ] = '\0';

  if( FD_LIKELY( client->state==FD_EVENT_CLIENT_STATE_CONNECTED ) ) return; /* stream rotation */

  client->event_stream = NULL;
  client->metrics.transport_success_cnt++;
  client->state = FD_EVENT_CLIENT_STATE_CONNECTED;
  client->connected.connected_timestamp = client->now;
  client->connect_fail_logged = 0;
  FD_LOG_NOTICE(( "connected to telemetry server %s%s://%.*s:%u%s",
                  fd_log_style_bold(), client->use_tls ? "https" : "http",
                  (int)client->server_fqdn_len, client->server_fqdn, client->server_tcp_port,
                  fd_log_style_normal() ));
}

static void
fd_event_client_grpc_conn_dead( void * app_ctx,
                                uint   h2_err,
                                int    closed_by ) {
  fd_event_client_t * client = app_ctx;
  FD_LOG_WARNING(( "telemetry connection closed %s %s(%u-%s)%s",
                   closed_by ? "by peer" : "due to error",
                   fd_log_style_dim(), h2_err, fd_h2_strerror( h2_err ), fd_log_style_normal() ));
  client->defer_disconnect = DISCONNECT_REASON_PEER_CLOSED;
}

static void
fd_event_client_grpc_tx_complete( void * app_ctx,
                                  ulong  request_ctx ) {
  (void)app_ctx; (void)request_ctx;
}

void
fd_event_client_grpc_rx_start( void * app_ctx,
                               ulong  request_ctx ) {
  (void)app_ctx; (void)request_ctx;
}

static void
ack_apply( fd_event_client_t * client,
           ulong               nonce_ack ) {
  client->metrics.last_acked_id = nonce_ack;
  if( FD_UNLIKELY( -1==fd_circq_pop_until( client->circq, nonce_ack ) ) ) {
    FD_LOG_WARNING(( "Event gRPC rx msg: invalid cursor ack %lu", nonce_ack ));
    client->defer_disconnect = DISCONNECT_REASON_INVALID_CURSOR;
  }
}

static void
drain_end( fd_event_client_t * client ) {
  client->drain_gen = 0UL;
  if( FD_UNLIKELY( client->held_ack!=ULONG_MAX ) ) ack_apply( client, client->held_ack );
  client->held_ack = ULONG_MAX;
}

static void
fd_event_client_handle_stream_events_resp( fd_event_client_t * client,
                                           void const *        protobuf,
                                           ulong               protobuf_sz,
                                           ulong               request_ctx ) {
  fd_pb_inbuf_t inbuf[1];
  fd_pb_inbuf_init( inbuf, protobuf, protobuf_sz );

  ulong nonce_ack = 0UL;
  if( FD_LIKELY( protobuf_sz ) ) {
    fd_pb_tlv_t event_id;
    if( FD_UNLIKELY( !fd_pb_tlv_read( inbuf, &event_id ) ||
                     event_id.field_id!=1U /* event_id */ ||
                     event_id.wire_type!=FD_PB_WIRE_TYPE_VARINT ) ) {
      FD_LOG_WARNING(( "Event gRPC rx msg: invalid Protobuf" ));
      client->defer_disconnect = DISCONNECT_REASON_INVALID_PROTOBUF;
      return;
    }
    nonce_ack = event_id.varint;

    if( FD_UNLIKELY( fd_pb_inbuf_sz( inbuf ) ) ) {
      FD_LOG_WARNING(( "Event gRPC rx msg: trailing data in StreamEventsResponse" ));
      client->defer_disconnect = DISCONNECT_REASON_INVALID_PROTOBUF;
      return;
    }
  }

  client->metrics.events_acked++;
  client->last_response_ns = client->now;
  if( FD_UNLIKELY( client->now-client->connected.connected_timestamp>=10L*(long)1e9 ) ) client->consecutive_failure_count = 0UL; /* responding and stayed up */
  if( FD_UNLIKELY( nonce_ack==ULONG_MAX ) ) return;

  /* Acks are cumulative over the circq, so the new stream's acks would
     also pop events still in flight on the draining stream. */
  ulong gen = request_ctx>>8;
  if( FD_UNLIKELY( client->drain_gen && gen!=client->drain_gen ) ) {
    client->held_ack = nonce_ack;
    return;
  }
  if( FD_UNLIKELY( !client->drain_gen && gen!=client->stream_gen ) ) return; /* stale watermark from a drained stream */

  ack_apply( client, nonce_ack );
  if( FD_UNLIKELY( client->drain_gen && nonce_ack>=client->drain_last ) ) drain_end( client );
}

void
fd_event_client_grpc_rx_msg( void *       app_ctx,
                             void const * protobuf,
                             ulong        protobuf_sz,
                             ulong        request_ctx ) {
  fd_event_client_t * client = app_ctx;

  switch( request_ctx & 0xffUL ) {
    case FD_EVENT_CLIENT_REQ_CTX_AUTHENTICATE:
      fd_event_client_handle_auth_challenge_resp( client, protobuf, protobuf_sz );
      break;
    case FD_EVENT_CLIENT_REQ_CTX_STREAM_EVENTS:
      fd_event_client_handle_stream_events_resp( client, protobuf, protobuf_sz, request_ctx );
      break;
    default:
      FD_LOG_WARNING(( "Unknown request_ctx: %lu, disconnecting", request_ctx ));
      client->defer_disconnect = DISCONNECT_REASON_INVALID_PROTOBUF;
      break;
  }
}

void
fd_event_client_grpc_rx_end( void *                app_ctx,
                             ulong                 request_ctx,
                             fd_grpc_resp_hdrs_t * resp ) {
  fd_event_client_t * client = app_ctx;

  if( FD_UNLIKELY( client->drain_stream && request_ctx==client->drain_stream->request_ctx ) ) {
    client->drain_stream = NULL; /* released by the gRPC client */
    if( FD_LIKELY( !client->drain_gen ) ) return;
    /* Unacked events on the old stream sit behind the cursor: resend
       them by reconnecting. */
    FD_LOG_WARNING(( "telemetry server ended rotated stream before acking it (%lu<%lu)", client->metrics.last_acked_id, client->drain_last ));
    client->defer_disconnect = DISCONNECT_REASON_PEER_CLOSED;
    return;
  }

  if( FD_UNLIKELY( resp->h2_status!=200 ) ) {
    FD_LOG_WARNING(( "telemetry server request failed %s(HTTP status %u)%s", fd_log_style_dim(), resp->h2_status, fd_log_style_normal() ));
    client->defer_disconnect = DISCONNECT_REASON_TRANSPORT_FAILED;
    return;
  }

  resp->grpc_msg_len = (uint)fd_url_unescape( resp->grpc_msg, resp->grpc_msg_len );
  if( !resp->grpc_msg_len ) {
    fd_memcpy( resp->grpc_msg, "unknown error", 13 );
    resp->grpc_msg_len = 13;
  }

  if( FD_UNLIKELY( resp->grpc_status!=FD_GRPC_STATUS_OK ) ) {
    switch( request_ctx & 0xffUL ) {
    case FD_EVENT_CLIENT_REQ_CTX_AUTHENTICATE:
      FD_LOG_WARNING(( "telemetry server authentication failed: %.*s %s(%u-%s)%s",
                       (int)resp->grpc_msg_len, resp->grpc_msg,
                       fd_log_style_dim(), resp->grpc_status, fd_grpc_status_cstr( resp->grpc_status ), fd_log_style_normal() ));
      client->defer_disconnect = DISCONNECT_REASON_AUTH_FAILED;
      return;
    case FD_EVENT_CLIENT_REQ_CTX_STREAM_EVENTS:
      FD_LOG_WARNING(( "telemetry server event stream failed: %.*s %s(%u-%s)%s",
                       (int)resp->grpc_msg_len, resp->grpc_msg,
                       fd_log_style_dim(), resp->grpc_status, fd_grpc_status_cstr( resp->grpc_status ), fd_log_style_normal() ));
      client->defer_disconnect = DISCONNECT_REASON_PEER_CLOSED;
      return;
    default:
      FD_LOG_WARNING(( "telemetry server request failed: %.*s %s(%u-%s)%s",
                       (int)resp->grpc_msg_len, resp->grpc_msg,
                       fd_log_style_dim(), resp->grpc_status, fd_grpc_status_cstr( resp->grpc_status ), fd_log_style_normal() ));
      client->defer_disconnect = DISCONNECT_REASON_TRANSPORT_FAILED;
      return;
    }
  }

  if( (request_ctx & 0xffUL)==FD_EVENT_CLIENT_REQ_CTX_STREAM_EVENTS ) {
    FD_LOG_INFO(( "telemetry server event stream ended gracefully" ));
    client->defer_disconnect = DISCONNECT_REASON_PEER_CLOSED;
  }

  if( FD_UNLIKELY( (request_ctx & 0xffUL)==FD_EVENT_CLIENT_REQ_CTX_AUTHENTICATE &&
                   client->state==FD_EVENT_CLIENT_STATE_CONNECTED &&
                   !client->event_stream && !client->auth_bearer_len ) ) {
    FD_LOG_WARNING(( "telemetry server ended authentication without a challenge" ));
    client->defer_disconnect = DISCONNECT_REASON_AUTH_FAILED;
  }
}

void
fd_event_client_grpc_rx_timeout( void * app_ctx,
                                 ulong  request_ctx,
                                 int    deadline_kind FD_PARAM_UNUSED ) {
  fd_event_client_t * client = (fd_event_client_t *)app_ctx;
  if( FD_UNLIKELY( client->drain_stream && request_ctx==client->drain_stream->request_ctx ) ) {
    client->drain_stream = NULL; /* released by the gRPC client */
    if( FD_LIKELY( !client->drain_gen ) ) return;
  }
  FD_LOG_WARNING(( "Event gRPC rx timeout" ));
  client->defer_disconnect = DISCONNECT_REASON_TRANSPORT_FAILED;
  client->event_stream     = NULL;
}

static void
fd_event_client_grpc_ping_ack( void * app_ctx ) {
  (void)app_ctx;
  FD_LOG_WARNING(( "Event gRPC ping ack" ));
}

static long
pace_refill( fd_event_client_t * client,
             long                now ) {
  ulong   rate  = (ulong)client->tx_byte_rate;
  long    dt    = fd_long_max( now-client->tx_tokens_ns, 0L );
  uint128 avail = (uint128)(ulong)dt*rate/1000000000UL;
  ulong   room  = (ulong)( FD_EVENT_CLIENT_TX_BURST-client->tx_tokens );
  long    grant = (long)( avail<room ? (ulong)avail : room );
  client->tx_tokens   += grant;
  client->tx_tokens_ns = client->tx_tokens==FD_EVENT_CLIENT_TX_BURST ? now : client->tx_tokens_ns+(long)( ( (uint128)(ulong)grant*1000000000UL+rate-1UL )/rate );
  return client->tx_tokens;
}


static void
zstd_emit( fd_event_client_t * client,
           long                now,
           int *               charge_busy,
           ZSTD_EndDirective   mode ) {
  ZSTD_inBuffer in = { .src = NULL, .size = 0UL, .pos = 0UL };
  ulong rem = ZSTD_compressStream2( client->zst, &client->zout, &in, mode );
  if( FD_UNLIKELY( ZSTD_isError( rem ) || rem ) ) FD_LOG_CRIT(( "ZSTD_compressStream2 failed: %s", ZSTD_isError( rem ) ? ZSTD_getErrorName( rem ) : "output full" ));
  if( mode==ZSTD_e_end ) client->zframe_open = 0;
  ulong sz = client->zout.pos;
  FD_TEST( fd_grpc_client_stream_send_msg( client->grpc_client, client->event_stream, client->zout.dst, sz ) );
  client->tx_tokens          -= (long)sz;
  client->stream_tx_sz       += sizeof(fd_grpc_hdr_t)+sz;
  client->metrics.events_sent += client->zbatch_cnt;
  client->last_stream_send_ns = now;
  client->zout.pos   = 0UL;
  client->zbatch_raw = 0UL;
  client->zbatch_cnt = 0UL;
  *charge_busy = 1;
}

static void
rotate( fd_event_client_t * client,
        long                now,
        int *               charge_busy ) {
  if( FD_UNLIKELY( client->drain_gen || client->drain_stream ) ) return; /* previous rotation still draining */
  if( FD_UNLIKELY( client->zframe_open ) ) { zstd_emit( client, now, charge_busy, ZSTD_e_end ); return; } /* close once the epilogue is out */
  if( FD_UNLIKELY( !fd_grpc_client_stream_close( client->grpc_client, client->event_stream ) ) ) return;
  FD_LOG_INFO(( "rotating telemetry event stream after %lu bytes", client->stream_tx_sz ));
  fd_grpc_client_deadline_set( client->event_stream, FD_GRPC_DEADLINE_RX_END, now+FD_EVENT_CLIENT_STREAM_DRAIN_NANOS );
  client->drain_stream      = client->event_stream;
  client->event_stream      = NULL;
  client->auth_send_pending = 1;
  if( FD_LIKELY( fd_circq_unsent_cnt( client->circq )<client->circq->cnt ) ) { /* unacked events in flight */
    client->drain_gen  = client->stream_gen;
    client->drain_last = client->circq->cursor_seq-1UL;
  }
  *charge_busy = 1;
}

static void
tx_zstd( fd_event_client_t * client,
         long                now,
         long                tokens,
         int *               charge_busy ) {
  for(;;) {
    ulong next_sz;
    int   has_next = fd_circq_cursor_peek( client->circq, &next_sz );

    if( client->zbatch_cnt && ( !has_next || tokens<=0L ||
                                client->zbatch_raw>=FD_EVENT_CLIENT_ZSTD_BATCH ) ) {
      if( FD_UNLIKELY( now-client->zbatch_ns>=FD_EVENT_CLIENT_ZSTD_FLUSH_NANOS || client->zbatch_raw>=FD_EVENT_CLIENT_ZSTD_BATCH ) ) zstd_emit( client, now, charge_busy, ZSTD_e_flush );
      return;
    }

    if( !has_next ) {
      if( FD_UNLIKELY( now-client->last_stream_send_ns>FD_EVENT_CLIENT_HEARTBEAT_NANOS ) ) {
        if( FD_UNLIKELY( client->stream_tx_sz+sizeof(fd_grpc_hdr_t)>client->stream_body_max ) ) { rotate( client, now, charge_busy ); return; }
        if( FD_LIKELY( fd_grpc_client_stream_send_msg( client->grpc_client, client->event_stream, (uchar const *)"", 0UL ) ) ) {
          client->stream_tx_sz       += sizeof(fd_grpc_hdr_t);
          client->last_stream_send_ns = now;
          *charge_busy = 1;
        }
      }
      return;
    }
    if( FD_UNLIKELY( tokens<=0L ) ) return;

    /* Worst case batch size on the wire with this event */
    ulong raw = client->zbatch_raw + fd_pb_varint64_sz_max + next_sz;
    ulong out = FD_EVENT_CLIENT_ZSTD_OUT_MAX( raw );
    if( FD_UNLIKELY( client->stream_tx_sz+sizeof(fd_grpc_hdr_t)+out>client->stream_body_max ||
                     out>client->zout.size ) ) {
      if( client->zbatch_cnt ) { zstd_emit( client, now, charge_busy, ZSTD_e_flush ); return; }
      if( FD_UNLIKELY( out>client->zout.size ) ) FD_LOG_CRIT(( "%lu byte telemetry event does not fit the %lu byte gRPC buffer", next_sz, client->grpc_client->pb_tx_max ));
      rotate( client, now, charge_busy );
      return;
    }

    ulong msg_sz;
    uchar const * msg = fd_circq_cursor_advance( client->circq, &msg_sz );
    uchar prefix[ fd_pb_varint64_sz_max ];
    ulong prefix_sz = (ulong)( fd_pb_append_varint64( prefix, msg_sz )-prefix );
    ZSTD_inBuffer in0 = { .src = prefix, .size = prefix_sz, .pos = 0UL };
    ZSTD_inBuffer in1 = { .src = msg,    .size = msg_sz,    .pos = 0UL };
    ulong r0 = ZSTD_compressStream2( client->zst, &client->zout, &in0, ZSTD_e_continue );
    ulong r1 = ZSTD_compressStream2( client->zst, &client->zout, &in1, ZSTD_e_continue );
    if( FD_UNLIKELY( ZSTD_isError( r0 ) || ZSTD_isError( r1 ) || in0.pos!=in0.size || in1.pos!=in1.size ) ) FD_LOG_CRIT(( "ZSTD_compressStream2 failed" ));
    if( !client->zbatch_cnt ) client->zbatch_ns = now;
    client->zframe_open = 1;
    client->zbatch_raw += prefix_sz+msg_sz;
    client->zbatch_cnt++;
    *charge_busy = 1;
  }
}

static void
tx( fd_event_client_t * client,
    long                now,
    int *               charge_busy ) {
  FD_TEST( client->state==FD_EVENT_CLIENT_STATE_CONNECTED );

  long tokens = pace_refill( client, now );

  /* Fully acked, but the server has not ended it.  Cancel before
     anything that waits on a stream slot: it may hold the only one. */
  if( FD_UNLIKELY( client->drain_stream && !client->drain_gen ) ) {
    if( FD_UNLIKELY( !fd_grpc_client_stream_cancel( client->grpc_client, client->drain_stream ) ) ) return;
    client->drain_stream = NULL;
    *charge_busy = 1;
    return;
  }

  if( FD_UNLIKELY( client->event_stream && client->grpc_client->request_stream != NULL && client->grpc_client->request_stream!=client->event_stream ) ) return;

  if( FD_UNLIKELY( client->event_stream ) ) {
    if( FD_UNLIKELY( fd_grpc_client_stream_send_is_blocked( client->grpc_client ) ) ) return;
  } else {
    if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( client->grpc_client ) ) ) return;
  }

  if( FD_UNLIKELY( !client->event_stream ) ) {
    if( FD_UNLIKELY( !client->auth_bearer_len ) ) return; /* rotation awaiting a fresh token */
    client->event_stream = fd_grpc_client_request_start(
        client->grpc_client,
        "/events.v1.EventService/StreamEventsZstd", strlen("/events.v1.EventService/StreamEventsZstd"),
        FD_EVENT_CLIENT_REQ_CTX_STREAM_EVENTS | ((client->stream_gen+1UL)<<8),
        NULL, 0UL, /* headers only; first message sent later */
        client->auth_bearer, client->auth_bearer_len,
        1 /* streaming */ );
    FD_TEST_CRIT( client->event_stream );
    client->stream_gen++;
    client->stream_tx_sz    = 0UL;
    client->auth_bearer_len = 0UL;
    FD_TEST( !ZSTD_isError( ZSTD_CCtx_reset( client->zst, ZSTD_reset_session_only ) ) );
    client->zout       = (ZSTD_outBuffer){ .dst = client->grpc_client->pb_tx+sizeof(fd_grpc_hdr_t), .size = client->grpc_client->pb_tx_max-sizeof(fd_grpc_hdr_t), .pos = 0UL };
    client->zbatch_raw  = 0UL;
    client->zbatch_cnt  = 0UL;
    client->zframe_open = 0;
    fd_grpc_client_deadline_set( client->event_stream, FD_GRPC_DEADLINE_HEADER, now+(long)10e9 /* 10s */ );
    client->last_stream_send_ns = now;
    client->last_response_ns    = now;
    *charge_busy = 1;
    return;
  }

  tx_zstd( client, now, tokens, charge_busy );
}

static void
epoll_out( fd_event_client_t * client,
           int                 want ) {
  if( FD_UNLIKELY( client->sockfd<0 ) ) return;
  if( FD_LIKELY( want==client->epoll_out_armed ) ) return;
  struct epoll_event ev = { .events = EPOLLIN | (want ? EPOLLOUT : 0U), .data.fd = client->sockfd };
  if( FD_UNLIKELY( -1==epoll_ctl( client->epoll_fd, EPOLL_CTL_MOD, client->sockfd, &ev ) ) ) FD_LOG_ERR(( "epoll_ctl(MOD,sockfd) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  client->epoll_out_armed = want;
}

long
fd_event_client_next_deadline( fd_event_client_t const * client,
                               long                      now ) {
  if( FD_UNLIKELY( !client->has_genesis_hash || !client->has_shred_version ) ) return LONG_MAX; /* frag-driven */

  switch( client->state ) {
  case FD_EVENT_CLIENT_STATE_DISCONNECTED:
    if( FD_UNLIKELY( client->dns_pending && !client->has_server_ip4_addr ) ) return fd_long_max( fd_adns_next_deadline( client->adns ), now );
    return fd_long_max( client->disconnected.reconnect_deadline, now );
  case FD_EVENT_CLIENT_STATE_CONNECTING:
    /* Completion/failure arrives as an EPOLLOUT/EPOLLERR event. */
    if( FD_UNLIKELY( client->dns_pending ) ) return fd_long_min( client->connecting.connect_deadline, fd_adns_next_deadline( client->adns ) );
    return client->connecting.connect_deadline;
  default: break;
  }

  /* Decrypted TLS bytes buffered in the gRPC client do not make the fd
     readable: drain now or they wait for the next unrelated event.
     Except while TX is blocked: then they are held because the HTTP/2
     rings are full behind the parked send, and only the EPOLLOUT armed
     for that send can make progress. */
  if( FD_UNLIKELY( client->use_tls &&
                   fd_grpc_client_tls_rx_pending( client->grpc_client ) &&
                   !fd_grpc_client_tls_tx_pending( client->grpc_client ) ) ) return now;

  long deadline = fd_grpc_client_next_deadline( client->grpc_client );
  if( FD_UNLIKELY( client->state==FD_EVENT_CLIENT_STATE_AUTHENTICATING ) ) deadline = fd_long_min( deadline, client->auth_deadline );
  if( FD_UNLIKELY( client->auth_send_pending && !fd_grpc_client_request_is_blocked( client->grpc_client ) ) ) deadline = now;
  if( FD_LIKELY( client->state==FD_EVENT_CLIENT_STATE_CONNECTED && client->event_stream ) ) {
    long send_deadline = client->last_stream_send_ns+FD_EVENT_CLIENT_HEARTBEAT_NANOS;
    if( FD_UNLIKELY( client->tx_tokens<=0L && fd_circq_unsent_cnt( client->circq ) ) ) { /* paced: no heartbeat until tokens return */
      ulong rate = (ulong)client->tx_byte_rate;
      send_deadline = client->tx_tokens_ns + (long)( ( (uint128)(ulong)(1L-client->tx_tokens)*1000000000UL+rate-1UL )/rate );
    }
    deadline = fd_long_min( deadline, fd_long_min( client->last_response_ns+FD_EVENT_CLIENT_RESPONSE_TIMEOUT_NANOS, send_deadline ) );
    if( FD_UNLIKELY( client->stall_since ) ) deadline = fd_long_min( deadline, client->stall_since+FD_EVENT_CLIENT_CREDIT_STALL_NANOS );
    if( FD_UNLIKELY( client->zbatch_cnt ) ) deadline = fd_long_min( deadline, client->zbatch_ns+FD_EVENT_CLIENT_ZSTD_FLUSH_NANOS );
  }
  if( FD_UNLIKELY( client->dns_pending ) ) deadline = fd_long_min( deadline, fd_adns_next_deadline( client->adns ) );
  return deadline;
}

static int
credit_stall_check( fd_event_client_t * client,
                    long                now ) {
  ulong rem = fd_grpc_client_tx_starved( client->grpc_client );
  if( FD_LIKELY( !rem ) ) {
    client->stall_since = 0L;
    return 0;
  }

  if( !client->stall_since || rem!=client->stall_rem || client->metrics.events_sent!=client->stall_events_sent ||
      client->metrics.last_acked_id!=client->stall_acked_id ) {
    client->stall_since       = now;
    client->stall_rem         = rem;
    client->stall_events_sent = client->metrics.events_sent;
    client->stall_acked_id    = client->metrics.last_acked_id;
    return 0;
  }
  if( FD_LIKELY( now-client->stall_since<=FD_EVENT_CLIENT_CREDIT_STALL_NANOS ) ) return 0;
  FD_LOG_WARNING(( "telemetry server stopped granting flow-control credit for over %ld seconds, reconnecting", FD_EVENT_CLIENT_CREDIT_STALL_NANOS/(long)1e9 ));
  client->metrics.credit_stall_cnt++;
  disconnect( client, now, DISCONNECT_REASON_TIMEOUT, 0, 1 );
  return 1;
}

static void
poll1( fd_event_client_t * client,
       long                now,
       int *               charge_busy ) {
  if( FD_UNLIKELY( !client->has_genesis_hash || !client->has_shred_version ) ) return;

  if( FD_UNLIKELY( client->dns_pending ) ) dns_poll( client, now );
  if( FD_UNLIKELY( client->state==FD_EVENT_CLIENT_STATE_DISCONNECTED ) ) reconnect( client, now, charge_busy );
  if( FD_UNLIKELY( client->state==FD_EVENT_CLIENT_STATE_CONNECTING ) ) {
    if( FD_UNLIKELY( now>client->connecting.connect_deadline ) ) {
      disconnect( client, now, DISCONNECT_REASON_TIMEOUT, 0, 1 );
      return;
    }
  }
  /* Check auth handshake timeout */
  if( FD_UNLIKELY( client->state==FD_EVENT_CLIENT_STATE_AUTHENTICATING && now>client->auth_deadline ) ) {
    FD_LOG_WARNING(( "auth handshake timed out" ));
    client->metrics.handshake_timeout_cnt++;
    disconnect( client, now, DISCONNECT_REASON_TIMEOUT, 0, 1 );
    return;
  }
  if( FD_LIKELY( client->state!=FD_EVENT_CLIENT_STATE_DISCONNECTED ) ) {
    int rxtx_err;
    if( client->use_tls )
      rxtx_err = fd_grpc_client_rxtx_tls( client->grpc_client, client->tls_conn, client->sockfd, now, charge_busy );
    else
      rxtx_err = fd_grpc_client_rxtx_socket( client->grpc_client, client->sockfd, now, charge_busy );
    if( FD_UNLIKELY( -1==rxtx_err ) ) {
      disconnect( client, now, DISCONNECT_REASON_TRANSPORT_FAILED, errno, 1 );
      return;
    }
  }

  if( FD_UNLIKELY( client->defer_disconnect!=INT_MAX ) ) {
    int reason = client->defer_disconnect;
    if( reason==DISCONNECT_REASON_AUTH_FAILED ) client->metrics.auth_fail_cnt++;
    if( reason==DISCONNECT_REASON_INVALID_PROTOBUF ) client->metrics.invalid_msg_cnt++;
    disconnect( client, now, reason, 0, 1 );
    return;
  }

  if( FD_UNLIKELY( client->auth_send_pending ) ) fd_event_client_try_send_authenticate( client, now );

  if( FD_LIKELY( client->state==FD_EVENT_CLIENT_STATE_CONNECTED ) ) {
    if( FD_UNLIKELY( client->event_stream && now-client->last_response_ns>FD_EVENT_CLIENT_RESPONSE_TIMEOUT_NANOS ) ) {
      FD_LOG_WARNING(( "no response from telemetry server in over %ld seconds", FD_EVENT_CLIENT_RESPONSE_TIMEOUT_NANOS/(long)1e9 ));
      disconnect( client, now, DISCONNECT_REASON_TIMEOUT, 0, 1 );
      return;
    }
    if( FD_UNLIKELY( credit_stall_check( client, now ) ) ) return;
    tx( client, now, charge_busy );
  }
}

static int
tx_flush( fd_event_client_t * client,
          long                now ) {
  if( FD_LIKELY( client->state==FD_EVENT_CLIENT_STATE_DISCONNECTED || !fd_grpc_client_tx_pending( client->grpc_client ) ) ) return 0;
  int flush_err = client->use_tls ? fd_grpc_client_tls_flush     ( client->grpc_client, client->sockfd )
                                  : fd_grpc_client_tx_flush_socket( client->grpc_client, client->sockfd );
  if( FD_UNLIKELY( -1==flush_err ) ) {
    disconnect( client, now, DISCONNECT_REASON_TRANSPORT_FAILED, errno, 1 );
    return -1;
  }
  return 0;
}

void
fd_event_client_poll( fd_event_client_t * client,
                      long                now,
                      int *               charge_busy ) {
  client->now = now;
  poll1( client, now, charge_busy );

  for( ulong i=0UL; i<FD_EVENT_CLIENT_TX_DRAIN_MAX; i++ ) {
    if( FD_UNLIKELY( client->state!=FD_EVENT_CLIENT_STATE_CONNECTED ) ) break;
    if( FD_UNLIKELY( fd_grpc_client_stream_send_is_blocked( client->grpc_client ) ) ) {
      if( FD_UNLIKELY( tx_flush( client, now ) ) ) return;
      if( FD_UNLIKELY( fd_grpc_client_stream_send_is_blocked( client->grpc_client ) ) ) break;
    }
    if( FD_LIKELY( !fd_circq_unsent_cnt( client->circq ) ) ) break;
    if( FD_UNLIKELY( client->tx_tokens<=0L ) ) break;
    int progress = 0;
    tx( client, now, &progress );
    if( FD_UNLIKELY( !progress ) ) break;
    *charge_busy = 1;
  }

  if( FD_UNLIKELY( tx_flush( client, now ) ) ) return;

  /* Arm EPOLLOUT only on write demand: unsent HTTP/2 bytes, or a TLS
     handshake blocked on write (which is also what an in-progress
     TCP connect looks like: the handshake write EAGAINed, and connect
     completion is the writability event).  Anything else leaves an
     idle-writable socket keeping the epoll set ready. */
  int want = fd_grpc_client_tx_pending( client->grpc_client );
  want |= client->use_tls && fd_grpc_client_tls_tx_pending( client->grpc_client );
  epoll_out( client, want );
}

fd_grpc_client_callbacks_t fd_event_client_grpc_callbacks = {
  .conn_established = fd_event_client_grpc_conn_established,
  .conn_dead        = fd_event_client_grpc_conn_dead,
  .tx_complete      = fd_event_client_grpc_tx_complete,
  .rx_start         = fd_event_client_grpc_rx_start,
  .rx_msg           = fd_event_client_grpc_rx_msg,
  .rx_end           = fd_event_client_grpc_rx_end,
  .rx_timeout       = fd_event_client_grpc_rx_timeout,
  .ping_ack         = fd_event_client_grpc_ping_ack,
};
