#define _GNU_SOURCE
#include "fd_sshttp_private.h"
#include "fd_ssarchive.h"

#include "../../../third_party/picohttpparser/picohttpparser.h"
#include "../../../util/log/fd_log.h"
#include "../../../util/fd_util.h"
#include "../../../waltz/http/fd_http.h"
#include "../../../waltz/http/fd_url.h"
#include "../../../ballet/ed25519/fd_x25519.h"

FD_STATIC_ASSERT( FD_HASH_FOOTPRINT==32UL, resolved_hash_sz );

#include <unistd.h>
#include <errno.h>
#include <stdlib.h>

#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/random.h>
#include <netinet/in.h>

_Bool fd_sshttp_fuzz = 0;

static void
fd_sshttp_tls_init( fd_tls_t * tls, fd_sshttp_t * http ) {
  fd_memset( tls, 0, sizeof(fd_tls_t) );

  /* Seed the CSPRNG that fd_tls draws handshake randomness from */

  uchar rng_key[ FD_CHACHA_KEY_SZ ];
  if( FD_UNLIKELY( !fd_rng_secure( rng_key, sizeof(rng_key) ) ) ) FD_LOG_CRIT(( "fd_rng_secure failed" ));
  fd_chacha_rng_init( http->rng, rng_key, FD_CHACHA_RNG_ALGO_CHACHA8 );
  fd_memzero_explicit( rng_key, sizeof(rng_key) );
  tls->rng = http->rng;

  static uchar const alpn[] = { 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
  fd_memcpy( tls->alpn, alpn, sizeof(alpn) );
  tls->alpn_sz = sizeof(alpn);

  tls->quic = 0;

  tls->ca_store = &http->ca_store;
}

static int
http_init_tls( fd_sshttp_t * http ) {
  ulong hostname_len = strlen( http->hostname );
  if( FD_UNLIKELY( hostname_len >= sizeof(http->tls.server_name) ) ) {
    FD_LOG_WARNING(( "hostname too long for SNI: %s", http->hostname ));
    return -1;
  }
  fd_memcpy( http->tls.server_name, http->hostname, hostname_len );
  http->tls.server_name[ hostname_len ] = '\0';
  http->tls.server_name_len = (ushort)hostname_len;

  /* Generate a fresh ephemeral X25519 key for this handshake */

  if( FD_UNLIKELY( !fd_rng_secure( http->tls.kex_private_key, 32UL ) ) ) FD_LOG_CRIT(( "fd_rng_secure failed" ));
  fd_x25519_public( http->tls.kex_public_key, http->tls.kex_private_key );

  fd_tlsrec_conn_init( &http->tls_conn, &http->tls, 0 );
  fd_tlsrec_sock_init( http->tls_sock );

  return 0;
}

static int
http_connect_tls( fd_sshttp_t * http,
                  long          now ) {
  if( FD_UNLIKELY( now > http->deadline ) ) {
    FD_LOG_WARNING(( "TLS handshake timeout" ));
    fd_sshttp_cancel( http );
    return FD_SSHTTP_ADVANCE_ERROR;
  }

  /* Flush any buffered outgoing data (e.g., ClientHello from a
     previous call where the TCP connect was still in progress). */

  int flush = fd_tlsrec_sock_flush( http->tls_sock, http->sockfd );
  if( flush<0 ) { fd_sshttp_cancel( http ); return FD_SSHTTP_ADVANCE_ERROR; }
  if( flush>0 ) return FD_SSHTTP_ADVANCE_AGAIN;

  /* Drive the TLS handshake */

  ulong tcp_rx_sz;
  int err = fd_tlsrec_sock_rx( http->tls_sock, &http->tls_conn, http->sockfd, &tcp_rx_sz );
  if( FD_UNLIKELY( err ) ) {
    if( err==FD_TLSREC_SOCK_ERR_EOF ) {
      FD_LOG_WARNING(( "peer " FD_IP4_ADDR_FMT ":%hu closed the connection during TLS handshake",
                       FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
    } else {
      FD_LOG_WARNING(( "TLS handshake failed (%d-%s)", err, fd_tlsrec_sock_strerror( err ) ));
    }
    fd_sshttp_cancel( http );
    return FD_SSHTTP_ADVANCE_ERROR;
  }

  /* Transition to request state once handshake completes */

  if( fd_tlsrec_conn_is_ready( &http->tls_conn ) ) {
    http->state    = FD_SSHTTP_STATE_REQ;
    http->deadline = now + FD_SSHTTP_DEADLINE_NANOS;
    return FD_SSHTTP_ADVANCE_AGAIN;
  }

  if( fd_tlsrec_conn_is_failed( &http->tls_conn ) ) {
    FD_LOG_WARNING(( "TLS handshake failed" ));
    fd_sshttp_cancel( http );
    return FD_SSHTTP_ADVANCE_ERROR;
  }

  return FD_SSHTTP_ADVANCE_AGAIN;
}

static long
http_send_tls( fd_sshttp_t * http,
               void *        buf,
               ulong         bufsz ) {
  int flush = fd_tlsrec_sock_flush( http->tls_sock, http->sockfd );
  if( flush<0 ) return FD_SSHTTP_ADVANCE_ERROR;
  if( flush>0 ) return FD_SSHTTP_ADVANCE_AGAIN;

  ulong consumed;
  if( FD_UNLIKELY( fd_tlsrec_sock_tx( http->tls_sock, &http->tls_conn, http->sockfd, buf, bufsz, &consumed ) ) )
    return FD_SSHTTP_ADVANCE_ERROR;
  return (long)consumed;
}

static ulong
tls_rx_pop_iov( fd_sshttp_t *        http,
                struct iovec const * iov,
                ulong                iov_cnt ) {
  ulong n = 0UL;
  for( ulong i=0UL; i<iov_cnt; i++ ) {
    ulong sz = fd_tlsrec_sock_rx_pop( http->tls_sock, iov[i].iov_base, iov[i].iov_len );
    n += sz;
    if( sz<iov[i].iov_len ) break;
  }
  return n;
}

static long
http_recv_tls( fd_sshttp_t *        http,
               struct iovec const * iov,
               ulong                iov_cnt ) {

  /* Drain any buffered plaintext from a previous call */

  ulong n = tls_rx_pop_iov( http, iov, iov_cnt );
  if( n ) {
    return (long)n;
  }

  /* Drain pending ciphertext before generating any new records */

  int flush = fd_tlsrec_sock_flush( http->tls_sock, http->sockfd );
  if( flush<0 ) return FD_SSHTTP_ADVANCE_ERROR;
  if( flush>0 ) return FD_SSHTTP_ADVANCE_AGAIN;

  /* Read and decrypt */

  ulong tcp_rx_sz;
  int err = fd_tlsrec_sock_rx( http->tls_sock, &http->tls_conn, http->sockfd, &tcp_rx_sz );
  if( FD_UNLIKELY( err ) ) {
    if( err==FD_TLSREC_SOCK_ERR_EOF ) {
      if( FD_LIKELY( !http->reused ) ) {
        FD_LOG_WARNING(( "peer " FD_IP4_ADDR_FMT ":%hu closed the connection mid-response",
                         FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
      }
    } else if( err==FD_TLSREC_SOCK_ERR_RECV ) {
      if( FD_LIKELY( !http->reused ) ) {
        FD_LOG_WARNING(( "recv() failed (%d-%s) from " FD_IP4_ADDR_FMT ":%hu", errno, fd_io_strerror( errno ),
                         FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
      }
    }
    return FD_SSHTTP_ADVANCE_ERROR;
  }
  if( !tcp_rx_sz ) return FD_SSHTTP_ADVANCE_AGAIN;

  n = tls_rx_pop_iov( http, iov, iov_cnt );
  if( !n ) return FD_SSHTTP_ADVANCE_AGAIN;
  return (long)n;
}

static int
setup_redirect_tls( fd_sshttp_t * http,
                    long          now ) {
  ulong range_start = http->range_start;
  ulong range_end   = http->range_enabled ? http->range_end : ULONG_MAX;
  fd_sshttp_cancel( http );
  if( FD_UNLIKELY( fd_sshttp_init_range( http, http->addr, http->hostname, http->is_https,
                                         http->location, http->location_len,
                                         range_start, range_end, ULONG_MAX, now ) ) ) {
    return FD_SSHTTP_ADVANCE_ERROR;
  }
  return FD_SSHTTP_ADVANCE_AGAIN;
}

void
fd_sshttp_load_ca_store( fd_sshttp_t * sshttp ) {
  if( FD_UNLIKELY( fd_x509_ca_store_load_system( &sshttp->ca_store )<0L ) ) {
    FD_LOG_WARNING(( "No CA certificate bundle found, HTTPS snapshot sources will be refused" ));
    return;
  }
  sshttp->ca_store_loaded = 1;
}

FD_FN_CONST ulong
fd_sshttp_align( void ) {
  return alignof(fd_sshttp_t);
}

FD_FN_CONST ulong
fd_sshttp_footprint( void ) {
  ulong l;
  l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_sshttp_t), sizeof(fd_sshttp_t) );
  return FD_LAYOUT_FINI( l, fd_sshttp_align() );
}

void *
fd_sshttp_new( void * shmem,
               int    epoll_fd ) {
  if( FD_UNLIKELY( !shmem ) ) {
    FD_LOG_WARNING(( "NULL shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, fd_sshttp_align() ) ) ) {
    FD_LOG_WARNING(( "unaligned shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( epoll_fd==-1 ) ) {
    FD_LOG_WARNING(( "invalid epoll_fd" ));
    return NULL;
  }

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  fd_sshttp_t * sshttp = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_sshttp_t), sizeof(fd_sshttp_t) );

  sshttp->state         = FD_SSHTTP_STATE_INIT;
  sshttp->sockfd        = -1;
  sshttp->epoll_fd      = epoll_fd;
  sshttp->epoll_events  = 0U;
  sshttp->path[ 0 ]     = '\0';
  sshttp->path_len      = 0UL;
  sshttp->content_len   = 0UL;
  sshttp->content_read  = 0UL;
  sshttp->total_sz      = 0UL;
  sshttp->range_enabled = 0;
  sshttp->range_start   = 0UL;
  sshttp->range_end     = ULONG_MAX;
  sshttp->is_range_resp  = 0;
  sshttp->accepts_ranges = 0;
  sshttp->keep_alive     = 0;
  sshttp->reused         = 0;
  sshttp->rx_lowat       = 0UL;
  sshttp->rx_parked      = 0;
  fd_cstr_fini( sshttp->snapshot_name );
  sshttp->resolved_slot = 0UL;
  fd_memset( sshttp->resolved_hash, 0, FD_HASH_FOOTPRINT );
  /* Initialize native TLS config */
  fd_tlsrec_sock_init( sshttp->tls_sock );
  fd_sshttp_tls_init( &sshttp->tls, sshttp );

  /* CA trust store — loaded via fd_sshttp_load_ca_store() during
     privileged_init, before the seccomp sandbox locks down. */
  sshttp->ca_store_loaded = 0;

  FD_COMPILER_MFENCE();
  sshttp->magic = FD_SSHTTP_MAGIC;
  FD_COMPILER_MFENCE();

  return (void *)sshttp;
}

fd_sshttp_t *
fd_sshttp_join( void * shhttp ) {
  if( FD_UNLIKELY( !shhttp ) ) {
    FD_LOG_WARNING(( "NULL shhttp" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shhttp, fd_sshttp_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shhttp" ));
    return NULL;
  }

  fd_sshttp_t * sshttp = (fd_sshttp_t *)shhttp;

  if( FD_UNLIKELY( sshttp->magic!=FD_SSHTTP_MAGIC ) ) {
    FD_LOG_WARNING(( "bad magic" ));
    return NULL;
  }

  return sshttp;
}

/* http_init_ssl removed — replaced by http_init_tls (native fd_tls) */

static int
format_request( fd_sshttp_t * http,
                char const *  path,
                ulong         path_len,
                ushort        port_host ) {
  if( FD_UNLIKELY( path_len>=sizeof(http->path) ) ) return 0;
  memmove( http->path, path, path_len );
  http->path[ path_len ] = '\0';
  http->path_len         = path_len;

  char range_hdr[ 64 ];
  if( http->range_enabled ) {
    if( http->range_end==ULONG_MAX ) {
      FD_TEST( fd_cstr_printf_check( range_hdr, sizeof(range_hdr), NULL,
        "Range: bytes=%lu-\r\n", http->range_start ) );
    } else {
      FD_TEST( fd_cstr_printf_check( range_hdr, sizeof(range_hdr), NULL,
        "Range: bytes=%lu-%lu\r\n", http->range_start, http->range_end ) );
    }
  } else {
    range_hdr[ 0 ] = '\0';
  }

  if( FD_LIKELY( http->hostname[0] ) ) {
    return fd_cstr_printf_check( http->request, sizeof(http->request), &http->request_len,
      "GET %.*s HTTP/1.1\r\n"
      "User-Agent: Firedancer\r\n"
      "Accept: */*\r\n"
      "Accept-Encoding: identity\r\n"
      "Host: %s:%u\r\n"
      "%s\r\n",
      (int)path_len, http->path, http->hostname, port_host, range_hdr );
  }
  return fd_cstr_printf_check( http->request, sizeof(http->request), &http->request_len,
    "GET %.*s HTTP/1.1\r\n"
    "User-Agent: Firedancer\r\n"
    "Accept: */*\r\n"
    "Accept-Encoding: identity\r\n"
    "Host: " FD_IP4_ADDR_FMT ":%u\r\n"
    "%s\r\n",
    (int)path_len, http->path, FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), port_host, range_hdr );
}

int
fd_sshttp_init_range( fd_sshttp_t * http,
                      fd_ip4_port_t addr,
                      char const *  hostname,
                      int           is_https,
                      char const *  path,
                      ulong         path_len,
                      ulong         range_start,
                      ulong         range_end,
                      ulong         hops,
                      long          now ) {
  FD_TEST( http->state==FD_SSHTTP_STATE_INIT );
  FD_TEST( range_end==ULONG_MAX || range_start<=range_end );

  ulong hostname_len = strnlen( hostname, sizeof(http->hostname) );
  if( FD_UNLIKELY( hostname_len==sizeof(http->hostname) ) ) {
    FD_LOG_WARNING(( "snapshot hostname too long" ));
    return -1;
  }
  /* Redirects reinitialize using our own hostname buffer. */
  memmove( http->hostname, hostname, hostname_len+1UL );
  http->is_https = is_https;

  if( FD_LIKELY( is_https ) ) {
    if( FD_UNLIKELY( !http->ca_store_loaded ) ) {
      FD_LOG_WARNING(( "Refusing HTTPS snapshot download from %s: no CA trust store loaded", hostname ));
      return -1;
    }
    if( FD_UNLIKELY( http_init_tls( http ) ) ) return -1;
  }

  if( hops!=ULONG_MAX ) {
    http->hops = hops;
    fd_cstr_fini( http->snapshot_name );
    http->resolved_slot = 0UL;
    fd_memset( http->resolved_hash, 0, FD_HASH_FOOTPRINT );
  }

  http->addr           = addr;
  http->range_enabled  = (range_end!=ULONG_MAX) || (range_start>0UL);
  http->range_start    = range_start;
  http->range_end      = range_end;
  http->is_range_resp  = 0;
  http->accepts_ranges = 0;
  http->keep_alive     = 0;
  http->reused         = 0;
  http->request_sent   = 0UL;
  if( FD_UNLIKELY( !format_request( http, path, path_len, fd_ushort_bswap( addr.port ) ) ) ) {
    FD_LOG_WARNING(( "HTTP request too long for %.*s", (int)path_len, path ));
    return -1;
  }

  http->response_len = 0UL;
  http->content_len  = 0UL;
  http->content_read = 0UL;
  http->total_sz     = 0UL;
  http->rx_lowat     = 0UL;
  http->rx_parked    = 0;

  http->sockfd = socket( AF_INET, SOCK_STREAM|SOCK_NONBLOCK, 0 );
  if( FD_UNLIKELY( -1==http->sockfd ) ) {
    FD_LOG_WARNING(( "socket() failed (%d-%s) for " FD_IP4_ADDR_FMT ":%hu", errno, fd_io_strerror( errno ),
                     FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
    return -1;
  }

  int so_rcvbuf = (int)FD_SSHTTP_SO_RCVBUF;
  if( FD_UNLIKELY( -1==setsockopt( http->sockfd, SOL_SOCKET, SO_RCVBUF, &so_rcvbuf, sizeof(int) ) ) ) {
    FD_LOG_ERR(( "setsockopt(SOL_SOCKET,SO_RCVBUF,%i) failed (%i-%s)", so_rcvbuf, errno, fd_io_strerror( errno ) ));
  }

  struct sockaddr_in addr_in = {
    .sin_family = AF_INET,
    .sin_port   = addr.port,
    .sin_addr   = { .s_addr = addr.addr }
  };

  if( FD_LIKELY( -1==connect( http->sockfd, fd_type_pun_const( &addr_in ), sizeof(addr_in) ) ) ) {
    if( FD_UNLIKELY( errno!=EINPROGRESS ) ) {
      FD_LOG_WARNING(( "connect() failed (%d-%s) to " FD_IP4_ADDR_FMT ":%hu", errno, fd_io_strerror( errno ),
                       FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
      if( FD_UNLIKELY( -1==close( http->sockfd ) ) ) FD_LOG_ERR(( "close() failed (%d-%s) for " FD_IP4_ADDR_FMT ":%hu", errno, fd_io_strerror( errno ),
                                                                  FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
      http->sockfd = -1;
      return -1;
    }
  }

  http->epoll_events = EPOLLIN|EPOLLOUT;
  struct epoll_event ev = { .events = http->epoll_events, .data.fd = http->sockfd };
  if( FD_UNLIKELY( -1==epoll_ctl( http->epoll_fd, EPOLL_CTL_ADD, http->sockfd, &ev ) ) ) FD_LOG_ERR(( "epoll_ctl(ADD) failed (%d-%s)", errno, fd_io_strerror( errno ) ));

  if( FD_LIKELY( is_https ) ) {
    http->state    = FD_SSHTTP_STATE_CONNECT;
    http->deadline = now + FD_SSHTTP_DEADLINE_NANOS;
  } else {
    http->state    = FD_SSHTTP_STATE_REQ;
    http->deadline = now + FD_SSHTTP_DEADLINE_NANOS;
  }

  return 0;
}

int
fd_sshttp_init( fd_sshttp_t * http,
                fd_ip4_port_t addr,
                char const *  hostname,
                int           is_https,
                char const *  path,
                ulong         path_len,
                ulong         hops,
                long          now ) {
  return fd_sshttp_init_range( http, addr, hostname, is_https, path, path_len, 0UL, ULONG_MAX, hops, now );
}

static void
rx_lowat_reset( fd_sshttp_t * http );

static int
send_request( fd_sshttp_t * http,
              long          now );

/* epoll_sync keeps the inner epoll registration in sync with http's
   state: active sockets register EPOLLIN (plus EPOLLOUT only while
   sending), while idle keep-alive sockets are removed completely so a
   peer reset/hangup (EPOLLERR/EPOLLHUP, which epoll delivers even for
   a zero interest mask) cannot spin the waker and snapld tiles. */

static void
epoll_sync( fd_sshttp_t * http ) {
  if( FD_UNLIKELY( http->sockfd==-1 ) ) return;
  if( FD_UNLIKELY( http->state==FD_SSHTTP_STATE_KEEPALIVE ) ) {
    if( FD_LIKELY( http->epoll_events ) ) {
      if( FD_UNLIKELY( -1==epoll_ctl( http->epoll_fd, EPOLL_CTL_DEL, http->sockfd, NULL ) ) ) {
        FD_LOG_ERR(( "epoll_ctl(DEL) failed (%d-%s)", errno, fd_io_strerror( errno ) ));
      }
      http->epoll_events = 0U;
    }
    return;
  }
  int  out    = http->state==FD_SSHTTP_STATE_REQ || (http->is_https && fd_tlsrec_sock_tx_pending( http->tls_sock ));
  uint events = EPOLLIN | (out ? EPOLLOUT : 0U);
  if( FD_UNLIKELY( !http->epoll_events ) ) {
    struct epoll_event ev = { .events = events, .data.fd = http->sockfd };
    if( FD_UNLIKELY( -1==epoll_ctl( http->epoll_fd, EPOLL_CTL_ADD, http->sockfd, &ev ) ) ) {
      FD_LOG_ERR(( "epoll_ctl(ADD) failed (%d-%s)", errno, fd_io_strerror( errno ) ));
    }
    http->epoll_events = events;
  } else if( FD_UNLIKELY( events!=http->epoll_events ) ) {
    struct epoll_event ev = { .events = events, .data.fd = http->sockfd };
    if( FD_UNLIKELY( -1==epoll_ctl( http->epoll_fd, EPOLL_CTL_MOD, http->sockfd, &ev ) ) ) {
      FD_LOG_ERR(( "epoll_ctl(MOD) failed (%d-%s)", errno, fd_io_strerror( errno ) ));
    }
    http->epoll_events = events;
  }
}

int
fd_sshttp_next_range( fd_sshttp_t * http,
                      ulong         range_start,
                      ulong         range_end,
                      long          now ) {
  FD_TEST( (range_end==ULONG_MAX && range_start>0UL) || (range_end!=ULONG_MAX && range_start<=range_end) );
  if( FD_LIKELY( http->state==FD_SSHTTP_STATE_KEEPALIVE && http->sockfd!=-1 ) ) {
    rx_lowat_reset( http );
    http->range_enabled  = 1;
    http->range_start    = range_start;
    http->range_end      = range_end;
    http->is_range_resp  = 0;
    http->accepts_ranges = 0;
    http->keep_alive     = 0;
    http->reused         = 1;
    http->request_sent   = 0UL;
    http->response_len   = 0UL;
    http->content_len    = 0UL;
    http->content_read   = 0UL;
    http->rx_parked      = 0;
    if( FD_UNLIKELY( !format_request( http, http->path, http->path_len, fd_ushort_bswap( http->addr.port ) ) ) ) {
      fd_sshttp_cancel( http );
      return -1;
    }
    http->state    = FD_SSHTTP_STATE_REQ;
    http->deadline = now + FD_SSHTTP_DEADLINE_NANOS;
    if( FD_UNLIKELY( send_request( http, now )==FD_SSHTTP_ADVANCE_ERROR ) ) return -1;
    if( FD_LIKELY( http->sockfd!=-1 && (http->state==FD_SSHTTP_STATE_REQ || http->state==FD_SSHTTP_STATE_RESP) ) ) {
      epoll_sync( http );
    }
    return 0;
  }
  fd_sshttp_cancel( http );
  return fd_sshttp_init_range( http, http->addr, http->hostname, http->is_https,
                               http->path, http->path_len, range_start, range_end, 0UL, now );
}

long
fd_sshttp_deadline( fd_sshttp_t const * http ) {
  switch( http->state ) {
    case FD_SSHTTP_STATE_INIT:
    case FD_SSHTTP_STATE_KEEPALIVE: return LONG_MAX;
    case FD_SSHTTP_STATE_REDIRECT:
    case FD_SSHTTP_STATE_DONE:      return 0L;       /* non-I/O work pending */
    case FD_SSHTTP_STATE_DL:
      /* Body bytes already buffered (response residual or decrypted TLS
         plaintext) or a completed range don't keep the socket readable:
         run now.  Otherwise the caller bounds download progress. */
      if( http->content_read>=http->content_len || http->response_len ||
          (http->is_https && fd_tlsrec_sock_rx_avail( http->tls_sock )) ) return 0L;
      return LONG_MAX;
    default:                        return http->deadline;
  }
}

void
fd_sshttp_cancel( fd_sshttp_t * http ) {
  if( FD_LIKELY( http->state!=FD_SSHTTP_STATE_INIT && -1!=http->sockfd ) ) {
    if( FD_LIKELY( http->epoll_events ) ) {
      if( FD_UNLIKELY( -1==epoll_ctl( http->epoll_fd, EPOLL_CTL_DEL, http->sockfd, NULL ) ) ) FD_LOG_ERR(( "epoll_ctl(DEL) failed (%d-%s)", errno, fd_io_strerror( errno ) ));
      http->epoll_events = 0U;
    }
    if( FD_UNLIKELY( -1==close( http->sockfd ) ) ) FD_LOG_ERR(( "close() failed (%d-%s) for " FD_IP4_ADDR_FMT ":%hu", errno, fd_io_strerror( errno ),
                                                                FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
    http->sockfd = -1;
  }
  http->state        = FD_SSHTTP_STATE_INIT;
  http->epoll_events = 0U;
  http->rx_lowat     = 0UL;
  http->rx_parked    = 0;
  http->keep_alive = 0;
  http->reused     = 0;
  /* Clean up native TLS state */
  fd_tlsrec_conn_fini( &http->tls_conn );
  fd_memzero_explicit( http->tls.kex_private_key, 32UL );
  fd_tlsrec_sock_init( http->tls_sock );
}

static long
http_send( fd_sshttp_t * http,
           void *        buf,
           ulong         bufsz ) {
  if( FD_LIKELY( http->is_https ) )
    return http_send_tls( http, buf, bufsz );

  long sent = sendto( http->sockfd, buf, bufsz, MSG_NOSIGNAL, NULL, 0 );
  if( FD_UNLIKELY( -1==sent && errno==EAGAIN ) ) {
    return FD_SSHTTP_ADVANCE_AGAIN;
  } else if( FD_UNLIKELY( -1==sent ) ) {
    if( FD_LIKELY( !http->reused ) ) {
      FD_LOG_WARNING(( "sendto() failed (%d-%s) to " FD_IP4_ADDR_FMT ":%hu", errno, fd_io_strerror( errno ),
                       FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
    }
    fd_sshttp_cancel( http );
    return FD_SSHTTP_ADVANCE_ERROR;
  }

  return sent;
}

/* http_recv receives at most max bytes scattered into iov. */

static long
http_recv( fd_sshttp_t *        http,
           struct iovec const * iov,
           ulong                iov_cnt,
           ulong                max ) {
  struct iovec clamped[ FD_SSHTTP_IOV_MAX ];
  ulong cnt = 0UL;
  for( ; cnt<iov_cnt && max; cnt++ ) {
    ulong len = fd_ulong_min( iov[ cnt ].iov_len, max );
    clamped[ cnt ].iov_base = iov[ cnt ].iov_base;
    clamped[ cnt ].iov_len  = len;
    max -= len;
  }
  if( FD_UNLIKELY( !cnt ) ) return FD_SSHTTP_ADVANCE_AGAIN;

  if( FD_LIKELY( http->is_https ) )
    return http_recv_tls( http, clamped, cnt );

  long read = readv( http->sockfd, clamped, (int)cnt );
  if( FD_UNLIKELY( -1==read && errno==EAGAIN ) ) {
    return FD_SSHTTP_ADVANCE_AGAIN;
  } else if( FD_UNLIKELY( -1==read ) ) {
    if( FD_LIKELY( !http->reused ) ) {
      FD_LOG_WARNING(( "readv() failed (%d-%s) from " FD_IP4_ADDR_FMT ":%hu", errno, fd_io_strerror( errno ),
                       FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
    }
    fd_sshttp_cancel( http );
    return FD_SSHTTP_ADVANCE_ERROR;
  } else if( FD_UNLIKELY( !read ) ) {
    if( FD_LIKELY( !http->reused ) ) {
      FD_LOG_WARNING(( "peer " FD_IP4_ADDR_FMT ":%hu closed the connection mid-response",
                       FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
    }
    fd_sshttp_cancel( http );
    return FD_SSHTTP_ADVANCE_ERROR;
  }

  return read;
}

static int
retry_reused_conn( fd_sshttp_t * http,
                   long          now ) {
  ulong range_start = http->range_start;
  ulong range_end   = http->range_enabled ? http->range_end : ULONG_MAX;
  fd_sshttp_cancel( http );
  if( FD_UNLIKELY( fd_sshttp_init_range( http, http->addr, http->hostname, http->is_https,
                                         http->path, http->path_len,
                                         range_start, range_end, 0UL, now ) ) ) {
    return FD_SSHTTP_ADVANCE_ERROR;
  }
  return FD_SSHTTP_ADVANCE_AGAIN;
}

static int
send_request( fd_sshttp_t * http,
              long          now ) {
  if( FD_UNLIKELY( now>http->deadline ) ) {
    FD_LOG_WARNING(( "timeout sending request to " FD_IP4_ADDR_FMT ":%hu",
                     FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
    fd_sshttp_cancel( http );
    return FD_SSHTTP_ADVANCE_ERROR;
  }

  int  was_reused = http->reused;
  long sent       = http_send( http, http->request+http->request_sent, http->request_len-http->request_sent );
  if( FD_UNLIKELY( sent<=0 ) ) {
    if( FD_UNLIKELY( sent==FD_SSHTTP_ADVANCE_ERROR && was_reused ) ) return retry_reused_conn( http, now );
    return (int)sent;
  }

  http->request_sent += (ulong)sent;
  if( FD_UNLIKELY( http->request_sent==http->request_len ) ) {
    http->state        = FD_SSHTTP_STATE_RESP;
    http->response_len = 0UL;
    http->deadline     = now + FD_SSHTTP_DEADLINE_NANOS;
  }

  return FD_SSHTTP_ADVANCE_AGAIN;
}

/* Accepts a full URL redirect to another port on the same host. */

char const *
fd_sshttp_parse_redirect_url( char const *  hostname,
                              fd_ip4_port_t addr,
                              int           is_https,
                              char const *  url,
                              ulong *       len,
                              ushort *      port ) {
  fd_url_t parsed[ 1 ];
  _Bool    is_ssl;
  if( FD_UNLIKELY( fd_url_parse_endpoint( parsed, url, *len, port, &is_ssl, "redirect location" ) ) ) return NULL;
  if( FD_UNLIKELY( is_ssl!=(_Bool)is_https ) ) return NULL;
  if( FD_UNLIKELY( !parsed->tail_len || parsed->tail[ 0 ]!='/' ) ) return NULL;

  char host[ FD_FQDN_BUF_MAX ];
  fd_memcpy( host, parsed->host, parsed->host_len );
  host[ parsed->host_len ] = '\0';
  uint ip4;
  int same_ip   = fd_cstr_to_ip4_addr( host, &ip4 ) && ip4==addr.addr;
  int same_name = hostname && hostname[ 0 ] && !strcasecmp( host, hostname );
  if( FD_UNLIKELY( !same_ip && !same_name ) ) return NULL;

  *len = parsed->tail_len;
  return parsed->tail;
}

static int
follow_redirect( fd_sshttp_t *        http,
                  struct phr_header * headers,
                  ulong               header_cnt,
                  long                now ) {
  if( FD_UNLIKELY( !http->hops ) ) {
    FD_LOG_WARNING(( "too many redirects (remaining %lu) from " FD_IP4_ADDR_FMT ":%hu", http->hops,
                     FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
    fd_sshttp_cancel( http );
    return FD_SSHTTP_ADVANCE_ERROR;
  }
  /* The check above guarantees hops>0. */
  http->hops--;

  ulong        location_len = 0UL;
  char const * location     = NULL;
  ushort       port         = fd_ushort_bswap( http->addr.port );

  for( ulong i=0UL; i<header_cnt; i++ ) {
    if( FD_UNLIKELY( headers[ i ].name_len == 8 && !strncasecmp( headers[ i ].name, "location", headers[ i ].name_len ) ) ) {
      location_len = headers[ i ].value_len;
      location     = headers[ i ].value;
      if( location_len && location[ 0 ]!='/' ) location = fd_sshttp_parse_redirect_url( http->hostname, http->addr, http->is_https, location, &location_len, &port );
      if( FD_UNLIKELY( !location || !location_len ) ) {
        FD_LOG_WARNING(( "invalid location header `%.*s` from " FD_IP4_ADDR_FMT ":%hu", (int)headers[ i ].value_len, headers[ i ].value,
                         FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
        fd_sshttp_cancel( http );
        return FD_SSHTTP_ADVANCE_ERROR;
      }

      if( FD_UNLIKELY( location_len>=PATH_MAX-1UL ) ) {
        FD_LOG_WARNING(( "location header too long `%.*s` from " FD_IP4_ADDR_FMT ":%hu", (int)location_len, location,
                         FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
        fd_sshttp_cancel( http );
        return FD_SSHTTP_ADVANCE_ERROR;
      }

      /* The rpc tile sends the generic path on to the snapshot server,
         which then names the file.  Only a file name is resolved. */
      char const * file     = location+1UL;
      ulong        file_len = location_len-1UL;
      int generic = ( file_len==16UL && ( !memcmp( file, "snapshot.tar.bz2", 16UL ) || !memcmp( file, "snapshot.tar.zst", 16UL ) ) ) ||
                    ( file_len==28UL && ( !memcmp( file, "incremental-snapshot.tar.bz2", 28UL ) || !memcmp( file, "incremental-snapshot.tar.zst", 28UL ) ) );
      if( generic ) break;

      char snapshot_name[ PATH_MAX ];
      fd_memcpy( snapshot_name, file, file_len );
      snapshot_name[ file_len ] = '\0';

      int is_zstd;
      ulong full_entry_slot, incremental_entry_slot;
      uchar decoded_hash[ FD_HASH_FOOTPRINT ];
      int err = fd_ssarchive_parse_filename( snapshot_name, &full_entry_slot, &incremental_entry_slot, decoded_hash, &is_zstd );

      if( FD_UNLIKELY( err || !is_zstd ) ) {
        FD_LOG_WARNING(( "unrecognized snapshot file `%s` in redirect location header from " FD_IP4_ADDR_FMT ":%hu", snapshot_name,
                         FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
        fd_sshttp_cancel( http );
        return FD_SSHTTP_ADVANCE_ERROR;
      }

      http->resolved_slot = (incremental_entry_slot!=ULONG_MAX)
                            ? incremental_entry_slot : full_entry_slot;
      fd_memcpy( http->resolved_hash, decoded_hash, FD_HASH_FOOTPRINT );

      char encoded_hash[ FD_BASE58_ENCODED_32_SZ ];
      fd_base58_encode_32( decoded_hash, NULL, encoded_hash );

      if( FD_LIKELY( incremental_entry_slot!=ULONG_MAX ) ) {
        FD_TEST( fd_cstr_printf_check( http->snapshot_name, PATH_MAX, NULL, "incremental-snapshot-%lu-%lu-%s.tar.zst", full_entry_slot, incremental_entry_slot, encoded_hash ) );
      } else {
        FD_TEST( fd_cstr_printf_check( http->snapshot_name, PATH_MAX, NULL, "snapshot-%lu-%s.tar.zst", full_entry_slot, encoded_hash ) );
      }
      break;
    }
  }

  if( FD_UNLIKELY( !location_len ) ) {
    FD_LOG_WARNING(( "no location header in redirect response from " FD_IP4_ADDR_FMT ":%hu",
                     FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
    fd_sshttp_cancel( http );
    return FD_SSHTTP_ADVANCE_ERROR;
  }

  /* Pre-validate that the redirect request will fit in the request
     buffer.  The request is rebuilt from scratch by fd_sshttp_init_range
     during the redirect, but the format must match so that a path
     accepted here will not overflow in fd_sshttp_init_range. */
  if( FD_UNLIKELY( !format_request( http, location, location_len, port ) ) ) {
    FD_LOG_WARNING(( "redirect request too long `%.*s` from " FD_IP4_ADDR_FMT ":%hu", (int)location_len, location,
                     FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
    fd_sshttp_cancel( http );
    return FD_SSHTTP_ADVANCE_ERROR;
  }

  http->addr.port = fd_ushort_bswap( port );
  FD_LOG_INFO(( "following redirect to %s://" FD_IP4_ADDR_FMT ":%hu%.*s", http->is_https ? "https" : "http",
                FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ),
                (int)location_len, http->path ));

  if( FD_UNLIKELY( http->is_https ) ) {
    http->state        = FD_SSHTTP_STATE_REDIRECT;
    http->location_len = http->path_len;
    FD_TEST( http->location_len<PATH_MAX-1UL );
    fd_memcpy( http->location, http->path, http->location_len );
    http->location[ http->location_len ] = '\0';
  } else {
    if( FD_LIKELY( !fd_sshttp_fuzz ) ) {
      ulong range_start = http->range_start;
      ulong range_end   = http->range_enabled ? http->range_end : ULONG_MAX;
      fd_sshttp_cancel( http );
      if( FD_UNLIKELY( fd_sshttp_init_range( http, http->addr, http->hostname, http->is_https,
                                             http->path, http->path_len,
                                             range_start, range_end, ULONG_MAX, now ) ) ) {
        return FD_SSHTTP_ADVANCE_ERROR;
      }
    } else {
      http->state = FD_SSHTTP_STATE_RESP;
      http->response_len = 0UL;
    }
  }

  return FD_SSHTTP_ADVANCE_AGAIN;
}

/* rx_lowat_update lowers the socket's SO_RCVLOWAT to the body bytes
   still to arrive, capped at FD_SSHTTP_SO_RCVLOWAT, so the socket
   turns readable once a full low-water mark is queued or the rest of
   the body is.  Plaintext only: TLS reads go through record
   buffering. */

static void
rx_lowat_update( fd_sshttp_t * http ) {
  if( FD_UNLIKELY( http->is_https ) ) return;
  ulong pending = http->content_len - http->content_read - http->response_len;
  ulong lowat   = fd_ulong_min( FD_SSHTTP_SO_RCVLOWAT, pending );
  if( FD_LIKELY( !lowat || ( http->rx_lowat && lowat>=http->rx_lowat ) ) ) return;
  int so_rcvlowat = (int)lowat;
  if( FD_UNLIKELY( -1==setsockopt( http->sockfd, SOL_SOCKET, SO_RCVLOWAT, &so_rcvlowat, sizeof(int) ) ) ) {
    FD_LOG_ERR(( "setsockopt(SOL_SOCKET,SO_RCVLOWAT,%i) failed (%i-%s)", so_rcvlowat, errno, fd_io_strerror( errno ) ));
  }
  http->rx_lowat = lowat;
}

static void
rx_lowat_reset( fd_sshttp_t * http ) {
  if( FD_UNLIKELY( http->is_https || !http->rx_lowat ) ) return;
  int so_rcvlowat = 1;
  if( FD_UNLIKELY( -1==setsockopt( http->sockfd, SOL_SOCKET, SO_RCVLOWAT, &so_rcvlowat, sizeof(int) ) ) ) {
    FD_LOG_ERR(( "setsockopt(SOL_SOCKET,SO_RCVLOWAT,1) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  http->rx_lowat = 0UL;
}

/* parse_content_range parses RFC 9110 Content-Range:
   "bytes <first>-<last>/<total>".  Returns 0 on success, -1 on error. */

static int
parse_content_range( char const * value,
                     ulong        value_len,
                     ulong *      out_first,
                     ulong *      out_last,
                     ulong *      out_total ) {
  char const * p   = value;
  char const * end = value + value_len;
  while( p<end && (*p==' ' || *p=='\t') ) p++;
  while( end>p && (end[-1]==' ' || end[-1]=='\t') ) end--;
  if( FD_UNLIKELY( (ulong)(end-p)<6UL || strncasecmp( p, "bytes ", 6UL ) ) ) return -1;
  p += 6;
  while( p<end && (*p==' ' || *p=='\t') ) p++;

  char const * dash = memchr( p, '-', (ulong)(end-p) );
  if( FD_UNLIKELY( !dash ) ) return -1;
  char const * slash = memchr( dash+1, '/', (ulong)(end-(dash+1)) );
  if( FD_UNLIKELY( !slash ) ) return -1;

  ulong first = 0UL, last = 0UL, total = 0UL;
  if( FD_UNLIKELY( fd_http_parse_content_len( p,       (ulong)(dash-p),       &first ) ) ) return -1;
  if( FD_UNLIKELY( fd_http_parse_content_len( dash+1,  (ulong)(slash-dash-1), &last  ) ) ) return -1;
  if( FD_UNLIKELY( fd_http_parse_content_len( slash+1, (ulong)(end-slash-1),  &total ) ) ) return -1;
  if( FD_UNLIKELY( !total || first>last || last>=total ) ) return -1;

  *out_first = first;
  *out_last  = last;
  *out_total = total;
  return 0;
}

static int
hdr_has_token( char const * value,
               ulong        value_len,
               char const * token,
               ulong        token_len ) {
  char const * p   = value;
  char const * end = value + value_len;
  while( p<end ) {
    while( p<end && (*p==' ' || *p=='\t' || *p==',') ) p++;
    char const * t0 = p;
    while( p<end && *p!=',' ) p++;
    char const * t1 = p;
    while( t1>t0 && (t1[-1]==' ' || t1[-1]=='\t') ) t1--;
    if( (ulong)(t1-t0)==token_len && !strncasecmp( t0, token, token_len ) ) return 1;
  }
  return 0;
}

static int
read_response( fd_sshttp_t *        http,
               struct iovec const * iov,
               ulong *              data_len,
               long                 now ) {
  if( FD_UNLIKELY( now>http->deadline ) ) {
    FD_LOG_WARNING(( "timeout reading response from " FD_IP4_ADDR_FMT ":%hu",
                     FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
    fd_sshttp_cancel( http );
    return FD_SSHTTP_ADVANCE_ERROR;
  }

  if( FD_UNLIKELY( http->response_len>=sizeof(http->response) ) ) {
    FD_LOG_WARNING(( "response headers too large from " FD_IP4_ADDR_FMT ":%hu",
                     FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
    fd_sshttp_cancel( http );
    return FD_SSHTTP_ADVANCE_ERROR;
  }

  int          was_reused = http->reused && !http->response_len;
  struct iovec resp_iov   = { .iov_base = http->response+http->response_len, .iov_len = sizeof(http->response)-http->response_len };
  long read = http_recv( http, &resp_iov, 1UL, resp_iov.iov_len );
  if( FD_UNLIKELY( read<=0 ) ) {
    if( FD_UNLIKELY( read==FD_SSHTTP_ADVANCE_ERROR && was_reused ) ) return retry_reused_conn( http, now );
    return (int)read;
  }

  http->reused        = 0;
  http->response_len += (ulong)read;

  int               minor_version;
  int               status;
  const char *      message;
  ulong             message_len;
  struct phr_header headers[ 128UL ];
  ulong             header_cnt = 128UL;
  int parsed = phr_parse_response( http->response,
                                    http->response_len,
                                    &minor_version,
                                    &status,
                                    &message,
                                    &message_len,
                                    headers,
                                    &header_cnt,
                                    http->response_len - (ulong)read );
  if( FD_UNLIKELY( parsed==-1 ) ) {
    FD_LOG_WARNING(( "malformed response headers from " FD_IP4_ADDR_FMT ":%hu",
                     FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
    fd_sshttp_cancel( http );
    return FD_SSHTTP_ADVANCE_ERROR;
  } else if( parsed==-2 ) {
    return FD_SSHTTP_ADVANCE_AGAIN;
  }

  int is_redirect = (status==301) | (status==302) | (status==303) | (status==307) | (status==308);
  if( FD_UNLIKELY( is_redirect ) ) {
    return follow_redirect( http, headers, header_cnt, now );
  }

  int accept_206 = http->range_enabled && status==206;
  int accept_200 = status==200 && (!http->range_enabled || http->range_start==0UL);
  if( FD_UNLIKELY( !accept_206 && !accept_200 ) ) {
    FD_LOG_WARNING(( "unexpected response status %d %.*s from " FD_IP4_ADDR_FMT ":%hu", status, (int)message_len, message,
                     FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
    fd_sshttp_cancel( http );
    return FD_SSHTTP_ADVANCE_ERROR;
  }

  http->content_read   = 0UL;
  http->content_len    = ULONG_MAX;
  http->accepts_ranges = 0;
  int   has_range      = 0;
  ulong range_first    = 0UL;
  ulong range_last     = 0UL;
  ulong range_total    = 0UL;
  int   conn_close     = 0;
  for( ulong i=0UL; i<header_cnt; i++ ) {
    if( headers[i].name_len==14UL && !strncasecmp( headers[i].name, "content-length", 14UL ) ) {
      ulong val = 0UL;
      if( FD_UNLIKELY( fd_http_parse_content_len( headers[i].value, (ulong)headers[i].value_len, &val ) || val==0UL ) ) {
        FD_LOG_WARNING(( "invalid content-length in response from " FD_IP4_ADDR_FMT ":%hu", FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
        fd_sshttp_cancel( http );
        return FD_SSHTTP_ADVANCE_ERROR;
      }
      http->content_len = val;
    } else if( accept_206 && headers[i].name_len==13UL && !strncasecmp( headers[i].name, "content-range", 13UL ) ) {
      if( FD_UNLIKELY( has_range || parse_content_range( headers[i].value, (ulong)headers[i].value_len, &range_first, &range_last, &range_total ) ) ) {
        FD_LOG_WARNING(( "invalid content-range `%.*s` from " FD_IP4_ADDR_FMT ":%hu",
                         (int)headers[i].value_len, headers[i].value,
                         FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
        fd_sshttp_cancel( http );
        return FD_SSHTTP_ADVANCE_ERROR;
      }
      has_range = 1;
    } else if( headers[i].name_len==13UL && !strncasecmp( headers[i].name, "accept-ranges", 13UL ) ) {
      if( hdr_has_token( headers[i].value, (ulong)headers[i].value_len, "bytes", 5UL ) ) http->accepts_ranges = 1;
    } else if( headers[i].name_len==10UL && !strncasecmp( headers[i].name, "connection", 10UL ) ) {
      if( hdr_has_token( headers[i].value, (ulong)headers[i].value_len, "close", 5UL ) ) conn_close = 1;
    }
  }

  if( FD_UNLIKELY( http->content_len==ULONG_MAX ) ) {
    FD_LOG_WARNING(( "no content-length header in response from " FD_IP4_ADDR_FMT ":%hu",
                     FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
    fd_sshttp_cancel( http );
    return FD_SSHTTP_ADVANCE_ERROR;
  }

  if( accept_206 ) {
    ulong expected_last = has_range ? fd_ulong_min( http->range_end, range_total-1UL ) : 0UL;
    if( FD_UNLIKELY( !has_range || range_first!=http->range_start || range_last!=expected_last ||
                     http->content_len!=(range_last-range_first)+1UL ) ) {
      FD_LOG_WARNING(( "mismatched content-range (%lu-%lu/%lu, clen=%lu) for requested %lu-%lu from " FD_IP4_ADDR_FMT ":%hu",
                       range_first, range_last, range_total, http->content_len, http->range_start, http->range_end,
                       FD_IP4_ADDR_FMT_ARGS( http->addr.addr ), fd_ushort_bswap( http->addr.port ) ));
      fd_sshttp_cancel( http );
      return FD_SSHTTP_ADVANCE_ERROR;
    }
    http->is_range_resp = 1;
    http->total_sz      = range_total;
  } else {
    http->is_range_resp = 0;
    http->total_sz      = http->content_len;
  }

  http->keep_alive = !http->is_https && http->range_enabled && http->range_end!=ULONG_MAX && http->is_range_resp && minor_version>=1 && !conn_close && !fd_sshttp_fuzz;
  http->state      = FD_SSHTTP_STATE_DL;
  http->rx_lowat   = 0UL;
  http->rx_parked  = 0;
  if( FD_UNLIKELY( (ulong)parsed<http->response_len ) ) {
    /* Body bytes past the caller's buffer are kept in response, with
       response_len repurposed as the residual length, drained by
       read_body before it reads the socket again. */
    ulong extra = http->response_len - (ulong)parsed;
    if( FD_UNLIKELY( extra>http->content_len ) ) http->keep_alive = 0;
    ulong leftover = fd_ulong_min( extra, http->content_len );
    ulong copy_len = fd_ulong_min( leftover, iov[0].iov_len );
    fd_memcpy( iov[0].iov_base, http->response+parsed, copy_len );
    memmove( http->response, http->response+(ulong)parsed+copy_len, leftover-copy_len );
    http->response_len  = leftover-copy_len;
    http->content_read += copy_len;
    *data_len = copy_len;
    rx_lowat_update( http );
    return FD_SSHTTP_ADVANCE_DATA;
  } else {
    FD_TEST( http->response_len==(ulong)parsed );
    http->response_len = 0UL;
    rx_lowat_update( http );
    return FD_SSHTTP_ADVANCE_AGAIN;
  }
}

static int
read_body( fd_sshttp_t *        http,
           struct iovec const * iov,
           ulong                iov_cnt,
           ulong *              data_len,
           long                 now ) {
  if( FD_UNLIKELY( http->content_read>=http->content_len ) ) {
    if( FD_LIKELY( http->keep_alive && http->sockfd!=-1 ) ) {
      http->state     = FD_SSHTTP_STATE_KEEPALIVE;
      http->rx_parked = 0;
      return FD_SSHTTP_ADVANCE_DONE;
    }
    if( FD_UNLIKELY( http->is_https ) ) {
      http->state = FD_SSHTTP_STATE_DONE;
      http->deadline = now + FD_SSHTTP_DEADLINE_NANOS;
      return FD_SSHTTP_ADVANCE_AGAIN;
    } else {
      fd_sshttp_cancel( http );
      http->state = FD_SSHTTP_STATE_INIT;
      return FD_SSHTTP_ADVANCE_DONE;
    }
  }

  FD_TEST( http->content_read<http->content_len );

  if( FD_UNLIKELY( http->response_len ) ) { /* residual body bytes from read_response */
    ulong copy_len = fd_ulong_min( http->response_len, iov[0].iov_len );
    fd_memcpy( iov[0].iov_base, http->response, copy_len );
    memmove( http->response, http->response+copy_len, http->response_len-copy_len );
    http->response_len  -= copy_len;
    http->content_read  += copy_len;
    *data_len = copy_len;
    return FD_SSHTTP_ADVANCE_DATA;
  }

  long read = http_recv( http, iov, iov_cnt, http->content_len-http->content_read );
  if( FD_UNLIKELY( read<=0 ) ) {
    http->rx_parked = read==FD_SSHTTP_ADVANCE_AGAIN && !http->is_https;
    return (int)read;
  }

  *data_len = (ulong)read;
  http->content_read += (ulong)read;
  http->rx_parked     = 0;
  rx_lowat_update( http );

  return FD_SSHTTP_ADVANCE_DATA;
}

int
fd_sshttp_rx_parked( fd_sshttp_t const * http ) {
  return http->state==FD_SSHTTP_STATE_DL && http->rx_parked;
}

char const *
fd_sshttp_snapshot_name( fd_sshttp_t const * http ) {
  return http->snapshot_name;
}

ulong
fd_sshttp_content_len( fd_sshttp_t const * http ) {
  return http->content_len;
}

ulong
fd_sshttp_total_sz( fd_sshttp_t const * http ) {
  return http->total_sz;
}

int
fd_sshttp_is_range_response( fd_sshttp_t const * http ) {
  return http->is_range_resp;
}

int
fd_sshttp_accepts_ranges( fd_sshttp_t const * http ) {
  return http->accepts_ranges || http->is_range_resp;
}

int
fd_sshttp_is_keepalive( fd_sshttp_t const * http ) {
  return http->state==FD_SSHTTP_STATE_KEEPALIVE && http->sockfd!=-1;
}


fd_ip4_port_t
fd_sshttp_addr( fd_sshttp_t const * http ) {
  return http->addr;
}

char const *
fd_sshttp_path( fd_sshttp_t const * http,
                ulong *             out_len ) {
  if( out_len ) *out_len = http->path_len;
  return http->path;
}

ulong
fd_sshttp_resolved_slot( fd_sshttp_t const * http ) {
  return http->resolved_slot;
}

uchar const *
fd_sshttp_resolved_hash( fd_sshttp_t const * http ) {
  return http->resolved_hash;
}

int
fd_sshttp_advance( fd_sshttp_t *        http,
                   struct iovec const * iov,
                   ulong                iov_cnt,
                   ulong *              data_len,
                   int *                downloading,
                   long                 now ) {
  FD_TEST( iov_cnt>=1UL && iov_cnt<=FD_SSHTTP_IOV_MAX );
  *downloading = 0;
  int res;
  switch( http->state ) {
    case FD_SSHTTP_STATE_INIT:
    case FD_SSHTTP_STATE_KEEPALIVE: return FD_SSHTTP_ADVANCE_AGAIN;
    case FD_SSHTTP_STATE_CONNECT:  res = http_connect_tls( http, now ); break;
    case FD_SSHTTP_STATE_REDIRECT: res = setup_redirect_tls( http, now ); break;
    case FD_SSHTTP_STATE_REQ:      res = send_request( http, now ); break;
    case FD_SSHTTP_STATE_RESP:     res = read_response( http, iov, data_len, now ); break;
    case FD_SSHTTP_STATE_DL:       *downloading = 1; res = read_body( http, iov, iov_cnt, data_len, now ); break;
    case FD_SSHTTP_STATE_DONE:
      fd_sshttp_cancel( http );
      http->state = FD_SSHTTP_STATE_INIT;
      return FD_SSHTTP_ADVANCE_DONE;
    default:                       return FD_SSHTTP_ADVANCE_ERROR;
  }

  epoll_sync( http );
  return res;
}
