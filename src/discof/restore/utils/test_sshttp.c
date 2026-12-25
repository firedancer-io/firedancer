#include "fd_sshttp_private.h"

#include "../../../util/fd_util.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/sockios.h>

extern _Bool fd_sshttp_fuzz;

static int test_epoll_fd = -1;

/* connect_pair wires an fd_sshttp_t up to one end of a socketpair, as
   if the request had just been written out, and returns the other end
   for the test to play the server on. */

static fd_sshttp_t test_http[1];

static int
connect_pair( fd_sshttp_t * http ) {
  int sv[ 2 ];
  FD_TEST( 0==socketpair( AF_UNIX, SOCK_STREAM, 0, sv ) );
  FD_TEST( -1!=fcntl( sv[ 0 ], F_SETFL, fcntl( sv[ 0 ], F_GETFL, 0 )|O_NONBLOCK ) );

  fd_cstr_ncpy( http->hostname, "localhost", sizeof(http->hostname) );
  http->is_https     = 0;
  http->hops         = 4UL;
  http->response_len = 0UL;
  http->content_len  = 0UL;
  http->content_read = 0UL;
  http->addr         = (fd_ip4_port_t){ .addr = FD_IP4_ADDR( 127, 0, 0, 1 ), .port = fd_ushort_bswap( 80 ) };
  http->sockfd       = sv[ 0 ];
  http->epoll_events = EPOLLIN|EPOLLOUT;
  struct epoll_event ev = { .events = http->epoll_events, .data.fd = sv[ 0 ] };
  FD_TEST( !epoll_ctl( http->epoll_fd, EPOLL_CTL_ADD, sv[ 0 ], &ev ) );
  http->state        = FD_SSHTTP_STATE_RESP;
  http->deadline     = LONG_MAX;

  return sv[ 1 ];
}

/* advance_until_terminal spins fd_sshttp_advance until it stops
   returning ADVANCE_AGAIN.  Deadlines are disabled, so a result other
   than ERROR or DONE within the iteration budget means the state
   machine has no way out. */

static int
advance_until_terminal( fd_sshttp_t * http ) {
  uchar buf[ 4096 ];
  struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
  for( ulong i=0UL; i<1024UL; i++ ) {
    ulong data_len   = 0UL;
    int   downloading = 0;
    int   res = fd_sshttp_advance( http, &iov, 1UL, &data_len, &downloading, 0L );
    if( FD_LIKELY( res!=FD_SSHTTP_ADVANCE_AGAIN && res!=FD_SSHTTP_ADVANCE_DATA ) ) return res;
  }
  FD_LOG_ERR(( "fd_sshttp_advance never terminated" ));
}

/* A server that closes after a complete header, without ever sending
   the body it promised, must fail the download rather than spin on the
   readable EOF socket. */

static void
test_eof_during_body( void ) {
  fd_sshttp_t * http = fd_sshttp_join( fd_sshttp_new( test_http, test_epoll_fd ) );
  FD_TEST( http );

  int server = connect_pair( http );
  char const * resp = "HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\nhello";
  FD_TEST( (long)strlen( resp )==send( server, resp, strlen( resp ), 0 ) );
  FD_TEST( 0==shutdown( server, SHUT_WR ) );

  FD_TEST( FD_SSHTTP_ADVANCE_ERROR==advance_until_terminal( http ) );

  FD_TEST( 0==close( server ) );
  fd_sshttp_cancel( http );
}

/* Same, but the peer closes partway through the response headers. */

static void
test_eof_during_headers( void ) {
  fd_sshttp_t * http = fd_sshttp_join( fd_sshttp_new( test_http, test_epoll_fd ) );
  FD_TEST( http );

  int server = connect_pair( http );
  char const * resp = "HTTP/1.1 200 OK\r\nContent-Len";
  FD_TEST( (long)strlen( resp )==send( server, resp, strlen( resp ), 0 ) );
  FD_TEST( 0==shutdown( server, SHUT_WR ) );

  FD_TEST( FD_SSHTTP_ADVANCE_ERROR==advance_until_terminal( http ) );

  FD_TEST( 0==close( server ) );
  fd_sshttp_cancel( http );
}

/* A peer that immediately closes without writing anything at all. */

static void
test_eof_immediate( void ) {
  fd_sshttp_t * http = fd_sshttp_join( fd_sshttp_new( test_http, test_epoll_fd ) );
  FD_TEST( http );

  int server = connect_pair( http );
  FD_TEST( 0==shutdown( server, SHUT_WR ) );

  FD_TEST( FD_SSHTTP_ADVANCE_ERROR==advance_until_terminal( http ) );

  FD_TEST( 0==close( server ) );
  fd_sshttp_cancel( http );
}

/* Headers that never terminate must be rejected once they fill the
   response buffer, instead of looping on a zero sized recv. */

static void
test_headers_too_large( void ) {
  fd_sshttp_t * http = fd_sshttp_join( fd_sshttp_new( test_http, test_epoll_fd ) );
  FD_TEST( http );

  int server = connect_pair( http );
  FD_TEST( -1!=fcntl( server, F_SETFL, fcntl( server, F_GETFL, 0 )|O_NONBLOCK ) );

  static uchar junk[ 65536UL ];
  memset( junk, 'a', sizeof(junk) );
  fd_memcpy( junk, "HTTP/1.1 200 OK\r\nX-Pad: ", 24UL );

  uchar buf[ 4096 ];
  struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
  ulong sent = 0UL;
  int   res  = FD_SSHTTP_ADVANCE_AGAIN;
  for( ulong i=0UL; i<4096UL; i++ ) {
    if( FD_LIKELY( sent<sizeof(junk) ) ) {
      long n = send( server, junk+sent, sizeof(junk)-sent, MSG_NOSIGNAL );
      if( FD_LIKELY( n>0L ) ) sent += (ulong)n;
      else if( FD_UNLIKELY( n<0L && errno!=EAGAIN && errno!=EINTR ) ) FD_LOG_ERR(( "send() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }

    ulong data_len    = 0UL;
    int   downloading = 0;
    res = fd_sshttp_advance( http, &iov, 1UL, &data_len, &downloading, 0L );
    if( FD_UNLIKELY( res!=FD_SSHTTP_ADVANCE_AGAIN ) ) break;
  }
  FD_TEST( res==FD_SSHTTP_ADVANCE_ERROR );

  FD_TEST( 0==close( server ) );
  fd_sshttp_cancel( http );
}

static void
test_plaintext_host( char const * hostname,
                     char const * host_header_fmt ) {
  int listener = socket( AF_INET, SOCK_STREAM, 0 );
  FD_TEST( listener!=-1 );
  struct sockaddr_in addr = {
    .sin_family = AF_INET,
    .sin_addr = { .s_addr = fd_uint_bswap( INADDR_LOOPBACK ) },
  };
  FD_TEST( !bind( listener, fd_type_pun_const( &addr ), sizeof(addr) ) );
  FD_TEST( !listen( listener, 1 ) );
  socklen_t addr_sz = sizeof(addr);
  FD_TEST( !getsockname( listener, fd_type_pun( &addr ), &addr_sz ) );

  fd_sshttp_t * http = fd_sshttp_join( fd_sshttp_new( test_http, test_epoll_fd ) );
  fd_ip4_port_t peer = { .addr = addr.sin_addr.s_addr, .port = addr.sin_port };
  FD_TEST( !fd_sshttp_init( http, peer, hostname, 0, "/snapshot.tar.bz2", 17UL, 4UL, 0L ) );
  int server = accept( listener, NULL, NULL );
  FD_TEST( server!=-1 );
  FD_TEST( !fcntl( server, F_SETFL, fcntl( server, F_GETFL, 0 )|O_NONBLOCK ) );

  char request[4096];
  ulong request_len = 0UL;
  for( ulong i=0UL; i<1024UL; i++ ) {
    uchar buf[1];
    struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
    ulong buf_sz = 0UL;
    int downloading = 0;
    FD_TEST( FD_SSHTTP_ADVANCE_AGAIN==fd_sshttp_advance( http, &iov, 1UL, &buf_sz, &downloading, 0L ) );
    long n = recv( server, request+request_len, sizeof(request)-1UL-request_len, 0 );
    if( n>0L ) request_len += (ulong)n;
    else FD_TEST( n<0L && (errno==EAGAIN || errno==EINTR) );
    request[request_len] = '\0';
    if( strstr( request, "\r\n\r\n" ) ) break;
  }
  FD_TEST( strstr( request, "GET /snapshot.tar.bz2 HTTP/1.1\r\n" )==request );
  char host_header[ 128 ];
  FD_TEST( fd_cstr_printf_check( host_header, sizeof(host_header), NULL, host_header_fmt, fd_ushort_bswap( addr.sin_port ) ) );
  FD_TEST( strstr( request, host_header ) );
  FD_TEST( strstr( request, "\r\n\r\n" ) );
  fd_sshttp_cancel( http );
  FD_TEST( !close( server ) );
  FD_TEST( !close( listener ) );
}

/* Plays a redirect to the given Location from the server side and
   returns the advance result.  In fuzz mode the client does not
   reconnect, so the new port and the rebuilt request can be read back
   from the struct. */

static int
redirect_to( fd_sshttp_t * http,
             char const *  location ) {
  int server = connect_pair( http );
  char resp[ 1024 ];
  FD_TEST( fd_cstr_printf_check( resp, sizeof(resp), NULL, "HTTP/1.1 302 Found\r\nLocation: %s\r\n\r\n", location ) );
  FD_TEST( (long)strlen( resp )==send( server, resp, strlen( resp ), 0 ) );

  uchar buf[ 4096 ];
  struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
  ulong data_len    = 0UL;
  int   downloading = 0;
  int   res = fd_sshttp_advance( http, &iov, 1UL, &data_len, &downloading, 0L );
  FD_TEST( 0==close( server ) );
  return res;
}

static void
test_redirect_location( void ) {
  fd_sshttp_t * http = fd_sshttp_join( fd_sshttp_new( test_http, test_epoll_fd ) );
  FD_TEST( http );
  char const * file = "snapshot-100-11111111111111111111111111111112.tar.zst";
  char location[ 256 ];
  char request [ 256 ];
  FD_TEST( fd_cstr_printf_check( request, sizeof(request), NULL, "GET /%s HTTP/1.1\r\n", file ) );

  /* Path only: same address, new path. */
  FD_TEST( fd_cstr_printf_check( location, sizeof(location), NULL, "/%s", file ) );
  FD_TEST( FD_SSHTTP_ADVANCE_AGAIN==redirect_to( http, location ) );
  FD_TEST( http->addr.addr==FD_IP4_ADDR( 127, 0, 0, 1 ) && http->addr.port==fd_ushort_bswap( 80 ) );
  FD_TEST( strstr( http->request, request )==http->request );
  FD_TEST( !strcmp( http->snapshot_name, file ) );
  fd_sshttp_cancel( http );

  /* Full URL to the same IP on another port. */
  FD_TEST( fd_cstr_printf_check( location, sizeof(location), NULL, "http://127.0.0.1:8902/%s", file ) );
  FD_TEST( FD_SSHTTP_ADVANCE_AGAIN==redirect_to( http, location ) );
  FD_TEST( http->addr.addr==FD_IP4_ADDR( 127, 0, 0, 1 ) && http->addr.port==fd_ushort_bswap( 8902 ) );
  FD_TEST( strstr( http->request, request )==http->request );
  fd_sshttp_cancel( http );

  /* Full URL naming the host we connected to, default port.  Names
     compare without case and IPs as numbers. */
  FD_TEST( fd_cstr_printf_check( location, sizeof(location), NULL, "http://LocalHost/%s", file ) );
  FD_TEST( FD_SSHTTP_ADVANCE_AGAIN==redirect_to( http, location ) );
  FD_TEST( http->addr.addr==FD_IP4_ADDR( 127, 0, 0, 1 ) && http->addr.port==fd_ushort_bswap( 80 ) );
  fd_sshttp_cancel( http );
  FD_TEST( fd_cstr_printf_check( location, sizeof(location), NULL, "http://127.000.000.001:8902/%s", file ) );
  FD_TEST( FD_SSHTTP_ADVANCE_AGAIN==redirect_to( http, location ) );
  FD_TEST( http->addr.port==fd_ushort_bswap( 8902 ) );
  fd_sshttp_cancel( http );

  /* The rpc tile sends the generic path to the snapshot server, which
     then names the file.  That hop is followed without resolving. */
  FD_TEST( FD_SSHTTP_ADVANCE_AGAIN==redirect_to( http, "http://127.0.0.1:8902/snapshot.tar.bz2" ) );
  FD_TEST( http->addr.port==fd_ushort_bswap( 8902 ) );
  FD_TEST( strstr( http->request, "GET /snapshot.tar.bz2 HTTP/1.1\r\n" )==http->request );
  FD_TEST( !strcmp( http->snapshot_name, file ) );
  fd_sshttp_cancel( http );
  FD_TEST( FD_SSHTTP_ADVANCE_AGAIN==redirect_to( http, "/incremental-snapshot.tar.bz2" ) );
  FD_TEST( !strcmp( http->snapshot_name, file ) );
  fd_sshttp_cancel( http );

  /* Another host or a scheme change is refused. */
  FD_TEST( fd_cstr_printf_check( location, sizeof(location), NULL, "http://1.2.3.4:8902/%s", file ) );
  FD_TEST( FD_SSHTTP_ADVANCE_ERROR==redirect_to( http, location ) );
  FD_TEST( fd_cstr_printf_check( location, sizeof(location), NULL, "http://snapshots.example.com/%s", file ) );
  FD_TEST( FD_SSHTTP_ADVANCE_ERROR==redirect_to( http, location ) );
  FD_TEST( fd_cstr_printf_check( location, sizeof(location), NULL, "https://127.0.0.1:8902/%s", file ) );
  FD_TEST( FD_SSHTTP_ADVANCE_ERROR==redirect_to( http, location ) );

  /* Malformed URLs are refused. */
  FD_TEST( FD_SSHTTP_ADVANCE_ERROR==redirect_to( http, "http://127.0.0.1:8902" ) );
  FD_TEST( FD_SSHTTP_ADVANCE_ERROR==redirect_to( http, "http://127.0.0.1:abc/snapshot-100-11111111111111111111111111111112.tar.zst" ) );
  FD_TEST( fd_cstr_printf_check( location, sizeof(location), NULL, "ftp://127.0.0.1/%s", file ) );
  FD_TEST( FD_SSHTTP_ADVANCE_ERROR==redirect_to( http, location ) );
  FD_TEST( FD_SSHTTP_ADVANCE_ERROR==redirect_to( http, file ) );
}

static int
sock_opt( int fd,
          int opt ) {
  int       val    = 0;
  socklen_t val_sz = sizeof(int);
  FD_TEST( !getsockopt( fd, SOL_SOCKET, opt, &val, &val_sz ) );
  return val;
}

/* A plaintext body socket turns readable only once
   FD_SSHTTP_SO_RCVLOWAT body bytes are queued.  The mark must drop to
   what is left of the body, or a tail shorter than it never wakes the
   caller and the download stalls on a connection the server keeps
   open. */

static void
test_body_tail_wakes( void ) {
  int listener = socket( AF_INET, SOCK_STREAM, 0 );
  FD_TEST( listener!=-1 );
  struct sockaddr_in addr = {
    .sin_family = AF_INET,
    .sin_addr = { .s_addr = fd_uint_bswap( INADDR_LOOPBACK ) },
  };
  FD_TEST( !bind( listener, fd_type_pun_const( &addr ), sizeof(addr) ) );
  FD_TEST( !listen( listener, 1 ) );
  socklen_t addr_sz = sizeof(addr);
  FD_TEST( !getsockname( listener, fd_type_pun( &addr ), &addr_sz ) );

  /* A private epoll set, so that only this socket can be ready */
  int epoll_fd = epoll_create1( 0 );
  FD_TEST( epoll_fd!=-1 );
  fd_sshttp_t * http = fd_sshttp_join( fd_sshttp_new( test_http, epoll_fd ) );
  fd_ip4_port_t peer = { .addr = addr.sin_addr.s_addr, .port = addr.sin_port };
  FD_TEST( !fd_sshttp_init( http, peer, "", 0, "/snapshot.tar.zst", 17UL, 4UL, 0L ) );
  int server = accept( listener, NULL, NULL );
  FD_TEST( server!=-1 );
  FD_TEST( !fcntl( server, F_SETFL, fcntl( server, F_GETFL, 0 )|O_NONBLOCK ) );

  static uchar buf[ 1UL<<16 ];
  struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
  ulong data_len    = 0UL;
  int   downloading = 0;

  char  request[ 4096 ] = {0};
  ulong request_len = 0UL;
  for( ulong i=0UL; !strstr( request, "\r\n\r\n" ); i++ ) {
    FD_TEST( i<1024UL );
    FD_TEST( FD_SSHTTP_ADVANCE_AGAIN==fd_sshttp_advance( http, &iov, 1UL, &data_len, &downloading, 0L ) );
    long n = recv( server, request+request_len, sizeof(request)-1UL-request_len, 0 );
    if( n>0L ) request_len += (ulong)n;
    else FD_TEST( n<0L && (errno==EAGAIN || errno==EINTR) );
    request[ request_len ] = '\0';
  }

  ulong const tail_sz = 1000UL;
  ulong const body_sz = FD_SSHTTP_SO_RCVLOWAT+tail_sz;
  static uchar body[ 2UL*FD_SSHTTP_SO_RCVLOWAT ];
  FD_TEST( body_sz<=sizeof(body) );
  char hdr[ 128 ];
  ulong hdr_len;
  FD_TEST( fd_cstr_printf_check( hdr, sizeof(hdr), &hdr_len, "HTTP/1.1 200 OK\r\nContent-Length: %lu\r\n\r\n", body_sz ) );
  FD_TEST( (long)hdr_len==send( server, hdr, hdr_len, 0 ) );

  /* The headers set the full low-water mark, which the kernel caps at
     half the receive buffer */
  for( ulong i=0UL; http->state!=FD_SSHTTP_STATE_DL; i++ ) {
    FD_TEST( i<1000000UL );
    FD_TEST( FD_SSHTTP_ADVANCE_AGAIN==fd_sshttp_advance( http, &iov, 1UL, &data_len, &downloading, 0L ) );
  }
  ulong rcvbuf = (ulong)sock_opt( http->sockfd, SO_RCVBUF );
  FD_TEST( (ulong)sock_opt( http->sockfd, SO_RCVLOWAT )==fd_ulong_min( FD_SSHTTP_SO_RCVLOWAT, rcvbuf/2UL ) );

  /* Everything but the tail, then drain until the socket is empty */
  ulong sent = 0UL;
  ulong got  = 0UL;
  for( ulong i=0UL; got<body_sz-tail_sz; i++ ) {
    FD_TEST( i<1000000UL );
    if( sent<body_sz-tail_sz ) {
      long n = send( server, body+sent, body_sz-tail_sz-sent, 0 );
      if( n>0L ) sent += (ulong)n;
      else FD_TEST( n<0L && errno==EAGAIN );
    }
    int res = fd_sshttp_advance( http, &iov, 1UL, &data_len, &downloading, 0L );
    FD_TEST( res==FD_SSHTTP_ADVANCE_AGAIN || res==FD_SSHTTP_ADVANCE_DATA );
    if( res==FD_SSHTTP_ADVANCE_DATA ) got += data_len;
  }
  FD_TEST( FD_SSHTTP_ADVANCE_AGAIN==fd_sshttp_advance( http, &iov, 1UL, &data_len, &downloading, 0L ) );
  FD_TEST( fd_sshttp_rx_parked( http ) );
  FD_TEST( (ulong)sock_opt( http->sockfd, SO_RCVLOWAT )==tail_sz );

  /* Short of the tail, the socket stays unreadable even with the bytes
     queued */
  FD_TEST( (long)(tail_sz-1UL)==send( server, body+sent, tail_sz-1UL, 0 ) );
  for( ulong i=0UL;; i++ ) {
    int queued = 0;
    FD_TEST( !ioctl( http->sockfd, SIOCINQ, &queued ) );
    if( (ulong)queued==tail_sz-1UL ) break;
    FD_TEST( i<5000UL );
    fd_log_sleep( (long)1e6 );
  }
  struct epoll_event ev;
  FD_TEST( 0==epoll_wait( epoll_fd, &ev, 1, 0 ) );

  /* The tail is shorter than FD_SSHTTP_SO_RCVLOWAT and must still wake */
  FD_TEST( 1L==send( server, body+sent+tail_sz-1UL, 1UL, 0 ) );
  FD_TEST( 1==epoll_wait( epoll_fd, &ev, 1, 5000 ) );
  FD_TEST( ev.data.fd==http->sockfd && (ev.events & EPOLLIN) );

  int res;
  for( ulong i=0UL; (res=fd_sshttp_advance( http, &iov, 1UL, &data_len, &downloading, 0L ))!=FD_SSHTTP_ADVANCE_DONE; i++ ) {
    FD_TEST( i<1024UL && res==FD_SSHTTP_ADVANCE_DATA );
    got += data_len;
  }
  FD_TEST( got==body_sz );

  FD_TEST( !close( server ) );
  FD_TEST( !close( listener ) );
  FD_TEST( !close( epoll_fd ) );
}

/* Exercises Range requests (206 Partial Content), HTTP/1.1 keep-alive
   socket reuse with SO_RCVLOWAT reset between ranges, stale keep-alive
   transparent reconnect, 200 OK fallback on offset 0, 200 OK rejection
   on offset > 0, and malformed/mismatched Content-Range rejection. */

static void
read_http_req( fd_sshttp_t * http,
               int           server,
               char *        req,
               ulong         req_max ) {
  ulong req_len = 0UL;
  uchar buf[ 1 ];
  struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
  req[ 0 ] = '\0';
  for( ulong i=0UL; !strstr( req, "\r\n\r\n" ); i++ ) {
    FD_TEST( i<4096UL );
    ulong data_len    = 0UL;
    int   downloading = 0;
    int   res         = fd_sshttp_advance( http, &iov, 1UL, &data_len, &downloading, 0L );
    FD_TEST( res==FD_SSHTTP_ADVANCE_AGAIN );
    long n = recv( server, req+req_len, req_max-1UL-req_len, MSG_DONTWAIT );
    if( n>0L ) { req_len += (ulong)n; req[ req_len ] = '\0'; }
    else       FD_TEST( n<0L && (errno==EAGAIN || errno==EINTR) );
  }
}

static void
test_range_keepalive_and_stale_reconnect( void ) {
  int prev_fuzz = fd_sshttp_fuzz;
  fd_sshttp_fuzz = 0;

  int listener = socket( AF_INET, SOCK_STREAM, 0 );
  FD_TEST( listener!=-1 );
  struct sockaddr_in addr = {
    .sin_family = AF_INET,
    .sin_addr   = { .s_addr = fd_uint_bswap( INADDR_LOOPBACK ) },
  };
  FD_TEST( !bind( listener, fd_type_pun_const( &addr ), sizeof(addr) ) );
  FD_TEST( !listen( listener, 4 ) );
  FD_TEST( !fcntl( listener, F_SETFL, fcntl( listener, F_GETFL, 0 )|O_NONBLOCK ) );
  socklen_t addr_sz = sizeof(addr);
  FD_TEST( !getsockname( listener, fd_type_pun( &addr ), &addr_sz ) );

  int epoll_fd = epoll_create1( 0 );
  FD_TEST( epoll_fd!=-1 );
  fd_sshttp_t * http = fd_sshttp_join( fd_sshttp_new( test_http, epoll_fd ) );
  fd_ip4_port_t peer = { .addr = addr.sin_addr.s_addr, .port = addr.sin_port };

  /* 1. First range [0, 3] of a 12-byte object: server returns 206 with
     keep-alive. */
  char const * path = "/snapshot-100-11111111111111111111111111111112.tar.zst";
  FD_TEST( !fd_sshttp_init_range( http, peer, "localhost", 0, path, strlen( path ), 0UL, 3UL, 4UL, 0L ) );
  int server1 = -1;
  for( ulong i=0UL; server1==-1; i++ ) {
    FD_TEST( i<4096UL );
    server1 = accept( listener, NULL, NULL );
    if( server1==-1 ) { FD_TEST( errno==EAGAIN ); fd_log_sleep( (long)1e5 ); }
  }
  FD_TEST( !fcntl( server1, F_SETFL, fcntl( server1, F_GETFL, 0 )|O_NONBLOCK ) );

  char req[ 4096 ];
  read_http_req( http, server1, req, sizeof(req) );
  FD_TEST( strstr( req, "Range: bytes=0-3\r\n" ) );

  char const * resp1 = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/12\r\nContent-Length: 4\r\n\r\nABCD";
  FD_TEST( (long)strlen( resp1 )==send( server1, resp1, strlen( resp1 ), 0 ) );

  uchar out[ 64 ];
  ulong got = 0UL;
  for( ulong i=0UL; ; i++ ) {
    FD_TEST( i<1024UL );
    struct iovec iov = { .iov_base = out+got, .iov_len = sizeof(out)-got };
    ulong data_len = 0UL; int dl = 0;
    int res = fd_sshttp_advance( http, &iov, 1UL, &data_len, &dl, 0L );
    if( res==FD_SSHTTP_ADVANCE_DATA ) got += data_len;
    else if( res==FD_SSHTTP_ADVANCE_DONE ) break;
    else FD_TEST( res==FD_SSHTTP_ADVANCE_AGAIN );
  }
  FD_TEST( got==4UL && !memcmp( out, "ABCD", 4UL ) );
  FD_TEST( fd_sshttp_is_range_response( http ) && fd_sshttp_total_sz( http )==12UL );
  FD_TEST( fd_sshttp_is_keepalive( http ) );
  FD_TEST( http->epoll_events==0U ); /* detached from epoll while idle */
  struct epoll_event ev;
  FD_TEST( epoll_wait( epoll_fd, &ev, 1, 0 )==0 );
  int kept_fd = http->sockfd;

  /* 2. Second range [4, 7] reuses the exact same socket (keep-alive),
     re-registers it in epoll, and resets SO_RCVLOWAT back to 1. */
  FD_TEST( !fd_sshttp_next_range( http, 4UL, 7UL, 0L ) );
  FD_TEST( http->sockfd==kept_fd );
  FD_TEST( http->epoll_events!=0U );
  FD_TEST( sock_opt( http->sockfd, SO_RCVLOWAT )==1 );
  read_http_req( http, server1, req, sizeof(req) );
  FD_TEST( strstr( req, "Range: bytes=4-7\r\n" ) );

  char const * resp2 = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-7/12\r\nContent-Length: 4\r\n\r\nEFGH";
  FD_TEST( (long)strlen( resp2 )==send( server1, resp2, strlen( resp2 ), 0 ) );
  got = 0UL;
  for( ulong i=0UL; ; i++ ) {
    FD_TEST( i<1024UL );
    struct iovec iov = { .iov_base = out+got, .iov_len = sizeof(out)-got };
    ulong data_len = 0UL; int dl = 0;
    int res = fd_sshttp_advance( http, &iov, 1UL, &data_len, &dl, 0L );
    if( res==FD_SSHTTP_ADVANCE_DATA ) got += data_len;
    else if( res==FD_SSHTTP_ADVANCE_DONE ) break;
    else FD_TEST( res==FD_SSHTTP_ADVANCE_AGAIN );
  }
  FD_TEST( got==4UL && !memcmp( out, "EFGH", 4UL ) && fd_sshttp_is_keepalive( http ) );
  FD_TEST( http->epoll_events==0U );

  /* 3. Server resets/closes the idle keep-alive socket before third
     range [8, 11]: because the idle fd was removed from epoll, the
     peer hangup/reset must NOT wake epoll_fd; then next_range must
     transparently reconnect and finish the range. */
  struct linger rst = { .l_onoff = 1, .l_linger = 0 };
  FD_TEST( !setsockopt( server1, SOL_SOCKET, SO_LINGER, &rst, sizeof(rst) ) );
  FD_TEST( !close( server1 ) );
  fd_log_sleep( (long)1e6 );
  FD_TEST( epoll_wait( epoll_fd, &ev, 1, 0 )==0 );
  FD_TEST( !fd_sshttp_next_range( http, 8UL, 11UL, 0L ) );
  FD_TEST( http->epoll_events!=0U );
  int server2 = -1;
  for( ulong i=0UL; server2==-1; i++ ) {
    FD_TEST( i<4096UL );
    struct iovec iov = { .iov_base = out, .iov_len = sizeof(out) };
    ulong data_len = 0UL; int dl = 0;
    int res = fd_sshttp_advance( http, &iov, 1UL, &data_len, &dl, 0L );
    FD_TEST( res==FD_SSHTTP_ADVANCE_AGAIN );
    server2 = accept( listener, NULL, NULL );
    if( server2==-1 ) { FD_TEST( errno==EAGAIN ); fd_log_sleep( (long)1e5 ); }
    else FD_TEST( !fcntl( server2, F_SETFL, fcntl( server2, F_GETFL, 0 )|O_NONBLOCK ) );
  }
  read_http_req( http, server2, req, sizeof(req) );
  FD_TEST( strstr( req, "Range: bytes=8-11\r\n" ) );
  char const * resp3 = "HTTP/1.1 206 Partial Content\r\nConnection: close\r\nContent-Range: bytes 8-11/12\r\nContent-Length: 4\r\n\r\nIJKL";
  FD_TEST( (long)strlen( resp3 )==send( server2, resp3, strlen( resp3 ), 0 ) );
  got = 0UL;
  for( ulong i=0UL; ; i++ ) {
    FD_TEST( i<1024UL );
    struct iovec iov = { .iov_base = out+got, .iov_len = sizeof(out)-got };
    ulong data_len = 0UL; int dl = 0;
    int res = fd_sshttp_advance( http, &iov, 1UL, &data_len, &dl, 0L );
    if( res==FD_SSHTTP_ADVANCE_DATA ) got += data_len;
    else if( res==FD_SSHTTP_ADVANCE_DONE ) break;
    else FD_TEST( res==FD_SSHTTP_ADVANCE_AGAIN );
  }
  FD_TEST( got==4UL && !memcmp( out, "IJKL", 4UL ) );
  FD_TEST( !fd_sshttp_is_keepalive( http ) && http->sockfd==-1 && http->epoll_events==0U );

  /* 4. Cancelling an idle detached keep-alive socket must succeed
     cleanly without attempting EPOLL_CTL_DEL on an unregistered fd. */
  FD_TEST( !fd_sshttp_init_range( http, peer, "localhost", 0, path, strlen( path ), 0UL, 3UL, 0UL, 0L ) );
  int server3 = -1;
  for( ulong i=0UL; server3==-1; i++ ) {
    FD_TEST( i<4096UL );
    server3 = accept( listener, NULL, NULL );
    if( server3==-1 ) { FD_TEST( errno==EAGAIN ); fd_log_sleep( (long)1e5 ); }
    else FD_TEST( !fcntl( server3, F_SETFL, fcntl( server3, F_GETFL, 0 )|O_NONBLOCK ) );
  }
  read_http_req( http, server3, req, sizeof(req) );
  FD_TEST( (long)strlen( resp1 )==send( server3, resp1, strlen( resp1 ), 0 ) );
  got = 0UL;
  for( ulong i=0UL; ; i++ ) {
    FD_TEST( i<1024UL );
    struct iovec iov = { .iov_base = out+got, .iov_len = sizeof(out)-got };
    ulong data_len = 0UL; int dl = 0;
    int res = fd_sshttp_advance( http, &iov, 1UL, &data_len, &dl, 0L );
    if( res==FD_SSHTTP_ADVANCE_DATA ) got += data_len;
    else if( res==FD_SSHTTP_ADVANCE_DONE ) break;
    else FD_TEST( res==FD_SSHTTP_ADVANCE_AGAIN );
  }
  FD_TEST( fd_sshttp_is_keepalive( http ) && http->epoll_events==0U && http->sockfd!=-1 );
  fd_sshttp_cancel( http );
  FD_TEST( http->sockfd==-1 && http->epoll_events==0U );
  FD_TEST( !close( server3 ) );

  FD_TEST( !close( server2 ) );
  FD_TEST( !close( listener ) );
  FD_TEST( !close( epoll_fd ) );
  fd_sshttp_fuzz = prev_fuzz;
}

static void
test_range_validation_and_200_fallback( void ) {
  fd_sshttp_t * http = fd_sshttp_join( fd_sshttp_new( test_http, test_epoll_fd ) );
  FD_TEST( http );

  /* Server ignores Range on offset 0 and returns 200 OK -> accepted as
     full non-range stream. */
  int server = connect_pair( http );
  http->range_enabled = 1;
  http->range_start   = 0UL;
  http->range_end     = 3UL;
  char const * resp_200 = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789";
  FD_TEST( (long)strlen( resp_200 )==send( server, resp_200, strlen( resp_200 ), 0 ) );
  FD_TEST( FD_SSHTTP_ADVANCE_DONE==advance_until_terminal( http ) );
  FD_TEST( !fd_sshttp_is_range_response( http ) && fd_sshttp_total_sz( http )==10UL );
  FD_TEST( !close( server ) );
  fd_sshttp_cancel( http );

  /* Server returns 200 OK when range_start > 0 -> rejected. */
  server = connect_pair( http );
  http->range_enabled = 1;
  http->range_start   = 4UL;
  http->range_end     = 7UL;
  FD_TEST( (long)strlen( resp_200 )==send( server, resp_200, strlen( resp_200 ), 0 ) );
  FD_TEST( FD_SSHTTP_ADVANCE_ERROR==advance_until_terminal( http ) );
  FD_TEST( !close( server ) );
  fd_sshttp_cancel( http );

  /* Mismatched Content-Range start/end/Content-Length/malformed -> rejected. */
  char const * bad_resps[] = {
    "HTTP/1.1 206 Partial Content\r\nContent-Length: 4\r\n\r\nABCD",                                               /* missing Content-Range */
    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-3/12\r\nContent-Length: 4\r\n\r\nABCD",               /* start != 4 */
    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-6/12\r\nContent-Length: 3\r\n\r\nABC",                /* end != 7 */
    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-7/12\r\nContent-Length: 5\r\n\r\nABCDE",              /* clen != 4 */
    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes */12\r\nContent-Length: 4\r\n\r\nABCD",                 /* unsatisfied */
    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-7/*\r\nContent-Length: 4\r\n\r\nABCD",                /* unknown total */
  };
  for( ulong i=0UL; i<sizeof(bad_resps)/sizeof(bad_resps[0]); i++ ) {
    server = connect_pair( http );
    http->range_enabled = 1;
    http->range_start   = 4UL;
    http->range_end     = 7UL;
    FD_TEST( (long)strlen( bad_resps[ i ] )==send( server, bad_resps[ i ], strlen( bad_resps[ i ] ), 0 ) );
    FD_TEST( FD_SSHTTP_ADVANCE_ERROR==advance_until_terminal( http ) );
    FD_TEST( !close( server ) );
    fd_sshttp_cancel( http );
  }
}

static void
test_accept_ranges_and_open_ended( void ) {
  int prev_fuzz = fd_sshttp_fuzz;
  fd_sshttp_fuzz = 0;
  int epoll_fd = epoll_create1( 0 );
  FD_TEST( epoll_fd!=-1 );
  fd_sshttp_t * http = fd_sshttp_join( fd_sshttp_new( test_http, epoll_fd ) );
  FD_TEST( http );

  int listener = socket( AF_INET, SOCK_STREAM|SOCK_NONBLOCK, 0 );
  FD_TEST( listener!=-1 );
  struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr = { .s_addr = htonl( INADDR_LOOPBACK ) } };
  FD_TEST( !bind( listener, (struct sockaddr *)&addr, sizeof(addr) ) );
  socklen_t addrlen = sizeof(addr);
  FD_TEST( !getsockname( listener, (struct sockaddr *)&addr, &addrlen ) );
  FD_TEST( !listen( listener, 4 ) );
  fd_ip4_port_t peer = { .addr = addr.sin_addr.s_addr, .port = addr.sin_port };

  /* 1. Plain 200 OK with Accept-Ranges: bytes sets accepts_ranges. */
  char const * path = "/snapshot-100-11111111111111111111111111111111111111111111.tar.zst";
  FD_TEST( !fd_sshttp_init( http, peer, "localhost", 0, path, strlen( path ), 0UL, 0L ) );
  int server1 = -1;
  for( ulong i=0UL; server1==-1; i++ ) {
    FD_TEST( i<4096UL );
    server1 = accept( listener, NULL, NULL );
    if( server1==-1 ) { FD_TEST( errno==EAGAIN ); fd_log_sleep( (long)1e5 ); }
    else FD_TEST( !fcntl( server1, F_SETFL, fcntl( server1, F_GETFL, 0 )|O_NONBLOCK ) );
  }
  char req[ 4096 ];
  read_http_req( http, server1, req, sizeof(req) );
  FD_TEST( !strstr( req, "Range:" ) );
  char const * resp1 = "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 10\r\n\r\n0123456789";
  FD_TEST( (long)strlen( resp1 )==send( server1, resp1, strlen( resp1 ), 0 ) );
  uchar out[ 64 ]; ulong got = 0UL;
  for( ulong i=0UL; ; i++ ) {
    FD_TEST( i<1024UL );
    struct iovec iov = { .iov_base = out+got, .iov_len = sizeof(out)-got };
    ulong data_len = 0UL; int dl = 0;
    int res = fd_sshttp_advance( http, &iov, 1UL, &data_len, &dl, 0L );
    if( res==FD_SSHTTP_ADVANCE_DATA ) got += data_len;
    else if( res==FD_SSHTTP_ADVANCE_DONE ) break;
    else FD_TEST( res==FD_SSHTTP_ADVANCE_AGAIN );
  }
  FD_TEST( got==10UL && fd_sshttp_accepts_ranges( http ) && !fd_sshttp_is_range_response( http ) );
  FD_TEST( !close( server1 ) );
  fd_sshttp_cancel( http );

  /* 2. Open-ended Range: bytes=4- via init_range validates 4-9/10 and
     does not stay keep-alive at EOF. */
  FD_TEST( !fd_sshttp_init_range( http, peer, "localhost", 0, path, strlen( path ), 4UL, ULONG_MAX, 0UL, 0L ) );
  int server2 = -1;
  for( ulong i=0UL; server2==-1; i++ ) {
    FD_TEST( i<4096UL );
    server2 = accept( listener, NULL, NULL );
    if( server2==-1 ) { FD_TEST( errno==EAGAIN ); fd_log_sleep( (long)1e5 ); }
    else FD_TEST( !fcntl( server2, F_SETFL, fcntl( server2, F_GETFL, 0 )|O_NONBLOCK ) );
  }
  read_http_req( http, server2, req, sizeof(req) );
  FD_TEST( strstr( req, "Range: bytes=4-\r\n" ) );
  char const * resp2 = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-9/10\r\nContent-Length: 6\r\n\r\n456789";
  FD_TEST( (long)strlen( resp2 )==send( server2, resp2, strlen( resp2 ), 0 ) );
  got = 0UL;
  for( ulong i=0UL; ; i++ ) {
    FD_TEST( i<1024UL );
    struct iovec iov = { .iov_base = out+got, .iov_len = sizeof(out)-got };
    ulong data_len = 0UL; int dl = 0;
    int res = fd_sshttp_advance( http, &iov, 1UL, &data_len, &dl, 0L );
    if( res==FD_SSHTTP_ADVANCE_DATA ) got += data_len;
    else if( res==FD_SSHTTP_ADVANCE_DONE ) break;
    else FD_TEST( res==FD_SSHTTP_ADVANCE_AGAIN );
  }
  FD_TEST( got==6UL && !memcmp( out, "456789", 6UL ) );
  FD_TEST( fd_sshttp_is_range_response( http ) && fd_sshttp_total_sz( http )==10UL );
  FD_TEST( !fd_sshttp_is_keepalive( http ) && http->sockfd==-1 );

  FD_TEST( !close( server2 ) );
  FD_TEST( !close( listener ) );
  FD_TEST( !close( epoll_fd ) );
  fd_sshttp_fuzz = prev_fuzz;
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_sshttp_fuzz = 1;
  test_epoll_fd = epoll_create1( 0 );
  FD_TEST( test_epoll_fd!=-1 );

  test_plaintext_host( "snapshots.example.com", "\r\nHost: snapshots.example.com:%u\r\n\r\n" );
  test_plaintext_host( "", "\r\nHost: 127.0.0.1:%u\r\n\r\n" );
  test_eof_during_body();
  test_eof_during_headers();
  test_eof_immediate();
  test_headers_too_large();
  test_redirect_location();
  test_body_tail_wakes();
  test_range_keepalive_and_stale_reconnect();
  test_range_validation_and_200_fallback();
  test_accept_ranges_and_open_ended();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
