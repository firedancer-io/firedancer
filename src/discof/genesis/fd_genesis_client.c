#include "fd_genesis_client_private.h"

#include "../../third_party/picohttpparser/picohttpparser.h"
#include "../../util/fd_util.h"
#include "../../waltz/http/fd_http.h"
#include "../../ballet/sha256/fd_sha256.h"

#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <strings.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdlib.h>

FD_FN_CONST ulong
fd_genesis_client_align( void ) {
  return alignof(fd_genesis_client_t);
}

FD_FN_CONST ulong
fd_genesis_client_footprint( ulong peer_max,
                             ulong response_max ) {
  return sizeof(fd_genesis_client_t) + peer_max*(sizeof(fd_genesis_client_peer_t)+response_max);
}

void *
fd_genesis_client_new( void * shmem,
                       ulong  peer_max,
                       ulong  response_max ) {
  fd_genesis_client_t * gen = (fd_genesis_client_t *)shmem;

  if( FD_UNLIKELY( !shmem ) ) {
    FD_LOG_WARNING(( "NULL shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, fd_genesis_client_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( peer_max>FD_TOPO_GOSSIP_ENTRYPOINTS_MAX ) ) {
    FD_LOG_WARNING(( "peer_max too large" ));
    return NULL;
  }

  gen->peer_max     = peer_max;
  gen->response_max = response_max;

  uchar * responses = (uchar *)(gen->peers+peer_max);
  for( ulong i=0UL; i<peer_max; i++ ) gen->peers[ i ].response = responses+i*response_max;

  FD_COMPILER_MFENCE();
  FD_VOLATILE( gen->magic ) = FD_GENESIS_CLIENT_MAGIC;
  FD_COMPILER_MFENCE();

  return (void *)gen;
}

fd_genesis_client_t *
fd_genesis_client_join( void * shgen ) {
  if( FD_UNLIKELY( !shgen ) ) {
    FD_LOG_WARNING(( "NULL shgen" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shgen, fd_genesis_client_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shgen" ));
    return NULL;
  }

  fd_genesis_client_t * gen = (fd_genesis_client_t *)shgen;

  if( FD_UNLIKELY( gen->magic!=FD_GENESIS_CLIENT_MAGIC ) ) {
    FD_LOG_WARNING(( "bad magic" ));
    return NULL;
  }

  return gen;
}

void
fd_genesis_client_init( fd_genesis_client_t * client,
                        fd_ip4_port_t const * servers,
                        ulong                 servers_len,
                        int                   epoll_fd ) {
  FD_TEST( servers_len<=client->peer_max );
  FD_TEST( epoll_fd!=-1 );

  client->epoll_fd = epoll_fd;

  ulong peer_cnt = 0UL;

  for( ulong i=0UL; i<servers_len; i++ ) {
    fd_ip4_port_t server = servers[ i ];
    server.port = fd_ushort_bswap( 8899 );  // TODO: SPECIFY IN CONFIG

    int sockfd = socket( AF_INET, SOCK_STREAM|SOCK_NONBLOCK, 0 );
    if( FD_UNLIKELY( -1==sockfd ) ) FD_LOG_ERR(( "socket() failed (%d-%s)", errno, fd_io_strerror( errno ) ));

    struct sockaddr_in addr = {
      .sin_family = AF_INET,
      .sin_port   = server.port,
      .sin_addr   = { .s_addr = server.addr }
    };

    if( FD_UNLIKELY( -1==connect( sockfd, fd_type_pun( &addr ), sizeof(addr) ) && errno!=EINPROGRESS ) ) {
      if( FD_UNLIKELY( -1==close( sockfd ) ) ) FD_LOG_ERR(( "close() failed (%d-%s)", errno, fd_io_strerror( errno ) ));
      continue;
    }

    struct epoll_event ev = { .events = EPOLLIN|EPOLLOUT, .data.fd = sockfd };
    if( FD_UNLIKELY( -1==epoll_ctl( epoll_fd, EPOLL_CTL_ADD, sockfd, &ev ) ) ) FD_LOG_ERR(( "epoll_ctl(ADD) failed (%d-%s)", errno, fd_io_strerror( errno ) ));

    client->pollfds[ peer_cnt ] = (struct pollfd){
      .fd = sockfd,
      .events = POLLIN | POLLOUT,
      .revents = 0
    };
    client->peers[ peer_cnt ].addr = server;
    client->peers[ peer_cnt ].writing = 1;
    client->peers[ peer_cnt ].request_bytes_sent    = 0UL;
    client->peers[ peer_cnt ].response_bytes_read   = 0UL;
    client->peers[ peer_cnt ].response_bytes_parsed = 0UL;
    client->peers[ peer_cnt ].header_len            = 0UL;
    client->peers[ peer_cnt ].content_length        = 0UL;
    peer_cnt++;
  }

  for( ulong i=peer_cnt; i<FD_TOPO_GOSSIP_ENTRYPOINTS_MAX; i++ ) client->pollfds[ i ].fd = -1;

  client->peer_cnt = peer_cnt;
  client->remaining_peer_cnt = peer_cnt;
  client->start_time_nanos = LONG_MAX;
}

static void
close_one( fd_genesis_client_t * client,
           ulong                 idx ) {
  if( FD_UNLIKELY( -1==epoll_ctl( client->epoll_fd, EPOLL_CTL_DEL, client->pollfds[ idx ].fd, NULL ) ) ) FD_LOG_ERR(( "epoll_ctl(DEL) failed (%d-%s)", errno, fd_io_strerror( errno ) ));

  if( FD_UNLIKELY( -1==close( client->pollfds[ idx ].fd ) ) ) FD_LOG_ERR(( "close() failed (%d-%s)", errno, fd_io_strerror( errno ) ));
  client->pollfds[ idx ].fd = -1;
  client->remaining_peer_cnt--;
}

static void
close_all( fd_genesis_client_t * client ) {
  for( ulong i=0UL; i<client->peer_cnt; i++ ) {
    if( FD_UNLIKELY( -1==client->pollfds[ i ].fd ) ) continue;
    close_one( client, i );
  }
}

static void
write_conn( fd_genesis_client_t * client,
            ulong                 conn_idx ) {
  fd_genesis_client_peer_t * peer = &client->peers[ conn_idx ];

  if( FD_LIKELY( !peer->writing ) ) return;

  char request[ 1024UL ];
  ulong request_sz = 0UL;
  FD_TEST( fd_cstr_printf_check( request, sizeof(request), &request_sz, "GET /genesis.tar.bz2 HTTP/1.1\r\n"
                                                                      "Cache-Control: no-cache\r\n"
                                                                      "Connection: keep-alive\r\n"
                                                                      "Pragma: no-cache\r\n"
                                                                      "User-Agent: Firedancer\r\n"
                                                                      "Host: " FD_IP4_ADDR_FMT ":%hu\r\n\r\n",
                                                                      FD_IP4_ADDR_FMT_ARGS( peer->addr.addr ), fd_ushort_bswap( peer->addr.port ) ) );
  FD_TEST( request_sz > peer->request_bytes_sent );

  long written = sendto( client->pollfds[ conn_idx ].fd,
                         request+peer->request_bytes_sent,
                         request_sz-peer->request_bytes_sent,
                         MSG_NOSIGNAL,
                         NULL,
                         0 );
  if( FD_UNLIKELY( -1==written && errno==EAGAIN ) ) return; /* No data was written, continue. */
  else if( FD_UNLIKELY( -1==written ) ) {
    close_one( client, conn_idx );
    return;
  }

  peer->request_bytes_sent += (ulong)written;
  if( FD_UNLIKELY( peer->request_bytes_sent==request_sz ) ) {
    peer->writing = 0;
    peer->response_bytes_read   = 0UL;
    peer->response_bytes_parsed = 0UL;
    peer->header_len            = 0UL;
    peer->content_length        = 0UL;
    /* A connected socket is always writable so drop EPOLLOUT or the
       waker refires on every rearm while we wait for the response */
    client->pollfds[ conn_idx ].events = POLLIN;
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = client->pollfds[ conn_idx ].fd };
    if( FD_UNLIKELY( -1==epoll_ctl( client->epoll_fd, EPOLL_CTL_MOD, client->pollfds[ conn_idx ].fd, &ev ) ) ) FD_LOG_ERR(( "epoll_ctl(MOD) failed (%d-%s)", errno, fd_io_strerror( errno ) ));
  }
}

static ulong
rpc_phr_content_length( struct phr_header * headers,
                        ulong               num_headers ) {
  for( ulong i=0UL; i<num_headers; i++ ) {
    if( FD_LIKELY( headers[i].name_len!=14UL ) ) continue;
    if( FD_LIKELY( strncasecmp( headers[i].name, "Content-Length", 14UL ) ) ) continue;
    ulong content_length = 0UL;
    if( FD_UNLIKELY( fd_http_parse_content_len( headers[i].value, (ulong)headers[i].value_len, &content_length ) ) ) return ULONG_MAX;
    if( FD_UNLIKELY( content_length>UINT_MAX ) ) return ULONG_MAX; /* prevent overflow */
    return content_length;
  }
  return ULONG_MAX;
}

static int
read_conn( fd_genesis_client_t * client,
           ulong                 conn_idx,
           uchar **              buffer,
           ulong *               buffer_sz ) {
  fd_genesis_client_peer_t * peer = &client->peers[ conn_idx ];

  if( FD_UNLIKELY( peer->writing ) ) return 1;
  long read = recvfrom( client->pollfds[ conn_idx ].fd,
                        peer->response+peer->response_bytes_read,
                        client->response_max-peer->response_bytes_read,
                        0,
                        NULL,
                        NULL );
  if( FD_UNLIKELY( -1==read && (errno==EAGAIN || errno==EINTR) ) ) return 1;
  else if( FD_UNLIKELY( -1==read ) ) {
    close_one( client, conn_idx );
    return 1;
  }
  if( FD_UNLIKELY( !read ) ) {
    close_one( client, conn_idx );
    return 1;
  }

  peer->response_bytes_read += (ulong)read;

  if( FD_UNLIKELY( !peer->header_len ) ) {
    int minor_version;
    int status;
    const char * message;
    ulong message_len;
    struct phr_header headers[ 32 ];
    ulong num_headers = 32UL;
    ulong last_len = peer->response_bytes_parsed;
    peer->response_bytes_parsed = peer->response_bytes_read;
    int len = phr_parse_response( (char*)peer->response, peer->response_bytes_read,
                                  &minor_version, &status, &message, &message_len,
                                  headers, &num_headers, last_len );
    if( FD_UNLIKELY( -1==len ) ) {
      close_one( client, conn_idx );
      return 1;
    } else if( FD_UNLIKELY( -2==len ) ) {
      return 1;
    }

    if( FD_UNLIKELY( status!=200 ) ) {
      close_one( client, conn_idx );
      return 1;
    }

    ulong content_length = rpc_phr_content_length( headers, num_headers );
    if( FD_UNLIKELY( content_length==ULONG_MAX ) ) {
      close_one( client, conn_idx );
      return 1;
    }
    if( FD_UNLIKELY( content_length+(ulong)len>client->response_max ) ) {
      FD_LOG_WARNING(( "genesis response from peer at `http://" FD_IP4_ADDR_FMT ":%hu` exceeds `development.genesis.max_file_size_mib` (content_length=%lu max=%lu)",
                       FD_IP4_ADDR_FMT_ARGS( peer->addr.addr ), fd_ushort_bswap( peer->addr.port ), content_length, client->response_max ));
      close_one( client, conn_idx );
      return 1;
    }

    peer->header_len     = (ulong)len;
    peer->content_length = content_length;
  }

  if( FD_LIKELY( peer->header_len+peer->content_length > peer->response_bytes_read ) ) {
    return 1;
  }

  *buffer_sz = peer->content_length;
  *buffer    = peer->response + peer->header_len;

  uchar hash[ 32UL ] = {0};
  fd_sha256_hash( *buffer, *buffer_sz, hash );

  return 0;
}

int
fd_genesis_client_poll( fd_genesis_client_t * client,
                        long                  now,
                        fd_ip4_port_t *       peer,
                        uchar **              buffer,
                        ulong *               buffer_sz,
                        int *                 charge_busy ) {
  if( FD_UNLIKELY( !client->remaining_peer_cnt ) ) return -1;
  if( FD_UNLIKELY( LONG_MAX==client->start_time_nanos ) ) client->start_time_nanos = now;
  if( FD_UNLIKELY( now>fd_genesis_client_deadline_nanos( client ) ) ) {
    close_all( client );
    return -1;
  }

  int nfds = fd_syscall_poll( client->pollfds, (uint)client->peer_cnt, 0 );
  if( FD_UNLIKELY( 0==nfds ) ) return 1;
  else if( FD_UNLIKELY( -1==nfds && errno==EINTR ) ) return 1;
  else if( FD_UNLIKELY( -1==nfds ) ) FD_LOG_ERR(( "poll() failed (%i-%s)", errno, strerror( errno ) ));

  for( ulong i=0UL; i<FD_TOPO_GOSSIP_ENTRYPOINTS_MAX; i++ ) {
    if( FD_UNLIKELY( -1==client->pollfds[ i ].fd ) ) continue;

    if( FD_LIKELY( client->pollfds[ i ].revents & POLLOUT ) ) {
      if( FD_UNLIKELY( client->peers[ i ].writing ) ) *charge_busy = 1;
      write_conn( client, i );
    }
    if( FD_UNLIKELY( -1==client->pollfds[ i ].fd ) ) continue;
    if( FD_LIKELY( client->pollfds[ i ].revents & POLLIN ) ) {
      if( FD_UNLIKELY( !client->peers[ i ].writing ) ) *charge_busy = 1;
      if( FD_LIKELY( !read_conn( client, i, buffer, buffer_sz ) ) ) {
        close_all( client );
        *peer = client->peers[ i ].addr;
        return 0;
      }
    }
  }

  return 1;
}

struct pollfd const *
fd_genesis_client_get_pollfds( fd_genesis_client_t * client ) {
  return client->pollfds;
}

long
fd_genesis_client_deadline_nanos( fd_genesis_client_t const * client ) {
  if( FD_UNLIKELY( LONG_MAX==client->start_time_nanos ) ) return LONG_MAX;
  return client->start_time_nanos+20L*1000L*1000L*1000L;
}
