#define _GNU_SOURCE
#include "fd_http_resolver.h"
#include "fd_ssresolve.h"

#include "../../../util/log/fd_log.h"
#include "../../../util/fd_util.h"

#include <poll.h>
#include <errno.h>
#include <unistd.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/random.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

#include "../../../waltz/tls/fd_tls.h"
#include "../../../ballet/ed25519/fd_x25519.h"

#define PEER_STATE_UNRESOLVED (0)
#define PEER_STATE_REFRESHING (1)
#define PEER_STATE_VALID      (2)
#define PEER_STATE_INVALID    (3)

#define PEER_DEADLINE_NANOS_VALID   (5L*1000L*1000L*1000L) /* 5 seconds */
#define PEER_DEADLINE_NANOS_RESOLVE (2L*1000L*1000L*1000L) /* 2 seconds */
#define PEER_DEADLINE_NANOS_INVALID (5L*1000L*1000L*1000L) /* 5 seconds */

/* FIXME: The fds/fds_len/idx logic is fragile, replace with something
   that duplicates less state / etc. */

struct fd_ssresolve_peer {
  fd_sspeer_key_t key;
  fd_ip4_port_t addr; /* key.url.resolved_addr, or the port it redirected to */
  int           is_https;
  ulong         full_slot;
  ulong         incr_slot;
  ulong         incr_base_slot; /* the full slot that the incremental is built upon */
  uchar         full_hash[ FD_HASH_FOOTPRINT ];
  uchar         incr_hash[ FD_HASH_FOOTPRINT ];

  fd_ssresolve_t * full_ssresolve;
  fd_ssresolve_t * inc_ssresolve;

  struct {
    ulong next;
  } pool;

  struct {
    ulong next;
    ulong prev;
  } deadline;

  struct {
    ulong idx;
  } fd;

  int  state;
  long deadline_nanos;
};
typedef struct fd_ssresolve_peer fd_ssresolve_peer_t;

#define POOL_NAME  peer_pool
#define POOL_T     fd_ssresolve_peer_t
#define POOL_IDX_T ulong
#define POOL_NEXT  pool.next
#include "../../../util/tmpl/fd_pool.c"

#define DLIST_NAME  deadline_list
#define DLIST_ELE_T fd_ssresolve_peer_t
#define DLIST_PREV  deadline.prev
#define DLIST_NEXT  deadline.next
#include "../../../util/tmpl/fd_dlist.c"

static inline void
clear_peer_snapshot_data( fd_ssresolve_peer_t * peer ) {
  peer->full_slot      = FD_SSPEER_SLOT_UNKNOWN;
  peer->incr_slot      = FD_SSPEER_SLOT_UNKNOWN;
  peer->incr_base_slot = FD_SSPEER_SLOT_UNKNOWN;
  fd_memset( peer->full_hash, 0, FD_HASH_FOOTPRINT );
  fd_memset( peer->incr_hash, 0, FD_HASH_FOOTPRINT );
}

struct fd_http_resolver_private {
  fd_ssresolve_peer_t *            pool;
  deadline_list_t *                unresolved;
  deadline_list_t *                resolving;
  deadline_list_t *                valid;
  deadline_list_t *                invalid;

  ulong                            fds_len;
  struct pollfd *                  fds;
  ulong *                          fds_idx;
  int                              epoll_fd;

  int                              incremental_snapshot_fetch;

  void *                           cb_arg;
  fd_http_resolver_on_resolve_fn_t on_resolve_cb;

  fd_tls_t                         tls;
  fd_chacha_rng_t                  rng[1];

  fd_x509_ca_store_t               ca_store;

  ulong                            magic; /* ==FD_HTTP_RESOLVER_MAGIC */
};

FD_FN_CONST ulong
fd_http_resolver_align( void ) {
  return fd_ulong_max( alignof(fd_http_resolver_t), fd_ulong_max( peer_pool_align(), fd_ulong_max( deadline_list_align(), fd_ulong_max( alignof(struct pollfd), alignof(ulong) ) ) ) );
}

FD_FN_CONST ulong
fd_http_resolver_footprint( ulong peers_cnt ) {
  ulong l;
  l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_http_resolver_t), sizeof(fd_http_resolver_t) );
  l = FD_LAYOUT_APPEND( l, peer_pool_align(),           peer_pool_footprint( peers_cnt ) );
  l = FD_LAYOUT_APPEND( l, deadline_list_align(),       deadline_list_footprint() );
  l = FD_LAYOUT_APPEND( l, deadline_list_align(),       deadline_list_footprint() );
  l = FD_LAYOUT_APPEND( l, deadline_list_align(),       deadline_list_footprint() );
  l = FD_LAYOUT_APPEND( l, deadline_list_align(),       deadline_list_footprint() );
  l = FD_LAYOUT_APPEND( l, alignof(struct pollfd),      2UL*peers_cnt*sizeof(struct pollfd) );
  l = FD_LAYOUT_APPEND( l, alignof(ulong),              2UL*peers_cnt*sizeof(ulong) );

  for( ulong i=0UL; i<peers_cnt*2UL; i++ ) {
    l = FD_LAYOUT_APPEND( l, fd_ssresolve_align(), fd_ssresolve_footprint() );
  }
  return FD_LAYOUT_FINI( l, fd_http_resolver_align() );
}

void *
fd_http_resolver_new( void *                           shmem,
                      ulong                            peers_cnt,
                      int                              incremental_snapshot_fetch,
                      int                              load_ca_store,
                      fd_http_resolver_on_resolve_fn_t on_resolve_cb,
                      void *                           cb_arg,
                      int                              epoll_fd ) {
  if( FD_UNLIKELY( !shmem ) ) {
    FD_LOG_WARNING(( "NULL shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, fd_http_resolver_align() ) ) ) {
    FD_LOG_WARNING(( "unaligned shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( peers_cnt<1UL ) ) {
    FD_LOG_WARNING(( "max_peers must be at least 1" ));
    return NULL;
  }

  if( FD_UNLIKELY( epoll_fd==-1 ) ) {
    FD_LOG_WARNING(( "invalid epoll_fd" ));
    return NULL;
  }

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  fd_http_resolver_t * resolver = FD_SCRATCH_ALLOC_APPEND( l, fd_http_resolver_align(), sizeof(fd_http_resolver_t) );
  void * _pool        = FD_SCRATCH_ALLOC_APPEND( l, peer_pool_align(), peer_pool_footprint( peers_cnt ) );
  void * _unresolved  = FD_SCRATCH_ALLOC_APPEND( l, deadline_list_align(), deadline_list_footprint() );
  void * _resolving   = FD_SCRATCH_ALLOC_APPEND( l, deadline_list_align(), deadline_list_footprint() );
  void * _invalid     = FD_SCRATCH_ALLOC_APPEND( l, deadline_list_align(), deadline_list_footprint() );
  void * _valid       = FD_SCRATCH_ALLOC_APPEND( l, deadline_list_align(), deadline_list_footprint() );
  struct pollfd * fds = FD_SCRATCH_ALLOC_APPEND( l, alignof(struct pollfd), 2UL*peers_cnt*sizeof(struct pollfd) );
  ulong * fds_idx     = FD_SCRATCH_ALLOC_APPEND( l, alignof(ulong), 2UL*peers_cnt*sizeof(ulong) );

  resolver->pool       = peer_pool_join( peer_pool_new( _pool, peers_cnt ) );
  resolver->unresolved = deadline_list_join( deadline_list_new( _unresolved ) );
  resolver->resolving  = deadline_list_join( deadline_list_new( _resolving ) );
  resolver->invalid    = deadline_list_join( deadline_list_new( _invalid ) );
  resolver->valid      = deadline_list_join( deadline_list_new( _valid ) );

  resolver->fds_len     = 0UL;
  resolver->fds         = fds;
  resolver->fds_idx     = fds_idx;

  for( ulong i=0UL; i<peer_pool_max( resolver->pool ); i++ ) {
    void * _full_ssresolve = FD_SCRATCH_ALLOC_APPEND( l, fd_ssresolve_align(), fd_ssresolve_footprint() );
    void * _inc_ssresolve  = FD_SCRATCH_ALLOC_APPEND( l, fd_ssresolve_align(), fd_ssresolve_footprint() );
    resolver->pool[ i ].full_ssresolve = fd_ssresolve_join( fd_ssresolve_new( _full_ssresolve ) );
    resolver->pool[ i ].inc_ssresolve  = fd_ssresolve_join( fd_ssresolve_new( _inc_ssresolve ) );
  }

  resolver->incremental_snapshot_fetch = incremental_snapshot_fetch;
  resolver->cb_arg                     = cb_arg;
  resolver->on_resolve_cb              = on_resolve_cb;

  resolver->epoll_fd = epoll_fd;

  {
    fd_tls_t * tls = &resolver->tls;
    fd_memset( tls, 0, sizeof(fd_tls_t) );

    /* Seed the CSPRNG that fd_tls draws handshake randomness from */

    uchar rng_key[ FD_CHACHA_KEY_SZ ];
    if( FD_UNLIKELY( !fd_rng_secure( rng_key, sizeof(rng_key) ) ) ) FD_LOG_CRIT(( "fd_rng_secure failed" ));
    fd_chacha_rng_init( resolver->rng, rng_key, FD_CHACHA_RNG_ALGO_CHACHA8 );
    fd_memzero_explicit( rng_key, sizeof(rng_key) );
    tls->rng = resolver->rng;

    /* Generate ephemeral X25519 key */

    if( FD_UNLIKELY( !fd_rng_secure( tls->kex_private_key, 32UL ) ) ) FD_LOG_CRIT(( "fd_rng_secure failed" ));
    fd_x25519_public( tls->kex_public_key, tls->kex_private_key );

    static uchar const alpn[] = { 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
    fd_memcpy( tls->alpn, alpn, sizeof(alpn) );
    tls->alpn_sz = sizeof(alpn);

    tls->quic = 0;
  }

  resolver->ca_store.cnt = 0UL;
  if( load_ca_store ) {
    if( FD_UNLIKELY( fd_x509_ca_store_load_system( &resolver->ca_store )<0L ) ) {
      FD_LOG_ERR(( "No CA certificate bundle found, cannot verify HTTPS snapshot "
                   "server certificates.  Install the system CA certificates, or "
                   "use http:// [snapshots.sources.servers] entries." ));
    }
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( resolver->magic ) = FD_HTTP_RESOLVER_MAGIC;
  FD_COMPILER_MFENCE();

  return (void *)resolver;
}

fd_http_resolver_t *
fd_http_resolver_join( void * shresolver ) {
  if( FD_UNLIKELY( !shresolver ) ) {
    FD_LOG_WARNING(( "NULL shresolver" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shresolver, fd_http_resolver_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shresolver" ));
    return NULL;
  }

  fd_http_resolver_t * resolver = (fd_http_resolver_t *)shresolver;

  if( FD_UNLIKELY( resolver->magic!=FD_HTTP_RESOLVER_MAGIC ) ) {
    FD_LOG_WARNING(( "bad magic" ));
    return NULL;
  }

  return resolver;
}

int
fd_http_resolver_add( fd_http_resolver_t *   resolver,
                      fd_ip4_port_t          addr,
                      char const *           hostname,
                      int                    is_https,
                      fd_sspeer_selector_t * selector  ) {
  if( !peer_pool_free( resolver->pool ) ) {
    FD_LOG_WARNING(( "peer pool exhausted" ));
    return -1;
  }
  fd_ssresolve_peer_t * peer = peer_pool_ele_acquire( resolver->pool );
  memset( &peer->key.url, 0, sizeof(peer->key.url) );
  if( FD_LIKELY( hostname ) ) {
    strncpy( peer->key.url.hostname, hostname, sizeof(peer->key.url.hostname) - 1UL );
    peer->key.url.hostname[ sizeof(peer->key.url.hostname) - 1UL ] = '\0';
  } else {
    peer->key.url.hostname[ 0 ] = '\0';
  }
  peer->key.url.resolved_addr = addr;
  peer->key.is_url            = 1;
  peer->state                 = PEER_STATE_UNRESOLVED;
  peer->addr                  = addr;
  peer->is_https              = is_https;
  peer->fd.idx                = ULONG_MAX;
  clear_peer_snapshot_data( peer );

  /* Create the selector entry now.  Latency, full/incr slot, and
     full/incr hash are unknown at this point, so the peer only
     becomes selectable by best() after on_resolve updates them once
     resolution succeeds. */
  ulong score = fd_sspeer_selector_add( selector, &peer->key, addr, FD_SSPEER_LATENCY_UNKNOWN,
                                        FD_SSPEER_SLOT_UNKNOWN, FD_SSPEER_SLOT_UNKNOWN, NULL, NULL );
  if( FD_UNLIKELY( score==FD_SSPEER_SCORE_INVALID ) ) {
    /* If unable to add, then release the element back to the pool. */
    FD_LOG_WARNING(( "failed to add peer to selector (hostname \"%s\" addr=" FD_IP4_ADDR_FMT ":%hu score=%lu)",
                     peer->key.url.hostname[ 0 ] ? peer->key.url.hostname : "(none)",
                     FD_IP4_ADDR_FMT_ARGS( peer->addr.addr ), fd_ushort_bswap( peer->addr.port ), score ));
    peer_pool_ele_release( resolver->pool, peer );
    return -1;
  }
  /* Add to the unresolved list. */
  deadline_list_ele_push_tail( resolver->unresolved, peer, resolver->pool );
  return 0;
}

static int
create_socket( fd_http_resolver_t *  resolver,
               fd_ssresolve_peer_t * peer ) {
  int sockfd = socket( AF_INET, SOCK_STREAM|SOCK_NONBLOCK, 0 );
  if( FD_UNLIKELY( -1==sockfd ) ) FD_LOG_ERR(( "socket failed (%i-%s)", errno, strerror( errno ) ));

  int optval = 1;
  if( FD_UNLIKELY( -1==setsockopt( sockfd, IPPROTO_TCP, TCP_NODELAY, &optval, sizeof(int) ) ) ) {
    FD_LOG_ERR(( "setsockopt() failed (%d-%s)", errno, fd_io_strerror( errno ) ));
  }

  struct sockaddr_in addr = {
    .sin_family = AF_INET,
    .sin_port   = peer->addr.port,
    .sin_addr   = { .s_addr = peer->addr.addr }
  };

  if( FD_UNLIKELY( -1==connect( sockfd, fd_type_pun( &addr ), sizeof(addr) ) && errno!=EINPROGRESS ) ) {
    if( FD_UNLIKELY( -1==close( sockfd ) ) ) FD_LOG_ERR(( "close() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    return -1;
  }

  struct epoll_event ev = { .events = EPOLLIN|EPOLLOUT, .data.fd = sockfd };
  if( FD_UNLIKELY( -1==epoll_ctl( resolver->epoll_fd, EPOLL_CTL_ADD, sockfd, &ev ) ) ) FD_LOG_ERR(( "epoll_ctl(ADD) failed (%i-%s)", errno, fd_io_strerror( errno ) ));

  resolver->fds[ resolver->fds_len ] = (struct pollfd){
    .fd      = sockfd,
    .events  = POLLIN|POLLOUT,
    .revents = 0
  };

  return 0;
}

static int
peer_connect( fd_http_resolver_t *  resolver,
              fd_ssresolve_peer_t * peer ) {
  int err;
  err = create_socket( resolver, peer ); /* full */
  if( FD_UNLIKELY( err ) ) return err;
  resolver->fds_idx[ resolver->fds_len ] = peer_pool_idx( resolver->pool, peer );
  peer->fd.idx = resolver->fds_len;
  resolver->fds_len++;

  if( FD_UNLIKELY( peer->is_https ) ) {
    fd_ssresolve_init_https( peer->full_ssresolve, peer->addr, resolver->fds[ peer->fd.idx ].fd, 1, peer->key.url.hostname, &resolver->tls,
                             &resolver->ca_store );
  } else {
    fd_ssresolve_init( peer->full_ssresolve, peer->addr, resolver->fds[ peer->fd.idx ].fd, 1, peer->key.url.hostname );
  }

  if( FD_LIKELY( resolver->incremental_snapshot_fetch ) ) {
    err = create_socket( resolver, peer ); /* incremental */
    if( FD_UNLIKELY( err ) ) {
      /* Undo the full socket setup to avoid leaking the fd and
         corrupting the fds array (entries must always come in pairs). */
      if( FD_UNLIKELY( -1==epoll_ctl( resolver->epoll_fd, EPOLL_CTL_DEL, resolver->fds[ resolver->fds_len-1UL ].fd, NULL ) ) ) FD_LOG_ERR(( "epoll_ctl(DEL) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
      fd_ssresolve_cancel( peer->full_ssresolve );
      resolver->fds_len--;
      peer->fd.idx = ULONG_MAX;
      return err;
    }
    resolver->fds_idx[ resolver->fds_len ] = peer_pool_idx( resolver->pool, peer );
    resolver->fds_len++;
    if( FD_UNLIKELY( peer->is_https ) ) {
      fd_ssresolve_init_https( peer->inc_ssresolve, peer->addr, resolver->fds[ peer->fd.idx+1UL ].fd, 0, peer->key.url.hostname, &resolver->tls,
                               &resolver->ca_store );
    } else {
      fd_ssresolve_init( peer->inc_ssresolve, peer->addr, resolver->fds[ peer->fd.idx+1UL ].fd, 0, peer->key.url.hostname );
    }
  } else {
    resolver->fds[ resolver->fds_len ] = (struct pollfd) {
      .fd      = -1,
      .events  = 0,
      .revents = 0
    };
    resolver->fds_idx[ resolver->fds_len ] = ULONG_MAX;
    resolver->fds_len++;
  }

  return 0;
}

static inline void
remove_peer( fd_http_resolver_t * resolver,
             ulong                idx ) {
  FD_TEST( idx<resolver->fds_len );

  fd_ssresolve_peer_t * cur_peer = peer_pool_ele( resolver->pool, resolver->fds_idx[ idx ] );
  for( ulong k=0UL; k<2UL; k++ ) {
    int fd = resolver->fds[ idx+k ].fd;
    if( FD_UNLIKELY( fd==-1 || !resolver->fds[ idx+k ].events ) ) continue; /* never added or already deregistered */
    if( FD_UNLIKELY( -1==epoll_ctl( resolver->epoll_fd, EPOLL_CTL_DEL, fd, NULL ) ) ) FD_LOG_ERR(( "epoll_ctl(DEL) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  fd_ssresolve_cancel( cur_peer->full_ssresolve );
  fd_ssresolve_cancel( cur_peer->inc_ssresolve );

  if( FD_UNLIKELY( resolver->fds_len==2UL ) ) {
    resolver->fds_len = 0UL;
    return;
  }

  resolver->fds[ idx ]     = resolver->fds[ resolver->fds_len-2UL ];
  resolver->fds_idx[ idx ] = resolver->fds_idx[ resolver->fds_len-2UL ];

  resolver->fds[ idx+1UL ]     = resolver->fds[ resolver->fds_len-1UL ];
  resolver->fds_idx[ idx+1UL ] = resolver->fds_idx[ resolver->fds_len-1UL ];

  fd_ssresolve_peer_t * peer = peer_pool_ele( resolver->pool, resolver->fds_idx[ idx ] );
  peer->fd.idx               = idx;

  resolver->fds_len -= 2UL;
}

static inline void
unresolve_peer( fd_http_resolver_t *   resolver,
                fd_sspeer_selector_t * selector,
                fd_ssresolve_peer_t *  peer,
                long                   now ) {
  FD_TEST( peer->state==PEER_STATE_UNRESOLVED || peer->state==PEER_STATE_REFRESHING );
  fd_sspeer_selector_remove( selector, &peer->key );
  remove_peer( resolver, peer->fd.idx );
  deadline_list_ele_remove( resolver->resolving, peer, resolver->pool );
  peer->state          = PEER_STATE_INVALID;
  peer->deadline_nanos = now + PEER_DEADLINE_NANOS_INVALID;
  deadline_list_ele_push_tail( resolver->invalid, peer, resolver->pool );
}

/* redirect_peer resolves the peer again on another port.  Only one
   redirect is followed. */

static inline void
redirect_peer( fd_http_resolver_t *   resolver,
               fd_sspeer_selector_t * selector,
               fd_ssresolve_peer_t *  peer,
               ushort                 port,
               long                   now ) {
  if( FD_UNLIKELY( peer->addr.port!=peer->key.url.resolved_addr.port ) ) {
    unresolve_peer( resolver, selector, peer, now );
    return;
  }
  peer->addr.port = fd_ushort_bswap( port );
  remove_peer( resolver, peer->fd.idx );
  deadline_list_ele_remove( resolver->resolving, peer, resolver->pool );
  peer->state = PEER_STATE_UNRESOLVED;
  deadline_list_ele_push_tail( resolver->unresolved, peer, resolver->pool );
}

/* Only wait for writability while there is something to send,
   otherwise a connected socket is always ready and the tile spins.  A
   finished resolve leaves the set entirely (events==0) since the server
   close would otherwise report HUP until the sibling finishes too. */

static inline void
update_events( fd_http_resolver_t * resolver,
               struct pollfd *      pfd,
               fd_ssresolve_t *     ssresolve ) {
  short events = 0;
  if( FD_LIKELY( !fd_ssresolve_is_done( ssresolve ) ) ) events = (short)(POLLIN | (fd_ssresolve_wants_pollout( ssresolve ) ? POLLOUT : 0));
  if( FD_LIKELY( events==pfd->events ) ) return;
  if( FD_UNLIKELY( !events ) ) {
    if( FD_UNLIKELY( -1==epoll_ctl( resolver->epoll_fd, EPOLL_CTL_DEL, pfd->fd, NULL ) ) ) FD_LOG_ERR(( "epoll_ctl(DEL) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  } else {
    struct epoll_event ev = { .events = EPOLLIN | ((events&POLLOUT) ? EPOLLOUT : 0U), .data.fd = pfd->fd };
    if( FD_UNLIKELY( -1==epoll_ctl( resolver->epoll_fd, EPOLL_CTL_MOD, pfd->fd, &ev ) ) ) FD_LOG_ERR(( "epoll_ctl(MOD) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  pfd->events = events;
}

static inline int
poll_resolve( fd_http_resolver_t *   resolver,
              fd_sspeer_selector_t * selector,
              struct pollfd *        pfd,
              fd_ssresolve_peer_t *  peer,
              fd_ssresolve_t *       ssresolve,
              ulong                  idx,
              long                   now ) {
  FD_TEST( !fd_ssresolve_is_done( ssresolve ) );
  if( FD_LIKELY( pfd->revents & POLLOUT ) ) {
    int res = fd_ssresolve_advance_poll_out( ssresolve );

    if( FD_UNLIKELY( res==FD_SSRESOLVE_ADVANCE_ERROR ) ) {
      unresolve_peer( resolver, selector, peer_pool_ele( resolver->pool, resolver->fds_idx[ idx ] ), now );
      return -1;
    }
  }

  if( FD_LIKELY( pfd->revents & POLLIN ) ) {
    fd_ssresolve_result_t resolve_result;
    int res = fd_ssresolve_advance_poll_in( ssresolve, &resolve_result );

    if( FD_UNLIKELY( res==FD_SSRESOLVE_ADVANCE_ERROR ) ) {
      unresolve_peer( resolver, selector, peer_pool_ele( resolver->pool, resolver->fds_idx[ idx ] ), now );
      return -1;
    } else if( FD_UNLIKELY( res==FD_SSRESOLVE_ADVANCE_AGAIN ) ) {
      update_events( resolver, pfd, ssresolve );
      return -1;
    } else if( FD_UNLIKELY( res==FD_SSRESOLVE_ADVANCE_REDIRECT ) ) {
      redirect_peer( resolver, selector, peer, resolve_result.redirect_port, now );
      return -1;
    } else if( FD_UNLIKELY( res==FD_SSRESOLVE_ADVANCE_ABSENT ) ) {
      /* Nothing to record here, the peer's incr_slot is already FD_SSPEER_SLOT_UNKNOWN. */
    } else if( FD_LIKELY( res==FD_SSRESOLVE_ADVANCE_RESULT ) ) {
      FD_TEST( peer->deadline_nanos>now );

      if( resolve_result.base_slot==ULONG_MAX ) {
        peer->full_slot = resolve_result.slot;
        fd_memcpy( peer->full_hash, resolve_result.hash, FD_HASH_FOOTPRINT );
      } else {
        peer->incr_base_slot = resolve_result.base_slot;
        peer->incr_slot      = resolve_result.slot;
        fd_memcpy( peer->incr_hash, resolve_result.hash, FD_HASH_FOOTPRINT );
      }
    }
  }

  update_events( resolver, pfd, ssresolve );
  return 0;
}

static inline void
poll_advance( fd_http_resolver_t *   resolver,
              fd_sspeer_selector_t * selector,
              long                   now ) {
  if( FD_LIKELY( !resolver->fds_len ) ) return;

  int nfds = fd_syscall_poll( resolver->fds, (uint)resolver->fds_len, 0 );
  if( FD_LIKELY( !nfds ) ) return;
  else if( FD_UNLIKELY( -1==nfds && errno==EINTR ) ) return;
  else if( FD_UNLIKELY( -1==nfds ) ) FD_LOG_ERR(( "poll failed (%i-%s)", errno, strerror( errno ) ));

  for( ulong i=0UL; i<resolver->fds_len; i++) {

    struct pollfd * pfd = &resolver->fds[ i ];
    if( FD_UNLIKELY( pfd->fd==-1 ) ) continue;

    fd_ssresolve_peer_t * peer = peer_pool_ele( resolver->pool, resolver->fds_idx[ i ] );
    int                   full = i&1UL ? 0 : 1; /* even indices are full, odd indices are incremental */
    fd_ssresolve_t * ssresolve = full ? peer->full_ssresolve : peer->inc_ssresolve;

    /* Process pending I/O before checking for errors.  POLLIN can
       coexist with POLLHUP when the server sends a response and then
       closes the connection (common for HTTP HEAD redirects). */
    if( FD_LIKELY( !fd_ssresolve_is_done( ssresolve ) ) ) {
      int res = poll_resolve( resolver, selector, pfd, peer, ssresolve, i, now );
      if( FD_UNLIKELY( res ) ) continue;
    }

    /* Only react to POLLERR/POLLHUP if the ssresolve hasn't completed
       yet.  After a redirect is parsed the server often closes the
       connection, which is harmless. */
    if( FD_UNLIKELY( (pfd->revents & (POLLERR|POLLHUP)) && !fd_ssresolve_is_done( ssresolve ) ) ) {
      unresolve_peer( resolver, selector, peer_pool_ele( resolver->pool, resolver->fds_idx[ i ] ), now );
      continue;
    }

    /* Once both the full and incremental snapshots are resolved, we can
       mark the peer valid and remove the peer from the list of peers to
       ping. */
    if( FD_LIKELY( fd_ssresolve_is_done( peer->full_ssresolve ) &&
                   (!resolver->incremental_snapshot_fetch || fd_ssresolve_is_done( peer->inc_ssresolve ) ) ) ) {
      peer->state                 = PEER_STATE_VALID;
      peer->deadline_nanos        = now + PEER_DEADLINE_NANOS_VALID;

      deadline_list_ele_remove( resolver->resolving, peer, resolver->pool );
      deadline_list_ele_push_tail( resolver->valid, peer, resolver->pool );
      remove_peer( resolver, peer->fd.idx );

      int has_incr = peer->incr_slot!=FD_SSPEER_SLOT_UNKNOWN && peer->incr_base_slot==peer->full_slot;
      resolver->on_resolve_cb( resolver->cb_arg, &peer->key, peer->key.url.resolved_addr, peer->full_slot,
                               has_incr ? peer->incr_slot : FD_SSPEER_SLOT_UNKNOWN, peer->full_hash,
                               has_incr ? peer->incr_hash : NULL );
    }
  }
}

long
fd_http_resolver_next_deadline( fd_http_resolver_t const * resolver ) {
  long next = LONG_MAX;
  deadline_list_t const * lists[] = { resolver->resolving, resolver->valid, resolver->invalid };
  for( ulong i=0UL; i<sizeof(lists)/sizeof(lists[0]); i++ ) {
    if( FD_LIKELY( deadline_list_is_empty( lists[ i ], resolver->pool ) ) ) continue;
    next = fd_long_min( next, deadline_list_ele_peek_head_const( lists[ i ], resolver->pool )->deadline_nanos );
  }
  if( !deadline_list_is_empty( resolver->unresolved, resolver->pool ) ) next = 0L; /* connects now */
  return next;
}

void
fd_http_resolver_advance( fd_http_resolver_t *   resolver,
                          long                   now,
                          fd_sspeer_selector_t * selector ) {
  while( !deadline_list_is_empty( resolver->unresolved, resolver->pool ) )  {
    fd_ssresolve_peer_t * peer = deadline_list_ele_pop_head( resolver->unresolved, resolver->pool );

    FD_LOG_INFO(( "resolving " FD_IP4_ADDR_FMT ":%hu", FD_IP4_ADDR_FMT_ARGS( peer->addr.addr ), fd_ushort_bswap( peer->addr.port ) ));
    /* Clear stale snapshot data so the new resolve cycle starts clean.
       Without this, a previously-valid peer could carry stale
       incr_slot/incr_hash through the invalid->unresolved cycle. */
    clear_peer_snapshot_data( peer );
    /* Peers that were already removed from the selector due to
       timeout or blacklist handling stay absent while resolving.
       Re-adding such peers here with unknown slots would bypass
       blacklist checks and contribute no useful data.  The
       on_resolve callback re-adds them once resolution succeeds. */
    int result = peer_connect( resolver, peer );
    if( FD_UNLIKELY( -1==result ) ) {
      peer->state          = PEER_STATE_INVALID;
      peer->deadline_nanos = now + PEER_DEADLINE_NANOS_INVALID;
      deadline_list_ele_push_tail( resolver->invalid, peer, resolver->pool );
      fd_sspeer_selector_remove( selector, &peer->key ); /* a redirected refresh is still listed */
    } else {
      peer->state          = PEER_STATE_REFRESHING;
      peer->deadline_nanos = now + PEER_DEADLINE_NANOS_RESOLVE;
      deadline_list_ele_push_tail( resolver->resolving, peer, resolver->pool );
    }
  }

  while( !deadline_list_is_empty( resolver->resolving, resolver->pool ) ) {
    fd_ssresolve_peer_t * peer = deadline_list_ele_peek_head( resolver->resolving, resolver->pool );
    if( FD_LIKELY( peer->deadline_nanos>now ) ) break;

    deadline_list_ele_pop_head( resolver->resolving, resolver->pool );
    peer->state          = PEER_STATE_INVALID;
    peer->deadline_nanos = now + PEER_DEADLINE_NANOS_INVALID;
    deadline_list_ele_push_tail( resolver->invalid, peer, resolver->pool );
    remove_peer( resolver, peer->fd.idx );

    fd_sspeer_selector_remove( selector, &peer->key );
  }

  while( !deadline_list_is_empty( resolver->invalid, resolver->pool ) ) {
    fd_ssresolve_peer_t * peer = deadline_list_ele_peek_head( resolver->invalid, resolver->pool );
    if( FD_LIKELY( peer->deadline_nanos>now ) ) break;

    deadline_list_ele_pop_head( resolver->invalid, resolver->pool );

    peer->addr           = peer->key.url.resolved_addr;
    peer->state          = PEER_STATE_UNRESOLVED;
    peer->deadline_nanos = 0L;
    deadline_list_ele_push_tail( resolver->unresolved, peer, resolver->pool );
  }

  while( !deadline_list_is_empty( resolver->valid, resolver->pool ) )  {
    fd_ssresolve_peer_t * peer = deadline_list_ele_peek_head( resolver->valid, resolver->pool );
    if( FD_LIKELY( peer->deadline_nanos>now ) ) break;

    deadline_list_ele_pop_head( resolver->valid, resolver->pool );

    /* Clear stale snapshot data before re-resolving so the peer
       does not carry data from the previous resolve cycle. */
    clear_peer_snapshot_data( peer );
    peer->addr = peer->key.url.resolved_addr;
    int result = peer_connect( resolver, peer );
    if( FD_UNLIKELY( -1==result ) ) {
      peer->state = PEER_STATE_INVALID;
      peer->deadline_nanos = now + PEER_DEADLINE_NANOS_INVALID;
      deadline_list_ele_push_tail( resolver->invalid, peer, resolver->pool );
      fd_sspeer_selector_remove( selector, &peer->key );
    } else {
      peer->state = PEER_STATE_REFRESHING;
      peer->deadline_nanos = now + PEER_DEADLINE_NANOS_RESOLVE;
      deadline_list_ele_push_tail( resolver->resolving, peer, resolver->pool );
    }
  }

  poll_advance( resolver, selector, now );
}
