#ifndef HEADER_fd_src_discof_restore_utils_fd_http_resolver_h
#define HEADER_fd_src_discof_restore_utils_fd_http_resolver_h

#include "fd_sspeer_selector.h"

/* Resolves snapshot slot information for http snapshot peers.  These
   peers might not publish SnapshotHashes messages through gossip,
   so we manually resolve their snapshot slot information through an
   http request. */
struct fd_http_resolver_private;
typedef struct fd_http_resolver_private fd_http_resolver_t;

#define FD_HTTP_RESOLVER_MAGIC (0xF17EDA2CE551170) /* FIREDANCE HTTP RESOLVER V0 */

typedef void
(* fd_http_resolver_on_resolve_fn_t)( void *                  _ctx,
                                      fd_sspeer_key_t const * key,
                                      fd_ip4_port_t           addr,
                                      ulong                   full_slot,
                                      ulong                   incr_slot,
                                      uchar                   full_hash[ FD_HASH_FOOTPRINT ],
                                      uchar                   incr_hash[ FD_HASH_FOOTPRINT ] );

FD_PROTOTYPES_BEGIN

FD_FN_CONST ulong
fd_http_resolver_align( void );

FD_FN_CONST ulong
fd_http_resolver_footprint( ulong peers_cnt );

void *
fd_http_resolver_new( void *                           shmem,
                      ulong                            peers_cnt,
                      int                              incremental_snapshot_fetch,
                      int                              load_ca_store,
                      fd_http_resolver_on_resolve_fn_t on_resolve_cb,
                      void *                           cb_arg,
                      int                              epoll_fd );

/* Add a peer to the resolver.  Peers are not de-duplicated and must
   be unique.  host_idx is the peer's fd_sspeer_key_t url.host_idx;
   hostname is copied for SNI and the Host header.  The peer is inserted into the selector with unknown
   slots and default latency so that subsequent on_resolve updates
   can find it.  It becomes selectable by best() once resolved.
   Returns 0 on success, and -1 otherwise. */
int
fd_http_resolver_add( fd_http_resolver_t *   resolver,
                      fd_ip4_port_t          addr,
                      char const *           hostname,
                      uint                   host_idx,
                      int                    is_https,
                      fd_sspeer_selector_t * selector );

fd_http_resolver_t *
fd_http_resolver_join( void * shresolve );

/* Advance the resolver forward in time until "now".  Called
   periodically to continuously resolve snapshot slot information from
   peers.  Takes a handle to the selector object to invalidate peers
   from both the resolver and selector. */
void
fd_http_resolver_advance( fd_http_resolver_t *   resolver,
                          long                   now,
                          fd_sspeer_selector_t * selector );

/* fd_http_resolver_next_deadline returns the earliest wallclock at
   which advance has timer work: a resolve times out, a valid peer is
   due a refresh, or an invalid one a retry.  Returns 0 if a peer awaits
   connection, or LONG_MAX if no work is pending. */

long
fd_http_resolver_next_deadline( fd_http_resolver_t const * resolver );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_discof_restore_utils_fd_http_resolver_h */
