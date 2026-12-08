#ifndef HEADER_fd_src_flamenco_runtime_fd_blockhash_queues_h
#define HEADER_fd_src_flamenco_runtime_fd_blockhash_queues_h

#include "fd_blockhashes.h"

/* fd_blockhash_queues_t tracks blockhash queues for the set of tracked
   banks and forks.  It tracks block hashes for every bank and also
   tracks a cached set of full blockhash queues. */

struct fd_blockhash_queues;
typedef struct fd_blockhash_queues fd_blockhash_queues_t;

FD_PROTOTYPES_BEGIN

ulong
fd_blockhash_queues_align( void );

ulong
fd_blockhash_queues_footprint( ulong max_live_slots,
                               ulong cache_cnt );

void *
fd_blockhash_queues_new( void * mem,
                         ulong  max_live_slots,
                         ulong  cache_cnt,
                         ulong  seed );

fd_blockhash_queues_t *
fd_blockhash_queues_join( void * mem );

/* fd_blockhash_queues_init creates an empty root queue after new or
   reset and returns the root's fork ID in [0,max_live_slots). */

uint
fd_blockhash_queues_init( fd_blockhash_queues_t * queues );

/* fd_blockhash_queues_new_fork creates a child of parent_fork_id and
   returns the child's fork id. */

uint
fd_blockhash_queues_new_fork( fd_blockhash_queues_t * queues,
                              uint                    parent_fork_id );

/* fd_blockhash_queues_purge_fork releases fork_id and its cached queue,
   if any.  The fork must not be the root or still needed by a
   descendant.  Do not call while holding a query read lock. */

void
fd_blockhash_queues_purge_fork( fd_blockhash_queues_t * queues,
                                uint                    fork_id );

/* fd_blockhash_queues_advance_root makes fork_id the root.  The caller
   is responsible for purging obsolete forks.  Do not call while holding
   a query read lock. */

void
fd_blockhash_queues_advance_root( fd_blockhash_queues_t * queues,
                                  uint                    fork_id );

/* fd_blockhash_queues_snap_insert restores a hash and its fee to the
   root queue.  hash_index must be strictly increasing and less than
   ULONG_MAX-1 to leave room for the next insertion.  Do not call while
   holding a query read lock. */

void
fd_blockhash_queues_snap_insert( fd_blockhash_queues_t * queues,
                                 uint                    fork_id,
                                 fd_hash_t const *       hash,
                                 ulong                   hash_index,
                                 ulong                   lamports_per_signature );

/* fd_blockhash_queues_insert appends a hash and its fee at the fork's
   next hash index.  A non-root fork may insert at most once.  Do not
   call while holding a query read lock. */

void
fd_blockhash_queues_insert( fd_blockhash_queues_t * queues,
                            uint                    fork_id,
                            fd_hash_t const *       hash,
                            ulong                   lamports_per_signature );

/* fd_blockhash_queues_peek_last_hash returns a borrowed pointer to the
   fork's latest hash, or NULL if the queue is empty.  Lock-free; the
   caller must not race with insert, snap_insert, purge_fork, or reset
   on fork_id, or retain the pointer across them. */

fd_hash_t const *
fd_blockhash_queues_peek_last_hash( fd_blockhash_queues_t const * queues,
                                    uint                          fork_id );

/* fd_blockhash_queues_peek_last copies the latest hash, index, and fee
   to info_out and returns 1.  If the queue is empty, returns 0 and
   leaves info_out unchanged.  Lock-free; the caller must not race with
   insert, snap_insert, purge_fork, or reset on fork_id. */

int
fd_blockhash_queues_peek_last( fd_blockhash_queues_t const * queues,
                               uint                          fork_id,
                               fd_blockhash_info_t *         info_out );

/* fd_blockhash_queues_query acquires the shared read lock and returns
   fork_id's full queue.  Pair with query_fini. */

fd_blockhashes_t const *
fd_blockhash_queues_query( fd_blockhash_queues_t * queues,
                           uint                    fork_id );

/* fd_blockhash_queues_query_fini releases the read lock acquired by
   query.  Do not use the returned pointer after this call. */

void
fd_blockhash_queues_query_fini( fd_blockhash_queues_t * queues );

/* fd_blockhash_queues_reset discards all queues and invalidates all
   forks.  Do not call while holding a query read lock. */

void
fd_blockhash_queues_reset( fd_blockhash_queues_t * queues );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_blockhash_queues_h */
