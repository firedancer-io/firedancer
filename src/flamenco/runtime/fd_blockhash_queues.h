#ifndef HEADER_fd_src_flamenco_runtime_fd_blockhash_queues_h
#define HEADER_fd_src_flamenco_runtime_fd_blockhash_queues_h

#include "fd_blockhashes.h"

/* fd_blockhash_queues_t tracks blockhash queues for tracked forks.

   It is a hot-cold structure like cost_tracker: it compactly stores
   blockhash queues fork-aware across all banks, but only a few cache
   slots are provided for efficient querying (managed with pin/unpin).

   Mutations and pin/unpin are single-writer (replay/snapin).  peek,
   peek_last_hash, and peek_last are read-only and wait-free for
   concurrent readers while the target fork is pinned or is root. */

#define FD_BLOCKHASH_QUEUES_CACHE_CNT (8UL)
#define FD_BLOCKHASH_QUEUES_SLOT_CNT  (FD_BLOCKHASH_QUEUES_CACHE_CNT + 1UL)

struct fd_blockhash_queues;
typedef struct fd_blockhash_queues fd_blockhash_queues_t;

FD_PROTOTYPES_BEGIN

ulong
fd_blockhash_queues_align( void );

ulong
fd_blockhash_queues_footprint( ulong max_live_slots );

void *
fd_blockhash_queues_new( void * mem,
                         ulong  max_live_slots,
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
   if any.  The fork must not be the root, pinned, or still needed by a
   descendant. */

void
fd_blockhash_queues_purge_fork( fd_blockhash_queues_t * queues,
                                uint                    fork_id );

/* fd_blockhash_queues_advance_root makes fork_id the root, materializing
   its queue if needed.  A non-root fork_id must have inserted a
   blockhash (advance_root is only valid for frozen banks, and frozen
   banks must have a block hash).  The caller is responsible for purging
   obsolete forks. */

void
fd_blockhash_queues_advance_root( fd_blockhash_queues_t * queues,
                                  uint                    fork_id );

/* fd_blockhash_queues_snap_insert restores a hash and its fee to the
   root queue.  hash_index must be strictly increasing and less than
   ULONG_MAX-1 to leave room for the next insertion.  The root queue
   must not be pinned. */

void
fd_blockhash_queues_snap_insert( fd_blockhash_queues_t * queues,
                                 uint                    fork_id,
                                 fd_hash_t const *       hash,
                                 ulong                   hash_index,
                                 ulong                   lamports_per_signature );

/* fd_blockhash_queues_insert appends a hash and its fee at the fork's
   next hash index.  A non-root fork may insert at most once.  The fork
   must not be pinned. */

void
fd_blockhash_queues_insert( fd_blockhash_queues_t * queues,
                            uint                    fork_id,
                            fd_hash_t const *       hash,
                            ulong                   lamports_per_signature );

/* fd_blockhash_queues_peek_last_hash returns a borrowed pointer to the
   fork's latest hash, or NULL if the queue is empty.  Wait-free; the
   caller must not race with insert, snap_insert, purge_fork, or reset
   on fork_id, or retain the pointer across them. */

fd_hash_t const *
fd_blockhash_queues_peek_last_hash( fd_blockhash_queues_t const * queues,
                                    uint                          fork_id );

/* fd_blockhash_queues_peek_last copies the latest hash, index, and fee
   to info_out and returns 1.  If the queue is empty, returns 0 and
   leaves info_out unchanged.  Wait-free; the caller must not race with
   insert, snap_insert, purge_fork, or reset on fork_id. */

int
fd_blockhash_queues_peek_last( fd_blockhash_queues_t const * queues,
                               uint                          fork_id,
                               fd_blockhash_info_t *         info_out );

/* fd_blockhash_queues_pin ensures fork_id's full queue is cached and
   increments its pin count (nesting).  Unmodified forks share and pin
   their nearest ancestor's queue.  Single-writer only; do not insert
   while pinned.

   WARNING: the number of cache slots is limited, and must be kept in
            sync with the max number of outstanding pins.  All pins are
            currently managed by the replay tile. */

fd_blockhashes_t const *
fd_blockhash_queues_pin( fd_blockhash_queues_t * queues,
                         uint                    fork_id );

/* fd_blockhash_queues_unpin releases a pin from fd_blockhash_queues_pin. */

void
fd_blockhash_queues_unpin( fd_blockhash_queues_t * queues,
                           uint                    fork_id );

/* fd_blockhash_queues_peek returns fork_id's cached queue (wait-free).
   Caller must ensure fork_id (or its inherited ancestor) is pinned or
   root. */

fd_blockhashes_t const *
fd_blockhash_queues_peek( fd_blockhash_queues_t const * queues,
                          uint                          fork_id );

/* fd_blockhash_queues_reset discards all queues and invalidates all
   forks. */

void
fd_blockhash_queues_reset( fd_blockhash_queues_t * queues );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_blockhash_queues_h */
