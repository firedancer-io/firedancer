#ifndef HEADER_fd_src_flamenco_runtime_fd_blockhashes_store_h
#define HEADER_fd_src_flamenco_runtime_fd_blockhashes_store_h

#include "fd_blockhashes.h"

/* fd_blockhashes_store_t tracks the blockhash queues of live banks.
   Only the rooted bank stores a full fd_blockhashes_t permanently;
   each non-root fork records only its parent link and the single
   fd_blockhash_info_t it registers when frozen.  At most cache_cnt
   materialized queues are kept in RAM in an LRU cache.  Cache misses
   are reconstructed in RAM by walking parent links back to the nearest
   cached ancestor or the rooted queue. */

#define FD_BLOCKHASHES_STORE_ALIGN (128UL)

struct fd_blockhashes_store;
typedef struct fd_blockhashes_store fd_blockhashes_store_t;

FD_PROTOTYPES_BEGIN

/* fd_blockhashes_store_align returns the alignment of a
   fd_blockhashes_store_t struct. */
ulong
fd_blockhashes_store_align( void );

/* fd_blockhashes_store_footprint sizes the blockhashes store for a
   max_live_slots bank pool with cache_cnt materialized queues in RAM.
   Returns 0 on invalid arguments. */
ulong
fd_blockhashes_store_footprint( ulong max_live_slots,
                                ulong cache_cnt );

/* fd_blockhashes_store_new creates a blockhashes store object. */
void *
fd_blockhashes_store_new( void * shmem,
                          ulong  max_live_slots,
                          ulong  cache_cnt,
                          ulong  seed );

/* fd_blockhashes_store_join joins a shared memory region that
   corresponds to a valid fd_blockhashes_store_t struct. */
fd_blockhashes_store_t *
fd_blockhashes_store_join( void * shmem );

/* fd_blockhashes_store_init_root resets the rooted blockhash queue and
   acquires the root fork slot, returning its fork index. */
ushort
fd_blockhashes_store_init_root( fd_blockhashes_store_t * store );

/* fd_blockhashes_store_new_fork acquires a fork index whose parent is
   parent_fork_id and materializes its inherited queue into an LRU
   cache slot.  Evicts the least recently used unpinned cache entry if
   the cache is full. */
ushort
fd_blockhashes_store_new_fork( fd_blockhashes_store_t * store,
                               ushort                   parent_fork_id );

/* fd_blockhashes_store_advance_root folds new_root_fork_id's entry (if
   any) into the rooted queue and promotes new_root_fork_id to be the
   new root.  The previous root must not be pinned, and new_root_fork_id
   must be a direct child of the previous root.  The caller releases the
   old root and pruned sibling forks via fd_blockhashes_store_release. */
void
fd_blockhashes_store_advance_root( fd_blockhashes_store_t * store,
                                   ushort                   new_root_fork_id );

/* fd_blockhashes_store_release releases fork_id and frees any unpinned
   cache entry it occupies.  fork_id must not be pinned or the current
   root. */
void
fd_blockhashes_store_release( fd_blockhashes_store_t * store,
                              ushort                   fork_id );

/* fd_blockhashes_store_root returns a mutable pointer to the rooted
   blockhash queue for initialization (genesis, snapshot load, tests).
   Must only be called while the root fork is not pinned or cached. */
fd_blockhashes_t *
fd_blockhashes_store_root( fd_blockhashes_store_t * store );

/* fd_blockhashes_store_push_new registers hash with
   lamports_per_signature on fork_id.  For the root fork, pushes
   directly into the rooted queue (and its cache entry if any).  For a
   non-root fork, records the fork's single entry (which must not
   already be set) and appends it to the fork's cached queue if
   resident.  Returns the newly recorded entry for reading. */
fd_blockhash_info_t const *
fd_blockhashes_store_push_new( fd_blockhashes_store_t * store,
                               ushort                   fork_id,
                               fd_hash_t const *        hash,
                               ulong                    lamports_per_signature );

/* fd_blockhashes_store_{pin,unpin} pin and unpin the materialized
   blockhash queue of fork_id in memory.  pin reconstructs the queue on
   a cache miss and marks it most recently used; it returns a pointer
   that stays valid until the matching unpin.  unpin decrements the pin
   count.  Must only be called from the single writer (replay tile). */
fd_blockhashes_t const *
fd_blockhashes_store_pin( fd_blockhashes_store_t * store,
                          ushort                   fork_id );

void
fd_blockhashes_store_unpin( fd_blockhashes_store_t * store,
                            ushort                   fork_id );

/* fd_blockhashes_store_peek returns the in-memory blockhash queue of
   fork_id without modifying the store.  The caller must ensure fork_id
   is currently cached (for example by pinning it on the replay tile) or
   is the root fork.  Safe to call concurrently from reader tiles while
   fork_id is pinned. */
fd_blockhashes_t const *
fd_blockhashes_store_peek( fd_blockhashes_store_t const * store,
                           ushort                         fork_id );

/* fd_blockhashes_store_peek_last returns the newest blockhash entry on
   fork_id (or NULL if the queue is empty) without requiring fork_id to
   be cached or pinned.  The pointer refers to a fork entry or the root
   queue, never to cache storage.  Do not advance the root while using it. */
fd_blockhash_info_t const *
fd_blockhashes_store_peek_last( fd_blockhashes_store_t const * store,
                                ushort                         fork_id );

FD_FN_PURE static inline fd_hash_t const *
fd_blockhashes_store_peek_last_hash( fd_blockhashes_store_t const * store,
                                     ushort                         fork_id ) {
  fd_blockhash_info_t const * info = fd_blockhashes_store_peek_last( store, fork_id );
  return info ? &info->hash : NULL;
}

/* fd_blockhashes_store_clear_fork clears fork_id's blockhash queue in
   place (used by fd_banks_clear_bank in tests and harnesses). */
void
fd_blockhashes_store_clear_fork( fd_blockhashes_store_t * store,
                                 ushort                   fork_id );

/* fd_blockhashes_store_reset resets the blockhashes store.  All cache
   entries and the root must be unpinned. */
void
fd_blockhashes_store_reset( fd_blockhashes_store_t * store );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_blockhashes_store_h */
