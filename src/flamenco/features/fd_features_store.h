#ifndef HEADER_fd_src_flamenco_features_fd_features_store_h
#define HEADER_fd_src_flamenco_features_fd_features_store_h

#include "fd_features.h"

/* fd_features_store_t tracks the feature sets of live banks.  Only the
   rooted bank stores a full fd_features_t permanently; each fork that
   changes features relative to its parent records only its parent link,
   an activation slot, and a bitmask of changed features.  Banks that do
   not change features share their parent's fork index via reference
   counting.  At most cache_cnt materialized fd_features_t tables are
   kept in RAM in an LRU cache; cache misses are reconstructed in RAM
   by walking parent links back to the nearest cached ancestor or the
   rooted feature set. */

#define FD_FEATURES_STORE_ALIGN (128UL)

struct fd_features_store;
typedef struct fd_features_store fd_features_store_t;

FD_PROTOTYPES_BEGIN

/* fd_features_store_align returns the alignment of a
   fd_features_store_t struct. */
ulong
fd_features_store_align( void );

/* fd_features_store_footprint sizes the features store for a
   max_live_slots bank pool with cache_cnt materialized feature sets in
   RAM.  Returns 0 on invalid arguments. */
ulong
fd_features_store_footprint( ulong max_live_slots,
                             ulong cache_cnt );

/* fd_features_store_new creates a features store object. */
void *
fd_features_store_new( void * shmem,
                       ulong  max_live_slots,
                       ulong  cache_cnt );

/* fd_features_store_join joins a shared memory region that corresponds
   to a valid fd_features_store_t struct. */
fd_features_store_t *
fd_features_store_join( void * shmem );

/* fd_features_store_init_root resets the rooted feature set to all
   disabled and acquires the root fork slot, returning its fork index. */
ushort
fd_features_store_init_root( fd_features_store_t * store );

/* fd_features_store_acquire increments the reference count of fork_id
   when a child bank inherits its parent's feature set unchanged. */
void
fd_features_store_acquire( fd_features_store_t * store,
                           ushort                fork_id );

/* fd_features_store_advance_root folds any feature changes between the
   previous root and new_root_fork_id into the rooted feature set and
   promotes new_root_fork_id to be the new root.  The previous root must
   not be pinned. */
void
fd_features_store_advance_root( fd_features_store_t * store,
                                ushort                new_root_fork_id );

/* fd_features_store_release decrements the reference count of fork_id
   and frees it (and any unreferenced ancestors) when the count reaches
   zero.  A fork reaching refcnt 0 must not be pinned or the current
   root. */
void
fd_features_store_release( fd_features_store_t * store,
                           ushort                fork_id );

/* fd_features_store_root returns a mutable pointer to the rooted
   feature set for initialization (genesis, snapshot load, tests).  Must
   only be called while the root fork is not pinned or cached. */
fd_features_t *
fd_features_store_root( fd_features_store_t * store );

/* fd_features_store_apply updates fork_id's feature set to match next,
   returning the resulting fork index (which may equal fork_id if
   unchanged or updated in place, or a newly allocated child fork if
   shared with another bank).  On replacement, releases one reference on
   the previous fork_id. */
ushort
fd_features_store_apply( fd_features_store_t * store,
                         ushort                fork_id,
                         fd_features_t const * next );

/* fd_features_store_set sets a single feature (by index in
   [0, FD_FEATURE_ID_CNT)) to activation_slot on fork_id, returning the
   resulting fork index.  See fd_features_store_apply for ownership
   semantics. */
ushort
fd_features_store_set( fd_features_store_t * store,
                       ushort                fork_id,
                       ulong                 feature_idx,
                       ulong                 activation_slot );

/* fd_features_store_{pin,unpin} pin and unpin the materialized feature
   set of fork_id in memory.  pin reconstructs the feature set on a
   cache miss and marks it most recently used; it returns a pointer that
   stays valid until the matching unpin.  Must only be called from the
   single writer (replay tile). */
fd_features_t const *
fd_features_store_pin( fd_features_store_t * store,
                       ushort                fork_id );

void
fd_features_store_unpin( fd_features_store_t * store,
                         ushort                fork_id );

/* fd_features_store_peek returns the in-memory feature set of fork_id
   without modifying the store.  The caller must ensure fork_id is
   currently cached (for example by pinning it on the replay tile) or is
   the root fork.  Safe to call concurrently from reader tiles while
   fork_id is pinned. */
fd_features_t const *
fd_features_store_peek( fd_features_store_t const * store,
                        ushort                      fork_id );

/* fd_features_store_read returns a pointer to fork_id's feature set
   without modifying the store.  Returns the in-memory pointer directly
   when fork_id is cached or is the root fork; otherwise materializes
   into scratch and returns scratch. */
fd_features_t const *
fd_features_store_read( fd_features_store_t const * store,
                        ushort                      fork_id,
                        fd_features_t *             scratch );

/* fd_features_store_get returns the activation slot of feature_idx on
   fork_id.  Safe to call from reader tiles while fork_id is pinned, and
   also works on uncached forks from the single writer (replay tile) by
   walking ancestor bitmasks without touching the cache. */
FD_FN_PURE ulong
fd_features_store_get( fd_features_store_t const * store,
                       ushort                      fork_id,
                       ulong                       feature_idx );

/* fd_features_store_clear_fork replaces fork_id with a fresh all-disabled
   fork (or clears root in place if fork_id is the sole root reference),
   returning the resulting fork index.  Used by fd_banks_clear_bank. */
ushort
fd_features_store_clear_fork( fd_features_store_t * store,
                              ushort                fork_id );

/* fd_features_store_reset resets the features store.  All cache entries
   and the root must be unpinned. */
void
fd_features_store_reset( fd_features_store_t * store );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_features_fd_features_store_h */
