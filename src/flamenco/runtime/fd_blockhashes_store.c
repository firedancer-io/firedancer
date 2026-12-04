#include "fd_blockhashes_store.h"

#define FD_BLOCKHASHES_STORE_MAGIC (0xF17EDA2CB40C8B00UL) /* FIREDANCER BLOCKHASHES STORE V0 */

/* fork_t is the metadata of one bank's blockhash queue.  Each non-root
   fork inherits its parent's queue and records at most one registered
   blockhash entry.  Its full materialized queue is cached on demand in
   cache_ent_t and reconstructed on cache misses by walking parent links
   back to the nearest cached ancestor or the rooted queue. */
struct fork {
  ushort              next;
  ushort              parent;    /* USHORT_MAX for root or a cleared standalone fork */
  ushort              cache_idx; /* USHORT_MAX if the queue is not cached */
  uchar               has_entry; /* 1 if this fork registered its own blockhash */
  fd_blockhash_info_t entry;
};
typedef struct fork fork_t;

#define POOL_NAME  fork_pool
#define POOL_T     fork_t
#define POOL_IDX_T ushort
#include "../../util/tmpl/fd_pool.c"

/* cache_ent_t is an in-memory slot holding one materialized blockhash
   queue, plus the bookkeeping needed to pin and evict it. */
struct cache_ent {
  ulong            fork_idx; /* ULONG_MAX if the entry is empty */
  ulong            pin_cnt;
  ulong            lru;
  fd_blockhashes_t bhq[1];
};
typedef struct cache_ent cache_ent_t;

struct fd_blockhashes_store {
  ulong            magic;
  ulong            cache_cnt;
  ulong            seed;
  ulong            fork_off;
  ulong            cache_off;
  ulong            lru;
  ulong            root_pin_cnt;
  ushort           root_fork_id;
  fd_blockhashes_t root[1];
};

static inline fork_t *
forks( fd_blockhashes_store_t const * store ) {
  return fd_type_pun( (uchar *)store + store->fork_off );
}

static inline cache_ent_t *
cache( fd_blockhashes_store_t const * store ) {
  return fd_type_pun( (uchar *)store + store->cache_off );
}

static inline fork_t *
fork_query( fd_blockhashes_store_t const * store,
            ulong                          fork_idx ) {
  fork_t * pool = forks( store );
  FD_CHECK_CRIT( fork_idx<fork_pool_max( pool ), "invariant violation: invalid blockhashes fork index" );
  return pool + fork_idx;
}

/* cache_evict frees the least recently used unpinned cache entry and
   assigns it to fork_idx.  Nothing is written out on eviction because
   any fork's queue can be reconstructed from the rooted queue and
   ancestor entries. */

static cache_ent_t *
cache_evict( fd_blockhashes_store_t * store,
             ulong                    fork_idx ) {
  fork_t *      pool = forks( store );
  cache_ent_t * ent  = cache( store );

  cache_ent_t * victim = NULL;
  for( ulong i=0UL; i<store->cache_cnt; i++ ) {
    if( !ent[i].pin_cnt && (!victim || ent[i].lru<victim->lru) ) victim = ent+i;
  }
  FD_CHECK_CRIT( victim, "every blockhashes cache entry is pinned" );

  if( victim->fork_idx!=ULONG_MAX ) {
    pool[ victim->fork_idx ].cache_idx = USHORT_MAX;
  }
  victim->fork_idx          = fork_idx;
  pool[ fork_idx ].cache_idx = (ushort)( victim - ent );
  return victim;
}

/* cache_materialize populates dst with the full blockhash queue of
   fork_idx by walking parent links until hitting a cached ancestor,
   the rooted queue, a detached fork, or FD_BLOCKHASHES_DEQ_MAX
   entries, then replaying entries oldest to newest. */

static void
cache_materialize( fd_blockhashes_store_t const * store,
                   ulong                          fork_idx,
                   fd_blockhashes_t *             dst ) {
  fork_t const * pool = forks( store );

  ushort path[ FD_BLOCKHASHES_DEQ_MAX ];
  ulong  path_cnt = 0UL;
  ulong  base_idx = ULONG_MAX;
  int    use_root = 0;

  ulong cur = fork_idx;
  while( path_cnt<FD_BLOCKHASHES_DEQ_MAX ) {
    if( cur==(ulong)store->root_fork_id ) {
      use_root = 1;
      break;
    }
    fork_t const * f = fork_query( store, cur );
    if( cur!=fork_idx && f->cache_idx!=USHORT_MAX ) {
      base_idx = cur;
      break;
    }
    if( f->has_entry ) path[ path_cnt++ ] = (ushort)cur;
    if( f->parent==USHORT_MAX ) break;
    cur = (ulong)f->parent;
  }

  if( base_idx!=ULONG_MAX ) {
    cache_ent_t const * base = cache( store ) + pool[ base_idx ].cache_idx;
    fd_memcpy( dst, base->bhq, sizeof(fd_blockhashes_t) );
  } else if( use_root ) {
    fd_memcpy( dst, store->root, sizeof(fd_blockhashes_t) );
  } else {
    fd_blockhashes_init( dst, store->root->seed );
  }

  for( ulong i=path_cnt; i>0UL; i-- ) {
    fork_t const *        f    = pool + path[ i-1UL ];
    fd_blockhash_info_t * info = fd_blockhashes_push_new( dst, &f->entry.hash );
    info->lamports_per_signature = f->entry.lamports_per_signature;
    info->hash_index             = f->entry.hash_index;
  }
}

static cache_ent_t *
cache_get( fd_blockhashes_store_t * store,
           ulong                    fork_idx ) {
  fork_t * f = fork_query( store, fork_idx );
  if( f->cache_idx!=USHORT_MAX ) return cache( store ) + f->cache_idx;

  cache_ent_t * ent = cache_evict( store, fork_idx );
  cache_materialize( store, fork_idx, ent->bhq );
  return ent;
}

ulong
fd_blockhashes_store_align( void ) {
  return FD_BLOCKHASHES_STORE_ALIGN;
}

ulong
fd_blockhashes_store_footprint( ulong max_live_slots,
                                ulong cache_cnt ) {
  if( FD_UNLIKELY( !max_live_slots || max_live_slots>=USHORT_MAX || !cache_cnt ) ) return 0UL;
  cache_cnt = fd_ulong_min( cache_cnt, max_live_slots );

  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, FD_BLOCKHASHES_STORE_ALIGN, sizeof(fd_blockhashes_store_t)       );
  l = FD_LAYOUT_APPEND( l, fork_pool_align(),          fork_pool_footprint( max_live_slots ) );
  l = FD_LAYOUT_APPEND( l, alignof(cache_ent_t),       sizeof(cache_ent_t)*cache_cnt         );
  return FD_LAYOUT_FINI( l, FD_BLOCKHASHES_STORE_ALIGN );
}

void *
fd_blockhashes_store_new( void * shmem,
                          ulong  max_live_slots,
                          ulong  cache_cnt,
                          ulong  seed ) {
  if( FD_UNLIKELY( !shmem ) ) {
    FD_LOG_WARNING(( "NULL shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, fd_blockhashes_store_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_blockhashes_store_footprint( max_live_slots, cache_cnt ) ) ) {
    FD_LOG_WARNING(( "invalid max_live_slots %lu or cache_cnt %lu", max_live_slots, cache_cnt ));
    return NULL;
  }

  cache_cnt = fd_ulong_min( cache_cnt, max_live_slots );

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  fd_blockhashes_store_t * store     = FD_SCRATCH_ALLOC_APPEND( l, FD_BLOCKHASHES_STORE_ALIGN, sizeof(fd_blockhashes_store_t)       );
  void *                   fork_mem  = FD_SCRATCH_ALLOC_APPEND( l, fork_pool_align(),          fork_pool_footprint( max_live_slots ) );
  cache_ent_t *            cache_mem = FD_SCRATCH_ALLOC_APPEND( l, alignof(cache_ent_t),       sizeof(cache_ent_t)*cache_cnt         );
  FD_SCRATCH_ALLOC_FINI( l, FD_BLOCKHASHES_STORE_ALIGN );

  fork_t * pool = fork_pool_join( fork_pool_new( fork_mem, max_live_slots ) );
  if( FD_UNLIKELY( !pool ) ) {
    FD_LOG_WARNING(( "failed to create blockhashes fork pool" ));
    return NULL;
  }

  store->cache_cnt    = cache_cnt;
  store->seed         = seed;
  store->fork_off     = (ulong)pool      - (ulong)store;
  store->cache_off    = (ulong)cache_mem - (ulong)store;
  store->root_pin_cnt = 0UL;
  for( ulong i=0UL; i<cache_cnt; i++ ) cache_mem[ i ].pin_cnt = 0UL;
  fd_blockhashes_store_reset( store );

  FD_COMPILER_MFENCE();
  FD_VOLATILE( store->magic ) = FD_BLOCKHASHES_STORE_MAGIC;
  FD_COMPILER_MFENCE();

  return shmem;
}

fd_blockhashes_store_t *
fd_blockhashes_store_join( void * shmem ) {
  fd_blockhashes_store_t * store = shmem;

  if( FD_UNLIKELY( !store ) ) {
    FD_LOG_WARNING(( "NULL shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)store, fd_blockhashes_store_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( store->magic!=FD_BLOCKHASHES_STORE_MAGIC ) ) {
    FD_LOG_WARNING(( "bad magic" ));
    return NULL;
  }

  return store;
}

void
fd_blockhashes_store_reset( fd_blockhashes_store_t * store ) {
  FD_CHECK_CRIT( !store->root_pin_cnt, "invariant violation: resetting pinned root blockhashes" );
  fork_t * pool = forks( store );
  ulong    max  = fork_pool_max( pool );
  for( ulong i=0UL; i<max; i++ ) {
    pool[ i ] = (fork_t){ .parent = USHORT_MAX, .cache_idx = USHORT_MAX };
  }
  fork_pool_reset( pool );
  store->lru          = 0UL;
  store->root_fork_id = USHORT_MAX;
  fd_blockhashes_init( store->root, store->seed );

  cache_ent_t * ent = cache( store );
  for( ulong i=0UL; i<store->cache_cnt; i++ ) {
    FD_CHECK_CRIT( !ent[i].pin_cnt, "invariant violation: resetting pinned blockhashes cache" );
    ent[i].fork_idx = ULONG_MAX;
    ent[i].lru      = 0UL;
  }
}

ushort
fd_blockhashes_store_init_root( fd_blockhashes_store_t * store ) {
  fd_blockhashes_store_reset( store );
  fork_t * pool = forks( store );
  FD_CHECK_CRIT( fork_pool_free( pool ), "invariant violation: no free blockhashes forks" );
  ulong fork_idx = fork_pool_idx_acquire( pool );
  pool[ fork_idx ].parent    = USHORT_MAX;
  pool[ fork_idx ].cache_idx = USHORT_MAX;
  pool[ fork_idx ].has_entry = 0;
  store->root_fork_id        = (ushort)fork_idx;
  return (ushort)fork_idx;
}

ushort
fd_blockhashes_store_new_fork( fd_blockhashes_store_t * store,
                               ushort                   parent_fork_id ) {
  (void)fork_query( store, (ulong)parent_fork_id );
  fork_t * pool = forks( store );
  FD_CHECK_CRIT( fork_pool_free( pool ), "invariant violation: no free blockhashes forks" );

  ulong fork_idx = fork_pool_idx_acquire( pool );
  pool[ fork_idx ].parent    = parent_fork_id;
  pool[ fork_idx ].cache_idx = USHORT_MAX;
  pool[ fork_idx ].has_entry = 0;

  /* Keep parent hot when the cache has room so sibling forks can clone
     directly from it instead of evicting it first. */
  if( store->cache_cnt>1UL && pool[ parent_fork_id ].cache_idx!=USHORT_MAX ) {
    cache( store )[ pool[ parent_fork_id ].cache_idx ].lru = ++store->lru;
  }

  cache_ent_t * ent = cache_evict( store, fork_idx );
  cache_materialize( store, fork_idx, ent->bhq );
  ent->lru = ++store->lru;
  return (ushort)fork_idx;
}

void
fd_blockhashes_store_advance_root( fd_blockhashes_store_t * store,
                                   ushort                   new_root_fork_id ) {
  FD_CHECK_CRIT( !store->root_pin_cnt, "invariant violation: advancing root while root blockhashes is pinned" );
  fork_t * new_root = fork_query( store, (ulong)new_root_fork_id );
  FD_CHECK_CRIT( new_root->parent==store->root_fork_id, "invariant violation: advancing root to non-child blockhashes fork" );

  if( new_root->has_entry ) {
    fd_blockhash_info_t * info = fd_blockhashes_push_new( store->root, &new_root->entry.hash );
    info->lamports_per_signature = new_root->entry.lamports_per_signature;
    info->hash_index             = new_root->entry.hash_index;
    new_root->has_entry          = 0;
  }

  new_root->parent    = USHORT_MAX;
  store->root_fork_id = new_root_fork_id;

  /* If the new root occupies an unpinned cache slot, drop the duplicate
     copy now that store->root holds the identical queue.  If it is
     pinned (e.g. by snapmk), keep the cache slot alive until unpin. */
  if( new_root->cache_idx!=USHORT_MAX ) {
    cache_ent_t * ent = cache( store ) + new_root->cache_idx;
    if( !ent->pin_cnt ) {
      ent->fork_idx       = ULONG_MAX;
      ent->lru            = 0UL;
      new_root->cache_idx = USHORT_MAX;
    }
  }
}

void
fd_blockhashes_store_release( fd_blockhashes_store_t * store,
                              ushort                   fork_id ) {
  FD_CHECK_CRIT( fork_id!=store->root_fork_id, "invariant violation: releasing root blockhashes fork" );
  fork_t * f = fork_query( store, (ulong)fork_id );
  if( f->cache_idx!=USHORT_MAX ) {
    cache_ent_t * ent = cache( store ) + f->cache_idx;
    FD_CHECK_CRIT( !ent->pin_cnt, "invariant violation: releasing a pinned blockhashes queue" );
    ent->fork_idx = ULONG_MAX;
    ent->lru      = 0UL;
    f->cache_idx  = USHORT_MAX;
  }
  f->parent    = USHORT_MAX;
  f->has_entry = 0;
  fork_pool_idx_release( forks( store ), (ulong)fork_id );
}

fd_blockhashes_t *
fd_blockhashes_store_root( fd_blockhashes_store_t * store ) {
  FD_CHECK_CRIT( store->root_fork_id!=USHORT_MAX, "invariant violation: root blockhashes fork not initialized" );
  FD_CHECK_CRIT( !store->root_pin_cnt,            "invariant violation: modifying pinned root blockhashes" );
  fork_t const * root = fork_query( store, (ulong)store->root_fork_id );
  FD_CHECK_CRIT( root->cache_idx==USHORT_MAX,     "invariant violation: modifying cached root blockhashes" );
  return store->root;
}

fd_blockhash_info_t const *
fd_blockhashes_store_push_new( fd_blockhashes_store_t * store,
                               ushort                   fork_id,
                               fd_hash_t const *        hash,
                               ulong                    lamports_per_signature ) {
  fork_t * f = fork_query( store, (ulong)fork_id );

  if( FD_UNLIKELY( fork_id==store->root_fork_id ) ) {
    fd_blockhash_info_t * info = fd_blockhashes_push_new( store->root, hash );
    info->lamports_per_signature = lamports_per_signature;
    if( FD_UNLIKELY( f->cache_idx!=USHORT_MAX ) ) {
      fd_blockhash_info_t * cinfo = fd_blockhashes_push_new( cache( store )[ f->cache_idx ].bhq, hash );
      cinfo->lamports_per_signature = lamports_per_signature;
      cinfo->hash_index             = info->hash_index;
    }
    return info;
  }

  FD_CHECK_CRIT( !f->has_entry, "invariant violation: blockhash already registered for fork" );
  if( FD_LIKELY( f->cache_idx!=USHORT_MAX ) ) {
    fd_blockhashes_t *    bhq  = cache( store )[ f->cache_idx ].bhq;
    fd_blockhash_info_t * info = fd_blockhashes_push_new( bhq, hash );
    info->lamports_per_signature = lamports_per_signature;
    f->entry     = *info;
    f->has_entry = 1;
    return &f->entry;
  }

  fd_blockhash_info_t const * last = (f->parent!=USHORT_MAX)
                                   ? fd_blockhashes_store_peek_last( store, f->parent )
                                   : NULL;
  f->entry = (fd_blockhash_info_t) {
    .hash                   = *hash,
    .lamports_per_signature = lamports_per_signature,
    .hash_index             = last ? last->hash_index + 1UL : 0UL,
  };
  f->has_entry = 1;
  return &f->entry;
}

fd_blockhashes_t const *
fd_blockhashes_store_pin( fd_blockhashes_store_t * store,
                          ushort                   fork_id ) {
  fork_t * f = fork_query( store, (ulong)fork_id );
  if( f->cache_idx!=USHORT_MAX ) {
    cache_ent_t * ent = cache( store ) + f->cache_idx;
    ent->pin_cnt++;
    ent->lru = ++store->lru;
    return ent->bhq;
  }
  if( fork_id==store->root_fork_id ) {
    store->root_pin_cnt++;
    return store->root;
  }
  cache_ent_t * ent = cache_get( store, (ulong)fork_id );
  ent->pin_cnt++;
  ent->lru = ++store->lru;
  return ent->bhq;
}

void
fd_blockhashes_store_unpin( fd_blockhashes_store_t * store,
                            ushort                   fork_id ) {
  fork_t * f = fork_query( store, (ulong)fork_id );
  if( f->cache_idx!=USHORT_MAX ) {
    cache_ent_t * ent = cache( store ) + f->cache_idx;
    FD_CHECK_CRIT( ent->pin_cnt, "invariant violation: unpinning an unpinned blockhashes queue" );
    ent->pin_cnt--;
    if( FD_UNLIKELY( fork_id==store->root_fork_id && !ent->pin_cnt ) ) {
      ent->fork_idx = ULONG_MAX;
      ent->lru      = 0UL;
      f->cache_idx  = USHORT_MAX;
    }
    return;
  }
  FD_CHECK_CRIT( fork_id==store->root_fork_id && store->root_pin_cnt,
                 "invariant violation: unpinning an unpinned blockhashes queue" );
  store->root_pin_cnt--;
}

fd_blockhashes_t const *
fd_blockhashes_store_peek( fd_blockhashes_store_t const * store,
                           ushort                         fork_id ) {
  fork_t const * f = fork_query( store, (ulong)fork_id );
  if( f->cache_idx!=USHORT_MAX ) return cache( store )[ f->cache_idx ].bhq;
  FD_CHECK_CRIT( fork_id==store->root_fork_id, "invariant violation: blockhashes queue is not cached" );
  return store->root;
}

fd_blockhash_info_t const *
fd_blockhashes_store_peek_last( fd_blockhashes_store_t const * store,
                                ushort                         fork_id ) {
  ulong cur = (ulong)fork_id;
  for(;;) {
    if( cur==(ulong)store->root_fork_id ) {
      return fd_blockhashes_peek_last( store->root );
    }
    fork_t const * f = fork_query( store, cur );
    if( f->has_entry ) return &f->entry;
    if( f->parent==USHORT_MAX ) return NULL;
    cur = (ulong)f->parent;
  }
}

void
fd_blockhashes_store_clear_fork( fd_blockhashes_store_t * store,
                                 ushort                   fork_id ) {
  fork_t * f = fork_query( store, (ulong)fork_id );
  if( fork_id==store->root_fork_id ) {
    FD_CHECK_CRIT( !store->root_pin_cnt, "invariant violation: clearing pinned root blockhashes" );
    if( f->cache_idx!=USHORT_MAX ) {
      cache_ent_t * ent = cache( store ) + f->cache_idx;
      FD_CHECK_CRIT( !ent->pin_cnt, "invariant violation: clearing pinned blockhashes queue" );
      ent->fork_idx = ULONG_MAX;
      ent->lru      = 0UL;
      f->cache_idx  = USHORT_MAX;
    }
    fd_blockhashes_init( store->root, store->seed );
    return;
  }

  f->parent    = USHORT_MAX;
  f->has_entry = 0;
  if( f->cache_idx!=USHORT_MAX ) {
    cache_ent_t * ent = cache( store ) + f->cache_idx;
    FD_CHECK_CRIT( !ent->pin_cnt, "invariant violation: clearing pinned blockhashes queue" );
    fd_blockhashes_init( ent->bhq, store->seed );
    ent->lru = ++store->lru;
  } else {
    cache_ent_t * ent = cache_evict( store, (ulong)fork_id );
    fd_blockhashes_init( ent->bhq, store->seed );
    ent->lru = ++store->lru;
  }
}
