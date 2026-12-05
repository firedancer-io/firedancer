#include "fd_features_store.h"

#define FD_FEATURES_STORE_MAGIC (0xF17EDA2CFE47B000UL) /* FIREDANCER FEATURES STORE V0 */

#define FD_FEATURES_MASK_WORDS ((FD_FEATURE_ID_CNT+63UL)/64UL)

/* fork_t is the metadata of one distinct feature set in the fork tree.
   Banks that do not change features share their parent's fork_t via
   refcnt.  A child fork holds one reference on its parent so parent
   links remain valid for reconstruction as long as any descendant
   exists. */
struct fork {
  ushort next;
  ushort parent;    /* USHORT_MAX for root or a cleared standalone fork */
  ushort cache_idx; /* USHORT_MAX if not cached */
  uint   refcnt;
  ulong  slot;      /* activation_slot written for bits set in set_mask */
  ulong  set_mask[ FD_FEATURES_MASK_WORDS ];
};
typedef struct fork fork_t;

#define POOL_NAME  fork_pool
#define POOL_T     fork_t
#define POOL_IDX_T ushort
#include "../../util/tmpl/fd_pool.c"

/* cache_ent_t is an in-memory slot holding one materialized
   fd_features_t, plus bookkeeping to pin and evict it. */
struct cache_ent {
  ulong         fork_idx; /* ULONG_MAX if the entry is empty */
  ulong         pin_cnt;
  ulong         lru;
  fd_features_t features[1];
};
typedef struct cache_ent cache_ent_t;

struct fd_features_store {
  ulong         magic;
  ulong         cache_cnt;
  ulong         fork_off;
  ulong         cache_off;
  ulong         lru;
  ulong         root_pin_cnt;
  ushort        root_fork_id;
  fd_features_t root[1];
};

static inline fork_t *
forks( fd_features_store_t const * store ) {
  return fd_type_pun( (uchar *)store + store->fork_off );
}

static inline cache_ent_t *
cache( fd_features_store_t const * store ) {
  return fd_type_pun( (uchar *)store + store->cache_off );
}

static inline fork_t *
fork_query( fd_features_store_t const * store,
            ulong                       fork_idx ) {
  fork_t * pool = forks( store );
  FD_CHECK_CRIT( fork_idx<fork_pool_max( pool ), "invariant violation: invalid features fork index" );
  return pool + fork_idx;
}

static inline int
mask_is_zero( ulong const mask[ FD_FEATURES_MASK_WORDS ] ) {
  ulong acc = 0UL;
  for( ulong w=0UL; w<FD_FEATURES_MASK_WORDS; w++ ) acc |= mask[ w ];
  return !acc;
}

static inline void
cache_drop( fd_features_store_t * store,
            fork_t *              f ) {
  cache_ent_t * ent = cache( store ) + f->cache_idx;
  ent->fork_idx = ULONG_MAX;
  ent->lru      = 0UL;
  f->cache_idx  = USHORT_MAX;
}

/* cache_evict frees the least recently used unpinned cache entry and
   assigns it to fork_idx. */

static cache_ent_t *
cache_evict( fd_features_store_t * store,
             ulong                 fork_idx ) {
  fork_t *      pool = forks( store );
  cache_ent_t * ent  = cache( store );

  cache_ent_t * victim = NULL;
  for( ulong i=0UL; i<store->cache_cnt; i++ ) {
    if( !ent[i].pin_cnt && (!victim || ent[i].lru<victim->lru) ) victim = ent+i;
  }
  FD_CHECK_CRIT( victim, "every features cache entry is pinned" );

  if( victim->fork_idx!=ULONG_MAX ) {
    pool[ victim->fork_idx ].cache_idx = USHORT_MAX;
  }
  victim->fork_idx           = fork_idx;
  pool[ fork_idx ].cache_idx = (ushort)( victim - ent );
  return victim;
}

/* fill_remaining fills every feature index not yet marked in seen from
   src (or FD_FEATURE_DISABLED when src is NULL). */

static void
fill_remaining( fd_features_t *       dst,
                fd_features_t const * src,
                ulong const           seen[ FD_FEATURES_MASK_WORDS ] ) {
  if( dst==src ) return;
  if( FD_LIKELY( mask_is_zero( seen ) ) ) {
    if( src ) fd_memcpy( dst, src, sizeof(fd_features_t) );
    else      fd_features_disable_all( dst );
    return;
  }
  for( ulong w=0UL; w<FD_FEATURES_MASK_WORDS; w++ ) {
    ulong rem = ~seen[ w ];
    while( rem ) {
      ulong b   = (ulong)fd_ulong_find_lsb( rem );
      ulong idx = (w<<6) + b;
      if( idx>=FD_FEATURE_ID_CNT ) break;
      dst->f[ idx ] = src ? src->f[ idx ] : FD_FEATURE_DISABLED;
      rem &= rem - 1UL;
    }
  }
}

/* cache_materialize populates dst with the full feature set of fork_idx
   by walking parent links newest-to-oldest, applying each fork's
   set_mask once per feature, and filling untouched entries from the
   nearest cached ancestor or store->root. */

static void
cache_materialize( fd_features_store_t const * store,
                   ulong                       fork_idx,
                   fd_features_t *             dst ) {
  ulong seen[ FD_FEATURES_MASK_WORDS ] = {0};

  ulong cur = fork_idx;
  for(;;) {
    if( cur==(ulong)store->root_fork_id ) {
      fill_remaining( dst, store->root, seen );
      return;
    }
    fork_t const * f = fork_query( store, cur );
    if( cur!=fork_idx && f->cache_idx!=USHORT_MAX ) {
      fill_remaining( dst, cache( store )[ f->cache_idx ].features, seen );
      return;
    }
    for( ulong w=0UL; w<FD_FEATURES_MASK_WORDS; w++ ) {
      ulong newly = f->set_mask[ w ] & ~seen[ w ];
      seen[ w ] |= newly;
      while( newly ) {
        ulong b   = (ulong)fd_ulong_find_lsb( newly );
        ulong idx = (w<<6) + b;
        if( idx>=FD_FEATURE_ID_CNT ) break;
        dst->f[ idx ] = f->slot;
        newly &= newly - 1UL;
      }
    }
    if( f->parent==USHORT_MAX ) {
      fill_remaining( dst, NULL, seen );
      return;
    }
    cur = (ulong)f->parent;
  }
}

static ushort
fork_alloc_child( fd_features_store_t * store,
                  ushort                parent_fork_id,
                  ulong                 slot,
                  ulong const           set_mask[ FD_FEATURES_MASK_WORDS ] ) {
  fork_t * pool = forks( store );
  FD_CHECK_CRIT( fork_pool_free( pool ), "invariant violation: no free features forks" );
  ulong idx = fork_pool_idx_acquire( pool );

  fork_t * f = pool + idx;
  f->parent    = parent_fork_id;
  f->cache_idx = USHORT_MAX;
  f->refcnt    = 1U;
  f->slot      = slot;
  fd_memcpy( f->set_mask, set_mask, sizeof(f->set_mask) );
  if( parent_fork_id!=USHORT_MAX ) {
    fork_t * p = fork_query( store, (ulong)parent_fork_id );
    FD_CHECK_CRIT( p->refcnt, "invariant violation: acquiring unreferenced parent features fork" );
    p->refcnt++;
  }
  return (ushort)idx;
}

ulong
fd_features_store_align( void ) {
  return FD_FEATURES_STORE_ALIGN;
}

ulong
fd_features_store_footprint( ulong max_live_slots,
                             ulong cache_cnt ) {
  if( FD_UNLIKELY( !max_live_slots || max_live_slots>=USHORT_MAX || !cache_cnt ) ) return 0UL;
  ulong fork_max = fd_ulong_max( max_live_slots, 4UL );
  cache_cnt      = fd_ulong_min( cache_cnt, max_live_slots );

  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, FD_FEATURES_STORE_ALIGN, sizeof(fd_features_store_t)       );
  l = FD_LAYOUT_APPEND( l, fork_pool_align(),       fork_pool_footprint( fork_max )   );
  l = FD_LAYOUT_APPEND( l, alignof(cache_ent_t),    sizeof(cache_ent_t)*cache_cnt     );
  return FD_LAYOUT_FINI( l, FD_FEATURES_STORE_ALIGN );
}

void *
fd_features_store_new( void * shmem,
                       ulong  max_live_slots,
                       ulong  cache_cnt ) {
  if( FD_UNLIKELY( !shmem ) ) {
    FD_LOG_WARNING(( "NULL shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, fd_features_store_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_features_store_footprint( max_live_slots, cache_cnt ) ) ) {
    FD_LOG_WARNING(( "invalid max_live_slots %lu or cache_cnt %lu", max_live_slots, cache_cnt ));
    return NULL;
  }

  ulong fork_max = fd_ulong_max( max_live_slots, 4UL );
  cache_cnt      = fd_ulong_min( cache_cnt, max_live_slots );

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  fd_features_store_t * store     = FD_SCRATCH_ALLOC_APPEND( l, FD_FEATURES_STORE_ALIGN, sizeof(fd_features_store_t)       );
  void *                fork_mem  = FD_SCRATCH_ALLOC_APPEND( l, fork_pool_align(),       fork_pool_footprint( fork_max )   );
  cache_ent_t *         cache_mem = FD_SCRATCH_ALLOC_APPEND( l, alignof(cache_ent_t),    sizeof(cache_ent_t)*cache_cnt     );
  FD_SCRATCH_ALLOC_FINI( l, FD_FEATURES_STORE_ALIGN );

  fork_t * pool = fork_pool_join( fork_pool_new( fork_mem, fork_max ) );
  if( FD_UNLIKELY( !pool ) ) {
    FD_LOG_WARNING(( "failed to create features fork pool" ));
    return NULL;
  }

  store->cache_cnt    = cache_cnt;
  store->fork_off     = (ulong)pool      - (ulong)store;
  store->cache_off    = (ulong)cache_mem - (ulong)store;
  store->root_pin_cnt = 0UL;
  for( ulong i=0UL; i<cache_cnt; i++ ) cache_mem[ i ].pin_cnt = 0UL;
  fd_features_store_reset( store );

  FD_COMPILER_MFENCE();
  FD_VOLATILE( store->magic ) = FD_FEATURES_STORE_MAGIC;
  FD_COMPILER_MFENCE();

  return shmem;
}

fd_features_store_t *
fd_features_store_join( void * shmem ) {
  fd_features_store_t * store = shmem;

  if( FD_UNLIKELY( !store ) ) {
    FD_LOG_WARNING(( "NULL shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)store, fd_features_store_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( store->magic!=FD_FEATURES_STORE_MAGIC ) ) {
    FD_LOG_WARNING(( "bad magic" ));
    return NULL;
  }

  return store;
}

void
fd_features_store_reset( fd_features_store_t * store ) {
  FD_CHECK_CRIT( !store->root_pin_cnt, "invariant violation: resetting pinned root features" );
  fork_t * pool = forks( store );
  ulong    max  = fork_pool_max( pool );
  for( ulong i=0UL; i<max; i++ ) {
    pool[ i ] = (fork_t){ .parent = USHORT_MAX, .cache_idx = USHORT_MAX };
  }
  fork_pool_reset( pool );
  store->lru          = 0UL;
  store->root_fork_id = USHORT_MAX;
  fd_features_disable_all( store->root );

  cache_ent_t * ent = cache( store );
  for( ulong i=0UL; i<store->cache_cnt; i++ ) {
    FD_CHECK_CRIT( !ent[i].pin_cnt, "invariant violation: resetting pinned features cache" );
    ent[i].fork_idx = ULONG_MAX;
    ent[i].lru      = 0UL;
  }
}

ushort
fd_features_store_init_root( fd_features_store_t * store ) {
  fd_features_store_reset( store );
  fork_t * pool = forks( store );
  FD_CHECK_CRIT( fork_pool_free( pool ), "invariant violation: no free features forks" );
  ulong fork_idx = fork_pool_idx_acquire( pool );
  pool[ fork_idx ] = (fork_t){
    .parent    = USHORT_MAX,
    .cache_idx = USHORT_MAX,
    .refcnt    = 1U,
  };
  store->root_fork_id = (ushort)fork_idx;
  return (ushort)fork_idx;
}

void
fd_features_store_acquire( fd_features_store_t * store,
                           ushort                fork_id ) {
  fork_t * f = fork_query( store, (ulong)fork_id );
  FD_CHECK_CRIT( f->refcnt, "invariant violation: acquiring unreferenced features fork" );
  f->refcnt++;
}

void
fd_features_store_advance_root( fd_features_store_t * store,
                                ushort                new_root_fork_id ) {
  if( FD_LIKELY( new_root_fork_id==store->root_fork_id ) ) return;

  FD_CHECK_CRIT( !store->root_pin_cnt &&
                 fork_query( store, (ulong)store->root_fork_id )->cache_idx==USHORT_MAX,
                 "invariant violation: advancing root while root features is pinned" );

  /* Materialize new_root directly into store->root (handling both a
     single-hop child and any multi-hop chain created by multiple
     feature updates on the same bank). */
  cache_materialize( store, (ulong)new_root_fork_id, store->root );

  fork_t * new_root   = fork_query( store, (ulong)new_root_fork_id );
  ushort   old_parent = new_root->parent;
  new_root->parent    = USHORT_MAX;
  new_root->slot      = 0UL;
  fd_memset( new_root->set_mask, 0, sizeof(new_root->set_mask) );
  store->root_fork_id = new_root_fork_id;

  if( new_root->cache_idx!=USHORT_MAX && !cache( store )[ new_root->cache_idx ].pin_cnt ) {
    cache_drop( store, new_root );
  }

  if( old_parent!=USHORT_MAX ) fd_features_store_release( store, old_parent );
}

void
fd_features_store_release( fd_features_store_t * store,
                           ushort                fork_id ) {
  ulong cur = (ulong)fork_id;
  while( cur!=USHORT_MAX ) {
    fork_t * f = fork_query( store, cur );
    FD_CHECK_CRIT( f->refcnt, "invariant violation: releasing unreferenced features fork" );
    f->refcnt--;
    if( f->refcnt ) return;

    FD_CHECK_CRIT( cur!=(ulong)store->root_fork_id, "invariant violation: releasing root features fork" );
    if( f->cache_idx!=USHORT_MAX ) {
      FD_CHECK_CRIT( !cache( store )[ f->cache_idx ].pin_cnt,
                     "invariant violation: releasing a pinned features cache entry" );
      cache_drop( store, f );
    }
    ushort parent = f->parent;
    f->parent     = USHORT_MAX;
    fd_memset( f->set_mask, 0, sizeof(f->set_mask) );
    fork_pool_idx_release( forks( store ), cur );
    cur = (ulong)parent;
  }
}

fd_features_t *
fd_features_store_root( fd_features_store_t * store ) {
  FD_CHECK_CRIT( store->root_fork_id!=USHORT_MAX, "invariant violation: root features fork not initialized" );
  FD_CHECK_CRIT( !store->root_pin_cnt,            "invariant violation: modifying pinned root features" );
  fork_t const * root = fork_query( store, (ulong)store->root_fork_id );
  FD_CHECK_CRIT( root->cache_idx==USHORT_MAX,     "invariant violation: modifying cached root features" );
  return store->root;
}

ushort
fd_features_store_apply( fd_features_store_t * store,
                         ushort                fork_id,
                         fd_features_t const * next ) {
  fd_features_t cur[1];
  fd_features_t const * cur_ptr = fd_features_store_read( store, fork_id, cur );
  if( FD_LIKELY( !memcmp( cur_ptr, next, sizeof(fd_features_t) ) ) ) return fork_id;

  fork_t * f = fork_query( store, (ulong)fork_id );

  /* Fast path: unshared root bank (boot, genesis, snapshot load, tests)
     updates store->root directly in place. */
  if( fork_id==store->root_fork_id && f->refcnt==1U && f->cache_idx==USHORT_MAX && !store->root_pin_cnt ) {
    fd_memcpy( store->root, next, sizeof(fd_features_t) );
    return fork_id;
  }

  if( cur_ptr!=cur ) fd_memcpy( cur, cur_ptr, sizeof(fd_features_t) );

  /* Group changed feature indices by their new activation_slot.  In
     production all changes on a single bank share one slot (either
     bank->f.slot or bank->f.slot+1UL), so this loop runs once. */
  ushort cur_id = fork_id;
  for(;;) {
    ulong diff_slot = 0UL;
    ulong mask[ FD_FEATURES_MASK_WORDS ] = {0};
    int   found = 0;

    for( ulong i=0UL; i<FD_FEATURE_ID_CNT; i++ ) {
      if( cur->f[ i ]==next->f[ i ] ) continue;
      if( !found ) {
        diff_slot = next->f[ i ];
        found     = 1;
      }
      if( next->f[ i ]==diff_slot ) {
        mask[ i>>6 ] |= 1UL << (i & 63UL);
        cur->f[ i ]   = diff_slot;
      }
    }
    if( !found ) break;

    fork_t * cf = fork_query( store, (ulong)cur_id );
    if( cur_id!=store->root_fork_id && cf->refcnt==1U &&
        (cf->cache_idx==USHORT_MAX || !cache( store )[ cf->cache_idx ].pin_cnt) &&
        (mask_is_zero( cf->set_mask ) || cf->slot==diff_slot) ) {
      cf->slot = diff_slot;
      for( ulong w=0UL; w<FD_FEATURES_MASK_WORDS; w++ ) cf->set_mask[ w ] |= mask[ w ];
      if( cf->cache_idx!=USHORT_MAX ) {
        fd_memcpy( cache( store )[ cf->cache_idx ].features, cur, sizeof(fd_features_t) );
      }
    } else {
      ushort child_id = fork_alloc_child( store, cur_id, diff_slot, mask );
      fd_features_store_release( store, cur_id );
      cur_id = child_id;
    }
  }

  /* Materialize the final fork into cache so subsequent peeks hit. */
  fork_t * nf = fork_query( store, (ulong)cur_id );
  if( cur_id!=store->root_fork_id && nf->cache_idx==USHORT_MAX ) {
    cache_ent_t * ent = cache_evict( store, (ulong)cur_id );
    fd_memcpy( ent->features, next, sizeof(fd_features_t) );
    ent->lru = ++store->lru;
  }

  return cur_id;
}

ushort
fd_features_store_set( fd_features_store_t * store,
                       ushort                fork_id,
                       ulong                 feature_idx,
                       ulong                 activation_slot ) {
  FD_CHECK_CRIT( feature_idx<FD_FEATURE_ID_CNT, "invariant violation: invalid feature index" );
  if( fd_features_store_get( store, fork_id, feature_idx )==activation_slot ) return fork_id;

  fork_t * f = fork_query( store, (ulong)fork_id );
  if( fork_id==store->root_fork_id && f->refcnt==1U && f->cache_idx==USHORT_MAX && !store->root_pin_cnt ) {
    store->root->f[ feature_idx ] = activation_slot;
    return fork_id;
  }

  /* If this fork is unshared and unpinned and either has the same slot
     or is resetting a bit back to its parent's value, update in place. */
  if( fork_id!=store->root_fork_id && f->refcnt==1U &&
      (f->cache_idx==USHORT_MAX || !cache( store )[ f->cache_idx ].pin_cnt) ) {
    ulong w          = feature_idx >> 6;
    ulong bit        = 1UL << (feature_idx & 63UL);
    ulong parent_val = (f->parent!=USHORT_MAX)
                     ? fd_features_store_get( store, f->parent, feature_idx )
                     : FD_FEATURE_DISABLED;
    if( (f->set_mask[ w ] & bit) && parent_val==activation_slot ) {
      f->set_mask[ w ] &= ~bit;
      if( f->cache_idx!=USHORT_MAX ) {
        cache( store )[ f->cache_idx ].features->f[ feature_idx ] = activation_slot;
      }
      return fork_id;
    }
    if( mask_is_zero( f->set_mask ) || f->slot==activation_slot ) {
      f->slot           = activation_slot;
      f->set_mask[ w ] |= bit;
      if( f->cache_idx!=USHORT_MAX ) {
        cache( store )[ f->cache_idx ].features->f[ feature_idx ] = activation_slot;
      }
      return fork_id;
    }
  }

  ulong mask[ FD_FEATURES_MASK_WORDS ] = {0};
  mask[ feature_idx>>6 ] = 1UL << (feature_idx & 63UL);
  ushort child_id = fork_alloc_child( store, fork_id, activation_slot, mask );
  fd_features_store_release( store, fork_id );

  cache_ent_t * ent = cache_evict( store, (ulong)child_id );
  cache_materialize( store, (ulong)child_id, ent->features );
  ent->lru = ++store->lru;
  return child_id;
}

fd_features_t const *
fd_features_store_pin( fd_features_store_t * store,
                       ushort                fork_id ) {
  fork_t *      f = fork_query( store, (ulong)fork_id );
  cache_ent_t * ent;
  if( f->cache_idx!=USHORT_MAX ) {
    ent = cache( store ) + f->cache_idx;
  } else if( fork_id==store->root_fork_id ) {
    store->root_pin_cnt++;
    return store->root;
  } else {
    ent = cache_evict( store, (ulong)fork_id );
    cache_materialize( store, (ulong)fork_id, ent->features );
  }
  ent->pin_cnt++;
  ent->lru = ++store->lru;
  return ent->features;
}

void
fd_features_store_unpin( fd_features_store_t * store,
                         ushort                fork_id ) {
  fork_t * f = fork_query( store, (ulong)fork_id );
  if( f->cache_idx!=USHORT_MAX ) {
    cache_ent_t * ent = cache( store ) + f->cache_idx;
    FD_CHECK_CRIT( ent->pin_cnt, "invariant violation: unpinning an unpinned features set" );
    ent->pin_cnt--;
    if( FD_UNLIKELY( fork_id==store->root_fork_id && !ent->pin_cnt ) ) {
      cache_drop( store, f );
    }
    return;
  }
  FD_CHECK_CRIT( fork_id==store->root_fork_id && store->root_pin_cnt,
                 "invariant violation: unpinning an unpinned features set" );
  store->root_pin_cnt--;
}

fd_features_t const *
fd_features_store_peek( fd_features_store_t const * store,
                        ushort                      fork_id ) {
  fork_t const * f = fork_query( store, (ulong)fork_id );
  if( f->cache_idx!=USHORT_MAX ) return cache( store )[ f->cache_idx ].features;
  FD_CHECK_CRIT( fork_id==store->root_fork_id, "invariant violation: features set is not cached" );
  return store->root;
}

fd_features_t const *
fd_features_store_read( fd_features_store_t const * store,
                        ushort                      fork_id,
                        fd_features_t *             scratch ) {
  fork_t const * f = fork_query( store, (ulong)fork_id );
  if( f->cache_idx!=USHORT_MAX ) return cache( store )[ f->cache_idx ].features;
  if( FD_LIKELY( fork_id==store->root_fork_id ) ) return store->root;
  cache_materialize( store, (ulong)fork_id, scratch );
  return scratch;
}

FD_FN_PURE ulong
fd_features_store_get( fd_features_store_t const * store,
                       ushort                      fork_id,
                       ulong                       feature_idx ) {
  FD_CHECK_CRIT( feature_idx<FD_FEATURE_ID_CNT, "invariant violation: invalid feature index" );
  fork_t const * f = fork_query( store, (ulong)fork_id );
  if( f->cache_idx!=USHORT_MAX ) return cache( store )[ f->cache_idx ].features->f[ feature_idx ];
  if( FD_LIKELY( fork_id==store->root_fork_id ) ) return store->root->f[ feature_idx ];

  ulong w   = feature_idx >> 6;
  ulong bit = 1UL << (feature_idx & 63UL);
  ulong cur = (ulong)fork_id;
  for(;;) {
    if( cur==(ulong)store->root_fork_id ) return store->root->f[ feature_idx ];
    f = fork_query( store, cur );
    if( f->cache_idx!=USHORT_MAX ) return cache( store )[ f->cache_idx ].features->f[ feature_idx ];
    if( FD_UNLIKELY( f->set_mask[ w ] & bit ) ) return f->slot;
    if( f->parent==USHORT_MAX ) return FD_FEATURE_DISABLED;
    cur = (ulong)f->parent;
  }
}

ushort
fd_features_store_clear_fork( fd_features_store_t * store,
                              ushort                fork_id ) {
  fork_t * f = fork_query( store, (ulong)fork_id );
  if( fork_id==store->root_fork_id && f->refcnt==1U ) {
    FD_CHECK_CRIT( !store->root_pin_cnt, "invariant violation: clearing pinned root features" );
    if( f->cache_idx!=USHORT_MAX ) {
      FD_CHECK_CRIT( !cache( store )[ f->cache_idx ].pin_cnt,
                     "invariant violation: clearing pinned features cache entry" );
      cache_drop( store, f );
    }
    fd_features_disable_all( store->root );
    return fork_id;
  }

  /* If this non-root fork is unshared, clear it in place so repeated
     clears never need an extra pool slot. */
  if( fork_id!=store->root_fork_id && f->refcnt==1U ) {
    cache_ent_t * ent;
    if( f->cache_idx!=USHORT_MAX ) {
      ent = cache( store ) + f->cache_idx;
      FD_CHECK_CRIT( !ent->pin_cnt, "invariant violation: clearing pinned features cache entry" );
    } else {
      ent = cache_evict( store, (ulong)fork_id );
    }
    ushort old_parent = f->parent;
    f->parent         = USHORT_MAX;
    f->slot           = 0UL;
    fd_memset( f->set_mask, 0, sizeof(f->set_mask) );
    if( old_parent!=USHORT_MAX ) fd_features_store_release( store, old_parent );
    fd_features_disable_all( ent->features );
    ent->lru = ++store->lru;
    return fork_id;
  }

  ulong zero_mask[ FD_FEATURES_MASK_WORDS ] = {0};
  ushort fresh_id = fork_alloc_child( store, USHORT_MAX, 0UL, zero_mask );
  fd_features_store_release( store, fork_id );

  cache_ent_t * ent = cache_evict( store, (ulong)fresh_id );
  fd_features_disable_all( ent->features );
  ent->lru = ++store->lru;
  return fresh_id;
}
