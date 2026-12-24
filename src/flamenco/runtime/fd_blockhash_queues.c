#include "fd_blockhash_queues.h"
#include <stdatomic.h>

#define FD_BLOCKHASH_QUEUES_MAGIC (0xF17EDA2CE7B40C90UL) /* FIREDANCER BLOCKHASH QUEUES V0 */
#define FD_BLOCKHASH_QUEUES_ALIGN (128UL)

struct bhq_fork {
  uint        next;                   /* intrusive freelist link when free */
  uint        parent_id;              /* UINT_MAX for root */
  atomic_uint cache_idx;              /* UINT_MAX if not cached */
  uchar       has_hash;               /* 1 if insert() recorded a blockhash on this fork */
  ulong       next_hash_index;        /* 0 if empty; latest hash_index is next_hash_index-1 */
  ulong       lamports_per_signature; /* lamports_per_signature of latest blockhash */
  fd_hash_t   hash;                   /* latest blockhash on this fork */
};
typedef struct bhq_fork bhq_fork_t;
FD_STATIC_ASSERT( sizeof(bhq_fork_t)==64UL, bhq_fork_sz );

struct bhq_cache_ent {
  uint  fork_id; /* UINT_MAX if empty */
  uint  pin_cnt; /* active pins on this cached queue */
  ulong lru;
};
typedef struct bhq_cache_ent bhq_cache_ent_t;

struct fd_blockhash_queues {
  atomic_ulong     magic;
  ulong            max_live_slots;
  ulong            seed;
  uint             root_id;   /* UINT_MAX until init() */
  uint             free_head; /* intrusive freelist head (UINT_MAX if empty) */
  uint             bump_idx;  /* lazy bump watermark in [0, max_live_slots] */
  ulong            lru;
  bhq_cache_ent_t  cache[ FD_BLOCKHASH_QUEUES_SLOT_CNT ];
  fd_blockhashes_t queues[ FD_BLOCKHASH_QUEUES_SLOT_CNT ] __attribute__((aligned(128UL)));
  bhq_fork_t       forks[] __attribute__((aligned(64UL)));
};
FD_STATIC_ASSERT( alignof(fd_blockhash_queues_t)<=FD_BLOCKHASH_QUEUES_ALIGN, bhq_align );
FD_STATIC_ASSERT( offsetof(fd_blockhash_queues_t, forks)==sizeof(fd_blockhash_queues_t), bhq_flex_off );

static inline uint
bhq_fork_acquire( fd_blockhash_queues_t * queues ) {
  uint idx = queues->free_head;
  if( idx!=UINT_MAX ) {
    queues->free_head = queues->forks[ idx ].next;
    return idx;
  }
  FD_CHECK_CRIT( (ulong)queues->bump_idx<queues->max_live_slots, "blockhash queues fork pool exhausted" );
  return queues->bump_idx++;
}

static inline void
bhq_fork_release( fd_blockhash_queues_t * queues,
                  uint                    fork_id ) {
  queues->forks[ fork_id ].next = queues->free_head;
  queues->free_head             = fork_id;
}

static inline uint
bhq_owner_id( fd_blockhash_queues_t const * queues,
              uint                          fork_id ) {
  while( !queues->forks[ fork_id ].has_hash &&
          queues->forks[ fork_id ].parent_id!=UINT_MAX ) {
    fork_id = queues->forks[ fork_id ].parent_id;
  }
  return fork_id;
}

static void
bhq_push_with_index( fd_blockhashes_t * bhq,
                     fd_hash_t const *  hash,
                     ulong              hash_index,
                     ulong              lamports_per_signature ) {
  if( FD_LIKELY( fd_blockhash_deq_cnt( bhq->d.deque )>=FD_BLOCKHASHES_MAX ) ) {
    fd_blockhash_info_t * old = fd_blockhash_deq_pop_head_nocopy( bhq->d.deque );
    fd_blockhash_map_ele_remove( bhq->map, &old->hash, NULL, bhq->d.deque );
  }

  if( FD_UNLIKELY( fd_blockhash_map_idx_query( bhq->map, hash, ULONG_MAX, bhq->d.deque )!=ULONG_MAX ) ) {
    FD_BASE58_ENCODE_32_BYTES( hash->uc, bh_cstr );
    FD_LOG_CRIT(( "Attempted to register duplicate blockhash %s", bh_cstr ));
  }

  fd_blockhash_info_t * info = fd_blockhash_deq_push_tail_nocopy( bhq->d.deque );
  *info = (fd_blockhash_info_t){
    .hash                   = *hash,
    .lamports_per_signature = lamports_per_signature,
    .hash_index             = hash_index,
  };
  fd_blockhash_map_ele_insert( bhq->map, info, bhq->d.deque );
}

static void
bhq_materialize( fd_blockhash_queues_t * queues,
                 uint                    fork_id,
                 int                     allow_steal_root ) {
  /* Walk back collecting up to FD_BLOCKHASHES_MAX hashes until we hit a
     cached ancestor. */
  bhq_fork_t const * chain[ FD_BLOCKHASHES_MAX ];
  ulong              chain_cnt      = 0UL;
  uint               base_cache_idx = UINT_MAX;

  uint cur = fork_id;
  while( cur!=UINT_MAX && chain_cnt<FD_BLOCKHASHES_MAX ) {
    bhq_fork_t const * f = &queues->forks[ cur ];
    uint cache_idx = atomic_load_explicit( &f->cache_idx, memory_order_relaxed );
    if( cache_idx!=UINT_MAX ) {
      base_cache_idx = cache_idx;
      break;
    }
    if( f->has_hash ) chain[ chain_cnt++ ] = f;
    cur = f->parent_id;
  }

  /* Prefer stealing base_cache_idx in-place (zero memcpy) if unpinned
     and allowed; otherwise pick a free slot or the LRU unpinned slot. */
  ulong victim_idx = ULONG_MAX;
  if( base_cache_idx!=UINT_MAX &&
      !queues->cache[ base_cache_idx ].pin_cnt &&
      (allow_steal_root || queues->cache[ base_cache_idx ].fork_id!=queues->root_id) ) {
    victim_idx = (ulong)base_cache_idx;
  } else {
    ulong best_lru = ULONG_MAX;
    for( ulong i=0UL; i<FD_BLOCKHASH_QUEUES_SLOT_CNT; i++ ) {
      if( queues->cache[ i ].fork_id==UINT_MAX ) {
        victim_idx = i;
        break;
      }
      if( queues->cache[ i ].pin_cnt ) continue;
      if( !allow_steal_root && queues->cache[ i ].fork_id==queues->root_id ) continue;
      if( victim_idx==ULONG_MAX || queues->cache[ i ].lru<best_lru ) {
        victim_idx = i;
        best_lru   = queues->cache[ i ].lru;
      }
    }
  }
  FD_CHECK_CRIT( victim_idx!=ULONG_MAX, "blockhash queues cache exhausted (all slots pinned)" );

  uint old_fork_id = queues->cache[ victim_idx ].fork_id;
  if( old_fork_id!=UINT_MAX ) atomic_store_explicit( &queues->forks[ old_fork_id ].cache_idx, UINT_MAX, memory_order_relaxed );

  /* Seed dst from the cached ancestor, or initialize empty if none. */
  fd_blockhashes_t * dst = &queues->queues[ victim_idx ];
  if( base_cache_idx==UINT_MAX ) {
    FD_TEST( fd_blockhashes_init( dst, queues->seed ) );
  } else if( victim_idx!=(ulong)base_cache_idx ) {
    fd_memcpy( dst, &queues->queues[ base_cache_idx ], sizeof(fd_blockhashes_t) );
  }

  /* Replay collected hashes from oldest to newest. */
  for( ulong i=chain_cnt; i>0UL; i-- ) {
    bhq_fork_t const * f = chain[ i-1UL ];
    bhq_push_with_index( dst, &f->hash, f->next_hash_index - 1UL, f->lamports_per_signature );
  }

  /* Publish the cache slot for fork_id. */
  queues->cache[ victim_idx ] = (bhq_cache_ent_t){
    .fork_id = fork_id,
    .pin_cnt = 0U,
    .lru     = ++queues->lru,
  };
  atomic_store_explicit( &queues->forks[ fork_id ].cache_idx, (uint)victim_idx, memory_order_release );
}

ulong
fd_blockhash_queues_align( void ) {
  return FD_BLOCKHASH_QUEUES_ALIGN;
}

ulong
fd_blockhash_queues_footprint( ulong max_live_slots ) {
  if( FD_UNLIKELY( !max_live_slots || max_live_slots>=UINT_MAX ) ) return 0UL;
  if( FD_UNLIKELY( max_live_slots>(ULONG_MAX - sizeof(fd_blockhash_queues_t) - FD_BLOCKHASH_QUEUES_ALIGN)/sizeof(bhq_fork_t) ) ) return 0UL;
  return fd_ulong_align_up( sizeof(fd_blockhash_queues_t) + max_live_slots*sizeof(bhq_fork_t), FD_BLOCKHASH_QUEUES_ALIGN );
}

void *
fd_blockhash_queues_new( void * mem,
                         ulong  max_live_slots,
                         ulong  seed ) {
  if( FD_UNLIKELY( !mem ) ) {
    FD_LOG_WARNING(( "NULL mem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)mem, fd_blockhash_queues_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned mem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_blockhash_queues_footprint( max_live_slots ) ) ) {
    FD_LOG_WARNING(( "invalid max_live_slots" ));
    return NULL;
  }

  fd_blockhash_queues_t * queues = (fd_blockhash_queues_t *)mem;
  queues->max_live_slots = max_live_slots;
  queues->seed           = seed;
  fd_blockhash_queues_reset( queues );

  atomic_store_explicit( &queues->magic, FD_BLOCKHASH_QUEUES_MAGIC, memory_order_release );

  return queues;
}

fd_blockhash_queues_t *
fd_blockhash_queues_join( void * mem ) {
  fd_blockhash_queues_t * queues = (fd_blockhash_queues_t *)mem;

  if( FD_UNLIKELY( !queues ) ) {
    FD_LOG_WARNING(( "NULL blockhash queues" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)queues, fd_blockhash_queues_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned blockhash queues" ));
    return NULL;
  }

  if( FD_UNLIKELY( atomic_load_explicit( &queues->magic, memory_order_acquire )!=FD_BLOCKHASH_QUEUES_MAGIC ) ) {
    FD_LOG_WARNING(( "Invalid blockhash queues magic" ));
    return NULL;
  }

  return queues;
}

uint
fd_blockhash_queues_init( fd_blockhash_queues_t * queues ) {
  FD_CHECK_CRIT( queues->root_id==UINT_MAX, "blockhash queues already initialized" );

  uint         root_id = bhq_fork_acquire( queues );
  bhq_fork_t * root    = &queues->forks[ root_id ];
  *root = (bhq_fork_t){ .parent_id = UINT_MAX };
  atomic_init( &root->cache_idx, 0U );

  queues->cache[ 0 ] = (bhq_cache_ent_t){ .fork_id = root_id };
  FD_TEST( fd_blockhashes_init( &queues->queues[ 0 ], queues->seed ) );

  queues->root_id = root_id;
  return root_id;
}

void
fd_blockhash_queues_reset( fd_blockhash_queues_t * queues ) {
  queues->root_id   = UINT_MAX;
  queues->free_head = UINT_MAX;
  queues->bump_idx  = 0U;
  queues->lru       = 0UL;
  for( ulong i=0UL; i<FD_BLOCKHASH_QUEUES_SLOT_CNT; i++ ) {
    queues->cache[ i ] = (bhq_cache_ent_t){ .fork_id = UINT_MAX };
  }
}

uint
fd_blockhash_queues_new_fork( fd_blockhash_queues_t * queues,
                              uint                    parent_fork_id ) {
  bhq_fork_t const * parent  = &queues->forks[ parent_fork_id ];
  uint               fork_id = bhq_fork_acquire( queues );
  bhq_fork_t * fork = &queues->forks[ fork_id ];
  *fork = (bhq_fork_t){
    .parent_id              = parent_fork_id,
    .next_hash_index        = parent->next_hash_index,
    .lamports_per_signature = parent->lamports_per_signature,
    .hash                   = parent->hash,
  };
  atomic_init( &fork->cache_idx, UINT_MAX );
  return fork_id;
}

void
fd_blockhash_queues_purge_fork( fd_blockhash_queues_t * queues,
                                uint                    fork_id ) {
  FD_CHECK_CRIT( fork_id!=queues->root_id, "cannot purge root fork" );

  bhq_fork_t * fork      = &queues->forks[ fork_id ];
  uint         cache_idx = atomic_load_explicit( &fork->cache_idx, memory_order_relaxed );
  if( cache_idx!=UINT_MAX ) {
    bhq_cache_ent_t * ent = &queues->cache[ cache_idx ];
    FD_CHECK_CRIT( !ent->pin_cnt, "cannot purge pinned blockhash queue" );
    ent->fork_id = UINT_MAX;
    ent->lru     = 0UL;
    atomic_store_explicit( &fork->cache_idx, UINT_MAX, memory_order_relaxed );
  }
  bhq_fork_release( queues, fork_id );
}

void
fd_blockhash_queues_advance_root( fd_blockhash_queues_t * queues,
                                  uint                    fork_id ) {
  bhq_fork_t * new_root = &queues->forks[ fork_id ];
  FD_CHECK_CRIT( new_root->has_hash || fork_id==queues->root_id,
                 "cannot advance root to non-frozen bank" );
  if( atomic_load_explicit( &new_root->cache_idx, memory_order_relaxed )==UINT_MAX ) {
    bhq_materialize( queues, fork_id, 1 );
  }
  queues->root_id     = fork_id;
  new_root->parent_id = UINT_MAX;
}

void
fd_blockhash_queues_snap_insert( fd_blockhash_queues_t * queues,
                                 uint                    fork_id,
                                 fd_hash_t const *       hash,
                                 ulong                   hash_index,
                                 ulong                   lamports_per_signature ) {
  FD_CHECK_CRIT( fork_id==queues->root_id, "snap_insert only supported on root fork" );

  bhq_fork_t * root      = &queues->forks[ fork_id ];
  uint         cache_idx = atomic_load_explicit( &root->cache_idx, memory_order_relaxed );
  FD_CHECK_CRIT( !queues->cache[ cache_idx ].pin_cnt, "cannot snap_insert into pinned blockhash queue" );
  FD_CHECK_CRIT( hash_index<ULONG_MAX-1UL,          "snap_insert hash_index overflow" );
  FD_CHECK_CRIT( hash_index>=root->next_hash_index, "snap_insert requires strictly ascending hash_index" );

  bhq_push_with_index( &queues->queues[ cache_idx ], hash, hash_index, lamports_per_signature );
  root->hash                   = *hash;
  root->lamports_per_signature = lamports_per_signature;
  root->next_hash_index        = hash_index + 1UL;
}

void
fd_blockhash_queues_insert( fd_blockhash_queues_t * queues,
                            uint                    fork_id,
                            fd_hash_t const *       hash,
                            ulong                   lamports_per_signature ) {
  bhq_fork_t * fork      = &queues->forks[ fork_id ];
  uint         cache_idx = atomic_load_explicit( &fork->cache_idx, memory_order_relaxed );
  FD_CHECK_CRIT( !fork->has_hash || fork_id==queues->root_id, "non-root fork already has a blockhash" );
  FD_CHECK_CRIT( cache_idx==UINT_MAX || !queues->cache[ cache_idx ].pin_cnt, "cannot insert into pinned blockhash queue" );
  FD_CHECK_CRIT( fork->next_hash_index<ULONG_MAX, "insert hash_index overflow" );

  if( FD_UNLIKELY( cache_idx!=UINT_MAX ) ) {
    bhq_push_with_index( &queues->queues[ cache_idx ], hash, fork->next_hash_index, lamports_per_signature );
    queues->cache[ cache_idx ].lru = ++queues->lru;
  }

  fork->hash                   = *hash;
  fork->lamports_per_signature = lamports_per_signature;
  fork->has_hash               = 1;
  fork->next_hash_index++;
}

fd_hash_t const *
fd_blockhash_queues_peek_last_hash( fd_blockhash_queues_t const * queues,
                                    uint                          fork_id ) {
  bhq_fork_t const * fork = &queues->forks[ fork_id ];
  return fork->next_hash_index ? &fork->hash : NULL;
}

int
fd_blockhash_queues_peek_last( fd_blockhash_queues_t const * queues,
                               uint                          fork_id,
                               fd_blockhash_info_t *         info_out ) {
  bhq_fork_t const * fork = &queues->forks[ fork_id ];
  if( FD_UNLIKELY( !fork->next_hash_index ) ) return 0;
  *info_out = (fd_blockhash_info_t){
    .hash                   = fork->hash,
    .lamports_per_signature = fork->lamports_per_signature,
    .hash_index             = fork->next_hash_index - 1UL,
  };
  return 1;
}

fd_blockhashes_t const *
fd_blockhash_queues_pin( fd_blockhash_queues_t * queues,
                         uint                    fork_id ) {
  uint         owner_id  = bhq_owner_id( queues, fork_id );
  bhq_fork_t * owner     = &queues->forks[ owner_id ];
  uint         cache_idx = atomic_load_explicit( &owner->cache_idx, memory_order_relaxed );
  if( FD_UNLIKELY( cache_idx==UINT_MAX ) ) {
    bhq_materialize( queues, owner_id, 0 );
    cache_idx = atomic_load_explicit( &owner->cache_idx, memory_order_relaxed );
  }
  bhq_cache_ent_t * ent = &queues->cache[ cache_idx ];
  ent->pin_cnt++;
  ent->lru = ++queues->lru;
  return &queues->queues[ cache_idx ];
}

void
fd_blockhash_queues_unpin( fd_blockhash_queues_t * queues,
                           uint                    fork_id ) {
  uint         owner_id  = bhq_owner_id( queues, fork_id );
  bhq_fork_t * owner     = &queues->forks[ owner_id ];
  uint         cache_idx = atomic_load_explicit( &owner->cache_idx, memory_order_relaxed );
  FD_CHECK_CRIT( cache_idx!=UINT_MAX, "cannot unpin uncached blockhash queue" );
  bhq_cache_ent_t * ent = &queues->cache[ cache_idx ];
  FD_CHECK_CRIT( ent->pin_cnt>0U, "blockhash queue pin count underflow" );
  ent->pin_cnt--;
}

fd_blockhashes_t const *
fd_blockhash_queues_peek( fd_blockhash_queues_t const * queues,
                          uint                          fork_id ) {
  for(;;) {
    bhq_fork_t const * f = &queues->forks[ fork_id ];
    uint cache_idx = atomic_load_explicit( &f->cache_idx, memory_order_acquire );
    if( FD_LIKELY( cache_idx!=UINT_MAX ) ) return &queues->queues[ cache_idx ];
    FD_CHECK_CRIT( !f->has_hash && f->parent_id!=UINT_MAX, "blockhash queue fork is not cached" );
    fork_id = f->parent_id;
  }
}
