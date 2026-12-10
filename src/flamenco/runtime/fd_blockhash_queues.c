#include "fd_blockhash_queues.h"
#include "../fd_rwlock.h"

#define FD_BLOCKHASH_QUEUES_MAGIC (0xF17EDA2CE7B40C91UL ^ (FD_HASH32_HAS_AES<<8)) /* FIREDANCER BLOCKHASH QUEUES V1 */
#define FD_BLOCKHASH_QUEUES_ALIGN (128UL)

struct bhq_fork {
  uint      next;
  uint      parent_id;              /* UINT_MAX for root */
  uint      cache_idx;              /* UINT_MAX if not cached */
  uchar     has_hash;               /* 1 if insert() recorded a blockhash on this fork */
  ulong     next_hash_index;        /* 0 if empty; latest hash_index is next_hash_index-1 */
  ulong     lamports_per_signature; /* lamports_per_signature of latest blockhash */
  fd_hash_t hash;                   /* latest blockhash on this fork */
};
typedef struct bhq_fork bhq_fork_t;
FD_STATIC_ASSERT( sizeof(bhq_fork_t)==64UL, bhq_fork_sz );

#define POOL_NAME  bhq_fork_pool
#define POOL_T     bhq_fork_t
#define POOL_IDX_T uint
#define POOL_LAZY  1
#include "../../util/tmpl/fd_pool.c"

struct bhq_cache_ent {
  uint  fork_id; /* UINT_MAX if empty */
  ulong lru;
};
typedef struct bhq_cache_ent bhq_cache_ent_t;

struct fd_blockhash_queues {
  ulong magic;
  ulong slot_cnt; /* cache_cnt + 1 (includes permanent root slot) */
  ulong seed;
  ulong fork_pool_off;
  ulong cache_off;
  ulong queues_off;

  /* lock is taken per transaction on query/query_fini, so it sits on
     its own cache line away from the read-mostly layout fields. */
  fd_rwlock_t lock __attribute__((aligned(64UL)));
  uint        root_id; /* UINT_MAX until init() */
  ulong       lru;
};

static inline bhq_fork_t *
bhq_fork_pool( fd_blockhash_queues_t const * queues ) {
  return fd_type_pun( (uchar *)queues + queues->fork_pool_off );
}

static inline bhq_cache_ent_t *
bhq_cache( fd_blockhash_queues_t const * queues ) {
  return fd_type_pun( (uchar *)queues + queues->cache_off );
}

static inline fd_blockhashes_t *
bhq_cache_queue( fd_blockhash_queues_t const * queues,
                 ulong                         cache_idx ) {
  fd_blockhashes_t * arr = fd_type_pun( (uchar *)queues + queues->queues_off );
  return arr + cache_idx;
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
    char bh_cstr[ FD_BASE58_ENCODED_32_SZ ]; fd_base58_encode_32( hash->uc, NULL, bh_cstr );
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
                 uint                    fork_id ) {
  /* Walk back until we find a cached queue or have iterated through
     enough hashes to assemble a blockhash queue. */
  bhq_fork_t *             forks = bhq_fork_pool( queues );
  bhq_fork_t const *       chain[ FD_BLOCKHASHES_MAX ];
  ulong                    chain_cnt = 0UL;
  fd_blockhashes_t const * base      = NULL;

  uint cur = fork_id;
  while( cur!=UINT_MAX && chain_cnt<FD_BLOCKHASHES_MAX ) {
    bhq_fork_t const * f = bhq_fork_pool_ele_const( forks, cur );
    if( f->cache_idx!=UINT_MAX ) {
      base = bhq_cache_queue( queues, f->cache_idx );
      break;
    }
    if( f->has_hash ) chain[ chain_cnt++ ] = f;
    cur = f->parent_id;
  }

  /* Find the best cache slot to use (free slot or lru) and evict it. */
  bhq_cache_ent_t * cache      = bhq_cache( queues );
  ulong             victim_idx = ULONG_MAX;
  ulong             best_lru   = ULONG_MAX;
  for( ulong i=0UL; i<queues->slot_cnt; i++ ) {
    if( cache[ i ].fork_id==queues->root_id ) continue;
    if( cache[ i ].fork_id==UINT_MAX ) {
      victim_idx = i;
      break;
    }
    if( cache[ i ].lru<best_lru ) {
      victim_idx = i;
      best_lru   = cache[ i ].lru;
    }
  }
  if( cache[ victim_idx ].fork_id!=UINT_MAX ) bhq_fork_pool_ele( forks, cache[ victim_idx ].fork_id )->cache_idx = UINT_MAX;

  /* Seed dst from the cached ancestor, or initialize empty if none. */
  fd_blockhashes_t * dst = bhq_cache_queue( queues, victim_idx );
  if( !base ) {
    FD_TEST( fd_blockhashes_init( dst, queues->seed ) );
  } else if( base!=dst ) {
    fd_memcpy( dst, base, sizeof(fd_blockhashes_t) );
  }

  /* Replay collected hashes from oldest to newest. */
  for( ulong i=chain_cnt; i>0UL; i-- ) {
    bhq_fork_t const * f = chain[ i-1UL ];
    bhq_push_with_index( dst, &f->hash, f->next_hash_index - 1UL, f->lamports_per_signature );
  }

  /* Publish the cache slot for fork_id. */
  cache[ victim_idx ].fork_id = fork_id;
  cache[ victim_idx ].lru     = ++queues->lru;
  bhq_fork_pool_ele( forks, fork_id )->cache_idx = (uint)victim_idx;
}

ulong
fd_blockhash_queues_align( void ) {
  return FD_BLOCKHASH_QUEUES_ALIGN;
}

ulong
fd_blockhash_queues_footprint( ulong max_live_slots,
                               ulong cache_cnt ) {
  if( FD_UNLIKELY( !max_live_slots || max_live_slots>=UINT_MAX ) ) return 0UL;
  if( FD_UNLIKELY( !cache_cnt ) ) return 0UL;
  cache_cnt = fd_ulong_min( cache_cnt, max_live_slots );

  ulong slot_cnt = cache_cnt + 1UL;

  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, fd_blockhash_queues_align(), sizeof(fd_blockhash_queues_t) );
  l = FD_LAYOUT_APPEND( l, bhq_fork_pool_align(),       bhq_fork_pool_footprint( max_live_slots ) );
  l = FD_LAYOUT_APPEND( l, alignof(bhq_cache_ent_t),    slot_cnt*sizeof(bhq_cache_ent_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_blockhashes_t),   slot_cnt*sizeof(fd_blockhashes_t) );
  return FD_LAYOUT_FINI( l, fd_blockhash_queues_align() );
}

void *
fd_blockhash_queues_new( void * mem,
                         ulong  max_live_slots,
                         ulong  cache_cnt,
                         ulong  seed ) {
  if( FD_UNLIKELY( !mem ) ) {
    FD_LOG_WARNING(( "NULL mem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)mem, fd_blockhash_queues_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned mem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !max_live_slots || max_live_slots>=UINT_MAX ) ) {
    FD_LOG_WARNING(( "invalid max_live_slots" ));
    return NULL;
  }

  if( FD_UNLIKELY( !cache_cnt ) ) {
    FD_LOG_WARNING(( "invalid cache_cnt" ));
    return NULL;
  }

  ulong footprint = fd_blockhash_queues_footprint( max_live_slots, cache_cnt );
  if( FD_UNLIKELY( !footprint ) ) {
    FD_LOG_WARNING(( "invalid footprint" ));
    return NULL;
  }

  cache_cnt = fd_ulong_min( cache_cnt, max_live_slots );
  ulong slot_cnt = cache_cnt + 1UL;

  FD_SCRATCH_ALLOC_INIT( l, mem );
  fd_blockhash_queues_t * queues        = FD_SCRATCH_ALLOC_APPEND( l, fd_blockhash_queues_align(), sizeof(fd_blockhash_queues_t) );
  void *                  fork_pool_mem = FD_SCRATCH_ALLOC_APPEND( l, bhq_fork_pool_align(),       bhq_fork_pool_footprint( max_live_slots ) );
  void *                  cache_mem     = FD_SCRATCH_ALLOC_APPEND( l, alignof(bhq_cache_ent_t),    slot_cnt*sizeof(bhq_cache_ent_t) );
  void *                  queues_mem    = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_blockhashes_t),   slot_cnt*sizeof(fd_blockhashes_t) );

  if( FD_UNLIKELY( FD_SCRATCH_ALLOC_FINI( l, fd_blockhash_queues_align() )!=(ulong)mem+footprint ) ) {
    FD_LOG_WARNING(( "fd_blockhash_queues_new: bad layout" ));
    return NULL;
  }

  bhq_fork_t * forks = bhq_fork_pool_join( bhq_fork_pool_new( fork_pool_mem, max_live_slots ) );
  if( FD_UNLIKELY( !forks ) ) {
    FD_LOG_WARNING(( "Failed to create blockhash queues fork pool" ));
    return NULL;
  }

  queues->slot_cnt      = slot_cnt;
  queues->seed          = seed;
  queues->fork_pool_off = (ulong)forks      - (ulong)mem;
  queues->cache_off     = (ulong)cache_mem  - (ulong)mem;
  queues->queues_off    = (ulong)queues_mem - (ulong)mem;
  fd_rwlock_new( &queues->lock );
  fd_blockhash_queues_reset( queues );

  FD_COMPILER_MFENCE();
  FD_VOLATILE( queues->magic ) = FD_BLOCKHASH_QUEUES_MAGIC;
  FD_COMPILER_MFENCE();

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

  if( FD_UNLIKELY( queues->magic!=FD_BLOCKHASH_QUEUES_MAGIC ) ) {
    FD_LOG_WARNING(( "Invalid blockhash queues magic" ));
    return NULL;
  }

  return queues;
}

uint
fd_blockhash_queues_init( fd_blockhash_queues_t * queues ) {
  fd_rwlock_write( &queues->lock );
  FD_CHECK_CRIT( queues->root_id==UINT_MAX, "blockhash queues already initialized" );
  bhq_fork_t * forks = bhq_fork_pool( queues );
  FD_CHECK_CRIT( bhq_fork_pool_free( forks ), "blockhash queues fork pool exhausted" );

  uint         root_id = (uint)bhq_fork_pool_idx_acquire( forks );
  bhq_fork_t * root    = bhq_fork_pool_ele( forks, root_id );
  *root = (bhq_fork_t){ .parent_id = UINT_MAX };

  bhq_cache( queues )[ 0 ].fork_id = root_id;
  bhq_cache( queues )[ 0 ].lru     = 0UL;
  FD_TEST( fd_blockhashes_init( bhq_cache_queue( queues, 0UL ), queues->seed ) );

  queues->root_id = root_id;
  fd_rwlock_unwrite( &queues->lock );
  return root_id;
}

void
fd_blockhash_queues_reset( fd_blockhash_queues_t * queues ) {
  fd_rwlock_write( &queues->lock );
  bhq_fork_pool_reset( bhq_fork_pool( queues ) );
  bhq_cache_ent_t * cache = bhq_cache( queues );
  for( ulong i=0UL; i<queues->slot_cnt; i++ ) cache[ i ].fork_id = UINT_MAX;
  queues->lru     = 0UL;
  queues->root_id = UINT_MAX;
  fd_rwlock_unwrite( &queues->lock );
}

uint
fd_blockhash_queues_new_fork( fd_blockhash_queues_t * queues,
                              uint                    parent_fork_id ) {
  fd_rwlock_write( &queues->lock );
  bhq_fork_t * forks = bhq_fork_pool( queues );
  FD_CHECK_CRIT( bhq_fork_pool_free( forks ), "blockhash queues fork pool exhausted" );

  bhq_fork_t const * parent  = bhq_fork_pool_ele_const( forks, parent_fork_id );
  uint               fork_id = (uint)bhq_fork_pool_idx_acquire( forks );
  bhq_fork_t *       fork    = bhq_fork_pool_ele( forks, fork_id );
  *fork = (bhq_fork_t){
    .parent_id              = parent_fork_id,
    .cache_idx              = UINT_MAX,
    .next_hash_index        = parent->next_hash_index,
    .lamports_per_signature = parent->lamports_per_signature,
    .hash                   = parent->hash,
  };
  fd_rwlock_unwrite( &queues->lock );
  return fork_id;
}

void
fd_blockhash_queues_purge_fork( fd_blockhash_queues_t * queues,
                                uint                    fork_id ) {
  fd_rwlock_write( &queues->lock );
  FD_CHECK_CRIT( fork_id!=queues->root_id, "cannot purge root fork" );

  bhq_fork_t * forks = bhq_fork_pool( queues );
  bhq_fork_t * fork  = bhq_fork_pool_ele( forks, fork_id );
  if( fork->cache_idx!=UINT_MAX ) bhq_cache( queues )[ fork->cache_idx ].fork_id = UINT_MAX;
  bhq_fork_pool_idx_release( forks, fork_id );
  fd_rwlock_unwrite( &queues->lock );
}

void
fd_blockhash_queues_advance_root( fd_blockhash_queues_t * queues,
                                  uint                    fork_id ) {
  fd_rwlock_write( &queues->lock );

  bhq_fork_t * forks    = bhq_fork_pool( queues );
  bhq_fork_t * new_root = bhq_fork_pool_ele( forks, fork_id );
  if( new_root->cache_idx==UINT_MAX ) bhq_materialize( queues, fork_id );

  queues->root_id     = fork_id;
  new_root->parent_id = UINT_MAX;
  new_root->has_hash  = 0;
  fd_rwlock_unwrite( &queues->lock );
}

void
fd_blockhash_queues_snap_insert( fd_blockhash_queues_t * queues,
                                 uint                    fork_id,
                                 fd_hash_t const *       hash,
                                 ulong                   hash_index,
                                 ulong                   lamports_per_signature ) {
  fd_rwlock_write( &queues->lock );
  FD_CHECK_CRIT( fork_id==queues->root_id, "snap_insert only supported on root fork" );

  bhq_fork_t *       root = bhq_fork_pool_ele( bhq_fork_pool( queues ), fork_id );
  fd_blockhashes_t * bhq  = bhq_cache_queue( queues, root->cache_idx );
  FD_CHECK_CRIT( hash_index<ULONG_MAX-1UL,          "snap_insert hash_index overflow" );
  FD_CHECK_CRIT( hash_index>=root->next_hash_index, "snap_insert requires strictly ascending hash_index" );

  bhq_push_with_index( bhq, hash, hash_index, lamports_per_signature );
  root->hash                   = *hash;
  root->lamports_per_signature = lamports_per_signature;
  root->next_hash_index        = hash_index + 1UL;
  fd_rwlock_unwrite( &queues->lock );
}

void
fd_blockhash_queues_insert( fd_blockhash_queues_t * queues,
                            uint                    fork_id,
                            fd_hash_t const *       hash,
                            ulong                   lamports_per_signature ) {
  fd_rwlock_write( &queues->lock );
  bhq_fork_t * fork = bhq_fork_pool_ele( bhq_fork_pool( queues ), fork_id );
  FD_CHECK_CRIT( fork->next_hash_index<ULONG_MAX, "insert hash_index overflow" );

  if( FD_LIKELY( fork->cache_idx!=UINT_MAX ) ) {
    bhq_cache_ent_t * ent = bhq_cache( queues ) + fork->cache_idx;
    bhq_push_with_index( bhq_cache_queue( queues, fork->cache_idx ), hash, fork->next_hash_index, lamports_per_signature );
    ent->lru = ++queues->lru;
  }

  fork->hash                   = *hash;
  fork->lamports_per_signature = lamports_per_signature;
  fork->has_hash               = 1;

  fork->next_hash_index++;
  fd_rwlock_unwrite( &queues->lock );
}

fd_hash_t const *
fd_blockhash_queues_peek_last_hash( fd_blockhash_queues_t const * queues,
                                    uint                          fork_id ) {
  bhq_fork_t const * fork = bhq_fork_pool_ele_const( bhq_fork_pool( queues ), fork_id );
  return fork->next_hash_index ? &fork->hash : NULL;
}

int
fd_blockhash_queues_peek_last( fd_blockhash_queues_t const * queues,
                               uint                          fork_id,
                               fd_blockhash_info_t *         info_out ) {
  bhq_fork_t const * fork = bhq_fork_pool_ele_const( bhq_fork_pool( queues ), fork_id );
  if( FD_UNLIKELY( !fork->next_hash_index ) ) return 0;
  *info_out = (fd_blockhash_info_t){
    .hash                   = fork->hash,
    .lamports_per_signature = fork->lamports_per_signature,
    .hash_index             = fork->next_hash_index - 1UL,
  };
  return 1;
}

fd_blockhashes_t const *
fd_blockhash_queues_query( fd_blockhash_queues_t * queues,
                           uint                    fork_id ) {
  bhq_fork_t * forks = bhq_fork_pool( queues );

  /* Fast path: return what we have cached already */
  fd_rwlock_read( &queues->lock );
  uint cache_idx = bhq_fork_pool_ele_const( forks, fork_id )->cache_idx;
  if( FD_LIKELY( cache_idx!=UINT_MAX ) ) {
    bhq_cache_ent_t * ent = bhq_cache( queues ) + cache_idx;
    if( FD_UNLIKELY( FD_VOLATILE_CONST( ent->lru )!=FD_VOLATILE_CONST( queues->lru ) ) ) {
      FD_VOLATILE( ent->lru ) = FD_ATOMIC_ADD_AND_FETCH( &queues->lru, 1UL );
    }
    return bhq_cache_queue( queues, cache_idx );
  }
  fd_rwlock_unread( &queues->lock );

  /* Otherwise, acquire a cache and populate it */
  fd_rwlock_write( &queues->lock );
  bhq_fork_t * fork = bhq_fork_pool_ele( forks, fork_id );
  if( fork->cache_idx==UINT_MAX ) bhq_materialize( queues, fork_id );
  fd_blockhashes_t const * bhq = bhq_cache_queue( queues, fork->cache_idx );
  fd_rwlock_demote( &queues->lock );
  return bhq;
}

void
fd_blockhash_queues_query_fini( fd_blockhash_queues_t * queues ) {
  fd_rwlock_unread( &queues->lock );
}
