#include "fd_txncache_shmem.h"
#include "fd_txncache_private.h"

#define POOL_NAME       blockcache_pool
#define POOL_T          fd_txncache_blockcache_shmem_t
#define POOL_IDX_T      ulong
#define POOL_NEXT       pool.next
#define POOL_IMPL_STYLE 2
#include "../../util/tmpl/fd_pool.c"

#define MAP_NAME               blockhash_map
#define MAP_KEY                blockhash
#define MAP_ELE_T              fd_txncache_blockcache_shmem_t
#define MAP_KEY_T              fd_hash_t
#define MAP_PREV               blockhash_map.prev
#define MAP_NEXT               blockhash_map.next
#define MAP_KEY_EQ(k0,k1)      fd_hash_eq( k0, k1 )
#define MAP_KEY_HASH(key,seed) (__extension__({ (void)(seed); fd_ulong_load_8_fast( (key)->uc ); }))
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#define MAP_MULTI              1
#define MAP_IMPL_STYLE         2
#include "../../util/tmpl/fd_map_chain.c"

#define SLIST_NAME       root_slist
#define SLIST_ELE_T      fd_txncache_blockcache_shmem_t
#define SLIST_IDX_T      ulong
#define SLIST_NEXT       slist.next
#define SLIST_IMPL_STYLE 2
#include "../../util/tmpl/fd_slist.c"

FD_FN_CONST ulong
fd_txncache_max_txnpages( ulong max_active_slots,
                          ulong max_txn_per_slot ) {
  /* The pool must hold the worst case set of simultaneously live
     transactions.  Entries stay live until their inserting fork's
     blockcache is removed, and rooted forks are retained for
     FD_TXNCACHE_MAX_BLOCKHASH_DISTANCE further root advances, so up to
     max_active_slots forks' insertions are live at once.  The worst
     case is the boot transient: the snapshot root (holding the full
     staged snapshot load) plus every other pool fork full of live
     inserts.

     The snapshot transient retains at most 151 slot deltas at
     max_txn_per_slot entries each.  max_txn_per_slot is 2x the actual
     per slot transaction limit, because Agave snapshots contain each
     transaction twice (once keyed by signature, once by message hash,
     indistinguishably; see FD_PACK_MAX_TXNCACHE_TXN_PER_SLOT).  Live
     inserts are 1x, so each non-snapshot fork holds at most
     max_txn_per_slot/2 entries.

     We count pages, not transactions, so pages might be wasted.  The
     maximum page wastage occurs when every blockcache has a partially
     full tail page, adding max_active_slots-1 pages beyond the global
     transaction count bound (one blockcache's tail is already counted
     by the ceiling division). */

  ulong snapshot_budget = FD_TXNCACHE_MAX_SLOT_DELTAS*max_txn_per_slot;
  ulong live_budget     = (max_active_slots-1UL)*((max_txn_per_slot+1UL)/2UL);
  return max_active_slots-1UL
       + 1UL+(snapshot_budget+live_budget-1UL)/FD_TXNCACHE_TXNS_PER_PAGE;
}

FD_FN_CONST ulong
fd_txncache_max_txnpages_per_blockhash( ulong max_active_slots,
                                        ulong max_txn_per_slot ) {
  /* The maximum number of transaction pages we might need to store all
     the transactions that could be seen in a blockhash.

     In the worst case, every transaction in every live bank refers to
     the same blockhash, but a blockhash can never hold more pages than
     exist in the pool. */

  ulong max_txnpages = fd_txncache_max_txnpages( max_active_slots, max_txn_per_slot );
  ulong result = 1UL+(max_txn_per_slot*max_active_slots)/FD_TXNCACHE_TXNS_PER_PAGE;
  return fd_ulong_min( result, max_txnpages );
}

FD_FN_CONST ulong
fd_txncache_shmem_align( void ) {
  return FD_TXNCACHE_SHMEM_ALIGN;
}

ulong
fd_txncache_shmem_footprint( ulong max_live_slots,
                             ulong max_txn_per_slot,
                             ulong cache_footprint ) {
  if( FD_UNLIKELY( !cache_footprint ) ) return 0UL;
  if( FD_UNLIKELY( max_live_slots<1UL ) ) return 0UL;
  if( FD_UNLIKELY( max_txn_per_slot<1UL ) ) return 0UL;

  ulong max_active_slots = FD_TXNCACHE_MAX_BLOCKHASH_DISTANCE+max_live_slots;
  ulong blockhash_map_chains = fd_ulong_pow2_up( 2UL*max_active_slots );
  ulong bucket_cnt = fd_txncache_bucket_cnt( max_txn_per_slot );

  ulong _txnpages_max = fd_txncache_max_txnpages( max_active_slots, max_txn_per_slot );
  if( FD_UNLIKELY( _txnpages_max>FD_TXNCACHE_MAX_TXNPAGES ) )
    FD_LOG_ERR(( "txncache needs %lu txnpages but at most %lu are addressable (max_live_slots=%lu max_txn_per_slot=%lu)",
                 _txnpages_max, FD_TXNCACHE_MAX_TXNPAGES, max_live_slots, max_txn_per_slot ));
  ulong frames_max = fd_ulong_min( 1UL+(cache_footprint-1UL)/sizeof(fd_txncache_txnpage_t), _txnpages_max );

  ulong _descends_footprint = descends_set_footprint( max_active_slots );
  if( FD_UNLIKELY( !_descends_footprint ) ) return 0UL;

  ulong l;
  l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, FD_TXNCACHE_SHMEM_ALIGN,          sizeof(fd_txncache_shmem_t)                                  );
  l = FD_LAYOUT_APPEND( l, blockhash_map_align(),            blockhash_map_footprint( blockhash_map_chains )              );
  l = FD_LAYOUT_APPEND( l, blockcache_pool_align(),          blockcache_pool_footprint( max_active_slots )                );
  l = FD_LAYOUT_APPEND( l, alignof(uint),                    max_active_slots*bucket_cnt*sizeof(uint)                     ); /* blockcache->heads */
  l = FD_LAYOUT_APPEND( l, descends_set_align(),             max_active_slots*_descends_footprint                         ); /* blockcache->descends */
  l = FD_LAYOUT_APPEND( l, alignof(uint),                    _txnpages_max*sizeof(uint)                                   ); /* txnpages_free */
  l = FD_LAYOUT_APPEND( l, alignof(fd_txncache_page_meta_t), _txnpages_max*sizeof(fd_txncache_page_meta_t)                ); /* page_meta */
  l = FD_LAYOUT_APPEND( l, alignof(uint),                    frames_max*sizeof(uint)                                      ); /* frame_page */
  l = FD_LAYOUT_APPEND( l, alignof(uint),                    frames_max*sizeof(uint)                                      ); /* frames_free */
  l = FD_LAYOUT_APPEND( l, alignof(fd_txncache_txnpage_t),   frames_max*sizeof(fd_txncache_txnpage_t)                     ); /* txnpages */
  l = FD_LAYOUT_APPEND( l, alignof(uint),                    bucket_cnt*sizeof(uint)                                      ); /* scratchpad heads for purge stale */
  l = FD_LAYOUT_APPEND( l, alignof(fd_txncache_txnpage_t),   sizeof(fd_txncache_txnpage_t)                                ); /* scratchpad txnpage for purge stale */
  l = FD_LAYOUT_APPEND( l, alignof(fd_txncache_txnpage_t),   sizeof(fd_txncache_txnpage_t)                                ); /* compaction input */
  l = FD_LAYOUT_APPEND( l, alignof(fd_txncache_reader_t),    FD_TXNCACHE_MAX_READERS*sizeof(fd_txncache_reader_t)         ); /* per-tile QSBR readers */
  return FD_LAYOUT_FINI( l, FD_TXNCACHE_SHMEM_ALIGN );
}

void *
fd_txncache_shmem_new( void * shmem,
                       ulong  max_live_slots,
                       ulong  max_txn_per_slot,
                       ulong  cache_footprint,
                       ulong  seed ) {
  if( FD_UNLIKELY( !shmem ) ) {
    FD_LOG_WARNING(( "NULL shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, fd_txncache_shmem_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !cache_footprint ) ) return NULL;
  if( FD_UNLIKELY( !max_live_slots ) ) return NULL;
  if( FD_UNLIKELY( !max_txn_per_slot ) ) return NULL;

  ulong max_active_slots = FD_TXNCACHE_MAX_BLOCKHASH_DISTANCE+max_live_slots;
  ulong blockhash_map_chains = fd_ulong_pow2_up( 2UL*max_active_slots );
  ulong bucket_cnt = fd_txncache_bucket_cnt( max_txn_per_slot );

  ulong _txnpages_max               = fd_txncache_max_txnpages              ( max_active_slots, max_txn_per_slot );
  ulong _txnpages_per_blockhash_max = fd_txncache_max_txnpages_per_blockhash( max_active_slots, max_txn_per_slot );
  if( FD_UNLIKELY( _txnpages_max>FD_TXNCACHE_MAX_TXNPAGES ) )
    FD_LOG_ERR(( "txncache needs %lu txnpages but at most %lu are addressable (max_live_slots=%lu max_txn_per_slot=%lu)",
                 _txnpages_max, FD_TXNCACHE_MAX_TXNPAGES, max_live_slots, max_txn_per_slot ));
  ulong frames_max = fd_ulong_min( 1UL+(cache_footprint-1UL)/sizeof(fd_txncache_txnpage_t), _txnpages_max );

  ulong _descends_footprint = descends_set_footprint( max_active_slots );
  if( FD_UNLIKELY( !_descends_footprint ) ) return NULL;

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  fd_txncache_shmem_t * tc    = FD_SCRATCH_ALLOC_APPEND( l, FD_TXNCACHE_SHMEM_ALIGN,          sizeof(fd_txncache_shmem_t)                                  );
  void * _blockhash_map       = FD_SCRATCH_ALLOC_APPEND( l, blockhash_map_align(),            blockhash_map_footprint( blockhash_map_chains )              );
  void * _blockcache_pool     = FD_SCRATCH_ALLOC_APPEND( l, blockcache_pool_align(),          blockcache_pool_footprint( max_active_slots )                );
                                FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                    max_active_slots*bucket_cnt*sizeof(uint)                     );
  void * _blockcache_descends = FD_SCRATCH_ALLOC_APPEND( l, descends_set_align(),             max_active_slots*_descends_footprint                         );
  uint * txnpages_free        = FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                    _txnpages_max*sizeof(uint)                                   );
  void * _page_meta           = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_txncache_page_meta_t), _txnpages_max*sizeof(fd_txncache_page_meta_t)                );
  uint * frame_page           = FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                    frames_max*sizeof(uint)                                      );
  uint * frames_free          = FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                    frames_max*sizeof(uint)                                      );
                                FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_txncache_txnpage_t),   frames_max*sizeof(fd_txncache_txnpage_t)                     );
                                FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                    bucket_cnt*sizeof(uint)                                      );
                                FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_txncache_txnpage_t),   sizeof(fd_txncache_txnpage_t)                                );
                                FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_txncache_txnpage_t),   sizeof(fd_txncache_txnpage_t)                                );
  fd_txncache_reader_t * readers = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_txncache_reader_t), FD_TXNCACHE_MAX_READERS*sizeof(fd_txncache_reader_t)         );

  tc->frames_max = frames_max;
  fd_txncache_page_meta_t * page_meta = _page_meta;

  fd_txncache_blockcache_shmem_t * blockcache_pool = blockcache_pool_join( blockcache_pool_new( _blockcache_pool, max_active_slots ) );
  FD_TEST( blockcache_pool );
  for( ulong i=0UL; i<max_active_slots; i++ ) {
    atomic_init( &blockcache_pool[ i ].frozen,     -1       );
    atomic_init( &blockcache_pool[ i ].generation, 0U       );
    atomic_init( &blockcache_pool[ i ].pages_cnt,  0UL      );
    atomic_init( &blockcache_pool[ i ].page_head,  UINT_MAX );
    blockcache_pool[ i ].heads_inited = 0;
  }

  blockhash_map_t * blockhash_map = blockhash_map_join( blockhash_map_new( _blockhash_map, blockhash_map_chains, 0UL /* seed not used */ ) );
  FD_TEST( blockhash_map );

  for( ulong i=0UL; i<max_active_slots; i++ ) {
    descends_set_t * descends_set = descends_set_join( descends_set_new( (uchar *)_blockcache_descends + i*_descends_footprint, max_active_slots ) );
    FD_TEST( descends_set );
  }

  atomic_init( &tc->qsbr_epoch, 0UL );
  atomic_init( &tc->compacting, 0U  );
  atomic_init( &tc->reader_cnt, 0UL );
  atomic_init( &tc->struct_seq, 0UL );

  tc->root_cnt = 0UL;
  FD_TEST( root_slist_join( root_slist_new( tc->root_ll ) ) );

  fd_rwlock_new( tc->struct_lock );
  fd_rwlock_new( tc->frame_lock  );

  tc->txn_per_slot_max           = max_txn_per_slot;
  tc->active_slots_max           = max_active_slots;
  tc->bucket_cnt                 = bucket_cnt;
  tc->bucket_mask                = bucket_cnt - 1UL;
  tc->txnpages_per_blockhash_max = _txnpages_per_blockhash_max;
  tc->txnpages_max               = _txnpages_max;

  tc->blockcache_generation = 0U;
  tc->txnpages_free_cnt     = _txnpages_max;
  tc->frames_free_cnt       = frames_max;
  tc->evict_next            = 0UL;
  atomic_init( &tc->release_seq, 0UL );

  atomic_init( &tc->page_miss_cnt,         0UL );
  atomic_init( &tc->page_spilled_cnt,      0UL );
  atomic_init( &tc->page_spill_read_cnt,   0UL );
  atomic_init( &tc->frame_evicted_cnt,     0UL );
  atomic_init( &tc->spill_ticks,           0UL );
  atomic_init( &tc->lock_read_wait_ticks,  0UL );
  atomic_init( &tc->lock_write_wait_ticks, 0UL );

  for( ulong i=0UL; i<_txnpages_max; i++ ) {
    txnpages_free[ i ] = (uint)i;
    atomic_init( &page_meta[ i ].frame, UINT_MAX );
    atomic_init( &page_meta[ i ].dirty, 0U       );
    page_meta[ i ].disk_valid = 0;
    page_meta[ i ].next       = UINT_MAX;
    atomic_init( &page_meta[ i ].ref,   0U       );
    atomic_init( &page_meta[ i ].io,    0U       );
  }
  for( ulong i=0UL; i<frames_max; i++ ) {
    frame_page[ i ]  = UINT_MAX;
    frames_free[ i ] = (uint)i;
  }
  for( ulong i=0UL; i<FD_TXNCACHE_MAX_READERS; i++ ) {
    atomic_init( &readers[ i ].epoch, FD_TXNCACHE_QSBR_IDLE );
  }

  tc->seed = seed;

  FD_COMPILER_MFENCE();
  FD_VOLATILE( tc->magic ) = FD_TXNCACHE_SHMEM_MAGIC;
  FD_COMPILER_MFENCE();

  return (void *)tc;
}

fd_txncache_shmem_t *
fd_txncache_shmem_join( void * shtc ) {
  if( FD_UNLIKELY( !shtc ) ) {
    FD_LOG_WARNING(( "NULL shtc" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shtc, fd_txncache_shmem_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shtc" ));
    return NULL;
  }

  fd_txncache_shmem_t * tc = (fd_txncache_shmem_t *)shtc;

  if( FD_UNLIKELY( tc->magic!=FD_TXNCACHE_SHMEM_MAGIC ) ) {
    FD_LOG_WARNING(( "bad magic" ));
    return NULL;
  }

  return tc;
}
