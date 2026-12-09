#include "fd_txncache.h"
#include "fd_txncache_private.h"
#include "../../util/log/fd_log.h"
#include "../../util/racesan/fd_racesan_target.h"

#include <unistd.h>
#include <errno.h>

FD_FN_CONST ulong
fd_txncache_align( void ) {
  return FD_TXNCACHE_ALIGN;
}

FD_FN_CONST ulong
fd_txncache_footprint( ulong max_live_slots ) {
  ulong max_active_slots = FD_TXNCACHE_MAX_BLOCKHASH_DISTANCE+max_live_slots;

  ulong l;
  l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, FD_TXNCACHE_ALIGN,     sizeof(fd_txncache_t)                 );
  l = FD_LAYOUT_APPEND( l, alignof(blockcache_t), max_active_slots*sizeof(blockcache_t) );
  return FD_LAYOUT_FINI( l, FD_TXNCACHE_ALIGN );
}

void *
fd_txncache_new( void *                ljoin,
                 fd_txncache_shmem_t * shmem,
                 int                   spill_fd ) {
  if( FD_UNLIKELY( !ljoin ) ) {
    FD_LOG_WARNING(( "NULL ljoin" ));
    return NULL;
  }
  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)ljoin, fd_txncache_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned ljoin" ));
    return NULL;
  }

  ulong max_active_slots     = shmem->active_slots_max;
  ulong blockhash_map_chains = fd_ulong_pow2_up( 2UL*max_active_slots );
  ulong bucket_cnt           = shmem->bucket_cnt;
  ulong _txnpages_max        = shmem->txnpages_max;
  ulong _descends_footprint  = descends_set_footprint( max_active_slots );
  if( FD_UNLIKELY( !_descends_footprint ) ) {
    FD_LOG_WARNING(( "invalid max_active_slots" ));
    return NULL;
  }

  FD_SCRATCH_ALLOC_INIT( l, shmem );
  fd_txncache_shmem_t * tc    = FD_SCRATCH_ALLOC_APPEND( l, FD_TXNCACHE_SHMEM_ALIGN,          sizeof(fd_txncache_shmem_t)                           );
  void * _blockhash_map       = FD_SCRATCH_ALLOC_APPEND( l, blockhash_map_align(),            blockhash_map_footprint( blockhash_map_chains )       );
  void * _blockcache_pool     = FD_SCRATCH_ALLOC_APPEND( l, blockcache_pool_align(),          blockcache_pool_footprint( max_active_slots )         );
  void * _blockcache_heads    = FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                    max_active_slots*bucket_cnt*sizeof(uint)              );
  void * _blockcache_descends = FD_SCRATCH_ALLOC_APPEND( l, descends_set_align(),             max_active_slots*_descends_footprint                  );
  void * _txnpages_free       = FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                    _txnpages_max*sizeof(uint)                            );
  void * _page_meta           = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_txncache_page_meta_t), _txnpages_max*sizeof(fd_txncache_page_meta_t)         );
  void * _frame_page          = FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                    shmem->frames_max*sizeof(uint)                        );
  void * _frames_free         = FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                    shmem->frames_max*sizeof(uint)                        );
  void * _txnpages            = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_txncache_txnpage_t),   shmem->frames_max*sizeof(fd_txncache_txnpage_t)       );
  void * _scratch_heads       = FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                    bucket_cnt*sizeof(uint)                               );
  void * _scratch_txnpage     = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_txncache_txnpage_t),   sizeof(fd_txncache_txnpage_t)                         );
  void * _scratch_input       = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_txncache_txnpage_t),   sizeof(fd_txncache_txnpage_t)                         );
  void * _readers             = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_txncache_reader_t),    FD_TXNCACHE_MAX_READERS*sizeof(fd_txncache_reader_t)  );

  FD_SCRATCH_ALLOC_INIT( l2, ljoin );
  fd_txncache_t * ltc           = FD_SCRATCH_ALLOC_APPEND( l2, FD_TXNCACHE_ALIGN,     sizeof(fd_txncache_t)                 );
  void * _local_blockcache_pool = FD_SCRATCH_ALLOC_APPEND( l2, alignof(blockcache_t), max_active_slots*sizeof(blockcache_t) );

  ltc->shmem                      = tc;
  ltc->seed                       = tc->seed;
  ltc->bucket_cnt                 = tc->bucket_cnt;
  ltc->bucket_mask                = tc->bucket_mask;
  ltc->active_slots_max           = tc->active_slots_max;
  ltc->txnpages_per_blockhash_max = tc->txnpages_per_blockhash_max;
  ltc->txnpages_max               = tc->txnpages_max;
  ltc->frames_max                 = tc->frames_max;

  ulong reader_idx = atomic_fetch_add_explicit( &tc->reader_cnt, 1UL, memory_order_acq_rel );
  FD_TEST( reader_idx<FD_TXNCACHE_MAX_READERS );
  ltc->reader_idx = reader_idx;
  ltc->readers    = (fd_txncache_reader_t *)_readers;
  ltc->reader     = &ltc->readers[ reader_idx ];
  atomic_store_explicit( &ltc->reader->epoch, FD_TXNCACHE_QSBR_IDLE, memory_order_release );

  ltc->blockcache_pool       = (blockcache_t *)_local_blockcache_pool;
  ltc->blockcache_shmem_pool = blockcache_pool_join( _blockcache_pool );
  FD_TEST( ltc->blockcache_shmem_pool );
  for( ulong i=0UL; i<max_active_slots; i++ ) {
    ltc->blockcache_pool[ i ].heads    = (atomic_uint *)_blockcache_heads + i*bucket_cnt;
    ltc->blockcache_pool[ i ].descends = descends_set_join( (uchar *)_blockcache_descends + i*_descends_footprint );
    ltc->blockcache_pool[ i ].shmem    = ltc->blockcache_shmem_pool + i;
  }

  ltc->blockhash_map = blockhash_map_join( _blockhash_map );
  FD_TEST( ltc->blockhash_map );

  ltc->txnpages_free   = _txnpages_free;
  ltc->page_meta       = _page_meta;
  ltc->frame_page      = _frame_page;
  ltc->frames_free     = _frames_free;
  ltc->txnpages        = (fd_txncache_txnpage_t *)_txnpages;
  ltc->scratch_heads   = _scratch_heads;
  ltc->scratch_txnpage = _scratch_txnpage;
  ltc->scratch_input   = _scratch_input;
  ltc->spill_fd        = spill_fd;

  memset( ltc->metrics, 0, sizeof(ltc->metrics) );
  fd_histf_join( fd_histf_new( ltc->metrics->query_ticks,  1UL, 1UL<<30 ) );
  fd_histf_join( fd_histf_new( ltc->metrics->insert_ticks, 1UL, 1UL<<30 ) );
  return (void *)ltc;
}

fd_txncache_join_metrics_t *
fd_txncache_join_metrics( fd_txncache_t * tc ) {
  return tc->metrics;
}

fd_txncache_t *
fd_txncache_join( void * ljoin ) {
  if( FD_UNLIKELY( !ljoin ) ) {
    FD_LOG_WARNING(( "NULL ljoin" ));
    return NULL;
  }
  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)ljoin, fd_txncache_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned ljoin" ));
    return NULL;
  }
  return (fd_txncache_t *)ljoin;
}

/* Strict lock hierarchy:
     struct_lock -> frame_lock -> qsbr_sync.
   CRITICAL INVARIANT: never acquire ANY lock while inside qsbr_enter. */

static inline void
lock_struct_read( fd_txncache_t * tc ) FD_ACQUIRE_SHARED( tc->shmem->struct_lock ) FD_NO_THREAD_SAFETY_ANALYSIS {
  if( FD_LIKELY( fd_rwlock_tryread( tc->shmem->struct_lock ) ) ) return;
  long t0 = fd_tickcount();
  fd_rwlock_read( tc->shmem->struct_lock );
  atomic_fetch_add_explicit( &tc->shmem->lock_read_wait_ticks, (ulong)(fd_tickcount()-t0), memory_order_relaxed );
}

static inline void
lock_struct_write( fd_txncache_t * tc ) FD_ACQUIRE( tc->shmem->struct_lock ) FD_NO_THREAD_SAFETY_ANALYSIS {
  if( FD_LIKELY( fd_rwlock_trywrite( tc->shmem->struct_lock ) ) ) return;
  long t0 = fd_tickcount();
  fd_rwlock_write( tc->shmem->struct_lock );
  atomic_fetch_add_explicit( &tc->shmem->lock_write_wait_ticks, (ulong)(fd_tickcount()-t0), memory_order_relaxed );
}

static inline void
qsbr_enter( fd_txncache_t * tc ) {
  fd_txncache_shmem_t * shmem = tc->shmem;
  for(;;) {
    ulong e = atomic_load_explicit( &shmem->qsbr_epoch, memory_order_relaxed );
    atomic_exchange_explicit( &tc->reader->epoch, e, memory_order_seq_cst );
    if( FD_LIKELY( !atomic_load_explicit( &shmem->compacting, memory_order_seq_cst ) ) ) return;
    atomic_store_explicit( &tc->reader->epoch, FD_TXNCACHE_QSBR_IDLE, memory_order_release );
    while( atomic_load_explicit( &shmem->compacting, memory_order_acquire ) ) FD_SPIN_PAUSE();
  }
}

static inline void
qsbr_exit( fd_txncache_t * tc ) {
  atomic_store_explicit( &tc->reader->epoch, FD_TXNCACHE_QSBR_IDLE, memory_order_release );
}

static void
qsbr_sync( fd_txncache_t * tc ) {
  ulong target = atomic_fetch_add_explicit( &tc->shmem->qsbr_epoch, 1UL, memory_order_seq_cst );
  ulong cnt    = atomic_load_explicit( &tc->shmem->reader_cnt, memory_order_acquire );
  for( ulong i=0UL; i<cnt; i++ ) {
    if( FD_UNLIKELY( i==tc->reader_idx ) ) continue;
    while( atomic_load_explicit( &tc->readers[ i ].epoch, memory_order_seq_cst )<=target ) FD_SPIN_PAUSE();
  }
}

static inline void
struct_seq_begin( fd_txncache_t * tc ) {
  ulong s = atomic_load_explicit( &tc->shmem->struct_seq, memory_order_relaxed );
  atomic_store_explicit( &tc->shmem->struct_seq, s+1UL, memory_order_relaxed );
  atomic_thread_fence( memory_order_release );
}

static inline void
struct_seq_end( fd_txncache_t * tc ) {
  ulong s = atomic_load_explicit( &tc->shmem->struct_seq, memory_order_relaxed );
  atomic_store_explicit( &tc->shmem->struct_seq, s+1UL, memory_order_release );
}

static inline int
descends_test_atomic( descends_set_t const * set,
                      ulong                  idx ) {
  return (int)((__atomic_load_n( &set[ idx>>6 ], __ATOMIC_RELAXED ) >> (idx&63UL)) & 1UL);
}

static inline void
descends_clear_atomic( descends_set_t * set,
                       ulong            idx ) {
  ulong mask = 1UL << (idx&63UL);
  ulong word = set[ idx>>6 ];
  if( FD_LIKELY( word & mask ) ) __atomic_store_n( &set[ idx>>6 ], word & ~mask, __ATOMIC_RELAXED );
}

static void
spill_rw( fd_txncache_t * tc,
          ulong           off,
          uchar *         buf,
          ulong           sz,
          int             write ) {
  FD_TEST( tc->spill_fd>=0 );
  while( sz ) {
    long n = write ? pwrite( tc->spill_fd, buf, sz, (off_t)off )
                   : pread ( tc->spill_fd, buf, sz, (off_t)off );
    if( FD_UNLIKELY( n<0L && errno==EINTR ) ) continue;
    if( FD_UNLIKELY( n<0L ) ) FD_LOG_CRIT(( "txncache spill %s failed at offset %lu (%ld, errno %d)", write ? "write" : "read", off, n, errno ));
    if( FD_UNLIKELY( !n ) )   FD_LOG_CRIT(( "txncache spill %s at offset %lu", write ? "write made no progress" : "read reached unexpected EOF", off ));
    sz -= (ulong)n;
    if( FD_UNLIKELY( sz && !fd_ulong_is_aligned( (ulong)n, FD_TXNCACHE_TXNPAGE_ALIGN ) ) ) {
      FD_LOG_CRIT(( "txncache spill %s returned an unaligned short transfer at offset %lu", write ? "write" : "read", off ));
    }
    buf += (ulong)n;
    off += (ulong)n;
  }
}

static void
spill_io( fd_txncache_t *         tc,
          ulong                   page,
          fd_txncache_txnpage_t * data,
          int                     write ) {
  long t0 = fd_tickcount();
  spill_rw( tc, page*sizeof(*data), (uchar *)data, sizeof(*data), write );
  atomic_fetch_add_explicit( write ? &tc->shmem->page_spilled_cnt : &tc->shmem->page_spill_read_cnt, 1UL, memory_order_relaxed );
  atomic_fetch_add_explicit( &tc->shmem->spill_ticks, (ulong)(fd_tickcount()-t0), memory_order_relaxed );
}

/* frame_take must be called with frame_lock held exclusively. */

static uint
frame_take( fd_txncache_t * tc,
            uint *          victim ) {
  fd_txncache_shmem_t * shmem = tc->shmem;
  *victim = UINT_MAX;
  if( FD_LIKELY( shmem->frames_free_cnt ) ) return tc->frames_free[ --shmem->frames_free_cnt ];
  ulong frames_max = tc->frames_max;
  for( ulong i=0UL; i<2UL*frames_max; i++ ) {
    uint frame = (uint)shmem->evict_next;
    shmem->evict_next = (shmem->evict_next+1UL)%frames_max;
    uint owner = tc->frame_page[ frame ];
    FD_TEST( owner!=UINT_MAX );
    fd_txncache_page_meta_t * old = &tc->page_meta[ owner ];
    if( atomic_load_explicit( &old->io, memory_order_acquire ) ) continue;
    if( atomic_load_explicit( &old->ref, memory_order_relaxed ) ) {
      atomic_store_explicit( &old->ref, 0U, memory_order_relaxed );
      continue;
    }
    atomic_store_explicit( &old->frame, UINT_MAX, memory_order_release );
    atomic_fetch_add_explicit( &shmem->frame_evicted_cnt, 1UL, memory_order_relaxed );
    *victim = owner;
    return frame;
  }
  return UINT_MAX;
}

/* Returns page's resident frame.  If locked==0 (inside qsbr_enter),
   returns NULL and bumps page_miss_cnt on a miss.  If locked!=0
   (holding frame_lock exclusively, outside QSBR), loads page in place. */

static inline fd_txncache_txnpage_t *
page_io( fd_txncache_t * tc,
         ulong           page,
         int             locked ) {
  fd_txncache_page_meta_t * meta = &tc->page_meta[ page ];
  uint resident = atomic_load_explicit( &meta->frame, memory_order_acquire );
  if( FD_LIKELY( resident!=UINT_MAX ) ) {
    if( FD_UNLIKELY( !atomic_load_explicit( &meta->ref, memory_order_relaxed ) ) ) {
      atomic_store_explicit( &meta->ref, 1U, memory_order_relaxed );
    }
    return &tc->txnpages[ resident ];
  }
  if( FD_LIKELY( !locked ) ) {
    atomic_fetch_add_explicit( &tc->shmem->page_miss_cnt, 1UL, memory_order_relaxed );
    return NULL;
  }
  FD_TEST( page<tc->txnpages_max );

  /* Wait for any lock-free fetch moving page; fetches publish without frame_lock. */
  while( FD_UNLIKELY( atomic_load_explicit( &meta->io, memory_order_acquire ) ) ) FD_SPIN_PAUSE();
  resident = atomic_load_explicit( &meta->frame, memory_order_acquire );
  if( FD_UNLIKELY( resident!=UINT_MAX ) ) {
    if( FD_UNLIKELY( !atomic_load_explicit( &meta->ref, memory_order_relaxed ) ) ) {
      atomic_store_explicit( &meta->ref, 1U, memory_order_relaxed );
    }
    return &tc->txnpages[ resident ];
  }

  uint victim, frame;
  while( FD_UNLIKELY( (frame=frame_take( tc, &victim ))==UINT_MAX ) ) FD_SPIN_PAUSE();
  fd_txncache_txnpage_t * data = &tc->txnpages[ frame ];
  if( victim!=UINT_MAX ) {
    qsbr_sync( tc );
    fd_txncache_page_meta_t * old = &tc->page_meta[ victim ];
    if( atomic_load_explicit( &old->dirty, memory_order_relaxed ) ) {
      spill_io( tc, victim, data, 1 );
      atomic_store_explicit( &old->dirty, 0U, memory_order_relaxed );
      old->disk_valid = 1;
    }
  }
  if( meta->disk_valid ) spill_io( tc, page, data, 0 );
  else                   atomic_store_explicit( &data->used, 0U, memory_order_relaxed );
  tc->frame_page[ frame ] = (uint)page;
  atomic_store_explicit( &meta->ref,   1U,    memory_order_relaxed );
  atomic_store_explicit( &meta->frame, frame, memory_order_release );
  return data;
}

/* Lock-free I/O page fetch.  Must be called with NO locks held and NOT
   inside qsbr_enter. */

static void
page_fetch( fd_txncache_t * tc,
            ulong           page,
            ulong           seq ) {
  fd_txncache_page_meta_t * meta = &tc->page_meta[ page ];

  if( FD_UNLIKELY( atomic_load_explicit( &meta->io, memory_order_acquire ) ) ) {
    while( FD_UNLIKELY( atomic_load_explicit( &meta->io, memory_order_acquire ) ) ) FD_SPIN_PAUSE();
    return;
  }
  if( FD_UNLIKELY( atomic_load_explicit( &meta->frame, memory_order_acquire )!=UINT_MAX ) ) return;

  fd_rwlock_write( tc->shmem->frame_lock );
  if( FD_UNLIKELY( atomic_load_explicit( &meta->io, memory_order_acquire ) ) ) {
    fd_rwlock_unwrite( tc->shmem->frame_lock );
    while( FD_UNLIKELY( atomic_load_explicit( &meta->io, memory_order_acquire ) ) ) FD_SPIN_PAUSE();
    return;
  }
  fd_racesan_hook( "txncache:fetch_check" );
  FD_COMPILER_MFENCE();

  if( FD_UNLIKELY( atomic_load_explicit( &tc->shmem->release_seq, memory_order_relaxed )!=seq ||
                   atomic_load_explicit( &meta->frame, memory_order_acquire )!=UINT_MAX ) ) {
    fd_rwlock_unwrite( tc->shmem->frame_lock );
    return;
  }

  uint victim;
  uint frame = frame_take( tc, &victim );
  if( FD_UNLIKELY( frame==UINT_MAX ) ) {
    fd_rwlock_unwrite( tc->shmem->frame_lock );
    FD_SPIN_PAUSE();
    return;
  }

  fd_txncache_page_meta_t * old = victim!=UINT_MAX ? &tc->page_meta[ victim ] : NULL;
  if( old ) atomic_store_explicit( &old->io, 1U, memory_order_release );
  int read = meta->disk_valid;
  atomic_store_explicit( &meta->io, 1U, memory_order_release );
  tc->frame_page[ frame ] = (uint)page;
  fd_rwlock_unwrite( tc->shmem->frame_lock );

  int write = 0;
  if( old ) {
    qsbr_sync( tc );
    write = (int)atomic_load_explicit( &old->dirty, memory_order_relaxed );
    if( write ) atomic_store_explicit( &old->dirty, 0U, memory_order_relaxed );
  }

  fd_racesan_hook( "txncache:fetch_io" );
  fd_txncache_txnpage_t * data = &tc->txnpages[ frame ];
  if( write ) spill_io( tc, victim, data, 1 );
  if( read  ) spill_io( tc, page,   data, 0 );
  else        atomic_store_explicit( &data->used, 0U, memory_order_relaxed );

  if( old ) {
    if( write ) old->disk_valid = 1;
    atomic_store_explicit( &old->io, 0U, memory_order_release );
  }
  atomic_store_explicit( &meta->ref,   1U,    memory_order_relaxed );
  atomic_store_explicit( &meta->frame, frame, memory_order_release );
  atomic_store_explicit( &meta->io,    0U,    memory_order_release );
}

/* Must be called with frame_lock held exclusively after qsbr_sync. */

static void
release_page( fd_txncache_t * tc,
              ulong           page ) {
  fd_txncache_page_meta_t * meta = &tc->page_meta[ page ];
  while( FD_UNLIKELY( atomic_load_explicit( &meta->io, memory_order_acquire ) ) ) FD_SPIN_PAUSE();
  atomic_fetch_add_explicit( &tc->shmem->release_seq, 1UL, memory_order_release );
  uint frame = atomic_load_explicit( &meta->frame, memory_order_acquire );
  if( frame!=UINT_MAX ) {
    tc->frame_page[ frame ] = UINT_MAX;
    tc->frames_free[ tc->shmem->frames_free_cnt++ ] = frame;
    atomic_store_explicit( &meta->frame, UINT_MAX, memory_order_release );
  }
  atomic_store_explicit( &meta->dirty, 0U, memory_order_relaxed );
  atomic_store_explicit( &meta->ref,   0U, memory_order_relaxed );
  meta->disk_valid = 0;
  meta->next       = UINT_MAX;
  tc->txnpages_free[ tc->shmem->txnpages_free_cnt++ ] = (uint)page;
}

void
fd_txncache_reset( fd_txncache_t * tc ) {
  lock_struct_write( tc );
  atomic_store_explicit( &tc->shmem->compacting, 1U, memory_order_seq_cst );
  qsbr_sync( tc );
  struct_seq_begin( tc );
  fd_rwlock_write( tc->shmem->frame_lock );

  tc->shmem->root_cnt          = 0UL;
  root_slist_remove_all( tc->shmem->root_ll, tc->blockcache_shmem_pool );
  tc->shmem->txnpages_free_cnt = tc->txnpages_max;
  tc->shmem->frames_free_cnt   = tc->frames_max;
  tc->shmem->evict_next        = 0UL;
  atomic_fetch_add_explicit( &tc->shmem->release_seq, 1UL, memory_order_release );

  for( ulong i=0UL; i<tc->txnpages_max; i++ ) {
    while( FD_UNLIKELY( atomic_load_explicit( &tc->page_meta[ i ].io, memory_order_acquire ) ) ) FD_SPIN_PAUSE();
    tc->txnpages_free[ i ]        = (uint)i;
    tc->page_meta[ i ].disk_valid = 0;
    tc->page_meta[ i ].next       = UINT_MAX;
    atomic_store_explicit( &tc->page_meta[ i ].frame, UINT_MAX, memory_order_relaxed );
    atomic_store_explicit( &tc->page_meta[ i ].dirty, 0U,       memory_order_relaxed );
    atomic_store_explicit( &tc->page_meta[ i ].ref,   0U,       memory_order_relaxed );
  }
  for( ulong i=0UL; i<tc->frames_max; i++ ) {
    tc->frame_page[ i ]  = UINT_MAX;
    tc->frames_free[ i ] = (uint)i;
  }
  for( ulong i=0UL; i<tc->active_slots_max; i++ ) {
    atomic_store_explicit( &tc->blockcache_shmem_pool[ i ].frozen,    -1,       memory_order_relaxed );
    atomic_store_explicit( &tc->blockcache_shmem_pool[ i ].pages_cnt, 0UL,      memory_order_relaxed );
    atomic_store_explicit( &tc->blockcache_shmem_pool[ i ].page_head, UINT_MAX, memory_order_relaxed );
    tc->blockcache_shmem_pool[ i ].heads_inited = 0;
  }
  blockcache_pool_reset( tc->blockcache_shmem_pool );
  blockhash_map_reset( tc->blockhash_map );

  fd_rwlock_unwrite( tc->shmem->frame_lock );
  struct_seq_end( tc );
  atomic_store_explicit( &tc->shmem->compacting, 0U, memory_order_release );
  fd_rwlock_unwrite( tc->shmem->struct_lock );
}

void
fd_txncache_metrics_snap( fd_txncache_t const *   tc,
                          fd_txncache_metrics_t * out ) {
  fd_txncache_shmem_t const * shmem = tc->shmem;
  out->page_miss_cnt         = atomic_load_explicit( &shmem->page_miss_cnt,         memory_order_relaxed );
  out->page_spilled_cnt      = atomic_load_explicit( &shmem->page_spilled_cnt,      memory_order_relaxed );
  out->page_spill_read_cnt   = atomic_load_explicit( &shmem->page_spill_read_cnt,   memory_order_relaxed );
  out->frame_evicted_cnt     = atomic_load_explicit( &shmem->frame_evicted_cnt,     memory_order_relaxed );
  out->spill_ticks           = atomic_load_explicit( &shmem->spill_ticks,           memory_order_relaxed );
  out->lock_read_wait_ticks  = atomic_load_explicit( &shmem->lock_read_wait_ticks,  memory_order_relaxed );
  out->lock_write_wait_ticks = atomic_load_explicit( &shmem->lock_write_wait_ticks, memory_order_relaxed );
  out->page_capacity         = tc->txnpages_max;
  out->page_used             = tc->txnpages_max-fd_ulong_min( FD_VOLATILE_CONST( shmem->txnpages_free_cnt ), tc->txnpages_max );
  out->frame_capacity        = tc->frames_max;
  out->frame_used            = tc->frames_max-fd_ulong_min( FD_VOLATILE_CONST( shmem->frames_free_cnt ), tc->frames_max );
}

FD_STATIC_ASSERT( !(sizeof(fd_txncache_txnpage_t)%FD_TXNCACHE_SNAPIN_STAGE_ALIGN), snapin_stage_align );

void
fd_txncache_snapin_stage( fd_txncache_t * tc,
                          ulong           off,
                          void *          buf,
                          ulong           sz,
                          int             write ) {
  FD_TEST_ERR( tc->shmem->txnpages_free_cnt==tc->txnpages_max );
  FD_TEST( fd_ulong_is_aligned( off,        FD_TXNCACHE_SNAPIN_STAGE_ALIGN ) );
  FD_TEST( fd_ulong_is_aligned( sz,         FD_TXNCACHE_SNAPIN_STAGE_ALIGN ) );
  FD_TEST( fd_ulong_is_aligned( (ulong)buf, FD_TXNCACHE_SNAPIN_STAGE_ALIGN ) );

  ulong   mem_sz = tc->frames_max*sizeof(fd_txncache_txnpage_t);
  uchar * p      = (uchar *)buf;
  if( off<mem_sz ) {
    ulong   n   = fd_ulong_min( sz, mem_sz-off );
    uchar * mem = (uchar *)tc->txnpages+off;
    if( write ) fd_memcpy( mem, p, n );
    else        fd_memcpy( p, mem, n );
    off += n;
    p   += n;
    sz  -= n;
  }
  if( sz ) spill_rw( tc, off-mem_sz, p, sz, write );
}

FD_FN_PURE static inline ulong
fd_txncache_bucket( fd_txncache_t const * tc,
                    uchar const *         txnhash ) {
  return fd_ulong_hash( FD_LOAD( ulong, txnhash )^tc->seed ) & tc->bucket_mask;
}

/* Seqlock lookup of blockhash on fork's ancestry.  Safe under qsbr_enter
   (zero locks) and also succeeds on the first pass when struct_lock is
   held. */

static inline blockcache_t *
blockhash_on_fork( fd_txncache_t *      tc,
                   blockcache_t const * fork,
                   uchar const *        blockhash,
                   ulong *              txnhash_offset_out,
                   int *                frozen_out ) {
  blockhash_map_t const *                map       = tc->blockhash_map;
  ulong const *                          chains    = blockhash_map_private_chain_const( map );
  ulong                                  chain_idx = fd_ulong_load_8_fast( blockhash ) & (blockhash_map_chain_cnt( map )-1UL);
  fd_txncache_blockcache_shmem_t const * pool      = tc->blockcache_shmem_pool;
  ulong                                  max_slots = tc->active_slots_max;

  ulong bh0 = FD_LOAD( ulong, blockhash      );
  ulong bh1 = FD_LOAD( ulong, blockhash+ 8UL );
  ulong bh2 = FD_LOAD( ulong, blockhash+16UL );
  ulong bh3 = FD_LOAD( ulong, blockhash+24UL );

  for(;;) {
    ulong s0 = atomic_load_explicit( &tc->shmem->struct_seq, memory_order_acquire );
    if( FD_UNLIKELY( s0 & 1UL ) ) { FD_SPIN_PAUSE(); continue; }

    ulong found_idx      = ULONG_MAX;
    ulong txnhash_offset = 0UL;
    int   frozen         = -1;
    int   bad_chain      = 0;

    ulong idx = __atomic_load_n( &chains[ chain_idx ], __ATOMIC_RELAXED );
    for( ulong steps=0UL; !blockhash_map_private_idx_is_null( idx ); steps++ ) {
      if( FD_UNLIKELY( steps>=max_slots || idx>=max_slots ) ) { bad_chain = 1; break; }
      fd_txncache_blockcache_shmem_t const * ele = &pool[ idx ];
      ulong diff = (__atomic_load_n( &ele->blockhash.ul[ 0 ], __ATOMIC_RELAXED ) ^ bh0)
                 | (__atomic_load_n( &ele->blockhash.ul[ 1 ], __ATOMIC_RELAXED ) ^ bh1)
                 | (__atomic_load_n( &ele->blockhash.ul[ 2 ], __ATOMIC_RELAXED ) ^ bh2)
                 | (__atomic_load_n( &ele->blockhash.ul[ 3 ], __ATOMIC_RELAXED ) ^ bh3);
      if( FD_LIKELY( !diff ) && FD_LIKELY( descends_test_atomic( fork->descends, idx ) ) ) {
        txnhash_offset = __atomic_load_n( &ele->txnhash_offset, __ATOMIC_RELAXED );
        frozen         = atomic_load_explicit( &ele->frozen, memory_order_relaxed );
        found_idx      = idx;
        break;
      }
      idx = __atomic_load_n( &ele->blockhash_map.next, __ATOMIC_RELAXED );
    }

    atomic_thread_fence( memory_order_acquire );
    if( FD_LIKELY( atomic_load_explicit( &tc->shmem->struct_seq, memory_order_relaxed )==s0 ) ) {
      FD_TEST( !bad_chain );
      if( FD_UNLIKELY( found_idx==ULONG_MAX ) ) return NULL;
      if( txnhash_offset_out ) *txnhash_offset_out = txnhash_offset;
      if( frozen_out         ) *frozen_out         = frozen;
      return &tc->blockcache_pool[ found_idx ];
    }
    FD_SPIN_PAUSE();
  }
}

#define ALLOC_FULL  (0)
#define ALLOC_READY (1)
#define ALLOC_FETCH (2)

/* Allocates (or reuses an unfull) page for blockcache.  Must be called
   with struct_lock (shared or exclusive) and frame_lock exclusive.
   When load_in_place!=0, loads a frame via page_io and sets *page_out.
   When load_in_place==0, returns ALLOC_FETCH if no free frame exists
   (caller runs page_fetch outside locks), ALLOC_READY if a frame is
   attached or head already has room, or ALLOC_FULL if pool exhausted. */

static int
alloc_page_locked( fd_txncache_t *          tc,
                   blockcache_t *           blockcache,
                   uint                     expected_head,
                   int                      load_in_place,
                   fd_txncache_txnpage_t ** page_out,
                   ulong *                  seq_out,
                   ulong *                  out_idx ) {
  uint head = atomic_load_explicit( &blockcache->shmem->page_head, memory_order_acquire );
  if( !load_in_place && FD_UNLIKELY( head!=expected_head ) ) return ALLOC_READY;
  if( FD_LIKELY( head!=UINT_MAX ) ) {
    if( load_in_place ) {
      fd_txncache_txnpage_t * page = page_io( tc, head, 1 );
      if( FD_LIKELY( atomic_load_explicit( &page->used, memory_order_relaxed )<FD_TXNCACHE_TXNS_PER_PAGE ) ) {
        *page_out = page;
        *out_idx  = head;
        return ALLOC_READY;
      }
    } else {
      uint f = atomic_load_explicit( &tc->page_meta[ head ].frame, memory_order_acquire );
      if( FD_UNLIKELY( f!=UINT_MAX && atomic_load_explicit( &tc->txnpages[ f ].used, memory_order_relaxed )<FD_TXNCACHE_TXNS_PER_PAGE ) ) {
        return ALLOC_READY;
      }
    }
  }

  ulong page_cnt = atomic_load_explicit( &blockcache->shmem->pages_cnt, memory_order_relaxed );
  if( FD_UNLIKELY( page_cnt>=tc->txnpages_per_blockhash_max || !tc->shmem->txnpages_free_cnt ) ) {
    *out_idx = ULONG_MAX;
    return ALLOC_FULL;
  }

  ulong idx = tc->txnpages_free[ --tc->shmem->txnpages_free_cnt ];
  int   rc  = ALLOC_READY;
  if( load_in_place ) {
    fd_txncache_txnpage_t * page = page_io( tc, idx, 1 );
    atomic_store_explicit( &page->used, 0U, memory_order_relaxed );
    *page_out = page;
  } else if( FD_LIKELY( tc->shmem->frames_free_cnt ) ) {
    uint frame = tc->frames_free[ --tc->shmem->frames_free_cnt ];
    tc->frame_page[ frame ] = (uint)idx;
    atomic_store_explicit( &tc->txnpages[ frame ].used, 0U,    memory_order_relaxed );
    atomic_store_explicit( &tc->page_meta[ idx ].ref,   1U,    memory_order_relaxed );
    atomic_store_explicit( &tc->page_meta[ idx ].frame, frame, memory_order_release );
  } else {
    *seq_out = atomic_load_explicit( &tc->shmem->release_seq, memory_order_relaxed );
    rc       = ALLOC_FETCH;
  }

  tc->page_meta[ idx ].next = head;
  if( FD_UNLIKELY( !blockcache->shmem->heads_inited ) ) {
    memset( blockcache->heads, 0xFF, tc->bucket_cnt*sizeof(atomic_uint) );
    blockcache->shmem->heads_inited = 1;
  }
  atomic_store_explicit( &blockcache->shmem->pages_cnt, page_cnt+1UL, memory_order_release );
  atomic_store_explicit( &blockcache->shmem->page_head, (uint)idx,    memory_order_release );
  *out_idx = idx;
  return rc;
}

static inline int
fd_txncache_insert_txn( fd_txncache_t *         tc,
                        blockcache_t *          blockcache,
                        ulong                   txnhash_offset,
                        fd_txncache_txnpage_t * txnpage,
                        ulong                   txnpage_idx,
                        fd_txncache_fork_id_t   fork_id,
                        uchar const *           txnhash ) {
  if( FD_UNLIKELY( atomic_load_explicit( &txnpage->used, memory_order_relaxed )>=FD_TXNCACHE_TXNS_PER_PAGE ) ) return 0;
  uint txn_idx_u = atomic_fetch_add_explicit( &txnpage->used, 1U, memory_order_relaxed );
  if( FD_UNLIKELY( txn_idx_u>=FD_TXNCACHE_TXNS_PER_PAGE ) ) return 0;

  ulong txn_idx = (ulong)txn_idx_u;
  fd_txncache_single_txn_t * dst = txnpage->txns[ txn_idx ];
  memcpy( dst->txnhash, txnhash+txnhash_offset, 20UL );
  dst->fork_id    = fork_id;
  dst->generation = atomic_load_explicit( &tc->blockcache_pool[ fork_id.val ].shmem->generation, memory_order_relaxed );

  ulong txn_bucket = fd_txncache_bucket( tc, txnhash+txnhash_offset );
  uint  gidx       = (uint)(FD_TXNCACHE_TXNS_PER_PAGE*txnpage_idx+txn_idx);
  uint  head       = atomic_load_explicit( &blockcache->heads[ txn_bucket ], memory_order_relaxed );
  for(;;) {
    dst->blockcache_next = head;
    if( FD_LIKELY( atomic_compare_exchange_weak_explicit(
            &blockcache->heads[ txn_bucket ], &head, gidx,
            memory_order_release, memory_order_relaxed ) ) ) break;
    FD_SPIN_PAUSE();
  }

  fd_txncache_page_meta_t * meta = &tc->page_meta[ txnpage_idx ];
  if( FD_UNLIKELY( !atomic_load_explicit( &meta->dirty, memory_order_relaxed ) ) ) {
    atomic_store_explicit( &meta->dirty, 1U, memory_order_relaxed );
  }
  return 1;
}

fd_txncache_fork_id_t
fd_txncache_attach_child( fd_txncache_t *       tc,
                          fd_txncache_fork_id_t parent_fork_id ) {
  lock_struct_write( tc );
  struct_seq_begin( tc );

  FD_TEST( blockcache_pool_free( tc->blockcache_shmem_pool ) );
  ulong idx = blockcache_pool_idx_acquire( tc->blockcache_shmem_pool );
  blockcache_t * fork = &tc->blockcache_pool[ idx ];
  fd_txncache_fork_id_t fork_id = { .val = (ushort)idx };

  atomic_store_explicit( &fork->shmem->generation, tc->shmem->blockcache_generation++, memory_order_relaxed );
  fork->shmem->child_id = (fd_txncache_fork_id_t){ .val = USHORT_MAX };

  if( FD_LIKELY( parent_fork_id.val==USHORT_MAX ) ) {
    FD_TEST( blockcache_pool_free( tc->blockcache_shmem_pool )==blockcache_pool_max( tc->blockcache_shmem_pool )-1UL );
    fork->shmem->parent_id  = (fd_txncache_fork_id_t){ .val = USHORT_MAX };
    fork->shmem->sibling_id = (fd_txncache_fork_id_t){ .val = USHORT_MAX };
    descends_set_null( fork->descends );
    root_slist_ele_push_tail( tc->shmem->root_ll, fork->shmem, tc->blockcache_shmem_pool );
  } else {
    blockcache_t * parent = &tc->blockcache_pool[ parent_fork_id.val ];
    fork->shmem->sibling_id = parent->shmem->child_id;
    fork->shmem->parent_id  = parent_fork_id;
    parent->shmem->child_id = fork_id;
    descends_set_copy( fork->descends, parent->descends );
    descends_set_insert( fork->descends, parent_fork_id.val );
  }

  __atomic_store_n( &fork->shmem->txnhash_offset, 0UL, __ATOMIC_RELAXED );
  fork->shmem->heads_inited = 0;
  atomic_store_explicit( &fork->shmem->pages_cnt, 0UL,      memory_order_relaxed );
  atomic_store_explicit( &fork->shmem->page_head, UINT_MAX, memory_order_relaxed );
  atomic_store_explicit( &fork->shmem->frozen,    0,        memory_order_release );

  struct_seq_end( tc );
  fd_rwlock_unwrite( tc->shmem->struct_lock );
  return fork_id;
}

void
fd_txncache_attach_blockhash( fd_txncache_t *       tc,
                              fd_txncache_fork_id_t fork_id,
                              uchar const *         blockhash ) {
  lock_struct_write( tc );
  struct_seq_begin( tc );

  blockcache_t * fork = &tc->blockcache_pool[ fork_id.val ];
  FD_TEST( !atomic_load_explicit( &fork->shmem->frozen, memory_order_relaxed ) );
  for( ulong k=0UL; k<4UL; k++ ) {
    __atomic_store_n( &fork->shmem->blockhash.ul[ k ], FD_LOAD( ulong, blockhash+k*8UL ), __ATOMIC_RELAXED );
  }
  atomic_store_explicit( &fork->shmem->frozen, 1, memory_order_release );
  blockhash_map_ele_insert( tc->blockhash_map, fork->shmem, tc->blockcache_shmem_pool );

  struct_seq_end( tc );
  fd_rwlock_unwrite( tc->shmem->struct_lock );
}

void
fd_txncache_finalize_fork( fd_txncache_t *       tc,
                           fd_txncache_fork_id_t fork_id,
                           ulong                 txnhash_offset,
                           uchar const *         blockhash ) {
  lock_struct_write( tc );
  struct_seq_begin( tc );

  blockcache_t * fork = &tc->blockcache_pool[ fork_id.val ];
  int prev_frozen = atomic_load_explicit( &fork->shmem->frozen, memory_order_relaxed );
  FD_TEST( prev_frozen>=0 && prev_frozen<=1 );
  __atomic_store_n( &fork->shmem->txnhash_offset, txnhash_offset, __ATOMIC_RELAXED );
  for( ulong k=0UL; k<4UL; k++ ) {
    __atomic_store_n( &fork->shmem->blockhash.ul[ k ], FD_LOAD( ulong, blockhash+k*8UL ), __ATOMIC_RELAXED );
  }
  if( FD_LIKELY( !prev_frozen ) ) blockhash_map_ele_insert( tc->blockhash_map, fork->shmem, tc->blockcache_shmem_pool );
  atomic_store_explicit( &fork->shmem->frozen, 2, memory_order_release );

  struct_seq_end( tc );
  fd_rwlock_unwrite( tc->shmem->struct_lock );
}

static inline void
unlink_blockcache( fd_txncache_t * tc,
                   blockcache_t *  blockcache,
                   ulong *         dying_head ) {
  int prev_frozen = atomic_load_explicit( &blockcache->shmem->frozen, memory_order_relaxed );
  FD_TEST( prev_frozen>=0 );
  if( FD_LIKELY( prev_frozen ) ) blockhash_map_ele_remove_fast( tc->blockhash_map, blockcache->shmem, tc->blockcache_shmem_pool );
  atomic_store_explicit( &blockcache->shmem->frozen, -1, memory_order_release );

  ulong idx = blockcache_pool_idx( tc->blockcache_shmem_pool, blockcache->shmem );
  blockcache->shmem->pool.next = *dying_head;
  *dying_head = idx;
}

static inline void
unlink_children( fd_txncache_t *      tc,
                 blockcache_t const * fork,
                 blockcache_t const * except,
                 ulong *              dying_head ) {
  for( fd_txncache_fork_id_t s = fork->shmem->child_id; s.val!=USHORT_MAX; ) {
    blockcache_t * sibling = &tc->blockcache_pool[ s.val ];
    s = sibling->shmem->sibling_id;
    if( FD_UNLIKELY( sibling==except ) ) continue;
    unlink_children( tc, sibling, except, dying_head );
    unlink_blockcache( tc, sibling, dying_head );
  }
}

static void
reclaim_dying_blockcaches( fd_txncache_t * tc,
                           ulong           dying_head ) {
  if( FD_UNLIKELY( dying_head==ULONG_MAX ) ) return;
  qsbr_sync( tc );

  fd_rwlock_write( tc->shmem->frame_lock );
  while( dying_head!=ULONG_MAX ) {
    blockcache_t * bc = &tc->blockcache_pool[ dying_head ];
    dying_head = bc->shmem->pool.next;
    for( uint page=atomic_load_explicit( &bc->shmem->page_head, memory_order_relaxed ); page!=UINT_MAX; ) {
      uint next = tc->page_meta[ page ].next;
      release_page( tc, page );
      page = next;
    }
    atomic_store_explicit( &bc->shmem->page_head, UINT_MAX, memory_order_relaxed );
    atomic_store_explicit( &bc->shmem->pages_cnt, 0UL,      memory_order_relaxed );
    bc->shmem->heads_inited = 0;
    blockcache_pool_ele_release( tc->blockcache_shmem_pool, bc->shmem );
  }
  fd_rwlock_unwrite( tc->shmem->frame_lock );
}

void
fd_txncache_cancel_fork( fd_txncache_t *       tc,
                         fd_txncache_fork_id_t fork_id ) {
  lock_struct_write( tc );
  blockcache_t * fork = &tc->blockcache_pool[ fork_id.val ];
  FD_TEST( fork->shmem->parent_id.val!=USHORT_MAX );

  fd_txncache_blockcache_shmem_t const * latest_root = root_slist_ele_peek_tail_const( tc->shmem->root_ll, tc->blockcache_shmem_pool );
  FD_TEST( latest_root );
  FD_TEST( descends_set_test( fork->descends, blockcache_pool_idx( tc->blockcache_shmem_pool, latest_root ) ) );

  ulong dying_head = ULONG_MAX;
  struct_seq_begin( tc );
  unlink_children( tc, fork, NULL, &dying_head );
  unlink_blockcache( tc, fork, &dying_head );
  ushort * p = &tc->blockcache_pool[ fork->shmem->parent_id.val ].shmem->child_id.val;
  while( *p!=fork_id.val ) p = &tc->blockcache_pool[ *p ].shmem->sibling_id.val;
  *p = fork->shmem->sibling_id.val;
  struct_seq_end( tc );

  reclaim_dying_blockcaches( tc, dying_head );
  fd_rwlock_unwrite( tc->shmem->struct_lock );
}

void
fd_txncache_advance_root( fd_txncache_t *       tc,
                          fd_txncache_fork_id_t fork_id ) {
  lock_struct_write( tc );

  blockcache_t * fork = &tc->blockcache_pool[ fork_id.val ];
  FD_TEST( fork->shmem->parent_id.val!=USHORT_MAX );
  blockcache_t * parent_fork = &tc->blockcache_pool[ fork->shmem->parent_id.val ];
  if( FD_UNLIKELY( root_slist_ele_peek_tail( tc->shmem->root_ll, tc->blockcache_shmem_pool )!=parent_fork->shmem ) ) {
    FD_BASE58_ENCODE_32_BYTES( parent_fork->shmem->blockhash.uc, parent_b58 );
    FD_BASE58_ENCODE_32_BYTES( fork->shmem->blockhash.uc,        fork_b58   );
    FD_BASE58_ENCODE_32_BYTES( root_slist_ele_peek_tail( tc->shmem->root_ll, tc->blockcache_shmem_pool )->blockhash.uc, root_b58 );
    FD_LOG_CRIT(( "advancing root from %s to %s but that is not valid, last root is %s", parent_b58, fork_b58, root_b58 ));
  }
  if( FD_UNLIKELY( fd_log_level_logfile()<=0 || fd_log_level_stderr()<=0 ) ) {
    FD_BASE58_ENCODE_32_BYTES( parent_fork->shmem->blockhash.uc, parent_b58 );
    FD_BASE58_ENCODE_32_BYTES( fork->shmem->blockhash.uc,        fork_b58   );
    FD_LOG_DEBUG(( "advancing root from %s to %s", parent_b58, fork_b58 ));
  }

  ulong dying_head = ULONG_MAX;
  struct_seq_begin( tc );
  unlink_children( tc, parent_fork, fork, &dying_head );
  parent_fork->shmem->child_id = fork_id;
  fork->shmem->sibling_id      = (fd_txncache_fork_id_t){ .val = USHORT_MAX };

  tc->shmem->root_cnt++;
  root_slist_ele_push_tail( tc->shmem->root_ll, fork->shmem, tc->blockcache_shmem_pool );
  if( FD_LIKELY( tc->shmem->root_cnt>FD_TXNCACHE_MAX_BLOCKHASH_DISTANCE ) ) {
    fd_txncache_blockcache_shmem_t * old_root_shmem = root_slist_ele_pop_head( tc->shmem->root_ll, tc->blockcache_shmem_pool );
    FD_TEST( old_root_shmem );
    ulong old_root_idx = blockcache_pool_idx( tc->blockcache_shmem_pool, old_root_shmem );
    root_slist_ele_peek_head( tc->shmem->root_ll, tc->blockcache_shmem_pool )->parent_id.val = USHORT_MAX;
    for( ulong i=0UL; i<tc->active_slots_max; i++ ) descends_clear_atomic( tc->blockcache_pool[ i ].descends, old_root_idx );
    unlink_blockcache( tc, &tc->blockcache_pool[ old_root_idx ], &dying_head );
    tc->shmem->root_cnt--;
  }
  struct_seq_end( tc );

  reclaim_dying_blockcaches( tc, dying_head );
  fd_rwlock_unwrite( tc->shmem->struct_lock );
}

static void
purge_stale_on_blockcache( fd_txncache_t * tc,
                           blockcache_t *  blockcache ) {
  FD_TEST( atomic_load_explicit( &blockcache->shmem->frozen, memory_order_relaxed )>=0 );
  uint next_txnpage_idx = atomic_load_explicit( &blockcache->shmem->page_head, memory_order_relaxed );
  if( FD_UNLIKELY( next_txnpage_idx==UINT_MAX ) ) return;

  memset( tc->scratch_heads, 0xFF, tc->bucket_cnt*sizeof(tc->scratch_heads[ 0 ]) );
  uint  scratch_page_head   = UINT_MAX;
  ulong scratch_pages_cnt   = 0UL;
  ulong scratch_txnpage_idx = ULONG_MAX;
  uint  scratch_used        = (uint)FD_TXNCACHE_TXNS_PER_PAGE;
  while( next_txnpage_idx!=UINT_MAX ) {
    ulong curr_txnpage_idx = next_txnpage_idx;
    next_txnpage_idx = tc->page_meta[ curr_txnpage_idx ].next;
    fd_txncache_txnpage_t * input = tc->scratch_input;
    memcpy( input, page_io( tc, curr_txnpage_idx, 1 ), sizeof(*input) );
    ulong curr_txn_cnt = fd_ulong_min( (ulong)atomic_load_explicit( &input->used, memory_order_relaxed ), FD_TXNCACHE_TXNS_PER_PAGE );
    for( ulong j=0UL; j<curr_txn_cnt; j++ ) {
      fd_txncache_single_txn_t const * curr_txn = input->txns[ curr_txn_cnt-j-1UL ];
      blockcache_t const * txn_fork = &tc->blockcache_pool[ curr_txn->fork_id.val ];
      if( FD_UNLIKELY( atomic_load_explicit( &txn_fork->shmem->frozen, memory_order_relaxed )<0 ||
                       atomic_load_explicit( &txn_fork->shmem->generation, memory_order_relaxed )!=curr_txn->generation ) ) continue;

      if( FD_UNLIKELY( scratch_used>=FD_TXNCACHE_TXNS_PER_PAGE ) ) {
        FD_TEST( scratch_txnpage_idx!=curr_txnpage_idx );
        if( FD_LIKELY( scratch_txnpage_idx!=ULONG_MAX ) ) {
          atomic_store_explicit( &tc->scratch_txnpage->used, scratch_used, memory_order_relaxed );
          memcpy( page_io( tc, scratch_txnpage_idx, 1 ), tc->scratch_txnpage, sizeof(fd_txncache_txnpage_t) );
          atomic_store_explicit( &tc->page_meta[ scratch_txnpage_idx ].dirty, 1U, memory_order_relaxed );
        }
        scratch_txnpage_idx = curr_txnpage_idx;
        scratch_used        = 0U;
        tc->page_meta[ scratch_txnpage_idx ].next = scratch_page_head;
        scratch_page_head = (uint)scratch_txnpage_idx;
        scratch_pages_cnt++;
      }
      ulong txn_idx = (ulong)scratch_used++;
      memcpy( tc->scratch_txnpage->txns[ txn_idx ], curr_txn, sizeof(*curr_txn) );
      ulong txn_bucket = fd_txncache_bucket( tc, curr_txn->txnhash );
      tc->scratch_txnpage->txns[ txn_idx ]->blockcache_next = tc->scratch_heads[ txn_bucket ];
      ulong txn_gidx = FD_TXNCACHE_TXNS_PER_PAGE*scratch_txnpage_idx+txn_idx;
      FD_TEST( txn_gidx<UINT_MAX );
      tc->scratch_heads[ txn_bucket ] = (uint)txn_gidx;
    }
    if( FD_UNLIKELY( curr_txnpage_idx!=scratch_txnpage_idx ) ) release_page( tc, curr_txnpage_idx );
  }
  if( FD_LIKELY( scratch_txnpage_idx!=ULONG_MAX ) ) {
    atomic_store_explicit( &tc->scratch_txnpage->used, scratch_used, memory_order_relaxed );
    memcpy( page_io( tc, scratch_txnpage_idx, 1 ), tc->scratch_txnpage, sizeof(fd_txncache_txnpage_t) );
    atomic_store_explicit( &tc->page_meta[ scratch_txnpage_idx ].dirty, 1U, memory_order_relaxed );
  }
  if( FD_LIKELY( scratch_pages_cnt ) ) {
    memcpy( blockcache->heads, tc->scratch_heads, tc->bucket_cnt*sizeof(blockcache->heads[0]) );
    blockcache->shmem->heads_inited = 1;
  } else {
    blockcache->shmem->heads_inited = 0;
  }
  atomic_store_explicit( &blockcache->shmem->pages_cnt, scratch_pages_cnt, memory_order_release );
  atomic_store_explicit( &blockcache->shmem->page_head, scratch_page_head, memory_order_release );
}

static void
purge_stale_on_fork( fd_txncache_t * tc,
                     blockcache_t *  fork ) {
  purge_stale_on_blockcache( tc, fork );
  for( fd_txncache_fork_id_t s = fork->shmem->child_id; s.val!=USHORT_MAX; s = tc->blockcache_pool[ s.val ].shmem->sibling_id ) {
    purge_stale_on_fork( tc, &tc->blockcache_pool[ s.val ] );
  }
}

static void
purge_stale( fd_txncache_t * tc ) {
  atomic_store_explicit( &tc->shmem->compacting, 1U, memory_order_seq_cst );
  qsbr_sync( tc );

  fd_txncache_blockcache_shmem_t * root_shmem = root_slist_ele_peek_head( tc->shmem->root_ll, tc->blockcache_shmem_pool );
  FD_TEST( root_shmem );
  ulong free_before = tc->shmem->txnpages_free_cnt;
  purge_stale_on_fork( tc, &tc->blockcache_pool[ blockcache_pool_idx( tc->blockcache_shmem_pool, root_shmem ) ] );
  FD_LOG_WARNING(( "purge_stale: txnpages_free %lu -> %lu", free_before, tc->shmem->txnpages_free_cnt ));

  atomic_store_explicit( &tc->shmem->compacting, 0U, memory_order_release );
}

void
fd_txncache_insert( fd_txncache_t *       tc,
                    fd_txncache_fork_id_t fork_id,
                    uchar const *         blockhash,
                    uchar const *         txnhash ) {
  long t0 = fd_tickcount();
  blockcache_t const * fork = &tc->blockcache_pool[ fork_id.val ];
  int fork_frozen = atomic_load_explicit( &fork->shmem->frozen, memory_order_relaxed );
  FD_TEST( fork_frozen>=0 && fork_frozen<=1 );

  ulong fetched_idx = ULONG_MAX;
  int   miss = 0, write = 0;

  for(;;) {
    qsbr_enter( tc );
    ulong txnhash_offset;
    blockcache_t * blockcache = blockhash_on_fork( tc, fork, blockhash, &txnhash_offset, NULL );
    FD_TEST( blockcache );

    uint  head           = atomic_load_explicit( &blockcache->shmem->page_head, memory_order_acquire );
    ulong need_fetch_idx = ULONG_MAX;
    ulong seq            = 0UL;
    if( FD_LIKELY( head!=UINT_MAX ) ) {
      fd_txncache_txnpage_t * txnpage = page_io( tc, head, 0 );
      if( FD_LIKELY( txnpage ) ) {
        if( FD_LIKELY( fd_txncache_insert_txn( tc, blockcache, txnhash_offset, txnpage, head, fork_id, txnhash ) ) ) {
          qsbr_exit( tc );
          break;
        }
      } else {
        miss           = 1;
        need_fetch_idx = head;
        seq            = atomic_load_explicit( &tc->shmem->release_seq, memory_order_acquire );
      }
    }
    qsbr_exit( tc );

    if( FD_UNLIKELY( need_fetch_idx!=ULONG_MAX ) ) {
      if( FD_LIKELY( need_fetch_idx!=fetched_idx ) ) {
        page_fetch( tc, need_fetch_idx, seq );
        fetched_idx = need_fetch_idx;
        continue;
      }
      goto stalled;
    }

    /* Slow path: allocate a new logical page (+ free frame if available). */
    lock_struct_read( tc );
    blockcache = blockhash_on_fork( tc, fork, blockhash, NULL, NULL );
    FD_TEST( blockcache );
    fd_rwlock_write( tc->shmem->frame_lock );
    ulong new_idx = ULONG_MAX;
    int   rc      = alloc_page_locked( tc, blockcache, head, 0, NULL, &seq, &new_idx );
    fd_rwlock_unwrite( tc->shmem->frame_lock );
    fd_rwlock_unread ( tc->shmem->struct_lock );

    if( FD_UNLIKELY( rc==ALLOC_FULL ) ) goto stalled;
    if( FD_UNLIKELY( rc==ALLOC_FETCH ) ) {
      miss = 1;
      page_fetch( tc, new_idx, seq );
      fetched_idx = new_idx;
    }
    continue;

  stalled:
    lock_struct_write( tc );
    fd_rwlock_write( tc->shmem->frame_lock );
    blockcache = blockhash_on_fork( tc, fork, blockhash, NULL, NULL );
    FD_TEST( blockcache );
    for(;;) {
      fd_txncache_txnpage_t * txnpage = NULL;
      ulong                   txnpage_idx;
      if( FD_UNLIKELY( alloc_page_locked( tc, blockcache, UINT_MAX, 1, &txnpage, NULL, &txnpage_idx )==ALLOC_FULL ) ) {
        purge_stale( tc );
        if( FD_UNLIKELY( alloc_page_locked( tc, blockcache, UINT_MAX, 1, &txnpage, NULL, &txnpage_idx )==ALLOC_FULL ) )
          FD_LOG_ERR(( "txncache full after purging stale entries: blockcache holds %lu of %lu txnpages, pool has %lu of %lu free (active_slots_max=%lu txn_per_slot_max=%lu)",
                       atomic_load_explicit( &blockcache->shmem->pages_cnt, memory_order_relaxed ), tc->txnpages_per_blockhash_max,
                       tc->shmem->txnpages_free_cnt, tc->txnpages_max,
                       tc->active_slots_max, tc->shmem->txn_per_slot_max ));
      }
      if( FD_LIKELY( fd_txncache_insert_txn( tc, blockcache, blockcache->shmem->txnhash_offset, txnpage, txnpage_idx, fork_id, txnhash ) ) ) break;
    }
    fd_rwlock_unwrite( tc->shmem->frame_lock );
    fd_rwlock_unwrite( tc->shmem->struct_lock );
    write = 1;
    break;
  }

  tc->metrics->insert_miss_cnt += (ulong)miss;
  tc->metrics->stalled_cnt     += (ulong)write;
  fd_histf_sample( tc->metrics->insert_ticks, (ulong)(fd_tickcount()-t0) );
}

/* Walks a single bucket chain looking for txnhash on fork's ancestry.
   If locked==0 (inside QSBR), sets *miss_page_out on a non-resident
   page and returns 0. */

static inline int
query_bucket( fd_txncache_t *       tc,
              blockcache_t const *  fork,
              fd_txncache_fork_id_t fork_id,
              blockcache_t const *  blockcache,
              ulong                 txnhash_offset,
              uchar const *         txnhash,
              int                   locked,
              ulong *               miss_page_out ) {
  *miss_page_out = ULONG_MAX;
  ulong head_hash = fd_txncache_bucket( tc, txnhash+txnhash_offset );
  for( uint head=atomic_load_explicit( &blockcache->heads[ head_hash ], memory_order_acquire ); head!=UINT_MAX; ) {
    fd_txncache_txnpage_t const * page = page_io( tc, head/FD_TXNCACHE_TXNS_PER_PAGE, locked );
    if( FD_UNLIKELY( !page ) ) { *miss_page_out = head/FD_TXNCACHE_TXNS_PER_PAGE; return 0; }
    fd_txncache_single_txn_t const * txn = page->txns[ head%FD_TXNCACHE_TXNS_PER_PAGE ];
    head = txn->blockcache_next;

    blockcache_t const * txn_fork = &tc->blockcache_pool[ txn->fork_id.val ];
    int descends = (txn->fork_id.val==fork_id.val || descends_test_atomic( fork->descends, txn->fork_id.val ))
                && atomic_load_explicit( &txn_fork->shmem->frozen, memory_order_acquire )>=0
                && atomic_load_explicit( &txn_fork->shmem->generation, memory_order_relaxed )==txn->generation;
    if( FD_LIKELY( descends && !memcmp( txnhash+txnhash_offset, txn->txnhash, 20UL ) ) ) return 1;
  }
  return 0;
}

int
fd_txncache_query( fd_txncache_t *       tc,
                   fd_txncache_fork_id_t fork_id,
                   uchar const *         blockhash,
                   uchar const *         txnhash ) {
  long t0 = fd_tickcount();
  blockcache_t const * fork = &tc->blockcache_pool[ fork_id.val ];
  FD_TEST( atomic_load_explicit( &fork->shmem->frozen, memory_order_relaxed )>=0 );

  int   found = 0, write = 0, miss = 0;
  ulong fetch_cnt = 0UL;

  for(;;) {
    qsbr_enter( tc );
    ulong txnhash_offset;
    int   frozen;
    blockcache_t const * blockcache = blockhash_on_fork( tc, fork, blockhash, &txnhash_offset, &frozen );
    FD_TEST( blockcache && frozen==2 );

    if( FD_UNLIKELY( !atomic_load_explicit( &blockcache->shmem->pages_cnt, memory_order_acquire ) ) ) {
      qsbr_exit( tc );
      break;
    }

    ulong miss_page;
    found = query_bucket( tc, fork, fork_id, blockcache, txnhash_offset, txnhash, 0, &miss_page );
    if( FD_LIKELY( miss_page==ULONG_MAX ) ) { qsbr_exit( tc ); break; }

    miss = 1;
    ulong seq       = atomic_load_explicit( &tc->shmem->release_seq, memory_order_acquire );
    ulong pages_cnt = atomic_load_explicit( &blockcache->shmem->pages_cnt, memory_order_acquire );
    int   fetch     = fetch_cnt<fd_ulong_min( pages_cnt, tc->frames_max );
    qsbr_exit( tc );

    if( FD_LIKELY( fetch ) ) {
      page_fetch( tc, miss_page, seq );
      fetch_cnt++;
      continue;
    }

    lock_struct_read( tc );
    fd_rwlock_write( tc->shmem->frame_lock );
    write = 1;
    blockcache = blockhash_on_fork( tc, fork, blockhash, &txnhash_offset, &frozen );
    FD_TEST( blockcache && frozen==2 );
    if( FD_LIKELY( atomic_load_explicit( &blockcache->shmem->pages_cnt, memory_order_acquire ) ) ) {
      found = query_bucket( tc, fork, fork_id, blockcache, txnhash_offset, txnhash, 1, &miss_page );
    }
    fd_rwlock_unwrite( tc->shmem->frame_lock );
    fd_rwlock_unread ( tc->shmem->struct_lock );
    break;
  }

  tc->metrics->query_miss_cnt += (ulong)miss;
  tc->metrics->stalled_cnt    += (ulong)write;
  fd_histf_sample( tc->metrics->query_ticks, (ulong)(fd_tickcount()-t0) );
  return found;
}

ulong
fd_txncache_snapshot_roots( fd_txncache_t *      tc,
                            fd_txncache_root_t * out ) {
  for(;;) {
    ulong s0 = atomic_load_explicit( &tc->shmem->struct_seq, memory_order_acquire );
    if( FD_UNLIKELY( s0 & 1UL ) ) { FD_SPIN_PAUSE(); continue; }

    ulong cnt   = 0UL;
    int   retry = 0;
    ulong idx   = __atomic_load_n( &tc->shmem->root_ll->head, __ATOMIC_RELAXED );
    for( ulong steps=0UL; !root_slist_private_idx_is_null( idx ); steps++ ) {
      if( FD_UNLIKELY( steps>=FD_TXNCACHE_MAX_ROOTS || idx>=tc->active_slots_max || cnt>=FD_TXNCACHE_MAX_ROOTS ) ) { retry = 1; break; }
      fd_txncache_blockcache_shmem_t const * bc = &tc->blockcache_shmem_pool[ idx ];
      fd_txncache_root_t * root = &out[ cnt++ ];
      root->blockcache_idx = idx;
      root->txnhash_offset = __atomic_load_n( &bc->txnhash_offset, __ATOMIC_RELAXED );
      root->generation     = atomic_load_explicit( &bc->generation, memory_order_relaxed );
      for( ulong k=0UL; k<4UL; k++ ) FD_STORE( ulong, root->blockhash+k*8UL, __atomic_load_n( &bc->blockhash.ul[ k ], __ATOMIC_RELAXED ) );
      idx = __atomic_load_n( &bc->slist.next, __ATOMIC_RELAXED );
    }

    atomic_thread_fence( memory_order_acquire );
    if( FD_LIKELY( atomic_load_explicit( &tc->shmem->struct_seq, memory_order_relaxed )==s0 ) ) {
      FD_TEST( !retry );
      return cnt;
    }
    FD_SPIN_PAUSE();
  }
}

static inline fd_txncache_txnpage_t const *
iter_page_lookup( fd_txncache_blockcache_iter_t const * iter,
                  uint                                  page_idx ) {
  for( ulong i=0UL; i<iter->page_cache_cnt; i++ ) {
    if( FD_LIKELY( iter->page_cache[ i ].page==page_idx ) ) return &iter->tc->txnpages[ iter->page_cache[ i ].frame ];
  }
  return NULL;
}

static inline fd_txncache_single_txn_t const *
iter_txn_at( fd_txncache_blockcache_iter_t const * iter,
             uint                                  gidx ) {
  if( FD_UNLIKELY( gidx==UINT_MAX ) ) return NULL;
  uint page_idx = (uint)(gidx/FD_TXNCACHE_TXNS_PER_PAGE);
  fd_txncache_txnpage_t const * page = iter->write_lock ? page_io( iter->tc, page_idx, 1 )
                                                        : iter_page_lookup( iter, page_idx );
  FD_TEST( page );
  return page->txns[ gidx%FD_TXNCACHE_TXNS_PER_PAGE ];
}

static void
blockcache_iter_close( fd_txncache_blockcache_iter_t * iter ) {
  if( iter->write_lock ) {
    fd_rwlock_unwrite( iter->tc->shmem->frame_lock );
    fd_rwlock_unread ( iter->tc->shmem->struct_lock );
    iter->write_lock = 0;
  } else if( iter->in_qsbr ) {
    qsbr_exit( iter->tc );
    iter->in_qsbr = 0;
  }
}

static void
blockcache_iter_advance( fd_txncache_blockcache_iter_t * iter ) {
  fd_txncache_t *      tc         = iter->tc;
  blockcache_t const * bc         = &tc->blockcache_pool[ iter->blockcache_idx ];
  ulong                bucket_cnt = tc->bucket_cnt;

  while( iter->bucket<bucket_cnt ) {
    /* Skip empty buckets lock-free under QSBR (yielding every 512). */
    qsbr_enter( tc );
    for( ulong scanned=0UL; iter->bucket<bucket_cnt; ) {
      if( FD_UNLIKELY( !atomic_load_explicit( &bc->shmem->pages_cnt, memory_order_acquire ) ) ) {
        qsbr_exit( tc );
        iter->txn = NULL;
        return;
      }
      if( FD_UNLIKELY( atomic_load_explicit( &bc->heads[ iter->bucket ], memory_order_acquire )!=UINT_MAX ) ) break;
      iter->bucket++;
      if( FD_UNLIKELY( ++scanned==512UL ) ) { qsbr_exit( tc ); scanned = 0UL; qsbr_enter( tc ); }
    }
    qsbr_exit( tc );
    if( iter->bucket>=bucket_cnt ) break;

    fd_racesan_hook( "txncache:bucket_started" );

    for( ulong fetch_cnt=0UL;; fetch_cnt++ ) {
      qsbr_enter( tc );
      if( FD_UNLIKELY( !atomic_load_explicit( &bc->shmem->pages_cnt, memory_order_acquire ) ) ) {
        qsbr_exit( tc );
        iter->txn = NULL;
        return;
      }
      uint head = atomic_load_explicit( &bc->heads[ iter->bucket ], memory_order_acquire );
      if( FD_UNLIKELY( head==UINT_MAX ) ) { qsbr_exit( tc ); break; }

      iter->page_cache_cnt = 0UL;
      ulong miss = ULONG_MAX;
      int   overflow = 0;
      for( uint idx=head; idx!=UINT_MAX; ) {
        uint page_idx = (uint)(idx/FD_TXNCACHE_TXNS_PER_PAGE);
        fd_txncache_txnpage_t const * page = iter_page_lookup( iter, page_idx );
        if( !page ) {
          if( FD_UNLIKELY( iter->page_cache_cnt>=FD_TXNCACHE_ITER_PAGE_CACHE_MAX ) ) { overflow = 1; break; }
          page = page_io( tc, page_idx, 0 );
          if( FD_UNLIKELY( !page ) ) { miss = page_idx; break; }
          ulong c = iter->page_cache_cnt++;
          iter->page_cache[ c ].page  = page_idx;
          iter->page_cache[ c ].frame = (uint)(page - tc->txnpages);
        }
        idx = page->txns[ idx%FD_TXNCACHE_TXNS_PER_PAGE ]->blockcache_next;
      }

      if( FD_LIKELY( miss==ULONG_MAX && !overflow ) ) {
        iter->in_qsbr    = 1;
        iter->write_lock = 0;
        iter->txn        = iter_txn_at( iter, head );
        return;
      }

      ulong seq       = atomic_load_explicit( &tc->shmem->release_seq, memory_order_acquire );
      ulong pages_cnt = atomic_load_explicit( &bc->shmem->pages_cnt, memory_order_acquire );
      int   fetch     = !overflow && (fetch_cnt<fd_ulong_min( pages_cnt, tc->frames_max ));
      qsbr_exit( tc );

      if( !overflow && !fetch_cnt ) { fd_racesan_hook( "txncache:bucket_iter_miss" ); }
      if( FD_LIKELY( fetch ) ) { page_fetch( tc, miss, seq ); continue; }

      lock_struct_read( tc );
      fd_rwlock_write( tc->shmem->frame_lock );
      if( FD_UNLIKELY( !atomic_load_explicit( &bc->shmem->pages_cnt, memory_order_acquire ) ) ) {
        fd_rwlock_unwrite( tc->shmem->frame_lock );
        fd_rwlock_unread ( tc->shmem->struct_lock );
        iter->txn = NULL;
        return;
      }
      head = atomic_load_explicit( &bc->heads[ iter->bucket ], memory_order_acquire );
      if( FD_UNLIKELY( head==UINT_MAX ) ) {
        fd_rwlock_unwrite( tc->shmem->frame_lock );
        fd_rwlock_unread ( tc->shmem->struct_lock );
        break;
      }
      iter->write_lock = 1;
      iter->in_qsbr    = 0;
      iter->txn        = iter_txn_at( iter, head );
      return;
    }
    iter->bucket++;
  }
  iter->txn = NULL;
}

fd_txncache_blockcache_iter_t *
fd_txncache_blockcache_iter_init( fd_txncache_blockcache_iter_t * iter,
                                  fd_txncache_t *                 tc,
                                  ulong                           blockcache_idx ) {
  *iter = (fd_txncache_blockcache_iter_t){ .tc = tc, .blockcache_idx = blockcache_idx };
  blockcache_iter_advance( iter );
  return iter;
}

void
fd_txncache_blockcache_iter_next( fd_txncache_blockcache_iter_t * iter ) {
  uint next = iter->txn->blockcache_next;
  if( FD_LIKELY( next!=UINT_MAX ) ) { iter->txn = iter_txn_at( iter, next ); return; }
  blockcache_iter_close( iter );
  iter->txn = NULL;
  iter->bucket++;
  blockcache_iter_advance( iter );
}

void
fd_txncache_blockcache_iter_fini( fd_txncache_blockcache_iter_t * iter ) {
  blockcache_iter_close( iter );
  iter->txn = NULL;
}
