#define _GNU_SOURCE
#include "fd_accdb.h"
#include "fd_accdb_shmem.h"
#include "fd_accdb_private.h"
#include "../../util/fd_hash32.h"

#if FD_TMPL_USE_HANDHOLDING
#include "../../ballet/txn/fd_txn.h"
#include "../../ballet/base58/fd_base58.h"
#endif
#include "../../util/racesan/fd_racesan_target.h"
#if FD_HAS_AVX512
#include "../../util/simd/fd_avx512.h"
#endif

#include "../../disco/events/generated/fd_event_gen.h"
#include "../../disco/sleep/fd_sleep.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../runtime/fd_runtime_const.h" /* FD_RUNTIME_ACC_SZ_MAX */

FD_STATIC_ASSERT( sizeof(fd_accdb_cache_line_t)==FD_ACCDB_CACHE_META_SZ, cache_meta_sz );

#define FD_ACCDB_BOUNCE_SZ (16UL<<20)
FD_STATIC_ASSERT( FD_ACCDB_BOUNCE_SZ>=FD_RUNTIME_ACC_SZ_MAX+sizeof(fd_accdb_disk_meta_t), bounce_fits_any_record );

/* Record writes use O_DIRECT (taking the inode lock shared and avoiding
   page-cache pollution from evicted accounts), streamed through wbuf in
   4 KiB blocks with any unaligned tail padded by a zero-key dead record
   matching snapin. */

#define FD_ACCDB_DIRECT_ALIGN    (4096UL)
#define FD_ACCDB_WBUF_SZ         (1UL<<20)
#define FD_ACCDB_COMPACT_WBUF_SZ (4UL<<20)
FD_STATIC_ASSERT( !( FD_ACCDB_WBUF_SZ         % FD_ACCDB_DIRECT_ALIGN ), wbuf_aligned         );
FD_STATIC_ASSERT( !( FD_ACCDB_COMPACT_WBUF_SZ % FD_ACCDB_DIRECT_ALIGN ), compact_wbuf_aligned );

/* Minimum ticks (tens of microseconds) between a join's wakeups of the
   accdb tile (cache_free_ring), and the default between its
   background_preevict watermark scans. */
#define FD_ACCDB_BG_RATE_TICKS (100000L)

/* SPIN_UNTIL( cond, hook ) spins until cond holds, and logs a
   rate-limited warning past SPIN_WARN_TICKS (~1s) so a hung wait shows
   up instead of a silent hang.  The clock is read once per 1024
   pauses. */

#define SPIN_WARN_TICKS (3000000000L)

#define SPIN_UNTIL( cond, hook ) do {                                                   \
    if( FD_LIKELY( (cond) ) ) break;                                                    \
    long _warn = fd_tickcount()+SPIN_WARN_TICKS;                                        \
    for( ulong _k=1UL; !(cond); _k++ ) {                                                \
      fd_racesan_hook( hook );                                                          \
      FD_SPIN_PAUSE();                                                                  \
      if( FD_UNLIKELY( !( _k&1023UL ) && fd_tickcount()>_warn ) ) {                     \
        FD_LOG_WARNING(( "accdb: slow wait (%s), still waiting", hook ));               \
        _warn = fd_tickcount()+SPIN_WARN_TICKS;                                         \
      }                                                                                 \
    }                                                                                   \
  } while(0)

#if FD_HAS_RACESAN
/* Test-only telemetry: background_compact publishes the pubkey + dest
   offset of the record it is about to relocation-CAS at the
   accdb_compact:pre_offset_cas hook, so test_accdb_racesan can PROVE the
   parked relocation is the account it set up (avoiding a vacuous test).
   Zero-cost / absent in production (racesan off). */
uchar fd_accdb_dbg_reloc_pubkey[ 32UL ];
ulong fd_accdb_dbg_reloc_dest;
ulong fd_accdb_dbg_reloc_cnt;
ulong fd_accdb_dbg_compact_scanned; /* bytes compaction stepped over */
#endif

#include <stddef.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/uio.h>

struct fd_accdb_fork {
  fd_accdb_fork_shmem_t * shmem;
  descends_set_t * descends;
};

typedef struct fd_accdb_fork fd_accdb_fork_t;

#define STASH_MAX  (FD_ACCDB_HAZARD_MAX)  /* every line a bracket can free (staging, commit spares) */
/* RECLAIM_FG is the size of a join's own CLOCK batch: one line for now,
   the rest stashed, sharing one scan and one writeback. */
#define RECLAIM_FG (16UL)

/* RECLAIM_LARGE_SZ: classes with slots this large take one line per
   batch instead (foreground and pre-eviction), so no batch writes back
   more than one large line, and a new holder of a claimed line waits
   for at most that one write. */
#define RECLAIM_LARGE_SZ (128UL<<10)

#define FD_ACCDB_ACQUIRE_STATE_IDLE (0)
#define FD_ACCDB_ACQUIRE_STATE_OPEN (1)

struct __attribute__((aligned(FD_ACCDB_ALIGN))) fd_accdb_private {
  int fd;

  int acquire_state;

  fd_accdb_shmem_t * shmem;

  /* Doorbell for the parked accdb tile, NULL when nobody parks */
  fd_sleep_t * sleep;
  ulong        sleep_tile_id;

  fd_accdb_fork_t * fork_pool;
  fork_pool_t fork_shmem_pool[1];

  fd_accdb_accmeta_t * acc_pool;
  acc_pool_t acc_pool_join[1];
  uint * acc_map;

  /* Location table (fd_accdb_loc.h), disabled (bkt_cnt 0) unless the
     index is a cache. */
  fd_accdb_loc_t loc[1];

  /* Index cache eviction (the accdb tile): sweep position over
     acc_pool, and whether a pass is under way (high to low water). */
  ulong evict_hand;
  int   evicting;

  uchar * cache [ FD_ACCDB_CACHE_CLASS_CNT ];

  fd_accdb_partition_t * partition_pool;
  compaction_dlist_t * compaction_dlist[ FD_ACCDB_COMPACTION_LAYER_CNT ];
  deferred_free_dlist_t * deferred_free_dlist;

  chunk_pool_t chunk_pool[1];

  /* Pointer into shmem->joiner_epochs[ my_slot ].val for writer
     joiners, or into a private per-tile fseq for read-only joiners.
     Set to the current global epoch on entry to an epoch-protected
     operation, and ULONG_MAX on exit.  Used to determine when
     deferred frees are safe. */
  ulong * my_epoch_slot;

  /* Read-only pointers to external epoch slots (e.g. fseqs owned by
     RO consumer tiles like the rpc tile).  Scanned in addition to
     shmem->joiner_epochs[] by compaction's deferred-free
     reclamation.  Borrowed; the caller of fd_accdb_new owns the
     storage. */
  ulong const * const * external_epoch_slots;
  ulong                 external_epoch_cnt;

  fd_accdb_metrics_t metrics[1];

  ulong prealloc_failed_at;

  /* O_DIRECT write fd and 4 KiB-aligned staging buffer (NULL for RO). */
  int     write_fd;
  uchar * wbuf;
  ulong   wbuf_sz;

  /* Compaction bounce buffer. */
  uchar * bounce;
  ulong   carry_off;
  ulong   carry_sz;
  ulong   carry_layer;

  /* This join's index into the per-join shmem arrays (joiner_epochs,
     cache_ring, cache_hazard, join_cred), and the last time it woke the
     accdb tile (cache_free_ring). */
  ulong join_idx;
  long  free_ring_ticks;

  /* Free line hints (fd_accdb.c "Free lines"): this join's rings, and
     a stash of the lines it freed itself, newest last. */
  fd_accdb_ring_t * ring     [ FD_ACCDB_CACHE_CLASS_CNT ];
  uint              stash    [ FD_ACCDB_CACHE_CLASS_CNT ][ STASH_MAX ];
  ulong             stash_cnt[ FD_ACCDB_CACHE_CLASS_CNT ];

  /* Entries in this join's hazard list (the bracket so far). */
  ulong hazard_cnt;

  /* Last background_preevict pass (rate-limited to preevict_interval:
     it reads every join's rings), and whether it left a class short,
     so throttled calls keep reporting busy and the tile does not park
     mid-refill. */
  long  preevict_ticks;
  long  preevict_interval;
  int   preevict_pending;

  /* Reservation state (res_*).  res_limit[c] is ULONG_MAX if class c
     is untracked, so the hot path never loads the shared counter just
     to learn that.  cred points at this join's shmem->join_cred line.
     res_held is what the open bracket took. */
  ulong   res_limit[ FD_ACCDB_CACHE_CLASS_CNT ];
  ulong   cred_max [ FD_ACCDB_CACHE_CLASS_CNT ];   /* idle credits kept per class */
  ulong * cred;
  ulong   res_held [ FD_ACCDB_CACHE_CLASS_CNT ];

  /* Track account addresses changed since a full snap.
     Used to determine which accounts should be packed into an incremental
     snapshot (including tombstones for accounts no longer present in
     accdb, but present in the full snapshot). */
  struct {
    uint *             chains;
    fd_accdb_delta_t * pool;
    struct {
      uchar const * pubkey;
      uint          chain;
    } scratch[ FD_ACCDB_MAX_ACQUIRE_CNT ];
  } delta;

  /* Batch metric updates to avoid shared atomics per write. */
  struct {
    ulong bytes;                /* bytes reserved on partition_idx */
    ulong num_ops;              /* reservations behind those bytes */
    ulong partition_idx;        /* set while num_ops>0 */
    ulong disk_used_added;
    ulong disk_used_removed;
    ulong accounts_total_added;
  } write_stats __attribute__((aligned(64)));
};

static inline fd_accdb_cache_line_t *
cache_line( fd_accdb_t * accdb,
            ulong        cls,
            ulong        idx ) {
  return (fd_accdb_cache_line_t *)( accdb->cache[ cls ] + idx * fd_accdb_cache_slot_sz[ cls ] );
}

/* Bump the per-partition read counters for the partition that contains
   file_offset.  Called at preadv2 sites.  Writes are counted at
   allocate time (see fd_accdb_partition_write_bump) so that they reflect
   bytes committed to a partition rather than syscalls — the snapshot
   loader bypasses pwritev2 entirely, but every write still goes through
   reserve_next_write. */
static inline void
fd_accdb_partition_read_bump( fd_accdb_t * accdb,
                              ulong        file_offset,
                              ulong        bytes ) {
  if( FD_UNLIKELY( !bytes ) ) return;
  /* Readonly joiners have no partition_pool join (see
     fd_accdb_join_readonly) and do not contribute to per-partition
     read telemetry today; their disk reads still show up in the
     joiner-local fd_accdb_metrics_t bytes_read/read_ops. */
  if( FD_UNLIKELY( !accdb->partition_pool ) ) return;
  ulong partition_idx = file_offset / accdb->shmem->partition_sz;
  ulong partition_cnt = partition_pool_max( accdb->partition_pool );
  FD_CHECK_CRIT( partition_idx<partition_cnt, "read partition index out of range" );
  fd_accdb_partition_t * p = partition_pool_ele( accdb->partition_pool, partition_idx );
  FD_ATOMIC_FETCH_AND_ADD( &p->bytes_read, bytes );
  FD_ATOMIC_FETCH_AND_ADD( &p->read_ops,   1UL   );
}

/* Bump the per-partition write counters.  bytes is how much landed on
   this partition, over num_ops reservations. */
static inline void
fd_accdb_partition_write_bump( fd_accdb_t * accdb,
                               ulong        partition_idx,
                               ulong        bytes,
                               ulong        num_ops ) {
  if( FD_UNLIKELY( !bytes ) ) return;
  ulong partition_cnt = partition_pool_max( accdb->partition_pool );
  FD_CHECK_CRIT( partition_idx<partition_cnt, "write partition index out of range" );
  fd_accdb_partition_t * p = partition_pool_ele( accdb->partition_pool, partition_idx );
  FD_ATOMIC_FETCH_AND_ADD( &p->bytes_written, bytes   );
  FD_ATOMIC_FETCH_AND_ADD( &p->write_ops,     num_ops );
}

void
fd_accdb_flush_metrics( fd_accdb_t * accdb ) {
  ulong bytes                = accdb->write_stats.bytes;
  ulong num_ops              = accdb->write_stats.num_ops;
  ulong part_idx             = accdb->write_stats.partition_idx;
  ulong disk_used_added      = accdb->write_stats.disk_used_added;
  ulong disk_used_removed    = accdb->write_stats.disk_used_removed;
  ulong accounts_total_added = accdb->write_stats.accounts_total_added;

  memset( &accdb->write_stats, 0, sizeof(accdb->write_stats) );

  if( num_ops ) {
    FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->disk_current_bytes, bytes );
    fd_accdb_partition_write_bump( accdb, part_idx, bytes, num_ops );
  }

  if( disk_used_added      ) FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->disk_used_bytes, disk_used_added      );
  if( disk_used_removed    ) FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->disk_used_bytes, disk_used_removed    );
  if( accounts_total_added ) FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->accounts_total,  accounts_total_added );
}

FD_FN_CONST ulong
fd_accdb_align( void ) {
  return FD_ACCDB_ALIGN;
}

FD_FN_CONST ulong
fd_accdb_footprint( ulong max_live_slots,
                    int   mode ) {
  FD_TEST( mode==FD_ACCDB_JOIN_READONLY || mode==FD_ACCDB_JOIN_WRITER || mode==FD_ACCDB_JOIN_COMPACT );
  ulong l;
  l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, FD_ACCDB_ALIGN,           sizeof(fd_accdb_t)                     );
  l = FD_LAYOUT_APPEND( l, alignof(fd_accdb_fork_t), max_live_slots*sizeof(fd_accdb_fork_t) );
  if( mode==FD_ACCDB_JOIN_WRITER ) {
    l = FD_LAYOUT_APPEND( l, FD_ACCDB_ALIGN, FD_ACCDB_WBUF_SZ+FD_ACCDB_DIRECT_ALIGN /* aligned by hand: ljoin is only FD_ACCDB_ALIGN */ );
  } else if( mode==FD_ACCDB_JOIN_COMPACT ) {
    l = FD_LAYOUT_APPEND( l, FD_ACCDB_ALIGN, FD_ACCDB_COMPACT_WBUF_SZ+FD_ACCDB_DIRECT_ALIGN );
    l = FD_LAYOUT_APPEND( l, FD_ACCDB_ALIGN, FD_ACCDB_BOUNCE_SZ );
  }
  return FD_LAYOUT_FINI( l, FD_ACCDB_ALIGN );
}

void *
fd_accdb_new( void *              ljoin,
              fd_accdb_shmem_t *  shmem,
              int                 fd,
              int                 write_fd,
              ulong               external_epoch_cnt,
              ulong const **      external_epoch_slots,
              fd_sleep_t *        sleep,
              ulong               sleep_tile_id,
              int                 mode ) {
  if( FD_UNLIKELY( !ljoin ) ) {
    FD_LOG_WARNING(( "NULL ljoin" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)ljoin, fd_accdb_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned ljoin" ));
    return NULL;
  }

  if( FD_UNLIKELY( fd<0 || write_fd<0 ) ) {
    FD_LOG_WARNING(( "fd and write_fd must be valid file descriptors" ));
    return NULL;
  }

  if( FD_UNLIKELY( mode!=FD_ACCDB_JOIN_WRITER && mode!=FD_ACCDB_JOIN_COMPACT ) ) {
    FD_LOG_WARNING(( "invalid join mode %d", mode ));
    return NULL;
  }

  ulong max_live_slots = shmem->max_live_slots;
  ulong acc_max = shmem->acc_max;
  ulong chunk_max = shmem->chunk_max;
  ulong partition_cnt = shmem->partition_cnt;
  ulong chain_cnt = shmem->chain_cnt;

  FD_SCRATCH_ALLOC_INIT( l, shmem );
                             FD_SCRATCH_ALLOC_APPEND( l, FD_ACCDB_SHMEM_ALIGN,           sizeof(fd_accdb_shmem_t)                                );
  void * _fork_pool_ele    = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_accdb_fork_shmem_t), max_live_slots*sizeof(fd_accdb_fork_shmem_t)            );
  void * _descends_sets    = FD_SCRATCH_ALLOC_APPEND( l, descends_set_align(),           max_live_slots*descends_set_footprint( max_live_slots ) );
  void * _acc_map          = FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                  chain_cnt*sizeof(uint)                                  );
  void * _acc_pool_ele     = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_accdb_accmeta_t),    acc_max*sizeof(fd_accdb_accmeta_t)                      );
                             FD_SCRATCH_ALLOC_APPEND( l, FD_ACCDB_LOC_ALIGN,             fd_accdb_loc_footprint( shmem->loc_bkt_cnt )            );
  void * _chunk_pool_ele   = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_accdb_chunk_t),      chunk_max*sizeof(fd_accdb_chunk_t)                      );
  void * _partition_pool   = FD_SCRATCH_ALLOC_APPEND( l, partition_pool_align(),         partition_pool_footprint( partition_cnt )               );
  void * _compaction_dlists[ FD_ACCDB_COMPACTION_LAYER_CNT ];
  for( ulong k=0UL; k<FD_ACCDB_COMPACTION_LAYER_CNT; k++ ) {
    _compaction_dlists[ k ] = FD_SCRATCH_ALLOC_APPEND( l, compaction_dlist_align(), compaction_dlist_footprint()                                 );
  }
  void * _deferred_free_dlist = FD_SCRATCH_ALLOC_APPEND( l, deferred_free_dlist_align(), deferred_free_dlist_footprint()                         );

  int   compaction = ( mode==FD_ACCDB_JOIN_COMPACT );
  ulong wbuf_sz    = compaction ? FD_ACCDB_COMPACT_WBUF_SZ : FD_ACCDB_WBUF_SZ;
  FD_SCRATCH_ALLOC_INIT( l2, ljoin );
  fd_accdb_t * accdb      = FD_SCRATCH_ALLOC_APPEND( l2, fd_accdb_align(),           sizeof(fd_accdb_t)                     );
  void * _local_fork_pool = FD_SCRATCH_ALLOC_APPEND( l2, alignof(fd_accdb_fork_t),   max_live_slots*sizeof(fd_accdb_fork_t) );
  uchar * _wbuf_raw       = FD_SCRATCH_ALLOC_APPEND( l2, FD_ACCDB_ALIGN,             wbuf_sz+FD_ACCDB_DIRECT_ALIGN );
  uchar * _wbuf           = (uchar *)fd_ulong_align_up( (ulong)_wbuf_raw, FD_ACCDB_DIRECT_ALIGN );
  uchar * _bounce         = compaction ? FD_SCRATCH_ALLOC_APPEND( l2, FD_ACCDB_ALIGN, FD_ACCDB_BOUNCE_SZ ) : NULL;

  accdb->fd       = fd;
  accdb->write_fd = write_fd;
  accdb->wbuf     = _wbuf;
  accdb->wbuf_sz  = wbuf_sz;
  accdb->acquire_state = FD_ACCDB_ACQUIRE_STATE_IDLE;
  accdb->sleep         = sleep;
  accdb->sleep_tile_id = sleep_tile_id;

  accdb->shmem = (fd_accdb_shmem_t *)shmem;
  FD_TEST( acc_pool_join( accdb->acc_pool_join, shmem->acc_pool, _acc_pool_ele, acc_max ) );
  accdb->acc_pool = accdb->acc_pool_join->ele;
  accdb->acc_map = _acc_map;
  fd_accdb_shmem_loc( shmem, accdb->loc );
  FD_TEST( chunk_pool_join( accdb->chunk_pool, shmem->chunk_pool, _chunk_pool_ele, chunk_max ) );
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) accdb->cache[ c ] = (uchar *)shmem + shmem->cache_region_off[ c ];
  accdb->partition_pool = partition_pool_join( _partition_pool );
  FD_TEST( accdb->partition_pool );
  for( ulong k=0UL; k<FD_ACCDB_COMPACTION_LAYER_CNT; k++ ) {
    accdb->compaction_dlist[ k ] = compaction_dlist_join( _compaction_dlists[ k ] );
    FD_TEST( accdb->compaction_dlist[ k ] );
  }
  accdb->deferred_free_dlist = deferred_free_dlist_join( _deferred_free_dlist );
  FD_TEST( accdb->deferred_free_dlist );

  FD_TEST( fork_pool_join( accdb->fork_shmem_pool, shmem->fork_pool, _fork_pool_ele, max_live_slots ) );
  accdb->fork_pool = _local_fork_pool;
  for( ulong i=0UL; i<max_live_slots; i++ ) {
    fd_accdb_fork_t * fork = &accdb->fork_pool[ i ];
    fork->shmem = fork_pool_ele( accdb->fork_shmem_pool, i );
    fork->descends = descends_set_join( (uchar *)_descends_sets + i*descends_set_footprint( max_live_slots ) );
    FD_TEST( fork->shmem );
    FD_TEST( fork->descends );
  }

  ulong epoch_idx = FD_ATOMIC_FETCH_AND_ADD( &shmem->joiner_cnt, 1UL );
  FD_TEST( epoch_idx<shmem->joiner_cnt_max );
  accdb->my_epoch_slot   = &shmem->joiner_epochs[ epoch_idx ].val;
  accdb->join_idx        = epoch_idx;
  accdb->free_ring_ticks = 0L;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    int tracked = FD_VOLATILE_CONST( shmem->cache_class_used[ c ].val )!=ULONG_MAX;
    accdb->res_limit[ c ] = tracked ? shmem->cache_class_max[ c ] : ULONG_MAX;
    accdb->cred_max [ c ] = tracked ? fd_ulong_min( 64UL, shmem->cache_class_max[ c ]/( 2UL*shmem->joiner_cnt_max ) ) : 0UL;
    accdb->res_held [ c ] = 0UL;
    accdb->ring     [ c ] = &shmem->cache_ring[ epoch_idx ][ c ];
    accdb->stash_cnt[ c ] = 0UL;
  }

  accdb->cred              = shmem->join_cred[ epoch_idx ].val;
  accdb->hazard_cnt        = 0UL;
  accdb->preevict_ticks    = 0L;
  accdb->preevict_interval = FD_ACCDB_BG_RATE_TICKS;
  accdb->preevict_pending  = 0;

  accdb->external_epoch_slots = external_epoch_slots;
  accdb->external_epoch_cnt   = external_epoch_cnt;

  accdb->evict_hand  = 0UL;
  accdb->evicting    = 0;

  accdb->bounce      = _bounce;
  accdb->carry_off   = 0UL;
  accdb->carry_sz    = 0UL;
  accdb->carry_layer = 0UL;

  accdb->delta.chains = (uint *)             ( (uchar *)shmem + shmem->delta.chain_off );
  accdb->delta.pool   = (fd_accdb_delta_t *) ( (uchar *)shmem + shmem->delta.ele_off   );

  accdb->prealloc_failed_at  = ULONG_MAX;

  memset( accdb->metrics,      0, sizeof(fd_accdb_metrics_t) );
  memset( &accdb->write_stats, 0, sizeof(accdb->write_stats) );
  fd_histf_new( accdb->metrics->disk_read_duration,  FD_MHIST_MIN( ACCDB, DISK_READ_DURATION_NANOS  ), FD_MHIST_MAX( ACCDB, DISK_READ_DURATION_NANOS  ) );
  fd_histf_new( accdb->metrics->disk_write_duration, FD_MHIST_MIN( ACCDB, DISK_WRITE_DURATION_NANOS ), FD_MHIST_MAX( ACCDB, DISK_WRITE_DURATION_NANOS ) );

  return accdb;
}

static void delta_reset( fd_accdb_t * accdb );

/* wait_idle waits until the accdb tile has applied every published
   root / purge request and released everything they retired.  The
   accdb tile then does not touch the fork, acc or chunk pools until the
   next request. */

static void
wait_idle( fd_accdb_t * accdb ) {
  while( fd_accdb_requests_pending( accdb ) ) {
    fd_racesan_hook( "accdb_wait_idle:spin" );
    FD_SPIN_PAUSE();
  }
  FD_COMPILER_MFENCE();
}

/* publish_req publishes a new request word, after the fork tree
   updates it describes. */

static void
publish_req( fd_accdb_t *   accdb,
             fd_accdb_req_t req ) {
  FD_COMPILER_MFENCE();
  FD_VOLATILE( accdb->shmem->req.u ) = req.u;
  FD_COMPILER_MFENCE();
  if( FD_UNLIKELY( accdb->sleep ) ) fd_sleep_ring( accdb->sleep, accdb->sleep_tile_id );
}

void
fd_accdb_reset( fd_accdb_t * accdb ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;

  /* Once idle, the accdb tile holds nothing that refers to the pools
     rebuilt below.  Compaction keeps a carried tail between steps, so
     it must not be running either.  Partitions are only queued for
     compaction once a snapshot load ends, and snapin resets only before
     loading a full snapshot. */
  wait_idle( accdb );

  if( FD_VOLATILE_CONST( accdb->shmem->loc_hint_active ) ) {
    FD_VOLATILE( accdb->shmem->loc_hint_active ) = 0;
    ulong n_bytes = accdb->shmem->acc_max*2UL*sizeof(uint);
    ulong slot_sz = fd_accdb_cache_slot_sz[ 0 ];
    ulong n_lines = fd_ulong_min( accdb->shmem->cache_class_max[ 0 ], (n_bytes+slot_sz-1UL)/slot_sz );
    for( ulong i=0UL; i<n_lines; i++ ) {
      memset( cache_line( accdb, 0UL, i ), 0, sizeof(fd_accdb_cache_line_t) );
    }
  }
  for( ulong k=0UL; k<FD_ACCDB_COMPACTION_LAYER_CNT; k++ ) {
    FD_CHECK_CRIT( compaction_dlist_is_empty( accdb->compaction_dlist[ k ], accdb->partition_pool ),
                   "accdb reset while compaction is queued" );
  }

  /* Reset pools through the joiner's existing pointers.  acc_pool and
     chunk_pool use POOL_LAZY=1 so reset is O(1).  fork_pool and
     partition_pool rebuild their free lists in O(max_live_slots) and
     O(partition_cnt), both small. */
  fd_spinlock_acquire( &shmem->grow_lock );
  acc_pool_reset( accdb->acc_pool_join );
  chunk_pool_reset( accdb->chunk_pool );
  fork_pool_reset( accdb->fork_shmem_pool );
  partition_pool_reset( accdb->partition_pool );

  delta_reset( accdb );

  /* Clear hash chains and the location table */
  fd_memset( accdb->acc_map, 0xFF, shmem->chain_cnt*sizeof(uint) );
  fd_memset( accdb->loc->bkt, 0, fd_accdb_loc_footprint( accdb->loc->bkt_cnt ) );
  shmem->loc_hint_active   = 0;
  shmem->acc_live          = 0UL;
  shmem->deferred_acc_cnt = 0UL;

  /* Empty dlists */
  for( ulong k=0UL; k<FD_ACCDB_COMPACTION_LAYER_CNT; k++ ) {
    compaction_dlist_remove_all( accdb->compaction_dlist[ k ], accdb->partition_pool );
  }
  deferred_free_dlist_remove_all( accdb->deferred_free_dlist, accdb->partition_pool );

  /* Null descends_sets. */
  for( ulong i=0UL; i<shmem->max_live_slots; i++ ) {
    descends_set_null( accdb->fork_pool[ i ].descends );
  }

  /* Reset shmem scalar fields. */
  /* generation keeps counting.  req and done name roots by generation,
     so reusing generations would make a new root look already applied. */
  shmem->root_fork_id   = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
  fd_spinlock_new( &shmem->partition_lock );
  shmem->partition_max  = 0UL;
  shmem->partition_fallocated = 0UL;
  fd_spinlock_release( &shmem->grow_lock );

  /* Write heads: sentinel values that force partition-switch on first
     write. */
  for( ulong k=0UL; k<FD_ACCDB_COMPACTION_LAYER_CNT; k++ ) {
    shmem->whead[ k ] = accdb_offset( shmem->partition_cnt, shmem->partition_sz );
    shmem->has_partition[ k ] = 0;
  }

  /* Cache state: every line FREE and empty */
  fd_accdb_shmem_cache_alloc_reset( shmem );

  /* Epoch system: reset epoch and all slot values to idle, but
     preserve joiner_cnt and each tile's my_epoch_slot pointer so that
     tiles which joined during init keep their original slot indices. */
  shmem->epoch = 1UL;
  for( ulong i=0UL; i<FD_ACCDB_MAX_JOINERS; i++ ) shmem->joiner_epochs[ i ].val = ULONG_MAX;

  /* Deferred acc stack. */
  shmem->deferred_acc_head    = UINT_MAX;
  shmem->deferred_acc_tail    = UINT_MAX;
  shmem->deferred_epoch       = 0UL;
  shmem->deferred_fork_head   = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
  shmem->deferred_fork_tail   = (fd_accdb_fork_id_t){ .val = USHORT_MAX };

  /* Shared metrics: zero gauges that reflect current state (now empty)
     but preserve counters and capacities. */
  shmem->shmetrics->accounts_total       = 0UL;
  shmem->shmetrics->loc_used             = 0UL;
  shmem->shmetrics->chunks_used          = 0UL;
  shmem->shmetrics->disk_allocated_bytes = 0UL;
  shmem->shmetrics->disk_current_bytes   = 0UL;
  shmem->shmetrics->disk_used_bytes      = 0UL;
  shmem->shmetrics->in_compaction        = 0;

  shmem->snapshot_loading = 0;

  FD_COMPILER_MFENCE();

  /* Reset local state */
  accdb->acquire_state       = FD_ACCDB_ACQUIRE_STATE_IDLE;
  memset( &accdb->write_stats, 0, sizeof(accdb->write_stats) );
}

void
fd_accdb_snapshot_load_begin( fd_accdb_t * accdb ) {
  FD_CHECK_CRIT( fd_accdb_snapshot_sync_state( &accdb->shmem->snapshot_sync )==FD_ACCDB_SNAPSHOT_SYNC_IDLE,
                 "snapshot load started while snapshot production active" );
  fd_accdb_shmem_t * shmem = accdb->shmem;
  if( fd_accdb_loc_enabled( accdb->loc ) &&
      FD_VOLATILE_CONST( shmem->cache_class_init[ 0 ].val )==0UL &&
      shmem->cache_class_max[ 0 ]*fd_accdb_cache_slot_sz[ 0 ]>=shmem->acc_max*2UL*sizeof(uint) ) {
    FD_VOLATILE( shmem->loc_hint_active ) = 1;
  }
  FD_VOLATILE( shmem->snapshot_loading ) = 1;
}

static inline void
change_partition( fd_accdb_t *           accdb,
                  accdb_offset_t const * offset_before,
                  accdb_offset_t *       out_offset,
                  int *                  has_partition,
                  uchar                  layer );

void
fd_accdb_snapshot_load_end( fd_accdb_t * accdb ) {
  fd_accdb_flush_metrics( accdb );

  /* Wait for any pending incremental root / purge request to finish so
     its fork chunks and replaced accounts are released and its freed
     partition bytes are visible to the compaction sweep below. */
  wait_idle( accdb );

  if( FD_VOLATILE_CONST( accdb->shmem->loc_hint_active ) ) {
    FD_VOLATILE( accdb->shmem->loc_hint_active ) = 0;
    ulong n_bytes = accdb->shmem->acc_max*2UL*sizeof(uint);
    ulong slot_sz = fd_accdb_cache_slot_sz[ 0 ];
    ulong n_lines = fd_ulong_min( accdb->shmem->cache_class_max[ 0 ], (n_bytes+slot_sz-1UL)/slot_sz );
    for( ulong i=0UL; i<n_lines; i++ ) {
      memset( cache_line( accdb, 0UL, i ), 0, sizeof(fd_accdb_cache_line_t) );
    }
  }

  /* Once the snapshot is done loading, the cold partition we were
     writing into is left open as the layer 2 head, and we switch the
     layer 0 head to a new hot partition. */
  ulong const cold = FD_ACCDB_COMPACTION_LAYER_CNT-1UL;
  if( FD_LIKELY( accdb->shmem->has_partition[ 0 ] ) ) {
    accdb_offset_t snap_head = accdb->shmem->whead[ 0 ];
    if( FD_LIKELY( !accdb->shmem->has_partition[ cold ] &&
                   fd_ulong_is_aligned( packed_partition_offset( &snap_head ), FD_ACCDB_DIRECT_ALIGN ) ) ) {
      int no_head = 0;
      change_partition( accdb, &snap_head, &accdb->shmem->whead[ 0 ], &no_head, 0 );
      fd_spinlock_acquire( &accdb->shmem->partition_lock );
      accdb->shmem->whead[ cold ]         = snap_head;
      accdb->shmem->has_partition[ cold ] = 1;
      fd_spinlock_release( &accdb->shmem->partition_lock );
    } else {
      change_partition( accdb, &accdb->shmem->whead[ 0 ], &accdb->shmem->whead[ 0 ], &accdb->shmem->has_partition[ 0 ], 0 );
    }
  }

  fd_spinlock_acquire( &accdb->shmem->partition_lock );
  if( FD_LIKELY( accdb->shmem->has_partition[ 0 ] ) ) {
    ulong new_idx = packed_partition_idx( &accdb->shmem->whead[ 0 ] );
    fd_accdb_partition_t * newp = partition_pool_ele( accdb->partition_pool, new_idx );
    FD_VOLATILE( newp->layer ) = 0;
  }

  FD_VOLATILE( accdb->shmem->snapshot_loading ) = 0;

  /* Sweep all partitions written during the load — any that crossed
     the fragmentation threshold while enqueue was suppressed are
     re-checked now and pushed onto the compaction queue. */
  ulong partition_max = accdb->shmem->partition_max;
  for( ulong p=0UL; p<partition_max; p++ ) {
    fd_accdb_shmem_try_enqueue_compaction( accdb->shmem, p );
  }

  fd_spinlock_release( &accdb->shmem->partition_lock );
}

static inline uint
delta_chain( fd_accdb_shmem_t const * accdb,
             uchar const              pubkey[ 32 ] ) {
  uint hash = (uint)fd_hash32( pubkey, accdb->delta.seed );
  return hash & accdb->delta.chain_mask;
}

static int
delta_insert( fd_accdb_t * accdb,
              uchar const  pubkey[ 32 ] ) {
  /* FIXME consider batch inserting */
  fd_accdb_shmem_t * shmem = accdb->shmem;
  if( FD_UNLIKELY( shmem->delta.head >= shmem->delta.ele_max ) ) return 0;

  uint *             chains = accdb->delta.chains;
  uint *             chain  = &chains[ delta_chain( shmem, pubkey ) ];
  fd_accdb_delta_t * pool   = accdb->delta.pool;

  uint head = *chain;
  for( uint cur=head; cur!=UINT_MAX; cur=pool[ cur ].next ) {
    if( FD_UNLIKELY( !memcmp( pool[ cur ].pubkey, pubkey, 32UL ) ) ) return 1;
  }

  ulong idx = shmem->delta.head++;
  fd_accdb_delta_t * delta = &pool[ idx ];
  delta->next = head;
  memcpy( delta->pubkey, pubkey, 32UL );
  *chain = (uint)idx;
  return 1;
}

int
fd_accdb_snapshot_recover_delta( fd_accdb_t *       accdb,
                                 fd_accdb_fork_id_t fork_id ) {
  if( FD_UNLIKELY( fork_id.val>=fork_pool_ele_max( accdb->fork_shmem_pool ) ) ) {
    FD_LOG_CRIT(( "fd_accdb_snapshot_recover_delta: invalid fork id %u (capacity %lu)",
                  (uint)fork_id.val, fork_pool_ele_max( accdb->fork_shmem_pool ) ));
  }

  uint chunk_idx = accdb->fork_pool[ fork_id.val ].shmem->chunk_head;
  while( chunk_idx!=UINT_MAX ) {
    fd_accdb_chunk_t const * chunk = chunk_pool_ele( accdb->chunk_pool, (ulong)chunk_idx );
    ulong        cnt;
    uint const * accs = fd_accdb_chunk_accs( chunk, &cnt );
    for( ulong i=0UL; i<cnt; i++ ) {
      fd_accdb_accmeta_t const * acc = &accdb->acc_pool[ accs[ i ] ];
      if( FD_UNLIKELY( !delta_insert( accdb, acc->key.pubkey ) ) ) return -1;
    }
    chunk_idx = chunk->next;
  }
  return 0;
}

void
fd_accdb_snapshot_save_whead( fd_accdb_t *                   accdb,
                              fd_accdb_snapshot_recovery_t * out ) {
  /* Flush metrics to update disk_current_bytes. */
  fd_accdb_flush_metrics( accdb );

  out->whead_val          = FD_VOLATILE_CONST( accdb->shmem->whead[ 0 ].val );
  out->has_partition      = FD_VOLATILE_CONST( accdb->shmem->has_partition[ 0 ] );
  out->partition_max      = FD_VOLATILE_CONST( accdb->shmem->partition_max );
  out->disk_current_bytes = FD_VOLATILE_CONST( accdb->shmem->shmetrics->disk_current_bytes );

  if( out->has_partition ) {
    accdb_offset_t whead = { .val = out->whead_val };
    ulong idx = packed_partition_idx( &whead );
    fd_accdb_partition_t * part = partition_pool_ele( accdb->partition_pool, idx );
    out->savepoint_bytes_freed = FD_VOLATILE_CONST( part->bytes_freed );
  } else {
    out->savepoint_bytes_freed = 0UL;
  }
}

void
fd_accdb_snapshot_revert_whead( fd_accdb_t *                         accdb,
                                fd_accdb_snapshot_recovery_t const * recover ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;

  /* Partitions are about to be released, so flush metrics first. */
  fd_accdb_flush_metrics( accdb );

  /* The incremental fork purge must be applied, and its accounts
     released, before its partitions are. */
  wait_idle( accdb );

  if( FD_VOLATILE_CONST( accdb->shmem->loc_hint_active ) ) {
    FD_VOLATILE( accdb->shmem->loc_hint_active ) = 0;
    ulong n_bytes = accdb->shmem->acc_max*2UL*sizeof(uint);
    ulong slot_sz = fd_accdb_cache_slot_sz[ 0 ];
    ulong n_lines = fd_ulong_min( accdb->shmem->cache_class_max[ 0 ], (n_bytes+slot_sz-1UL)/slot_sz );
    for( ulong i=0UL; i<n_lines; i++ ) {
      memset( cache_line( accdb, 0UL, i ), 0, sizeof(fd_accdb_cache_line_t) );
    }
  }

  ulong cur_partition_max = shmem->partition_max;

  /* Materialize the active partition's write_offset from the whead
     before releasing.  Closed partitions have write_offset set by
     change_partition, but the last active partition still has
     write_offset == 0 from its initialization.  The real byte offset
     is encoded in whead[0]. */
  if( shmem->has_partition[ 0 ] && cur_partition_max>recover->partition_max ) {
    ulong active_idx = packed_partition_idx( &shmem->whead[ 0 ] );
    if( active_idx>=recover->partition_max && active_idx<cur_partition_max ) {
      fd_accdb_partition_t * active = partition_pool_ele( accdb->partition_pool, active_idx );
      active->write_offset = packed_partition_offset( &shmem->whead[ 0 ] );
    }
  }

  /* Release partitions that have been previously allocated.  Must hold
     partition_lock because partition_pool_ele_release mutates the
     pool free list.  Before releasing, unlink any partition that sits
     on a compaction dlist (queued flag).

     Release in descending index order so that the LIFO free list
     re-acquires them in ascending order (P, P+1, P+2, ...).  This
     preserves the ascending partition index order expected when the
     released suffix is allocated again. */
  fd_spinlock_acquire( &shmem->partition_lock );
  for( ulong p=cur_partition_max; p>recover->partition_max; p-- ) {
    fd_accdb_partition_t * part = partition_pool_ele( accdb->partition_pool, p-1UL );
    if( FD_UNLIKELY( part->queued ) ) {
      compaction_dlist_ele_remove( accdb->compaction_dlist[ part->layer ], part, accdb->partition_pool );
    }
    FD_VOLATILE( part->write_offset ) = 0UL;
    partition_pool_ele_release( accdb->partition_pool, part );
  }

  shmem->whead[ 0 ].val     = recover->whead_val;
  shmem->has_partition[ 0 ] = recover->has_partition;
  shmem->partition_max      = recover->partition_max;

  /* disk_used_bytes is NOT saved/restored here.  It is implicitly
     reverted by purge_inner -> acc_unlink, which decrements
     disk_used_bytes for each unlinked entry.  The caller must
     complete the purge before calling revert_whead. */

  shmem->shmetrics->disk_current_bytes = recover->disk_current_bytes;

  if( recover->has_partition ) {
    accdb_offset_t sp_off = (accdb_offset_t){ .val = recover->whead_val };
    ulong sp_idx = packed_partition_idx( &sp_off );
    fd_accdb_partition_t * sp = partition_pool_ele( accdb->partition_pool, sp_idx );
    sp->bytes_freed   = recover->savepoint_bytes_freed;
    sp->write_offset  = 0UL;
  }

  fd_spinlock_release( &shmem->partition_lock );
}

fd_accdb_t *
fd_accdb_join( void * shaccdb ) {
  if( FD_UNLIKELY( !shaccdb ) ) {
    FD_LOG_WARNING(( "NULL shaccdb" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shaccdb, fd_accdb_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shaccdb" ));
    return NULL;
  }

  return (fd_accdb_t*)shaccdb;
}

fd_accdb_t *
fd_accdb_join_readonly( void *             ljoin,
                        fd_accdb_shmem_t * shmem,
                        ulong *            my_epoch_slot_rw,
                        int                fd_ro ) {
  if( FD_UNLIKELY( !ljoin ) ) {
    FD_LOG_WARNING(( "NULL ljoin" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)ljoin, fd_accdb_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned ljoin" ));
    return NULL;
  }

  if( FD_UNLIKELY( !my_epoch_slot_rw ) ) {
    FD_LOG_WARNING(( "NULL my_epoch_slot_rw" ));
    return NULL;
  }

  ulong max_live_slots               = shmem->max_live_slots;
  ulong acc_max                      = shmem->acc_max;
  ulong chunk_max                    = shmem->chunk_max;
  ulong partition_cnt                = shmem->partition_cnt;
  ulong chain_cnt                    = shmem->chain_cnt;

  /* Recompute the same shmem scratch layout that fd_accdb_shmem_new
     used.  All FD_SCRATCH_ALLOC_APPEND calls here only compute pointer
     offsets — they do not write to shmem. */
  FD_SCRATCH_ALLOC_INIT( l, shmem );
                             FD_SCRATCH_ALLOC_APPEND( l, FD_ACCDB_SHMEM_ALIGN,           sizeof(fd_accdb_shmem_t)                                );
  void * _fork_pool_ele    = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_accdb_fork_shmem_t), max_live_slots*sizeof(fd_accdb_fork_shmem_t)            );
  void * _descends_sets    = FD_SCRATCH_ALLOC_APPEND( l, descends_set_align(),           max_live_slots*descends_set_footprint( max_live_slots ) );
  void * _acc_map          = FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                  chain_cnt*sizeof(uint)                                  );
  void * _acc_pool_ele     = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_accdb_accmeta_t),    acc_max*sizeof(fd_accdb_accmeta_t)                      );
                             FD_SCRATCH_ALLOC_APPEND( l, FD_ACCDB_LOC_ALIGN,             fd_accdb_loc_footprint( shmem->loc_bkt_cnt )            );
                             FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_accdb_chunk_t),      chunk_max*sizeof(fd_accdb_chunk_t)                      );
                             FD_SCRATCH_ALLOC_APPEND( l, partition_pool_align(),         partition_pool_footprint( partition_cnt )               );
  for( ulong k=0UL; k<FD_ACCDB_COMPACTION_LAYER_CNT; k++ ) {
                             FD_SCRATCH_ALLOC_APPEND( l, compaction_dlist_align(),       compaction_dlist_footprint()                            );
  }
                             FD_SCRATCH_ALLOC_APPEND( l, deferred_free_dlist_align(),    deferred_free_dlist_footprint()                         );

  FD_SCRATCH_ALLOC_INIT( l2, ljoin );
  fd_accdb_t * accdb      = FD_SCRATCH_ALLOC_APPEND( l2, fd_accdb_align(),         sizeof(fd_accdb_t)                     );
  void * _local_fork_pool = FD_SCRATCH_ALLOC_APPEND( l2, alignof(fd_accdb_fork_t), max_live_slots*sizeof(fd_accdb_fork_t) );

  accdb->fd       = fd_ro;
  accdb->write_fd = -1;
  accdb->wbuf     = NULL;
  accdb->wbuf_sz  = 0UL;
  accdb->acquire_state = FD_ACCDB_ACQUIRE_STATE_IDLE;
  accdb->shmem = shmem;
  FD_TEST( acc_pool_join( accdb->acc_pool_join, shmem->acc_pool, _acc_pool_ele, acc_max ) );
  accdb->acc_pool = accdb->acc_pool_join->ele;
  accdb->acc_map  = _acc_map;
  fd_accdb_shmem_loc( shmem, accdb->loc );
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) accdb->cache[ c ] = (uchar *)shmem + shmem->cache_region_off[ c ];

  /* Writer-only structures: leave NULL so any accidental writer-path
     call from a readonly joiner crashes loudly rather than corrupting
     state. */
  accdb->partition_pool      = NULL;
  for( ulong k=0UL; k<FD_ACCDB_COMPACTION_LAYER_CNT; k++ ) accdb->compaction_dlist[ k ] = NULL;
  accdb->deferred_free_dlist = NULL;
  accdb->delta.chains        = NULL;
  accdb->delta.pool          = NULL;

  FD_TEST( fork_pool_join( accdb->fork_shmem_pool, shmem->fork_pool, _fork_pool_ele, max_live_slots ) );
  accdb->fork_pool = _local_fork_pool;
  for( ulong i=0UL; i<max_live_slots; i++ ) {
    fd_accdb_fork_t * fork = &accdb->fork_pool[ i ];
    fork->shmem    = fork_pool_ele( accdb->fork_shmem_pool, i );
    fork->descends = descends_set_join( (uchar *)_descends_sets + i*descends_set_footprint( max_live_slots ) );
    FD_TEST( fork->shmem );
    FD_TEST( fork->descends );
  }

  /* my_epoch_slot_rw points at memory owned by this joiner (e.g. a
     private per-tile fseq) that the joiner can write to.  The
     accdb tile sees it via its external_epoch_slots[] array (mapped
     read-only) and includes it in its compaction epoch scan.
     Storing through this pointer is the only side effect a readonly
     joiner has on shared state. */
  accdb->my_epoch_slot = my_epoch_slot_rw;

  /* Readonly joiners do not own external slots themselves; only the
     compaction tile / writer joiners do. */
  accdb->external_epoch_slots = NULL;
  accdb->external_epoch_cnt   = 0UL;
  accdb->bounce               = NULL;

  accdb->prealloc_failed_at  = ULONG_MAX;

  memset( accdb->metrics,      0, sizeof(fd_accdb_metrics_t) );
  memset( &accdb->write_stats, 0, sizeof(accdb->write_stats) );
  fd_histf_new( accdb->metrics->disk_read_duration,  FD_MHIST_MIN( ACCDB, DISK_READ_DURATION_NANOS  ), FD_MHIST_MAX( ACCDB, DISK_READ_DURATION_NANOS  ) );
  fd_histf_new( accdb->metrics->disk_write_duration, FD_MHIST_MIN( ACCDB, DISK_WRITE_DURATION_NANOS ), FD_MHIST_MAX( ACCDB, DISK_WRITE_DURATION_NANOS ) );

  return accdb;
}

fd_accdb_fork_id_t
fd_accdb_attach_child( fd_accdb_t *       accdb,
                       fd_accdb_fork_id_t parent_fork_id ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;

  /* The disk header keeps generation in 31 bits (the high bit marks a
     snapshot load's record, FD_ACCDB_DISK_GEN_SNAP_BIT) */
  if( FD_UNLIKELY( shmem->generation>=FD_ACCDB_DISK_GEN_SNAP_BIT-1U ) ) FD_LOG_ERR(( "accdb ran out of generation sequence numbers, restart required" ));

  /* The pool can be exhausted by forks that are purged or rooted past
     but not yet released.  The accdb tile releases them once concurrent
     readers drain. */
  fd_accdb_fork_shmem_t * acquired = fork_pool_acquire( accdb->fork_shmem_pool );
  if( FD_UNLIKELY( !acquired ) ) {
    wait_idle( accdb );

  if( FD_VOLATILE_CONST( accdb->shmem->loc_hint_active ) ) {
    FD_VOLATILE( accdb->shmem->loc_hint_active ) = 0;
    ulong n_bytes = accdb->shmem->acc_max*2UL*sizeof(uint);
    ulong slot_sz = fd_accdb_cache_slot_sz[ 0 ];
    ulong n_lines = fd_ulong_min( accdb->shmem->cache_class_max[ 0 ], (n_bytes+slot_sz-1UL)/slot_sz );
    for( ulong i=0UL; i<n_lines; i++ ) {
      memset( cache_line( accdb, 0UL, i ), 0, sizeof(fd_accdb_cache_line_t) );
    }
  }
    acquired = fork_pool_acquire( accdb->fork_shmem_pool );
    FD_CHECK_CRIT( acquired, "accdb fork pool exhausted" );
  }
  ulong idx = fork_pool_idx( accdb->fork_shmem_pool, acquired );

  fd_accdb_fork_t * fork = &accdb->fork_pool[ idx ];
  fd_accdb_fork_id_t fork_id = { .val = (ushort)idx };

  /* The slot's previous fork may still have its bit set in the
     descends_set of a fork that descended from it.  That bit was
     harmless while the slot was retired (a rooted fork's accounts are
     visible by generation, a purged fork had no live descendants), but
     it would make the new fork look like an ancestor.  Clear it before
     the new fork can write any account. */
  for( ulong i=0UL; i<shmem->max_live_slots; i++ ) descends_set_remove( accdb->fork_pool[ i ].descends, idx );

  fork->shmem->child_id   = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
  fork->shmem->sibling_id = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
  fork->shmem->generation = shmem->generation++;
  fork->shmem->chunk_head = UINT_MAX;

  if( FD_UNLIKELY( parent_fork_id.val==USHORT_MAX ) ) {
    /* Published as both the applied and the requested root, so the
       accdb tile has nothing to root.  The request keeps purge_seq
       (the accdb tile is idle, so every purge is applied). */
    FD_CHECK_CRIT( shmem->root_fork_id.val==USHORT_MAX, "accdb root fork already exists" );
    fork->shmem->parent_id = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
    descends_set_null( fork->descends );
    FD_VOLATILE( shmem->root_fork_id ) = fork_id;
    /* The accdb tile is idle (no root fork, so no request to apply):
       done is ours to store too */
    fd_accdb_done_t done = shmem->done;
    FD_CHECK_CRIT( !done.retiring, "accdb root fork attached while a batch is retiring" );
    done.root_gen = fork->shmem->generation;
    FD_VOLATILE( shmem->done.u ) = done.u;
    fd_accdb_req_t req = shmem->req;
    req.root_gen = fork->shmem->generation;
    publish_req( accdb, req );
  } else {
    /* Forks below the requested root have a single child that the
       accdb tile may be rooting.  Every other live fork descends from
       the requested root and so is newer. */
    fd_accdb_fork_t * parent = &accdb->fork_pool[ parent_fork_id.val ];
    FD_CHECK_CRIT( shmem->root_fork_id.val!=USHORT_MAX, "attach_child before the root fork exists" );
    FD_CHECK_CRIT( parent->shmem->generation>=shmem->req.root_gen, "attach_child parent is an ancestor of the root" );
    fork->shmem->parent_id  = parent_fork_id;
    fork->shmem->sibling_id = parent->shmem->child_id;
    descends_set_copy( fork->descends, parent->descends );
    descends_set_insert( fork->descends, parent_fork_id.val );
    parent->shmem->child_id = fork_id;
  }

  FD_TEST( !descends_set_test( fork->descends, fork_id.val ) );

  return fork_id;
}

static int
grow_locked( fd_accdb_t * accdb,
             ulong        partition_idx,
             uchar        layer,
             ulong        prior_partition_idx,
             int          preallocated ) {
  for( ulong p=accdb->shmem->partition_fallocated; p<=partition_idx; p++ ) {
    FD_LOG_INFO(( "growing accounts database from %lu GiB to %lu GiB", p*accdb->shmem->partition_sz/(1UL<<30UL), (p+1UL)*accdb->shmem->partition_sz/(1UL<<30UL) ));

    long fallocate_nanos = -fd_log_wallclock();
    int  result          = fallocate( accdb->fd, 0, (long)(p*accdb->shmem->partition_sz), (long)accdb->shmem->partition_sz );
    fallocate_nanos     += fd_log_wallclock();
    if( FD_UNLIKELY( -1==result ) ) {
      if( FD_LIKELY( preallocated ) ) return errno;
      if( FD_LIKELY( errno==ENOSPC ) ) FD_LOG_ERR(( "fallocate() failed (%d-%s). The accounts database filled "
                                                    "the disk it is on, trying to grow from %lu GiB to %lu GiB. Please "
                                                    "free up disk space and restart the validator.",
                                                    errno, fd_io_strerror( errno ), p*accdb->shmem->partition_sz/(1UL<<30UL), (p+1UL)*accdb->shmem->partition_sz/(1UL<<30UL) ));
      else FD_LOG_ERR(( "fallocate() failed (%d-%s)", errno, fd_io_strerror( errno ) ));
    }

    FD_VOLATILE( accdb->shmem->partition_fallocated ) = p+1UL;
    accdb->shmem->shmetrics->disk_allocated_bytes = (p+1UL)*accdb->shmem->partition_sz;

    fd_event_accdb_partition_added_t ev = {
      .partition_idx        = p,
      .prior_partition_idx  = p==partition_idx ? prior_partition_idx : ULONG_MAX,
      .layer                = layer,
      .old_partition_max    = p,
      .new_partition_max    = p+1UL,
      .partition_sz         = accdb->shmem->partition_sz,
      .disk_allocated_bytes = (p+1UL)*accdb->shmem->partition_sz,
      .duration_fallocate_nanos = (ulong)fd_long_max( fallocate_nanos, 0L ),
      .preallocated         = preallocated,
    };
    fd_event_report_accdb_partition_added( &ev );
  }
  return 0;
}

static inline void
change_partition( fd_accdb_t *           accdb,
                  accdb_offset_t const * offset_before,
                  accdb_offset_t *       out_offset,
                  int *                  has_partition,
                  uchar                  layer ) {
  /* New data will not fit in the current partition, so we need to
     move to the next one.  */
  fd_spinlock_acquire( &accdb->shmem->partition_lock );
  ulong partition_idx_before = packed_partition_idx( offset_before );
  ulong partition_offset_before = packed_partition_offset( offset_before );
  if( FD_LIKELY( *has_partition ) ) {
    fd_accdb_partition_t * before = partition_pool_ele( accdb->partition_pool, partition_idx_before );
    before->write_offset = partition_offset_before;
  }

  /* Single rdtsc per partition lifecycle event: stamp the closing
     partition's filled time and the new partition's created time off
     the same sample. */
  long now_ticks = (long)fd_tickcount();

  ulong free_size = accdb->shmem->partition_sz - partition_offset_before;
  if( FD_LIKELY( *has_partition ) ) {
    fd_accdb_partition_t * old = partition_pool_ele( accdb->partition_pool, partition_idx_before );
    FD_ATOMIC_FETCH_AND_ADD( &old->bytes_freed, free_size );
    FD_VOLATILE( old->filled_ticks ) = now_ticks;
    /* The tail slack is now committed dead — count it as current
       (written-through) so fragmentation reflects it. */
    FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->disk_current_bytes, free_size );
  }

  if( FD_UNLIKELY( !partition_pool_free( accdb->partition_pool ) ) ) FD_LOG_ERR(( "accounts database file is at capacity" ));
  fd_accdb_partition_t * partition = partition_pool_ele_acquire( accdb->partition_pool );
  partition->bytes_freed       = 0UL;
  partition->marked_compaction = 0;
  partition->layer             = layer;
  partition->read_ops          = 0UL;
  partition->bytes_read        = 0UL;
  partition->write_ops         = 0UL;
  partition->bytes_written     = 0UL;
  partition->write_offset      = 0UL;
  partition->compaction_offset = 0UL;
  partition->created_ticks     = now_ticks;
  partition->filled_ticks      = 0L;
  partition->queued            = 0;
  partition->compacting_now    = 0;

  ulong new_partition_idx = partition_pool_idx( accdb->partition_pool, partition );
  int had_partition = *has_partition;

  /* Snapshot-load tiering: accounts loaded from a snapshot never get
     a second write, so compaction-driven promotion never fires and
     they would otherwise live in Hot forever.  When snapshot_loading
     is set, tag the new partition as Cold up front.
     fd_accdb_snapshot_load_end transfers the last snapshot partition
     to the Cold write head if that head is not already set. */
  if( FD_UNLIKELY( FD_VOLATILE_CONST( accdb->shmem->snapshot_loading ) && layer==0 ) ) {
    FD_VOLATILE( partition->layer ) = FD_ACCDB_COMPACTION_LAYER_CNT-1UL;
  }

  if( FD_UNLIKELY( new_partition_idx>=accdb->shmem->partition_max ) ) FD_VOLATILE( accdb->shmem->partition_max ) = new_partition_idx+1UL;
  fd_spinlock_release( &accdb->shmem->partition_lock );

  /* Back the partition before publishing the head, so no writer
     reserves into it while fallocate is running.  Layer-0 writers spin
     on the head until then. */
  if( FD_UNLIKELY( new_partition_idx>=FD_VOLATILE_CONST( accdb->shmem->partition_fallocated ) ) ) {
    fd_spinlock_acquire( &accdb->shmem->grow_lock );
    grow_locked( accdb, new_partition_idx, layer, had_partition ? partition_idx_before : ULONG_MAX, 0 );
    fd_spinlock_release( &accdb->shmem->grow_lock );
  }

  fd_spinlock_acquire( &accdb->shmem->partition_lock );
  *out_offset   = accdb_offset( new_partition_idx, 0UL );
  FD_COMPILER_MFENCE();
  *has_partition = 1;
  if( FD_LIKELY( had_partition && partition_idx_before!=new_partition_idx ) ) {
    fd_accdb_shmem_try_enqueue_compaction( accdb->shmem, partition_idx_before );
  }
  fd_spinlock_release( &accdb->shmem->partition_lock );
}

/* Reserve sz bytes in the layer-0 write head and set
   out_partition_idx to where they landed.  Bumps no counters. */

static inline ulong
reserve_next_write( fd_accdb_t * accdb,
                    ulong        sz,
                    ulong *      out_partition_idx ) {
  for(;;) {
    accdb_offset_t offset = { .val = FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->whead[ 0 ].val, sz ) };
    if( FD_LIKELY( packed_partition_offset( &offset )+sz<=accdb->shmem->partition_sz ) ) {
      *out_partition_idx = packed_partition_idx( &offset );
      return packed_partition_file_offset( &offset, accdb->shmem->partition_sz );
    }

    if( FD_UNLIKELY( packed_partition_offset( &offset )>accdb->shmem->partition_sz ) ) {
      /* This can happen if another thread also raced to allocate the
         next write and won.  Wait for the partition switch to finish
         before retrying, so we do not keep doing fetch-and-adds that
         advance the offset further past the boundary.

         A switch is detected by the head moving to a different
         partition index OR its offset dropping back to a valid position
         (a switch resets the offset to 0).  We must not key the wait
         solely on the index changing: the initial write head is a
         sentinel whose packed index can coincide with a real pool
         index. */
      ulong stale_partition = packed_partition_idx( &offset );
      for(;;) {
        accdb_offset_t cur = { .val = FD_VOLATILE_CONST( accdb->shmem->whead[ 0 ].val ) };
        if( packed_partition_idx( &cur )!=stale_partition ) break;
        if( packed_partition_offset( &cur )<=accdb->shmem->partition_sz ) break;
        fd_racesan_hook( "accdb_reserve:switch_wait" );
        FD_SPIN_PAUSE();
      }
      continue;
    }

    change_partition( accdb, &offset, &accdb->shmem->whead[ 0 ], &accdb->shmem->has_partition[ 0 ], 0 );
  }
}

/* Reserve sz bytes.  Layer-0 write metrics are deferred until
   explicitly flushed. */

static inline ulong
allocate_next_write( fd_accdb_t * accdb,
                     ulong        sz ) {
  ulong partition_idx;
  ulong file_offset = reserve_next_write( accdb, sz, &partition_idx );

  /* Very rarely the reservation crosses into a new partition.  Since
     stats are aggregated per-partition, any accumulated stats are
     flushed and reset to accommodate the new partition. */
  if( FD_LIKELY( accdb->write_stats.num_ops ) &&
      FD_UNLIKELY( accdb->write_stats.partition_idx!=partition_idx ) ) {
    fd_accdb_flush_metrics( accdb );
  }

  accdb->write_stats.partition_idx  = partition_idx;
  accdb->write_stats.bytes         += sz;
  accdb->write_stats.num_ops++;
  return file_offset;
}

/* Block-aligned reservation for sz bytes (already aligned needs no pad;
   otherwise leave room for a dead pad header and round up). */

static inline ulong
direct_pad_sz( ulong sz ) {
  if( FD_UNLIKELY( !( sz % FD_ACCDB_DIRECT_ALIGN ) ) ) return sz;
  return fd_ulong_align_up( sz+sizeof(fd_accdb_disk_meta_t), FD_ACCDB_DIRECT_ALIGN );
}

/* pwrite_full writes sz bytes to accdb->write_fd at off. */

static void
pwrite_full( fd_accdb_t *  accdb,
             uchar const * buf,
             ulong         sz,
             ulong         off,
             int           copy ) {
  for( ulong done=0UL; done<sz; ) {
    struct iovec iov = { .iov_base = (void *)( buf+done ), .iov_len = sz-done };
    long before = fd_log_wallclock();
    long r      = pwritev2( accdb->write_fd, &iov, 1, (long)( off+done ), 0 );
    if( FD_UNLIKELY( -1==r && ( errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK ) ) ) continue;
    else if( FD_UNLIKELY( -1==r ) ) FD_LOG_ERR(( "pwritev2() failed (%d-%s) at offset %lu size %lu", errno, fd_io_strerror( errno ), off+done, sz-done ));
    else if( FD_UNLIKELY( !r ) ) FD_LOG_ERR(( "accounts database is corrupt, pwritev2() returned 0 at offset %lu", off+done ));
    if( FD_UNLIKELY( (ulong)r<sz-done && !fd_ulong_is_aligned( (ulong)r, FD_ACCDB_DIRECT_ALIGN ) ) )
      FD_LOG_ERR(( "short unaligned O_DIRECT write (%ld of %lu bytes) at offset %lu", r, sz-done, off+done ));
    fd_histf_sample( accdb->metrics->disk_write_duration, (ulong)fd_long_max( fd_log_wallclock()-before, 0L ) );
    done += (ulong)r;
    accdb->metrics->bytes_written += (ulong)r;
    if( copy ) accdb->metrics->copy_ops++;
    else       accdb->metrics->write_ops++;
  }
}

static void
wbuf_append( fd_accdb_t *  accdb,
             ulong *       off,
             ulong *       fill,
             uchar const * src,
             ulong         len,
             int           copy ) {
  ulong wbuf_sz = accdb->wbuf_sz;
  while( len ) {
    ulong take = fd_ulong_min( len, wbuf_sz-*fill );
    fd_memcpy( accdb->wbuf+*fill, src, take );
    src   += take;
    *fill += take;
    len   -= take;
    if( *fill==wbuf_sz ) {
      pwrite_full( accdb, accdb->wbuf, wbuf_sz, *off, copy );
      *off += wbuf_sz;
      *fill = 0UL;
    }
  }
}

/* write_records streams iov[0,n) plus any dead tail pad through wbuf
   to accdb->write_fd at off and marks the pad freed. */

static void
write_records( fd_accdb_t *         accdb,
               ulong                off,
               struct iovec const * iov,
               ulong                n,
               ulong                sz,
               ulong                padded,
               int                  copy ) {
  FD_TEST( fd_ulong_is_aligned( off,    FD_ACCDB_DIRECT_ALIGN ) );
  FD_TEST( fd_ulong_is_aligned( padded, FD_ACCDB_DIRECT_ALIGN ) );
  FD_TEST( padded==direct_pad_sz( sz ) );

  ulong cur_off = off, fill = 0UL;
  for( ulong i=0UL; i<n; i++ )
    wbuf_append( accdb, &cur_off, &fill, iov[ i ].iov_base, iov[ i ].iov_len, copy );

  ulong pad_bytes = padded-sz;
  if( FD_LIKELY( pad_bytes ) ) {
    static uchar const zero[ FD_ACCDB_DIRECT_ALIGN ];
    FD_TEST( pad_bytes>=sizeof(fd_accdb_disk_meta_t) );
    fd_accdb_disk_meta_t pad;
    memset( &pad, 0, sizeof(pad) );
    pad.size = (uint)( pad_bytes-sizeof(fd_accdb_disk_meta_t) );
    FD_TEST( pad.size<sizeof(zero) );
    wbuf_append( accdb, &cur_off, &fill, pad.b, sizeof(pad), copy );
    wbuf_append( accdb, &cur_off, &fill, zero,  pad.size,    copy );
  }
  if( fill ) pwrite_full( accdb, accdb->wbuf, fill, cur_off, copy );
  if( FD_LIKELY( pad_bytes ) ) {
    fd_accdb_shmem_bytes_freed( accdb->shmem, off+sz, pad_bytes );
    accdb->metrics->direct_pad_bytes += pad_bytes;
  }
}

/* read_start starts reading sz bytes at off from disk, without waiting.
   One readahead() may load as little as the disk's read_ahead_kb
   (128 KiB by default), so longer reads are split. */

#define READAHEAD_MAX (128UL<<10)

static void
read_start( fd_accdb_t * accdb,
            ulong        off,
            ulong        sz ) {
  for( ulong o=0UL; o<sz; o+=READAHEAD_MAX ) readahead( accdb->fd, (long)( off+o ), fd_ulong_min( sz-o, READAHEAD_MAX ) );
}

/* read_full reads sz bytes at file offset off into buf.  preadv2, not
   pread: callers such as exec tiles allow only preadv2 on the accounts fd. */

static void
read_full( fd_accdb_t * accdb,
           ulong        off,
           void *       buf,
           ulong        sz ) {
  for( ulong done=0UL; done<sz; ) {
    struct iovec iov = { .iov_base = (uchar *)buf+done, .iov_len = sz-done };
    long before = fd_log_wallclock();
    long r      = preadv2( accdb->fd, &iov, 1, (long)( off+done ), 0 );
    if( FD_UNLIKELY( -1==r && ( errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK ) ) ) continue;
    else if( FD_UNLIKELY( -1==r ) ) FD_LOG_ERR(( "preadv2() failed (%d-%s)", errno, fd_io_strerror( errno ) ));
    else if( FD_UNLIKELY( !r ) ) FD_LOG_ERR(( "accounts database is corrupt, data expected at offset %lu with size %lu exceeded file extents", off+done, sz ));
    fd_histf_sample( accdb->metrics->disk_read_duration, (ulong)fd_long_max( fd_log_wallclock()-before, 0L ) );
    fd_accdb_partition_read_bump( accdb, off+done, (ulong)r );
    done += (ulong)r;
    accdb->metrics->bytes_read += (ulong)r;
    accdb->metrics->read_ops++;
  }
}

/* Data word and disk offset.  A version is bound to a line while its
   data word is VALID and names it.  The offset is DIRTY(line) while that
   line holds the only copy.  Only clean versions are unbound, so a cold
   load always finds its record on disk. */

static inline ulong
rec_sz( uint es ) {
  return sizeof(fd_accdb_disk_meta_t)+(ulong)FD_ACCDB_SIZE_DATA( es );
}

/* off_swap sets the offset to `to` and frees the record it replaced,
   if any (es: its size word). */

static ulong
off_swap( fd_accdb_t *         accdb,
          fd_accdb_accmeta_t * meta,
          ulong                to,
          uint                 es ) {
  ulong old = fd_accdb_acc_xchg_offset( meta, to );
  if( FD_LIKELY( !FD_ACCDB_OFF_CLEAN( old ) ) ) return old;
  fd_accdb_shmem_bytes_freed( accdb->shmem, old, rec_sz( es ) );
  FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->disk_used_bytes, rec_sz( es ) );
  return old;
}

/* off_publish swaps DIRTY(cidx) for the written-back record off.  If a
   commit or unlink got there first, the record is freed instead. */

static int
off_publish( fd_accdb_t *         accdb,
             fd_accdb_accmeta_t * meta,
             uint                 cidx,
             ulong                off,
             ulong                sz ) {
  ushort f    = fd_accdb_acc_fork_id( meta );
  ulong  dirty = fd_accdb_acc_pack_offset_fork( FD_ACCDB_OFF_DIRTY( cidx ), f );
  if( FD_LIKELY( FD_ATOMIC_CAS( &meta->offset_fork, dirty, fd_accdb_acc_pack_offset_fork( off, f ) )==dirty ) ) return 1;
  fd_accdb_shmem_bytes_freed( accdb->shmem, off, sz );
  FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->disk_used_bytes, sz );
  return 0;
}

/* Cache lines.  An acquire holds a line by an entry in its join's
   hazard list.

   Hold vs evict (Dekker): the holder stores its entry, fences, then
   waits out EVICTING and checks the binding.  The evictor claims
   (SHARED -> EVICTING), fences, then scans every list.  Either the scan
   sees the entry (the line goes back) or the holder sees the unbind.

   In-place commit vs evict (Dekker): the committer swaps the offset to
   UPDATING then loads the state; the evictor claims then loads the
   offset.  Whoever loses backs off. */

static inline fd_accdb_cache_line_t *
line_at( fd_accdb_t * accdb,
         uint         cidx ) {
  return cache_line( accdb, FD_ACCDB_ACC_CIDX_CLASS( cidx ), FD_ACCDB_ACC_CIDX_IDX( cidx ) );
}

/* line_seq_open / close bracket a rewrite of a line's bytes for unheld
   readers: seq is odd in between.  open always moves to a new odd value,
   even if the last open was never closed. */

static inline void
line_seq_open( fd_accdb_cache_line_t * line ) {
  FD_VOLATILE( line->seq ) = ( line->seq+1UL )|1UL;
  FD_COMPILER_MFENCE();  /* the odd seq before any byte we write */
}

static inline void
line_seq_close( fd_accdb_cache_line_t * line ) {
  FD_COMPILER_MFENCE();  /* the bytes before the even seq */
  FD_VOLATILE( line->seq ) = line->seq+1UL;
}

/* line_grab takes a FREE line, OWNED by us, if nobody grabs it first. */

static inline int
line_grab( fd_accdb_cache_line_t * line ) {
  if( FD_UNLIKELY( FD_VOLATILE_CONST( line->state )!=FD_ACCDB_LINE_FREE ) ) return 0;
  if( FD_UNLIKELY( FD_ATOMIC_CAS( &line->state, FD_ACCDB_LINE_FREE, FD_ACCDB_LINE_OWNED )!=FD_ACCDB_LINE_FREE ) ) return 0;
  line_seq_open( line );
  return 1;
}

/* line_publish makes a line we own SHARED, with one more CLOCK lap. */

static inline void
line_publish( fd_accdb_cache_line_t * line ) {
  FD_VOLATILE( line->hot ) = 1;
  FD_COMPILER_MFENCE();  /* its bytes and fields before the state */
  FD_VOLATILE( line->state ) = FD_ACCDB_LINE_SHARED;
}

/* hazard_list_has returns whether join j holds line cidx.  The AVX-512
   path reads whole vectors (the list is padded). */

static inline int
hazard_list_has( fd_accdb_shmem_t const * shmem,
                 ulong                    j,
                 uint                     cidx ) {
  ulong        cnt = fd_ulong_min( FD_VOLATILE_CONST( shmem->cache_hazard[ j ].cnt ), FD_ACCDB_HAZARD_MAX );
  uint const * arr = shmem->cache_hazard[ j ].cidx;
  FD_COMPILER_MFENCE();  /* cnt before the entries */
#if FD_HAS_AVX512
  wwu_t want = wwu_bcast( cidx );
  for( ulong k=0UL; k<cnt; k+=16UL ) {
    uint hit = (uint)wwu_eq( wwu_ldu( arr+k ), want );
    if( FD_UNLIKELY( hit ) ) {
      /* a hit past cnt is padding: either way the scan ends */
      return !!( hit & (uint)fd_ulong_mask_lsb( (int)fd_ulong_min( cnt-k, 16UL ) ) );
    }
  }
#else
  for( ulong k=0UL; k<cnt; k++ ) if( FD_UNLIKELY( FD_VOLATILE_CONST( arr[ k ] )==cidx ) ) return 1;
#endif
  return 0;
}

/* line_scan sets held[k] if any join holds line cidx[k].  A batch is
   checked in one pass over every list, against a hash table. */

#define RECLAIM_MAX (64UL)

static void
line_scan( fd_accdb_t * accdb,
           uint const * cidx,
           uchar *      held,
           ulong        cnt ) {
  enum { tab_lg = 7, tab_sz = 1<<tab_lg };       /* 2*RECLAIM_MAX slots: load <= 1/2 */
  FD_STATIC_ASSERT( tab_sz==2UL*RECLAIM_MAX, reclaim_tab );
  ulong const mul = 0x9E3779B97F4A7C15UL;       /* Fibonacci hashing: top tab_lg bits of cidx*mul */

  fd_accdb_shmem_t * shmem = accdb->shmem;
  ulong joiner_cnt = fd_ulong_min( FD_VOLATILE_CONST( shmem->joiner_cnt ), FD_ACCDB_MAX_JOINERS );
  FD_HW_MFENCE();  /* StoreLoad: our claims before the entries (holders' Dekker) */
  fd_racesan_hook( "accdb_hazard:pre_scan" );

  /* One line: a linear scan of each list */
  if( cnt==1UL ) {
    held[ 0 ] = 0;
    for( ulong j=0UL; j<joiner_cnt && !held[ 0 ]; j++ ) held[ 0 ] = (uchar)hazard_list_has( shmem, j, cidx[ 0 ] );
    return;
  }

  /* Hash the batch */
  uint  tab[ tab_sz ];   /* cidx+1, 0 empty */
  uchar pos[ tab_sz ];
  memset( tab, 0, sizeof(tab) );
  for( ulong k=0UL; k<cnt; k++ ) {
    held[ k ] = 0;
    ulong h = ( (ulong)cidx[ k ]*mul )>>( 64-tab_lg );
    while( tab[ h ] ) h = ( h+1UL )&( (ulong)tab_sz-1UL );
    tab[ h ] = cidx[ k ]+1U;
    pos[ h ] = (uchar)k;
  }

  /* Look up every entry of every list */
  for( ulong j=0UL; j<joiner_cnt; j++ ) {
    ulong        n   = fd_ulong_min( FD_VOLATILE_CONST( shmem->cache_hazard[ j ].cnt ), FD_ACCDB_HAZARD_MAX );
    uint const * arr = shmem->cache_hazard[ j ].cidx;
    FD_COMPILER_MFENCE();  /* cnt before the entries */
    for( ulong e=0UL; e<n; e++ ) {
      uint c = FD_VOLATILE_CONST( arr[ e ] );
      if( c==FD_ACCDB_ACC_CIDX_INVAL ) continue;
      for( ulong h=( (ulong)c*mul )>>( 64-tab_lg ); tab[ h ]; h=( h+1UL )&( (ulong)tab_sz-1UL ) ) {
        if( FD_UNLIKELY( tab[ h ]==c+1U ) ) { held[ pos[ h ] ] = 1; break; }
      }
    }
  }
}

/* Location table (U + L handle architecture).  When enabled, acc_map
   (U) holds unrooted versions only (newest first, identical to main).
   L (fd_accdb_loc.h) is the sole authority for every rooted account:
   each 8-byte slot is either:

     DISK(off)          cold rooted account on disk at byte offset off
     RESIDENT(acc_idx)  warm or dirty rooted account whose 64 B accmeta
                        is acc_pool[ acc_idx ] (never linked in U)

   Hot rooted reads hit L -> RESIDENT(acc_idx) in RAM with no disk I/O.
   Cold rooted reads promote via a single lock-free CAS DISK(off) ->
   RESIDENT(acc_idx) (loser releases its private accmeta).  Dirty
   rooted accounts stay RESIDENT(acc_idx); writeback updates
   accmeta->offset_fork directly with no L change.  Rooting atomically
   swaps L to RESIDENT(new_acc_idx) before splicing new_acc_idx out of
   U.  Clean resident eviction stores DISK(off) into L and epoch-retires
   acc_idx (using a 1-bit CLOCK hint FD_ACCDB_SIZE_HOT_BIT). */

static inline int
loc_on( fd_accdb_t const * accdb ) {
  return fd_accdb_loc_enabled( accdb->loc );
}

/* loc_touch_hot marks a resident accmeta recently used for CLOCK
   eviction (read-write joins only; only writes when clear so hot
   accmetas stay read-shared). */

static inline void
loc_touch_hot( fd_accdb_t *         accdb,
               fd_accdb_accmeta_t * m ) {
  if( FD_LIKELY( accdb->partition_pool && !FD_ACCDB_SIZE_HOT( FD_VOLATILE_CONST( m->executable_size ) ) ) ) {
    FD_ATOMIC_FETCH_AND_OR( &m->data, FD_ACCDB_DATA( 0U, FD_ACCDB_SIZE_HOT_BIT ) );
  }
}

/* loc_find_key looks pubkey up in L.  RESIDENT slots compare pubkey
   directly in acc_pool (zero I/O); DISK slots read the 80 B record
   header.  Returns the matching slot and sets *_w to the matched word,
   *_acc_idx to the resident acc_pool index (or UINT_MAX if DISK, with
   *hdr filled), or returns NULL if absent.  Caller is in an epoch. */

static ulong *
loc_find_key( fd_accdb_t *           accdb,
              fd_accdb_loc_key_t     key,
              uchar const *          pubkey,
              ulong *                _w,
              fd_accdb_disk_meta_t * hdr,
              uint *                 _acc_idx ) {
  fd_accdb_loc_iter_t it[1];
  for( ulong * slot=fd_accdb_loc_iter_init( accdb->loc, key, it ); slot; slot=fd_accdb_loc_iter_next( accdb->loc, it ) ) {
    ulong w = FD_VOLATILE_CONST( *slot );
    if( FD_UNLIKELY( w==FD_ACCDB_LOC_FREE || fd_accdb_loc_slot_busy( w ) ) ) continue;
    if( fd_accdb_loc_slot_resident( w ) ) {
      uint a = fd_accdb_loc_slot_acc_idx( w );
      if( FD_LIKELY( (ulong)a<accdb->shmem->acc_max && !memcmp( accdb->acc_pool[ a ].key.pubkey, pubkey, 32UL ) ) ) {
        *_w       = w;
        *_acc_idx = a;
        return slot;
      }
      continue;
    }
    read_full( accdb, fd_accdb_loc_slot_off( w ), hdr, sizeof(fd_accdb_disk_meta_t) );
    if( FD_UNLIKELY( memcmp( hdr->pubkey, pubkey, 32UL ) ) ) {
      if( FD_LIKELY( accdb->partition_pool ) ) FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->loc_false_match, 1UL );
      continue;
    }
    *_w       = w;
    *_acc_idx = UINT_MAX;
    return slot;
  }
  return NULL;
}

static void
loc_free_rec( fd_accdb_t * accdb,
              ulong        off,
              ulong        sz ) {
  if( FD_LIKELY( off==ULONG_MAX ) ) return;
  fd_accdb_shmem_bytes_freed( accdb->shmem, off, sz );
  FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->disk_used_bytes, sz );
  FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->accounts_total,  1UL );
}

/* u_walk walks chain map_idx newest-first for the version of pubkey
   fork sees.  Without L, chains hold both unrooted and rooted versions;
   with L, chains (U) hold unrooted versions only. */

static inline uint
u_walk( fd_accdb_t const *      accdb,
        fd_accdb_fork_t const * fork,
        ushort                  fork_id,
        uint                    root_generation,
        uchar const *           pubkey,
        uint                    map_idx ) {
  uint acc = FD_VOLATILE_CONST( accdb->acc_map[ map_idx ] );
  while( acc!=UINT_MAX ) {
    fd_accdb_accmeta_t const * m    = &accdb->acc_pool[ acc ];
    uint                       next = FD_VOLATILE_CONST( m->map.next );
    if( FD_LIKELY( !memcmp( pubkey, m->key.pubkey, 32UL ) &&
                   ( m->key.generation<=root_generation ||
                     fd_accdb_acc_fork_id( m )==fork_id ||
                     descends_set_test( fork->descends, fd_accdb_acc_fork_id( m ) ) ) ) ) {
      return acc;
    }
    if( FD_UNLIKELY( fd_accdb_acc_unlinked( m ) ) ) {
      acc = FD_VOLATILE_CONST( accdb->acc_map[ map_idx ] );
      continue;
    }
    acc = next;
  }
  return UINT_MAX;
}

/* find_visible finds the version of pubkey fork_id sees without
   changing anything (read-only joins use it): an accmeta in U or L
   RESIDENT (its index returned), or a cold L DISK record (UINT_MAX
   returned, *loc_off its offset, *hdr its header).  Neither: UINT_MAX
   with *loc_off ULONG_MAX.  The caller is in an epoch. */

static uint
find_visible( fd_accdb_t *           accdb,
              fd_accdb_fork_id_t     fork_id,
              uchar const *          pubkey,
              fd_accdb_disk_meta_t * hdr,
              ulong *                loc_off ) {
  fd_accdb_fork_t const * fork            = &accdb->fork_pool[ fork_id.val ];
  uint                    map_idx         = (uint)( fd_hash32( pubkey, accdb->shmem->seed )&(accdb->shmem->chain_cnt-1UL) );
  uint                    root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id ).val ].shmem->generation;
  FD_COMPILER_MFENCE();  /* the root before the chain */
  *loc_off = ULONG_MAX;
  uint acc = u_walk( accdb, fork, fork_id.val, root_generation, pubkey, map_idx );
  if( FD_LIKELY( acc!=UINT_MAX || !loc_on( accdb ) ) ) return acc;
  ulong w;
  uint  res_idx = UINT_MAX;
  if( !loc_find_key( accdb, fd_accdb_loc_key( accdb->loc, pubkey ), pubkey, &w, hdr, &res_idx ) ) return UINT_MAX;
  if( res_idx!=UINT_MAX ) {
    loc_touch_hot( accdb, &accdb->acc_pool[ res_idx ] );
    return res_idx;
  }
  *loc_off = fd_accdb_loc_slot_off( w );
  return UINT_MAX;
}

/* loc_promote_slot promotes a cold L DISK(off) slot to RESIDENT(acc_idx)
   using a single CAS (no BUSY lock, no U insertion).  Returns the
   resident acc_pool index, UINT_MAX if the slot changed and caller
   should retry, or LOC_ACQ_WAIT if acc_pool is empty. */

#define LOC_ACQ_WAIT (UINT_MAX-1U)

static uint
loc_promote_slot( fd_accdb_t *                 accdb,
                  ulong *                      slot,
                  ulong                        w,
                  fd_accdb_disk_meta_t const * hdr ) {
  fd_accdb_accmeta_t * m = acc_pool_acquire( accdb->acc_pool_join );
  if( FD_UNLIKELY( !m ) ) return LOC_ACQ_WAIT;

  uint acc_idx = (uint)acc_pool_idx( accdb->acc_pool_join, m );
  uint snap    = (uint)fd_accdb_disk_snap_slot( hdr->generation );
  fd_memcpy( m->key.pubkey, hdr->pubkey, 32UL );
  m->key.generation = fd_accdb_disk_gen( hdr->generation );   /* 0 for snapshot-loaded, fork gen for post-boot writes */
  m->map.next       = UINT_MAX;
  m->lamports       = hdr->lamports;
  m->offset_fork    = fd_accdb_acc_pack_offset_fork( fd_accdb_loc_slot_off( w ), 0 );
  /* Promoted cold entries start with HOT_BIT clear (scan resistance) */
  FD_VOLATILE( m->data ) = FD_ACCDB_DATA( snap, hdr->size & ( FD_ACCDB_SIZE_EXEC_BIT|FD_ACCDB_SIZE_MASK ) );
  FD_COMPILER_MFENCE();  /* accmeta fields before publishing handle in L */
  fd_racesan_hook( "accdb_loc:pre_promote_cas" );

  ulong nw = fd_accdb_loc_slot_with_resident( w, acc_idx );
  if( FD_LIKELY( FD_ATOMIC_CAS( slot, w, nw )==w ) ) {
    FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->acc_live, 1UL );
    FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->loc_promoted, 1UL );
    return acc_idx;
  }

  /* Lost the CAS (another reader promoted, compaction moved, or root
     replaced): release our private accmeta immediately. */
  acc_pool_release( accdb->acc_pool_join, m );
  return UINT_MAX;
}

/* loc_readahead_batch starts disk reads for candidate DISK slots of
   keys that missed U, and when acc!=NULL resolves RESIDENT hits in RAM
   in the same pipelined pass (setting acc[i] directly). */

#define FD_ACCDB_LOC_RA_DATA (4096UL-sizeof(fd_accdb_disk_meta_t))

#define LOC_RA_BATCH_MAX (FD_ACCDB_MAX_ACQUIRE_CNT>FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ? FD_ACCDB_MAX_ACQUIRE_CNT : FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX)

static void
loc_readahead_batch( fd_accdb_t *          accdb,
                     ulong                 cnt,
                     uchar const * const * pubkeys,
                     uint *                acc,        /* NULL: every key misses, no RESIDENT resolve */
                     ulong                 ra_sz ) {   /* bytes per record */
  fd_accdb_loc_key_t key     [ LOC_RA_BATCH_MAX ];
  ulong              miss_idx[ LOC_RA_BATCH_MAX ];
  ulong              miss_cnt = 0UL;
  FD_TEST( cnt<=LOC_RA_BATCH_MAX );
  for( ulong i=0UL; i<cnt; i++ ) {
    if( FD_LIKELY( acc && acc[ i ]!=UINT_MAX ) ) continue;
    key     [ miss_cnt ] = fd_accdb_loc_key( accdb->loc, pubkeys[ i ] );
    miss_idx[ miss_cnt ] = i;
    fd_accdb_loc_prefetch( accdb->loc, key[ miss_cnt ] );
    miss_cnt++;
  }
  if( FD_UNLIKELY( !miss_cnt ) ) return;

  ulong disk_off[ LOC_RA_BATCH_MAX ];
  ulong disk_cnt = 0UL;
  for( ulong k=0UL; k<miss_cnt; k++ ) {
    ulong         i  = miss_idx[ k ];
    uchar const * pk = pubkeys[ i ];
    fd_accdb_loc_iter_t it[1];
    for( ulong * s=fd_accdb_loc_iter_init( accdb->loc, key[ k ], it ); s; s=fd_accdb_loc_iter_next( accdb->loc, it ) ) {
      ulong w = FD_VOLATILE_CONST( *s );
      if( FD_UNLIKELY( w==FD_ACCDB_LOC_FREE || fd_accdb_loc_slot_busy( w ) ) ) continue;
      if( fd_accdb_loc_slot_resident( w ) ) {
        if( acc ) {
          uint a = fd_accdb_loc_slot_acc_idx( w );
          if( FD_LIKELY( (ulong)a<accdb->shmem->acc_max && !memcmp( accdb->acc_pool[ a ].key.pubkey, pk, 32UL ) ) ) {
            loc_touch_hot( accdb, &accdb->acc_pool[ a ] );
            acc[ i ] = a;
            break;
          }
        }
        continue;
      }
      if( FD_LIKELY( disk_cnt<LOC_RA_BATCH_MAX ) ) disk_off[ disk_cnt++ ] = fd_accdb_loc_slot_off( w );
    }
  }
  if( disk_cnt>=2UL ) {
    for( ulong k=0UL; k<disk_cnt; k++ ) {
      read_start( accdb, disk_off[ k ], ra_sz );
      if( FD_LIKELY( accdb->partition_pool ) ) FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->loc_readaheads, 1UL );
    }
  }
}

/* loc_acquire resolves a U+RESIDENT miss in acquire: promotes pubkey's
   L DISK record to RESIDENT(acc_idx), returns an existing RESIDENT
   handle if another reader beat us, or confirms absent.  Returns
   LOC_ACQ_WAIT if acc_pool is empty. */

static uint
loc_acquire( fd_accdb_t *            accdb,
             fd_accdb_fork_t const * fork,
             fd_accdb_fork_id_t      fork_id,
             uchar const *           pubkey,
             uint                    map_idx ) {
  fd_accdb_loc_key_t key  = fd_accdb_loc_key( accdb->loc, pubkey );
  long               warn = 0L;
  for( ulong k=0UL;; k++ ) {
    uint root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id ).val ].shmem->generation;
    FD_COMPILER_MFENCE();  /* the root before the chain */
    uint acc = u_walk( accdb, fork, fork_id.val, root_generation, pubkey, map_idx );
    if( acc!=UINT_MAX ) return acc;

    ulong w;
    uint  res_idx = UINT_MAX;
    fd_accdb_disk_meta_t hdr;
    ulong * slot = loc_find_key( accdb, key, pubkey, &w, &hdr, &res_idx );
    if( !slot ) return UINT_MAX;
    if( res_idx!=UINT_MAX ) {
      loc_touch_hot( accdb, &accdb->acc_pool[ res_idx ] );
      return res_idx;
    }

    /* Start the rest of a large record's data now: phase 5 reads it
       after the hold rounds (the batch covered the first 4 KiB) */
    ulong data_len = FD_ACCDB_SIZE_DATA( hdr.size );
    if( FD_UNLIKELY( hdr.lamports && data_len>FD_ACCDB_LOC_RA_DATA ) ) {
      read_start( accdb, fd_accdb_loc_slot_off( w )+sizeof(fd_accdb_disk_meta_t)+FD_ACCDB_LOC_RA_DATA, data_len-FD_ACCDB_LOC_RA_DATA );
    }
    acc = loc_promote_slot( accdb, slot, w, &hdr );
    if( FD_LIKELY( acc!=UINT_MAX ) ) return acc;   /* (or LOC_ACQ_WAIT) */

    fd_racesan_hook( "accdb_loc:retry" );
    FD_SPIN_PAUSE();
    if( FD_UNLIKELY( !( k&1023UL ) ) ) {
      long now = fd_tickcount();
      if( !warn ) warn = now+SPIN_WARN_TICKS;
      else if( now>warn ) { FD_LOG_WARNING(( "accdb: slow wait (location promote), still waiting" )); warn = now+SPIN_WARN_TICKS; }
    }
  }
}

/* acc_wait waits, outside the caller's epoch, until acc_pool has an
   accmeta (the accdb tile evicts from R; it cannot release an evicted
   batch while we hold an epoch).  The caller re-enters its epoch. */

static void
acc_wait( fd_accdb_t * accdb ) {
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
  FD_COMPILER_MFENCE();
  if( FD_UNLIKELY( !loc_on( accdb ) ) ) FD_LOG_ERR(( "accounts database ran out of space, increase [accounts.max_accounts], current value is %lu", acc_pool_ele_max( accdb->acc_pool_join ) ));
  long warn = fd_tickcount()+SPIN_WARN_TICKS;
  while( acc_pool_is_empty( accdb->acc_pool_join ) ) {
    if( accdb->sleep ) fd_sleep_ring( accdb->sleep, accdb->sleep_tile_id );
    fd_racesan_hook( "accdb_acc:wait" );
    FD_SPIN_PAUSE();
    if( FD_UNLIKELY( fd_tickcount()>warn ) ) {
      FD_LOG_WARNING(( "accdb: index cache full, waiting for eviction (consider increasing [accounts.index_cache_size_gib])" ));
      warn = fd_tickcount()+SPIN_WARN_TICKS;
    }
  }
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE();
}

/* line_writeback writes dirty[k] lines and publishes their offsets. */

static void
line_writeback( fd_accdb_t *             accdb,
                uint const *             cidx,
                fd_accdb_cache_line_t ** line,
                uchar const *            dirty,
                ulong                    cnt ) {
  fd_accdb_disk_meta_t hdr[ RECLAIM_MAX ];
  struct iovec         iov[ 2UL*RECLAIM_MAX ];
  ulong                rsz[ RECLAIM_MAX ];
  uint                 who[ RECLAIM_MAX ];
  ulong n  = 0UL;
  ulong sz = 0UL;
  for( ulong k=0UL; k<=cnt; k++ ) {
    /* Skip clean lines */
    ulong esz = 0UL;
    if( k<cnt ) {
      if( !dirty[ k ] ) continue;
      esz = rec_sz( FD_ACCDB_DATA_ES( FD_VOLATILE_CONST( accdb->acc_pool[ line[ k ]->acc_idx ].data ) ) );
    }

    /* Flush the chunk at the end, or when it would overflow a partition */
    if( n && ( k==cnt || direct_pad_sz( sz+esz )>accdb->shmem->partition_sz ) ) {
      ulong padded = direct_pad_sz( sz );
      ulong off    = allocate_next_write( accdb, padded );
      write_records( accdb, off, iov, 2UL*n, sz, padded, 0 );
      FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->disk_used_bytes, sz );
      fd_racesan_hook( "accdb_writeback:post_write" );
      FD_COMPILER_MFENCE();  /* the records before their offsets */
      for( ulong x=0UL; x<n; x++ ) {
        off_publish( accdb, &accdb->acc_pool[ line[ who[ x ] ]->acc_idx ], cidx[ who[ x ] ], off, rsz[ x ] );
        off += rsz[ x ];
      }
      n = 0UL; sz = 0UL;
    }
    if( k==cnt ) break;

    /* Queue the record: header, then the line's bytes */
    fd_accdb_accmeta_t const * m = &accdb->acc_pool[ line[ k ]->acc_idx ];
    uint mes = FD_ACCDB_DATA_ES( FD_VOLATILE_CONST( m->data ) );
    fd_memcpy( hdr[ n ].pubkey, m->key.pubkey, 32UL );
    hdr[ n ].size       = FD_ACCDB_DISK_SIZE( esz-sizeof(fd_accdb_disk_meta_t), FD_ACCDB_SIZE_EXEC( mes ) );
    hdr[ n ].generation = m->key.generation;
    hdr[ n ].lamports   = FD_VOLATILE_CONST( m->lamports );
    fd_memcpy( hdr[ n ].owner, line[ k ]->owner, 32UL );
    iov[ 2UL*n     ] = (struct iovec){ .iov_base = &hdr[ n ],     .iov_len = sizeof(fd_accdb_disk_meta_t) };
    iov[ 2UL*n+1UL ] = (struct iovec){ .iov_base = line[ k ]+1UL, .iov_len = esz-sizeof(fd_accdb_disk_meta_t) };
    rsz[ n ] = esz;
    who[ n ] = (uint)k;
    n++;
    sz += esz;
  }
}

/* line_reclaim is CLOCK, used by both the foreground and pre-eviction.
   It visits up to `visit` lines of class c and takes up to `want` (OWNED
   by us, empty) into out[].  Returns how many. */

static ulong
line_reclaim( fd_accdb_t * accdb,
              ulong        c,
              ulong        visit,
              ulong        want,
              uint *       out,
              int          pre ) {   /* the accdb tile: count as pre-evicted */
  fd_accdb_shmem_t *      shmem = accdb->shmem;
  ulong                   max_c = shmem->cache_class_max[ c ];
  uint                    cidx [ RECLAIM_MAX ];
  fd_accdb_cache_line_t * line [ RECLAIM_MAX ];
  uchar                   flag [ RECLAIM_MAX ];
  ulong                   cnt   = 0UL;
  ulong                   taken = 0UL;
  want = fd_ulong_min( want, RECLAIM_MAX );

  /* Take never-used lines first */
  ulong * init = &shmem->cache_class_init[ c ].val;
  while( taken<want && FD_VOLATILE_CONST( *init )<max_c ) {
    ulong idx = FD_ATOMIC_FETCH_AND_ADD( init, 1UL );
    if( FD_UNLIKELY( idx>=max_c ) ) { FD_ATOMIC_FETCH_AND_SUB( init, 1UL ); break; }
    if( line_grab( cache_line( accdb, c, idx ) ) ) out[ taken++ ] = FD_ACCDB_ACC_CIDX_PACK( (uint)c, (uint)idx );  /* (a CLOCK may have got it first) */
  }

  /* Claim: FREE lines are taken as is, SHARED ones once their hint is spent */
  for( ulong v=0UL; v<visit && taken+cnt<want; v++ ) {
    ulong                   idx = FD_ATOMIC_FETCH_AND_ADD( &shmem->clock_hand[ c ].val, 1UL ) % max_c;
    fd_accdb_cache_line_t * l   = cache_line( accdb, c, idx );
    uchar                   st  = FD_VOLATILE_CONST( l->state );
    if( st==FD_ACCDB_LINE_FREE ) {
      if( line_grab( l ) ) out[ taken++ ] = FD_ACCDB_ACC_CIDX_PACK( (uint)c, (uint)idx );
      continue;
    }
    if( st!=FD_ACCDB_LINE_SHARED ) continue;
    if( FD_VOLATILE_CONST( l->hot ) ) { FD_VOLATILE( l->hot ) = 0; continue; }  /* second chance */
    if( FD_ATOMIC_CAS( &l->state, FD_ACCDB_LINE_SHARED, FD_ACCDB_LINE_EVICTING )!=FD_ACCDB_LINE_SHARED ) continue;
    fd_racesan_hook( "accdb_reclaim:post_claim" );
    cidx[ cnt ] = FD_ACCDB_ACC_CIDX_PACK( (uint)c, (uint)idx );
    line[ cnt ] = l;
    cnt++;
  }
  if( !cnt ) return taken;

  /* Scan: held lines go back, still bound */
  line_scan( accdb, cidx, flag, cnt );
  FD_COMPILER_MFENCE();  /* ended holds' uses before our reuse */
  ulong n = 0UL;
  for( ulong k=0UL; k<cnt; k++ ) {
    if( FD_UNLIKELY( flag[ k ] ) ) { line_publish( line[ k ] ); continue; }
    cidx[ n ] = cidx[ k ];
    line[ n ] = line[ k ];
    n++;
  }
  if( !n ) return taken;

  /* Write back dirty lines.  UPDATING: an in-place commit got there
     first, so give the line back. */
  ulong dirty = 0UL;
  for( ulong k=0UL; k<n; k++ ) {
    ulong off = fd_accdb_acc_offset( &accdb->acc_pool[ line[ k ]->acc_idx ] );
    flag[ k ] = off==FD_ACCDB_OFF_DIRTY( cidx[ k ] );
    dirty += flag[ k ];
    if( FD_UNLIKELY( off==FD_ACCDB_OFF_UPDATING ) ) { line_publish( line[ k ] ); line[ k ] = NULL; }
  }
  if( dirty ) {
    line_writeback( accdb, cidx, line, flag, n );
    if( pre ) {
      accdb->metrics->accounts_preevicted                += dirty;
      accdb->metrics->accounts_preevicted_per_class[ c ] += dirty;
    } else {
      accdb->metrics->accounts_evicted                += dirty;
      accdb->metrics->accounts_evicted_per_class[ c ] += dirty;
    }
  }

  /* Unbind (an orphan has nothing to unbind) and take.  The word can
     change under us (the unlinked mark), so retry until it no longer
     names the line: a line is never reused while a word still binds it. */
  for( ulong k=0UL; k<n; k++ ) {
    if( FD_UNLIKELY( !line[ k ] ) ) continue;
    fd_accdb_accmeta_t * m = &accdb->acc_pool[ line[ k ]->acc_idx ];
    for(;;) {
      ulong d = FD_VOLATILE_CONST( m->data );
      if( !( FD_ACCDB_SIZE_CACHE_VALID( FD_ACCDB_DATA_ES( d ) ) && FD_ACCDB_DATA_CIDX( d )==cidx[ k ] ) ) break;
      fd_racesan_hook( "accdb_reclaim:pre_unbind" );
      if( FD_LIKELY( FD_ATOMIC_CAS( &m->data, d, FD_ACCDB_DATA( FD_ACCDB_ACC_CIDX_INVAL, FD_ACCDB_DATA_ES( d ) & ~FD_ACCDB_SIZE_CACHE_VALID_BIT ) )==d ) ) break;
    }
    line_seq_open( line[ k ] );
    FD_VOLATILE( line[ k ]->state ) = FD_ACCDB_LINE_OWNED;  /* a waiting holder reloads the word: unbound */
    out[ taken++ ] = cidx[ k ];
  }
  return taken;
}

/* Free lines.  Anyone may take a FREE line, so the free lists are only
   hints: a join's stash of lines it freed itself, and its ring per
   class, which pre-eviction fills.  A join with an empty ring sets the
   ring's hungry flag. */

static inline void
line_free( fd_accdb_t * accdb,
           uint         cidx ) {
  fd_accdb_cache_line_t * line = line_at( accdb, cidx );
  FD_COMPILER_MFENCE();  /* our use of the line before it is free */
  FD_VOLATILE( line->state ) = FD_ACCDB_LINE_FREE;
  ulong c = FD_ACCDB_ACC_CIDX_CLASS( cidx );
  if( FD_LIKELY( accdb->stash_cnt[ c ]<STASH_MAX ) ) accdb->stash[ c ][ accdb->stash_cnt[ c ]++ ] = cidx;
}

/* cache_free_ring wakes the accdb tile (rate-limited). */

static inline void
cache_free_ring( fd_accdb_t * accdb ) {
  if( FD_LIKELY( !accdb->sleep ) ) return;
  long now = fd_tickcount();
  if( FD_LIKELY( now-accdb->free_ring_ticks<FD_ACCDB_BG_RATE_TICKS ) ) return;
  accdb->free_ring_ticks = now;
  fd_sleep_ring( accdb->sleep, accdb->sleep_tile_id );
}

/* line_alloc_try takes a line of class c from the stash, the ring, or a
   CLOCK batch.  Returns INVAL if the batch found nothing. */

static uint
line_alloc_try( fd_accdb_t * accdb,
                ulong        c ) {
  /* Our own frees, newest first */
  while( accdb->stash_cnt[ c ] ) {
    uint cidx = accdb->stash[ c ][ --accdb->stash_cnt[ c ] ];
    if( FD_LIKELY( line_grab( line_at( accdb, cidx ) ) ) ) return cidx;
  }

  /* Hints from pre-eviction */
  fd_accdb_ring_t * r   = accdb->ring[ c ];
  uint              got = FD_ACCDB_ACC_CIDX_INVAL;
  for(;;) {
    uint * slot = &r->e[ r->c.cons%FD_ACCDB_RING_N ];
    uint   cidx = FD_VOLATILE_CONST( *slot );
    if( cidx==FD_ACCDB_ACC_CIDX_INVAL ) break;   /* empty */
    FD_VOLATILE( *slot ) = FD_ACCDB_ACC_CIDX_INVAL;
    FD_VOLATILE( r->c.cons ) = r->c.cons+1UL;  /* pre-eviction reads it to count our hints */
    if( FD_LIKELY( line_grab( line_at( accdb, cidx ) ) ) ) { got = cidx; break; }
  }
  if( FD_LIKELY( got!=FD_ACCDB_ACC_CIDX_INVAL ) ) return got;

  /* Ran out: ask pre-eviction for more, unless already asked */
  if( !FD_VOLATILE_CONST( r->p.hungry ) ) {
    FD_VOLATILE( r->p.hungry ) = 1UL;
    cache_free_ring( accdb );
  }

  /* Our own CLOCK batch: keep one, stash the rest */
  uint  batch[ RECLAIM_MAX ];
  ulong want = fd_accdb_cache_slot_sz[ c ]<RECLAIM_LARGE_SZ ? RECLAIM_FG : 1UL;
  ulong n    = line_reclaim( accdb, c, RECLAIM_MAX, want, batch, 0 );
  if( FD_UNLIKELY( !n ) ) return FD_ACCDB_ACC_CIDX_INVAL;
  for( ulong k=1UL; k<n; k++ ) line_free( accdb, batch[ k ] );
  return batch[ 0 ];
}

/* line_alloc takes a line of class c, retrying until one frees up (the
   caller's reservation guarantees one will). */

static uint
line_alloc( fd_accdb_t * accdb,
            ulong        c ) {
  for(;;) {
    uint cidx = line_alloc_try( accdb, c );
    if( FD_LIKELY( cidx!=FD_ACCDB_ACC_CIDX_INVAL ) ) return cidx;
    fd_racesan_hook( "accdb_alloc:retry" );
    FD_SPIN_PAUSE();
  }
}

/* Reservations.  Release keeps up to cred_max of a join's reserved
   lines as idle credits (all joins together hold at most half a class),
   and acquire spends those before the shared counter.  A failed
   reservation steals every join's idle credits back. */

static inline int
res_tracked( fd_accdb_t const * accdb,
             ulong              c ) {
  return accdb->res_limit[ c ]!=ULONG_MAX;
}

static inline int
res_take( fd_accdb_t * accdb,
          ulong        c,
          ulong        n ) {
  /* Try local credits */
  ulong * cred = &accdb->cred[ c ];
  for( ulong v=FD_VOLATILE_CONST( *cred ); v>=n; ) {
    ulong seen = FD_ATOMIC_CAS( cred, v, v-n );
    if( FD_LIKELY( seen==v ) ) return 1;
    v = seen;
  }

  /* Try shared credits */
  ulong * used = &accdb->shmem->cache_class_used[ c ].val;
  if( FD_LIKELY( FD_ATOMIC_ADD_AND_FETCH( used, n )<=accdb->res_limit[ c ] ) ) return 1;
  FD_ATOMIC_FETCH_AND_SUB( used, n );
  return 0;
}

static inline void
res_give( fd_accdb_t * accdb,
          ulong        c,
          ulong        n ) {
  if( FD_UNLIKELY( !n ) ) return;
  ulong * cred = &accdb->cred[ c ];
  ulong   max  = accdb->cred_max[ c ];
  if( FD_LIKELY( FD_ATOMIC_ADD_AND_FETCH( cred, n )<=max ) ) return;

  /* Over the cap: give the surplus back to the shared counter */
  for( ulong v=FD_VOLATILE_CONST( *cred ); v>max; ) {
    ulong seen = FD_ATOMIC_CAS( cred, v, max );
    if( FD_LIKELY( seen==v ) ) { FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->cache_class_used[ c ].val, v-max ); return; }
    v = seen;
  }
}

static void
res_steal( fd_accdb_t * accdb,
           ulong        c ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;
  ulong joiner_cnt = fd_ulong_min( FD_VOLATILE_CONST( shmem->joiner_cnt ), FD_ACCDB_MAX_JOINERS );
  for( ulong j=0UL; j<joiner_cnt; j++ ) {
    ulong * cred = &shmem->join_cred[ j ].val[ c ];
    if( FD_LIKELY( !FD_VOLATILE_CONST( *cred ) ) ) continue;
    ulong s = FD_ATOMIC_XCHG( cred, 0UL );
    if( s ) FD_ATOMIC_FETCH_AND_SUB( &shmem->cache_class_used[ c ].val, s );
  }
}

/* epoch_drained returns 1 if every joiner's published epoch exceeds
   tag, meaning all readers that were active at epoch=tag have since
   exited their critical sections. */

static int
epoch_drained( fd_accdb_t * accdb,
               ulong        tag ) {
  ulong joiner_cnt = FD_VOLATILE_CONST( accdb->shmem->joiner_cnt );
  for( ulong t=0UL; t<joiner_cnt; t++ ) {
    if( FD_VOLATILE_CONST( accdb->shmem->joiner_epochs[ t ].val )<=tag ) return 0;
  }
  for( ulong t=0UL; t<accdb->external_epoch_cnt; t++ ) {
    if( FD_VOLATILE_CONST( *accdb->external_epoch_slots[ t ] )<=tag ) return 0;
  }
  return 1;
}

/* drain_deferred_frees releases the accs and fork slots retired by the
   last request pass, once its epoch has drained (checked by the
   caller).  Must run before the next batch is created. */

static void
drain_deferred_frees( fd_accdb_t * accdb ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;
  if( FD_UNLIKELY( shmem->deferred_fork_head.val!=USHORT_MAX ) ) {
    fork_pool_release_chain( accdb->fork_shmem_pool,
                             fork_pool_ele( accdb->fork_shmem_pool, shmem->deferred_fork_head.val ),
                             fork_pool_ele( accdb->fork_shmem_pool, shmem->deferred_fork_tail.val ) );
    shmem->deferred_fork_head = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
    shmem->deferred_fork_tail = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
  }

  uint head_idx = shmem->deferred_acc_head;
  if( FD_LIKELY( head_idx==UINT_MAX ) ) return;

  /* All readers that could have been holding a captured pointer to any
     of these accs at unlink time have now exited their epoch sections.
     The stack is already linked through map.next, the acc_pool link, so
     it goes back to the pool as one chain, head to tail. */
  uint tail_idx = shmem->deferred_acc_tail;
  FD_TEST( (ulong)head_idx<acc_pool_ele_max( accdb->acc_pool_join ) );
  FD_TEST( (ulong)tail_idx<acc_pool_ele_max( accdb->acc_pool_join ) );
  acc_pool_release_chain( accdb->acc_pool_join, &accdb->acc_pool[ head_idx ], &accdb->acc_pool[ tail_idx ] );
  shmem->deferred_acc_head = UINT_MAX;
  shmem->deferred_acc_tail = UINT_MAX;
  FD_ATOMIC_FETCH_AND_SUB( &shmem->acc_live, shmem->deferred_acc_cnt );
  shmem->deferred_acc_cnt  = 0UL;
}

/* deferred_acc_append pushes an acc that acc_unlink spliced out of its
   chain onto the deferred stack, for release once its epoch drains.
   T2 is the sole writer.

   The stack is linked through map.next.  A concurrent chain walker may
   still be standing on the acc and about to follow map.next, so the
   acc is marked unlinked first: walkers load map.next, then the size
   word, and restart from the chain head on seeing the mark
   (fd_accdb_acc_unlinked).  TSO keeps the two stores in order, so a
   walker that read the stack link also sees the mark.  A walker that
   read the old link (before the mark) follows the acc's chain successor,
   which is either still linked or itself marked.

   The mark is an atomic OR of the whole data word: every change to the
   word is a 64-bit store, CAS or RMW (see "Data word").  A racing
   evictor's or cold load's CAS then fails and retries with the mark.

   The stack links are acc_pool links (map.next is the pool's POOL_NEXT),
   so drain_deferred_frees releases the stack as is.  The first acc
   pushed onto an empty stack stays its bottom, so it is the tail. */
static inline void
deferred_acc_append( fd_accdb_t * accdb,
                     uint         acc_idx ) {
  fd_accdb_shmem_t *   shmem   = accdb->shmem;
  fd_accdb_accmeta_t * accmeta = &accdb->acc_pool[ acc_idx ];
  FD_ATOMIC_FETCH_AND_OR( &accmeta->data, FD_ACCDB_DATA( 0U, FD_ACCDB_SIZE_UNLINKED_BIT ) );
  fd_racesan_hook( "accdb_defer:post_mark" );
  FD_COMPILER_MFENCE();  /* the mark before the stack link */
  FD_VOLATILE( accmeta->map.next ) = shmem->deferred_acc_head;
  if( shmem->deferred_acc_head==UINT_MAX ) shmem->deferred_acc_tail = acc_idx;
  shmem->deferred_acc_head = acc_idx;
  shmem->deferred_acc_cnt++;
}

/* acc_unlink removes a version from its chain and sets its offset DEAD.
   Its line, if any, ages out clean.  Only the accdb tile removes, and
   inserts touch only the head: CAS the head, or else store into the
   predecessor. */

static inline void
acc_splice( fd_accdb_t * accdb,
            uint         map_idx,
            uint         acc_idx ) {
  fd_accdb_accmeta_t * meta = &accdb->acc_pool[ acc_idx ];
  uint                 next = FD_VOLATILE_CONST( meta->map.next );
  uint *               head = &accdb->acc_map[ map_idx ];
  if( FD_UNLIKELY( FD_VOLATILE_CONST( *head )!=acc_idx || FD_ATOMIC_CAS( head, acc_idx, next )!=acc_idx ) ) {
    uint prev = FD_VOLATILE_CONST( *head );
    for( uint cur; (cur=FD_VOLATILE_CONST( accdb->acc_pool[ prev ].map.next ))!=acc_idx; ) prev = cur;
    FD_VOLATILE( accdb->acc_pool[ prev ].map.next ) = next;
  }
  fd_racesan_hook( "accdb_acc_unlink:post_splice" );
}

/* acc_unlink also returns the offset it replaced (the version's last
   record, or DIRTY / UPDATING). */

static inline ulong
acc_unlink( fd_accdb_t * accdb,
            uint         map_idx,
            uint         acc_idx ) {
  fd_accdb_accmeta_t * meta = &accdb->acc_pool[ acc_idx ];
  acc_splice( accdb, map_idx, acc_idx );

  /* Free its record */
  ulong old = off_swap( accdb, meta, FD_ACCDB_OFF_DEAD, FD_ACCDB_DATA_ES( FD_VOLATILE_CONST( meta->data ) ) );
  FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->accounts_total, 1UL );
  accdb->metrics->accounts_deleted++;
  return old;
}

/* fork_slot_defer chains a retired fork pool slot onto the deferred
   fork chain.  The slot is released only after concurrent readers that
   could still hold its fork ID (via root_fork_id or descends_set) have
   exited.  Stale descends_set bits naming the slot are cleared by
   fd_accdb_attach_child when the slot is reused. */

static inline void
fork_slot_defer( fd_accdb_t *       accdb,
                 fd_accdb_fork_id_t fork_id ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;
  if( shmem->deferred_fork_tail.val!=USHORT_MAX ) fork_pool_ele( accdb->fork_shmem_pool, shmem->deferred_fork_tail.val )->pool.next = fork_pool_private_cidx( (ulong)fork_id.val );
  else                                            shmem->deferred_fork_head = fork_id;
  shmem->deferred_fork_tail = fork_id;
}

/* chunk_list_release returns the chunk list at head to the pool.  The
   list links double as the pool's free list links.  If tail is NULL,
   walk the list to find its tail and count its chunks. */

static void
chunk_list_release( fd_accdb_t *       accdb,
                    uint               head,
                    fd_accdb_chunk_t * tail,
                    ulong              cnt ) {
  if( head==UINT_MAX ) return;
  fd_accdb_chunk_t * first = chunk_pool_ele( accdb->chunk_pool, (ulong)head );
  if( !tail ) {
    tail = first;
    cnt  = 1UL;
    for( ; tail->next!=UINT_MAX; cnt++ ) tail = chunk_pool_ele( accdb->chunk_pool, (ulong)tail->next );
  }
  chunk_pool_release_chain( accdb->chunk_pool, first, tail );
  FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->chunks_used, cnt );
}

static void
fork_list_append( fd_accdb_t *            accdb,
                  fd_accdb_fork_shmem_t * fork,
                  uint                    acc_idx ) {
  fd_accdb_chunk_t * fresh = NULL;
  for(;;) {
    uint head = FD_VOLATILE_CONST( fork->chunk_head );
    if( FD_LIKELY( head!=UINT_MAX ) ) {
      fd_accdb_chunk_t * chunk = chunk_pool_ele( accdb->chunk_pool, (ulong)head );
      uint slot = FD_ATOMIC_FETCH_AND_ADD( &chunk->cnt, 1U );
      if( FD_LIKELY( slot<FD_ACCDB_CHUNK_ACC_MAX ) ) {
        chunk->acc_idx[ FD_ACCDB_CHUNK_ACC_MAX-1UL-slot ] = acc_idx;
        if( FD_UNLIKELY( fresh ) ) chunk_pool_release( accdb->chunk_pool, fresh );
        return;
      }
      if( FD_VOLATILE_CONST( fork->chunk_head )!=head ) continue;
    }

    if( !fresh ) {
      fresh = chunk_pool_acquire( accdb->chunk_pool );
      if( FD_UNLIKELY( !fresh ) ) FD_LOG_ERR(( "accounts database fork list chunk pool exhausted" ));
      fresh->cnt = 1U;
      fresh->acc_idx[ FD_ACCDB_CHUNK_ACC_MAX-1UL ] = acc_idx;
    }
    fresh->next = head;
    uint fresh_idx = (uint)chunk_pool_idx( accdb->chunk_pool, fresh );
    if( FD_LIKELY( FD_ATOMIC_CAS( &fork->chunk_head, head, fresh_idx )==head ) ) {
      FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->chunks_used, 1UL );
      return;
    }
  }
}

/* chain_prewalk prefetches the hash chain walks of the cnt (at most
   CHAIN_PREWALK_W) accs in acc_idx in lock-step, over the span the
   caller will walk.  Read only.  Fills map_idxs[]. */

#define CHAIN_PREWALK_W (16UL)

static void
chain_prewalk( fd_accdb_t * accdb,
               uint const * acc_idx,
               ulong        cnt,
               int          purge,
               uint *       map_idxs ) {
  uint cur[ CHAIN_PREWALK_W ];

  for( ulong i=0UL; i<cnt; i++ ) __builtin_prefetch( &accdb->acc_pool[ acc_idx[ i ] ], 0, 3 );
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_accdb_accmeta_t const * acc = &accdb->acc_pool[ acc_idx[ i ] ];
    map_idxs[ i ] = (uint)(fd_hash32( acc->key.pubkey, accdb->shmem->seed ) & (accdb->shmem->chain_cnt-1UL));
    if( purge ) __builtin_prefetch( &accdb->acc_map[ map_idxs[ i ] ], 1, 3 );
  }
  for( ulong i=0UL; i<cnt; i++ ) {  /* a purge walks from the head to its version; a root, from its version on */
    if( purge ) cur[ i ] = FD_VOLATILE_CONST( accdb->acc_map[ map_idxs[ i ] ] );
    else        cur[ i ] = FD_VOLATILE_CONST( accdb->acc_pool[ acc_idx[ i ] ].map.next );
  }

  for(;;) {
    ulong live = 0UL;
    for( ulong i=0UL; i<cnt; i++ ) {
      if( cur[ i ]==UINT_MAX || ( purge && cur[ i ]==acc_idx[ i ] ) ) continue;
      cur[ i ] = FD_VOLATILE_CONST( accdb->acc_pool[ cur[ i ] ].map.next );
      live++;
    }
    if( !live ) break;
  }
}

static void
purge_inner( fd_accdb_t *       accdb,
             fd_accdb_fork_id_t fork_id ) {
  fd_accdb_fork_t * fork = &accdb->fork_pool[ fork_id.val ];

  fd_accdb_fork_id_t child = fork->shmem->child_id;
  while( child.val!=USHORT_MAX ) {
    fd_accdb_fork_id_t next = accdb->fork_pool[ child.val ].shmem->sibling_id;
    purge_inner( accdb, child );
    child = next;
  }

  fd_accdb_chunk_t * tail      = NULL;
  ulong              list_cnt  = 0UL;
  uint               chunk_idx = fork->shmem->chunk_head;
  while( chunk_idx!=UINT_MAX ) {
    fd_accdb_chunk_t * chunk = chunk_pool_ele( accdb->chunk_pool, (ulong)chunk_idx );
    ulong        chunk_cnt;
    uint const * accs = fd_accdb_chunk_accs( chunk, &chunk_cnt );
    for( ulong off=0UL; off<chunk_cnt; off+=CHAIN_PREWALK_W ) {
      ulong cnt = fd_ulong_min( CHAIN_PREWALK_W, chunk_cnt-off );
      uint  map_idxs[ CHAIN_PREWALK_W ];
      chain_prewalk( accdb, accs+off, cnt, 1, map_idxs );
      for( ulong w=0UL; w<cnt; w++ ) {
        uint acc_idx     = accs[ off+w ];
        uint acc_map_idx = map_idxs[ w ];

        fd_racesan_hook( "accdb_purge:pre_unlink" );
        acc_unlink( accdb, acc_map_idx, acc_idx );
        deferred_acc_append( accdb, acc_idx );
      }
    }
    list_cnt++;
    tail      = chunk;
    chunk_idx = chunk->next;
  }
  chunk_list_release( accdb, fork->shmem->chunk_head, tail, list_cnt );
  fork->shmem->chunk_head = UINT_MAX;

  fork_slot_defer( accdb, fork_id );
}

/* loc_retire_resident retires a displaced or tombstoned RESIDENT
   accmeta (not linked in U).  Frees its disk record via off_swap(DEAD);
   on the accdb tile (on_t2==1) pushes it onto the EBR deferred stack,
   otherwise leaves OFF_DEAD for background_evict to EBR-retire. */

static void
loc_retire_resident( fd_accdb_t * accdb,
                     uint         acc_idx,
                     int          on_t2 ) {
  fd_accdb_accmeta_t * m = &accdb->acc_pool[ acc_idx ];
  off_swap( accdb, m, FD_ACCDB_OFF_DEAD, FD_ACCDB_DATA_ES( FD_VOLATILE_CONST( m->data ) ) );
  FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->accounts_total, 1UL );
  accdb->metrics->accounts_deleted++;
  if( FD_LIKELY( on_t2 ) ) deferred_acc_append( accdb, acc_idx );
}

/* loc_swap_slot atomically replaces slot's word with RESIDENT(new_idx)
   (or claims BUSY and frees slot if new_idx==UINT_MAX, a tombstone),
   returning the exact displaced word so any racing promote is cleanly
   retired without leaking its accmeta or double-freeing disk bytes. */

static ulong
loc_swap_slot( fd_accdb_t *       accdb,
               fd_accdb_loc_key_t key,
               ulong *            slot,
               uint               new_idx ) {
  ulong old_w;
  for(;;) {
    old_w = FD_VOLATILE_CONST( *slot );
    if( FD_UNLIKELY( fd_accdb_loc_slot_busy( old_w ) ) ) { FD_SPIN_PAUSE(); continue; }
    ulong nxt = ( new_idx==UINT_MAX ) ? ( old_w | FD_ACCDB_LOC_BUSY_BIT )
                                      : fd_accdb_loc_slot_with_resident( old_w, new_idx );
    if( FD_LIKELY( FD_ATOMIC_CAS( slot, old_w, nxt )==old_w ) ) break;
  }
  if( FD_UNLIKELY( new_idx==UINT_MAX ) ) {
    fd_accdb_loc_free( accdb->loc, key, slot );
    FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->loc_used, 1UL );
  }
  return old_w;
}

/* root_one_loc roots one version (root_level, U+L mode).  Publishes
   RESIDENT(new_acc_idx) into L (or frees L on tombstone) BEFORE
   splicing new_acc_idx out of U, so concurrent readers on descendants
   never miss the version.  Displaced old rooted versions (either
   RESIDENT or DISK) are retired cleanly. */

static void
root_one_loc( fd_accdb_t *            accdb,
              fd_accdb_fork_t const * fork,
              fd_accdb_fork_t const * parent_fork,
              uint                    new_acc_idx,
              uint                    acc_map_idx ) {
  (void)fork;
  (void)parent_fork;
  fd_accdb_accmeta_t const * new_acc   = &accdb->acc_pool[ new_acc_idx ];
  fd_accdb_loc_key_t         key       = fd_accdb_loc_key( accdb->loc, new_acc->key.pubkey );
  int                        tombstone = ( new_acc->lamports==0UL );

  ulong * slot   = NULL;
  ulong   old_w  = FD_ACCDB_LOC_FREE;
  ulong   old_sz = 0UL;
  uint    old_a  = UINT_MAX;
  fd_accdb_disk_meta_t hdr;

  /* Incremental snapshot load hint (stored in cache_region[0] while
     loc_hint_active is set) avoids an L scan + header read. */
  if( FD_UNLIKELY( FD_VOLATILE_CONST( accdb->shmem->loc_hint_active ) ) ) {
    uint * hints = (uint *)accdb->cache[ 0 ];
    uint   hint  = hints[ 2UL*new_acc_idx     ];
    uint   hsize = hints[ 2UL*new_acc_idx+1UL ];
    hints[ 2UL*new_acc_idx ] = UINT_MAX;
    if( FD_LIKELY( hint!=UINT_MAX && (ulong)hint<fd_accdb_loc_slot_cnt( accdb->loc ) ) ) {
      ulong * s = fd_accdb_loc_slot_at( accdb->loc, hint );
      ulong   w = FD_VOLATILE_CONST( *s );
      if( FD_LIKELY( w!=FD_ACCDB_LOC_FREE && !fd_accdb_loc_slot_resident( w ) &&
                     ( ( w>>FD_ACCDB_LOC_TAG_SHIFT ) & FD_ACCDB_LOC_TAG_MASK )==key.tag ) ) {
        slot   = s;
        old_w  = w;
        old_sz = (ulong)hsize;
        FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->loc_root_hint_hit, 1UL );
      }
    }
  }
  if( FD_LIKELY( !slot ) ) {
    slot = loc_find_key( accdb, key, new_acc->key.pubkey, &old_w, &hdr, &old_a );
    if( slot && old_a==UINT_MAX ) old_sz = rec_sz( hdr.size );
  }

  /* 1. Publish into L first (or free on tombstone). */
  ulong displaced = FD_ACCDB_LOC_FREE;
  if( slot ) {
    displaced = loc_swap_slot( accdb, key, slot, tombstone ? UINT_MAX : new_acc_idx );
  } else if( !tombstone ) {
    slot = fd_accdb_loc_insert( accdb->loc, key, FD_ACCDB_LOC_RESIDENT_BIT | (ulong)new_acc_idx );
    if( FD_UNLIKELY( !slot ) ) FD_LOG_ERR(( "accounts database location table is full, increase [accounts.max_accounts], current value is %lu", accdb->shmem->max_accounts ));
    FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->loc_used, 1UL );
  }
  FD_HW_MFENCE();   /* L visible before splicing new_acc_idx out of U */

  /* 2. Remove new_acc_idx from U.  If live, it stays alive as L's
     resident descriptor (map.next is untouched so concurrent U walkers
     continue safely); if tombstone, unlink and retire it. */
  if( FD_UNLIKELY( tombstone ) ) {
    acc_unlink( accdb, acc_map_idx, new_acc_idx );
    deferred_acc_append( accdb, new_acc_idx );
  } else {
    acc_splice( accdb, acc_map_idx, new_acc_idx );
  }

  /* 3. Retire the exact displaced rooted version (if any). */
  if( displaced!=FD_ACCDB_LOC_FREE ) {
    if( fd_accdb_loc_slot_resident( displaced ) ) {
      loc_retire_resident( accdb, fd_accdb_loc_slot_acc_idx( displaced ), 1 );
    } else {
      loc_free_rec( accdb, fd_accdb_loc_slot_off( displaced ), old_sz );
    }
  }
}

/* root_level roots fork_id, the only child of the current root,
   on the accdb tile.  Siblings were detached by fd_accdb_advance_root
   and purged by background_requests. */

static void
root_level( fd_accdb_t *       accdb,
            fd_accdb_fork_id_t fork_id ) {
  fd_accdb_fork_t * fork = &accdb->fork_pool[ fork_id.val ];
  FD_TEST( fork->shmem->parent_id.val==accdb->shmem->root_fork_id.val );
  FD_TEST( fork->shmem->sibling_id.val==USHORT_MAX );

  fd_accdb_fork_t * parent_fork = &accdb->fork_pool[ fork->shmem->parent_id.val ];

  /* And for any accounts which were updated in the newly rooted slot,
     we will now never need to access any older version, so we can
     discard any slots earlier than the one we are rooting. */
  fd_accdb_chunk_t * tail      = NULL;
  ulong              list_cnt  = 0UL;
  uint               chunk_idx = fork->shmem->chunk_head;
  while( chunk_idx!=UINT_MAX ) {
    fd_accdb_chunk_t * chunk = chunk_pool_ele( accdb->chunk_pool, (ulong)chunk_idx );
    ulong        chunk_cnt;
    uint const * accs = fd_accdb_chunk_accs( chunk, &chunk_cnt );
    for( ulong off=0UL; off<chunk_cnt; off+=CHAIN_PREWALK_W ) {
      ulong cnt = fd_ulong_min( CHAIN_PREWALK_W, chunk_cnt-off );
      uint  map_idxs[ CHAIN_PREWALK_W ];
      chain_prewalk( accdb, accs+off, cnt, 0, map_idxs );
      for( ulong w=0UL; w<cnt; w++ ) {
        uint                       new_acc_idx = accs[ off+w ];
        fd_accdb_accmeta_t const * new_acc     = &accdb->acc_pool[ new_acc_idx ];
        uint acc_map_idx = map_idxs[ w ];

        delta_insert( accdb, new_acc->key.pubkey );

        /* Unlink every older version this fork could see: they are all
           behind new_acc (everything ahead of it was prepended by a
           non-ancestor fork). */
        FD_TEST( new_acc->key.generation==fork->shmem->generation && fd_accdb_acc_fork_id( new_acc )==fork_id.val );
#if FD_TMPL_USE_HANDHOLDING
        uint chk = FD_VOLATILE_CONST( accdb->acc_map[ acc_map_idx ] );
        while( !loc_on( accdb ) && chk!=UINT_MAX && chk!=new_acc_idx ) {
          fd_accdb_accmeta_t const * ahead = &accdb->acc_pool[ chk ];
          FD_TEST( !( (ahead->key.generation<=parent_fork->shmem->generation || descends_set_test( fork->descends, fd_accdb_acc_fork_id(ahead) ) ) && !memcmp( new_acc->key.pubkey, ahead->key.pubkey, 32UL ) ) );
          chk = FD_VOLATILE_CONST( ahead->map.next );
        }
        FD_TEST( loc_on( accdb ) || chk==new_acc_idx );
#endif
        if( FD_UNLIKELY( loc_on( accdb ) ) ) {
          root_one_loc( accdb, fork, parent_fork, new_acc_idx, acc_map_idx );
          continue;
        }

        uint acc = FD_VOLATILE_CONST( new_acc->map.next );
        while( acc!=UINT_MAX ) {
          fd_accdb_accmeta_t const * cur_acc = &accdb->acc_pool[ acc ];
          uint next = FD_VOLATILE_CONST( cur_acc->map.next );
          if( FD_LIKELY( (cur_acc->key.generation<=parent_fork->shmem->generation || descends_set_test( fork->descends, fd_accdb_acc_fork_id(cur_acc) ) ) && !memcmp( new_acc->key.pubkey, cur_acc->key.pubkey, 32UL ) ) ) {
            fd_racesan_hook( "accdb_advance:pre_unlink" );
            acc_unlink( accdb, acc_map_idx, acc );
            deferred_acc_append( accdb, acc );
          }
          acc = next;
        }

        /* If the newly rooted version is a tombstone (lamports==0, e.g.
           account was closed), drop it from the index too: no fork can
           reach it anymore, and keeping it around just wastes a hash
           slot and the disk bytes it occupies. */
        if( FD_UNLIKELY( new_acc->lamports==0UL ) ) {
          acc_unlink( accdb, acc_map_idx, new_acc_idx );
          deferred_acc_append( accdb, new_acc_idx );
        }
      }
    }
    list_cnt++;
    tail      = chunk;
    chunk_idx = chunk->next;
  }
  chunk_list_release( accdb, fork->shmem->chunk_head, tail, list_cnt );
  chunk_list_release( accdb, parent_fork->shmem->chunk_head, NULL, 0UL );

  fork->shmem->chunk_head        = UINT_MAX;
  parent_fork->shmem->chunk_head = UINT_MAX;

  /* Retire the old root.  Its accounts stay visible through the
     generation <= root_generation fast path.  A reader that loaded the
     old root_fork_id may still read its slot, so the slot is released
     only after the epoch bump that ends the pass drains. */
  fork_slot_defer( accdb, fork->shmem->parent_id );

  fd_racesan_hook( "accdb_advance:pre_publish_root" );
  FD_COMPILER_MFENCE();
  FD_VOLATILE( accdb->shmem->root_fork_id ) = fork_id;
  FD_COMPILER_MFENCE();
  fd_racesan_hook( "accdb_advance:post_publish_root" );
}

int
fd_accdb_requests_pending( fd_accdb_t const * accdb ) {
  fd_accdb_req_t  req  = { .u = FD_VOLATILE_CONST( accdb->shmem->req.u  ) };
  fd_accdb_done_t done = { .u = FD_VOLATILE_CONST( accdb->shmem->done.u ) };
  return done.root_gen!=req.root_gen || done.purge_seq!=req.purge_seq || done.retiring;
}

void
fd_accdb_advance_root( fd_accdb_t *       accdb,
                       fd_accdb_fork_id_t fork_id ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;
  FD_CHECK_CRIT( fd_accdb_snapshot_sync_state( &shmem->snapshot_sync )!=FD_ACCDB_SNAPSHOT_SYNC_RUNNING,
                 "fd_accdb_advance_root called during snapshot production" );

  /* The caller roots sequentially: fork_id is a child of the last
     requested root. */
  fd_accdb_req_t    req  = shmem->req;
  fd_accdb_fork_t * fork = &accdb->fork_pool[ fork_id.val ];
  fd_accdb_fork_id_t parent_id = fork->shmem->parent_id;
  FD_CHECK_CRIT( parent_id.val!=USHORT_MAX && accdb->fork_pool[ parent_id.val ].shmem->generation==req.root_gen, "advance_root target is not a child of the root" );

  /* Detach the competing siblings for purging.  The parent is left with
     fork_id as its only child, which is how the accdb tile finds the
     next level to root.  The purges and the root are published in one
     request, and the accdb tile applies a request's purges first. */
  fd_accdb_fork_shmem_t * parent = accdb->fork_pool[ parent_id.val ].shmem;
  fd_accdb_fork_id_t child = parent->child_id;
  while( child.val!=USHORT_MAX ) {
    fd_accdb_fork_id_t next = accdb->fork_pool[ child.val ].shmem->sibling_id;
    if( child.val!=fork_id.val ) {
      accdb->fork_pool[ child.val ].shmem->parent_id  = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
      accdb->fork_pool[ child.val ].shmem->sibling_id = req.purge_fork;
      req.purge_fork = child;
      req.purge_seq++;
    }
    child = next;
  }
  fork->shmem->sibling_id = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
  parent->child_id        = fork_id;

  req.root_gen = fork->shmem->generation;
  publish_req( accdb, req );
}

void
fd_accdb_purge( fd_accdb_t *       accdb,
                fd_accdb_fork_id_t fork_id ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;

  /* Live forks that do not descend from the requested root are the
     root and its ancestors, which are older.  A fork newer than the
     root has a parent (unless it was already purged). */
  fd_accdb_req_t          req  = shmem->req;
  fd_accdb_fork_shmem_t * fork = accdb->fork_pool[ fork_id.val ].shmem;
  FD_CHECK_CRIT( shmem->root_fork_id.val!=USHORT_MAX, "purge before the root fork exists" );
  FD_CHECK_CRIT( fork->generation>req.root_gen, "purge target is the root or its ancestor" );
  fd_accdb_fork_id_t parent_id = fork->parent_id;
  FD_CHECK_CRIT( parent_id.val!=USHORT_MAX, "purge target was already purged" );

  fd_accdb_fork_shmem_t * parent = accdb->fork_pool[ parent_id.val ].shmem;
  fd_accdb_fork_id_t      next   = fork->sibling_id;
  if( parent->child_id.val==fork_id.val ) {
    parent->child_id = next;
  } else {
    fd_accdb_fork_shmem_t * prev = accdb->fork_pool[ parent->child_id.val ].shmem;
    while( prev->sibling_id.val!=fork_id.val ) prev = accdb->fork_pool[ prev->sibling_id.val ].shmem;
    prev->sibling_id = next;
  }

  fork->parent_id  = (fd_accdb_fork_id_t){ .val = USHORT_MAX };
  fork->sibling_id = req.purge_fork;
  req.purge_fork   = fork_id;
  req.purge_seq++;
  publish_req( accdb, req );
}

/* background_release releases the retired batch once every reader
   that could still reference it has exited.  Does not wait.  Returns
   1 if no batch is held afterwards. */

static int
background_release( fd_accdb_t * accdb ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;
  fd_accdb_done_t    done  = shmem->done;
  if( FD_LIKELY( !done.retiring ) ) return 1;
  if( FD_UNLIKELY( !epoch_drained( accdb, shmem->deferred_epoch ) ) ) return 0;
  drain_deferred_frees( accdb );
  fd_racesan_hook( "accdb_release:pre_done" );
  done.retiring = 0U;
  FD_COMPILER_MFENCE();
  FD_VOLATILE( shmem->done.u ) = done.u;
  FD_COMPILER_MFENCE();
  return 1;
}

/* background_requests applies the root and purge requests published
   since the last pass, then retires everything they unlinked as one
   batch.  Returns 1 if it did any work.

   A request's purges are applied before its root, and fd_accdb_advance_root
   requests a level's sibling purges together with the level, so no
   losing sibling is visible through the generation fast path. */

static int
background_requests( fd_accdb_t * accdb ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;

  /* One batch is held at a time.  Until it is released, requests wait
     and the tile keeps doing other work. */
  if( FD_UNLIKELY( !background_release( accdb ) ) ) return 0;

  fd_accdb_req_t  req  = { .u = FD_VOLATILE_CONST( shmem->req.u ) };
  fd_accdb_done_t done = shmem->done;
  if( FD_LIKELY( done.root_gen==req.root_gen && done.purge_seq==req.purge_seq ) ) return 0;
  FD_COMPILER_MFENCE();

  /* The newest purge_cnt forks of the chain are the ones not yet
     applied.  Each still holds its slot, so the links are intact. */
  ulong              purge_cnt = (ushort)( req.purge_seq-done.purge_seq );
  fd_accdb_fork_id_t purge     = req.purge_fork;
  for( ulong i=0UL; i<purge_cnt; i++ ) {
    fd_accdb_fork_id_t next = accdb->fork_pool[ purge.val ].shmem->sibling_id;
    purge_inner( accdb, purge );
    purge = next;
  }
  done.purge_seq = req.purge_seq;

  for(;;) {
    fd_accdb_fork_shmem_t const * root = accdb->fork_pool[ shmem->root_fork_id.val ].shmem;
    done.root_gen = root->generation;
    if( done.root_gen==req.root_gen ) break;
    FD_TEST( done.root_gen<req.root_gen );
    root_level( accdb, root->child_id );
  }

  /* One grace period for everything unlinked or retired in this pass. */
  if( FD_LIKELY( shmem->deferred_acc_head!=UINT_MAX || shmem->deferred_fork_head.val!=USHORT_MAX ) ) {
    shmem->deferred_epoch = FD_ATOMIC_FETCH_AND_ADD( &shmem->epoch, 1UL );
    done.retiring         = 1U;
  }

  fd_racesan_hook( "accdb_requests:pre_done" );
  FD_COMPILER_MFENCE();
  FD_VOLATILE( shmem->done.u ) = done.u;
  FD_COMPILER_MFENCE();
  return 1;
}

ulong
fd_accdb_snapshot_reserve_write( fd_accdb_t * accdb,
                                 ulong        sz,
                                 ulong        dead_tail_sz ) {
  FD_TEST( sz && sz<=accdb->shmem->partition_sz && dead_tail_sz<=sz );
  ulong off = allocate_next_write( accdb, sz );
  if( dead_tail_sz ) fd_accdb_shmem_bytes_freed( accdb->shmem, off+sz-dead_tail_sz, dead_tail_sz );
  return off;
}

/* Compaction write allocation.  Single-threaded: only the compaction
   tile calls these, so the compaction write heads do not need atomic
   fetch-and-add.  dest_layer is the target layer (1..N-1). */

static inline ulong
allocate_next_compaction_write( fd_accdb_t * accdb,
                                ulong        sz,
                                ulong        dest_layer ) {
  accdb_offset_t offset = accdb->shmem->whead[ dest_layer ];
  if( FD_UNLIKELY( !accdb->shmem->has_partition[ dest_layer ] ||
                    packed_partition_offset( &offset )+sz>accdb->shmem->partition_sz ) ) {
    change_partition( accdb, &offset, &accdb->shmem->whead[ dest_layer ], &accdb->shmem->has_partition[ dest_layer ], (uchar)dest_layer );
    offset = accdb->shmem->whead[ dest_layer ];
  }
  accdb->shmem->whead[ dest_layer ].val += sz;
  FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->disk_current_bytes, sz );
  ulong file_offset = packed_partition_file_offset( &offset, accdb->shmem->partition_sz );
  fd_accdb_partition_write_bump( accdb, packed_partition_idx( &offset ), sz, 1UL );
  return file_offset;
}

/* loc_compact_move moves L slot (DISK(src) or RESIDENT(a) at src) to
   dst (compaction, the accdb tile).  Handles a concurrent reader
   promoting DISK(src) -> RESIDENT(a) between scan and CAS.  Returns 1
   if moved, 0 if the slot no longer names src. */

static int
loc_compact_move( fd_accdb_t * accdb,
                  ulong *      slot,
                  ulong        src,
                  ulong        dst ) {
  for(;;) {
    ulong w = FD_VOLATILE_CONST( *slot );
    if( FD_UNLIKELY( w==FD_ACCDB_LOC_FREE ) ) return 0;
    if( fd_accdb_loc_slot_resident( w ) ) {
      fd_accdb_accmeta_t * m      = &accdb->acc_pool[ fd_accdb_loc_slot_acc_idx( w ) ];
      ulong                packed = FD_VOLATILE_CONST( m->offset_fork );
      if( FD_UNLIKELY( ( packed & FD_ACCDB_OFF_MASK )!=src ) ) return 0;
      ulong new_packed = ( packed & ~FD_ACCDB_OFF_MASK ) | ( dst & FD_ACCDB_OFF_MASK );
#if FD_HAS_RACESAN
      fd_memcpy( fd_accdb_dbg_reloc_pubkey, m->key.pubkey, 32UL );
      fd_accdb_dbg_reloc_dest = dst;
      fd_accdb_dbg_reloc_cnt++;
#endif
      fd_racesan_hook( "accdb_compact:pre_offset_cas" );
      return FD_ATOMIC_CAS( &m->offset_fork, packed, new_packed )==packed;
    }
    if( FD_UNLIKELY( fd_accdb_loc_slot_off( w )!=src ) ) return 0;
    if( FD_LIKELY( FD_ATOMIC_CAS( slot, w, fd_accdb_loc_slot_with( w, dst ) )==w ) ) return 1;
    /* CAS failed: reader promoted DISK(src) -> RESIDENT(a); loop handles it */
  }
}

/* background_compact relocates batches of records from src_layer
   into the next colder tier (or the same tier for the deepest layer)
   and reclaims retired partitions.  Sets *charge_busy if work is done.

   src_layer must be in 0..FD_ACCDB_COMPACTION_LAYER_CNT-1. */

static void
background_compact( fd_accdb_t * accdb,
                    ulong        src_layer,
                    int *        charge_busy ) {
  FD_TEST( accdb->bounce );

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE(); /* StoreLoad: epoch store must be globally visible
                     before any subsequent loads so the deferred
                     reclamation scan does not miss us. */

  /* Reclaim any deferred-free partitions whose epoch has been observed
     by all joiners (i.e. no epoch-publishing joiner could still be
     referencing data in them).  Scan writer slots [0, joiner_cnt)
     plus each external (read-only) joiner's private epoch fseq. */
  ulong min_epoch = ULONG_MAX;
  ulong joiner_cnt = FD_VOLATILE_CONST( accdb->shmem->joiner_cnt );
  for( ulong t=0UL; t<joiner_cnt; t++ ) {
    ulong e = FD_VOLATILE_CONST( accdb->shmem->joiner_epochs[ t ].val );
    if( FD_LIKELY( e<min_epoch ) ) min_epoch = e;
  }
  for( ulong t=0UL; t<accdb->external_epoch_cnt; t++ ) {
    ulong e = FD_VOLATILE_CONST( *accdb->external_epoch_slots[ t ] );
    if( FD_LIKELY( e<min_epoch ) ) min_epoch = e;
  }
  for(;;) {
    if( FD_LIKELY( deferred_free_dlist_is_empty( accdb->deferred_free_dlist, accdb->partition_pool ) ) ) break;
    fd_accdb_partition_t * p = deferred_free_dlist_ele_peek_head( accdb->deferred_free_dlist, accdb->partition_pool );
    if( FD_LIKELY( p->epoch_tag>=min_epoch ) ) break;

    fd_racesan_hook( "accdb_reclaim:pre_free_partition" );

    fd_spinlock_acquire( &accdb->shmem->partition_lock );
    deferred_free_dlist_ele_pop_head( accdb->deferred_free_dlist, accdb->partition_pool );
    FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->disk_current_bytes, accdb->shmem->partition_sz );
    FD_VOLATILE( p->write_offset ) = 0UL;
    partition_pool_ele_release( accdb->partition_pool, p );
    fd_spinlock_release( &accdb->shmem->partition_lock );
  }

  if( FD_LIKELY( compaction_dlist_is_empty( accdb->compaction_dlist[ src_layer ], accdb->partition_pool ) ) ) {
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
    return;
  }
  fd_accdb_partition_t * compact = compaction_dlist_ele_peek_head( accdb->compaction_dlist[ src_layer ], accdb->partition_pool );
  if( FD_UNLIKELY( !compact ) ) {
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
    return;
  }

  /* Wait until all epoch-publishing joiners that were active when this
     partition was enqueued for compaction have exited, ensuring any
     in-flight pwritev2 to this partition has completed before we start
     reading from it. */
  if( FD_UNLIKELY( compact->compaction_ready_epoch>=min_epoch ) ) {
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
    return;
  }

  *charge_busy = 1;

  if( FD_UNLIKELY( !compact->compacting_now ) ) {
    compact->compaction_start_wallclock    = fd_log_wallclock();
    compact->compaction_accounts_relocated = 0UL;
    compact->compaction_bytes_relocated    = 0UL;
    compact->compaction_dead_records       = 0UL;
  }
  FD_VOLATILE( compact->queued )         = 0;
  FD_VOLATILE( compact->compacting_now ) = 1;

  ulong compact_base = partition_pool_idx( accdb->partition_pool, compact )*accdb->shmem->partition_sz;
  ulong dest_layer   = fd_ulong_min( src_layer+1UL, FD_ACCDB_COMPACTION_LAYER_CNT-1UL );

  ulong want  = fd_ulong_min( FD_ACCDB_BOUNCE_SZ, compact->write_offset-compact->compaction_offset );
  ulong carry = fd_ulong_if( accdb->carry_off==compact_base+compact->compaction_offset, fd_ulong_min( accdb->carry_sz, want ), 0UL );
  accdb->carry_sz = 0UL;
  ulong bytes_read = carry;
  while( bytes_read<want ) {
    long before = fd_log_wallclock();
    long result = pread( accdb->fd, accdb->bounce+bytes_read, want-bytes_read, (long)(compact_base+compact->compaction_offset+bytes_read) );
    if( FD_UNLIKELY( -1==result && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK ) ) ) continue;
    else if( FD_UNLIKELY( -1==result ) ) FD_LOG_ERR(( "pread() failed (%d-%s)", errno, fd_io_strerror( errno ) ));
    else if( FD_UNLIKELY( !result ) ) FD_LOG_ERR(( "accounts database is corrupt, data expected at offset %lu with size %lu exceeded file extents",
                                                   compact_base+compact->compaction_offset+bytes_read, want ));
    fd_histf_sample( accdb->metrics->disk_read_duration, (ulong)fd_long_max( fd_log_wallclock()-before, 0L ) );
    fd_accdb_partition_read_bump( accdb, compact_base+compact->compaction_offset+bytes_read, (ulong)result );
    bytes_read += (ulong)result;
  }

  ulong span = 0UL;
  for(;;) {
    if( FD_UNLIKELY( span+sizeof(fd_accdb_disk_meta_t)>bytes_read ) ) break;
    ulong record_sz = sizeof(fd_accdb_disk_meta_t) + (ulong)( ((fd_accdb_disk_meta_t const *)(accdb->bounce+span))->size & FD_ACCDB_DISK_SIZE_MASK );
    if( FD_UNLIKELY( span+record_sz>bytes_read ) ) break;
    span += record_sz;
  }
  if( FD_UNLIKELY( !span ) ) FD_LOG_ERR(( "accounts database is corrupt, record at offset %lu larger than %lu bytes",
                                          compact_base+compact->compaction_offset, FD_ACCDB_BOUNCE_SZ ));

  fd_accdb_accmeta_t * live_accmeta[ IOV_MAX ];
  ulong *              live_slot   [ IOV_MAX ];
  ulong                live_packed [ IOV_MAX ];
  ulong                live_src    [ IOV_MAX ];
  ulong                live_sz     [ IOV_MAX ];
  ulong                live_dst    [ IOV_MAX ];
  struct iovec         iov         [ IOV_MAX ];

  ulong live_cnt = 0UL;
  ulong live_bytes = 0UL;
  for( ulong off=0UL; off<span; ) {
    fd_accdb_disk_meta_t const * meta = (fd_accdb_disk_meta_t const *)(accdb->bounce+off);

    fd_accdb_accmeta_t * accmeta = NULL;
    ulong source_packed = 0UL;
    uint * chain = &accdb->acc_map[ fd_hash32( meta->pubkey, accdb->shmem->seed )&(accdb->shmem->chain_cnt-1UL) ];
    uint acc_idx = FD_VOLATILE_CONST( *chain );
    while( acc_idx!=UINT_MAX ) {
      fd_accdb_accmeta_t * candidate = &accdb->acc_pool[ acc_idx ];
      uint next_idx = FD_VOLATILE_CONST( candidate->map.next );
      ulong candidate_packed = FD_VOLATILE_CONST( candidate->offset_fork );
      if( FD_LIKELY( (candidate_packed & FD_ACCDB_OFF_MASK)==compact_base+compact->compaction_offset+off ) ) {
        accmeta       = candidate;
        source_packed = candidate_packed;
        break;
      }
      if( FD_UNLIKELY( fd_accdb_acc_unlinked( candidate ) ) ) { acc_idx = FD_VOLATILE_CONST( *chain ); continue; }
      acc_idx = next_idx;
    }

    ulong record_sz = sizeof(fd_accdb_disk_meta_t) + (ulong)( meta->size & FD_ACCDB_DISK_SIZE_MASK );
    ulong src_off   = compact_base+compact->compaction_offset+off;
    ulong * lslot   = NULL;
    if( FD_UNLIKELY( !accmeta && loc_on( accdb ) ) ) {
      /* Rooted records live in L (either DISK(src_off) or RESIDENT(a)
         whose accmeta->offset_fork == src_off). */
      fd_accdb_loc_key_t  lk = fd_accdb_loc_key( accdb->loc, meta->pubkey );
      fd_accdb_loc_iter_t it[1];
      for( ulong * s=fd_accdb_loc_iter_init( accdb->loc, lk, it ); s; s=fd_accdb_loc_iter_next( accdb->loc, it ) ) {
        ulong w = FD_VOLATILE_CONST( *s );
        if( FD_UNLIKELY( w==FD_ACCDB_LOC_FREE ) ) continue;
        if( fd_accdb_loc_slot_resident( w ) ) {
          fd_accdb_accmeta_t * m = &accdb->acc_pool[ fd_accdb_loc_slot_acc_idx( w ) ];
          if( ( FD_VOLATILE_CONST( m->offset_fork ) & FD_ACCDB_OFF_MASK )==src_off ) { lslot = s; break; }
        } else if( fd_accdb_loc_slot_off( w )==src_off ) {
          lslot = s; break;
        }
      }
    }
    if( FD_UNLIKELY( ( accmeta || lslot ) && live_cnt && direct_pad_sz( live_bytes+record_sz )>accdb->shmem->partition_sz ) ) {
      span = off;
      break;
    }
    if( FD_UNLIKELY( !accmeta && !lslot ) ) compact->compaction_dead_records++; /* index entry gone, extent is garbage */
    else {
      live_accmeta[ live_cnt ] = accmeta;
      live_slot   [ live_cnt ] = lslot;
      live_packed [ live_cnt ] = source_packed;
      live_src    [ live_cnt ] = off;
      live_sz     [ live_cnt ] = record_sz;
      live_cnt++;
      live_bytes += record_sz;
    }
    off += record_sz;

    if( FD_UNLIKELY( live_cnt==IOV_MAX ) ) {
      span = off;
      break;
    }
  }

  if( FD_LIKELY( live_cnt ) ) {
    ulong padded    = direct_pad_sz( live_bytes );
    ulong dest_base = allocate_next_compaction_write( accdb, padded, dest_layer );
    ulong dst = dest_base;
    for( ulong i=0UL; i<live_cnt; i++ ) { live_dst[ i ] = dst; dst += live_sz[ i ]; }

    for( ulong i=0UL; i<live_cnt; i++ ) iov[ i ] = (struct iovec){ .iov_base = accdb->bounce+live_src[ i ], .iov_len = live_sz[ i ] };
    write_records( accdb, dest_base, iov, live_cnt, live_bytes, padded, 1 );

    accdb->shmem->shmetrics->accounts_relocated       += live_cnt;
    accdb->shmem->shmetrics->accounts_relocated_bytes += live_bytes;
    compact->compaction_accounts_relocated            += live_cnt;
    compact->compaction_bytes_relocated               += live_bytes;

    /* Data is written before the offsets are published, so a
       concurrent acquire never preadv2s an unwritten location. */
    FD_COMPILER_MFENCE();

    for( ulong i=0UL; i<live_cnt; i++ ) {
      /* CAS the offset from the exact source record we copied to the
         new destination.  If a concurrent release overwrote the offset
         (to DIRTY/UPDATING for a new commit, or DEAD for an unlink),
         or later published a newer on-disk location, the CAS fails and
         the relocated copy is dead on arrival: account it as freed so
         compaction reclaims it.  The full packed offset_fork is CASed
         so the fork_id is preserved. */
      ulong src  = compact_base+compact->compaction_offset+live_src[ i ];
      int   live = 0;
      if( live_slot[ i ] ) {
        live = loc_compact_move( accdb, live_slot[ i ], src, live_dst[ i ] );
      } else if( live_accmeta[ i ] ) {
        ulong new_packed = ( live_packed[ i ] & ~FD_ACCDB_OFF_MASK ) | ( live_dst[ i ] & FD_ACCDB_OFF_MASK );
#if FD_HAS_RACESAN
        fd_memcpy( fd_accdb_dbg_reloc_pubkey, live_accmeta[ i ]->key.pubkey, 32UL );
        fd_accdb_dbg_reloc_dest = live_dst[ i ];
        fd_accdb_dbg_reloc_cnt++;
#endif
        fd_racesan_hook( "accdb_compact:pre_offset_cas" );
        live = FD_ATOMIC_CAS( &live_accmeta[ i ]->offset_fork, live_packed[ i ], new_packed )==live_packed[ i ];
      }
      if( FD_UNLIKELY( !live ) ) fd_accdb_shmem_bytes_freed( accdb->shmem, live_dst[ i ], live_sz[ i ] );
    }
  }

  fd_racesan_hook( "accdb_compact:post_relocate" );

  compact->compaction_offset += span;
#if FD_HAS_RACESAN
  fd_accdb_dbg_compact_scanned += span;
#endif

  if( FD_LIKELY( span<bytes_read ) ) {
    memmove( accdb->bounce, accdb->bounce+span, bytes_read-span );
    accdb->carry_off   = compact_base+compact->compaction_offset;
    accdb->carry_sz    = bytes_read-span;
    accdb->carry_layer = src_layer;
  }

  if( FD_UNLIKELY( compact->compaction_offset>=compact->write_offset ) ) {
    FD_LOG_INFO(( "compaction of partition %lu completed", partition_pool_idx( accdb->partition_pool, compact ) ));
    accdb->carry_sz = 0UL; /* nothing is carried past a finished partition */

    fd_event_accdb_compaction_completed_t ev = {
      .partition_idx      = partition_pool_idx( accdb->partition_pool, compact ),
      .src_layer          = (uchar)src_layer,
      .dest_layer         = (uchar)fd_ulong_min( src_layer+1UL, FD_ACCDB_COMPACTION_LAYER_CNT-1UL ),
      .bytes_scanned      = compact->write_offset,
      .bytes_freed        = compact->bytes_freed,
      .accounts_relocated = compact->compaction_accounts_relocated,
      .bytes_relocated    = compact->compaction_bytes_relocated,
      .dead_records       = compact->compaction_dead_records,
      .start_time         = (ulong)compact->compaction_start_wallclock,
      .end_time           = (ulong)fd_log_wallclock(),
    };
    fd_event_report_accdb_compaction_completed( &ev );

    /* Ensure the new acc->offset_fork stores above are visible to other
       cores before the source partition is moved to the deferred-free
       list.  On x86 (TSO) hardware store ordering already guarantees
       this, but the compiler fence prevents the compiler from sinking
       the offset store past the inlined pool/dlist mutations below. */
    FD_COMPILER_MFENCE();

    /* Bump the global epoch and tag this partition so the reclamation
       scan knows when all epoch-publishing joiners that could reference
       data in this partition have exited. */
    ulong tag = FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->epoch, 1UL );
    compact->epoch_tag = tag;

    /* partition_lock serializes these dlist/pool mutations with
       concurrent push_tail in fd_accdb_shmem_bytes_freed and
       partition_pool_ele_acquire in change_partition.  Neither fd_dlist
       nor fd_pool are thread-safe, so all mutations must be under the
       same lock. */
    fd_spinlock_acquire( &accdb->shmem->partition_lock );

    accdb->shmem->shmetrics->partitions_freed++;
    compaction_dlist_ele_pop_head( accdb->compaction_dlist[ src_layer ], accdb->partition_pool );
    FD_VOLATILE( compact->compacting_now ) = 0;
    FD_VOLATILE( compact->queued )         = 0;
    deferred_free_dlist_ele_push_tail( accdb->deferred_free_dlist, compact, accdb->partition_pool );

    accdb->shmem->shmetrics->compactions_completed++;
    if( FD_LIKELY( compaction_dlist_is_empty( accdb->compaction_dlist[ src_layer ], accdb->partition_pool ) ) ) {
      accdb->shmem->shmetrics->in_compaction = 0;
    } else {
      fd_accdb_partition_t * next = compaction_dlist_ele_peek_head( accdb->compaction_dlist[ src_layer ], accdb->partition_pool );
      FD_LOG_INFO(( "compaction of layer %lu partition %lu started", src_layer, partition_pool_idx( accdb->partition_pool, next ) ));
    }

    fd_spinlock_release( &accdb->shmem->partition_lock );
  }

  accdb->metrics->bytes_read += bytes_read-carry;

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
}

static inline int
acc_visible_on_fork( fd_accdb_accmeta_t const * m,
                     uint                       root_generation,
                     fd_accdb_fork_id_t         fork_id,
                     fd_accdb_fork_t const *    fork ) {
  if( m->key.generation<=root_generation ) return 1;
  ushort mfid = fd_accdb_acc_fork_id( m );
  return mfid==fork_id.val || descends_set_test( fork->descends, mfid );
}

void
fd_accdb_acquire( fd_accdb_t *          accdb,
                  fd_accdb_fork_id_t    fork_id,
                  ulong                 pubkeys_cnt,
                  uchar const * const * pubkeys,
                  int *                 writable,
                  fd_acc_t *            out_accs ) {
  FD_TEST( accdb->acquire_state==FD_ACCDB_ACQUIRE_STATE_IDLE );
  FD_TEST( pubkeys_cnt<=FD_ACCDB_MAX_TX_ACCOUNT_LOCKS );
  accdb->acquire_state = FD_ACCDB_ACQUIRE_STATE_OPEN;
  accdb->metrics->acquire_calls++;

  FD_TEST( FD_VOLATILE_CONST( *accdb->my_epoch_slot )==ULONG_MAX );
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE(); /* StoreLoad: our epoch before any load the reclaim scan protects */

  // PHASE 1.
  //   Find each account's visible version.  The chain head and accmeta
  //   are both likely misses, so prefetch them for the whole batch.

  fd_accdb_fork_t * fork = &accdb->fork_pool[ fork_id.val ];
  uint acc     [ FD_ACCDB_MAX_ACQUIRE_CNT ];  /* the version found (UINT_MAX: none) */
  uint map_idx [ FD_ACCDB_MAX_ACQUIRE_CNT ];
#if FD_TMPL_USE_HANDHOLDING
  for( ulong i=0UL; i<pubkeys_cnt; i++ ) {
    FD_TEST( writable[ i ]>=FD_ACCDB_ACQUIRE_READ && writable[ i ]<=FD_ACCDB_ACQUIRE_WRITE_LAZY );
  }
#endif
  for(;;) {
    uint root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id.val ) ].shmem->generation;
    FD_COMPILER_MFENCE();  /* the root before the chain */
    fd_racesan_hook( "accdb_acquire:post_root_gen" );

    /* Prefetch U chain heads, then accmetas */
    for( ulong i=0UL; i<pubkeys_cnt; i++ ) {
      map_idx[ i ] = (uint)( fd_hash32( pubkeys[ i ], accdb->shmem->seed )&(accdb->shmem->chain_cnt-1UL) );
      __builtin_prefetch( &accdb->acc_map[ map_idx[ i ] ], 0, 3 );
    }
    for( ulong i=0UL; i<pubkeys_cnt; i++ ) {
      acc[ i ] = FD_VOLATILE_CONST( accdb->acc_map[ map_idx[ i ] ] );
      if( FD_LIKELY( acc[ i ]!=UINT_MAX ) ) __builtin_prefetch( &accdb->acc_pool[ acc[ i ] ], 0, 3 );
    }

    /* Walk U newest-first (no r_walk needed: U holds unrooted only in L mode) */
    for( ulong i=0UL; i<pubkeys_cnt; i++ ) {
      uint a = acc[ i ];
      while( a!=UINT_MAX ) {
        fd_accdb_accmeta_t const * m    = &accdb->acc_pool[ a ];
        uint                       next = FD_VOLATILE_CONST( m->map.next );
        fd_racesan_hook( "accdb_acquire:post_next" );
        if( FD_LIKELY( !memcmp( pubkeys[ i ], m->key.pubkey, 32UL ) &&
                       acc_visible_on_fork( m, root_generation, fork_id, fork ) ) ) break;
        if( FD_UNLIKELY( fd_accdb_acc_unlinked( m ) ) ) {
          fd_racesan_hook( "accdb_acquire:restart" );
          a = FD_VOLATILE_CONST( accdb->acc_map[ map_idx[ i ] ] );
          continue;
        }
        a = next;
      }
      acc[ i ] = a;
    }

    if( FD_LIKELY( !loc_on( accdb ) ) ) break;

    /* Probe L in batch: resolve RESIDENT hits in RAM and start readahead
       for DISK candidates, then promote remaining misses. */
    loc_readahead_batch( accdb, pubkeys_cnt, pubkeys, acc, sizeof(fd_accdb_disk_meta_t)+FD_ACCDB_LOC_RA_DATA );
    int restart = 0;
    for( ulong i=0UL; i<pubkeys_cnt; i++ ) {
      if( FD_LIKELY( acc[ i ]!=UINT_MAX ) ) continue;
      uint a = loc_acquire( accdb, fork, fork_id, pubkeys[ i ], map_idx[ i ] );
      if( FD_UNLIKELY( a==LOC_ACQ_WAIT ) ) {
        acc_wait( accdb );
        restart = 1;
        break;
      }
      acc[ i ] = a;
    }
    if( FD_LIKELY( !restart ) ) break;
  }

  for( ulong i=0UL; i<pubkeys_cnt; i++ ) {
    uint a = acc[ i ];
#if FD_TMPL_USE_HANDHOLDING
    if( FD_UNLIKELY( a!=UINT_MAX ) ) FD_TEST( accdb->acc_pool[ a ].key.generation<=FD_VOLATILE_CONST( accdb->shmem->generation ) );
#endif
    /* A read-only tombstone is not found (it is never loaded) */
    if( FD_UNLIKELY( a!=UINT_MAX && !writable[ i ] && !accdb->acc_pool[ a ].lamports ) ) a = UINT_MAX;
    acc[ i ] = a;

    ulong cls = a!=UINT_MAX ? fd_accdb_cache_class( FD_ACCDB_SIZE_DATA( accdb->acc_pool[ a ].executable_size ) ) : 0UL;
    if( FD_LIKELY( writable[ i ] ) ) accdb->metrics->writable_accounts_acquired_per_class[ cls ]++;
    else                             accdb->metrics->accounts_acquired_per_class[ cls ]++;
  }

  // PHASE 2.
  //   Reserve a line per found account and a staging line per writer.

  /* Count what each class needs */
  ulong need[ FD_ACCDB_CACHE_CLASS_CNT ] = {0};
  ulong largest_class                    = FD_ACCDB_CACHE_CLASS_CNT-1UL;
  for( ulong i=0UL; i<pubkeys_cnt; i++ ) {
    if( FD_LIKELY( acc[ i ]!=UINT_MAX ) ) {
      ulong cls = fd_accdb_cache_class( FD_ACCDB_SIZE_DATA( accdb->acc_pool[ acc[ i ] ].executable_size ) );
      need[ cls ]++;
    }
    need[ largest_class ] += (ulong)!!writable[ i ];
  }
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) need[ c ] = fd_ulong_if( res_tracked( accdb, c ), need[ c ], 0UL );

  for(;;) {
    ulong failed = ULONG_MAX;
    for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
      if( FD_UNLIKELY( need[ c ] && !res_take( accdb, c, need[ c ] ) ) ) { failed = c; break; }
    }
    if( FD_LIKELY( failed==ULONG_MAX ) ) break;
    accdb->metrics->acquire_failed++;
    for( ulong c=0UL; c<failed; c++ ) res_give( accdb, c, need[ c ] );
    res_steal( accdb, failed );
    fd_racesan_hook( "accdb_acquire:reservation_retry" );
    FD_SPIN_PAUSE();
  }
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) accdb->res_held[ c ] = need[ c ];

  // PHASE 3.
  //   Writers take a staging line.  This may evict, so do it before
  //   holding anything.

  uint staging[ FD_ACCDB_MAX_ACQUIRE_CNT ];
  for( ulong i=0UL; i<pubkeys_cnt; i++ ) {
    if( FD_UNLIKELY( writable[ i ] ) ) staging[ i ] = line_alloc( accdb, FD_ACCDB_CACHE_CLASS_CNT-1UL );
  }

  // PHASE 4.
  //   Hold a line per found account (hazard entry base+i), in rounds:
  //   point each entry at the account's line, fence once, then verify.
  //   Unbound accounts are bound to a line of ours for a cold load.

  /* Publish empty entries */
  uint * hz   = accdb->shmem->cache_hazard[ accdb->join_idx ].cidx;
  ulong  base = accdb->hazard_cnt;
  FD_TEST( base+pubkeys_cnt<=FD_ACCDB_HAZARD_MAX );
  for( ulong i=0UL; i<pubkeys_cnt; i++ ) hz[ base+i ] = FD_ACCDB_ACC_CIDX_INVAL;
  accdb->hazard_cnt = base+pubkeys_cnt;
  FD_COMPILER_MFENCE();  /* the empty entries before cnt */
  FD_VOLATILE( accdb->shmem->cache_hazard[ accdb->join_idx ].cnt ) = accdb->hazard_cnt;

  /* Resolve entries until every found account is held */
  uint  todo[ FD_ACCDB_MAX_ACQUIRE_CNT ];
  uint  cold[ FD_ACCDB_MAX_ACQUIRE_CNT ];
  ulong todo_cnt = 0UL;
  ulong cold_cnt = 0UL;
  for( ulong i=0UL; i<pubkeys_cnt; i++ ) {
    todo[ todo_cnt ] = (uint)i;
    todo_cnt += acc[ i ]!=UINT_MAX;
  }
  while( todo_cnt ) {
    ulong left = 0UL;
    for( ulong t=0UL; t<todo_cnt; t++ ) {
      ulong                i = todo[ t ];
      fd_accdb_accmeta_t * m = &accdb->acc_pool[ acc[ i ] ];
      uint                 h = hz[ base+i ];
      if( h!=FD_ACCDB_ACC_CIDX_INVAL ) {
        /* Wait out an evictor: it ends the line SHARED or unbound */
        fd_accdb_cache_line_t * l = line_at( accdb, h );
        SPIN_UNTIL( FD_VOLATILE_CONST( l->state )!=FD_ACCDB_LINE_EVICTING, "accdb_acquire:claim_wait" );
        FD_COMPILER_MFENCE();  /* the state before the word */
      }
      ulong                d = FD_VOLATILE_CONST( m->data );
      uint                 es = FD_ACCDB_DATA_ES( d );
      fd_racesan_hook( "accdb_acquire:pre_hold" );

      /* Bound: held if our fenced entry names its line, else retry */
      if( FD_ACCDB_SIZE_CACHE_VALID( es ) ) {
        if( h==FD_ACCDB_DATA_CIDX( d ) ) {   /* held: last round's entry, and the fence since */
          fd_accdb_cache_line_t * l = line_at( accdb, h );
          if( FD_UNLIKELY( !FD_VOLATILE_CONST( l->hot ) ) ) FD_VOLATILE( l->hot ) = 1;  /* hint only if clear: hot lines stay read-shared */
          fd_racesan_hook( "accdb_acquire:held" );
          continue;
        }
        FD_VOLATILE( hz[ base+i ] ) = FD_ACCDB_DATA_CIDX( d ); /* changed: try verify new line after fence */
        __builtin_prefetch( line_at( accdb, FD_ACCDB_DATA_CIDX( d ) ), 0, 3 );
        todo[ left++ ] = (uint)i;
        continue;
      }

      /* Unbound: bind it to a line of ours, or retry if someone beat us */
      FD_VOLATILE( hz[ base+i ] ) = FD_ACCDB_ACC_CIDX_INVAL;  /* no stale hold while we allocate */
      uint L = line_alloc( accdb, fd_accdb_cache_class( FD_ACCDB_SIZE_DATA( es ) ) );
      fd_racesan_hook( "accdb_acquire:pre_publish" );
      if( FD_LIKELY( FD_ATOMIC_CAS( &m->data, d, FD_ACCDB_DATA( L, es | FD_ACCDB_SIZE_CACHE_VALID_BIT ) )==d ) ) {
        hz[ base+i ] = L;   /* OWNED until phase 5 publishes it: no claim can see it */
        cold[ cold_cnt++ ] = (uint)i;
        continue;
      }
      fd_racesan_hook( "accdb_acquire:lost_publish" );
      line_free( accdb, L );
      todo[ left++ ] = (uint)i;
    }
    todo_cnt = left;
    if( todo_cnt ) FD_HW_MFENCE();  /* StoreLoad: this round's entries before the checks (evictors' Dekker) */
  }

  // PHASE 5.
  //   Read cold accounts from disk.  Start every read first, so the
  //   disk works on them in parallel.

  for( ulong k=0UL; k<cold_cnt && cold_cnt>1UL; k++ ) {
    fd_accdb_accmeta_t const * m = &accdb->acc_pool[ acc[ cold[ k ] ] ];
    if( FD_LIKELY( m->lamports ) ) read_start( accdb, fd_accdb_acc_offset( m ), rec_sz( m->executable_size ) );
  }

  for( ulong k=0UL; k<cold_cnt; k++ ) {
    ulong                   i = cold[ k ];
    fd_accdb_accmeta_t *    m = &accdb->acc_pool[ acc[ i ] ];
    fd_accdb_cache_line_t * l = line_at( accdb, hz[ base+i ] );
    ulong                   n = FD_ACCDB_SIZE_DATA( m->executable_size );
    accdb->metrics->accounts_not_found_per_class[ fd_accdb_cache_class( n ) ]++;
    if( FD_LIKELY( m->lamports ) ) {   /* a tombstone has no payload */
      ulong off = fd_accdb_acc_offset( m );
#if FD_TMPL_USE_HANDHOLDING
      FD_TEST( FD_ACCDB_OFF_CLEAN( off ) );
#endif
      fd_racesan_hook( "accdb_acquire:pre_read" );
      read_full( accdb, off+offsetof( fd_accdb_disk_meta_t, owner ), l->owner, 32UL+n );
    }
    l->acc_idx = acc[ i ];
    line_seq_close( l );
    line_publish( l );
  }

  // PHASE 6.
  //   Fill the outputs from each held line.

  for( ulong i=0UL; i<pubkeys_cnt; i++ ) {
    /* Private fields */
    fd_acc_t * out = &out_accs[ i ];
    fd_racesan_hook( "accdb_acquire:pre_out" );
    fd_memcpy( out->pubkey, pubkeys[ i ], 32UL );
    out->commit    = 0;
    out->pd_write  = 0;
    out->_writable = writable[ i ];
    out->_acc      = acc[ i ];
    out->_cidx     = FD_ACCDB_ACC_CIDX_INVAL;
    out->_staging  = writable[ i ] ? staging[ i ] : FD_ACCDB_ACC_CIDX_INVAL;
    out->_overwrite    = 0;
    out->_lazy_copied  = 0U;
    out->_staging_data = writable[ i ] ? (uchar *)( line_at( accdb, staging[ i ] )+1UL ) : NULL;
    if( FD_UNLIKELY( writable[ i ] ) ) {
      out->_fork_id     = fork_id.val;
      out->_generation  = fork->shmem->generation;
      out->_acc_map_idx = map_idx[ i ];
    }

    /* Not found: empty */
    if( FD_UNLIKELY( acc[ i ]==UINT_MAX ) ) {
      out->data       = out->_staging_data;
      out->data_len   = 0UL;
      out->lamports   = 0UL;
      out->executable = 0;
      memset( out->owner, 0, 32UL );
      out->prior_lamports   = 0UL;
      out->prior_data_len   = 0UL;
      out->prior_executable = 0;
      memset( out->prior_owner, 0, 32UL );
      out->prior_data = NULL;
      continue;
    }

    /* Wait for another join's cold load of our line */
    fd_accdb_accmeta_t const * m = &accdb->acc_pool[ acc[ i ] ];
    uint                       c = hz[ base+i ];
    fd_accdb_cache_line_t *    l = line_at( accdb, c );
    if( FD_UNLIKELY( FD_VOLATILE_CONST( l->state )==FD_ACCDB_LINE_OWNED ) ) {
      accdb->metrics->accounts_waited++;
      SPIN_UNTIL( FD_VOLATILE_CONST( l->state )!=FD_ACCDB_LINE_OWNED, "accdb_acquire:load_wait" );
    }
    FD_COMPILER_MFENCE();  /* the state before the bytes */
#if FD_TMPL_USE_HANDHOLDING
    FD_TEST( l->acc_idx==acc[ i ] );
    FD_TEST( FD_ACCDB_ACC_CIDX_CLASS( c )==fd_accdb_cache_class( FD_ACCDB_SIZE_DATA( m->executable_size ) ) );
#endif

    /* Account fields.  Tombstone reset: agave's account loader returns
       AccountSharedData::default() (System owner, empty data, exec=0)
       for any account with lamports==0.
       https://github.com/anza-xyz/agave/blob/v2.3.1/svm/src/account_loader.rs#L199-L228 */
    uint es        = m->executable_size;
    int  tombstone = !m->lamports;
    out->_cidx      = c;
    out->_overwrite = writable[ i ] && fork->shmem->generation==m->key.generation;
    out->lamports   = m->lamports;
    out->data_len   = tombstone ? 0UL : FD_ACCDB_SIZE_DATA( es );
    out->executable = tombstone ? 0   : FD_ACCDB_SIZE_EXEC( es );
    if( FD_UNLIKELY( tombstone ) ) memset   ( out->owner, 0,        32UL );
    else                           fd_memcpy( out->owner, l->owner, 32UL );
    fd_memcpy( out->prior_owner, out->owner, 32UL );
    out->prior_lamports   = out->lamports;
    out->prior_data_len   = out->data_len;
    out->prior_executable = out->executable;
    out->prior_data       = (uchar *)( l+1UL );
    FD_TEST( out->data_len<=(10UL<<20) );

    /* Data: readers and lazy writers alias the held cache line; eager
       writers (and zero-length lazy writers) use their staging line. */
    if( FD_LIKELY( !writable[ i ] || ( writable[ i ]==FD_ACCDB_ACQUIRE_WRITE_LAZY && out->data_len ) ) ) {
      out->data = (uchar *)( l+1UL );
    } else {
      out->data = out->_staging_data;
      fd_memcpy( out->data, l+1UL, out->data_len );
      accdb->metrics->bytes_copied += out->data_len;
    }
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
}

/* commit_dst picks a commit's line: a line of class c, retried until
   CLOCK has swept the class twice (one lap spends the hints, the next
   tries every unheld line).  Commits are not reserved, so if every line
   is held it returns INVAL and the commit goes to disk (commit_disk).
   An account is only ever bound to a line of its own class, which is
   what acquire reserves. */

static inline uint
commit_dst( fd_accdb_t * accdb,
            ulong        c,
            uint         staging ) {
  if( c==FD_ACCDB_CACHE_CLASS_CNT-1UL ) return staging;
  uint d = line_alloc_try( accdb, c );
  if( FD_LIKELY( d!=FD_ACCDB_ACC_CIDX_INVAL ) ) return d;

  /* Retry until the shared hand has gone two more laps */
  ulong * hand = &accdb->shmem->clock_hand[ c ].val;
  ulong   end  = FD_VOLATILE_CONST( *hand ) + 2UL*accdb->shmem->cache_class_max[ c ];
  while( (long)( FD_VOLATILE_CONST( *hand )-end )<0L ) {
    fd_racesan_hook( "accdb_commit:dst_retry" );
    FD_SPIN_PAUSE();
    d = line_alloc_try( accdb, c );
    if( FD_LIKELY( d!=FD_ACCDB_ACC_CIDX_INVAL ) ) return d;
  }
  return FD_ACCDB_ACC_CIDX_INVAL;
}

/* commit_disk writes a committed account straight to a new disk record
   and returns the record's offset.  For when commit_dst finds no line:
   the account is then published unbound. */

static __attribute__((noinline,cold)) ulong
commit_disk( fd_accdb_t *     accdb,
             fd_acc_t const * a,
             uint             generation ) {
  fd_accdb_disk_meta_t hdr;
  fd_memcpy( hdr.pubkey, a->pubkey, 32UL );
  hdr.size       = FD_ACCDB_DISK_SIZE( a->data_len, a->executable );
  hdr.generation = generation;
  hdr.lamports   = a->lamports;
  fd_memcpy( hdr.owner, a->owner, 32UL );
  struct iovec iov[ 2 ] = {
    { .iov_base = &hdr,    .iov_len = sizeof(fd_accdb_disk_meta_t) },
    { .iov_base = a->data, .iov_len = a->data_len                  },
  };
  ulong sz     = sizeof(fd_accdb_disk_meta_t)+a->data_len;
  ulong padded = direct_pad_sz( sz );
  ulong off    = allocate_next_write( accdb, padded );
  write_records( accdb, off, iov, 2UL, sz, padded, 0 );
  FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->disk_used_bytes, sz );
  fd_racesan_hook( "accdb_commit:post_disk" );
  return off;
}

/* line_fill writes a committed account's owner and data into line L,
   skipping the data when it is already L's (an untouched lazy write). */

static inline void
line_fill( fd_accdb_t *            accdb,
           fd_accdb_cache_line_t * L,
           fd_acc_t const *        a ) {
  fd_memcpy( L->owner, a->owner, 32UL );
  if( FD_LIKELY( a->data!=(uchar *)( L+1UL ) ) ) {
    fd_memcpy( L+1UL, a->data, a->data_len );
    accdb->metrics->bytes_copied += a->data_len;
  }
}

/* commit_root_loc keeps L current for a commit directly to the root
   fork (genesis, boot-time writes before any child).  In U+L mode a
   direct root-fork commit never enters U:
   - overwrite==0: installs RESIDENT(acc_idx) into L (retiring any
     displaced L entry).
   - overwrite==1: m is already RESIDENT in L; only a tombstone
     (lamports==0) frees the L slot and retires m. */

static void
commit_root_loc( fd_accdb_t * accdb,
                 uint         acc_idx,
                 int          overwrite ) {
  fd_accdb_accmeta_t const * m         = &accdb->acc_pool[ acc_idx ];
  fd_accdb_loc_key_t         key       = fd_accdb_loc_key( accdb->loc, m->key.pubkey );
  int                        tombstone = ( m->lamports==0UL );
  if( overwrite && !tombstone ) return;   /* m is already RESIDENT in L */

  ulong old_w  = FD_ACCDB_LOC_FREE;
  ulong old_sz = 0UL;
  uint  old_a  = UINT_MAX;
  fd_accdb_disk_meta_t hdr;
  ulong * slot = overwrite ? fd_accdb_loc_find_resident( accdb->loc, key, acc_idx )
                           : loc_find_key( accdb, key, m->key.pubkey, &old_w, &hdr, &old_a );
  if( !overwrite && slot && old_a==UINT_MAX ) old_sz = rec_sz( hdr.size );

  ulong displaced = FD_ACCDB_LOC_FREE;
  if( slot ) {
    displaced = loc_swap_slot( accdb, key, slot, tombstone ? UINT_MAX : acc_idx );
  } else if( !tombstone ) {
    slot = fd_accdb_loc_insert( accdb->loc, key, FD_ACCDB_LOC_RESIDENT_BIT | (ulong)acc_idx );
    if( FD_UNLIKELY( !slot ) ) FD_LOG_ERR(( "accounts database location table is full, increase [accounts.max_accounts], current value is %lu", accdb->shmem->max_accounts ));
    FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->loc_used, 1UL );
  }

  if( overwrite ) {
    /* Tombstoned in-place overwrite on root fork: retire m (background_evict
       will EBR-reclaim it once epochs drain). */
    loc_retire_resident( accdb, acc_idx, 0 );
    return;
  }
  if( tombstone ) loc_retire_resident( accdb, acc_idx, 0 );
  if( displaced!=FD_ACCDB_LOC_FREE ) {
    if( fd_accdb_loc_slot_resident( displaced ) ) loc_retire_resident( accdb, fd_accdb_loc_slot_acc_idx( displaced ), 0 );
    else                                          loc_free_rec( accdb, fd_accdb_loc_slot_off( displaced ), old_sz );
  }
}

/* release_inner commits or discards one group of acquired accounts. */

static void
release_inner( fd_accdb_t * accdb,
               ulong        accs_cnt,
               fd_acc_t *   accs ) {
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE(); /* StoreLoad: our epoch before we touch accmetas */

  for( ulong i=0UL; i<accs_cnt; i++ ) {
    fd_acc_t * a = &accs[ i ];
#if FD_TMPL_USE_HANDHOLDING
    if( FD_UNLIKELY( a->commit ) ) FD_TEST( a->_writable );
#endif
    /* Discard: free the staging line */
    if( FD_LIKELY( !a->_writable ) ) continue;
    accdb->metrics->bytes_copied += a->_lazy_copied;
    uint s = a->_staging;
    if( FD_LIKELY( !a->commit ) ) { line_free( accdb, s ); continue; }

    /* A zero-lamport account is stored without data */
    if( FD_UNLIKELY( !a->lamports ) ) a->data_len = 0UL;

    ulong c  = fd_accdb_cache_class( a->data_len );
    uint  es = FD_ACCDB_SIZE_PACK( (uint)a->data_len, a->executable )
             | FD_ACCDB_SIZE_CACHE_VALID_BIT
             | ( a->pd_write ? FD_ACCDB_SIZE_PD_WRITE_BIT : 0U );
    fd_racesan_hook( "accdb_commit:pre" );

    if( FD_LIKELY( a->_overwrite ) ) {
      /* Overwrite our fork's version.  Retire its record first (UPDATING
         is our side of the in-place Dekker). */
      fd_accdb_accmeta_t * m   = &accdb->acc_pool[ a->_acc ];
      uint                 old = FD_ACCDB_DATA_ES( m->data );
      es |= old & FD_ACCDB_SIZE_PD_WRITE_BIT;  /* sticky within the slot */
      off_swap( accdb, m, FD_ACCDB_OFF_UPDATING, old );
      m->lamports = a->lamports;
      accdb->metrics->accounts_committed_overwrite_per_class[ c ]++;

      /* Rewrite the line in place if no evictor has it, else move.  The
         largest class moves unless its data is still shared: its staging
         line is adopted as is (commit_dst), which saves copying up to
         10 MiB. */
      uint                    og = a->_cidx;
      fd_accdb_cache_line_t * L  = line_at( accdb, og );
      uint                    D;
      if( ( fd_accdb_acc_data_is_shared( a ) || c!=FD_ACCDB_CACHE_CLASS_CNT-1UL ) && FD_ACCDB_ACC_CIDX_CLASS( og )==c && FD_VOLATILE_CONST( L->state )==FD_ACCDB_LINE_SHARED ) {
        D = og;
        line_seq_open( L );
        line_fill( accdb, L, a );
        line_seq_close( L );
        line_free( accdb, s );
      } else {
        D = commit_dst( accdb, c, s );
        if( FD_UNLIKELY( D==FD_ACCDB_ACC_CIDX_INVAL ) ) {
          /* No line: commit to disk, then unbind (og is now an orphan) */
          ulong off = commit_disk( accdb, a, m->key.generation );
          line_free( accdb, s );
          FD_COMPILER_MFENCE();  /* the record before its offset */
          fd_accdb_acc_xchg_offset( m, off );
          FD_COMPILER_MFENCE();  /* a real offset before unbound: a cold load reads the record */
          FD_VOLATILE( m->data ) = FD_ACCDB_DATA( FD_ACCDB_ACC_CIDX_INVAL, es & ~FD_ACCDB_SIZE_CACHE_VALID_BIT );
          if( FD_UNLIKELY( loc_on( accdb ) && fd_accdb_acc_fork_id( m )==FD_VOLATILE_CONST( accdb->shmem->root_fork_id ).val ) ) commit_root_loc( accdb, a->_acc, 1 );
          continue;
        }
        fd_accdb_cache_line_t * Ld = line_at( accdb, D );
        line_fill( accdb, Ld, a );
        if( D!=s ) line_free( accdb, s );
        Ld->acc_idx = a->_acc;
        line_seq_close( Ld );
      }

      /* Point the word at D, then mark it dirty */
      FD_COMPILER_MFENCE();  /* D's bytes before the word: readers that see it read them */
      FD_VOLATILE( m->data ) = FD_ACCDB_DATA( D, es );   /* og, if moved, is now an orphan */
      fd_racesan_hook( "accdb_commit:pre_dirty" );
      FD_COMPILER_MFENCE();  /* the word before DIRTY (DIRTY(D) => the word names D) */
      fd_accdb_acc_xchg_offset( m, FD_ACCDB_OFF_DIRTY( D ) );
      if( D!=og ) line_publish( line_at( accdb, D ) );
      if( FD_UNLIKELY( loc_on( accdb ) && fd_accdb_acc_fork_id( m )==FD_VOLATILE_CONST( accdb->shmem->root_fork_id ).val ) ) commit_root_loc( accdb, a->_acc, 1 );
      continue;
    }

    /* New version: fill its line, or write it to disk if there is none */
    accdb->metrics->accounts_committed_new_per_class[ c ]++;
    uint                    D   = commit_dst( accdb, c, s );
    ulong                   off = FD_ACCDB_OFF_DIRTY( D );
    fd_accdb_cache_line_t * Ld  = NULL;
    if( FD_UNLIKELY( D==FD_ACCDB_ACC_CIDX_INVAL ) ) {
      off = commit_disk( accdb, a, a->_generation );
      line_free( accdb, s );
      es &= ~FD_ACCDB_SIZE_CACHE_VALID_BIT;
    } else {
      Ld = line_at( accdb, D );
      line_fill( accdb, Ld, a );
      if( D!=s ) line_free( accdb, s );
    }

    /* Fill a new accmeta (unreachable until the head CAS) */
    fd_accdb_accmeta_t * m;
    while( FD_UNLIKELY( !( m = acc_pool_acquire( accdb->acc_pool_join ) ) ) ) acc_wait( accdb );
    FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->acc_live, 1UL );
    uint acc_idx = (uint)acc_pool_idx( accdb->acc_pool_join, m );
    fd_memcpy( m->key.pubkey, a->pubkey, 32UL );
    m->key.generation = a->_generation;
    m->lamports       = a->lamports;
    m->offset_fork    = fd_accdb_acc_pack_offset_fork( off, a->_fork_id );
    FD_VOLATILE( m->data ) = FD_ACCDB_DATA( D, es );  /* an orphan's evictor may still read the recycled word */
    if( FD_LIKELY( Ld ) ) {
      Ld->acc_idx = acc_idx;
      line_seq_close( Ld );
      line_publish( Ld );
    }

    /* Direct root-fork commit in U+L mode goes straight to L (never U) */
    if( FD_UNLIKELY( loc_on( accdb ) && a->_fork_id==FD_VOLATILE_CONST( accdb->shmem->root_fork_id ).val ) ) {
      m->map.next = UINT_MAX;
      FD_COMPILER_MFENCE();
      FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->accounts_total, 1UL );
      commit_root_loc( accdb, acc_idx, 0 );
      continue;
    }

    /* Prepend it to its chain and append to the fork's list */
    for(;;) {
      uint head = FD_VOLATILE_CONST( accdb->acc_map[ a->_acc_map_idx ] );
      m->map.next = head;
      FD_COMPILER_MFENCE();  /* the accmeta's fields before the head */
      fd_racesan_hook( "accdb_release:pre_chain_cas" );
      if( FD_LIKELY( FD_ATOMIC_CAS( &accdb->acc_map[ a->_acc_map_idx ], head, acc_idx )==head ) ) break;
    }

    fork_list_append( accdb, accdb->fork_pool[ a->_fork_id ].shmem, acc_idx );
    FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->accounts_total, 1UL );
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
}

/* release_end drops every hold and reservation of the bracket. */

static void
release_end( fd_accdb_t * accdb ) {
  fd_racesan_hook( "accdb_release:pre_drop" );
  FD_COMPILER_MFENCE();  /* our uses of the held lines before the drop */
  FD_VOLATILE( accdb->shmem->cache_hazard[ accdb->join_idx ].cnt ) = 0UL;
  accdb->hazard_cnt = 0UL;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    res_give( accdb, c, accdb->res_held[ c ] );
    accdb->res_held[ c ] = 0UL;
  }
  accdb->acquire_state = FD_ACCDB_ACQUIRE_STATE_IDLE;
}

void
fd_accdb_release( fd_accdb_t * accdb,
                  ulong        accs_cnt,
                  fd_acc_t *   accs ) {
  FD_TEST( accdb->acquire_state==FD_ACCDB_ACQUIRE_STATE_OPEN );
  release_inner( accdb, accs_cnt, accs );
  release_end( accdb );
}

fd_acc_t
fd_accdb_read_one( fd_accdb_t *       accdb,
                   fd_accdb_fork_id_t fork_id,
                   uchar const *      pubkey ) {
  fd_acc_t acc;
  fd_accdb_acquire( accdb, fork_id, 1UL, &pubkey, (int[]){0}, &acc );
  return acc;
}

void
fd_accdb_unread_one( fd_accdb_t * accdb,
                     fd_acc_t *   acc ) {
  fd_accdb_release( accdb, 1UL, acc );
}

fd_acc_t
fd_accdb_write_one( fd_accdb_t *       accdb,
                    fd_accdb_fork_id_t fork_id,
                    uchar const *      pubkey ) {
  fd_acc_t acc;
  fd_accdb_acquire( accdb, fork_id, 1UL, &pubkey, (int[]){ FD_ACCDB_ACQUIRE_WRITE }, &acc );
  return acc;
}

fd_acc_t
fd_accdb_write_one_lazy( fd_accdb_t *       accdb,
                         fd_accdb_fork_id_t fork_id,
                         uchar const *      pubkey ) {
  fd_acc_t acc;
  fd_accdb_acquire( accdb, fork_id, 1UL, &pubkey, (int[]){ FD_ACCDB_ACQUIRE_WRITE_LAZY }, &acc );
  return acc;
}

void
fd_accdb_unwrite_one( fd_accdb_t * accdb,
                      fd_acc_t *   acc ) {
  fd_accdb_release( accdb, 1UL, acc );
}

int
fd_accdb_read_one_prefix( fd_accdb_t *       accdb,
                          fd_accdb_fork_id_t fork_id,
                          uchar const *      pubkey,
                          ulong *            out_lamports,
                          int *              out_executable,
                          uchar *            out_owner,
                          uchar *            out_data,
                          ulong              out_data_cap,
                          ulong *            out_data_len ) {
  /* The epoch keeps the accmeta and its record alive */
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE();

  /* Find the visible version, as acquire does (in L, without promoting
     it: read-only joins use this too). */
  fd_accdb_disk_meta_t hdr;
  ulong                loc_off;
  uint                 acc_idx = find_visible( accdb, fork_id, pubkey, &hdr, &loc_off );
  fd_accdb_accmeta_t const * accmeta = acc_idx!=UINT_MAX ? &accdb->acc_pool[ acc_idx ] : NULL;

  int result = FD_ACCDB_READ_ONE_NOCACHE_MISS;
  *out_lamports = 0UL;
  if( FD_UNLIKELY( !accmeta ) ) {
    if( loc_off!=ULONG_MAX ) {
      /* Rooted, in L only: the header we read has the fields */
      if( FD_UNLIKELY( !hdr.lamports ) ) goto done;
      ulong data_len = FD_ACCDB_SIZE_DATA( hdr.size );
      ulong read_len = out_data ? fd_ulong_min( data_len, out_data_cap ) : 0UL;
      accdb->metrics->accounts_acquired_per_class [ fd_accdb_cache_class( data_len ) ]++;
      accdb->metrics->accounts_not_found_per_class[ fd_accdb_cache_class( data_len ) ]++;
      fd_memcpy( out_owner, hdr.owner, 32UL );
      if( read_len ) read_full( accdb, loc_off+sizeof(fd_accdb_disk_meta_t), out_data, read_len );
      *out_lamports   = hdr.lamports;
      *out_executable = FD_ACCDB_SIZE_EXEC( hdr.size );
      *out_data_len   = data_len;
      result = FD_ACCDB_READ_ONE_NOCACHE_DISK;
      goto done;
    }
    accdb->metrics->accounts_acquired_per_class[ 0 ]++;
    goto done;
  }
  accdb->metrics->accounts_acquired_per_class[ fd_accdb_cache_class( FD_ACCDB_SIZE_DATA( FD_VOLATILE_CONST( accmeta->executable_size ) ) ) ]++;

  /* Copy from the line without holding it, else read the disk.  A
     dirty version has no record yet, so retry until it is clean.  The
     fields are stable while another fork can see the version, but an
     overwrite on its own fork changes them, so each try reloads them:
     the lengths are those of the word the copy is checked against. */
  ulong lamports;
  uint  es;
  ulong data_len;
  for(;;) {
    lamports = FD_VOLATILE_CONST( accmeta->lamports );
    if( FD_UNLIKELY( !lamports ) ) goto done;
    ulong d = FD_VOLATILE_CONST( accmeta->data );
    es       = FD_ACCDB_DATA_ES( d );
    data_len = FD_ACCDB_SIZE_DATA( es );
    ulong read_len = out_data ? fd_ulong_min( data_len, out_data_cap ) : 0UL;
    FD_COMPILER_MFENCE();  /* the word before the line */
    if( FD_LIKELY( FD_ACCDB_SIZE_CACHE_VALID( FD_ACCDB_DATA_ES( d ) ) &&
                   fd_accdb_line_read_unheld( line_at( accdb, FD_ACCDB_DATA_CIDX( d ) ), &accmeta->data, d, out_owner, out_data, read_len ) ) ) {
      result = FD_ACCDB_READ_ONE_NOCACHE_CACHE;
      accdb->metrics->bytes_copied += read_len;
      break;
    }
    ulong off = fd_accdb_acc_offset( accmeta );
    if( FD_UNLIKELY( off==FD_ACCDB_OFF_DEAD ) ) goto done;   /* unlinked under us */
    if( FD_UNLIKELY( !FD_ACCDB_OFF_CLEAN( off ) ) ) {
      fd_racesan_hook( "accdb_nocache:dirty_wait" );
      FD_SPIN_PAUSE();
      continue;
    }
    /* A commit retires the offset before it changes the word, so with
       the word unchanged, the clean offset is the record d sizes */
    if( FD_UNLIKELY( FD_VOLATILE_CONST( accmeta->data )!=d ) ) continue;
    accdb->metrics->accounts_not_found_per_class[ fd_accdb_cache_class( data_len ) ]++;
    fd_racesan_hook( "accdb_nocache:pre_preadv2" );
    ulong start = off+offsetof( fd_accdb_disk_meta_t, owner );
    if( read_len && read_len<=64UL ) {
      uchar tmp[ 32UL + 64UL ];
      read_full( accdb, start, tmp, 32UL + read_len );
      fd_memcpy( out_owner, tmp,      32UL     );
      fd_memcpy( out_data,  tmp+32UL, read_len );
    } else {
      read_full( accdb, start, out_owner, 32UL );
      if( read_len ) read_full( accdb, start+32UL, out_data, read_len );
    }
    result = FD_ACCDB_READ_ONE_NOCACHE_DISK;
    break;
  }
  *out_lamports   = lamports;
  *out_executable = FD_ACCDB_SIZE_EXEC( es );
  *out_data_len   = data_len;

done:
  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
  return result;
}

int
fd_accdb_read_one_nocache( fd_accdb_t *       accdb,
                           fd_accdb_fork_id_t fork_id,
                           uchar const *      pubkey,
                           ulong *            out_lamports,
                           int *              out_executable,
                           uchar *            out_owner,
                           uchar *            out_data,
                           ulong *            out_data_len ) {
  return fd_accdb_read_one_prefix( accdb, fork_id, pubkey, out_lamports, out_executable, out_owner, out_data, FD_RUNTIME_ACC_SZ_MAX, out_data_len );
}

int
fd_accdb_read_one_meta( fd_accdb_t *       accdb,
                        fd_accdb_fork_id_t fork_id,
                        uchar const *      pubkey,
                        uchar *            out_owner,
                        ulong *            out_data_len ) {
  ulong lamports;
  int   executable;
  return fd_accdb_read_one_nocache( accdb, fork_id, pubkey, &lamports, &executable,
                                   out_owner, NULL, out_data_len );
}

/* visible_meta finds the version of pubkey fork_id sees for the
   metadata-only queries below: *lamports, *es (a size word) and *gen
   (its generation; 0 for an L-only rooted version).  Returns 1 if
   found.  The caller is in an epoch. */

static int
visible_meta( fd_accdb_t *       accdb,
              fd_accdb_fork_id_t fork_id,
              uchar const *      pubkey,
              ulong *            lamports,
              uint *             es,
              uint *             gen ) {
  fd_accdb_disk_meta_t hdr;
  ulong                loc_off;
  uint                 acc = find_visible( accdb, fork_id, pubkey, &hdr, &loc_off );
  if( FD_LIKELY( acc!=UINT_MAX ) ) {
    fd_accdb_accmeta_t const * m = &accdb->acc_pool[ acc ];
    *lamports = FD_VOLATILE_CONST( m->lamports );
    *es       = FD_VOLATILE_CONST( m->executable_size );
    *gen      = m->key.generation;
    return 1;
  }
  if( loc_off==ULONG_MAX ) return 0;
  *lamports = hdr.lamports;
  *es       = hdr.size & ( FD_ACCDB_SIZE_EXEC_BIT|FD_ACCDB_SIZE_MASK );
  *gen      = fd_accdb_disk_gen( hdr.generation );
  return 1;
}

#define EPOCH_ENTER() do {                                                  \
    FD_COMPILER_MFENCE();                                                   \
    FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch ); \
    FD_HW_MFENCE();                                                         \
  } while(0)

#define EPOCH_EXIT() do {                                                   \
    FD_COMPILER_MFENCE();                                                   \
    FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;                       \
  } while(0)

int
fd_accdb_exists( fd_accdb_t *       accdb,
                 fd_accdb_fork_id_t fork_id,
                 uchar const *      pubkey ) {
  EPOCH_ENTER();
  ulong lamports; uint es, gen;
  int result = visible_meta( accdb, fork_id, pubkey, &lamports, &es, &gen ) && lamports;
  EPOCH_EXIT();
  return result;
}

void
fd_accdb_probe_pd_batch( fd_accdb_t *         accdb,
                         fd_accdb_fork_id_t   cur_fork,
                         fd_accdb_fork_id_t   parent_fork,
                         ulong                cnt,
                         fd_pubkey_t const *  pubkeys,
                         fd_accdb_pd_meta_t * out ) {
  if( FD_UNLIKELY( !cnt ) ) return;

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE();

  uint root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id.val ) ].shmem->generation;
  FD_COMPILER_MFENCE();  /* the root before the chain */
  fd_accdb_fork_t const * cur    = &accdb->fork_pool[ cur_fork.val ];
  fd_accdb_fork_t const * parent = &accdb->fork_pool[ parent_fork.val ];
  uint                    cur_gen = cur->shmem->generation;
  ulong                   seed    = accdb->shmem->seed;
  ulong                   mask    = accdb->shmem->chain_cnt-1UL;

  int loc = loc_on( accdb );

  uint                       map_idx[ FD_ACCDB_MAX_ACQUIRE_CNT ];
  uint                       acc    [ FD_ACCDB_MAX_ACQUIRE_CNT ];
  fd_accdb_accmeta_t const * cur_ms [ FD_ACCDB_MAX_ACQUIRE_CNT ];
  fd_accdb_accmeta_t const * par_ms [ FD_ACCDB_MAX_ACQUIRE_CNT ];

  for( ulong off=0UL; off<cnt; off+=FD_ACCDB_MAX_ACQUIRE_CNT ) {
    ulong n = fd_ulong_min( cnt-off, FD_ACCDB_MAX_ACQUIRE_CNT );

    for( ulong i=0UL; i<n; i++ ) {
      map_idx[ i ] = (uint)( fd_hash32( pubkeys[ off+i ].uc, seed ) & mask );
      __builtin_prefetch( &accdb->acc_map[ map_idx[ i ] ], 0, 3 );
    }
    for( ulong i=0UL; i<n; i++ ) {
      acc[ i ] = FD_VOLATILE_CONST( accdb->acc_map[ map_idx[ i ] ] );
      if( FD_LIKELY( acc[ i ]!=UINT_MAX ) ) __builtin_prefetch( &accdb->acc_pool[ acc[ i ] ], 0, 3 );
    }
    for( ulong i=0UL; i<n; i++ ) {
      uchar const *              pk    = pubkeys[ off+i ].uc;
      fd_accdb_accmeta_t const * cur_m = NULL;
      fd_accdb_accmeta_t const * par_m = NULL;
      uint                       a     = acc[ i ];
      while( a!=UINT_MAX ) {
        fd_accdb_accmeta_t const * m    = &accdb->acc_pool[ a ];
        uint                       next = FD_VOLATILE_CONST( m->map.next );
        if( FD_LIKELY( !memcmp( pk, m->key.pubkey, 32UL ) ) ) {
          if( !cur_m && acc_visible_on_fork( m, root_generation, cur_fork, cur ) ) {
            cur_m = m;
          }
          if( cur_m && acc_visible_on_fork( m, root_generation, parent_fork, parent ) ) {
            par_m = m;
            break;
          }
        }
        /* Check unlinked before following next even after capturing cur_m. */
        if( FD_UNLIKELY( fd_accdb_acc_unlinked( m ) ) ) {
          cur_m = NULL;
          par_m = NULL;
          a     = FD_VOLATILE_CONST( accdb->acc_map[ map_idx[ i ] ] );
          continue;
        }
        a = next;
      }

      cur_ms[ i ] = cur_m;
      par_ms[ i ] = par_m;

      fd_accdb_pd_meta_t r = {0};
      if( FD_LIKELY( cur_m ) ) {
        uint  es  = FD_VOLATILE_CONST( cur_m->executable_size );
        ulong lam = FD_VOLATILE_CONST( cur_m->lamports );
        r.cur_live = (uchar)!!lam;
        r.cur_len  = (uint)FD_ACCDB_SIZE_DATA( es );
        r.pd_write = (uchar)( cur_m->key.generation==cur_gen && FD_ACCDB_SIZE_PD_WRITE( es ) );
      }
      if( FD_LIKELY( par_m ) ) {
        r.parent_live = ( par_m==cur_m ) ? r.cur_live : (uchar)!!FD_VOLATILE_CONST( par_m->lamports );
        r.parent_gen  = par_m->key.generation;
      }
      out[ off+i ] = r;
    }

    if( FD_UNLIKELY( loc ) ) {
      /* Under U+L, acc_map (U) holds unrooted versions only; any key
         missing cur_m or par_m falls back to L (non-promoting, so we
         never leave the epoch or spin on acc_pool while holding
         explicit acquires). */
      fd_accdb_loc_key_t lkeys [ FD_ACCDB_MAX_ACQUIRE_CNT ];
      ulong              need_l[ FD_ACCDB_MAX_ACQUIRE_CNT ];
      ulong              need_cnt = 0UL;
      for( ulong i=0UL; i<n; i++ ) {
        if( !cur_ms[ i ] || !par_ms[ i ] ) {
          lkeys [ need_cnt ] = fd_accdb_loc_key( accdb->loc, pubkeys[ off+i ].uc );
          need_l[ need_cnt ] = i;
          fd_accdb_loc_prefetch( accdb->loc, lkeys[ need_cnt ] );
          need_cnt++;
        }
      }
      for( ulong k=0UL; k<need_cnt; k++ ) {
        ulong                i       = need_l[ k ];
        uchar const *        pk      = pubkeys[ off+i ].uc;
        ulong                w       = 0UL;
        uint                 res_idx = UINT_MAX;
        fd_accdb_disk_meta_t hdr;
        if( !loc_find_key( accdb, lkeys[ k ], pk, &w, &hdr, &res_idx ) ) continue;

        fd_accdb_pd_meta_t * r = &out[ off+i ];
        if( FD_LIKELY( res_idx!=UINT_MAX ) ) {
          fd_accdb_accmeta_t * lm = &accdb->acc_pool[ res_idx ];
          loc_touch_hot( accdb, lm );
          ulong lam  = FD_VOLATILE_CONST( lm->lamports );
          uint  es   = FD_VOLATILE_CONST( lm->executable_size );
          uint  lgen = lm->key.generation;
          if( !cur_ms[ i ] ) {
            r->cur_live = (uchar)!!lam;
            r->cur_len  = (uint)FD_ACCDB_SIZE_DATA( es );
            r->pd_write = (uchar)( lgen==cur_gen && FD_ACCDB_SIZE_PD_WRITE( es ) );
          }
          r->parent_live = (uchar)!!lam;
          r->parent_gen  = lgen;
        } else {
          uint dgen = fd_accdb_disk_gen( hdr.generation );
          if( !cur_ms[ i ] ) {
            r->cur_live = (uchar)!!hdr.lamports;
            r->cur_len  = (uint)FD_ACCDB_SIZE_DATA( hdr.size );
            r->pd_write = 0;
          }
          r->parent_live = (uchar)!!hdr.lamports;
          r->parent_gen  = dgen;
        }
      }
    }
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
}

int
fd_accdb_probe_pd_this_fork( fd_accdb_t *       accdb,
                             fd_accdb_fork_id_t fork_id,
                             uchar const *      pubkey,
                             int *              out_pd_write,
                             ulong *            out_data_len,
                             ulong *            out_lamports ) {
  EPOCH_ENTER();
  ulong lamports = 0UL; uint es = 0U, gen = 0U;
  int found     = visible_meta( accdb, fork_id, pubkey, &lamports, &es, &gen );
  int gen_match = found && gen==accdb->fork_pool[ fork_id.val ].shmem->generation;
  EPOCH_EXIT();

  *out_pd_write = gen_match && FD_ACCDB_SIZE_PD_WRITE( es );
  if( gen_match ) {
    *out_data_len = FD_ACCDB_SIZE_DATA( es );
    *out_lamports = lamports;
  }
  return gen_match;
}

ulong
fd_accdb_lamports( fd_accdb_t *       accdb,
                   fd_accdb_fork_id_t fork_id,
                   uchar const *      pubkey ) {
  EPOCH_ENTER();
  ulong lamports = 0UL; uint es, gen;
  if( !visible_meta( accdb, fork_id, pubkey, &lamports, &es, &gen ) ) lamports = 0UL;
  EPOCH_EXIT();
  return lamports;
}

ulong
fd_accdb_data_len( fd_accdb_t *       accdb,
                   fd_accdb_fork_id_t fork_id,
                   uchar const *      pubkey ) {
  EPOCH_ENTER();
  ulong lamports = 0UL; uint es = 0U, gen;
  ulong result = 0UL;
  if( visible_meta( accdb, fork_id, pubkey, &lamports, &es, &gen ) && lamports ) result = FD_ACCDB_SIZE_DATA( es );
  EPOCH_EXIT();
  return result;
}


void
fd_accdb_read_batch_meta( fd_accdb_t *        accdb,
                          fd_accdb_fork_id_t  fork_id,
                          ulong               cnt,
                          fd_pubkey_t const * pubkeys,
                          ulong *             out_lamports,
                          uint *              out_data_len ) {
  if( FD_UNLIKELY( !cnt ) ) return;

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
  FD_HW_MFENCE();

  fd_accdb_fork_t * fork = &accdb->fork_pool[ fork_id.val ];
  ulong             seed = accdb->shmem->seed;
  ulong             mask = accdb->shmem->chain_cnt-1UL;
  int               loc  = loc_on( accdb );
  int               rw   = loc && !!accdb->partition_pool;

  uchar const * pk     [ FD_ACCDB_MAX_ACQUIRE_CNT ];
  uint          map_idx[ FD_ACCDB_MAX_ACQUIRE_CNT ];
  uint          acc    [ FD_ACCDB_MAX_ACQUIRE_CNT ];

  for( ulong off=0UL; off<cnt; off+=FD_ACCDB_MAX_ACQUIRE_CNT ) {
    ulong n = fd_ulong_min( cnt-off, FD_ACCDB_MAX_ACQUIRE_CNT );
    for( ulong i=0UL; i<n; i++ ) pk[ i ] = pubkeys[ off+i ].uc;

    for(;;) {
      uint root_generation = accdb->fork_pool[ FD_VOLATILE_CONST( accdb->shmem->root_fork_id ).val ].shmem->generation;
      FD_COMPILER_MFENCE();  /* the root before the chain */

      for( ulong i=0UL; i<n; i++ ) {
        map_idx[ i ] = (uint)( fd_hash32( pk[ i ], seed ) & mask );
        __builtin_prefetch( &accdb->acc_map[ map_idx[ i ] ], 0, 3 );
      }
      for( ulong i=0UL; i<n; i++ ) {
        acc[ i ] = FD_VOLATILE_CONST( accdb->acc_map[ map_idx[ i ] ] );
        if( FD_LIKELY( acc[ i ]!=UINT_MAX ) ) __builtin_prefetch( &accdb->acc_pool[ acc[ i ] ], 0, 3 );
      }
      for( ulong i=0UL; i<n; i++ ) {
        acc[ i ] = u_walk( accdb, fork, fork_id.val, root_generation, pk[ i ], map_idx[ i ] );
      }
      if( FD_LIKELY( !loc ) ) break;

      /* Batched L probe: resolves RESIDENT hits in RAM and starts
         readahead for DISK candidates. */
      loc_readahead_batch( accdb, n, pk, acc, rw ? (sizeof(fd_accdb_disk_meta_t)+FD_ACCDB_LOC_RA_DATA) : sizeof(fd_accdb_disk_meta_t) );
      if( !rw ) break;

      int restart = 0;
      for( ulong i=0UL; i<n; i++ ) {
        if( FD_LIKELY( acc[ i ]!=UINT_MAX ) ) continue;
        uint a = loc_acquire( accdb, fork, fork_id, pk[ i ], map_idx[ i ] );
        if( FD_UNLIKELY( a==LOC_ACQ_WAIT ) ) { acc_wait( accdb ); restart = 1; break; }
        acc[ i ] = a;
      }
      if( FD_LIKELY( !restart ) ) break;
    }

    for( ulong i=0UL; i<n; i++ ) {
      ulong lamports = 0UL;
      uint  data_len = 0U;
      if( FD_LIKELY( acc[ i ]!=UINT_MAX ) ) {
        fd_accdb_accmeta_t const * m = &accdb->acc_pool[ acc[ i ] ];
        lamports = FD_VOLATILE_CONST( m->lamports );
        if( FD_LIKELY( lamports ) ) data_len = FD_ACCDB_SIZE_DATA( FD_VOLATILE_CONST( m->executable_size ) );
      } else if( FD_UNLIKELY( loc && !rw ) ) {
        uint es, gen;
        if( visible_meta( accdb, fork_id, pk[ i ], &lamports, &es, &gen ) && lamports ) data_len = FD_ACCDB_SIZE_DATA( es );
        else lamports = 0UL;
      }
      out_lamports[ off+i ] = lamports;
      out_data_len[ off+i ] = data_len;
    }
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
}

void
fd_accdb_readahead( fd_accdb_t *        accdb,
                    ulong               cnt,
                    fd_pubkey_t const * pubkeys ) {
  ulong seed = accdb->shmem->seed;
  ulong mask = accdb->shmem->chain_cnt-1UL;
  int   loc  = loc_on( accdb );

  uint  map_idx[ FD_ACCDB_MAX_ACQUIRE_CNT ];
  uint  acc    [ FD_ACCDB_MAX_ACQUIRE_CNT ];
  ulong rec_off[ FD_ACCDB_MAX_ACQUIRE_CNT ];
  ulong rec_len[ FD_ACCDB_MAX_ACQUIRE_CNT ];

  for( ulong off=0UL; off<cnt; off+=FD_ACCDB_MAX_ACQUIRE_CNT ) {
    ulong n       = fd_ulong_min( cnt-off, FD_ACCDB_MAX_ACQUIRE_CNT );
    ulong rec_cnt = 0UL;

    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( accdb->shmem->epoch );
    FD_HW_MFENCE();

    for( ulong i=0UL; i<n; i++ ) {
      map_idx[ i ] = (uint)( fd_hash32( pubkeys[ off+i ].uc, seed ) & mask );
      __builtin_prefetch( &accdb->acc_map[ map_idx[ i ] ], 0, 3 );
    }
    for( ulong i=0UL; i<n; i++ ) {
      acc[ i ] = FD_VOLATILE_CONST( accdb->acc_map[ map_idx[ i ] ] );
      if( FD_LIKELY( acc[ i ]!=UINT_MAX ) ) __builtin_prefetch( &accdb->acc_pool[ acc[ i ] ], 0, 3 );
    }
    for( ulong i=0UL; i<n; i++ ) {
      int found = 0;
      for( uint a=acc[ i ]; a!=UINT_MAX; ) {
        fd_accdb_accmeta_t const * m    = &accdb->acc_pool[ a ];
        uint                       next = FD_VOLATILE_CONST( m->map.next );
        if( FD_LIKELY( !memcmp( pubkeys[ off+i ].uc, m->key.pubkey, 32UL ) ) ) {
          found = 1;
          uint  es       = FD_ACCDB_DATA_ES( FD_VOLATILE_CONST( m->data ) );
          ulong file_off = fd_accdb_acc_offset( m );
          if( FD_UNLIKELY( !FD_ACCDB_SIZE_CACHE_VALID( es ) && FD_ACCDB_OFF_CLEAN( file_off ) && FD_VOLATILE_CONST( m->lamports ) ) ) {
            if( FD_LIKELY( rec_cnt<FD_ACCDB_MAX_ACQUIRE_CNT ) ) {
              rec_off[ rec_cnt   ] = file_off;
              rec_len[ rec_cnt++ ] = rec_sz( es );
            }
          }
          break;
        }
        a = FD_UNLIKELY( fd_accdb_acc_unlinked( m ) ) ? FD_VOLATILE_CONST( accdb->acc_map[ map_idx[ i ] ] ) : next;
      }
      if( FD_UNLIKELY( !found && loc ) ) {
        fd_accdb_loc_key_t  lk = fd_accdb_loc_key( accdb->loc, pubkeys[ off+i ].uc );
        fd_accdb_loc_iter_t it[1];
        for( ulong * s=fd_accdb_loc_iter_init( accdb->loc, lk, it ); s; s=fd_accdb_loc_iter_next( accdb->loc, it ) ) {
          ulong w = FD_VOLATILE_CONST( *s );
          if( FD_UNLIKELY( w==FD_ACCDB_LOC_FREE || fd_accdb_loc_slot_busy( w ) ) ) continue;
          if( fd_accdb_loc_slot_resident( w ) ) {
            uint a = fd_accdb_loc_slot_acc_idx( w );
            if( FD_LIKELY( (ulong)a<accdb->shmem->acc_max && !memcmp( accdb->acc_pool[ a ].key.pubkey, pubkeys[ off+i ].uc, 32UL ) ) ) {
              fd_accdb_accmeta_t const * m        = &accdb->acc_pool[ a ];
              uint                       es       = FD_ACCDB_DATA_ES( FD_VOLATILE_CONST( m->data ) );
              ulong                      file_off = fd_accdb_acc_offset( m );
              if( FD_UNLIKELY( !FD_ACCDB_SIZE_CACHE_VALID( es ) && FD_ACCDB_OFF_CLEAN( file_off ) && FD_VOLATILE_CONST( m->lamports ) ) ) {
                if( FD_LIKELY( rec_cnt<FD_ACCDB_MAX_ACQUIRE_CNT ) ) {
                  rec_off[ rec_cnt   ] = file_off;
                  rec_len[ rec_cnt++ ] = rec_sz( es );
                }
              }
              break;
            }
            continue;
          }
          if( FD_LIKELY( rec_cnt<FD_ACCDB_MAX_ACQUIRE_CNT ) ) {
            rec_off[ rec_cnt   ] = fd_accdb_loc_slot_off( w );
            rec_len[ rec_cnt++ ] = sizeof(fd_accdb_disk_meta_t)+FD_ACCDB_LOC_RA_DATA;
          }
        }
      }
    }

    FD_COMPILER_MFENCE();
    FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;

    /* readahead() can block, so not in the epoch.  A record may move
       meanwhile, which only wastes the hint. */
    for( ulong i=0UL; i<rec_cnt; i++ ) read_start( accdb, rec_off[ i ], rec_len[ i ] );
  }
}

#undef EPOCH_ENTER
#undef EPOCH_EXIT

/* background_preevict (the accdb tile) refills a class's free lines up
   to its target, as hints in the joins' rings.  It runs when the class
   drops below low water or a join ran out, and visits at most
   PREEVICT_TICK_BUDGET lines and reads about PREEVICT_SCAN_BUDGET
   hazard entries per class per call.  force (tests) sweeps
   every class eight times. */

#define PREEVICT_TICK_BUDGET (1024UL)

/* PREEVICT_SCAN_BUDGET bounds the hazard entries one pass reads per
   class: each CLOCK batch scans every join's list, so long lists (big
   bundles) get fewer batches per pass. */
#define PREEVICT_SCAN_BUDGET (4096UL)

static void
background_preevict( fd_accdb_t * accdb,
                     int *        charge_busy,
                     int          force ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;
  if( FD_LIKELY( !force ) ) {
    long now = fd_tickcount();
    if( FD_LIKELY( now-accdb->preevict_ticks<accdb->preevict_interval ) ) {
      *charge_busy |= accdb->preevict_pending;
      return;
    }
    accdb->preevict_ticks   = now;
    accdb->preevict_pending = 0;
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( shmem->epoch );
  FD_HW_MFENCE(); /* StoreLoad: victims' accmetas are read until their records publish */

  ulong joiner_cnt = fd_ulong_min( FD_VOLATILE_CONST( shmem->joiner_cnt ), FD_ACCDB_MAX_JOINERS );

  /* Batches per class this pass: a scan costs about every list's length */
  ulong hz_len = joiner_cnt;
  for( ulong j=0UL; j<joiner_cnt; j++ ) hz_len += fd_ulong_min( FD_VOLATILE_CONST( shmem->cache_hazard[ j ].cnt ), FD_ACCDB_HAZARD_MAX );
  ulong scan_max = fd_ulong_max( 1UL, PREEVICT_SCAN_BUDGET/hz_len );

  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    ulong max_c = shmem->cache_class_max[ c ];

    /* Tests: free everything */
    if( FD_UNLIKELY( force ) ) {
      for( ulong budget=8UL*max_c; budget; ) {
        uint  got[ RECLAIM_MAX ];
        ulong visit = fd_ulong_min( budget, 2UL*RECLAIM_MAX );
        ulong n     = line_reclaim( accdb, c, visit, RECLAIM_MAX, got, 1 );
        budget -= visit;
        for( ulong k=0UL; k<n; k++ ) line_free( accdb, got[ k ] );
      }
      continue;
    }

    /* Count free lines and demand */
    ulong have  [ FD_ACCDB_MAX_JOINERS ];   /* untaken hints (never less than this) */
    uchar active[ FD_ACCDB_MAX_JOINERS ];   /* the join allocates in class c */
    ulong free_c = max_c - fd_ulong_min( FD_VOLATILE_CONST( shmem->cache_class_init[ c ].val ), max_c );
    ulong hungry = 0UL;
    for( ulong j=0UL; j<joiner_cnt; j++ ) {
      fd_accdb_ring_t * r = &shmem->cache_ring[ j ][ c ];
      have  [ j ] = fd_ulong_min( r->p.prod - FD_VOLATILE_CONST( r->c.cons ), FD_ACCDB_RING_N );
      active[ j ] = (uchar)( FD_VOLATILE_CONST( r->c.cons ) || FD_VOLATILE_CONST( r->p.hungry ) );
      free_c += have[ j ];
      hungry += !!FD_VOLATILE_CONST( r->p.hungry );
    }

    /* Decide how many to free, capped by the rings' room */
    if( FD_LIKELY( free_c>=shmem->cache_free_low_water[ c ] && !hungry ) ) continue;
    *charge_busy = 1;
    ulong want   = fd_ulong_sat_sub( shmem->cache_free_target[ c ], free_c ) + hungry*RECLAIM_MAX;
    ulong room   = 0UL;   /* a line freed past the rings' room would be invisible to the next count */
    for( ulong j=0UL; j<joiner_cnt; j++ ) room += active[ j ] ? FD_ACCDB_RING_N-have[ j ] : 0UL;
    want = fd_ulong_min( want, room );

    /* Reclaim in batches, handing each line to the neediest ring */
    ulong budget    = PREEVICT_TICK_BUDGET;
    ulong scans     = scan_max;
    ulong batch     = fd_accdb_cache_slot_sz[ c ]<RECLAIM_LARGE_SZ ? RECLAIM_MAX : 1UL;
    int   taken_any = 0;
    while( want && budget && scans-- ) {
      uint  got[ RECLAIM_MAX ];
      ulong visit = fd_ulong_min( budget, 2UL*RECLAIM_MAX );
      ulong n     = line_reclaim( accdb, c, visit, fd_ulong_min( want, batch ), got, 1 );
      budget -= visit;
      want   -= n;
      taken_any |= !!n;
      for( ulong k=0UL; k<n; k++ ) {
        ulong best = ULONG_MAX;
        for( ulong j=0UL; j<joiner_cnt; j++ ) {
          if( active[ j ] && have[ j ]<FD_ACCDB_RING_N && ( best==ULONG_MAX || have[ j ]<have[ best ] ) ) best = j;
        }
        fd_accdb_cache_line_t * l = line_at( accdb, got[ k ] );
        FD_COMPILER_MFENCE();  /* the take before the line is free */
        FD_VOLATILE( l->state ) = FD_ACCDB_LINE_FREE;
        if( FD_UNLIKELY( best==ULONG_MAX ) ) continue;  /* unhinted: CLOCK takes it */
        fd_accdb_ring_t * r = &shmem->cache_ring[ best ][ c ];
        FD_COMPILER_MFENCE();  /* free before its slot */
        FD_VOLATILE( r->e[ r->p.prod%FD_ACCDB_RING_N ] ) = got[ k ];
        r->p.prod++;
        have[ best ]++;
      }
    }

    /* Answer the hungry joins that got lines.  Stay busy if the budget
       ran out, or one is still hungry. */
    if( FD_UNLIKELY( want && taken_any ) ) accdb->preevict_pending = 1;
    for( ulong j=0UL; j<joiner_cnt; j++ ) {
      fd_accdb_ring_t * r = &shmem->cache_ring[ j ][ c ];
      if( FD_LIKELY( !FD_VOLATILE_CONST( r->p.hungry ) ) ) continue;
      if( have[ j ] ) FD_VOLATILE( r->p.hungry ) = 0UL;
      else            accdb->preevict_pending = 1;
    }
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;
}

/* Index cache eviction (U+L mode, the accdb tile).  L holds every
   rooted account as either DISK(off) or RESIDENT(acc_idx).  Evicting a
   clean resident rooted accmeta (generation < root_gen, OFF_CLEAN) is
   a single store of DISK(off) into its L slot followed by epoch
   retirement via deferred_acc_append (no U chain splice, no
   evict_writeback).  Uses a 1-bit CLOCK recency hint (HOT_BIT) so
   one-shot cold scans are evicted before hot working-set descriptors.
   If a sweep makes no progress while evicting (dirty rooted lines),
   falls back to background_preevict(..., 1) to flush them. */

#define EVICT_HI_PCT    (90UL)
#define EVICT_LO_PCT    (80UL)
#define EVICT_VISIT_MAX (16384UL)

static void
background_evict( fd_accdb_t * accdb,
                  int *        charge_busy ) {
  if( FD_LIKELY( !loc_on( accdb ) ) ) return;
  fd_accdb_shmem_t * shmem = accdb->shmem;
  ulong max  = shmem->acc_max;
  ulong live = FD_VOLATILE_CONST( shmem->acc_live );
  shmem->shmetrics->index_live = live;   /* gauge */
  if( !accdb->evicting ) {
    if( FD_LIKELY( live*100UL<max*EVICT_HI_PCT && !acc_pool_is_empty( accdb->acc_pool_join ) ) ) return;
    accdb->evicting = 1;
  }
  /* Only retire into an empty batch (one batch is held at a time) */
  if( FD_UNLIKELY( shmem->done.retiring || shmem->deferred_acc_head!=UINT_MAX ) ) { *charge_busy = 1; return; }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = FD_VOLATILE_CONST( shmem->epoch );
  FD_HW_MFENCE();

  uint  root_gen = accdb->fork_pool[ shmem->root_fork_id.val ].shmem->generation;
  ulong lo       = max*EVICT_LO_PCT/100UL;
  ulong evicted  = 0UL;
  ulong dirty_sk = 0UL;
  for( ulong v=0UL; v<EVICT_VISIT_MAX && live-evicted>lo; v++ ) {
    ulong idx = accdb->evict_hand;
    accdb->evict_hand = fd_ulong_if( idx+1UL>=max, 0UL, idx+1UL );
    fd_accdb_accmeta_t * m  = &accdb->acc_pool[ idx ];
    ulong                d  = FD_VOLATILE_CONST( m->data );
    uint                 es = FD_ACCDB_DATA_ES( d );
    if( FD_ACCDB_SIZE_UNLINKED( es ) ) continue;

    ulong off = fd_accdb_acc_offset( m );
    if( FD_UNLIKELY( off==FD_ACCDB_OFF_DEAD ) ) {
      /* Dead boot-time root-commit orphan: EBR-retire it now */
      if( m->key.generation<=root_gen ) {
        deferred_acc_append( accdb, (uint)idx );
        evicted++;
      }
      continue;
    }
    /* Unrooted versions and current root-fork versions stay */
    if( m->key.generation>=root_gen ) continue;
    if( off==FD_ACCDB_OFF_UPDATING ) continue;
    if( !FD_ACCDB_OFF_CLEAN( off ) ) { dirty_sk++; continue; }

    /* Verify this accmeta is the live RESIDENT handle in L (also
       filters out free pool elements, which have no RESIDENT slot) */
    ulong * slot = fd_accdb_loc_find_resident( accdb->loc, fd_accdb_loc_key( accdb->loc, m->key.pubkey ), (uint)idx );
    if( !slot ) continue;

    /* 1-bit CLOCK: clear HOT_BIT on first pass, evict on second */
    if( FD_ACCDB_SIZE_HOT( es ) ) {
      FD_ATOMIC_CAS( &m->data, d, d & ~FD_ACCDB_DATA( 0U, FD_ACCDB_SIZE_HOT_BIT ) );
      continue;
    }

    /* Clean rooted RESIDENT(idx) -> DISK(off): single store, then
       epoch-retire acc_idx. */
    ulong w = FD_VOLATILE_CONST( *slot );
    FD_COMPILER_MFENCE();
    FD_VOLATILE( *slot ) = fd_accdb_loc_slot_with( w, off );
    fd_racesan_hook( "accdb_evict:post_mark" );
    deferred_acc_append( accdb, (uint)idx );
    evicted++;
  }
  accdb->shmem->shmetrics->loc_evicted += evicted;   /* accdb tile only */
  if( evicted ) {
    shmem->deferred_epoch = FD_ATOMIC_FETCH_AND_ADD( &shmem->epoch, 1UL );
    fd_accdb_done_t done = shmem->done;
    done.retiring = 1U;
    FD_COMPILER_MFENCE();
    FD_VOLATILE( shmem->done.u ) = done.u;
    FD_COMPILER_MFENCE();
    *charge_busy = 1;
  }
  if( live-evicted<=lo ) accdb->evicting = 0;
  else                   *charge_busy    = 1;

  FD_COMPILER_MFENCE();
  FD_VOLATILE( *accdb->my_epoch_slot ) = ULONG_MAX;

  /* If eviction made no progress because dirty rooted lines are holding
     accmetas, ask preevict to flush dirty lines. */
  if( FD_UNLIKELY( !evicted && dirty_sk && accdb->evicting ) ) {
    background_preevict( accdb, charge_busy, 1 );
  }
}

/* snapshot_write_loc loads one full-snapshot record into L (location
   table mode: a full load does not touch R).  Returns an
   FD_ACCDB_SNAPSHOT_WRITE_* code, or -1 on a corrupt snapshot.  The
   record is on disk (snapin writes before it indexes); its header's
   generation holds its snapshot slot.

   Lock free: only snapin tiles write L during a full load, and two of
   them only meet on a key the snapshot holds at several slots.  A tile
   scans the key's candidates; finding the key, it swaps in the newer
   record with a CAS.  Not finding it, it inserts, then scans again for
   an insert of the same key that raced its own (both inserts are
   locked CASes, so of two racing tiles at least one sees the other).
   Whichever tile's CAS removes the older record accounts for it, so
   every record is counted once as loaded, replaced or ignored.  A BUSY
   word is a slot being freed; it is skipped. */

static int
snapshot_write_loc( fd_accdb_t *       accdb,
                    uchar const *      pubkey,
                    ulong              slot,
                    ulong              lamports,
                    ulong              file_off,
                    ulong              entry_sz,
                    ulong *            replaced_lamports,
                    ulong *            ignored_lamports,
                    ulong *            used_added,
                    ulong *            used_removed ) {
  fd_accdb_loc_t *   loc    = accdb->loc;
  fd_accdb_loc_key_t key    = fd_accdb_loc_key( loc, pubkey );
  ulong *            mine   = NULL;   /* our slot, once inserted (it names file_off until a newer record replaces it) */
  int                result = FD_ACCDB_SNAPSHOT_WRITE_LOADED;
  fd_accdb_loc_iter_t it[1];

rescan:
  for( ulong * s=fd_accdb_loc_iter_init( loc, key, it ); s; s=fd_accdb_loc_iter_next( loc, it ) ) {
    ulong w = FD_VOLATILE_CONST( *s );
    if( FD_UNLIKELY( w==FD_ACCDB_LOC_FREE || fd_accdb_loc_slot_busy( w ) || fd_accdb_loc_slot_off( w )==file_off ) ) continue;
    fd_accdb_disk_meta_t hdr;
    read_full( accdb, fd_accdb_loc_slot_off( w ), &hdr, sizeof(fd_accdb_disk_meta_t) );
    if( FD_LIKELY( memcmp( hdr.pubkey, pubkey, 32UL ) ) ) { FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->loc_false_match, 1UL ); continue; }
    ulong old_slot = fd_accdb_disk_snap_slot( hdr.generation );
    if( FD_UNLIKELY( old_slot==slot ) ) {
      FD_LOG_WARNING(( "corrupt snapshot: duplicate account at slot %lu", slot ));
      return -1;
    }

    if( old_slot>slot ) {
      /* Ours is older.  Not inserted yet: drop it.  Inserted: remove it,
         unless the newer record's tile already did (and counted it). */
      if( mine ) {
        ulong mw = FD_VOLATILE_CONST( *mine );
        if( fd_accdb_loc_slot_off( mw )!=file_off || !fd_accdb_loc_claim( mine, mw ) ) return result;
        fd_accdb_loc_free( loc, key, mine );
        FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->loc_used, 1UL );
        *used_removed += entry_sz;
      }
      fd_accdb_shmem_bytes_freed( accdb->shmem, file_off, entry_sz );
      *ignored_lamports += lamports;
      return FD_ACCDB_SNAPSHOT_WRITE_IGNORED;
    }

    /* Ours is newer: swap it in (not inserted yet), or remove the older
       one (inserted).  A failed CAS means the slot changed; rescan. */
    ulong old_sz = rec_sz( hdr.size );
    if( !mine ) {
      if( FD_UNLIKELY( FD_ATOMIC_CAS( s, w, fd_accdb_loc_slot_with( w, file_off ) )!=w ) ) goto rescan;
      mine = s;
      *used_added += entry_sz;
    } else {
      if( FD_UNLIKELY( !fd_accdb_loc_claim( s, w ) ) ) goto rescan;
      fd_accdb_loc_free( loc, key, s );
      FD_ATOMIC_FETCH_AND_SUB( &accdb->shmem->shmetrics->loc_used, 1UL );
    }
    fd_accdb_shmem_bytes_freed( accdb->shmem, fd_accdb_loc_slot_off( w ), old_sz );
    *used_removed      += old_sz;
    *replaced_lamports += hdr.lamports;
    if( hdr.lamports ) result = FD_ACCDB_SNAPSHOT_WRITE_REPLACED;
    goto rescan;   /* look for a racing insert of the key */
  }
  if( mine ) return result;

  mine = fd_accdb_loc_insert( loc, key, file_off );
  if( FD_UNLIKELY( !mine ) ) FD_LOG_ERR(( "accounts database location table is full during snapshot loading, increase [accounts.max_accounts], current value is %lu", accdb->shmem->max_accounts ));
  FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->shmetrics->loc_used, 1UL );
  *used_added += entry_sz;
  goto rescan;
}

/* snapshot_incr_loc looks an incremental record's key up in L (the
   rooted version from the full load, location table mode).  Returns 1
   and fills *old_slot and *old_lamports if found. */

static int
snapshot_incr_loc( fd_accdb_t *  accdb,
                   uchar const * pubkey,
                   ulong *       old_slot,
                   ulong *       old_lamports,
                   uint *        slot_idx,
                   uint *        rec_size ) {
  ulong w;
  uint  res_idx = UINT_MAX;
  fd_accdb_disk_meta_t hdr;
  ulong * s = loc_find_key( accdb, fd_accdb_loc_key( accdb->loc, pubkey ), pubkey, &w, &hdr, &res_idx );
  if( !s ) return 0;
  FD_TEST( res_idx==UINT_MAX );   /* full load writes DISK slots only */
  *slot_idx     = fd_accdb_loc_slot_idx( accdb->loc, s );
  *rec_size     = (uint)rec_sz( hdr.size );
  *old_slot     = fd_accdb_disk_snap_slot( hdr.generation );
  *old_lamports = hdr.lamports;
  return 1;
}

void
fd_accdb_snapshot_readahead( fd_accdb_t *          accdb,
                             fd_accdb_fork_id_t    fork_id,
                             ulong                 cnt,
                             uchar const * const * pubkeys ) {
  if( FD_LIKELY( !loc_on( accdb ) || fork_id.val==USHORT_MAX ) ) return;   /* only an incremental reads L */
  for( ulong off=0UL; off<cnt; off+=LOC_RA_BATCH_MAX ) {
    loc_readahead_batch( accdb, fd_ulong_min( LOC_RA_BATCH_MAX, cnt-off ), pubkeys+off, NULL, sizeof(fd_accdb_disk_meta_t) );
  }
}

int
fd_accdb_snapshot_write_batch( fd_accdb_t *        accdb,
                               fd_accdb_fork_id_t  fork_id,
                               ulong               cnt,
                               uchar const * const pubkeys[],
                               ulong  const        slots[],
                               ulong  const        lamports[],
                               ulong  const        data_lens[],
                               int    const        executables[],
                               ulong  const        file_offsets[],
                               ulong *             accounts_ignored,
                               ulong *             accounts_replaced,
                               ulong *             accounts_loaded,
                               ulong *             out_replaced_lamports,
                               ulong *             out_ignored_lamports,
                               uchar *             results ) {
  FD_TEST( cnt>0UL && cnt<=FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX );

  int incremental = fork_id.val!=USHORT_MAX;

  fd_accdb_fork_t * fork     = NULL;
  uint              fork_gen = 0U;
  if( FD_UNLIKELY( incremental ) ) {
    fork     = &accdb->fork_pool[ fork_id.val ];
    fork_gen = fork->shmem->generation;
  }

  ulong seed      = accdb->shmem->seed;
  ulong chain_msk = accdb->shmem->chain_cnt - 1UL;
  if( FD_UNLIKELY( !incremental && accdb->shmem->root_fork_id.val==USHORT_MAX ) ) {
    FD_LOG_ERR(( "snapshot_write_batch called without a root fork attached" ));
  }
  uint  gen       = incremental ? 0U : accdb->fork_pool[ accdb->shmem->root_fork_id.val ].shmem->generation;

  ulong ignored           = 0UL;
  ulong replaced          = 0UL;
  ulong loaded            = 0UL;
  ulong cross_replaced    = 0UL; /* cross-fork overrides (subset of replaced) */
  ulong replaced_lamports = 0UL;
  ulong ignored_lamports  = 0UL;
  int   result            = 0;

  /* Snapshot slots are stored in the 32-bit cache_idx scratch field
     during loading.  Reject anything that would truncate. */
  for( ulong i=0UL; i<cnt; i++ ) {
    if( FD_UNLIKELY( slots[ i ]>=UINT_MAX ) ) FD_LOG_ERR(( "snapshot slot %lu exceeds 2^32-2, accdb format must be widened", slots[ i ] ));
  }

  /* Phase 1: compute hashes and prefetch chain heads. */

  ulong hashes[ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  for( ulong i=0UL; i<cnt; i++ ) {
    hashes[ i ] = fd_hash32( pubkeys[ i ], seed ) & chain_msk;
    __builtin_prefetch( &accdb->acc_map[ hashes[ i ] ], 1, 1 );
  }

  /* Phase 1b: reject same-slot duplicate pubkeys. */

  for( ulong i=1UL; i<cnt; i++ ) {
    for( ulong j=0UL; j<i; j++ ) {
      if( FD_UNLIKELY( hashes[ j ]==hashes[ i ] && slots[ j ]==slots[ i ] &&
                       !memcmp( pubkeys[ j ], pubkeys[ i ], 32UL ) ) ) {
        FD_LOG_WARNING(( "corrupt snapshot: duplicate pubkey within a single batch (entries %lu and %lu, slots %lu and %lu)", j, i, slots[ j ], slots[ i ] ));
        return -1;
      }
    }
  }

  /* Location table mode, full snapshot: L only */
  if( FD_UNLIKELY( loc_on( accdb ) && !incremental ) ) {
    ulong used_added = 0UL, used_removed = 0UL;
    for( ulong i=0UL; i<cnt; i++ ) fd_accdb_loc_prefetch( accdb->loc, fd_accdb_loc_key( accdb->loc, pubkeys[ i ] ) );
    for( ulong i=0UL; i<cnt; i++ ) {
      if( FD_UNLIKELY( file_offsets[ i ]>=FD_ACCDB_LOC_FILE_SZ_MAX ) ) FD_LOG_ERR(( "accounts database file exceeds the location table's %lu byte range", FD_ACCDB_LOC_FILE_SZ_MAX ));
      int r = snapshot_write_loc( accdb, pubkeys[ i ], slots[ i ], lamports[ i ], file_offsets[ i ], sizeof(fd_accdb_disk_meta_t)+data_lens[ i ],
                                  &replaced_lamports, &ignored_lamports, &used_added, &used_removed );
      if( FD_UNLIKELY( r<0 ) ) { result = -1; break; }
      results[ i ] = (uchar)r;
      ignored  += (ulong)( r==FD_ACCDB_SNAPSHOT_WRITE_IGNORED  );
      replaced += (ulong)( r==FD_ACCDB_SNAPSHOT_WRITE_REPLACED );
      loaded   += (ulong)( r==FD_ACCDB_SNAPSHOT_WRITE_LOADED   );
    }
    accdb->write_stats.disk_used_added      += used_added;
    accdb->write_stats.disk_used_removed    += used_removed;
    accdb->write_stats.accounts_total_added += loaded;
    *accounts_ignored      = ignored;
    *accounts_replaced     = replaced;
    *accounts_loaded       = loaded;
    *out_replaced_lamports = replaced_lamports;
    *out_ignored_lamports  = ignored_lamports;
    return result;
  }

  fd_accdb_accmeta_t * acquired[ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  if( FD_UNLIKELY( !acc_pool_acquire_batch( accdb->acc_pool_join, cnt, acquired ) ) ) {
    FD_LOG_ERR(( "accounts database ran out of space during snapshot loading, increase [accounts.max_accounts], current value is %lu", acc_pool_ele_max( accdb->acc_pool_join ) ));
  }

  /* Phase 1c: prefetch acquired accmetas for write (RFO) and
     speculatively prefetch the first chain node of non-empty buckets. */
  for( ulong i=0UL; i<cnt; i++ ) {
    __builtin_prefetch( acquired[ i ], 1, 1 );
    uint h = FD_VOLATILE_CONST( accdb->acc_map[ hashes[ i ] ] );
    if( h!=UINT_MAX ) __builtin_prefetch( &accdb->acc_pool[ h ], 0, 1 );
  }

  /* Phase 2: index each record, lock free.  Chains stay walkable
     throughout (the accdb tile may walk and splice them meanwhile).

     A new version is prepended by a CAS of the chain head; a failed
     CAS walks the chain again.  A version of the key already loaded
     into this load's fork (another record of it, possibly another
     snapin tile's) is updated in place instead, under a claim: its
     slot word (cache_idx) is CASed to SLOT_BUSY, so two tiles with the
     same key serialize on that accmeta and the newer slot wins.  Two
     tiles inserting the same key race on the head CAS: the loser walks
     again and finds the winner's version.  Snapin never unlinks (only
     the accdb tile does), so nothing is freed here but disk bytes. */

#define SLOT_BUSY UINT_MAX

  ulong used_bytes_added   = 0UL;
  ulong used_bytes_removed = 0UL;
  ulong acquired_used      = 0UL;

  for( ulong i=0UL; i<cnt; i++ ) {
    FD_TEST( lamports[ i ] || !data_lens[ i ] );
    ulong entry_sz = sizeof(fd_accdb_disk_meta_t)+data_lens[ i ];
    uint  slot     = (uint)slots[ i ];

    int   loc_done     = 0;   /* L looked up (once: L is not written during an incremental load) */
    int   loc_found    = 0;
    uint  loc_sidx     = UINT_MAX;
    uint  loc_rsz      = 0U;
    ulong loc_slot     = 0UL;
    ulong loc_lamports = 0UL;

    for(;;) {
      /* Walk: this fork's version of the key, and a version from the
         full load (any other generation) */
      uint                 head           = FD_VOLATILE_CONST( accdb->acc_map[ hashes[ i ] ] );
      fd_accdb_accmeta_t * existing       = NULL;
      fd_accdb_accmeta_t * cross_existing = NULL;
      for( uint a=head; a!=UINT_MAX; ) {
        fd_accdb_accmeta_t * candidate = &accdb->acc_pool[ a ];
        uint                 cand_next = FD_VOLATILE_CONST( candidate->map.next );
        if( FD_LIKELY( cand_next!=UINT_MAX ) ) __builtin_prefetch( &accdb->acc_pool[ cand_next ], 0, 1 );
        if( FD_UNLIKELY( !memcmp( pubkeys[ i ], candidate->key.pubkey, 32UL ) ) ) {
          if( incremental && candidate->key.generation==fork_gen ) existing = candidate;
          else if( !cross_existing )                               cross_existing = candidate;
          if( existing || !incremental ) break;
        }
        if( FD_UNLIKELY( fd_accdb_acc_unlinked( candidate ) ) ) {
          head = FD_VOLATILE_CONST( accdb->acc_map[ hashes[ i ] ] );
          a = head; existing = NULL; cross_existing = NULL;
          continue;
        }
        a = cand_next;
      }
      if( !incremental ) { existing = cross_existing; cross_existing = NULL; }   /* full load: one generation */

      /* Update in place: claim the version's slot word */
      if( existing ) {
        uint old_slot;
        for(;;) {
          old_slot = FD_VOLATILE_CONST( existing->cache_idx );
          if( FD_UNLIKELY( old_slot==SLOT_BUSY ) ) { FD_SPIN_PAUSE(); continue; }
          if( old_slot>=slot ) break;
          if( FD_LIKELY( FD_ATOMIC_CAS( &existing->cache_idx, old_slot, SLOT_BUSY )==old_slot ) ) break;
        }
        if( FD_UNLIKELY( old_slot==slot ) ) {
          FD_LOG_WARNING(( "corrupt snapshot: duplicate account at slot %lu", slots[ i ] ));
          result = -1;
          goto fini;
        }
        if( old_slot>slot ) {
          results[ i ] = FD_ACCDB_SNAPSHOT_WRITE_IGNORED;
          fd_accdb_shmem_bytes_freed( accdb->shmem, file_offsets[ i ], entry_sz );
          ignored_lamports += lamports[ i ];
          ignored++;
          break;
        }
        ulong old_sz = sizeof(fd_accdb_disk_meta_t) + FD_ACCDB_SIZE_DATA( existing->executable_size );
        fd_accdb_shmem_bytes_freed( accdb->shmem, fd_accdb_acc_offset( existing ), old_sz );
        used_bytes_removed += old_sz;
        replaced_lamports  += existing->lamports;
        replaced++;
        results[ i ] = existing->lamports ? FD_ACCDB_SNAPSHOT_WRITE_REPLACED : FD_ACCDB_SNAPSHOT_WRITE_LOADED;
        existing->lamports        = lamports[ i ];
        existing->executable_size = FD_ACCDB_SIZE_PACK( (uint)data_lens[ i ], executables[ i ] );
        existing->offset_fork     = incremental ? fd_accdb_acc_pack_offset_fork( file_offsets[ i ], fork_id.val ) : file_offsets[ i ];
        FD_COMPILER_MFENCE();   /* the fields before the release */
        FD_VOLATILE( existing->cache_idx ) = slot;
        used_bytes_added += entry_sz;
        break;
      }

      /* An older version from the full load: in R, or in L (location
         table mode) */
      ulong cross_slot     = 0UL;
      ulong cross_lamports = 0UL;
      int   cross          = 0;
      if( cross_existing ) {
        cross          = 1;
        cross_slot     = (ulong)cross_existing->cache_idx;
        cross_lamports = cross_existing->lamports;
      } else if( incremental && loc_on( accdb ) ) {
        if( !loc_done ) {
          loc_found = snapshot_incr_loc( accdb, pubkeys[ i ], &loc_slot, &loc_lamports, &loc_sidx, &loc_rsz );
          loc_done  = 1;
        }
        if( loc_found ) { cross = 1; cross_slot = loc_slot; cross_lamports = loc_lamports; }
      }
      if( cross ) {
        if( FD_UNLIKELY( cross_slot==slots[ i ] ) ) {
          FD_LOG_WARNING(( "corrupt snapshot: duplicate account at slot %lu", slots[ i ] ));
          result = -1;
          goto fini;
        }
        if( FD_LIKELY( cross_slot>slots[ i ] ) ) {
          results[ i ] = FD_ACCDB_SNAPSHOT_WRITE_IGNORED;
          fd_accdb_shmem_bytes_freed( accdb->shmem, file_offsets[ i ], entry_sz );
          ignored_lamports += lamports[ i ];
          ignored++;
          break;
        }
      }

      /* Prepend a new version */
      fd_accdb_accmeta_t * accmeta = acquired[ acquired_used ];
      uint                 acc_idx = (uint)acc_pool_idx( accdb->acc_pool_join, accmeta );
      fd_memcpy( accmeta->key.pubkey, pubkeys[ i ], 32UL );
      accmeta->key.generation  = incremental ? fork_gen : gen;
      accmeta->cache_idx       = slot;
      accmeta->lamports        = lamports[ i ];
      accmeta->executable_size = FD_ACCDB_SIZE_PACK( (uint)data_lens[ i ], executables[ i ] );
      accmeta->offset_fork     = incremental ? fd_accdb_acc_pack_offset_fork( file_offsets[ i ], fork_id.val ) : file_offsets[ i ];
      accmeta->map.next        = head;
      if( FD_UNLIKELY( FD_VOLATILE_CONST( accdb->shmem->loc_hint_active ) ) ) {
        uint * hints = (uint *)accdb->cache[ 0 ];
        hints[ 2UL*acc_idx     ] = ( loc_found && !cross_existing ) ? loc_sidx : UINT_MAX;
        hints[ 2UL*acc_idx+1UL ] = loc_rsz;
      }
      FD_COMPILER_MFENCE();   /* the accmeta before the head */
      if( FD_UNLIKELY( FD_ATOMIC_CAS( &accdb->acc_map[ hashes[ i ] ], head, acc_idx )!=head ) ) continue;   /* walk again */
      acquired_used++;
      if( FD_UNLIKELY( incremental ) ) fork_list_append( accdb, fork->shmem, acc_idx );

      if( !cross ) {
        results[ i ] = FD_ACCDB_SNAPSHOT_WRITE_LOADED;
        loaded++;
      } else {
        results[ i ] = cross_lamports ? FD_ACCDB_SNAPSHOT_WRITE_REPLACED_CROSS : FD_ACCDB_SNAPSHOT_WRITE_LOADED;
        replaced_lamports += cross_lamports;
        replaced++;
        cross_replaced++;
      }
      used_bytes_added += entry_sz;
      break;
    }
  }

#undef SLOT_BUSY

fini:
  for( ulong i=acquired_used; i<cnt; i++ ) {
    acc_pool_release( accdb->acc_pool_join, acquired[ i ] );
  }
  FD_ATOMIC_FETCH_AND_ADD( &accdb->shmem->acc_live, acquired_used );

  accdb->write_stats.disk_used_added      += used_bytes_added;
  accdb->write_stats.disk_used_removed    += used_bytes_removed;
  accdb->write_stats.accounts_total_added += loaded + cross_replaced;

  *accounts_ignored      = ignored;
  *accounts_replaced     = replaced;
  *accounts_loaded       = loaded;
  *out_replaced_lamports = replaced_lamports;
  *out_ignored_lamports  = ignored_lamports;

  return result;

}

static void
delta_reset( fd_accdb_t * accdb ) {
  if( !accdb->shmem->delta.head ) return; /* clean */
  uint * chains    = accdb->delta.chains;
  ulong  chain_cnt = accdb->shmem->delta.chain_cnt;
  for( ulong i=0UL; i<chain_cnt; i++ ) chains[ i ] = UINT_MAX;
  accdb->shmem->delta.head = 0UL;
}

static int
delta_is_valid( fd_accdb_shmem_t const * accdb ) {
  return accdb->delta.head < accdb->delta.ele_max;
}

void
fd_accdb_background( fd_accdb_t * accdb,
                     int *        charge_busy ) {
  fd_accdb_shmem_t * shmem = accdb->shmem;

  ulong * snap_sync_p = &shmem->snapshot_sync;
  ulong   snap_sync   = fd_accdb_snapshot_sync_state( snap_sync_p );

  /* The batch a pass retires is usually free to release right away
     (no reader mid-epoch).  A held batch keeps the tile busy, so it
     does not park with it.  A call that applies requests does nothing
     else, as before: single-threaded joins without a compaction buffer
     call it once after a purge. */
  int requests = background_requests( accdb );
  if( FD_UNLIKELY( !background_release( accdb ) ) ) *charge_busy = 1;
  if( FD_UNLIKELY( requests ) ) {
    *charge_busy = 1;
    return;
  }

  if( FD_UNLIKELY( snap_sync!=FD_ACCDB_SNAPSHOT_SYNC_IDLE ) ) {
    switch( snap_sync ) {
    case FD_ACCDB_SNAPSHOT_SYNC_RUNNING:
      /* while producing a snapshot, don't do compaction work */
      background_preevict( accdb, charge_busy, 0 );
      background_evict( accdb, charge_busy );
      return;
    case FD_ACCDB_SNAPSHOT_SYNC_DONE:
      fd_accdb_snapshot_sync_advance( snap_sync_p, FD_ACCDB_SNAPSHOT_SYNC_IDLE );
      break;
    case FD_ACCDB_SNAPSHOT_SYNC_START_FULL:
      FD_CHECK_CRIT( !FD_VOLATILE_CONST( shmem->snapshot_loading ),
                     "snapshot production requested during snapshot load" );
      delta_reset( accdb );
      fd_accdb_snapshot_sync_advance( snap_sync_p, FD_ACCDB_SNAPSHOT_SYNC_RUNNING );
      *charge_busy = 1;
      return;
    case FD_ACCDB_SNAPSHOT_SYNC_START_INCR:
      FD_CHECK_CRIT( !FD_VOLATILE_CONST( shmem->snapshot_loading ),
                     "snapshot production requested during snapshot load" );
      if( delta_is_valid( accdb->shmem ) ) {
        fd_accdb_snapshot_sync_advance( snap_sync_p, FD_ACCDB_SNAPSHOT_SYNC_RUNNING );
      } else {
        /* cannot produce incrementals because delta ran out of space,
           therefore don't know which accounts changed */
        fd_accdb_snapshot_sync_advance( snap_sync_p, FD_ACCDB_SNAPSHOT_SYNC_FAIL );
      }
      *charge_busy = 1;
      return;
    case FD_ACCDB_SNAPSHOT_SYNC_FAIL:
      /* wait for client to acknowledge */
      break;
    default:
      FD_LOG_CRIT(( "corrupt snapshot_sync state %lu", snap_sync ));
    }
  }

  background_preevict( accdb, charge_busy, 0 );
  background_evict( accdb, charge_busy );

  /* Keep one partition allocated ahead so a write head rotating into a
     new partition never waits on fallocate. */
  if( FD_UNLIKELY( FD_VOLATILE_CONST( shmem->partition_max )>=FD_VOLATILE_CONST( shmem->partition_fallocated ) &&
                   FD_VOLATILE_CONST( shmem->partition_fallocated )!=accdb->prealloc_failed_at ) ) {
    fd_spinlock_acquire( &shmem->grow_lock );
    ulong fallocated = shmem->partition_fallocated;
    int   grow       = fallocated<shmem->partition_cnt && FD_VOLATILE_CONST( shmem->partition_max )>=fallocated;
    int   err        = grow ? grow_locked( accdb, fallocated, 0, ULONG_MAX, 1 ) : 0;
    fd_spinlock_release( &shmem->grow_lock );
    if( FD_UNLIKELY( err ) ) {
      FD_LOG_WARNING(( "fallocate() failed (%d-%s) preallocating the accounts database beyond %lu GiB. "
                       "The validator will exit soon when the disk fills.",
                       err, fd_io_strerror( err ), fallocated*shmem->partition_sz/(1UL<<30UL) ));
      accdb->prealloc_failed_at = fallocated;
    } else if( FD_LIKELY( grow ) ) {
      *charge_busy = 1;
      return;
    }
  }

  for( ulong k=0UL; k<FD_ACCDB_COMPACTION_LAYER_CNT; k++ ) {
    if( FD_UNLIKELY( accdb->carry_sz && k!=accdb->carry_layer ) ) continue; /* would overwrite the carried tail */
    background_compact( accdb, k, charge_busy );
  }
}

fd_accdb_shmem_metrics_t const *
fd_accdb_shmetrics( fd_accdb_t * accdb ) {
  return accdb->shmem->shmetrics;
}

fd_accdb_metrics_t const *
fd_accdb_metrics( fd_accdb_t * accdb ) {
  return accdb->metrics;
}

void
fd_accdb_cache_class_occupancy( fd_accdb_t * accdb,
                                ulong *      used,
                                ulong *      max,
                                ulong *      reserved ) {
  fd_accdb_shmem_t * shmem      = accdb->shmem;
  ulong              joiner_cnt = fd_ulong_min( FD_VOLATILE_CONST( shmem->joiner_cnt ), FD_ACCDB_MAX_JOINERS );
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    /* Approximate, O(joins): lines ever taken, less the free hints in
       every join's ring and in our stash (FREE lines in other joins'
       stashes still count as used) */
    ulong cap  = shmem->cache_class_max[ c ];
    ulong live = fd_ulong_min( FD_VOLATILE_CONST( shmem->cache_class_init[ c ].val ), cap );
    live = fd_ulong_sat_sub( live, accdb->stash_cnt[ c ] );
    for( ulong j=0UL; j<joiner_cnt; j++ ) {
      fd_accdb_ring_t const * r = &shmem->cache_ring[ j ][ c ];
      live = fd_ulong_sat_sub( live, fd_ulong_min( FD_VOLATILE_CONST( r->p.prod )-FD_VOLATILE_CONST( r->c.cons ), FD_ACCDB_RING_N ) );
    }
    max [ c ] = cap;
    used[ c ] = live;
    ulong res = FD_VOLATILE_CONST( shmem->cache_class_used[ c ].val );
    if( res!=ULONG_MAX ) { /* in-flight reservations only, not idle credits */
      ulong idle = 0UL;
      for( ulong j=0UL; j<joiner_cnt; j++ ) idle += FD_VOLATILE_CONST( shmem->join_cred[ j ].val[ c ] );
      res = res>idle ? res-idle : 0UL;
    }
    reserved[ c ] = res;
  }
}

void
fd_accdb_set_preevict_interval( fd_accdb_t * accdb,
                                long         ticks ) {
  accdb->preevict_interval = ticks;
}

void
fd_accdb_cache_class_thresholds( fd_accdb_t * accdb,
                                 ulong *      free_target,
                                 ulong *      free_low_water ) {
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    free_target   [ c ] = accdb->shmem->cache_free_target   [ c ];
    free_low_water[ c ] = accdb->shmem->cache_free_low_water[ c ];
  }
}

#if FD_HAS_RACESAN

/* Force pre-eviction (ignore the rings' hunger and the budget) so a
   deterministic single-threaded test can exercise the writeback path
   without manufacturing real cache pressure.  Sweeps several times:
   CLOCK needs two visits to evict a recently-touched line (spend the
   hint, then evict). */
void
fd_accdb_debug_force_preevict( fd_accdb_t * accdb ) {
  for( ulong iter=0UL; iter<8UL; iter++ ) {
    int charge_busy = 0;
    background_preevict( accdb, &charge_busy, 1 );
  }
}

/* fd_accdb_debug_find_line finds the line the visible version of
   pubkey (the newest generation holding it) is bound to.  Returns 1
   and fills out_class/out_idx if it is cached. */

int
fd_accdb_debug_find_line( fd_accdb_t *  accdb,
                          uchar const * pubkey,
                          ulong *       out_class,
                          ulong *       out_idx ) {
  int  found    = 0;
  uint best_gen = 0U;
  ulong hash = fd_hash32( pubkey, accdb->shmem->seed )&(accdb->shmem->chain_cnt-1UL);
  for( uint a=FD_VOLATILE_CONST( accdb->acc_map[ hash ] ); a!=UINT_MAX; a=FD_VOLATILE_CONST( accdb->acc_pool[ a ].map.next ) ) {
    fd_accdb_accmeta_t const * m = &accdb->acc_pool[ a ];
    ulong d = FD_VOLATILE_CONST( m->data );
    if( memcmp( m->key.pubkey, pubkey, 32UL ) || !FD_ACCDB_SIZE_CACHE_VALID( FD_ACCDB_DATA_ES( d ) ) ) continue;
    if( found && m->key.generation<best_gen ) continue;
    best_gen   = m->key.generation;
    *out_class = FD_ACCDB_ACC_CIDX_CLASS( FD_ACCDB_DATA_CIDX( d ) );
    *out_idx   = FD_ACCDB_ACC_CIDX_IDX  ( FD_ACCDB_DATA_CIDX( d ) );
    found      = 1;
  }
  if( !found && loc_on( accdb ) ) {
    fd_accdb_loc_key_t  lk = fd_accdb_loc_key( accdb->loc, pubkey );
    fd_accdb_loc_iter_t it[1];
    for( ulong * s=fd_accdb_loc_iter_init( accdb->loc, lk, it ); s; s=fd_accdb_loc_iter_next( accdb->loc, it ) ) {
      ulong w = FD_VOLATILE_CONST( *s );
      if( !fd_accdb_loc_slot_resident( w ) ) continue;
      uint a = fd_accdb_loc_slot_acc_idx( w );
      fd_accdb_accmeta_t const * m = &accdb->acc_pool[ a ];
      if( memcmp( m->key.pubkey, pubkey, 32UL ) ) continue;
      ulong d = FD_VOLATILE_CONST( m->data );
      if( !FD_ACCDB_SIZE_CACHE_VALID( FD_ACCDB_DATA_ES( d ) ) ) continue;
      *out_class = FD_ACCDB_ACC_CIDX_CLASS( FD_ACCDB_DATA_CIDX( d ) );
      *out_idx   = FD_ACCDB_ACC_CIDX_IDX  ( FD_ACCDB_DATA_CIDX( d ) );
      found      = 1;
      break;
    }
  }
  return found;
}

/* Address of one cache line.  struct fd_accdb_private is local to this
   translation unit, so a test cannot reach accdb->cache[] itself. */

void *
fd_accdb_debug_line_addr( fd_accdb_t * accdb,
                          ulong        size_class,
                          ulong        line_idx ) {
  return cache_line( accdb, size_class, line_idx );
}

fd_accdb_accmeta_t *
fd_accdb_debug_accmeta( fd_accdb_t * accdb,
                        uint         acc_idx ) {
  FD_TEST( (ulong)acc_idx<acc_pool_ele_max( accdb->acc_pool_join ) );
  return &accdb->acc_pool[ acc_idx ];
}

/* fd_accdb_debug_evict_line evicts one line now, as CLOCK does without
   the second chance: claim it, scan, write it back if dirty, unbind.
   Returns 1 if the line was evicted (it is FREE again), 0 if it was
   not SHARED or is held. */

int
fd_accdb_debug_evict_line( fd_accdb_t * accdb,
                           ulong        size_class,
                           ulong        line_idx ) {
  fd_accdb_cache_line_t * line = cache_line( accdb, size_class, line_idx );
  if( FD_VOLATILE_CONST( line->state )!=FD_ACCDB_LINE_SHARED ) return 0;
  FD_VOLATILE( line->hot ) = 0;
  ulong max_c = accdb->shmem->cache_class_max[ size_class ];
  ulong hand  = FD_VOLATILE_CONST( accdb->shmem->clock_hand[ size_class ].val );
  FD_VOLATILE( accdb->shmem->clock_hand[ size_class ].val ) = hand + ( line_idx+max_c-hand%max_c )%max_c;  /* aim the hand */
  uint got;
  if( !line_reclaim( accdb, size_class, 1UL, 1UL, &got, 0 ) ) return 0;
  line_free( accdb, got );
  return 1;
}

#endif
