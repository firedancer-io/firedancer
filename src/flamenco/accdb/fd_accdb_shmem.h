#ifndef HEADER_fd_src_flamenco_accdb_fd_accdb_shmem_h
#define HEADER_fd_src_flamenco_accdb_fd_accdb_shmem_h

#include "fd_accdb_cache.h"
#include "../../util/hist/fd_histf.h"
#include <stddef.h> /* offsetof */

#define FD_ACCDB_SHMEM_ALIGN (128UL)

#define FD_ACCDB_SHMEM_MAGIC (0xF17EDA2CE7ACCDB0UL) /* FIREDANCE ACCDB V0 */

/* Accounts are written to a tiered partition layout.  Layer 0 is the
   hot write head used by acquire/release (execution).  Layers 1..N-1
   are successively colder compaction tiers: partitions at layer K are
   compacted into layer K+1. */

/* FD_ACCDB_PARTITION_CNT_MAX bounds partition_cnt (partition indices
   are packed into 13 bits of a file offset). */

#define FD_ACCDB_PARTITION_CNT_MAX (1UL<<13)

#define FD_ACCDB_COMPACTION_LAYER_CNT (3UL)

#define FD_ACCDB_COMPACTION_THRESHOLD_PCT (30UL)

/* FD_ACCDB_FILE_SZ_MAX bounds partition_cnt*partition_sz: a record
   offset must be below 2^47. */

#define FD_ACCDB_FILE_SZ_MAX (1UL<<47)

typedef struct fd_accdb_shmem_private fd_accdb_shmem_t;

struct fd_accdb_shmem_metrics {
   ulong accounts_total;
   ulong accounts_capacity;
   ulong chunks_used;
   ulong chunks_capacity;
   ulong disk_allocated_bytes;
   ulong disk_current_bytes;
   ulong disk_used_bytes;
   int   in_compaction;
   ulong compactions_requested;
   ulong compactions_completed;
   ulong accounts_relocated;
   ulong accounts_relocated_bytes;
   ulong partitions_freed;
};

typedef struct fd_accdb_shmem_metrics fd_accdb_shmem_metrics_t;

struct fd_accdb_metrics {
  ulong      acquire_calls;
  ulong      accounts_acquired_per_class[ FD_ACCDB_CACHE_CLASS_CNT ];
  ulong      writable_accounts_acquired_per_class[ FD_ACCDB_CACHE_CLASS_CNT ];
  ulong      accounts_evicted;
  ulong      accounts_evicted_per_class[ FD_ACCDB_CACHE_CLASS_CNT ];
  ulong      accounts_preevicted;
  ulong      accounts_preevicted_per_class[ FD_ACCDB_CACHE_CLASS_CNT ];
  ulong      accounts_committed_new_per_class[ FD_ACCDB_CACHE_CLASS_CNT ];
  ulong      accounts_committed_overwrite_per_class[ FD_ACCDB_CACHE_CLASS_CNT ];
  ulong      accounts_not_found_per_class[ FD_ACCDB_CACHE_CLASS_CNT ];
  ulong      accounts_waited;
  ulong      accounts_deleted;

  ulong      acquire_failed;

  ulong      bytes_read;
  ulong      read_ops;
  ulong      bytes_written;
  ulong      write_ops;
  ulong      copy_ops;

  ulong      bytes_copied;

  fd_histf_t disk_read_duration[1];
  fd_histf_t disk_write_duration[1];
};

typedef struct fd_accdb_metrics fd_accdb_metrics_t;

/* fd_accdb_disk_meta_t is the on-disk account revision header. */

union fd_accdb_disk_meta {
  struct __attribute__((packed)) {
    uchar pubkey[ 32UL ];
    uint  size;
    uint  generation;
    uchar owner[ 32UL ];
  };
  uchar b[72];
};

typedef union fd_accdb_disk_meta fd_accdb_disk_meta_t;

FD_STATIC_ASSERT( sizeof(fd_accdb_disk_meta_t)==72UL, layout );
FD_STATIC_ASSERT( offsetof(fd_accdb_disk_meta_t,owner)+32UL==sizeof(fd_accdb_disk_meta_t), layout );

FD_PROTOTYPES_BEGIN

FD_FN_CONST ulong
fd_accdb_shmem_align( void );

ulong
fd_accdb_shmem_footprint( ulong max_accounts,
                          ulong max_live_slots,
                          ulong max_account_writes_per_slot,
                          ulong partition_cnt,
                          ulong cache_footprint,
                          ulong acquire_acct_max,
                          ulong joiner_cnt,
                          ulong max_incremental_accounts );

void *
fd_accdb_shmem_new( void * shmem,
                    ulong  max_accounts,
                    ulong  max_live_slots,
                    ulong  max_account_writes_per_slot,
                    ulong  partition_cnt,
                    ulong  partition_sz,
                    ulong  cache_footprint,
                    ulong  acquire_acct_max,
                    int    bundle_enabled,
                    ulong  seed,
                    ulong  joiner_cnt,
                    ulong  max_incremental_accounts );

fd_accdb_shmem_t *
fd_accdb_shmem_join( void * shtc );

void
fd_accdb_shmem_bytes_freed( fd_accdb_shmem_t * accdb,
                            ulong              offset,
                            ulong              sz );

/* fd_accdb_shmem_try_enqueue_compaction checks whether the partition
   at partition_idx has crossed the compaction threshold and, if so,
   enqueues it for compaction.  The caller MUST hold partition_lock.
   This is factored out of fd_accdb_shmem_bytes_freed so that
   change_partition (which already holds the lock) can call it after
   updating the write head, avoiding a race where the old write head
   is skipped for enqueue. */

void
fd_accdb_shmem_try_enqueue_compaction( fd_accdb_shmem_t * accdb,
                                       ulong              partition_idx );

/* Per-partition snapshot for read-only consumers (GUI tile).  The
   underlying per-partition state is updated with relaxed atomics by
   writers, so the snapshot is best-effort consistent. compaction_state
   is 0=idle, 1=queued, 2=compacting. */

struct fd_accdb_shmem_partition_info {
  ulong file_offset;        /* byte offset of partition start in the accdb file */
  ulong write_offset;       /* current write head within the partition          */
  ulong write_offset_raw;   /* active head's reservation tip, may exceed the partition size */
  ulong bytes_freed;        /* bytes marked freed within the partition          */
  ulong compaction_offset;  /* current compaction read offset within partition  */
  ulong compaction_epoch;   /* enqueue order while queued (lower is earlier)     */
  ulong read_ops;
  ulong bytes_read;
  ulong write_ops;
  ulong bytes_written;
  long  created_ticks;      /* fd_tickcount when the partition was opened       */
  long  filled_ticks;       /* fd_tickcount when partition closed (0 if active) */
  uchar layer;              /* compaction tier this partition belongs to        */
  uchar compaction_state;   /* 0=idle, 1=queued, 2=compacting                   */
  uchar is_write_head;      /* non-zero if this partition is the active write   */
                            /* head for any layer at the time of the snapshot   */
};

typedef struct fd_accdb_shmem_partition_info fd_accdb_shmem_partition_info_t;

ulong
fd_accdb_shmem_partition_max( fd_accdb_shmem_t const * accdb );

ulong
fd_accdb_shmem_partition_sz( fd_accdb_shmem_t const * accdb );

void
fd_accdb_shmem_partition_info( fd_accdb_shmem_t const *          accdb,
                               ulong                             partition_idx,
                               fd_accdb_shmem_partition_info_t * out );

/* Writer barrier.  Write heads advance when space is reserved, not
   when the write lands, so a sampled offset may cover in-flight
   writes.  capture records which joiners are mid-write; poll until it
   returns 0, and everything below offsets sampled before capture is
   on disk. */

struct fd_accdb_shmem_writer_barrier { ulong bits[ 4UL ]; };

typedef struct fd_accdb_shmem_writer_barrier fd_accdb_shmem_writer_barrier_t;

void
fd_accdb_shmem_writer_barrier_capture( fd_accdb_shmem_t const *          accdb,
                                       fd_accdb_shmem_writer_barrier_t * barrier );

ulong
fd_accdb_shmem_writer_barrier_poll( fd_accdb_shmem_t const *          accdb,
                                    fd_accdb_shmem_writer_barrier_t * barrier );

ulong const *
fd_accdb_shmem_snapshot_sync( fd_accdb_shmem_t const * accdb );

/* fd_accdb_shmem_snap_capture picks the partitions a full snapshot's
   disk scan reads: every partition with data not yet compacted away,
   up to its current write offset.  It holds each of them from
   compaction until fd_accdb_shmem_snap_scanned releases it.  Run by the
   accdb tile between its compaction steps (snapshot_sync CAPTURE), so
   no compaction or reclaim interleaves with it.  Returns 0 if a write
   head is mid-rotation (call again), 1 once captured. */

int
fd_accdb_shmem_snap_capture( fd_accdb_shmem_t * accdb );

/* fd_accdb_shmem_snap_capture_sz returns the number of bytes of
   partition_idx the disk scan reads (from its start), or 0 if it does
   not read it (or is done with it).  Valid once snapshot_sync is back
   to RUNNING after CAPTURE. */

ulong
fd_accdb_shmem_snap_capture_sz( fd_accdb_shmem_t const * accdb,
                                ulong                    partition_idx );

/* fd_accdb_shmem_snap_sweeping returns 1 while accdb still sweeps what
   the last snapshot kept.  accdb starts the next snapshot only after
   that, so a producer should defer its START until this returns 0. */

int
fd_accdb_shmem_snap_sweeping( fd_accdb_shmem_t const * accdb );

/* fd_accdb_shmem_snap_scanned tells compaction that the running full
   snapshot's disk scan is done with partition_idx: every record in it
   the snapshot holds has been resolved (fd_accdb.c "Snapshot keep").
   Called by the producer while snapshot_sync is RUNNING. */

void
fd_accdb_shmem_snap_scanned( fd_accdb_shmem_t * accdb,
                             ulong              partition_idx );

FD_PROTOTYPES_END

/* fd_accdb_delta tracks account addresses changed since a full snap.
   This is used to determine which accounts should be packed into an
   incremental snapshot (including tombstones for accounts no longer
   present in accdb, but present in the full snapshot). */

struct fd_accdb_delta {
  uchar pubkey[ 32UL ];
  uint  next;
};
typedef struct fd_accdb_delta fd_accdb_delta_t;

FD_STATIC_ASSERT( sizeof(fd_accdb_delta_t)==36UL, delta_ele_sz );
FD_STATIC_ASSERT( __builtin_offsetof(fd_accdb_delta_t, next)==32UL, delta_ele_next_off );

/* Snapshot sync API */

/* fd_accdb_shmem_private_t::snapshot_sync values
   Legal transitions:
   - IDLE -> {START_FULL,START_INCR}
   - START_FULL -> RUNNING
   - START_INCR -> {RUNNING,FAIL}
   - RUNNING -> {CAPTURE,DONE}
   - CAPTURE -> RUNNING
   - FAIL -> DONE
   - DONE -> IDLE */
#define FD_ACCDB_SNAPSHOT_SYNC_IDLE       (0UL) /* accdb: steady state */
#define FD_ACCDB_SNAPSHOT_SYNC_START_FULL (1UL) /* client: i want to create a full snapshot */
#define FD_ACCDB_SNAPSHOT_SYNC_START_INCR (2UL) /* client: i want to create an incremental snapshot */
#define FD_ACCDB_SNAPSHOT_SYNC_RUNNING    (3UL) /* accdb: ack, snapshot creation active */
#define FD_ACCDB_SNAPSHOT_SYNC_DONE       (4UL) /* client: i am done snapshotting */
#define FD_ACCDB_SNAPSHOT_SYNC_FAIL       (5UL) /* accdb: error during incremental creation */
#define FD_ACCDB_SNAPSHOT_SYNC_CAPTURE    (6UL) /* client: full snapshot, capture the disk scan
                                                   (fd_accdb_shmem_snap_capture); accdb: back to
                                                   RUNNING once captured */

static inline ulong
fd_accdb_snapshot_sync_state( ulong const * sync ) {
  return __atomic_load_n( sync, __ATOMIC_ACQUIRE );
}

static inline void
fd_accdb_snapshot_sync_advance( ulong * sync,
                                ulong   next ) {
  ulong old = __atomic_load_n( sync, __ATOMIC_RELAXED );
  for(;;) {
    if( FD_LIKELY( __atomic_compare_exchange_n( sync, &old, next, 1, __ATOMIC_RELEASE, __ATOMIC_RELAXED ) ) ) return;
    FD_SPIN_PAUSE();
  }
}

#endif /* HEADER_fd_src_flamenco_accdb_fd_accdb_shmem_h */
