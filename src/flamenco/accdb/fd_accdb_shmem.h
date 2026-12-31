#ifndef HEADER_fd_src_flamenco_accdb_fd_accdb_shmem_h
#define HEADER_fd_src_flamenco_accdb_fd_accdb_shmem_h

#include "fd_accdb_cache.h"
#include "fd_accdb_loc.h"
#include "../../util/hist/fd_histf.h"
#include <stddef.h> /* offsetof */

#define FD_ACCDB_SHMEM_ALIGN (128UL)

#define FD_ACCDB_SHMEM_MAGIC (0xF17EDA2CE7ACCDB0UL) /* FIREDANCE ACCDB V0 */

/* Accounts are written to a tiered partition layout.  Layer 0 is the
   hot write head used by acquire/release (execution).  Layers 1..N-1
   are successively colder compaction tiers: partitions at layer K are
   compacted into layer K+1. */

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

   /* Location table (index cache mode, all 0 otherwise) */
   ulong loc_used;          /* rooted accounts in L */
   ulong loc_capacity;      /* L slots */
   ulong index_live;        /* accmetas in R (acc_live mirror) */
   ulong index_capacity;    /* accmetas R can hold */
   ulong loc_promoted;      /* rooted accmetas installed in R from L */
   ulong loc_evicted;       /* rooted accmetas evicted from R */
   ulong loc_false_match;   /* record headers read for another key's tag */
   ulong loc_readaheads;    /* records read ahead for batched index cache misses */
   ulong loc_root_hint_hit; /* incremental roots resolved from the load's slot hint (no L search) */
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
  ulong      direct_pad_bytes;    /* dead padding written by O_DIRECT writes */

  fd_histf_t disk_read_duration[1];
  fd_histf_t disk_write_duration[1];
};

typedef struct fd_accdb_metrics fd_accdb_metrics_t;

/* fd_accdb_disk_meta_t is the on-disk account revision header.  It is
   self-describing: a rooted account whose accmeta is not cached in
   memory is rebuilt from its header alone (the location table names
   only the record's offset).

   size is the data length (FD_ACCDB_DISK_SIZE_MASK), with the
   executable flag in bit 31 (FD_ACCDB_DISK_EXEC_BIT).  No other bit is
   set on disk.

   generation is the fork generation that wrote the version, or, for a
   record written by a snapshot load, the account's snapshot slot with
   FD_ACCDB_DISK_GEN_SNAP_BIT set.  Such a version is rooted
   (fd_accdb_disk_gen returns 0 for it), and the slot resolves
   duplicate keys while loading. */

union fd_accdb_disk_meta {
  struct __attribute__((packed)) {
    uchar pubkey[ 32UL ];
    uint  size;
    uint  generation;
    ulong lamports;
    uchar owner[ 32UL ];
  };
  uchar b[80];
};

typedef union fd_accdb_disk_meta fd_accdb_disk_meta_t;

FD_STATIC_ASSERT( sizeof(fd_accdb_disk_meta_t)==80UL, layout );
FD_STATIC_ASSERT( offsetof(fd_accdb_disk_meta_t,owner)+32UL==sizeof(fd_accdb_disk_meta_t), layout );

#define FD_ACCDB_DISK_EXEC_BIT    (1U<<31)
#define FD_ACCDB_DISK_SIZE_MASK   ((1U<<27)-1U)
#define FD_ACCDB_DISK_SIZE(sz,ex) ( (uint)(sz) | ( (ex) ? FD_ACCDB_DISK_EXEC_BIT : 0U ) )

#define FD_ACCDB_DISK_GEN_SNAP_BIT (1U<<31)
#define FD_ACCDB_DISK_GEN_SNAP(s)  ( FD_ACCDB_DISK_GEN_SNAP_BIT | ( (uint)(s) & ~FD_ACCDB_DISK_GEN_SNAP_BIT ) )

/* fd_accdb_disk_gen returns the fork generation of a record header's
   generation word (0, rooted, for a snapshot load's record). */

FD_FN_CONST static inline uint
fd_accdb_disk_gen( uint generation ) {
  return ( generation & FD_ACCDB_DISK_GEN_SNAP_BIT ) ? 0U : generation;
}

/* fd_accdb_disk_snap_slot returns the snapshot slot of a snapshot
   load's record (0 for any other record). */

FD_FN_CONST static inline ulong
fd_accdb_disk_snap_slot( uint generation ) {
  return ( generation & FD_ACCDB_DISK_GEN_SNAP_BIT ) ? (ulong)( generation & ~FD_ACCDB_DISK_GEN_SNAP_BIT ) : 0UL;
}

/* Index sizing (accdb_lowmem_2_plan.md).  The in-memory index (R:
   acc_map + acc_pool, 64 B per account version) holds acc_max
   accmetas.  index_cache_max is the requested number (from [accounts]
   index_cache_size_gib).  0, or at least max_accounts, keeps every
   account in R, exactly as before, and the location table (L) is not
   allocated.  Otherwise R holds index_cache_max accmetas (every
   unrooted version plus a cache of rooted ones) and L, sized for
   max_accounts at about 10 B each, holds every rooted account. */

#define FD_ACCDB_ACCMETA_SZ (64UL)  /* sizeof(fd_accdb_accmeta_t) */

FD_FN_CONST static inline int
fd_accdb_shmem_lowmem( ulong max_accounts,
                       ulong index_cache_max ) {
  return index_cache_max && index_cache_max<max_accounts;
}

FD_FN_CONST static inline ulong
fd_accdb_shmem_acc_max( ulong max_accounts,
                        ulong index_cache_max ) {
  return fd_accdb_shmem_lowmem( max_accounts, index_cache_max ) ? index_cache_max : max_accounts;
}

FD_FN_CONST static inline ulong
fd_accdb_shmem_loc_bkt_cnt( ulong max_accounts,
                            ulong index_cache_max ) {
  return fd_accdb_shmem_lowmem( max_accounts, index_cache_max ) ? fd_accdb_loc_bkt_cnt( max_accounts ) : 0UL;
}

/* fd_accdb_shmem_backup_idx_max bounds the account identities snapshot
   production tracks: acc_pool indices, or location table slot indices
   if there is one. */

FD_FN_CONST static inline ulong
fd_accdb_shmem_backup_idx_max( ulong max_accounts,
                               ulong index_cache_max ) {
  return fd_accdb_shmem_lowmem( max_accounts, index_cache_max ) ? fd_accdb_shmem_loc_bkt_cnt( max_accounts, index_cache_max )*FD_ACCDB_LOC_BKT_WORDS : max_accounts;
}

FD_PROTOTYPES_BEGIN

FD_FN_CONST ulong
fd_accdb_shmem_align( void );

ulong
fd_accdb_shmem_footprint( ulong max_accounts,
                          ulong index_cache_max,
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
                    ulong  index_cache_max,
                    ulong  max_live_slots,
                    ulong  max_account_writes_per_slot,
                    ulong  partition_cnt,
                    ulong  partition_sz,
                    ulong  cache_footprint,
                    ulong  acquire_acct_max,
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
   - RUNNING -> DONE
   - FAIL -> DONE
   - DONE -> IDLE */
#define FD_ACCDB_SNAPSHOT_SYNC_IDLE       (0UL) /* accdb: steady state */
#define FD_ACCDB_SNAPSHOT_SYNC_START_FULL (1UL) /* client: i want to create a full snapshot */
#define FD_ACCDB_SNAPSHOT_SYNC_START_INCR (2UL) /* client: i want to create an incremental snapshot */
#define FD_ACCDB_SNAPSHOT_SYNC_RUNNING    (3UL) /* accdb: ack, snapshot creation active */
#define FD_ACCDB_SNAPSHOT_SYNC_DONE       (4UL) /* client: i am done snapshotting */
#define FD_ACCDB_SNAPSHOT_SYNC_FAIL       (5UL) /* accdb: error during incremental creation */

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
