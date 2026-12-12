#define _GNU_SOURCE
/* fd_snaprd_tile.c is a worker thread for reading accdb disk data.
   This tile is typically either sleeping or doing iowait.

   It reads the partitions holding data when the scan starts, one
   partition at a time.  Compaction holds a partition until snapmk has
   resolved all of its records (fd_accdb.c "Snapshot keep"), so the
   next partition is the one compaction most likely waits on: being
   compacted, then queued (compaction takes them in queue order), then
   most bytes freed.  The frags of a partition are marked som (first)
   and eom (last); an empty FD_BACKUP_ORIG_DISK_END frag ends the
   stream.  Partitions it does not read are marked scanned at capture. */

#include "fd_backup.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../../disco/topo/fd_topo.h"
#include "../../flamenco/accdb/fd_accdb.h"
#include "../../flamenco/accdb/fd_accdb_shmem.h"
#include "../../tango/fseq/fd_fseq.h"
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdatomic.h>
#include <time.h>
#include <linux/futex.h>
#include "generated/fd_snaprd_tile_seccomp.h"

#define SNAPRD_STATE_IDLE    0
#define SNAPRD_STATE_READ    1
#define SNAPRD_STATE_DONE    2
#define SNAPRD_STATE_CAPTURE 3 /* sampling accdb partition bounds */
#define SNAPRD_STATE_DRAIN   4 /* waiting for in-flight accdb writes to land */

#define STEM_BURST 1UL
#define SNAPRD_PART_MAX FD_ACCDB_PARTITION_CNT_MAX

FD_STATIC_ASSERT( (FD_BACKUP_RD_MTU % 4096UL)==0UL, rd_mtu_direct_io );

struct fd_snaprd {
  uint state;

  /* control signal from snapmk, which wakes up the tile */
  atomic_ulong * in_ctl;
  ulong          in_ctl_seq;

  ulong idle_cnt;

  fd_accdb_shmem_t * accdb;

  /* Partitions left to read, captured at scan start (unordered) */
  struct {
    ulong idx;
    ulong sz;
  } part[ SNAPRD_PART_MAX ];
  ulong part_cnt;
  ulong part_cur;      /* cursor in [0,part_sz] */
  ulong part_sz;       /* byte size of partition being read, 0 if none */
  ulong part_file_off; /* accdb file offset of partition */

  fd_accdb_shmem_writer_barrier_t barrier[ 1 ]; /* writers whose pwritev2 has yet to land */

  struct {
    void * mem;
    ulong  chunk0;
    ulong  wmark;
    ulong  chunk;
    ulong  mtu;
  } out;

  struct {
    ulong      bytes_read;
    ulong      export_progress_bytes;
    ulong      export_total_bytes;
    ulong      io_blocked_ticks;
    fd_histf_t disk_read_hist[1];
  } metrics;

  int accdb_direct_fd;
};

typedef struct fd_snaprd fd_snaprd_t;

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  fd_snaprd_t const * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  if( FD_UNLIKELY( out_fds_cnt<4UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));
  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  out_fds[ out_cnt++ ] = FD_ACCDB_FD_RO; /* accounts db readonly fd */
  out_fds[ out_cnt++ ] = ctx->accdb_direct_fd; /* accounts db, O_DIRECT */
  return out_cnt;
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  fd_snaprd_t const * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  populate_sock_filter_policy_fd_snaprd_tile( out_cnt, out, (uint)fd_log_private_logfile_fd(), (uint)ctx->accdb_direct_fd );
  return sock_filter_policy_fd_snaprd_tile_instr_cnt;
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  fd_snaprd_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  char path[ 64 ];
  FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "/proc/self/fd/%d", FD_ACCDB_FD_RO ) );
  ctx->accdb_direct_fd = open( path, O_RDONLY|O_DIRECT|O_NOATIME|O_CLOEXEC );
  if( FD_UNLIKELY( ctx->accdb_direct_fd<0 ) ) FD_LOG_ERR(( "open(accounts.db, O_DIRECT) failed (%i-%s); the filesystem holding [paths.accounts] must support direct IO", errno, fd_io_strerror( errno ) ));
}

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return alignof(fd_snaprd_t);
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  (void)tile;
  return sizeof(fd_snaprd_t);
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  fd_snaprd_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  ctx->state      = SNAPRD_STATE_IDLE;
  ctx->in_ctl     = NULL;
  ctx->in_ctl_seq = 0UL;
  ctx->idle_cnt   = 0UL;
  memset( &ctx->metrics, 0, sizeof(ctx->metrics) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->metrics.disk_read_hist, FD_MHIST_EDGES_NS( SNAPRD, DISK_READ_DURATION_NANOS ) ) );

  /* snaprd queries accdb partition info to figure out where to read */
  void * _accdb_shmem = fd_topo_obj_laddr( topo, tile->snaprd.accdb_obj_id );
  ctx->accdb = fd_accdb_shmem_join( _accdb_shmem );
  FD_TEST( ctx->accdb );

  FD_CHECK_ERR( tile->out_cnt==1UL, "topology mismatch" );
  fd_topo_link_t const * out_link = &topo->links[ tile->out_link_id[ 0 ] ];
  FD_CHECK_ERR( !strcmp( out_link->name, "snaprd_out" ), "topology mismatch" );
  FD_CHECK_ERR( out_link->mtu && out_link->mtu<=UINT_MAX, "topology mismatch" );


  ulong snapmk_tile_id = fd_topo_find_tile( topo, "snapmk", 0UL );
  FD_CHECK_ERR( snapmk_tile_id!=ULONG_MAX, "missing snapmk tile" );
  fd_topo_tile_t const * snapmk_tile = &topo->tiles[ snapmk_tile_id ];

  ulong snapmk_in_idx = fd_topo_find_tile_in_link( topo, snapmk_tile, "snaprd_out", out_link->kind_id );
  FD_CHECK_ERR( snapmk_in_idx!=ULONG_MAX, "missing snapmk input link for snaprd_out" );
  FD_CHECK_ERR( snapmk_tile->in_link_reliable[ snapmk_in_idx ], "snaprd_out consumer is not reliable" );

  ulong * fseq = fd_fseq_join( fd_topo_obj_laddr( topo, snapmk_tile->in_link_fseq_obj_id[ snapmk_in_idx ] ) );
  FD_TEST( fseq );
  ctx->in_ctl = fd_fseq_app_laddr( fseq );
  FD_STATIC_ASSERT( sizeof(ulong)<=FD_FSEQ_APP_FOOTPRINT, fseq_app_space );
  ctx->in_ctl_seq = atomic_load_explicit( ctx->in_ctl, memory_order_acquire );

  ctx->out.mem    = topo->workspaces[ topo->objs[ out_link->dcache_obj_id ].wksp_id ].wksp;
  ctx->out.chunk0 = fd_dcache_compact_chunk0( ctx->out.mem, out_link->dcache );
  ctx->out.wmark  = fd_dcache_compact_wmark( ctx->out.mem, out_link->dcache, out_link->mtu );
  ctx->out.chunk  = ctx->out.chunk0;
  ctx->out.mtu    = out_link->mtu;
}

/* next_partition takes the partition left to read that compaction
   most likely waits on (see top), or returns 0 if none is left. */

static int
next_partition( fd_snaprd_t * ctx ) {
  ctx->part_cur      = 0UL;
  ctx->part_sz       = 0UL;
  ctx->part_file_off = 0UL;
  if( FD_UNLIKELY( !ctx->part_cnt ) ) return 0;

  /* Lowest (rank, key) wins: rank 0 compacting, 1 queued (key: queue
     order), 2 idle (key: fewest bytes left) */
  ulong best = 0UL, best_rank = ULONG_MAX, best_key = ULONG_MAX;
  for( ulong i=0UL; i<ctx->part_cnt; i++ ) {
    fd_accdb_shmem_partition_info_t info[ 1 ];
    fd_accdb_shmem_partition_info( ctx->accdb, ctx->part[ i ].idx, info );
    ulong rank = 2UL - info->compaction_state;
    ulong key  = rank==1UL ? info->compaction_epoch : ULONG_MAX - info->bytes_freed;
    if( rank<best_rank || ( rank==best_rank && key<best_key ) ) {
      best      = i;
      best_rank = rank;
      best_key  = key;
    }
  }

  ctx->part_sz       = ctx->part[ best ].sz;
  ctx->part_file_off = ctx->part[ best ].idx*fd_accdb_shmem_partition_sz( ctx->accdb );
  ctx->part[ best ]  = ctx->part[ --ctx->part_cnt ];
  return 1;
}

/* backup_disk_capture determines which accdb partition ranges must be
   read to produce a snapshot. */

static int
backup_disk_capture( fd_snaprd_t * ctx ) {
  FD_CHECK_CRIT( fd_accdb_snapshot_sync_state( fd_accdb_shmem_snapshot_sync( ctx->accdb ) )==FD_ACCDB_SNAPSHOT_SYNC_RUNNING,
                 "backup capture outside snapshot_sync RUNNING" );

  /* Accounts evicted during the cache pass may still be on their way
     to disk, so wait for those writers before sampling the bounds. */
  if( FD_UNLIKELY( fd_accdb_shmem_writer_barrier_poll( ctx->accdb, ctx->barrier ) ) ) return 0;

  ulong part_max = fd_accdb_shmem_partition_max( ctx->accdb );
  if( FD_UNLIKELY( part_max>SNAPRD_PART_MAX ) ) {
    FD_LOG_ERR(( "accdb partition count %lu exceeds snaprd capacity %lu", part_max, SNAPRD_PART_MAX ));
  }

  ulong part_sz = fd_accdb_shmem_partition_sz( ctx->accdb );

  ctx->part_cnt = 0UL;
  ulong export_total_bytes = 0UL;
  for( ulong i=0UL; i<part_max; i++ ) {
    /* the accdb partitions might grow after we save offsets into
       ctx->part, but we can safely ignore any future data (newly added
       rooted accounts will have been saved from cache, and non-rooted
       accounts are ignored regardless) */

    fd_accdb_shmem_partition_info_t info[ 1 ];
    fd_accdb_shmem_partition_info( ctx->accdb, i, info );

    ulong sz = info->write_offset_raw;
    if( FD_UNLIKELY( info->is_write_head && sz>part_sz ) ) return 0; /* mid-rotation, retry */
    FD_CHECK_CRIT( sz<=part_sz, "accdb partition write_offset exceeds partition size" );

    if( !sz ) continue;
    if( FD_UNLIKELY( info->compaction_offset>=sz ) ) continue; /* already compacted, partition effectively dead */
    ctx->part[ ctx->part_cnt ].idx = i;
    ctx->part[ ctx->part_cnt ].sz  = sz;
    ctx->part_cnt++;
    export_total_bytes += sz;
  }

  /* Compaction may move what this scan does not read, including
     partitions created from here on */
  ulong next = 0UL;
  for( ulong j=0UL; j<ctx->part_cnt; j++ ) {
    for( ; next<ctx->part[ j ].idx; next++ ) fd_accdb_shmem_snap_scanned( ctx->accdb, next );
    next++;
  }
  for( ; next<SNAPRD_PART_MAX; next++ ) fd_accdb_shmem_snap_scanned( ctx->accdb, next );
  ctx->metrics.export_progress_bytes = 0UL;
  ctx->metrics.export_total_bytes    = export_total_bytes;

  /* need to wait for these writers to complete */
  fd_accdb_shmem_writer_barrier_capture( ctx->accdb, ctx->barrier );
  return 1;
}

/* backup_disk_drain waits out the writes that were in flight when
   backup_disk_capture sampled the partition bounds. */

static void
backup_disk_drain( fd_snaprd_t * ctx ) {
  if( FD_UNLIKELY( fd_accdb_shmem_writer_barrier_poll( ctx->accdb, ctx->barrier ) ) ) return;

  next_partition( ctx );
  ctx->state = SNAPRD_STATE_READ;
}

static void
before_credit( fd_snaprd_t *       ctx,
               fd_stem_context_t * stem,
               int *               charge_busy ) {
  (void)charge_busy;

  ulong ctl_cur  = atomic_load_explicit( ctx->in_ctl, memory_order_acquire );
  ulong ctl_prev = ctx->in_ctl_seq;
  if( FD_LIKELY( ctl_prev==ctl_cur ) ) {
    if( FD_UNLIKELY( ctx->idle_cnt++ > 16384UL && !stem->sleep ) ) fd_log_sleep( (long)1e6 );
    return;
  }

  /* new backup job */
  ctx->in_ctl_seq = ctl_cur;
  ctx->state      = SNAPRD_STATE_CAPTURE;
  ctx->idle_cnt   = 0UL;
  *charge_busy = 1;

  /* Hold unscanned partitions from compaction before capturing the
     writer barrier: any compaction step already inside its epoch
     drains before backup_disk_capture samples partition bounds. */
  fd_accdb_shmem_snap_disk_hold( ctx->accdb );
  fd_accdb_shmem_writer_barrier_capture( ctx->accdb, ctx->barrier );
}

static void
after_credit( fd_snaprd_t *       ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in,
              int *               charge_busy ) {
  if( FD_UNLIKELY( ctx->state==SNAPRD_STATE_CAPTURE ) ) {
    *charge_busy = 1;
    if( FD_UNLIKELY( !backup_disk_capture( ctx ) ) ) return;
    ctx->state = SNAPRD_STATE_DRAIN;
    return;
  }

  if( FD_UNLIKELY( ctx->state==SNAPRD_STATE_DRAIN ) ) {
    *charge_busy = 1;
    backup_disk_drain( ctx );
    return;
  }

  if( FD_UNLIKELY( ctx->state!=SNAPRD_STATE_READ ) ) return;

  FD_CHECK_CRIT( *stem->cr_avail <= UINT_MAX, "cr_avail underflow" );
  FD_CHECK_CRIT( ctx->part_cur <= ctx->part_sz, "partition cursor overflow" );
  FD_CHECK_CRIT( fd_accdb_snapshot_sync_state( fd_accdb_shmem_snapshot_sync( ctx->accdb ) )==FD_ACCDB_SNAPSHOT_SYNC_RUNNING,
                 "accdb resumed compaction while backup read in progress" );

  ulong burst_rem = STEM_BURST;
  while( ctx->state==SNAPRD_STATE_READ && stem->cr_avail[ 0 ] && burst_rem-- ) {
    ctx->idle_cnt = 0UL;
    *charge_busy = 1;
    *opt_poll_in = 0;

    if( FD_UNLIKELY( !ctx->part_sz ) ) {
      /* every partition read */
      ulong ctl = fd_frag_meta_ctl( FD_BACKUP_ORIG_DISK_END, 0, 0, 0 );
      fd_stem_publish( stem, 0UL, 0UL, ctx->out.chunk, 0UL, ctl, 0UL, 0UL );
      ctx->state = SNAPRD_STATE_DONE;
      break;
    }

    ulong frag_sz = fd_ulong_min( ctx->out.mtu, ctx->part_sz-ctx->part_cur );
    ulong read_len = fd_ulong_align_up( frag_sz, 4096UL );

    ulong   chunk   = ctx->out.chunk;
    uchar * out     = fd_chunk_to_laddr( ctx->out.mem, chunk );
    ulong   src_off = ctx->part_file_off + ctx->part_cur;

    ulong read_sz = 0UL;
    long  t0      = fd_tickcount();
    while( read_sz<read_len ) {
      long res = pread( ctx->accdb_direct_fd, out+read_sz, read_len-read_sz, (long)(src_off+read_sz) );
      if( FD_UNLIKELY( res<0L && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK) ) ) continue;
      if( FD_UNLIKELY( res<0L ) ) {
        FD_LOG_ERR(( "pread failed: %i-%s", errno, fd_io_strerror( errno ) ));
      }
      if( FD_UNLIKELY( !res ) ) {
        FD_LOG_ERR(( "pread returned EOF at offset %lu", src_off+read_sz ));
      }
      read_sz += (ulong)res;
    }
    long t1 = fd_tickcount();
    ctx->metrics.bytes_read            += read_sz;
    ctx->metrics.export_progress_bytes += frag_sz;
    ctx->metrics.io_blocked_ticks      += (ulong)( t1-t0 );
    fd_histf_sample( ctx->metrics.disk_read_hist, (ulong)( t1-t0 ) );

    int som = !ctx->part_cur;
    ctx->part_cur += frag_sz;
    int eom = ctx->part_cur==ctx->part_sz;
    if( eom ) next_partition( ctx );

    ulong sz    = fd_ulong_min( frag_sz, (ulong)USHORT_MAX );
    ulong ctl   = fd_frag_meta_ctl( FD_BACKUP_ORIG_DISK_FRAG, som, eom, 0 );
    ulong tspub = frag_sz;
    fd_stem_publish( stem, 0UL, src_off, chunk, sz, ctl, 0UL, tspub );
    ctx->out.chunk = fd_dcache_compact_next( chunk, read_len, ctx->out.chunk0, ctx->out.wmark );
  }
}

static void
metrics_write( fd_snaprd_t * ctx ) {
  FD_MCNT_SET  ( SNAPRD, DISK_READ_BYTES,             ctx->metrics.bytes_read             );
  FD_MGAUGE_SET( SNAPRD, EXPORT_PROGRESS_BYTES,       ctx->metrics.export_progress_bytes );
  FD_MGAUGE_SET( SNAPRD, EXPORT_EXPECTED_BYTES,       ctx->metrics.export_total_bytes    );
  FD_MCNT_SET  ( SNAPRD, IO_BLOCKED_DURATION_NANOS,   ctx->metrics.io_blocked_ticks      );
  FD_MHIST_COPY( SNAPRD, DISK_READ_DURATION_NANOS,    ctx->metrics.disk_read_hist        );
}

#define STEM_CALLBACK_CONTEXT_TYPE  fd_snaprd_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_snaprd_t)
#define STEM_CALLBACK_BEFORE_CREDIT before_credit
#define STEM_CALLBACK_AFTER_CREDIT  after_credit
#define STEM_CALLBACK_METRICS_WRITE metrics_write
#include "../../disco/stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_snaprd = {
  .name                     = "snaprd",
  .populate_allowed_fds     = populate_allowed_fds,
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
