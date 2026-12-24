#define _GNU_SOURCE
/* fd_snaprd_tile.c is a worker thread for reading accdb disk data.
   This tile is typically either sleeping or doing iowait.

   On XFS a blocking O_DIRECT read holds the accounts.db inode lock until
   the data is back, which stalls accdb writeback and then every account
   read queued behind it.  An io_uring read only holds the lock while it
   is submitted, which takes longer the larger the read is.  So each frag
   is read with many small io_uring reads.  Frags are published in file
   order.  Without io_uring, each frag is read with one blocking pread.

   It reads the partitions accdb marked for a full snapshot (fd_accdb.c
   "Snapshot disk scan"), one at a time.  Compaction skips those not read
   yet, so the next one is the one it most likely waits for: being
   compacted, then queued (in queue order), then most bytes freed.  The
   last frag of a partition has eom set.  An empty
   FD_BACKUP_ORIG_DISK_END frag ends the stream. */

#include "fd_backup.h"
#include "fd_snapmk_tile.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../../disco/topo/fd_topo.h"
#include "../../flamenco/accdb/fd_accdb.h"
#include "../../flamenco/accdb/fd_accdb_shmem.h"
#include "../../util/io_uring/fd_io_uring.h"
#include "../../util/io_uring/fd_io_uring_setup.h"
#include "../../util/io_uring/fd_io_uring_register.h"
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <linux/futex.h>
#include "generated/fd_snaprd_tile_seccomp.h"

#define SNAPRD_STATE_IDLE    0
#define SNAPRD_STATE_READ    1
#define SNAPRD_STATE_ERROR   2
#define SNAPRD_STATE_DRAIN   3 /* waiting for in-flight accdb writes to land */

#define STEM_BURST 1UL
#define SNAPRD_READ_MAX (4UL)      /* frags being read */
#define SNAPRD_IO_MAX   (16UL)     /* io_uring reads in flight, power of 2 */
#define SNAPRD_IO_SZ    (1UL<<20)  /* size of an io_uring read */

FD_STATIC_ASSERT( (FD_BACKUP_RD_MTU % 4096UL)==0UL, rd_mtu_direct_io );

/* snaprd_read_t is one frag being read.  Done once read_sz==read_len. */

struct snaprd_read {
  ulong src_off;  /* accdb file offset */
  ulong chunk;
  ulong frag_sz;
  ulong read_len; /* frag_sz rounded up to a whole block */
  ulong sub_sz;   /* bytes submitted so far */
  ulong read_sz;  /* bytes read so far */
  long  start_ticks;
  int   eom;
};

typedef struct snaprd_read snaprd_read_t;

struct fd_snaprd {
  uint state;

  ulong idle_cnt;

  fd_accdb_shmem_t const * accdb;

  /* Partitions left to read (unordered) */
  struct {
    ulong idx;
    ulong sz;
  } part[ FD_ACCDB_PARTITION_CNT_MAX ];
  ulong part_cnt;
  ulong part_cur;      /* cursor in [0,part_sz] */
  ulong part_sz;       /* byte size of partition being read, 0 if none */
  ulong part_file_off; /* accdb file offset of partition */

  fd_accdb_shmem_writer_barrier_t barrier[ 1 ]; /* writers whose pwritev2 has yet to land */

  /* Frags [read_head,read_tail), in file order, not yet published */
  snaprd_read_t read[ SNAPRD_READ_MAX ];
  ulong         read_head;
  ulong         read_tail;
  ulong         read_max;

  fd_io_uring_t ring[1];   /* ioring_fd is -1 if io_uring is unavailable */
  ulong         io_sz;
  ulong         io_cnt;    /* io_uring reads in flight */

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
  if( FD_UNLIKELY( out_fds_cnt<5UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));
  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  out_fds[ out_cnt++ ] = FD_ACCDB_FD_RO; /* accounts db readonly fd */
  out_fds[ out_cnt++ ] = ctx->accdb_direct_fd; /* accounts db, O_DIRECT */
  if( FD_LIKELY( ctx->ring->ioring_fd>=0 ) ) {
    out_fds[ out_cnt++ ] = ctx->ring->ioring_fd; /* accounts db reads */
  }
  return out_cnt;
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  fd_snaprd_t const * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  populate_sock_filter_policy_fd_snaprd_tile( out_cnt, out, (uint)fd_log_private_logfile_fd(), (uint)ctx->accdb_direct_fd, (uint)ctx->ring->ioring_fd );
  return sock_filter_policy_fd_snaprd_tile_instr_cnt;
}

/* ring_init creates a ring that can only read accdb_direct_fd. */

static void
ring_init( fd_snaprd_t * ctx ) {
  ctx->read_max = 1UL;
  ctx->io_sz    = FD_BACKUP_RD_MTU;

  fd_io_uring_params_t params[1];
  fd_io_uring_params_init( params, (uint)SNAPRD_IO_MAX );
  params->flags &= ~FD_IORING_SETUP_SINGLE_ISSUER; /* requires Linux 6.0 */
  if( FD_UNLIKELY( !fd_io_uring_init_mmap( ctx->ring, params ) ) ) {
    FD_LOG_WARNING(( "io_uring unavailable (%i-%s), full snapshot creation may slow down replay", errno, fd_io_strerror( errno ) ));
    return;
  }

  ctx->read_max = SNAPRD_READ_MAX;
  ctx->io_sz    = SNAPRD_IO_SZ;

  int  ring_fd        = ctx->ring->ioring_fd;
  uint max_workers[2] = { 4U, 4U };
  fd_io_uring_restriction_t restrictions[] = {
    { .opcode = FD_IORING_RESTRICTION_SQE_OP,             .sqe_op    = FD_IORING_OP_READ    },
    { .opcode = FD_IORING_RESTRICTION_SQE_FLAGS_REQUIRED, .sqe_flags = FD_IOSQE_FIXED_FILE },
  };
  if( FD_UNLIKELY( fd_io_uring_register_files( ring_fd, &ctx->accdb_direct_fd, 1UL )<0 ) ) {
    FD_LOG_ERR(( "io_uring_register_files failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  if( FD_UNLIKELY( fd_io_uring_register( ring_fd, FD_IORING_REGISTER_IOWQ_MAX_WORKERS, max_workers, 2U )<0 ) ) {
    FD_LOG_WARNING(( "io_uring_register(IORING_REGISTER_IOWQ_MAX_WORKERS) failed (%i-%s)", errno, fd_io_strerror( errno ) )); /* requires Linux 5.15 */
  }
  if( FD_UNLIKELY( fd_io_uring_register_restrictions( ring_fd, restrictions, 2U )<0 ) ) {
    FD_LOG_ERR(( "io_uring_register_restrictions failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
  if( FD_UNLIKELY( fd_io_uring_enable_rings( ring_fd )<0 ) ) {
    FD_LOG_ERR(( "io_uring_enable_rings failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  fd_snaprd_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  char path[ 64 ];
  FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "/proc/self/fd/%d", FD_ACCDB_FD_RO ) );
  ctx->accdb_direct_fd = open( path, O_RDONLY|O_DIRECT|O_NOATIME|O_CLOEXEC );
  if( FD_UNLIKELY( ctx->accdb_direct_fd<0 ) ) FD_LOG_ERR(( "open(accounts.db, O_DIRECT) failed (%i-%s); the filesystem holding [paths.accounts] must support direct IO", errno, fd_io_strerror( errno ) ));

  ring_init( ctx );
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
  ctx->idle_cnt   = 0UL;
  ctx->read_head  = 0UL;
  ctx->read_tail  = 0UL;
  ctx->io_cnt     = 0UL;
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

  FD_CHECK_ERR( tile->in_cnt==1UL && !strcmp( topo->links[ tile->in_link_id[0] ].name, "snapmk_out" ), "missing snapmk control link" );

  ctx->out.mem    = topo->workspaces[ topo->objs[ out_link->dcache_obj_id ].wksp_id ].wksp;
  ctx->out.chunk0 = fd_dcache_compact_chunk0( ctx->out.mem, out_link->dcache );
  ctx->out.wmark  = fd_dcache_compact_wmark( ctx->out.mem, out_link->dcache, out_link->mtu );
  ctx->out.chunk  = ctx->out.chunk0;
  ctx->out.mtu    = out_link->mtu;
}

/* next_partition takes the partition left to read that compaction
   most likely waits on (see top).  part_sz is 0 if none is left. */

static void
next_partition( fd_snaprd_t * ctx ) {
  ctx->part_cur      = 0UL;
  ctx->part_sz       = 0UL;
  ctx->part_file_off = 0UL;
  if( FD_UNLIKELY( !ctx->part_cnt ) ) return;

  /* Lowest key wins.  Epochs are far below ULONG_MAX-bytes_freed. */
  ulong best     = 0UL;
  ulong best_key = ULONG_MAX;
  for( ulong i=0UL; i<ctx->part_cnt; i++ ) {
    fd_accdb_shmem_partition_info_t info[ 1 ];
    fd_accdb_shmem_partition_info( ctx->accdb, ctx->part[ i ].idx, info );
    ulong key = ULONG_MAX - info->bytes_freed;
    if( info->compaction_state==1 ) key = info->compaction_epoch;
    if( info->compaction_state==2 ) key = 0UL;
    if( key<best_key ) {
      best     = i;
      best_key = key;
    }
  }

  ctx->part_sz       = ctx->part[ best ].sz;
  ctx->part_file_off = ctx->part[ best ].idx*fd_accdb_shmem_partition_sz( ctx->accdb );
  ctx->part[ best ]  = ctx->part[ --ctx->part_cnt ];
}

/* backup_disk_load loads the partitions to scan. */

static void
backup_disk_load( fd_snaprd_t * ctx ) {
  FD_CHECK_CRIT( fd_accdb_snapshot_sync_state( fd_accdb_shmem_snapshot_sync( ctx->accdb ) )==FD_ACCDB_SNAPSHOT_SYNC_RUNNING,
                 "disk scan without a running snapshot" );

  ctx->part_cnt = 0UL;
  ulong export_total_bytes = 0UL;
  for( ulong i=0UL; i<FD_ACCDB_PARTITION_CNT_MAX; i++ ) {
    ulong sz = fd_accdb_shmem_snap_unread_sz( ctx->accdb, i );
    if( !sz ) continue;
    ctx->part[ ctx->part_cnt ].idx = i;
    ctx->part[ ctx->part_cnt ].sz  = sz;
    ctx->part_cnt++;
    export_total_bytes += sz;
  }
  ctx->metrics.export_progress_bytes = 0UL;
  ctx->metrics.export_total_bytes    = export_total_bytes;

  /* Write heads advance on reservation: wait for the writes in flight
     below the offsets to scan to land */
  fd_accdb_shmem_writer_barrier_capture( ctx->accdb, ctx->barrier );
}

/* backup_disk_drain waits out the writes that were in flight when
   accdb marked the partitions. */

static void
backup_disk_drain( fd_snaprd_t * ctx ) {
  if( FD_UNLIKELY( fd_accdb_shmem_writer_barrier_poll( ctx->accdb, ctx->barrier ) ) ) return;

  next_partition( ctx );
  ctx->state = SNAPRD_STATE_READ;
}

/* read_result handles the result of the read of up to io_sz bytes at
   offset off of frag seq, where user_data is seq*FD_BACKUP_RD_MTU+off.
   res is a byte count or a negative errno.  Whatever io_uring did not
   read is read with a blocking pread. */

static void
read_result( fd_snaprd_t * ctx,
             ulong         user_data,
             int           res ) {
  ctx->io_cnt--;
  if( FD_UNLIKELY( ctx->state==SNAPRD_STATE_ERROR ) ) return;

  snaprd_read_t * rd  = &ctx->read[ (user_data/FD_BACKUP_RD_MTU)%SNAPRD_READ_MAX ];
  ulong           off = user_data%FD_BACKUP_RD_MTU;
  ulong           sz  = fd_ulong_min( ctx->io_sz, rd->read_len-off );

  /* ECANCELED: kernel could not start a worker thread */
  if( FD_UNLIKELY( res<0 && res!=-EINTR && res!=-EAGAIN && res!=-ECANCELED ) ) {
    FD_LOG_ERR(( "accounts.db read failed (%i-%s)", -res, fd_io_strerror( -res ) ));
  }
  ulong done = (ulong)fd_int_max( res, 0 );
  while( FD_UNLIKELY( done<sz ) ) {
    uchar * out = (uchar *)fd_chunk_to_laddr( ctx->out.mem, rd->chunk )+off+done;
    long    cnt = pread( ctx->accdb_direct_fd, out, sz-done, (long)( rd->src_off+off+done ) );
    if( FD_UNLIKELY( cnt<0L && (errno==EINTR || errno==EAGAIN) ) ) continue;
    if( FD_UNLIKELY( cnt<0L ) ) FD_LOG_ERR(( "accounts.db read failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    if( FD_UNLIKELY( !cnt   ) ) FD_LOG_ERR(( "accounts.db read returned EOF at offset %lu", rd->src_off+off+done ));
    done += (ulong)cnt;
  }

  rd->read_sz             += sz;
  ctx->metrics.bytes_read += sz;
  if( rd->read_sz==rd->read_len ) fd_histf_sample( ctx->metrics.disk_read_hist, (ulong)( fd_tickcount()-rd->start_ticks ) );
}

/* read_submit queues reads, oldest frag first.  read_poll hands them to
   the kernel. */

static void
read_submit( fd_snaprd_t * ctx ) {
  for( ulong seq=ctx->read_head; seq<ctx->read_tail; seq++ ) {
    snaprd_read_t * rd = &ctx->read[ seq%SNAPRD_READ_MAX ];
    while( rd->sub_sz<rd->read_len && ctx->io_cnt<SNAPRD_IO_MAX ) {
      ulong off       = rd->sub_sz;
      ulong sz        = fd_ulong_min( ctx->io_sz, rd->read_len-off );
      ulong user_data = seq*FD_BACKUP_RD_MTU+off;
      rd->sub_sz += sz;
      ctx->io_cnt++;
      if( FD_UNLIKELY( ctx->ring->ioring_fd<0 ) ) {
        read_result( ctx, user_data, -ECANCELED );
        continue;
      }
      FD_TEST( fd_io_uring_sq_space_left( ctx->ring->sq ) );
      *fd_io_uring_get_sqe( ctx->ring->sq ) = (fd_io_uring_sqe_t) {
        .opcode    = FD_IORING_OP_READ,
        .flags     = FD_IOSQE_FIXED_FILE,
        .fd        = 0, /* accdb_direct_fd */
        .off       = rd->src_off+off,
        .addr      = (ulong)fd_chunk_to_laddr( ctx->out.mem, rd->chunk )+off,
        .len       = (uint)sz,
        .user_data = user_data
      };
    }
  }
}

/* read_poll hands queued reads to the kernel and handles finished ones.
   If wait, sleeps until at least one is finished. */

static void
read_poll( fd_snaprd_t * ctx,
           int           wait ) {
  fd_io_uring_t * ring = ctx->ring;
  if( FD_UNLIKELY( ring->ioring_fd<0 ) ) return;
  if( wait || fd_io_uring_sq_space_left( ring->sq )<SNAPRD_IO_MAX ) {
    int res = fd_io_uring_submit( ring->sq, ring->ioring_fd, (uint)wait, FD_IORING_ENTER_GETEVENTS );
    if( FD_UNLIKELY( res<0 && errno!=EINTR && errno!=EAGAIN && errno!=EBUSY ) ) {
      FD_LOG_ERR(( "io_uring_enter failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    }
  }
  while( fd_io_uring_cq_ready( ring->cq ) ) {
    fd_io_uring_cqe_t cqe = *fd_io_uring_cq_head( ring->cq );
    fd_io_uring_cq_advance( ring->cq, 1U );
    read_result( ctx, cqe.user_data, cqe.res );
  }
}

/* Commands arrive in order on snapmk_out.  Acknowledge FAIL on
   snaprd_out after the last read, including when READ never arrived. */
static void
after_frag( fd_snaprd_t *       ctx,
            ulong               in_idx,
            ulong               seq,
            ulong               sig,
            ulong               sz,
            ulong               tsorig,
            ulong               tspub,
            fd_stem_context_t * stem ) {
  (void)in_idx; (void)seq; (void)sz; (void)tsorig; (void)tspub;
  ctx->idle_cnt = 0UL;
  switch( sig ) {
  case FD_SNAPMK_MSG_CTRL_READ:
    FD_TEST( ctx->state==SNAPRD_STATE_IDLE );
    backup_disk_load( ctx );
    ctx->state = SNAPRD_STATE_DRAIN;
    break;
  case FD_SNAPMK_MSG_CTRL_ERROR:
    ctx->state = SNAPRD_STATE_ERROR;
    /* Drop unpublished frags.  Their buffers can only be reused once the
       kernel stops writing to them. */
    while( ctx->io_cnt ) read_poll( ctx, 1 );
    if( ctx->read_head<ctx->read_tail ) ctx->out.chunk = ctx->read[ ctx->read_head%SNAPRD_READ_MAX ].chunk;
    ctx->read_head = ctx->read_tail;
    break;
  case FD_SNAPMK_MSG_CTRL_FAIL:
    FD_TEST( ctx->state==SNAPRD_STATE_ERROR );
    ctx->state = SNAPRD_STATE_IDLE;
    fd_stem_publish( stem, 0UL, 0UL, 0UL, 0UL, fd_frag_meta_ctl( FD_BACKUP_ORIG_FAIL, 0, 1, 0 ), 0UL, 0UL );
    break;
  default:
    break;
  }
}

static void
after_credit( fd_snaprd_t *       ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in,
              int *               charge_busy ) {
  (void)opt_poll_in;
  if( ctx->state==SNAPRD_STATE_IDLE || ctx->state==SNAPRD_STATE_ERROR ) {
    if( FD_UNLIKELY( ctx->idle_cnt++ > 16384UL && !stem->sleep ) ) fd_log_sleep( (long)1e6 );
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
                 "accdb ended the snapshot while backup read in progress" );

  ctx->idle_cnt = 0UL;
  *charge_busy  = 1;

  /* Without a credit, the consumer may still be using the next buffer. */
  ulong read_max = fd_ulong_min( ctx->read_max, stem->cr_avail[ 0 ] );
  while( ctx->part_sz && ctx->read_tail-ctx->read_head<read_max ) {
    snaprd_read_t * rd      = &ctx->read[ ctx->read_tail++%SNAPRD_READ_MAX ];
    ulong           frag_sz = fd_ulong_min( ctx->out.mtu, ctx->part_sz-ctx->part_cur );
    *rd = (snaprd_read_t) {
      .src_off     = ctx->part_file_off + ctx->part_cur,
      .chunk       = ctx->out.chunk,
      .frag_sz     = frag_sz,
      .read_len    = fd_ulong_align_up( frag_sz, 4096UL ),
      .start_ticks = fd_tickcount()
    };
    ctx->part_cur += frag_sz;
    if( FD_UNLIKELY( ctx->part_cur==ctx->part_sz ) ) {
      rd->eom = 1;
      next_partition( ctx );
    }
    ctx->out.chunk = fd_dcache_compact_next( rd->chunk, rd->read_len, ctx->out.chunk0, ctx->out.wmark );
  }

  if( FD_UNLIKELY( ctx->read_head==ctx->read_tail ) ) {
    if( ctx->part_sz || !stem->cr_avail[ 0 ] ) return;
    ulong ctl = fd_frag_meta_ctl( FD_BACKUP_ORIG_DISK_END, 0, 0, 0 );
    fd_stem_publish( stem, 0UL, 0UL, ctx->out.chunk, 0UL, ctl, 0UL, 0UL );
    ctx->state = SNAPRD_STATE_IDLE;
    return;
  }

  snaprd_read_t const * rd = &ctx->read[ ctx->read_head%SNAPRD_READ_MAX ];
  long t0 = fd_tickcount();
  read_submit( ctx );
  read_poll( ctx, rd->read_sz<rd->read_len );
  ctx->metrics.io_blocked_ticks += (ulong)( fd_tickcount()-t0 );
  if( rd->read_sz<rd->read_len ) return;

  ctx->read_head++;
  ctx->metrics.export_progress_bytes += rd->frag_sz;

  ulong sz    = fd_ulong_min( rd->frag_sz, (ulong)USHORT_MAX );
  ulong ctl   = fd_frag_meta_ctl( FD_BACKUP_ORIG_DISK_FRAG, 0, rd->eom, 0 );
  ulong tspub = rd->frag_sz;
  fd_stem_publish( stem, 0UL, rd->src_off, rd->chunk, sz, ctl, 0UL, tspub );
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
#define STEM_CALLBACK_AFTER_FRAG    after_frag
#define STEM_CALLBACK_AFTER_CREDIT  after_credit
#define STEM_CALLBACK_METRICS_WRITE metrics_write
#include "../../disco/stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_snaprd = {
  .name                     = "snaprd",
  .rlimit_nproc             = 1024UL, /* io_uring worker threads */
  .populate_allowed_fds     = populate_allowed_fds,
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
