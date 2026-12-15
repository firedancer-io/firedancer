/* The snapmk tile coordinates snapshot production.

   snapmk discovers accounts (zero copy) and generates compression jobs
   for downstream snapzp tiles (load balanced).

   snapmk sends READ on snapmk_out to start the disk pass.  The
   snaprd tile then reads all accdb partitions into a
   ring buffer (mcache/dcache).  snaprd is a separate worker thread
   because otherwise, snapmk would be blocked on synchronous I/O and
   waste time copying data.

   Finally, snapmk interfaces with the replay tile.  The replay tile
   instructs when to produce a snapshot, snapmk takes ownership of the
   pipeline / state machine, and notifies the replay tile when snap
   production is done.

   ### File management

   All snap producer tile processes (or threads) in a Firedancer
   instance share a fixed pool of file descriptors for snapshot file
   descriptors.

   These FDs are visible under proper snapshot file names
   (e.g. "snapshot-433132190-8cSwtWwmkj3oaXPsyUxhL1QkuaAVY1S4vRhqL6EJQ99Z.tar.zst")
   or placeholders (e.g. ".snapshot-x67.partial").  Old snapshots
   eventually get recycled.

   The snapmk tile manages these file descriptors (decides which snaps
   to select for new creations, which ones to recycle, etc).

   ### Zero copy snaprd->mk->zp path

   The snaprd tile reads accdb data into memory at high bandwidth.
   The snapmk tile does streaming parsing of this input data, and then
   distributes compression jobs to downstream snapzp tiles.  Those
   compression jobs are mere pointers to the snaprd data.  Thus, snaprd
   must not only backpressure on slow snapmk but slow snapzps too.

   The snapmk tile achieves this by tracking the snapzp job -> snaprd
   frag seq in rd_shadow.

   A compressor reports an error on its snapzp_mk link.  snapmk
   broadcasts ERROR on snapmk_out so workers discard queued work.
   Once every snapmk_zp link drains, snapmk broadcasts FAIL on the
   same control link.  Each worker acknowledges FAIL after its last
   output.  Only then can snapmk release the partial file and bank. */

#define _GNU_SOURCE
#define ZSTD_STATIC_LINKING_ONLY
#include <zstd.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdatomic.h>

#include "fd_snapmk_tile.h"

#include "fd_backup.h"
#include "fd_snap_pool.h"
#include "fd_backup_cache.h"
#include "fd_backup_disk.h"
#include "fd_backup_shmem.h"
#include "fd_ssmanifest_writer.h"
#include "fd_txncache_writer.h"
#include "../fd_startup.h"
#include "../replay/fd_replay_tile.h"
#include "../restore/utils/fd_ssarchive.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../../disco/stem/fd_stem.h"
#include "../../disco/topo/fd_topo.h"
#include "../../disco/events/generated/fd_event_gen.h"
#include "../../flamenco/runtime/fd_system_ids.h"
#include "../../tango/fseq/fd_fseq.h"

#include <time.h> /* CLOCK_REALTIME */
#include "generated/fd_snapmk_tile_seccomp.h"

/* Raw state values exported by the metrics (states= enums) */
FD_STATIC_ASSERT( SNAPMK_STATE_IDLE==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_IDLE_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_START==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_START_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_TAR_HEADERS==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_TAR_HEADERS_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_MANIFEST==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_MANIFEST_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_ACCDB_CACHE==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_ACCDB_CACHE_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_ACCDB_CACHE_FLUSH==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_ACCDB_CACHE_FLUSH_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_ACCDB_CACHE_FINISH==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_ACCDB_CACHE_FINISH_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_ACCDB_DISK==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_ACCDB_DISK_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_ACCDB_DISK_FLUSH==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_ACCDB_DISK_FLUSH_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_ACCDB_DISK_FINISH==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_ACCDB_DISK_FINISH_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_ACCDB_DELTA==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_ACCDB_DELTA_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_ACCDB_DELTA_FLUSH==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_ACCDB_DELTA_FLUSH_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_ACCDB_DELTA_FINISH==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_ACCDB_DELTA_FINISH_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_STATUS_CACHE==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_STATUS_CACHE_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_EOF_MARKER==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_EOF_MARKER_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_DONE==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_DONE_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_FAIL==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_FAIL_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_SLEEP==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_SLEEP_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_STARTUP==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_STARTUP_IDX, metrics_state );
FD_STATIC_ASSERT( SNAPMK_STATE_STARTUP_BURST==FD_METRICS_ENUM_SNAPMK_JOB_STATE_V_STARTUP_BURST_IDX, metrics_state );

#define RAW_BUF_SZ   (32UL<<20)
#define COMP_BUF_SZ  ZSTD_COMPRESSBOUND( RAW_BUF_SZ )

/* FD_SNAPMK_ZP_DEPTH must match the snapmk_zp link depth in topology.c.
   Asserted at init.  Sizes the per-link snaprd-seq shadow rings. */
#define FD_SNAPMK_ZP_DEPTH 1024

/* SNAPMK_STEM_BURST: number of snapmk_out frags published in one event
   loop cycle (snapmk_zp links are exempt) */
#define SNAPMK_STEM_BURST 3UL
#define SNAPMK_STEM_LAZY  8700UL

/* power saving (sleeping) */
#define IDLE_THRES (16384UL)   /* no of idle busy loop iters before sleeping */
#define IDLE_SLEEP ((long)1e6) /* sleep duration (nanoseconds) */

/* recycling a snapshot file waits at most ~10 ms for readers to unlock it */
#define SNAPMK_RECYCLE_LOCK_TRIES (100UL)
#define SNAPMK_RECYCLE_LOCK_WAIT  ((long)1e5) /* nanoseconds */

struct fd_snapmk {
  uint state;
  fd_backup_err_t error;
  int reset_sent;
  int rd_reset_pending;

  fd_backup_cache_t acc_cache[1];
  visited_set_t *   visited_set;

  /* snapshot files */

  int  snap_fd;     /* current snapshot (-1 if idle) */
  int  snap_dir_fd; /* dirfd to prevent hijacking */
  char snap_dir  [ PATH_MAX ];
  char final_name[ FD_SNAP_NAME_MAX ];
  uint snap_idx; /* in pool */
  uint snap_max;
  uint snap_full_max; /* <=snap_max */
  uint pool_idx;      /* next file to check */
  fd_backup_inode_t pool   [ FD_SNAP_MAX ];
  ulong             pool_sz[ FD_SNAP_MAX ];
  ulong             final_sz;

  /* snapzp worker threads */

  ulong          zp_cnt; /* [0,zp_cnt) out links are to zp */
  ulong const *  zp_cons_fseq[ SNAPZP_TILE_MAX ];
  atomic_ulong * file_off_p;
  atomic_ulong * appendvec_slot_ticket_p;

  /* snaprd worker thread */

  atomic_ulong * rd_fseq;
  ulong          rd_tile_id;   /* snaprd, rung when a credit return finds it parked on backpressure */
  ulong          rd_seq;       /* first snaprd frag still needed by snapmk */
  ulong          rd_seq_cache; /* last watermark published to snaprd */
  fd_wksp_t *    rd_in_mem;
  ulong          rd_fseq_dummy;

  /* per zp out link shadow ring: rd_shadow[i][seq%depth] = snaprd seq
     referenced by the mk_zp frag published at seq on link i */
  ulong * rd_shadow[ SNAPZP_TILE_MAX ];

  struct {
    ulong  out_idx;
    void * mem;
    ulong  chunk;
    ulong  chunk0;
    ulong  wmark;

    ulong * seq_prod;
  } out;

  ulong zp_rr_idx; /* round-robin cursor over zp out links */
  ulong zp_ready;         /* bit set */
  ulong zp_send_pending;  /* compressors yet to receive the current command */
  ulong zp_ack_pending;   /* compressors yet to acknowledge FLUSH, DONE or FAIL */

  fd_banks_t *    banks;
  fd_bank_t *     bank;     /* snapshot bank, NULL once released to replay */
  uint            root_gen; /* accdb generation of the snapshot root */

  /* Bank fields needed after the bank is released */
  struct {
    ulong     slot;
    ulong     epoch;
    ulong     block_height;
    ulong     capitalization;
    ulong     transaction_count;
    fd_hash_t bank_hash;
    fd_hash_t block_id;
    uchar     lthash[ sizeof(((fd_bank_t *)0)->f.lthash.bytes) ];
  } snap;
  fd_pubkey_t     leader; /* slot leader of bank */
  fd_txncache_t * txncache;
  fd_ssmanifest_writer_t manifest_writer[1];
  fd_txncache_writer_t   txncache_writer[1];

  ulong manifest_pad;
  ulong manifest_sz;

  ulong  status_cache_sz;          /* bytes serialized so far */
  ulong  status_cache_expected_sz; /* size the writer counted up front, written into the TAR header */
  void * status_cache_writer_arena;
  ulong  status_cache_writer_arena_sz;

  int   zstd_frame_open;      /* compressor has started a frame that an e_end has not yet closed */
  ulong zstd_data_frame_cnt;
  ulong zstd_padding_sz;
  ulong uncompressed_sz;
  long  start_time;
  long  accounts_start_time;
  long  end_time;
  uchar snap_hash[ 32 ];
  ulong snapshot_compress_ticks0;
  ulong snapshot_io_blocked_ticks0;
  ulong last_snapshot_create_slot;

  int   incremental;
  ulong base_slot;

  struct {
    fd_accdb_delta_t const * pool;
    ulong                    ele_cnt;
    ulong                    ele_total;
  } delta;

  /* replay in link */

  fd_wksp_t *   replay_in_mem;
  ulong const * replay_in_seq_prod; /* replay_snapmk producer seq */
  ulong         replay_in_seq_cons; /* next expected replay_snapmk seq */
  ulong         idle_iter;          /* busy loop iters spent in IDLE */

  /* IPC */
  struct {
    void * mem;
    ulong  chunk0;
    ulong  wmark;
    ulong  chunk;
  } zp_out[ FD_TOPO_MAX_TILE_OUT_LINKS ];
  fd_backup_cache_msg_t scan_batch[1];
  ushort                in_kind[ FD_TOPO_MAX_TILE_IN_LINKS ];

  fd_backup_overrun_t * overrun;
  fd_backup_done_msg_t zp_totals;
  struct {
    void const * mem;
    ulong        chunk0;
    ulong        wmark;
  } zp_in[ SNAPZP_TILE_MAX ];
  fd_snapmk_accparse_t  accparse[1];

  /* disk batch staging (FD_BACKUP_ORIG_ACC_DISK_BATCH).  A batch is
     staged out of the parser, then flushed to a zp tile once an output
     link has credit.  disk_batch_pending guards against re-staging while
     a staged batch is awaiting credit. */
  fd_backup_disk_batch_msg_t disk_batch[1];
  ulong                      disk_batch_base_gaddr;
  int                        disk_batch_pending;
  int                        disk_out_idx; /* snapzp output */

  /* account data cache */
  uchar * cache    [ FD_ACCDB_CACHE_CLASS_CNT ];
  ulong   cache_max[ FD_ACCDB_CACHE_CLASS_CNT ];

  /* accdb shared memory */
  fd_accdb_t *                  accdb;
  fd_accdb_shmem_t *            accdb_shmem;
  fd_accdb_fork_shmem_t const * accdb_shfork;
  fd_accdb_fork_id_t const *    accdb_root_fork;
  ulong *                       accdb_snapshot_sync;

  fd_sleep_t * accdb_sleep;
  ulong        accdb_tile_id;

  /* full snapshot disk capture handshake (ACCDB_CACHE_FINISH) */
  uint                            capture_step;
  fd_accdb_shmem_writer_barrier_t capture_barrier[1];

  /* output buffer */
  ZSTD_CCtx *    zst;
  ZSTD_inBuffer  raw_buf;
  ZSTD_outBuffer comp_buf;
  uchar raw [ RAW_BUF_SZ  ];
  uchar comp[ COMP_BUF_SZ ];

  /* startup related */
  fd_startup_gate_t startup_gate[1];

  struct {
    ulong      snapshots_started[ FD_METRICS_ENUM_SNAP_TYPE_CNT ];
    ulong      snapshots_finished[ FD_METRICS_ENUM_SNAP_TYPE_CNT ];
    ulong      snapshots_failed[ FD_METRICS_ENUM_SNAP_TYPE_CNT ];
    ulong      last_snapshot_slot_started_full;
    ulong      last_snapshot_slot_started_incremental;
    ulong      last_snapshot_slot_finished_full;
    ulong      last_snapshot_slot_finished_incremental;
    ulong      bytes_compressed;
    ulong      bytes_written;
    ulong      io_blocked_ticks;
    ulong      compress_ticks;
    fd_histf_t disk_write_hist[1];
  } metrics;
};

typedef struct fd_snapmk fd_snapmk_t;

#define IN_KIND_REPLAY 1
#define IN_KIND_SNAPRD 2
#define IN_KIND_SNAPZP 3

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return fd_ulong_max( fd_ulong_max( alignof(fd_snapmk_t), 32UL ), fd_txncache_align() );
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong max_live_slots = tile->snapmk.max_live_slots;

  ulong zp_cnt = tile->out_cnt - 1UL; /* last out link is snapmk_out */

  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_snapmk_t),             sizeof(fd_snapmk_t)                                          );
  l = FD_LAYOUT_APPEND( l, 32UL,                             ZSTD_estimateCStreamSize( FD_BACKUP_ZSTD_LEVEL )             );
  l = FD_LAYOUT_APPEND( l, fd_txncache_align(),              fd_txncache_footprint( max_live_slots )                      );
  l = FD_LAYOUT_APPEND( l, alignof(ulong),                   zp_cnt*FD_SNAPMK_ZP_DEPTH*sizeof(ulong)                      );
  l = FD_LAYOUT_APPEND( l, fd_txncache_writer_arena_align(), fd_txncache_writer_arena_sz( tile->snapmk.max_txn_per_slot ) );
  l = FD_LAYOUT_APPEND( l, fd_accdb_align(),                 fd_accdb_footprint( max_live_slots, 0 )                      );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  FD_SCRATCH_ALLOC_INIT( l, fd_topo_obj_laddr( topo, tile->tile_obj_id ) );
  fd_snapmk_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_snapmk_t), sizeof(fd_snapmk_t) );
  memset( ctx, 0, sizeof(fd_snapmk_t) );
  fd_memset( ctx->pool_sz, 0, sizeof(ctx->pool_sz) );

  fd_cstr_ncpy( ctx->snap_dir, tile->snapmk.snapshots_path, PATH_MAX );

  int dir_fd = open( ctx->snap_dir, O_RDONLY|O_DIRECTORY );
  if( FD_UNLIKELY( dir_fd<0 ) ) {
    FD_LOG_ERR(( "open(%s) failed: %s", ctx->snap_dir, fd_io_strerror( errno ) ));
  }
  ctx->snap_dir_fd = dir_fd;
  ctx->snap_fd     = -1;

  ctx->snap_full_max = tile->snapmk.max_full_snapshots_to_keep;
  ctx->snap_max      = tile->snapmk.max_full_snapshots_to_keep+
                       tile->snapmk.max_incremental_snapshots_to_keep;
  ctx->snap_idx      = UINT_MAX;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  fd_snapmk_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  if( FD_UNLIKELY( out_fds_cnt<6UL+(ulong)ctx->snap_max ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));
  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  out_fds[ out_cnt++ ] = ctx->snap_dir_fd;
  out_fds[ out_cnt++ ] = FD_ACCDB_FD_RO;
  out_fds[ out_cnt++ ] = FD_VOTE_STAKES_FD; /* vote stakes disk spill */
  out_fds[ out_cnt++ ] = FD_TXNCACHE_FD; /* transaction cache spill */
  for( uint i=0U; i<ctx->snap_max; i++ )
    out_fds[ out_cnt++ ] = FD_SNAP_FD( i ); /* snapshot pool */
  return out_cnt;
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  fd_snapmk_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  populate_sock_filter_policy_fd_snapmk_tile(
      out_cnt, out,
      (uint)fd_log_private_logfile_fd(),
      (uint)ctx->snap_dir_fd,
      (uint)FD_SNAP_FD( 0 ), (uint)FD_SNAP_FD( ctx->snap_max-1U ),
      (uint)FD_ACCDB_FD_RO,
      (uint)FD_VOTE_STAKES_FD,
      (uint)FD_TXNCACHE_FD );
  return sock_filter_policy_fd_snapmk_tile_instr_cnt;
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  ulong max_live_slots = tile->snapmk.max_live_slots;

  ulong zp_cnt = tile->out_cnt - 1UL;

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_snapmk_t * ctx      = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_snapmk_t),             sizeof(fd_snapmk_t) );
  void *        _zstd    = FD_SCRATCH_ALLOC_APPEND( l, 32UL,                             ZSTD_estimateCStreamSize( FD_BACKUP_ZSTD_LEVEL ) );
  void *        _txnc_lj = FD_SCRATCH_ALLOC_APPEND( l, fd_txncache_align(),              fd_txncache_footprint( max_live_slots ) );
  ulong *       _rd_shdw = FD_SCRATCH_ALLOC_APPEND( l, alignof(ulong),                   zp_cnt*FD_SNAPMK_ZP_DEPTH*sizeof(ulong) );
  void *        _arena   = FD_SCRATCH_ALLOC_APPEND( l, fd_txncache_writer_arena_align(), fd_txncache_writer_arena_sz( tile->snapmk.max_txn_per_slot ) );
  void *        _accdb   = FD_SCRATCH_ALLOC_APPEND( l, fd_accdb_align(),                 fd_accdb_footprint( max_live_slots, 0 ) );
  ulong end = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  ctx->status_cache_writer_arena    = _arena;
  ctx->status_cache_writer_arena_sz = fd_txncache_writer_arena_sz( tile->snapmk.max_txn_per_slot );
  FD_CHECK_CRIT( end==(ulong)scratch + scratch_footprint( tile ), "bug when calculating tile memory layout" );

  for( ulong i=0UL; i<zp_cnt; i++ ) {
    ctx->rd_shadow[ i ] = _rd_shdw + i*FD_SNAPMK_ZP_DEPTH;
  }

  ctx->state              = SNAPMK_STATE_STARTUP;
  ctx->replay_in_seq_cons = ULONG_MAX;
  ctx->idle_iter          = 0UL;

  fd_startup_gate_init( ctx->startup_gate, topo );

  ctx->incremental = 0;
  ctx->base_slot   = ULONG_MAX;
  void * _backup   = fd_topo_obj_laddr( topo, tile->snapmk.visited_set_obj_id );
  ctx->visited_set = fd_backup_set    ( _backup );
  ctx->overrun     = fd_backup_overrun( _backup );
  FD_TEST( ctx->visited_set );
  FD_TEST( ctx->overrun     );

  ulong banks_obj_id = tile->snapmk.banks_obj_id;
  FD_TEST( banks_obj_id!=ULONG_MAX );
  ctx->banks = fd_banks_join( fd_topo_obj_laddr( topo, banks_obj_id ) );
  FD_TEST( ctx->banks );

  fd_txncache_shmem_t * tc_shmem = fd_txncache_shmem_join( fd_topo_obj_laddr( topo, tile->snapmk.txncache_obj_id ) );
  FD_TEST( tc_shmem );
  ctx->txncache = fd_txncache_join( fd_txncache_new( _txnc_lj, tc_shmem, FD_TXNCACHE_FD ) );
  FD_TEST( ctx->txncache );

  ulong * zp_fseq = fd_fseq_join( fd_topo_obj_laddr( topo, tile->snapmk.zp_fseq_id ) ); FD_TEST( zp_fseq );
  atomic_ulong * zp_app = fd_fseq_app_laddr( zp_fseq );
  ctx->file_off_p              = &zp_app[ 0 ];
  ctx->appendvec_slot_ticket_p = &zp_app[ 1 ];

  void * _accdb_shmem = fd_topo_obj_laddr( topo, tile->snapmk.accdb_obj_id );
  fd_accdb_shmem_t * accdb_shmem_ro = fd_accdb_shmem_join( _accdb_shmem );
  FD_TEST( accdb_shmem_ro );
  ctx->accdb_shmem = accdb_shmem_ro;
  ctx->accdb_snapshot_sync = &accdb_shmem_ro->snapshot_sync;
  ctx->accdb_sleep   = topo->sleep_obj_id!=ULONG_MAX ? fd_sleep_join( fd_topo_obj_laddr( topo, topo->sleep_obj_id ) ) : NULL;
  ctx->accdb_tile_id = fd_topo_find_tile( topo, "accdb", 0UL );
  ulong * epoch_fseq = fd_fseq_join( fd_topo_obj_laddr( topo, tile->snapmk.accdb_epoch_obj_id ) );
  FD_TEST( epoch_fseq );
  ctx->accdb = fd_accdb_join_readonly( _accdb, accdb_shmem_ro, epoch_fseq, FD_ACCDB_FD_RO );
  FD_TEST( ctx->accdb );
  fd_backup_cache_join( ctx->acc_cache, accdb_shmem_ro, epoch_fseq );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->metrics.disk_write_hist, FD_MHIST_EDGES_NS( SNAPMK, DISK_WRITE_DURATION_NANOS ) ) );
  {
    FD_SCRATCH_ALLOC_INIT( l, accdb_shmem_ro );
    FD_SCRATCH_ALLOC_APPEND( l, FD_ACCDB_SHMEM_ALIGN, sizeof(fd_accdb_shmem_t) );
    ctx->accdb_shfork = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_accdb_fork_shmem_t), max_live_slots*sizeof(fd_accdb_fork_shmem_t) );
  }
  ctx->accdb_root_fork = &accdb_shmem_ro->root_fork_id;

  ctx->delta.pool      = (fd_accdb_delta_t const *)( (uchar const *)accdb_shmem_ro + accdb_shmem_ro->delta.ele_off );
  ctx->delta.ele_cnt   = 0UL;
  ctx->delta.ele_total = 0UL;

  for( ulong i=0UL; i < tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    if( 0==strcmp( link->name, "replay_snapmk" ) ) {
      FD_TEST( !ctx->in_kind[ i ] );
      ctx->in_kind[ i ] = IN_KIND_REPLAY;
      fd_topo_wksp_t const * link_wksp = &topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ];
      ctx->replay_in_mem      = link_wksp->wksp;
      ctx->replay_in_seq_prod = fd_mcache_seq_laddr_const( link->mcache );
    } else if( 0==strcmp( link->name, "snaprd_out" ) ) {
      FD_TEST( !ctx->in_kind[ i ] );
      ctx->in_kind[ i ] = IN_KIND_SNAPRD;
      fd_topo_wksp_t const * link_wksp = &topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ];
      FD_CHECK_CRIT( link->mtu<=UINT_MAX, "oob MTU" );
      ctx->rd_in_mem = link_wksp->wksp;
      /* snaprd credits also track outstanding compressor reads */
      ulong * fseq = tile->in_link_fseq[ i ];
      FD_CHECK_ERR( fseq, "no fseq for snaprd_out link" );
      ctx->rd_fseq = (atomic_ulong *)fseq;
      ctx->rd_tile_id = fd_topo_find_link_producer( topo, link );
    } else if( 0==strcmp( link->name, "snapzp_mk" ) ) {
      ulong k = link->kind_id;
      FD_TEST( k<tile->out_cnt-1UL && link->mtu==sizeof(fd_backup_done_msg_t) );
      ctx->in_kind[ i ] = (ushort)(IN_KIND_SNAPZP+k);
      ctx->zp_in[ k ].mem    = fd_wksp_containing( link->dcache );
      ctx->zp_in[ k ].chunk0 = fd_dcache_compact_chunk0( ctx->zp_in[ k ].mem, link->dcache );
      ctx->zp_in[ k ].wmark  = fd_dcache_compact_wmark( ctx->zp_in[ k ].mem, link->dcache, link->mtu );
    } else {
      FD_LOG_ERR(( "Unexpected input link \"%s\"", link->name ));
    }
  }
  FD_CHECK_ERR( ctx->replay_in_mem, "missing replay_snapmk link" );
  ctx->replay_in_seq_cons = __atomic_load_n( ctx->replay_in_seq_prod, __ATOMIC_ACQUIRE );
  FD_CHECK_ERR( ctx->rd_in_mem,     "missing snaprd_out link" );

  FD_TEST( tile->out_cnt >= 2 );
  FD_TEST( tile->out_cnt <= FD_TOPO_MAX_TILE_OUT_LINKS );
  ctx->zp_cnt = tile->out_cnt - 1UL;
  for( ulong i=0UL; i < ctx->zp_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->out_link_id[ i ] ];
    if( 0!=strcmp( link->name, "snapmk_zp" ) ) {
      FD_LOG_ERR(( "Unexpected output link \"%s\"", link->name ));
    }
    FD_TEST( link->mcache );
    FD_TEST( fd_mcache_depth( link->mcache )==FD_SNAPMK_ZP_DEPTH );
    ctx->zp_out[ i ].mem    = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
    ctx->zp_out[ i ].chunk0 = fd_dcache_compact_chunk0( ctx->zp_out[ i ].mem, link->dcache );
    ctx->zp_out[ i ].wmark  = fd_dcache_compact_wmark ( ctx->zp_out[ i ].mem, link->dcache, link->mtu );
    ctx->zp_out[ i ].chunk  = ctx->zp_out[ i ].chunk0;

    for( ulong j=0UL; j<topo->tile_cnt; j++ ) {
      fd_topo_tile_t const * consumer = &topo->tiles[ j ];
      for( ulong k=0UL; k<consumer->in_cnt; k++ ) {
        if( FD_LIKELY( consumer->in_link_id[ k ]!=tile->out_link_id[ i ] ) ) continue;
        if( FD_UNLIKELY( !consumer->in_link_reliable[ k ] ) ) continue;
        FD_TEST( !ctx->zp_cons_fseq[ i ] );
        ctx->zp_cons_fseq[ i ] = consumer->in_link_fseq[ k ];
      }
    }
    FD_TEST( ctx->zp_cons_fseq[ i ] );
  }

  ctx->out.out_idx = tile->out_cnt - 1UL;
  fd_topo_link_t const * out_link = &topo->links[ tile->out_link_id[ ctx->out.out_idx ] ];
  if( 0!=strcmp( out_link->name, "snapmk_out" ) ) {
    FD_LOG_ERR(( "Unexpected output link \"%s\"", out_link->name ));
  }
  FD_CHECK_ERR( out_link->mtu >= sizeof(fd_snapmk_msg_t), "snapmk_out link MTU too small" );
  ctx->out.mem    = fd_wksp_containing( out_link->dcache );
  ctx->out.chunk0 = fd_dcache_compact_chunk0( ctx->out.mem, out_link->dcache );
  ctx->out.wmark  = fd_dcache_compact_wmark ( ctx->out.mem, out_link->dcache, out_link->mtu );
  ctx->out.chunk  = ctx->out.chunk0;

  FD_TEST( out_link->mcache );
  ctx->out.seq_prod = fd_mcache_seq_laddr( out_link->mcache );

  ctx->zst = ZSTD_initStaticCStream( _zstd, ZSTD_estimateCStreamSize( FD_BACKUP_ZSTD_LEVEL ) );
  FD_TEST( ctx->zst );
  ulong zst_err;
  zst_err = ZSTD_CCtx_setParameter( ctx->zst, ZSTD_c_compressionLevel, FD_BACKUP_ZSTD_LEVEL );
  if( FD_UNLIKELY( ZSTD_isError( zst_err ) ) ) {
    FD_LOG_ERR(( "ZSTD_CCtx_setParameter(ZSTD_c_compressionLevel) failed: %s", ZSTD_getErrorName( zst_err ) ));
  }
  zst_err = ZSTD_CCtx_setParameter( ctx->zst, ZSTD_c_contentSizeFlag, 1 );
  if( FD_UNLIKELY( ZSTD_isError( zst_err ) ) ) {
    FD_LOG_ERR(( "ZSTD_CCtx_setParameter(ZSTD_c_contentSizeFlag) failed: %s", ZSTD_getErrorName( zst_err ) ));
  }
  ctx->raw_buf  = (ZSTD_inBuffer ){ .src = ctx->raw,  .size = 0UL         };
  ctx->comp_buf = (ZSTD_outBuffer){ .dst = ctx->comp, .size = COMP_BUF_SZ };

  ctx->rd_fseq[0]   = 0UL;
  ctx->rd_seq       = 0UL;
  ctx->rd_seq_cache = ULONG_MAX;
}

static void
snapmk_file_error( fd_snapmk_t * ctx,
                   char const *  op,
                   int           err ) {
  FD_LOG_WARNING(( "%s(%s/%s) failed: %i-%s", op, ctx->snap_dir, ctx->pool[ ctx->snap_idx ].name, err, fd_io_strerror( err ) ));
  if( !ctx->error ) ctx->error = fd_snap_pool_error( err );
}

static int
snapmk_seek( fd_snapmk_t * ctx,
             int           type,
             ulong *       off ) {
  int err = fd_io_seek( ctx->snap_fd, 0L, type, off );
  if( FD_UNLIKELY( err ) ) snapmk_file_error( ctx, "lseek", err );
  return !err;
}

static ulong
snapmk_write( fd_snapmk_t * ctx,
              void const *  buf,
              ulong         sz ) {
  if( FD_UNLIKELY( ctx->error || !sz ) ) return 0UL;
  /* Count each short write before a later write can fail. */
  ulong written = 0UL;
  while( written<sz ) {
    ulong n;
    long  start = fd_tickcount();
    int   err   = fd_io_write( ctx->snap_fd, (uchar const *)buf+written, 1UL, sz-written, &n );
    ulong ticks = (ulong)( fd_tickcount()-start );
    ctx->metrics.io_blocked_ticks += ticks;
    fd_histf_sample( ctx->metrics.disk_write_hist, ticks );
    if( FD_UNLIKELY( err ) ) {
      snapmk_file_error( ctx, "write", err );
      break;
    }
    written += n;
  }
  ctx->metrics.bytes_written    += written;
  ctx->pool_sz[ ctx->snap_idx ] += written;
  return written;
}

/* zip_reset discards any buffered data and assumes that the compression
   stream is clean (last frame was finished). */

static void
zip_reset( fd_snapmk_t * ctx ) {
  ctx->raw_buf.size    = 0UL;
  ctx->raw_buf.pos     = 0UL;
  ctx->zstd_frame_open = 0;
}

/* zip_append adds bytes into the input buffer (opens a new frame if
   none is open).  Panics if raw_buf is out of buf space; it is the
   caller's responsibility to guarantee that data_sz is small enough. */

static void
zip_append( fd_snapmk_t * ctx,
            void const *  data,
            ulong         data_sz ) {
  if( FD_UNLIKELY( !data_sz ) ) return;
  FD_CHECK_CRIT( ctx->raw_buf.size + data_sz <= RAW_BUF_SZ, "insufficient raw buffer space" );
  fd_memcpy( ctx->raw + ctx->raw_buf.size, data, data_sz );
  ctx->raw_buf.size += data_sz;
}

/* zip_flush provides the input buffer to the Zstandard compressor.
   Depending on directive, it ...
     (ZSTD_e_continue) ... optimistically does compression work
     (ZSTD_e_flush) ... drains/empties the input buffer without ending
                        the current frame
     (ZSTD_e_end) ... ends the current frame.
   Does not sync the underlying file descriptor. */

static void
zip_flush( fd_snapmk_t *     ctx,
           ZSTD_EndDirective directive ) {

  /* Compress chunk */
  ulong raw_pos = ctx->raw_buf.pos;
  if( FD_LIKELY( !ctx->zstd_frame_open && directive==ZSTD_e_end ) ) {
    ulong err = ZSTD_CCtx_setPledgedSrcSize( ctx->zst, ctx->raw_buf.size - raw_pos );
    if( FD_UNLIKELY( ZSTD_isError( err ) ) ) {
      FD_LOG_ERR(( "ZSTD_CCtx_setPledgedSrcSize failed: %s", ZSTD_getErrorName( err ) ));
    }
  }
  long  t0  = fd_tickcount();
  ulong ret = ZSTD_compressStream2( ctx->zst, &ctx->comp_buf, &ctx->raw_buf, directive );
  long  t1  = fd_tickcount();
  if( FD_UNLIKELY( ZSTD_isError( ret ) ) ) {
    FD_LOG_ERR(( "ZSTD_compressStream2 failed: %s", ZSTD_getErrorName( ret ) ));
  }
  /* A non-zero return after ZSTD_e_end means the frame epilogue is
     still pending in the compressor (comp_buf too small), which would
     corrupt the stream once raw frames or the next frame are written
     after it. */
  FD_CHECK_ERR( !( directive==ZSTD_e_end && ret ), "ZSTD_e_end left compressed data pending" );
  ctx->zstd_frame_open = directive!=ZSTD_e_end && ( ctx->zstd_frame_open || ctx->raw_buf.pos>raw_pos );
  ctx->metrics.bytes_compressed += ctx->raw_buf.pos - raw_pos;
  ctx->uncompressed_sz          += ctx->raw_buf.pos - raw_pos;
  ctx->metrics.compress_ticks   += (ulong)( t1-t0 );

  /* Move uncompressed bytes to left */
  if( ctx->raw_buf.pos < ctx->raw_buf.size ) {
    memmove( ctx->raw,
             ctx->raw + ctx->raw_buf.pos,
             ctx->raw_buf.size - ctx->raw_buf.pos );
    ctx->raw_buf.size -= ctx->raw_buf.pos;
    ctx->raw_buf.pos   = 0UL;
  } else {
    ctx->raw_buf.size = 0UL;
    ctx->raw_buf.pos  = 0UL;
  }

  snapmk_write( ctx, ctx->comp, ctx->comp_buf.pos );
  ctx->comp_buf.pos  = 0UL;
  ctx->comp_buf.size = COMP_BUF_SZ;
  ctx->zstd_data_frame_cnt += directive==ZSTD_e_end;
}

/* zip_end_frame ends the current frame, if any is open or any input
   is buffered.  Skips the call otherwise, which would emit an empty
   frame. */

static void
zip_end_frame( fd_snapmk_t * ctx ) {
  if( ctx->zstd_frame_open || ctx->raw_buf.size ) zip_flush( ctx, ZSTD_e_end );
}

/* Align the first direct write to 4 KiB.  A skippable frame needs
   at least eight bytes for its header. */

static void
zip_align( fd_snapmk_t * ctx ) {
  ulong off;
  if( FD_UNLIKELY( ctx->error || !snapmk_seek( ctx, FD_IO_SEEK_TYPE_CUR, &off ) ) ) return;
  ulong pad_sz = fd_ulong_align_up( off, 4096UL ) - off;
  if( pad_sz ) {
    if( pad_sz<8UL ) pad_sz += 4096UL;
    FD_STORE( uint, ctx->comp,   ZSTD_MAGIC_SKIPPABLE_START );
    FD_STORE( uint, ctx->comp+4, (uint)( pad_sz-8UL ) );
    fd_memset( ctx->comp+8, 0, pad_sz-8UL );
    ctx->zstd_padding_sz += snapmk_write( ctx, ctx->comp, pad_sz );
    if( FD_UNLIKELY( ctx->error ) ) return;
  }
  atomic_store_explicit( ctx->file_off_p, off+pad_sz, memory_order_release );
}

/* snapmk_status_cache_tar_hdr builds the TAR header of the status cache
   file for a payload of sz bytes. */

static fd_tar_meta_t *
snapmk_status_cache_tar_hdr( fd_tar_meta_t * meta,
                             ulong           sz ) {
  fd_backup_tar_file_hdr( meta, sz );
  if( FD_UNLIKELY( !fd_tar_meta_set_size( meta, sz ) ) ) {
    FD_LOG_ERR(( "status cache (%lu bytes) too large for a TAR size field", sz ));
  }
  fd_cstr_ncpy( meta->name, "snapshots/status_cache", sizeof(meta->name) );
  fd_tar_meta_set_chksum( meta );
  return meta;
}

/* snapmk_status_cache_prepare starts status cache serialization and
   writes its TAR header.  The writer counts the status cache up front,
   so its size is known before the first byte is streamed. */

static void
snapmk_status_cache_prepare( fd_snapmk_t * ctx ) {
  fd_bank_t * bank = ctx->bank;

  /* The raw buffer is discarded by zip_reset below, borrow it to read
     the SlotHistory sysvar. */
  ulong slot_history_lamports;
  int   slot_history_exec;
  uchar slot_history_owner[ 32UL ];
  ulong slot_history_sz = 0UL;
  FD_STATIC_ASSERT( RAW_BUF_SZ>=FD_RUNTIME_ACC_SZ_MAX, raw_buf_sz );
  fd_accdb_read_one_nocache( ctx->accdb, bank->accdb_fork_id, fd_sysvar_slot_history_id.uc,
                             &slot_history_lamports, &slot_history_exec, slot_history_owner,
                             ctx->raw, &slot_history_sz );
  if( FD_UNLIKELY( !slot_history_lamports ) ) slot_history_sz = 0UL;
  fd_txncache_writer_init( ctx->txncache_writer, ctx->txncache, bank->f.slot, ctx->raw, slot_history_sz, ctx->status_cache_writer_arena, ctx->status_cache_writer_arena_sz );
  ctx->status_cache_sz          = 0UL;
  ctx->status_cache_expected_sz = fd_txncache_writer_serialized_sz( ctx->txncache_writer );

  zip_reset( ctx );
  fd_tar_meta_t meta;
  snapmk_status_cache_tar_hdr( &meta, ctx->status_cache_expected_sz );
  zip_append( ctx, &meta, sizeof(fd_tar_meta_t) );
}

/* snapmk_status_cache does a unit of status cache serialization and
   compression work.  Returns 0 once status cache compression is fully
   done (TAR/Zstandard out stream clean).  Otherwise, returns 1, which
   implies another work call is needed. */

static int
snapmk_status_cache( fd_snapmk_t * ctx ) {
  if( FD_UNLIKELY( ctx->raw_buf.size + FD_TXNCACHE_WRITER_BUF_MIN > RAW_BUF_SZ ) ) {
    zip_flush( ctx, ZSTD_e_end );
    return 1;
  }
  ulong   buf_rem  = RAW_BUF_SZ - ctx->raw_buf.size;
  uchar * chunk    = ctx->raw + ctx->raw_buf.size;
  ulong   chunk_sz = fd_txncache_writer_serialize( ctx->txncache_writer, chunk, buf_rem );
  if( FD_UNLIKELY( !chunk_sz ) ) { /* done serializing? */
    FD_CHECK_CRIT( ctx->status_cache_sz==ctx->status_cache_expected_sz, "status cache size does not match its TAR header" );
    ulong pad = fd_ulong_align_up( ctx->status_cache_sz, sizeof(fd_tar_meta_t) ) - ctx->status_cache_sz;
    if( FD_UNLIKELY( ctx->raw_buf.size + pad > RAW_BUF_SZ ) ) {
      zip_flush( ctx, ZSTD_e_end );
    }
    if( pad ) {
      static uchar const zero[ sizeof(fd_tar_meta_t) ] = {0};
      zip_append( ctx, zero, pad );
    }
    zip_end_frame( ctx );
    return 0;
  }
  ctx->raw_buf.size    += chunk_sz;
  ctx->status_cache_sz += chunk_sz;
  return 1;
}

/* snapmk_eof_marker writes a compressed "end of TAR stream" marker.
   Assumes clean tar and Zstandard stream. */

static void
snapmk_eof_marker( fd_snapmk_t * ctx ) {
  FD_CHECK_ERR( ctx->raw_buf.size==0UL, "Zstandard stream unclean" );
  ctx->raw_buf.pos  =    0UL;
  ctx->raw_buf.size = 1024UL;
  fd_memset( ctx->raw, 0, 1024UL );
  zip_flush( ctx, ZSTD_e_end );
}

static void
snapmk_unlock( fd_snapmk_t * ctx ) {
  struct flock lock = {
    .l_type   = F_UNLCK,
    .l_whence = SEEK_SET
  };
  if( FD_UNLIKELY( fcntl( ctx->snap_fd, F_SETLK, &lock ) ) ) {
    FD_LOG_ERR(( "fcntl(F_UNLCK, %s) failed: %i-%s",
                 ctx->pool[ ctx->snap_idx ].name, errno, fd_io_strerror( errno ) ));
  }
  ctx->snap_fd = -1;
}

/* Distinguish a confirmed mismatch from a failed stat (including ESTALE). */
#define SNAPMK_FILE_REPLACED (-1)

static int
snapmk_check_file( fd_snapmk_t * ctx,
                   uint          idx,
                   int           fd ) {
  struct stat file, path;
  if( FD_UNLIKELY( syscall( SYS_fstat, fd, &file ) ) ) return errno;
  /* The descriptor retains the file's bytes even if the name is lost. */
  ctx->pool_sz[ idx ] = (ulong)file.st_size;
  if( FD_UNLIKELY( fstatat( ctx->snap_dir_fd, ctx->pool[ idx ].name, &path, AT_SYMLINK_NOFOLLOW ) ) ) return errno;
  return file.st_dev==path.st_dev && file.st_ino==path.st_ino ? 0 : SNAPMK_FILE_REPLACED;
}

static void
snapmk_retire( fd_snapmk_t * ctx,
               uint          idx,
               int           err ) {
  FD_LOG_WARNING(( "cannot verify snapshot file %s/%s (%s), skipping until restart",
                   ctx->snap_dir, ctx->pool[ idx ].name, err==SNAPMK_FILE_REPLACED ? "file replaced" : fd_io_strerror( err ) ));
  ctx->pool[ idx ].name[0] = '\0';
}

/* Recheck after waiting for a lock or writing the archive. */
static int
snapmk_check_active( fd_snapmk_t * ctx ) {
  if( !ctx->pool[ ctx->snap_idx ].name[0] ) return 0;
  int err = snapmk_check_file( ctx, ctx->snap_idx, ctx->snap_fd );
  if( FD_LIKELY( !err ) ) return 1;
  if( err==ENOENT || err==ESTALE || err==SNAPMK_FILE_REPLACED ) {
    snapmk_retire( ctx, ctx->snap_idx, err );
    if( !ctx->error ) ctx->error = FD_BACKUP_ERR_WRITE_FAILED;
  } else {
    snapmk_file_error( ctx, "stat", err );
  }
  return 0;
}

/* Startup deletes partials and loads archives.  Keep a replacement
   under a name that startup ignores. */
static void
snapmk_quarantine( fd_snapmk_t const * ctx,
                   char const *        name ) {
  char saved[ FD_SNAP_NAME_MAX ];
  for( ulong i=0UL; i<2UL; i++ ) {
    FD_TEST( fd_cstr_printf_check( saved, sizeof(saved), NULL, ".snapshot-x%u-%lu.quarantine", ctx->snap_idx, (ulong)ctx->start_time+i ) );
    if( !syscall( SYS_renameat2, ctx->snap_dir_fd, name, ctx->snap_dir_fd, saved, RENAME_NOREPLACE ) ) {
      FD_LOG_WARNING(( "quarantined unexpected file %s/%s as %s", ctx->snap_dir, name, saved ));
      return;
    }
    if( errno!=EEXIST ) break;
  }
  int err = errno;
  FD_LOG_WARNING(( "cannot quarantine %s/%s (%i-%s), check the file before restarting", ctx->snap_dir, name, err, fd_io_strerror( err ) ));
}

static int
snapmk_rename( fd_snapmk_t *       ctx,
               fd_backup_inode_t * inode,
               char const *        name ) {
  if( FD_UNLIKELY( !snapmk_check_active( ctx ) ) ) return 0;
  if( FD_UNLIKELY( syscall( SYS_renameat2, ctx->snap_dir_fd, inode->name, ctx->snap_dir_fd, name, RENAME_NOREPLACE ) ) ) {
    int err = errno;
    FD_LOG_WARNING(( "renameat2(%s/%s, %s) failed: %i-%s", ctx->snap_dir, inode->name, name, err, fd_io_strerror( err ) ));
    ctx->error = fd_snap_pool_error( err );
    return 0;
  }
  fd_cstr_ncpy( inode->name, name, sizeof(inode->name) );
  int err = snapmk_check_file( ctx, ctx->snap_idx, ctx->snap_fd );
  if( FD_LIKELY( !err ) ) return 1;
  if( err==SNAPMK_FILE_REPLACED ) snapmk_quarantine( ctx, name );
  snapmk_retire( ctx, ctx->snap_idx, err );
  ctx->error = fd_snap_pool_error( err );
  return 0;
}

static int
snapmk_fsync( fd_snapmk_t * ctx ) {
  while( FD_UNLIKELY( fsync( ctx->snap_fd ) ) ) {
    int err = errno;
    if( err==EINTR ) continue;
    snapmk_file_error( ctx, "fsync", err );
    return 0;
  }
  return 1;
}

/* Check for delayed write errors before publishing the archive. */
static void
snapmk_done_rename( fd_snapmk_t * ctx ) {
  ulong file_sz;
  if( FD_UNLIKELY( !snapmk_seek( ctx, FD_IO_SEEK_TYPE_END, &file_sz ) ) ) return;
  if( FD_UNLIKELY( !snapmk_fsync( ctx ) ) ) return;

  fd_backup_inode_t * inode = &ctx->pool[ ctx->snap_idx ];
  if( FD_UNLIKELY( !snapmk_rename( ctx, inode, ctx->final_name ) ) ) return;
  snapmk_unlock( ctx );
  ctx->final_sz = file_sz;

  if( FD_UNLIKELY( ctx->incremental ) ) {
    inode->full_slot = ctx->base_slot;
    inode->incr_slot = ctx->snap.slot;
    ctx->metrics.last_snapshot_slot_finished_incremental = ctx->snap.slot;
    ctx->metrics.snapshots_finished[ FD_METRICS_ENUM_SNAP_TYPE_V_INCREMENTAL_IDX ]++;
  } else {
    inode->full_slot = ctx->snap.slot;
    inode->incr_slot = ULONG_MAX;
    ctx->base_slot   = ctx->snap.slot;
    ctx->metrics.last_snapshot_slot_finished_full = ctx->snap.slot;
    ctx->metrics.snapshots_finished[ FD_METRICS_ENUM_SNAP_TYPE_V_FULL_IDX ]++;
  }

  ctx->end_time = fd_log_wallclock();
  FD_LOG_INFO(( "%s snapshot created in %.3f seconds (%s/%s, %.3f GB)",
                ctx->incremental ? "incremental" : "full",
                (double)( ctx->end_time - ctx->start_time )/1e9,
                ctx->snap_dir, ctx->final_name,
                (double)file_sz/1e9 ));

  ctx->state = SNAPMK_STATE_DONE;
}

/* Only truncate a partial file.  Return whether the file is still
   available to report. */

static int
snapmk_discard( fd_snapmk_t * ctx ) {
  int present = snapmk_check_active( ctx );
  if( present && ctx->pool[ ctx->snap_idx ].full_slot==ULONG_MAX ) {
    if( FD_UNLIKELY( ftruncate( ctx->snap_fd, 0L ) ) ) {
      snapmk_file_error( ctx, "ftruncate", errno );
    } else {
      /* Consume delayed write errors before reusing this descriptor. */
      snapmk_fsync( ctx );
    }
  }
  snapmk_unlock( ctx );
  return present;
}

/* Map the pipeline error to the result reported in telemetry. */
static int
snapmk_fail_result( fd_backup_err_t err ) {
  if( err==FD_BACKUP_ERR_TOO_MANY_ACCOUNTS )     return FD_EVENT_SNAPSHOT_CREATED_RESULT_TOO_MANY_INCREMENTAL_ACCOUNTS;
  if( err==FD_BACKUP_ERR_CANCELLED )             return FD_EVENT_SNAPSHOT_CREATED_RESULT_CANCELLED;
  if( err==FD_BACKUP_ERR_NOT_ENOUGH_DISK_SPACE ) return FD_EVENT_SNAPSHOT_CREATED_RESULT_NOT_ENOUGH_DISK_SPACE;
  return FD_EVENT_SNAPSHOT_CREATED_RESULT_WRITE_FAILED;
}

/* snapshot_sync_transition requests accdb to advance the snapshot sync
   state machine. */

static void
snapshot_sync_transition( fd_snapmk_t * ctx,
                          ulong         state_from,
                          ulong         state_req,
                          ulong         state_to ) {
  while( FD_UNLIKELY( fd_accdb_snapshot_sync_state( ctx->accdb_snapshot_sync )!=state_from ) ) FD_YIELD();
  fd_accdb_snapshot_sync_advance( ctx->accdb_snapshot_sync, state_req );
  if( FD_UNLIKELY( ctx->accdb_sleep ) ) fd_sleep_ring( ctx->accdb_sleep, ctx->accdb_tile_id );
  while( FD_UNLIKELY( fd_accdb_snapshot_sync_state( ctx->accdb_snapshot_sync )!=state_to ) ) FD_YIELD();
}

static ulong
snapshot_sync_request( fd_snapmk_t * ctx,
                       ulong         state_from,
                       ulong         state_req ) {
  while( FD_UNLIKELY( fd_accdb_snapshot_sync_state( ctx->accdb_snapshot_sync )!=state_from ) ) FD_YIELD();
  fd_accdb_snapshot_sync_advance( ctx->accdb_snapshot_sync, state_req );
  if( FD_UNLIKELY( ctx->accdb_sleep ) ) fd_sleep_ring( ctx->accdb_sleep, ctx->accdb_tile_id );
  for(;;) {
    ulong state = fd_accdb_snapshot_sync_state( ctx->accdb_snapshot_sync );
    if( FD_LIKELY( state!=state_req ) ) return state;
    FD_YIELD();
  }
}

static inline void
zp_publish( fd_snapmk_t *       ctx,
            fd_stem_context_t * stem,
            ulong               out_idx,
            ulong               sig,
            ulong               chunk,
            ulong               sz,
            ulong               ctl,
            ulong               tsorig,
            ulong               tspub ) {
  FD_TEST( out_idx<ctx->zp_cnt );
  fd_stem_publish( stem, out_idx, sig, chunk, sz, ctl, tsorig, tspub );
  if( FD_UNLIKELY( !stem->cr_avail[ out_idx ] ) ) ctx->zp_ready &= ~fd_ulong_mask_bit( (int)out_idx );
}

static int
zp_drained( fd_snapmk_t const *       ctx,
            fd_stem_context_t const * stem ) {
  for( ulong i=0UL; i<ctx->zp_cnt; i++ ) {
    if( fd_seq_lt( fd_fseq_query( ctx->zp_cons_fseq[ i ] ), stem->seqs[ i ] ) ) return 0;
  }
  return 1;
}

/* zp_alloc allocates a message payload on snapmk_zp[ out_idx ]. */

static inline void *
zp_alloc( fd_snapmk_t * ctx,
          ulong         out_idx,
          ulong         sz,
          ulong *       chunk ) {
  FD_TEST( sz );
  FD_TEST( out_idx<ctx->zp_cnt );
  *chunk = ctx->zp_out[ out_idx ].chunk;
  void * laddr = fd_chunk_to_laddr( ctx->zp_out[ out_idx ].mem, *chunk );
  ctx->zp_out[ out_idx ].chunk =
      fd_dcache_compact_next( *chunk, sz, ctx->zp_out[ out_idx ].chunk0, ctx->zp_out[ out_idx ].wmark );
  return laddr;
}

static void
broadcast_prepare( fd_snapmk_t * ctx ) {
  ctx->zp_send_pending = fd_ulong_mask( 0, (int)ctx->zp_cnt-1 );
}

/* START carries the job description.  FLUSH and DONE require replies. */
static int
broadcast( fd_snapmk_t *       ctx,
           fd_stem_context_t * stem,
           ulong               orig,
           int *               charge_busy ) {
  ulong ctl = fd_frag_meta_ctl( orig, 0, orig==FD_BACKUP_ORIG_DONE, 0 );
  for( ulong pending=ctx->zp_send_pending; pending; pending=fd_ulong_pop_lsb( pending ) ) {
    ulong i = (ulong)fd_ulong_find_lsb( pending );
    if( !stem->cr_avail[ i ] ) continue;
    ulong bit = fd_ulong_mask_bit( (int)i );
    ulong chunk = 0UL;
    ulong sz    = 0UL;
    if( orig==FD_BACKUP_ORIG_START ) {
      sz = sizeof(fd_backup_start_msg_t);
      fd_backup_start_msg_t * frag = zp_alloc( ctx, i, sz, &chunk );
      memset( frag, 0, sz );
      frag->slot     = ctx->bank->f.slot;
      frag->slot_lo  = ctx->incremental ? ctx->base_slot+1UL : 0UL;
      frag->snap_idx = ctx->snap_idx;
      frag->root_gen = ctx->root_gen;
      ctx->zp_ready &= ~bit;
    } else {
      ctx->zp_ack_pending |= bit;
    }
    zp_publish( ctx, stem, i, 0UL, chunk, sz, ctl, 0UL, 0UL );
    ctx->zp_send_pending &= ~bit;
    *charge_busy = 1;
  }
  if( ctx->zp_send_pending || ctx->zp_ack_pending ) return 0;
  return orig==FD_BACKUP_ORIG_START || zp_drained( ctx, stem );
}

/* zp_rr_next picks a snapzp tile for a new job (ULONG_MAX if none are
   ready).  FIXME rewrite this O(1) with rotate+find_lsb. */

static ulong
zp_rr_next( fd_snapmk_t * ctx ) {
  ulong n = ctx->zp_cnt;
  for( ulong k=0UL; k<n; k++ ) {
    ulong idx = ctx->zp_rr_idx;
    ctx->zp_rr_idx = fd_ulong_if( ctx->zp_rr_idx+1UL>=n, 0UL, ctx->zp_rr_idx+1UL );
    if( ctx->zp_ready & (1UL<<idx) ) return idx;
  }
  return ULONG_MAX;
}

/* rd_ack sends read acknowledgements to snaprd. */

static void
rd_ack( fd_snapmk_t *             ctx,
        fd_stem_context_t const * stem ) {
  ulong zp_cnt = ctx->zp_cnt;
  ulong rd_seq = ctx->rd_seq;
  for( ulong i=0UL; i<zp_cnt; i++ ) {
    /* Must be the live fseq, not stem's cached cons_seq.  Publishes are
       gated on the live consumer position (zp_sync_cr_avail), so pub can
       outrun stem's cached cons_seq by more than the link depth.  Indexing
       rd_shadow with a stale cons would then read a slot that a newer
       publish has already wrapped onto, yielding a floor that is too new
       and releasing snaprd buffers that snapzp is still reading. */
    ulong cons = fd_fseq_query( ctx->zp_cons_fseq[ i ] );
    ulong pub  = stem->seqs[ i ];
    if( FD_UNLIKELY( !fd_seq_lt( cons, pub ) ) ) continue;
    /* snapzp ack for 'cons' means that this snapzp has fully consumed
       up to snaprd seq 'floor'. */
    ulong floor = ctx->rd_shadow[ i ][ cons & (FD_SNAPMK_ZP_DEPTH-1) ];
    rd_seq = fd_seq_lt( floor, rd_seq ) ? floor : rd_seq;
  }
  if( rd_seq != ctx->rd_seq_cache ) {
    ctx->rd_seq_cache = rd_seq;
    atomic_store_explicit( ctx->rd_fseq, rd_seq, memory_order_release );
    /* early credit return: ring snaprd if it parked on our credits */
    if( FD_UNLIKELY( stem->sleep ) ) {
      __atomic_thread_fence( __ATOMIC_SEQ_CST );
      if( FD_UNLIKELY( FD_VOLATILE_CONST( stem->sleep->credit_bits[ ctx->rd_tile_id>>6 ] ) & (1UL<<(ctx->rd_tile_id&63UL)) ) ) fd_sleep_ring( stem->sleep, ctx->rd_tile_id );
    }
  }
}

/* recv_credit is called whenever consumer flow control credits are
   refreshed. */

static void
recv_credit( fd_snapmk_t * ctx,
             ulong         out_idx,
             ulong         out_seq,
             ulong         cons_seq ) {
  if( out_idx < ctx->zp_cnt ) {
    long in_flight = fd_long_max( fd_seq_diff( out_seq, cons_seq ), 0L );
    long cr_avail  = FD_SNAPMK_ZP_DEPTH - in_flight;
    ctx->zp_ready |= fd_ulong_if( cr_avail>0L, 1UL<<out_idx, 0UL );
  }
}

/* zp_sync_cr_avail syncs zp_ready and stem credit accounting. */

static void
zp_sync_cr_avail( fd_snapmk_t *             ctx,
                  fd_stem_context_t const * stem ) {
  ulong zp_cnt = ctx->zp_cnt;
  for( ulong i=0UL; i<zp_cnt; i++ ) {
    if( FD_LIKELY( stem->cr_avail[ i ] ) ) continue; /* stem already agrees */
    if( FD_LIKELY( !fd_ulong_extract_bit( ctx->zp_ready, (int)i ) ) ) continue;
    ulong cons      = fd_fseq_query( ctx->zp_cons_fseq[ i ] );
    long  in_flight = fd_long_max( fd_seq_diff( stem->seqs[ i ], cons ), 0L );
    ulong cr_avail  = (ulong)fd_long_max( (long)FD_SNAPMK_ZP_DEPTH-in_flight, 0L );
    stem->cr_avail[ i ] = cr_avail;
    if( FD_UNLIKELY( !cr_avail ) ) ctx->zp_ready &= ~fd_ulong_mask_bit( (int)i );
  }
}

/* clean_overruns recovers from torn cache reads by downstream snapzp tiles.
   Marks the affected accounts as 'not visited' so they are retried later. */

static void
clean_overruns( fd_snapmk_t * ctx ) {
  fd_backup_overrun_t * q = ctx->overrun;
  for(;;) {
    uint pos = q->tail;
    fd_backup_overrun_slot_t * slot = &q->slot[ pos & (FD_BACKUP_OVERRUN_DEPTH-1U) ];
    if( FD_LIKELY( __atomic_load_n( &slot->seq, __ATOMIC_ACQUIRE )!=pos ) ) break;

    uint acc_idx = slot->acc_idx;
    __atomic_store_n( &slot->seq, pos+FD_BACKUP_OVERRUN_DEPTH-1U, __ATOMIC_RELEASE );
    q->tail = pos+1U;

    fd_backup_visited_remove( ctx->visited_set, (ulong)acc_idx );
  }
}

/* check_credit runs every run loop iteration.  It specifies custom flow
   control behavior. */

static void
check_credit( fd_snapmk_t *       ctx,
              fd_stem_context_t * stem,
              int *               charge_busy,
              int *               is_backpressured ) {
  (void)charge_busy;

  if( ctx->state!=SNAPMK_STATE_ACCDB_DISK ) clean_overruns( ctx );

  /* Keep polling replies while a data link is full.  The producers
     check credits on each work link before publishing. */
  if( FD_UNLIKELY( ctx->error && ctx->snap_idx!=UINT_MAX ) ) {
    if( ctx->reset_sent ) rd_ack( ctx, stem );
    *is_backpressured = 0;
    return;
  }
  switch( ctx->state ) {
  case SNAPMK_STATE_ACCDB_DISK:
    rd_ack( ctx, stem );
    __attribute__((fallthrough));
  case SNAPMK_STATE_START:
  case SNAPMK_STATE_ACCDB_CACHE:
  case SNAPMK_STATE_ACCDB_DELTA:
  case SNAPMK_STATE_ACCDB_CACHE_FLUSH:
  case SNAPMK_STATE_ACCDB_DISK_FLUSH:
  case SNAPMK_STATE_ACCDB_DELTA_FLUSH:
    zp_sync_cr_avail( ctx, stem );
    *is_backpressured = 0;
    break;
  default:
    break;
  }
}

/* snapmk_tar_headers writes out the first few fixed parts of a snapshot
   file. */

static void
snapmk_tar_headers( fd_snapmk_t * ctx ) {
  ulong slot = ctx->bank->f.slot;

  ctx->raw_buf.pos = ctx->raw_buf.size = 0UL;
  uchar * p = ctx->raw;
  fd_tar_meta_t meta;

  fd_backup_tar_file_hdr( &meta, 5UL );
  fd_cstr_ncpy( meta.name, "version", sizeof(meta.name) );
  fd_tar_meta_set_chksum( &meta );
  memcpy( p, &meta, sizeof(fd_tar_meta_t) );
  p += sizeof(fd_tar_meta_t);

  memcpy( p,   "1.2.0",       5UL );
  memset( p+5, 0,       512UL-5UL );
  p += 512UL;

  fd_backup_tar_dir_hdr( &meta );
  fd_cstr_ncpy( meta.name, "snapshots/", sizeof(meta.name) );
  fd_tar_meta_set_chksum( &meta );
  memcpy( p, &meta, sizeof(fd_tar_meta_t) );
  p += sizeof(fd_tar_meta_t);

  fd_backup_tar_dir_hdr( &meta );
  fd_cstr_printf_check( meta.name, sizeof(meta.name), NULL, "snapshots/%lu/", slot );
  fd_tar_meta_set_chksum( &meta );
  memcpy( p, &meta, sizeof(fd_tar_meta_t) );
  p += sizeof(fd_tar_meta_t);

  ctx->manifest_sz = ctx->manifest_writer->serialized_sz;
  fd_backup_tar_file_hdr( &meta, ctx->manifest_sz );
  fd_cstr_printf_check( meta.name, sizeof(meta.name), NULL, "snapshots/%lu/%lu", slot, slot );
  fd_tar_meta_set_chksum( &meta );
  memcpy( p, &meta, sizeof(fd_tar_meta_t) );
  p += sizeof(fd_tar_meta_t);
  ctx->raw_buf.size = (ulong)( p - ctx->raw );
  ctx->manifest_pad = fd_ulong_align_up( ctx->manifest_sz, 512UL ) - ctx->manifest_sz;

  zip_flush( ctx, ZSTD_e_end );

  /* Pledge the manifest frame size up front so streaming chunks stay
     in one frame with a known content size. */
  ulong zst_err = ZSTD_CCtx_setPledgedSrcSize( ctx->zst, ctx->manifest_sz + ctx->manifest_pad );
  if( FD_UNLIKELY( ZSTD_isError( zst_err ) ) ) {
    FD_LOG_ERR(( "ZSTD_CCtx_setPledgedSrcSize failed: %s", ZSTD_getErrorName( zst_err ) ));
  }
}

/* snapmk_manifest_chunk writes out a chunk of snapshot manifest data.
   Returns 1 if there is more work to do, 0 if the snapshot manifest was
   fully written. */

static int
snapmk_manifest_chunk( fd_snapmk_t * ctx ) {
  if( FD_UNLIKELY( ctx->raw_buf.size + FD_SSMANIFEST_BUF_MIN > RAW_BUF_SZ ) ) {
    zip_flush( ctx, ZSTD_e_continue );
    return 1;
  }
  ulong buf_rem = RAW_BUF_SZ - ctx->raw_buf.size;
  ulong chunk_sz = fd_snap_manifest_serialize(
      ctx->manifest_writer,
      ctx->raw + ctx->raw_buf.size,
      buf_rem );
  ctx->raw_buf.size += chunk_sz;
  if( FD_LIKELY( chunk_sz ) ) return 1;

  /* Done compressing manifest */
  if( FD_UNLIKELY( ctx->raw_buf.size + ctx->manifest_pad > RAW_BUF_SZ ) ) {
    zip_flush( ctx, ZSTD_e_continue );
  }
  if( ctx->manifest_pad ) {
    fd_memset( ctx->raw + ctx->raw_buf.size, 0, ctx->manifest_pad );
    ctx->raw_buf.size += ctx->manifest_pad;
  }
  zip_flush( ctx, ZSTD_e_end );
  return 0;
}

/* snapmk_accdb_cache schedules accdb cache work.  Returns 1 if there is
   more work to do, 0 otherwise. */

static int
snapmk_accdb_cache( fd_snapmk_t *       ctx,
                    fd_stem_context_t * stem ) {
  ulong out_idx = zp_rr_next( ctx );
  fd_backup_cache_msg_t * frag = ctx->scan_batch;
  frag = fd_backup_cache_scan( ctx->acc_cache, frag );
  if( FD_UNLIKELY( !frag ) ) return 0;

  /* remove duplicates
     first pass (fast), ILP-friendly/vectorizable check */
  for( ulong i=0UL; i<FD_BACKUP_CACHE_PARA; i++ ) {
    uint acc_idx = frag->acc_idx[ i ];
    if( acc_idx==UINT_MAX ) continue;
    if( FD_UNLIKELY( fd_backup_visited_test( ctx->visited_set, (ulong)acc_idx ) ) ) {
      frag->acc_idx[ i ] = UINT_MAX;
    }
  }

  /* second pass: intra-batch conflict detect */
  for( ulong i=0UL; i<FD_BACKUP_CACHE_PARA; i++ ) {
    uint acc_idx = frag->acc_idx[ i ];
    if( acc_idx==UINT_MAX ) continue;
    if( FD_UNLIKELY( fd_backup_visited_test( ctx->visited_set, (ulong)acc_idx ) ) ) {
      frag->acc_idx[ i ] = UINT_MAX;
      memset( frag->pubkey[ i ].uc, 0, sizeof(fd_pubkey_t) );
      continue;
    }
    fd_backup_visited_insert( ctx->visited_set, (ulong)acc_idx );
  }

  /* publish a batch of cached accounts */
  ulong chunk;
  void * payload = zp_alloc( ctx, (ulong)out_idx, sizeof(fd_backup_cache_msg_t), &chunk );
  fd_memcpy( payload, frag, sizeof(fd_backup_cache_msg_t) );
  ulong ctl = fd_frag_meta_ctl( FD_BACKUP_ORIG_ACC_CACHE, 0, 0, 0 );
  zp_publish( ctx, stem, (ulong)out_idx, 0UL, chunk, sizeof(fd_backup_cache_msg_t), ctl, 0UL, 0UL );

  return 1;
}

/* snapmk_accdb_delta drains a batch of incremental snapshot accounts
   and passes them to snapzp for a compression job. */

static int
snapmk_accdb_delta( fd_snapmk_t *       ctx,
                    fd_stem_context_t * stem ) {
  ulong out_idx = zp_rr_next( ctx );

  fd_backup_delta_msg_t batch = {0};
  while( batch.cnt<FD_BACKUP_CACHE_PARA && ctx->delta.ele_cnt<ctx->delta.ele_total ) {
    fd_accdb_delta_t const * cur = &ctx->delta.pool[ ctx->delta.ele_cnt++ ];
    fd_memcpy( &batch.pubkey[ batch.cnt ], cur->pubkey, sizeof(fd_pubkey_t) );
    batch.cnt++;
  }
  if( FD_UNLIKELY( !batch.cnt ) ) return 0;

  ulong chunk;
  void * payload = zp_alloc( ctx, out_idx, sizeof(fd_backup_delta_msg_t), &chunk );
  fd_memcpy( payload, &batch, sizeof(fd_backup_delta_msg_t) );
  ulong ctl = fd_frag_meta_ctl( FD_BACKUP_ORIG_ACC_DELTA, 0, 0, 0 );
  zp_publish( ctx, stem, out_idx, 0UL, chunk, sizeof(fd_backup_delta_msg_t), ctl, 0UL, 0UL );

  return 1;
}

/* snapmk_replay_sleep sleeps until the replay tile publishes a new
   snapshot command or IDLE_SLEEP nanoseconds pass. */

static void
snapmk_replay_sleep( fd_snapmk_t * ctx ) {
  struct timespec const ts = { .tv_sec = (IDLE_SLEEP)/(long)1e9, .tv_nsec = (IDLE_SLEEP)%(long)1e9 };
  long res = syscall( SYS_futex, (uint *)ctx->replay_in_seq_prod, FUTEX_WAIT, (uint)ctx->replay_in_seq_cons, &ts );
  if( res==0 || (res==-1 && errno==EAGAIN) ) {
    /* stop sleeping */
    ctx->state     = SNAPMK_STATE_IDLE;
    ctx->idle_iter = 0UL;
  } else if( res==-1 && errno!=ETIMEDOUT ) {
    FD_LOG_ERR(( "FUTEX_WAIT failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
}

/* snapmk_msg_alloc allocates space for a snapmk_out payload. */

static fd_snapmk_msg_t *
snapmk_msg_alloc( fd_snapmk_t * ctx ) {
  return fd_chunk_to_laddr( ctx->out.mem, ctx->out.chunk );
}

/* wake all reliable consumers by unconditionally waking them (snapsv
   tiles).  This is inefficient (does a FUTEX_WAKE syscall), but
   acceptable given the very low frag production rate.  */

static void
snapmk_out_wake( fd_snapmk_t *       ctx,
                 fd_stem_context_t * stem ) {
  fd_mcache_seq_update( ctx->out.seq_prod, stem->seqs[ ctx->out.out_idx ] );
  if( FD_UNLIKELY( -1==syscall( SYS_futex, (uint *)ctx->out.seq_prod, FUTEX_WAKE, INT_MAX, NULL, NULL, 0 ) ) ) {
    FD_LOG_ERR(( "FUTEX_WAKE failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
}

/* snapmk_msg_publish publishes a msg and frag on snapmk_out. */

static void
snapmk_msg_publish( fd_snapmk_t *       ctx,
                    fd_stem_context_t * stem,
                    ulong               msg_type ) {
  ulong sz;
  switch( msg_type ) { /* known at compile time */
  case FD_SNAPMK_MSG_CREATED: sz = sizeof(fd_snapmk_msg_created_t); break;
  case FD_SNAPMK_MSG_DELETED: sz = sizeof(fd_snapmk_msg_deleted_t); break;
  case FD_SNAPMK_MSG_STARTED: sz = sizeof(fd_snapmk_msg_started_t); break;
  case FD_SNAPMK_MSG_FAILED:  sz = sizeof(fd_snapmk_msg_failed_t);  break;
  case FD_SNAPMK_MSG_FOUND:   sz = sizeof(fd_snapmk_msg_found_t);   break;
  case FD_SNAPMK_MSG_CTRL_READ:
  case FD_SNAPMK_MSG_CTRL_ERROR:
  case FD_SNAPMK_MSG_CTRL_FAIL: sz = 0UL; break;
  case FD_SNAPMK_MSG_RELEASED: sz = sizeof(fd_snapmk_msg_released_t); break;
  default:
    FD_LOG_CRIT(( "invalid msg_type %lu", msg_type ));
  }
  ulong chunk = ctx->out.chunk;
  ulong tspub = fd_frag_meta_ts_comp( fd_tickcount() );
  fd_stem_publish( stem, ctx->out.out_idx, msg_type, chunk, sz, 0UL, 0UL, tspub );
  ctx->out.chunk = fd_dcache_compact_next( chunk, sz, ctx->out.chunk0, ctx->out.wmark );
  snapmk_out_wake( ctx, stem );
}

/* Count the bytes on disk even if a partial file could not be emptied.
   Announce only completed snapshots. */
static void
snapmk_report_file( fd_snapmk_t *       ctx,
                    fd_stem_context_t * stem,
                    ulong               snap_idx ) {
  fd_backup_inode_t * inode = &ctx->pool[ snap_idx ];
  struct stat st;
  if( FD_UNLIKELY( 0!=syscall( SYS_fstat, FD_SNAP_FD( snap_idx ), &st ) ) ) return;
  ctx->pool_sz[ snap_idx ] = (ulong)st.st_size;
  if( FD_UNLIKELY( !inode->name[0] || inode->full_slot==ULONG_MAX ) ) return;
  fd_snapmk_msg_found_t * msg = &snapmk_msg_alloc( ctx )->found;
  *msg = (fd_snapmk_msg_found_t) {
    .slot         = inode->incr_slot!=ULONG_MAX ? inode->incr_slot : inode->full_slot,
    .base_slot    = inode->incr_slot!=ULONG_MAX ? inode->full_slot : ULONG_MAX,
    .pool_idx     = (uint)snap_idx,
    .sz           = (ulong)st.st_size,
    .fs_timestamp = ((long)st.st_mtim.tv_sec*(long)1e9) + (long)st.st_mtim.tv_nsec
  };
  fd_cstr_ncpy( msg->name, inode->name, sizeof(msg->name) );
  snapmk_msg_publish( ctx, stem, FD_SNAPMK_MSG_FOUND );
}

static void
snapmk_report_deleted( fd_snapmk_t *       ctx,
                       fd_stem_context_t * stem,
                       uint                idx ) {
  fd_backup_inode_t const * inode = &ctx->pool[ idx ];
  fd_snapmk_msg_deleted_t * msg = &snapmk_msg_alloc( ctx )->deleted;
  *msg = (fd_snapmk_msg_deleted_t) {
    .slot      = inode->incr_slot!=ULONG_MAX ? inode->incr_slot : inode->full_slot,
    .base_slot = inode->incr_slot!=ULONG_MAX ? inode->full_slot : ULONG_MAX,
    .pool_idx  = idx
  };
  fd_cstr_ncpy( msg->name, inode->name, sizeof(msg->name) );
  snapmk_msg_publish( ctx, stem, FD_SNAPMK_MSG_DELETED );
}

/* snapmk_incr_cnt counts the incremental snapshot files based on the
   full snapshot file at pool slot idx (0 if it holds no full snapshot).
   snapmk_report_incrs reports them as found. */

static ulong
snapmk_incr_cnt( fd_snapmk_t const * ctx,
                 uint                idx ) {
  fd_backup_inode_t const * full = &ctx->pool[ idx ];
  if( !full->name[0] || full->full_slot==ULONG_MAX || full->incr_slot!=ULONG_MAX ) return 0UL;
  ulong cnt = 0UL;
  for( uint i=ctx->snap_full_max; i<ctx->snap_max; i++ ) {
    fd_backup_inode_t const * inode = &ctx->pool[ i ];
    cnt += inode->name[0] && inode->incr_slot!=ULONG_MAX && inode->full_slot==full->full_slot;
  }
  return cnt;
}

static void
snapmk_report_incrs( fd_snapmk_t *       ctx,
                     fd_stem_context_t * stem,
                     uint                idx ) {
  if( !snapmk_incr_cnt( ctx, idx ) ) return;
  for( uint i=ctx->snap_full_max; i<ctx->snap_max; i++ ) {
    fd_backup_inode_t const * inode = &ctx->pool[ i ];
    if( inode->name[0] && inode->incr_slot!=ULONG_MAX && inode->full_slot==ctx->pool[ idx ].full_slot ) {
      snapmk_report_file( ctx, stem, i );
    }
  }
}

/* Check the pool at job start and the full snapshots again before
   finishing an incremental.  Publish at most one DELETED per pass. */
static int
snap_pool_refresh( fd_snapmk_t *       ctx,
                   fd_stem_context_t * stem,
                   uint                end ) {
  while( ctx->pool_idx<end ) {
    uint idx = ctx->pool_idx++;
    fd_backup_inode_t * inode = &ctx->pool[ idx ];
    if( !inode->name[0] ) continue;
    int err = snapmk_check_file( ctx, idx, FD_SNAP_FD( idx ) );
    if( FD_LIKELY( !err ) ) continue;
    if( FD_UNLIKELY( err!=ENOENT && err!=ESTALE && err!=SNAPMK_FILE_REPLACED ) ) {
      FD_LOG_WARNING(( "cannot check snapshot file %s/%s (%i-%s)", ctx->snap_dir, inode->name, err, fd_io_strerror( err ) ));
      ctx->error = fd_snap_pool_error( err );
      break;
    }
    int completed = inode->full_slot!=ULONG_MAX;
    if( completed ) snapmk_report_deleted( ctx, stem, idx );
    snapmk_retire( ctx, idx, err );
    if( completed ) {
      return 0;
    }
  }
  ctx->pool_idx = 0U;
  if( ctx->incremental && !ctx->error ) {
    for( uint i=0U; i<ctx->snap_full_max; i++ ) {
      if( ctx->pool[ i ].name[0] && ctx->pool[ i ].full_slot==ctx->base_slot ) {
        return 1;
      }
    }
    ctx->error = FD_BACKUP_ERR_MISSING_BASE;
  }
  return 1;
}

static int
snapshot_zstd_strategy( ZSTD_strategy strategy ) {
  switch( strategy ) {
  case ZSTD_fast:     return FD_EVENT_SNAPSHOT_CREATED_ZSTD_STRATEGY_FAST;
  case ZSTD_dfast:    return FD_EVENT_SNAPSHOT_CREATED_ZSTD_STRATEGY_DFAST;
  case ZSTD_greedy:   return FD_EVENT_SNAPSHOT_CREATED_ZSTD_STRATEGY_GREEDY;
  case ZSTD_lazy:     return FD_EVENT_SNAPSHOT_CREATED_ZSTD_STRATEGY_LAZY;
  case ZSTD_lazy2:    return FD_EVENT_SNAPSHOT_CREATED_ZSTD_STRATEGY_LAZY2;
  case ZSTD_btlazy2:  return FD_EVENT_SNAPSHOT_CREATED_ZSTD_STRATEGY_BTLAZY2;
  case ZSTD_btopt:    return FD_EVENT_SNAPSHOT_CREATED_ZSTD_STRATEGY_BTOPT;
  case ZSTD_btultra:  return FD_EVENT_SNAPSHOT_CREATED_ZSTD_STRATEGY_BTULTRA;
  case ZSTD_btultra2: return FD_EVENT_SNAPSHOT_CREATED_ZSTD_STRATEGY_BTULTRA2;
  default: FD_LOG_CRIT(( "unexpected Zstandard strategy %i", (int)strategy ));
  }
}

static void
snapshot_event_init( fd_snapmk_t const *          ctx,
                     int                          result,
                     fd_event_snapshot_created_t * ev ) {
  *ev = (fd_event_snapshot_created_t) {
    .result            = result,
    .slot              = ctx->snap.slot,
    .base_slot         = ctx->incremental ? ctx->base_slot : 0UL,
    .epoch             = ctx->snap.epoch,
    .block_height      = ctx->snap.block_height,
    .capitalization    = ctx->snap.capitalization,
    .transaction_count = ctx->snap.transaction_count,
    .start_time          = (ulong)ctx->start_time,
    .accounts_start_time = (ulong)ctx->accounts_start_time,
    .end_time            = (ulong)ctx->end_time
  };
  if( FD_LIKELY( result==FD_EVENT_SNAPSHOT_CREATED_RESULT_SUCCESS ) ) {
    ev->filename_len = fd_cstr_nlen( ctx->final_name, sizeof(ctx->final_name) );
    fd_memcpy( ev->filename, ctx->final_name, ev->filename_len );
  }
  fd_memcpy( ev->hash,                 ctx->snap_hash,             sizeof(ev->hash)                 );
  fd_memcpy( ev->bank_hash,            ctx->snap.bank_hash.uc, sizeof(ev->bank_hash)            );
  fd_memcpy( ev->block_id,             ctx->snap.block_id.uc,  sizeof(ev->block_id)             );
  fd_memcpy( ev->bank_accounts_lthash, ctx->snap.lthash,       sizeof(ev->bank_accounts_lthash) );
  ev->bank_accounts_lthash_len = sizeof(ev->bank_accounts_lthash);
  ZSTD_compressionParameters zstd_params = ZSTD_getCParams( FD_BACKUP_ZSTD_LEVEL, ZSTD_CONTENTSIZE_UNKNOWN, 0UL );
  ev->zstd_window_size = 1UL << zstd_params.windowLog;
  ev->zstd_strategy    = snapshot_zstd_strategy( zstd_params.strategy );
}

/* snapmk_bank_release hands the snapshot bank back to replay
   (FD_SNAPMK_MSG_RELEASED), which drops its reference and resumes
   rooting.  The bank must not be used afterwards. */

static void
snapmk_bank_release( fd_snapmk_t *       ctx,
                     fd_stem_context_t * stem ) {
  FD_TEST( ctx->bank );
  snapmk_msg_alloc( ctx )->released = (fd_snapmk_msg_released_t) {
    .slot = ctx->snap.slot
  };
  snapmk_msg_publish( ctx, stem, FD_SNAPMK_MSG_RELEASED );
  ctx->bank = NULL;
}

/* snapmk_status_cache_done moves on to the accounts once the status
   cache is written.  Accounts are read by snapshot generation, which
   accdb keeps while rooting moves on (fd_accdb.c "Snapshot keep"), so
   replay gets its bank back here. */

static void
snapmk_status_cache_done( fd_snapmk_t *       ctx,
                          fd_stem_context_t * stem ) {
  zip_align( ctx );
  ctx->accounts_start_time = fd_log_wallclock();
  snapmk_bank_release( ctx, stem );
  ctx->state = ctx->incremental ? SNAPMK_STATE_ACCDB_DELTA : SNAPMK_STATE_ACCDB_CACHE;
}

/* after_credit runs every run loop iteration, provided that all out
   links have at least STEM_BURST credit available, or check_credit
   passed. */

static void
after_credit( fd_snapmk_t *       ctx,
              fd_stem_context_t * stem,
              int *               poll_in,
              int *               charge_busy ) {
  if( FD_UNLIKELY( ctx->error && ctx->state!=SNAPMK_STATE_FAIL ) ) {
    if( !stem->cr_avail[ ctx->out.out_idx ] ) return;
    snapmk_msg_publish( ctx, stem, FD_SNAPMK_MSG_CTRL_ERROR );
    ctx->state = SNAPMK_STATE_FAIL;
    *charge_busy = 1;
    return;
  }

  switch( ctx->state ) {
  case SNAPMK_STATE_IDLE:
    if( FD_UNLIKELY( ++ctx->idle_iter >= IDLE_THRES ) ) {
      ctx->state     = SNAPMK_STATE_SLEEP;
      ctx->idle_iter = 0UL;
    }
    *charge_busy = 0;
    break;
  case SNAPMK_STATE_SLEEP: {
    snapmk_replay_sleep( ctx );
    *charge_busy = 0;
    break;
  }
  case SNAPMK_STATE_START:
    if( broadcast( ctx, stem, FD_BACKUP_ORIG_START, charge_busy ) ) ctx->state = SNAPMK_STATE_TAR_HEADERS;
    break;
  case SNAPMK_STATE_TAR_HEADERS:
    *charge_busy = 1;
    snapmk_tar_headers( ctx );
    ctx->state = SNAPMK_STATE_MANIFEST;
    break;
  case SNAPMK_STATE_MANIFEST:
    *charge_busy = 1;
    if( FD_UNLIKELY( !snapmk_manifest_chunk( ctx ) ) ) {
      /* The status cache goes before the accounts (any TAR order
         loads), so the bank and the txncache root are released early */
      snapmk_status_cache_prepare( ctx );
      ctx->state = SNAPMK_STATE_STATUS_CACHE;
    }
    break;
  case SNAPMK_STATE_ACCDB_CACHE:
  case SNAPMK_STATE_ACCDB_DELTA: {
    if( !ctx->zp_ready ) break;
    *charge_busy = 1;
    int more = ctx->incremental ? snapmk_accdb_delta( ctx, stem ) : snapmk_accdb_cache( ctx, stem );
    if( FD_UNLIKELY( !more ) ) {
      broadcast_prepare( ctx );
      ctx->state = ctx->incremental ? SNAPMK_STATE_ACCDB_DELTA_FLUSH : SNAPMK_STATE_ACCDB_CACHE_FLUSH;
    }
    break;
  }
  case SNAPMK_STATE_ACCDB_CACHE_FLUSH:
    if( broadcast( ctx, stem, FD_BACKUP_ORIG_FLUSH, charge_busy ) ) ctx->state = SNAPMK_STATE_ACCDB_CACHE_FINISH;
    break;
  case SNAPMK_STATE_ACCDB_CACHE_FINISH:
    /* done snapshotting accdb cache; have accdb capture the partitions
       to read, then instruct snaprd tile to read them */
    *charge_busy = 1;
    switch( ctx->capture_step ) {
    case 0U:
      clean_overruns( ctx );
      fd_accdb_shmem_writer_barrier_capture( ctx->accdb_shmem, ctx->capture_barrier );
      ctx->capture_step = 1U;
      break;
    case 1U:
      /* Lines evicted during the cache pass may still be on their way
         to disk (not yet reserved): wait, or the capture misses them */
      if( fd_accdb_shmem_writer_barrier_poll( ctx->accdb_shmem, ctx->capture_barrier ) ) break;
      fd_accdb_snapshot_sync_advance( ctx->accdb_snapshot_sync, FD_ACCDB_SNAPSHOT_SYNC_CAPTURE );
      if( FD_UNLIKELY( ctx->accdb_sleep ) ) fd_sleep_ring( ctx->accdb_sleep, ctx->accdb_tile_id );
      ctx->capture_step = 2U;
      break;
    default:
      if( fd_accdb_snapshot_sync_state( ctx->accdb_snapshot_sync )!=FD_ACCDB_SNAPSHOT_SYNC_RUNNING ) break;
      ctx->capture_step = 0U;
      ctx->state = SNAPMK_STATE_ACCDB_DISK;
      snapmk_msg_publish( ctx, stem, FD_SNAPMK_MSG_CTRL_READ );
      break;
    }
    break;
  case SNAPMK_STATE_ACCDB_DISK:
    /* driven by returnable_frag */
    break;
  case SNAPMK_STATE_ACCDB_DISK_FLUSH:
  case SNAPMK_STATE_ACCDB_DELTA_FLUSH:
    if( broadcast( ctx, stem, FD_BACKUP_ORIG_FLUSH, charge_busy ) ) {
      if( !ctx->incremental ) rd_ack( ctx, stem );
      ctx->state = ctx->incremental ? SNAPMK_STATE_ACCDB_DELTA_FINISH : SNAPMK_STATE_ACCDB_DISK_FINISH;
    }
    break;
  case SNAPMK_STATE_ACCDB_DISK_FINISH:
  case SNAPMK_STATE_ACCDB_DELTA_FINISH: {
    /* accounts done, snapzp workers idle; now the EOF marker */
    if( FD_UNLIKELY( !snapmk_seek( ctx, FD_IO_SEEK_TYPE_END, &ctx->pool_sz[ ctx->snap_idx ] ) ) ) break;
    ctx->state = SNAPMK_STATE_EOF_MARKER;
    break;
  }
  case SNAPMK_STATE_STATUS_CACHE:
    /* process status cache piece wise */
    *charge_busy = 1;
    if( FD_UNLIKELY( !snapmk_status_cache( ctx ) ) ) snapmk_status_cache_done( ctx, stem );
    break;
  case SNAPMK_STATE_EOF_MARKER:
    /* all data written to snapshot, file not yet structurally clean;
       now write end-of-snapshot marker */
    *charge_busy = 1;
    if( ctx->incremental && ( !snap_pool_refresh( ctx, stem, ctx->snap_full_max ) || ctx->error ) ) break;
    snapmk_eof_marker( ctx );
    if( FD_UNLIKELY( ctx->error ) ) break;
    snapmk_done_rename( ctx );
    broadcast_prepare( ctx );
    break;
  case SNAPMK_STATE_DONE: {
    /* snapshot file complete; now broadcast "done" signal to all worker
       tiles, and notify accdb/replay to resume */
    if( broadcast( ctx, stem, FD_BACKUP_ORIG_DONE, charge_busy ) ) {
      snapshot_sync_transition( ctx, FD_ACCDB_SNAPSHOT_SYNC_RUNNING, FD_ACCDB_SNAPSHOT_SYNC_DONE, FD_ACCDB_SNAPSHOT_SYNC_IDLE );
      fd_snapmk_msg_created_t * msg = &snapmk_msg_alloc( ctx )->created;
      *msg = (fd_snapmk_msg_created_t) {
        .slot      = ctx->snap.slot,
        .base_slot = ctx->incremental ? ctx->base_slot : ULONG_MAX,
        .sz        = ctx->final_sz,
        .pool_idx  = ctx->snap_idx
      };
      fd_cstr_ncpy( msg->name, ctx->final_name, sizeof(msg->name) );

      fd_backup_done_msg_t const * totals = &ctx->zp_totals;
      FD_TEST( totals->account_cnt==totals->tombstone_cnt+totals->cached_account_cnt+totals->disk_account_cnt );
      fd_event_snapshot_created_t ev[1];
      snapshot_event_init( ctx, FD_EVENT_SNAPSHOT_CREATED_RESULT_SUCCESS, ev );
      ev->account_count         = totals->account_cnt;
      ev->tombstone_count       = totals->tombstone_cnt;
      ev->cached_accounts_count = totals->cached_account_cnt;
      ev->disk_accounts_count   = totals->disk_account_cnt;
      ev->manifest_size         = ctx->manifest_sz;
      ev->accounts_size         = totals->account_sz;
      ev->status_cache_size     = ctx->status_cache_sz;
      ev->compressed_size       = ctx->final_sz;
      ev->uncompressed_size     = ctx->uncompressed_sz + totals->uncompressed_sz;
      ev->zstd_data_frame_count = ctx->zstd_data_frame_cnt + totals->zstd_data_frame_cnt;
      ev->zstd_padding_size     = ctx->zstd_padding_sz + totals->zstd_padding_sz;
      ulong compress_ticks   = ctx->metrics.compress_ticks - ctx->snapshot_compress_ticks0;
      ulong io_blocked_ticks = ctx->metrics.io_blocked_ticks - ctx->snapshot_io_blocked_ticks0;
      ev->duration_compress_nanos   = fd_metrics_convert_ticks_to_nanoseconds( compress_ticks + totals->compress_ticks );
      ev->duration_sort_nanos       = fd_metrics_convert_ticks_to_nanoseconds( totals->sort_ticks );
      ev->duration_io_blocked_nanos = fd_metrics_convert_ticks_to_nanoseconds( io_blocked_ticks + totals->io_blocked_ticks );

      snapmk_msg_publish( ctx, stem, FD_SNAPMK_MSG_CREATED );
      fd_event_report_snapshot_created( ev );

      ctx->state = SNAPMK_STATE_SLEEP;
      ctx->snap_idx = UINT_MAX;
    }
    break;
  }
  case SNAPMK_STATE_FAIL: {
    if( ctx->snap_idx!=UINT_MAX ) {
      if( !ctx->reset_sent ) {
        /* FAIL must not overtake work on a different link. */
        if( !zp_drained( ctx, stem ) || !stem->cr_avail[ ctx->out.out_idx ] ) break;
        snapmk_msg_publish( ctx, stem, FD_SNAPMK_MSG_CTRL_FAIL );
        ctx->reset_sent       = 1;
        ctx->rd_reset_pending = 1;
        ctx->zp_ack_pending   = fd_ulong_mask( 0, (int)ctx->zp_cnt-1 );
        *charge_busy = 1;
        break;
      }
      /* A full snapshot file kept intact (recycling it failed) was
         reported DELETED, which also drops its incrementals from gossip:
         report it and them again. */
      ulong dep_cnt = snapmk_incr_cnt( ctx, ctx->snap_idx );
      if( ctx->rd_reset_pending || ctx->zp_ack_pending || stem->cr_avail[ ctx->out.out_idx ]<SNAPMK_STEM_BURST+dep_cnt ) break;
      if( snapmk_discard( ctx ) ) {
        snapmk_report_file( ctx, stem, ctx->snap_idx );
        snapmk_report_incrs( ctx, stem, ctx->snap_idx );
      }
      snapshot_sync_transition( ctx, FD_ACCDB_SNAPSHOT_SYNC_RUNNING, FD_ACCDB_SNAPSHOT_SYNC_DONE, FD_ACCDB_SNAPSHOT_SYNC_IDLE );
    }
    fd_backup_err_t err = ctx->error;
    if( err!=FD_BACKUP_ERR_TOO_MANY_ACCOUNTS ) {
      char const * reason = "write failed";
      if( err==FD_BACKUP_ERR_CANCELLED )             reason = "cancelled";
      if( err==FD_BACKUP_ERR_NOT_ENOUGH_DISK_SPACE ) reason = "not enough disk space";
      if( err==FD_BACKUP_ERR_SHORT_WRITE )           reason = "short write";
      if( err==FD_BACKUP_ERR_MISSING_BASE )          reason = "missing full snapshot";
      if( err==FD_BACKUP_ERR_BUSY )                  reason = "oldest snapshot file still being read";
      if( err==FD_BACKUP_ERR_WRITE_FAILED && ctx->snap_idx==UINT_MAX ) reason = "no usable snapshot file";
      FD_LOG_WARNING(( "dropped %s snapshot at slot %lu, %s: %s",
                       ctx->incremental ? "incremental" : "full", ctx->snap.slot, ctx->snap_dir, reason ));
    }
    ctx->end_time = fd_log_wallclock();
    ulong type = ctx->incremental ? FD_METRICS_ENUM_SNAP_TYPE_V_INCREMENTAL_IDX : FD_METRICS_ENUM_SNAP_TYPE_V_FULL_IDX;
    ctx->metrics.snapshots_failed[ type ]++;
    fd_event_snapshot_created_t ev[1];
    snapshot_event_init( ctx, snapmk_fail_result( err ), ev );
    snapmk_msg_alloc( ctx )->failed = (fd_snapmk_msg_failed_t) {
      .slot      = ctx->snap.slot,
      .base_slot = ctx->base_slot,
      .err       = err
    };
    snapmk_msg_publish( ctx, stem, FD_SNAPMK_MSG_FAILED );
    fd_event_report_snapshot_created( ev );
    ctx->bank       = NULL;
    ctx->snap_idx     = UINT_MAX;
    ctx->error        = FD_BACKUP_SUCCESS;
    ctx->reset_sent   = 0;
    ctx->capture_step = 0U;
    ctx->state      = SNAPMK_STATE_SLEEP;
    *charge_busy    = 1;
    *poll_in        = 0;
    break;
  }
  case SNAPMK_STATE_STARTUP: /* wait for startup */
    if( FD_UNLIKELY( fd_startup_gate_idle( ctx->startup_gate, stem->caught_up ) ) ) {
      ctx->state = SNAPMK_STATE_STARTUP_BURST;
      fd_snap_pool_recover( ctx->snap_dir_fd, ctx->snap_dir, ctx->pool, ctx->snap_max );
    }
    break;
  case SNAPMK_STATE_STARTUP_BURST: { /* burst publish pre-existing snaps */
    if( FD_UNLIKELY( ctx->pool_idx >= ctx->snap_max ) ) {
      ctx->pool_idx = 0U;
      ctx->state = SNAPMK_STATE_SLEEP;
      break;
    }
    snapmk_report_file( ctx, stem, ctx->pool_idx++ );
    break;
  }
  default:
    FD_LOG_CRIT(( "invalid state %u", ctx->state ));
  }
}

/* RENAME_NOREPLACE also checks for arrivals after selection. */
static int
snap_pool_path_free( fd_snapmk_t const * ctx,
                     char const *        name ) {
  struct stat st;
  int err = fstatat( ctx->snap_dir_fd, name, &st, AT_SYMLINK_NOFOLLOW ) ? errno : EEXIST;
  if( FD_LIKELY( err==ENOENT ) ) return 1;
  FD_LOG_WARNING(( "snapshot destination %s/%s unavailable (%i-%s)", ctx->snap_dir, name, err, fd_io_strerror( err ) ));
  return 0;
}

static int
snap_pool_can_recycle( fd_snapmk_t const * ctx,
                       uint                idx ) {
  char partial[ FD_SNAP_NAME_MAX ];
  return snap_pool_path_free( ctx, fd_snap_pool_partial_name( partial, idx ) );
}

/* Prefer the same snapshot, then a free file, then the oldest
   snapshot we can recycle.  Return UINT_MAX if none are usable. */

static uint
snap_pool_select( fd_snapmk_t const * ctx ) {
  uint slot0 = ctx->incremental ? ctx->snap_full_max : 0U;
  uint slot1 = ctx->incremental ? ctx->snap_max      : ctx->snap_full_max;

  uint slot_idx = UINT_MAX;
  for( uint i=slot0; i<slot1; i++ ) {
    fd_backup_inode_t const * inode = &ctx->pool[ i ];
    if( !inode->name[0] ) continue;
    if( FD_UNLIKELY( !strcmp( inode->name, ctx->final_name ) ) ) {
      return snap_pool_can_recycle( ctx, i ) ? i : UINT_MAX;
    }
    if( slot_idx==UINT_MAX && inode->full_slot==ULONG_MAX ) slot_idx = i;
  }
  if( FD_UNLIKELY( !snap_pool_path_free( ctx, ctx->final_name ) ) ) return UINT_MAX;
  if( slot_idx!=UINT_MAX ) return slot_idx;

  ulong oldest = ULONG_MAX;
  for( uint i=slot0; i<slot1; i++ ) {
    if( FD_UNLIKELY( !ctx->pool[ i ].name[0] ) ) continue;
    ulong slot = ctx->incremental ? ctx->pool[ i ].incr_slot : ctx->pool[ i ].full_slot;
    if( slot<oldest && snap_pool_can_recycle( ctx, i ) ) {
      oldest   = slot;
      slot_idx = i;
    }
  }
  return slot_idx;
}

static int
snap_pool_recycle( fd_snapmk_t *       ctx,
                   fd_stem_context_t * stem ) {
  fd_backup_inode_t * inode = &ctx->pool[ ctx->snap_idx ];
  if( inode->full_slot==ULONG_MAX ) return snapmk_check_active( ctx );

  /* Ask consumers to unlock before taking the file.  A reader (e.g. a
     snapsv download) may hold it for long, while replay still holds the
     snapshot bank: give up after a short wait rather than stall rooting
     (FAIL re-advertises the file). */
  snapmk_report_deleted( ctx, stem, ctx->snap_idx );

  struct flock lock = {
    .l_type   = F_WRLCK,
    .l_whence = SEEK_SET
  };
  for( ulong attempt=0UL;; attempt++ ) {
    if( FD_LIKELY( !fcntl( ctx->snap_fd, F_SETLK, &lock ) ) ) break;
    if( FD_UNLIKELY( errno!=EAGAIN && errno!=EACCES && errno!=EINTR ) ) {
      FD_LOG_ERR(( "fcntl(F_SETLK, %s) failed: %i-%s",
                   inode->name, errno, fd_io_strerror( errno ) ));
    }
    if( FD_UNLIKELY( attempt>=SNAPMK_RECYCLE_LOCK_TRIES ) ) {
      FD_LOG_WARNING(( "snapshot file %s/%s is busy (still being read), dropping this snapshot",
                       ctx->snap_dir, inode->name ));
      if( !ctx->error ) ctx->error = FD_BACKUP_ERR_BUSY;
      return 0;
    }
    fd_log_sleep( SNAPMK_RECYCLE_LOCK_WAIT );
  }

  FD_LOG_INFO(( "evicting old snapshot file: %s", inode->name ));
  char partial_name[ sizeof(inode->name) ];
  fd_snap_pool_partial_name( partial_name, ctx->snap_idx );
  if( FD_UNLIKELY( !snapmk_rename( ctx, inode, partial_name ) ) ) return 0;

  inode->full_slot = ULONG_MAX;
  inode->incr_slot = ULONG_MAX;
  return 1;
}

/* snap_start boots the snap production pipeline.
   Returns:
   - 1 if snapshot production was started
   - 0 if system is not ready yet, and start attempt should be retried
   - -1 if attempt was rejected */

static int
snap_start( fd_snapmk_t *                  ctx,
            fd_stem_context_t *            stem,
            fd_replay_snap_start_t const * msg ) {
  switch( ctx->state ) {
  case SNAPMK_STATE_IDLE:
  case SNAPMK_STATE_SLEEP:
    break;
  case SNAPMK_STATE_STARTUP:
  case SNAPMK_STATE_STARTUP_BURST:
    return 0; /* not ready yet */
  default:
    FD_LOG_ERR(( "invariant violation: snapshot creation requested state is %u", ctx->state ));
  }

  fd_bank_t * bank = fd_banks_bank_query( ctx->banks, msg->bank_idx );
  FD_TEST( bank );
  ctx->bank                   = bank;
  ctx->snap.slot              = bank->f.slot;
  ctx->snap.epoch             = bank->f.epoch;
  ctx->snap.block_height      = bank->f.block_height;
  ctx->snap.capitalization    = bank->f.capitalization;
  ctx->snap.transaction_count = bank->f.parent_txn_count + bank->f.txn_count;
  ctx->snap.bank_hash         = bank->f.bank_hash;
  ctx->snap.block_id          = bank->f.block_id;
  FD_STATIC_ASSERT( sizeof(ctx->snap.lthash)==sizeof(bank->f.lthash.bytes), lthash );
  fd_memcpy( ctx->snap.lthash, bank->f.lthash.bytes, sizeof(ctx->snap.lthash) );

  int incremental = msg->slot!=msg->base_slot;
  if( FD_UNLIKELY( incremental ) ) {
    FD_CHECK_CRIT( msg->base_slot!=ULONG_MAX, "incremental snapshot requested without a base full snapshot" );
    ctx->base_slot = msg->base_slot;
  } else {
    ctx->base_slot = ULONG_MAX;
  }
  ctx->incremental = incremental;
  ctx->start_time          = fd_log_wallclock();
  ctx->accounts_start_time = 0L;
  ctx->end_time            = 0L;
  fd_blake3_hash( ctx->bank->f.lthash.bytes, FD_LTHASH_LEN_BYTES, ctx->snap_hash );

  /* wait for accdb root to match published root */
  fd_accdb_fork_id_t root_fork_id = bank->accdb_fork_id;
  FD_TEST( root_fork_id.val!=USHORT_MAX );
  if( FD_UNLIKELY( __atomic_load_n( &ctx->accdb_root_fork->val, __ATOMIC_ACQUIRE )!=root_fork_id.val ) ) {
    return 0; /* not ready */
  }
  ulong root_generation = __atomic_load_n( &ctx->accdb_shfork[ root_fork_id.val ].generation, __ATOMIC_ACQUIRE );
  ctx->root_gen = (uint)root_generation;

  /* retry later rather than spin until accdb acks the START */
  if( FD_UNLIKELY( fd_accdb_shmem_snap_sweeping( ctx->accdb_shmem ) ) ) return 0; /* not ready */

  if( FD_UNLIKELY( !snap_pool_refresh( ctx, stem, ctx->snap_max ) ) ) return 0;

  if( FD_UNLIKELY( incremental ) ) {
    ctx->metrics.snapshots_started[ FD_METRICS_ENUM_SNAP_TYPE_V_INCREMENTAL_IDX ]++;
    ctx->metrics.last_snapshot_slot_started_incremental = ctx->bank->f.slot;
  } else {
    ctx->metrics.snapshots_started[ FD_METRICS_ENUM_SNAP_TYPE_V_FULL_IDX ]++;
    ctx->metrics.last_snapshot_slot_started_full = ctx->bank->f.slot;
  }

  /* final name of snap (during compression has a "partial" name) */
  char encoded_hash[ FD_BASE58_ENCODED_32_SZ ];
  fd_base58_encode_32( ctx->snap_hash, NULL, encoded_hash );
  if( FD_UNLIKELY( incremental ) ) {
    FD_TEST( fd_cstr_printf_check( ctx->final_name, FD_SNAP_NAME_MAX, NULL,
             "incremental-snapshot-%lu-%lu-%s.tar.zst", ctx->base_slot, ctx->bank->f.slot, encoded_hash ) );
  } else {
    FD_TEST( fd_cstr_printf_check( ctx->final_name, FD_SNAP_NAME_MAX, NULL,
             "snapshot-%lu-%s.tar.zst", ctx->bank->f.slot, encoded_hash ) );
  }

  uint snap_idx = ctx->error ? UINT_MAX : snap_pool_select( ctx );
  if( FD_UNLIKELY( snap_idx==UINT_MAX ) ) {
    if( !ctx->error ) ctx->error = FD_BACKUP_ERR_WRITE_FAILED;
    ctx->state = SNAPMK_STATE_FAIL;
    return -1;
  }

  /* wait for accdb to disable compaction */
  ulong sync_req = incremental ? FD_ACCDB_SNAPSHOT_SYNC_START_INCR
                               : FD_ACCDB_SNAPSHOT_SYNC_START_FULL;
  ulong sync_ack = snapshot_sync_request( ctx, FD_ACCDB_SNAPSHOT_SYNC_IDLE, sync_req );
  if( FD_UNLIKELY( sync_ack==FD_ACCDB_SNAPSHOT_SYNC_FAIL ) ) {
    FD_LOG_WARNING(( "cannot create incremental snapshot, too many accounts changed (increase [snapshots.max_incremental_snapshot_accounts])" ));
    snapshot_sync_transition( ctx, FD_ACCDB_SNAPSHOT_SYNC_FAIL, FD_ACCDB_SNAPSHOT_SYNC_DONE, FD_ACCDB_SNAPSHOT_SYNC_IDLE );
    ctx->error = FD_BACKUP_ERR_TOO_MANY_ACCOUNTS;
    ctx->state = SNAPMK_STATE_FAIL;
    return -1;
  }
  if( FD_UNLIKELY( sync_ack!=FD_ACCDB_SNAPSHOT_SYNC_RUNNING ) ) {
    FD_LOG_CRIT(( "unexpected accdb snapshot sync state %lu", sync_ack ));
  }
  FD_CHECK_CRIT( __atomic_load_n( &ctx->accdb_shmem->snap_gen, __ATOMIC_ACQUIRE )==ctx->root_gen,
                 "accdb keeps a different snapshot generation" );

  atomic_store_explicit( ctx->file_off_p, 0UL, memory_order_relaxed );
  ctx->snap_idx = snap_idx;
  ctx->snap_fd  = FD_SNAP_FD( snap_idx );
  if( FD_UNLIKELY( !snap_pool_recycle( ctx, stem ) ) ) return -1;

  snapmk_msg_alloc( ctx )->started = (fd_snapmk_msg_started_t) {
    .slot      = ctx->bank->f.slot,
    .base_slot = ctx->base_slot,
    .pool_idx  = ctx->snap_idx
  };
  snapmk_msg_publish( ctx, stem, FD_SNAPMK_MSG_STARTED );

  if( FD_UNLIKELY( ftruncate( ctx->snap_fd, 0L ) ) ) {
    snapmk_file_error( ctx, "ftruncate", errno );
    return -1;
  }
  if( FD_UNLIKELY( !snapmk_seek( ctx, FD_IO_SEEK_TYPE_SET, &ctx->pool_sz[ ctx->snap_idx ] ) ) ) return -1;

  atomic_store_explicit( ctx->appendvec_slot_ticket_p, ctx->bank->f.slot, memory_order_relaxed );

  /* compression buffers */

  ctx->raw_buf.size    = 0UL;
  ctx->raw_buf.pos     = 0UL;
  ctx->comp_buf.pos    = 0UL;
  ctx->comp_buf.size   = COMP_BUF_SZ;
  ctx->zstd_frame_open = 0;
  ctx->zstd_data_frame_cnt = 0UL;
  ctx->zstd_padding_sz = 0UL;
  ctx->uncompressed_sz = 0UL;
  ctx->snapshot_compress_ticks0 = ctx->metrics.compress_ticks;
  ctx->snapshot_io_blocked_ticks0 = ctx->metrics.io_blocked_ticks;
  ulong zst_err = ZSTD_CCtx_reset( ctx->zst, ZSTD_reset_session_only );
  if( FD_UNLIKELY( ZSTD_isError( zst_err ) ) ) {
    FD_LOG_ERR(( "ZSTD_CCtx_reset failed: %s", ZSTD_getErrorName( zst_err ) ));
  }

  /* misc */

  ctx->leader = msg->leader;
  fd_ssmanifest_writer_init( ctx->manifest_writer, bank, &ctx->leader, ctx->accdb, root_fork_id, ctx->raw );

  /* accdb cache/disk parsers */

  fd_backup_cache_reset( ctx->acc_cache, root_generation );
  *ctx->accparse = (fd_snapmk_accparse_t) {
    .idx         = ctx->acc_cache->idx, /* reset above, incl root_generation */
    .acc_keep    = 1U,
    .visited_set = ctx->visited_set
  };

  ctx->delta.ele_cnt   = 0UL;
  ctx->delta.ele_total = incremental ? __atomic_load_n( &ctx->accdb_shmem->incr_ele_total, __ATOMIC_ACQUIRE ) : 0UL;

  if( FD_LIKELY( !incremental ) ) visited_set_null( ctx->visited_set );

  ctx->state              = SNAPMK_STATE_START;
  ctx->zp_ready           = 0UL;
  ctx->zp_totals          = (fd_backup_done_msg_t){0};
  ctx->disk_out_idx       = -1;
  ctx->disk_batch_pending = 0;
  broadcast_prepare( ctx );

  if( FD_UNLIKELY( incremental ) ) {
    FD_LOG_INFO(( "incremental snapshot creation started (slot %lu, base slot %lu)",
                  ctx->bank->f.slot, ctx->base_slot ));
  } else {
    FD_LOG_INFO(( "snapshot creation started (slot %lu)", ctx->bank->f.slot ));
  }
  return 1;
}

/* snapzp_stamp_shadow tracks the snaprd frag seq corresponding to an
   upcoming snapmk_zp publish. */

static inline void
snapzp_stamp_shadow( fd_snapmk_t * ctx,
                     ulong         out_idx,
                     ulong         pub_seq ) {
  ctx->rd_shadow[ out_idx ][ pub_seq & (FD_SNAPMK_ZP_DEPTH-1UL) ] = ctx->rd_seq;
}

/* snaprd_frag ingests a new accdb disk data frag from snaprd. */

static int
snaprd_frag( fd_snapmk_t *       ctx,
             fd_stem_context_t * stem,
             ulong               seq,
             ulong               sig,
             ulong               chunk,
             ulong               ctl,
             ulong               tspub ) {
  ulong frag_sz = tspub;
  FD_CHECK_CRIT( ctx->state==SNAPMK_STATE_ACCDB_DISK, "lifecycle bug" );
  fd_snapmk_accparse_t * parse = ctx->accparse;
  ctx->rd_seq = seq;

  if( FD_UNLIKELY( fd_frag_meta_ctl_orig( ctl )==FD_BACKUP_ORIG_DISK_END ) ) {
    FD_CHECK_CRIT( !parse->input_active, "snaprd stream ended mid-frag" );
    ctx->disk_out_idx = -1;
    ctx->rd_seq = fd_seq_inc( seq, 1UL );
    broadcast_prepare( ctx );
    ctx->state = SNAPMK_STATE_ACCDB_DISK_FLUSH;
    return 0;
  }
  FD_CHECK_CRIT( fd_frag_meta_ctl_orig( ctl )==FD_BACKUP_ORIG_DISK_FRAG, "unexpected snaprd frag orig" );
  FD_CHECK_CRIT( frag_sz && frag_sz<=FD_BACKUP_RD_MTU, "invalid snaprd frag data size" );
  if( FD_LIKELY( !parse->input_active ) ) {
    uchar const * data = fd_chunk_to_laddr_const( ctx->rd_in_mem, chunk );
    parse->data            = data;
    parse->data_sz         = frag_sz;
    parse->src_gaddr       = fd_wksp_gaddr_fast( ctx->rd_in_mem, data );
    parse->src_off         = sig;
    parse->frag_base_gaddr = fd_wksp_gaddr_fast( ctx->rd_in_mem, data );
    parse->pf_cursor       = data;
    parse->input_active    = 1;
  }

  for(;;) {
    /* (A) Flush a previously-staged batch once an output link frees up.
       A batch is self-contained within one snaprd frag, so it may be
       routed to any ready zp tile (no disk_out_idx pinning). */
    if( FD_UNLIKELY( ctx->disk_batch_pending ) ) {
      if( FD_UNLIKELY( !ctx->zp_ready ) ) return 1;
      ulong out_idx = zp_rr_next( ctx );
      ulong out_chunk;
      void * payload = zp_alloc( ctx, out_idx, sizeof(fd_backup_disk_batch_msg_t), &out_chunk );
      fd_memcpy( payload, ctx->disk_batch, sizeof(fd_backup_disk_batch_msg_t) );
      ulong ctl_batch = fd_frag_meta_ctl( FD_BACKUP_ORIG_ACC_DISK_BATCH, 1, 1, 0 );
      snapzp_stamp_shadow( ctx, out_idx, stem->seqs[ out_idx ] );
      zp_publish( ctx, stem, out_idx, ctx->disk_batch_base_gaddr, out_chunk,
                  sizeof(fd_backup_disk_batch_msg_t), ctl_batch, 0UL, 0UL );
      ctx->disk_batch_pending = 0;
      return 1;
    }


    /* (B) Stage a batch of wholly-contained accounts (no straddle).
       Staging consumes the accounts into ctx->disk_batch; (A) flushes
       it on the next iteration once credit is available. */
    if( FD_LIKELY( ctx->disk_out_idx < 0 ) ) {
      ulong n = fd_snapmk_accparse_publish_batch( parse, ctx->disk_batch );
      if( n ) {
        ctx->disk_batch_pending    = 1;
        ctx->disk_batch_base_gaddr = parse->frag_base_gaddr;
        continue;
      }
    }

    /* (C) Single-account fallback for straddling / mid-record accounts. */
    ulong out_idx = (ulong)ctx->disk_out_idx;
    if( FD_LIKELY( out_idx<ctx->zp_cnt ) ) {
      if( FD_UNLIKELY( !stem->cr_avail[ out_idx ] ) ) return 1;
    } else {
      if( FD_UNLIKELY( !ctx->zp_ready ) ) return 1;
      out_idx = zp_rr_next( ctx );
    }

    fd_frag_meta_t meta[1];
    if( FD_UNLIKELY( !fd_snapmk_accparse_publish( parse, meta ) ) ) {
      /* A discarded straddling record can finish before the end of this
         frag.  Retry from (B) while the parser is at the clean boundary,
         instead of consuming the rest of the frag through the scalar
         fallback. */
      if( FD_LIKELY( parse->data_sz && !parse->acc_active &&
                     !parse->meta_sz && !parse->pub_pending ) ) continue;

      parse->input_active = 0;
      /* A prestaged batch references the current frag's bytes and must
          be drained before this frag is released (publish_batch above
          returns 0 only once the prestage is empty). */
      FD_CHECK_ERR( !parse->ps_cnt, "prestaged batch outlived its frag" );
      /* Last frag of a partition: every record in it has been resolved,
         so compaction may move it (fd_accdb.c "Snapshot keep").
         Records do not cross partitions. */
      if( FD_UNLIKELY( fd_frag_meta_ctl_eom( ctl ) ) ) {
        if( FD_UNLIKELY( parse->meta_sz || parse->acc_active || parse->pub_pending ) ) {
          FD_LOG_CRIT(( "snaprd partition ended mid-account record at accdb offset %lu "
                        "(meta_sz=%u acc_active=%i acc_off=%u acc_sz=%u pub_pending=%i)",
                        parse->src_off, parse->meta_sz, parse->acc_active,
                        parse->acc_off, parse->acc_sz, parse->pub_pending ));
        }
        fd_accdb_shmem_snap_scanned( ctx->accdb_shmem, sig/fd_accdb_shmem_partition_sz( ctx->accdb_shmem ) );
      }
      return 0;
    }

    /* An account may straddle multiple snaprd frags.  The first frag of
       an account (som) carries the fd_backup_disk_msg_t header and pins
       the account to out_idx; continuation frags carry data only and
       must go to the same zp tile, until eom unpins it. */
    int   som       = fd_frag_meta_ctl_som( meta->ctl );
    int   eom       = fd_frag_meta_ctl_eom( meta->ctl );
    ulong out_chunk = 0UL;
    ulong out_sz    = 0UL;
    if( FD_UNLIKELY( som ) ) {
      ctx->disk_out_idx = (int)out_idx;
      fd_backup_disk_msg_t * frag = zp_alloc( ctx, out_idx, sizeof(fd_backup_disk_msg_t), &out_chunk );
      memcpy( frag->pubkey.uc, parse->meta.pubkey, sizeof(fd_pubkey_t) );
      memcpy( frag->owner.uc,  parse->meta.owner,  sizeof(fd_pubkey_t) );
      frag->size    = parse->meta.size;
      frag->acc_idx = parse->acc_idx;
      frag->snap_sz = parse->acc_snap_sz;
      frag->data_sz = (uint)meta->tspub;
      out_sz = sizeof(fd_backup_disk_msg_t);
    }

    snapzp_stamp_shadow( ctx, out_idx, stem->seqs[ out_idx ] );
    zp_publish( ctx, stem, out_idx, meta->sig, out_chunk, out_sz, meta->ctl, meta->tsorig, meta->tspub );
    if( FD_UNLIKELY( eom ) ) ctx->disk_out_idx = -1;
    return 1;
  }
}

/* returnable_frag is called for every input frag. */

static int
returnable_frag( fd_snapmk_t *       ctx,
                 ulong               in_idx,
                 ulong               seq,
                 ulong               sig,
                 ulong               chunk,
                 ulong               sz,
                 ulong               ctl,
                 ulong               tsorig,
                 ulong               tspub,
                 fd_stem_context_t * stem ) {
  (void)tsorig;
  ulong kind = ctx->in_kind[ in_idx ];
  if( kind==IN_KIND_REPLAY ) {
    if( FD_UNLIKELY( sig!=REPLAY_SIG_SNAP_START ) ) FD_LOG_ERR(( "unexpected replay_snapmk message (sig=%lu)", sig ));
    fd_replay_snap_start_t const * msg = fd_chunk_to_laddr_const( ctx->replay_in_mem, chunk );
    if( !snap_start( ctx, stem, msg ) ) return 1; /* not ready yet */
    ctx->replay_in_seq_cons = fd_seq_inc( seq, 1UL );
    return 0;
  }

  ulong orig = fd_frag_meta_ctl_orig( ctl );
  if( FD_UNLIKELY( orig==FD_BACKUP_ORIG_ERROR ) ) {
    FD_TEST( ctx->snap_idx!=UINT_MAX && sig!=FD_BACKUP_SUCCESS );
    if( !ctx->error ) ctx->error = (fd_backup_err_t)sig;
  }

  if( kind==IN_KIND_SNAPRD ) {
    if( FD_LIKELY( !ctx->error ) ) return snaprd_frag( ctx, stem, seq, sig, chunk, ctl, tspub );
    /* FAIL follows any reads still in flight. */
    ctx->rd_seq = fd_seq_inc( seq, 1UL );
    if( orig==FD_BACKUP_ORIG_FAIL ) {
      FD_TEST( ctx->rd_reset_pending );
      ctx->rd_reset_pending = 0;
    }
    return 0;
  }

  /* A late FLUSH reply cannot acknowledge a reset. */
  if( FD_UNLIKELY( ctx->error && orig!=FD_BACKUP_ORIG_FAIL ) ) return 0;
  ulong i = kind - IN_KIND_SNAPZP;
  FD_TEST( i<ctx->zp_cnt );
  ulong expected = ctx->reset_sent ? FD_BACKUP_ORIG_FAIL
                 : ctx->state==SNAPMK_STATE_DONE ? FD_BACKUP_ORIG_DONE : FD_BACKUP_ORIG_FLUSH;
  FD_TEST( orig==expected );
  ulong bit = fd_ulong_mask_bit( (int)i );
  FD_TEST( ctx->zp_ack_pending & bit );
  if( orig==FD_BACKUP_ORIG_DONE ) {
    FD_CHECK_CRIT( ctx->state==SNAPMK_STATE_DONE && sz==sizeof(fd_backup_done_msg_t) &&
                   chunk>=ctx->zp_in[ i ].chunk0 && chunk<=ctx->zp_in[ i ].wmark, "invalid compressor totals" );
    fd_backup_done_msg_t const * msg = fd_chunk_to_laddr_const( ctx->zp_in[ i ].mem, chunk );
    ctx->zp_totals.account_cnt         += msg->account_cnt;
    ctx->zp_totals.account_sz          += msg->account_sz;
    ctx->zp_totals.tombstone_cnt       += msg->tombstone_cnt;
    ctx->zp_totals.cached_account_cnt  += msg->cached_account_cnt;
    ctx->zp_totals.disk_account_cnt    += msg->disk_account_cnt;
    ctx->zp_totals.zstd_data_frame_cnt += msg->zstd_data_frame_cnt;
    ctx->zp_totals.zstd_padding_sz     += msg->zstd_padding_sz;
    ctx->zp_totals.uncompressed_sz     += msg->uncompressed_sz;
    ctx->zp_totals.compress_ticks      += msg->compress_ticks;
    ctx->zp_totals.sort_ticks          += msg->sort_ticks;
    ctx->zp_totals.io_blocked_ticks    += msg->io_blocked_ticks;
  }
  ctx->zp_ack_pending &= ~bit;
  return 0;
}

static void
metrics_write( fd_snapmk_t * ctx ) {
  ulong disk_alloc_bytes = 0UL;
  for( uint i=0U; i<ctx->snap_max; i++ ) disk_alloc_bytes += ctx->pool_sz[ i ];
  if( FD_LIKELY( ctx->snap_idx<ctx->snap_max ) ) {
    ulong file_off = atomic_load_explicit( ctx->file_off_p, memory_order_relaxed );
    disk_alloc_bytes += fd_ulong_sat_sub( file_off, ctx->pool_sz[ ctx->snap_idx ] );
  }

  FD_MGAUGE_SET    ( SNAPMK, JOB_STATE,                      ctx->state                                                     );
  FD_MCNT_ENUM_COPY( SNAPMK, SNAPSHOT_STARTED,               ctx->metrics.snapshots_started                                 );
  FD_MCNT_ENUM_COPY( SNAPMK, SNAPSHOT_FINISHED,              ctx->metrics.snapshots_finished                                );
  FD_MCNT_ENUM_COPY( SNAPMK, SNAPSHOT_FAILED,                ctx->metrics.snapshots_failed                                  );
  FD_MGAUGE_SET    ( SNAPMK, LAST_STARTED_SLOT_FULL,         ctx->metrics.last_snapshot_slot_started_full                   );
  FD_MGAUGE_SET    ( SNAPMK, LAST_STARTED_SLOT_INCREMENTAL,  ctx->metrics.last_snapshot_slot_started_incremental            );
  FD_MGAUGE_SET    ( SNAPMK, LAST_FINISHED_SLOT_FULL,        ctx->metrics.last_snapshot_slot_finished_full                  );
  FD_MGAUGE_SET    ( SNAPMK, LAST_FINISHED_SLOT_INCREMENTAL, ctx->metrics.last_snapshot_slot_finished_incremental           );

  FD_MCNT_SET  ( SNAPMK, COMPRESS_CONSUMED_BYTES,     ctx->metrics.bytes_compressed );
  FD_MCNT_SET  ( SNAPMK, DISK_WRITTEN_BYTES,          ctx->metrics.bytes_written    );

  FD_MGAUGE_SET    ( SNAPMK, CACHE_PROGRESS_BYTES,           fd_backup_cache_scanned_bytes( ctx->acc_cache )                );
  FD_MGAUGE_SET    ( SNAPMK, CACHE_EXPECTED_BYTES,           fd_backup_cache_total_bytes  ( ctx->acc_cache )                );
  FD_MGAUGE_SET    ( SNAPMK, INCREMENTAL_ACCOUNT_PROGRESS,   ctx->delta.ele_cnt                                             );
  FD_MGAUGE_SET    ( SNAPMK, INCREMENTAL_ACCOUNT_EXPECTED,   ctx->delta.ele_total                                           );

  FD_MCNT_SET  ( SNAPMK, IO_BLOCKED_DURATION_NANOS,      ctx->metrics.io_blocked_ticks );
  FD_MHIST_COPY( SNAPMK, DISK_WRITE_DURATION_NANOS,      ctx->metrics.disk_write_hist  );
  FD_MCNT_SET  ( SNAPMK, COMPRESS_DURATION_NANOS,        ctx->metrics.compress_ticks   );
  FD_MGAUGE_SET    ( SNAPMK, DISK_ALLOCATED_BYTES,           disk_alloc_bytes                                               );

  FD_MGAUGE_SET    ( SNAPMK, INCREMENTAL_ACCOUNT_USED,       __atomic_load_n( &ctx->accdb_shmem->delta.head, __ATOMIC_RELAXED ) );
  FD_MGAUGE_SET    ( SNAPMK, INCREMENTAL_ACCOUNT_CAPACITY,   ctx->accdb_shmem->delta.ele_max                                );
}

#define STEM_BURST SNAPMK_STEM_BURST
#define STEM_LAZY  SNAPMK_STEM_LAZY
#define STEM_CALLBACK_CONTEXT_TYPE    fd_snapmk_t
#define STEM_CALLBACK_CONTEXT_ALIGN   alignof(fd_snapmk_t)
#define STEM_CALLBACK_RECV_CREDIT     recv_credit
#define STEM_CALLBACK_CHECK_CREDIT    check_credit
#define STEM_CALLBACK_AFTER_CREDIT    after_credit
#define STEM_CALLBACK_RETURNABLE_FRAG returnable_frag
#define STEM_CALLBACK_METRICS_WRITE   metrics_write
#include "../../disco/stem/fd_stem.c"


/* snapmk_run contains a bunch of boilerplate to hijack flow control
   away from stem. */

static void
snapmk_run( fd_topo_t *      topo,
            fd_topo_tile_t * tile ) {
  fd_snapmk_t * ctx = (fd_snapmk_t *)fd_ulong_align_up( (ulong)fd_topo_obj_laddr( topo, tile->tile_obj_id ), alignof(fd_snapmk_t) );

  fd_frag_meta_t const * in_mcache[ FD_TOPO_MAX_LINKS ];
  ulong *                in_fseq  [ FD_TOPO_MAX_TILE_IN_LINKS ];

  ulong polled_in_cnt = 0UL;
  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    if( FD_UNLIKELY( !tile->in_link_poll[ i ] ) ) continue;
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    in_mcache[ polled_in_cnt ] = link->mcache;
    FD_TEST( in_mcache[ polled_in_cnt ] );
    /* Redirect links with custom flow control to local shadows. */
    if( 0==strcmp( link->name, "snaprd_out" ) ) {
      /* snaprd_out fseq set using custom logic, disable stem fseq updates */
      in_fseq[ polled_in_cnt ] = &ctx->rd_fseq_dummy;
    } else {
      in_fseq[ polled_in_cnt ] = tile->in_link_fseq[ i ];
    }
    FD_TEST( in_fseq[ polled_in_cnt ] );
    polled_in_cnt += 1UL;
  }

  fd_frag_meta_t * out_mcache[ FD_TOPO_MAX_LINKS ];
  for( ulong i=0UL; i<tile->out_cnt; i++ ) {
    out_mcache[ i ] = topo->links[ tile->out_link_id[ i ] ].mcache;
    FD_TEST( out_mcache[ i ] );
  }

  ulong            reliable_cons_cnt = 0UL;
  ulong            cons_out [ FD_TOPO_MAX_LINKS ];
  ulong *          cons_fseq[ FD_TOPO_MAX_LINKS ];
  volatile ulong * cons_slow[ FD_TOPO_MAX_LINKS ];
  for( ulong i=0UL; i<topo->tile_cnt; i++ ) {
    fd_topo_tile_t * consumer_tile = &topo->tiles[ i ];
    ulong polled_in_idx = 0UL;
    for( ulong j=0UL; j<consumer_tile->in_cnt; j++ ) {
      int is_polled = consumer_tile->in_link_poll[ j ];
      for( ulong k=0UL; k<tile->out_cnt; k++ ) {
        if( FD_UNLIKELY( consumer_tile->in_link_id[ j ]==tile->out_link_id[ k ] && consumer_tile->in_link_reliable[ j ] ) ) {
          cons_out [ reliable_cons_cnt ] = k;
          cons_fseq[ reliable_cons_cnt ] = consumer_tile->in_link_fseq[ j ];
          FD_TEST( cons_fseq[ reliable_cons_cnt ] );
          cons_slow[ reliable_cons_cnt ] = fd_metrics_link_in( consumer_tile->metrics, polled_in_idx ) + FD_METRICS_COUNTER_LINK_BACKPRESSURE_BLAMED_OFF;
          reliable_cons_cnt++;
          FD_TEST( reliable_cons_cnt<FD_TOPO_MAX_LINKS );
        }
      }
      if( FD_LIKELY( is_polled ) ) polled_in_idx++;
    }
  }

  fd_rng_t rng[1];
  FD_TEST( fd_rng_join( fd_rng_new( rng, (uint)fd_ulong_hash( (ulong)fd_tickcount() + tile->id ), 0UL ) ) );

  uchar __attribute__((aligned(FD_STEM_SCRATCH_ALIGN))) stem_scratch[ stem_scratch_footprint( polled_in_cnt, tile->out_cnt, reliable_cons_cnt ) ];

  fd_stem_sleep_t sleep[ 1 ] = {{ .shmem = NULL }};
  if( FD_UNLIKELY( topo->sleep_obj_id!=ULONG_MAX ) ) {
    sleep->shmem = fd_sleep_join( fd_topo_obj_laddr( topo, topo->sleep_obj_id ) );
    FD_TEST( sleep->shmem );
    sleep->tile_id     = tile->id;
    sleep->waker_fseq  = NULL;
    sleep->out_link_id = tile->out_link_id;

    ulong polled_idx = 0UL;
    for( ulong i=0UL; i<tile->in_cnt; i++ ) {
      if( FD_LIKELY( !tile->in_link_poll[ i ] ) ) continue;
      fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
      sleep->in_link_id [ polled_idx ] = tile->in_link_id[ i ];
      /* snaprd_out credits go through rd_ack, which rings snaprd itself;
         the stem writes a dummy fseq for it and must not ring */
      sleep->in_producer[ polled_idx ] = tile->in_link_reliable[ i ] && strcmp( link->name, "snaprd_out" ) ? fd_topo_find_link_producer( topo, link ) : ULONG_MAX;
      polled_idx++;
    }

    ulong pair_cnt = 0UL;
    for( ulong i=0UL; i<tile->out_cnt; i++ ) {
      sleep->wake_off[ i ] = (ushort)pair_cnt;
      pair_cnt += fd_sleep_wake_table( sleep->wake+pair_cnt, topo, tile->out_link_id[ i ] );
    }
    sleep->wake_off[ tile->out_cnt ] = (ushort)pair_cnt;
  }

  stem_run1( polled_in_cnt, in_mcache, in_fseq,
             tile->out_cnt, out_mcache,
             reliable_cons_cnt, cons_out, cons_fseq, cons_slow,
             SNAPMK_STEM_BURST, SNAPMK_STEM_LAZY,
             rng, stem_scratch, ctx, sleep );
}

static ulong
max_event_sz( fd_topo_tile_t const * tile FD_PARAM_UNUSED ) {
  return sizeof(fd_event_snapshot_created_t);
}

fd_topo_run_tile_t fd_tile_snapmk = {
  .name                     = "snapmk",
  .populate_allowed_fds     = populate_allowed_fds,
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = snapmk_run,
  .max_event_sz             = max_event_sz,
  .allow_renameat           = 1
};
