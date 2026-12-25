#define _GNU_SOURCE
#include "utils/fd_ssarchive.h"
#include "utils/fd_ssctrl.h"
#include "utils/fd_sshttp.h"
#include "utils/fd_sspeer_selector.h"
#include "utils/fd_wfs.h"
#include "../../disco/topo/fd_topo.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../../disco/waker/fd_waker.h"
#include "../../disco/fd_clock_tile.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#include <linux/futex.h>
#include "generated/fd_snapld_tile_seccomp.h"

#define NAME "snapld"

/* download progress in each 10 second window must be at
   min_download_speed_mibs * 10 seconds or higher.  Catches extremely
   slow download speeds where we may not get to 100 MiB downloaded for a
   while. */
#define FD_SNAPLD_DOWNLOAD_WINDOW_NS  (10L*1000L*1000L*1000L) /* 10 seconds */

#define FD_SNAPLD_RX_BURST            (16UL)                  /* data frags per receive syscall */

/* Adaptive parallel HTTP Range download parameters.

   Every HTTP download starts as a single zero-copy 200 OK stream on
   connection 0.  If the server advertises Accept-Ranges: bytes and the
   snapshot is large enough, snapld measures connection 0's steady rate
   and network-wait duty cycle (fraction of the window spent waiting on
   socket readability with downstream credits available) after
   slow-start.  If snapld is already CPU-bound in recv() or
   downstream-backpressured (network wait < FD_SNAPLD_PAR_MIN_WAIT_PCT),
   or the remaining download will finish within FD_SNAPLD_PAR_MIN_REM_NS
   on its own, snapld stays on the zero-copy single stream forever with
   zero extra sockets, copies, or chunk-turnaround overhead.

   Network-starved streams hand off seamlessly at an aligned future cut
   offset to a parallel Range probe (FD_SNAPLD_PROBE_CONNS connections)
   while connection 0 finishes up to the cut.  If the probe scales
   aggregate published throughput by at least 20%, snapld continues in
   parallel across FD_SNAPLD_CONN_MAX (8) keep-alive connections
   fetching FD_SNAPLD_CHUNK_SZ ranges over a sliding window; otherwise
   it drains the in-flight probe chunks and resumes with a single
   open-ended Range: bytes=<off>- stream to EOF. */
#define FD_SNAPLD_CONN_MAX            (8UL)
#define FD_SNAPLD_PROBE_CONNS         (FD_SNAPLD_CONN_MAX)
#define FD_SNAPLD_CHUNK_SZ            (64UL<<20)
#define FD_SNAPLD_STAGE_MAX           (FD_SNAPLD_CONN_MAX)
#define FD_SNAPLD_CHUNK_RETRY_MAX     (4UL)

#define FD_SNAPLD_PAR_MIN_SZ          (512UL<<20)             /* skip incrementals / small objects */
#define FD_SNAPLD_PAR_WARMUP_NS       (2000L*1000L*1000L)     /* 2.0 s single-stream slow-start warmup */
#define FD_SNAPLD_PAR_SINGLE_NS       (2000L*1000L*1000L)     /* 2.0 s single-stream baseline window */
#define FD_SNAPLD_PAR_PROBE_WARMUP_NS (2500L*1000L*1000L)     /* 2.5 s probe slow-start warmup after handoff */
#define FD_SNAPLD_PAR_PROBE_NS        (2500L*1000L*1000L)     /* 2.5 s probe scaling measurement */
#define FD_SNAPLD_PAR_MIN_WAIT_PCT    (30UL)                  /* <30% net wait: CPU/downstream bound, stay single */
#define FD_SNAPLD_PAR_MIN_REM_NS      (15L*1000L*1000L*1000L) /* <15 s remaining: stay single */
#define FD_SNAPLD_PARKED_POLL_NS      (1000L*1000L)           /* 1 ms sweep of parked workers when busy */

#define FD_SNAPLD_PAR_SINGLE          (0) /* 200 OK zero-copy single stream */
#define FD_SNAPLD_PAR_HANDOFF         (1) /* conn 0 finishing [0, handoff_cut) while workers prefetch */
#define FD_SNAPLD_PAR_PROBING         (2) /* measuring aggregate rate at probe_conns */
#define FD_SNAPLD_PAR_FULL            (3) /* scaling confirmed: up to conn_max workers */
#define FD_SNAPLD_PAR_REVERTING       (4) /* draining in-flight probe chunks before single Range */
#define FD_SNAPLD_PAR_REVERTED        (5) /* single zero-copy open-ended Range: bytes=<off>- */

#define FD_SNAPLD_CHUNK_FREE          (0) /* unassigned window slot */
#define FD_SNAPLD_CHUNK_STREAMING     (1) /* head chunk reading directly into snapld_dc */
#define FD_SNAPLD_CHUNK_STAGING       (2) /* chunk reading into stage_buf */
#define FD_SNAPLD_CHUNK_READY         (3) /* completely buffered in stage_buf */

struct fd_snapld_chunk {
  int   state;      /* FD_SNAPLD_CHUNK_* */
  ulong chunk_idx;  /* logical chunk index */
  ulong off0;       /* inclusive file byte offset */
  ulong off1;       /* exclusive file byte offset */
  ulong received;   /* bytes received so far (includes published prefix on resume) */
  ulong published;  /* bytes already published to snapld_dc */
  uint  stage_idx;  /* staging buffer index [0, stage_max), or UINT_MAX */
  uint  conn_idx;   /* owning connection [0, conn_max), or UINT_MAX */
};
typedef struct fd_snapld_chunk fd_snapld_chunk_t;

struct fd_snapld_conn {
  int  active;   /* 1 while fetching a window slot (or conn 0 during HANDOFF) */
  int  retired;  /* 1 if peer refused this extra worker */
  int  ever_ok;  /* 1 once this worker completed at least one 206 header */
  uint win_idx;  /* window slot index while active, or UINT_MAX */
};
typedef struct fd_snapld_conn fd_snapld_conn_t;

/* The snapld tile is responsible for loading data from the local file
   or from HTTP/TCP connections and sending it to the snapdc tile for
   later decompression. */

typedef struct fd_snapld_tile {

  struct {
    char path[ PATH_MAX ];
    uint min_download_speed_mibs;
  } config;

  int   state;
  int   pipeline_ready;
  int   load_full;
  int   load_file;
  int   sent_meta;
  int   is_redirect;
  ulong gossip_slot;
  ulong file_sz;

  ulong  bytes_in_batch;
  double download_speed_mibs;
  long   start_batch;
  long   end_batch;

  ulong  bytes_in_window;
  ulong  min_bytes_in_window;
  long   window_deadline;

  int local_full_fd;
  int local_incr_fd;

  ulong   waker_client_idx;
  ulong * waker_fseq;
  int     waker_pending;       /* 1 if waker fired in parallel mode and has not been rearmed yet */
  long    last_parked_poll_ns;

  fd_clock_tile_t clock[1];

  fd_sshttp_t * sshttp[ FD_SNAPLD_CONN_MAX ];

  /* Adaptive parallel Range download configuration (defaults set in
     unprivileged_init; overridable directly in unit tests). */
  ulong conn_max;
  ulong probe_conns;
  ulong chunk_sz;
  ulong par_min_sz;
  long  par_warmup_ns;
  long  par_single_ns;
  long  par_probe_warmup_ns;
  long  par_probe_ns;
  ulong par_min_wait_pct;
  long  par_min_rem_ns;

  /* Adaptive parallel Range download runtime state */
  int   par_phase;
  int   probe_eligible;
  int   handoff_retried;       /* 1 if conn 0 retried via Range during PAR_HANDOFF */
  ulong active_conn_limit;
  ulong total_sz;
  ulong total_chunks;
  ulong stream_published;      /* exact total payload bytes published to snapld_dc */
  ulong handoff_cut;           /* byte offset where conn 0 stops during PAR_HANDOFF */
  ulong publish_chunk;
  ulong revert_frontier_chunk; /* exclusive chunk bound drained during PAR_REVERTING */
  ulong retries;

  long  single_start_ns;
  long  single_mark_ns;
  ulong single_mark_bytes;
  long  single_net_wait_ns;    /* time spent EAGAIN/rx_parked during [single_mark_ns, now] */
  long  single_wait_since;     /* start of current EAGAIN/rx_parked wait, or 0 if active */
  ulong rate_1_bps;

  long  probe_start_ns;
  long  probe_mark_ns;
  ulong probe_mark_bytes;

  fd_ip4_port_t dl_addr;
  char          dl_hostname[ FD_FQDN_BUF_MAX ];
  int           dl_is_https;
  char          dl_path[ PATH_MAX ];
  ulong         dl_path_len;

  fd_snapld_conn_t  conn  [ FD_SNAPLD_CONN_MAX ];
  fd_snapld_chunk_t window[ FD_SNAPLD_CONN_MAX ];

  uchar * stage_buf;
  uint    stage_free[ FD_SNAPLD_STAGE_MAX ];
  uint    stage_free_cnt;

  struct {
    void const * base;
  } in_rd;

  struct {
    fd_wksp_t * mem;
    ulong       chunk0;
    ulong       wmark;
    ulong       chunk;
    ulong       mtu;
  } out_dc;

} fd_snapld_tile_t;

static inline ulong
snapld_conn_cnt( fd_topo_tile_t const * tile ) {
  return tile->snapld.parallel_downloads ? FD_SNAPLD_CONN_MAX : 1UL;
}

static inline ulong
snapld_stage_sz( fd_topo_tile_t const * tile ) {
  return tile->snapld.parallel_downloads ? (FD_SNAPLD_STAGE_MAX*FD_SNAPLD_CHUNK_SZ) : 0UL;
}

static ulong
scratch_align( void ) {
  ulong a = alignof(fd_snapld_tile_t);
  a = fd_ulong_max( a, fd_sshttp_align()       );
  a = fd_ulong_max( a, fd_alloc_align()        );
  a = fd_ulong_max( a, FD_SHMEM_NORMAL_PAGE_SZ );
  return a;
}

static ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong conn_cnt = snapld_conn_cnt( tile );
  ulong stage_sz = snapld_stage_sz( tile );
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_snapld_tile_t), sizeof(fd_snapld_tile_t) );
  for( ulong i=0UL; i<conn_cnt; i++ ) {
    l = FD_LAYOUT_APPEND( l, fd_sshttp_align(),       fd_sshttp_footprint()    );
  }
  l = FD_LAYOUT_APPEND( l, fd_alloc_align(),          fd_alloc_footprint()     );
  if( stage_sz ) {
    l = FD_LAYOUT_APPEND( l, FD_SHMEM_NORMAL_PAGE_SZ, stage_sz                 );
  }
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static inline int
is_parallel_phase( int phase ) {
  return phase==FD_SNAPLD_PAR_HANDOFF ||
         phase==FD_SNAPLD_PAR_PROBING ||
         phase==FD_SNAPLD_PAR_FULL    ||
         phase==FD_SNAPLD_PAR_REVERTING;
}

static inline void
rearm_waker_if_pending( fd_snapld_tile_t * ctx ) {
  if( FD_UNLIKELY( ctx->waker_pending ) ) {
    fd_waker_client_rearm( ctx->waker_client_idx );
    ctx->waker_pending = 0;
  }
}

static void
reset_window_and_stage( fd_snapld_tile_t * ctx ) {
  ulong conn_max = ctx->conn_max ? ctx->conn_max : 1UL;
  FD_TEST( conn_max<=FD_SNAPLD_CONN_MAX );
  for( ulong i=0UL; i<conn_max; i++ ) {
    ctx->window[ i ] = (fd_snapld_chunk_t){ .state = FD_SNAPLD_CHUNK_FREE, .stage_idx = UINT_MAX, .conn_idx = UINT_MAX };
  }
  ulong stage_max = (conn_max>1UL && ctx->stage_buf) ? conn_max : 0UL;
  ctx->stage_free_cnt = (uint)stage_max;
  for( ulong i=0UL; i<stage_max; i++ ) {
    ctx->stage_free[ i ] = (uint)(stage_max - 1UL - i);
  }
}

static void
reset_download_state( fd_snapld_tile_t * ctx ) {
  ctx->par_phase             = FD_SNAPLD_PAR_SINGLE;
  ctx->probe_eligible        = 0;
  ctx->handoff_retried       = 0;
  ctx->active_conn_limit     = 1UL;
  ctx->total_sz              = 0UL;
  ctx->total_chunks          = 0UL;
  ctx->stream_published      = 0UL;
  ctx->handoff_cut           = 0UL;
  ctx->publish_chunk         = 0UL;
  ctx->revert_frontier_chunk = 0UL;
  ctx->retries               = 0UL;
  ctx->single_start_ns       = 0L;
  ctx->single_mark_ns        = 0L;
  ctx->single_mark_bytes     = 0UL;
  ctx->single_net_wait_ns    = 0L;
  ctx->single_wait_since     = 0L;
  ctx->rate_1_bps            = 0UL;
  ctx->probe_start_ns        = 0L;
  ctx->probe_mark_ns         = 0L;
  ctx->probe_mark_bytes      = 0UL;
  ctx->last_parked_poll_ns   = 0L;
  ctx->dl_path[ 0 ]          = '\0';
  ctx->dl_path_len           = 0UL;

  ulong conn_max = ctx->conn_max ? ctx->conn_max : 1UL;
  for( ulong i=0UL; i<conn_max; i++ ) {
    ctx->conn[ i ] = (fd_snapld_conn_t){ .win_idx = UINT_MAX };
  }
  reset_window_and_stage( ctx );
}

static void
cancel_all( fd_snapld_tile_t * ctx ) {
  ulong conn_max = ctx->conn_max ? ctx->conn_max : 1UL;
  for( ulong i=0UL; i<conn_max; i++ ) {
    if( ctx->sshttp[ i ] ) fd_sshttp_cancel( ctx->sshttp[ i ] );
  }
  rearm_waker_if_pending( ctx );
  reset_download_state( ctx );
}

static uint
stage_alloc( fd_snapld_tile_t * ctx ) {
  FD_TEST( ctx->stage_free_cnt>0U );
  return ctx->stage_free[ --ctx->stage_free_cnt ];
}

static void
stage_free( fd_snapld_tile_t * ctx,
            uint               stage_idx ) {
  FD_TEST( stage_idx<FD_SNAPLD_STAGE_MAX );
  FD_TEST( ctx->stage_free_cnt<FD_SNAPLD_STAGE_MAX );
  ctx->stage_free[ ctx->stage_free_cnt++ ] = stage_idx;
}

static inline uchar *
stage_buf_ptr( fd_snapld_tile_t * ctx,
               uint               stage_idx ) {
  return ctx->stage_buf + (ulong)stage_idx * ctx->chunk_sz;
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  ulong conn_cnt = snapld_conn_cnt( tile );
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_snapld_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_snapld_tile_t), sizeof(fd_snapld_tile_t) );
  for( ulong i=0UL; i<FD_SNAPLD_CONN_MAX; i++ ) ctx->sshttp[ i ] = NULL;
  for( ulong i=0UL; i<conn_cnt; i++ ) {
    void * _sshttp  = FD_SCRATCH_ALLOC_APPEND( l, fd_sshttp_align(), fd_sshttp_footprint() );
    ctx->sshttp[ i ] = fd_sshttp_join( fd_sshttp_new( _sshttp, FD_WAKER_INNER_FD( tile->waker_client_idx ) ) );
    FD_TEST( ctx->sshttp[ i ] );
  }
  ulong full_slot = ULONG_MAX;
  ulong incr_slot = ULONG_MAX;
  int full_is_zstd = 0;
  int incr_is_zstd = 0;
  char full_path[ PATH_MAX ] = { 0 };
  char incr_path[ PATH_MAX ] = { 0 };
  uchar full_snapshot_hash[ FD_HASH_FOOTPRINT ] = { 0 };
  uchar incr_snapshot_hash[ FD_HASH_FOOTPRINT ] = { 0 };
  ctx->local_full_fd = -1;
  ctx->local_incr_fd = -1;
  /* fd_ssarchive_latest_best needs to be invoked here, irrespective
     of whether snapct may do the same, because this information is
     needed here during privileged_init. */
  int found = 0==fd_ssarchive_latest_best( tile->snapld.snapshots_path,
                                           tile->snapld.incremental_snapshots,
                                           fd_wfs_configured( tile->snapld.wfs_slot,
                                                              tile->snapld.wfs_hash_is_zero,
                                                              (ulong)tile->snapld.wfs_shred_version )
                                             ? tile->snapld.wfs_slot : 0UL,
                                           &full_slot,         &incr_slot,
                                           full_path,          incr_path,
                                           &full_is_zstd,      &incr_is_zstd,
                                           full_snapshot_hash, incr_snapshot_hash );

  if( FD_LIKELY( found ) ) {
    FD_TEST( full_slot!=ULONG_MAX );

    ctx->local_full_fd = open( full_path, O_RDONLY|O_CLOEXEC|O_NONBLOCK );
    if( FD_UNLIKELY( -1==ctx->local_full_fd ) ) FD_LOG_ERR(( "open() failed `%s` (%i-%s)", full_path, errno, fd_io_strerror( errno ) ));
    posix_fadvise( ctx->local_full_fd, 0L, 0L, POSIX_FADV_SEQUENTIAL );

    if( FD_LIKELY( incr_slot!=ULONG_MAX ) ) {
      ctx->local_incr_fd = open( incr_path, O_RDONLY|O_CLOEXEC|O_NONBLOCK );
      if( FD_UNLIKELY( -1==ctx->local_incr_fd ) ) FD_LOG_ERR(( "open() failed `%s` (%i-%s)", incr_path, errno, fd_io_strerror( errno ) ));
      posix_fadvise( ctx->local_incr_fd, 0L, 0L, POSIX_FADV_SEQUENTIAL );
    }
  }

  /* Load CA trust store while we still have filesystem access (before
     seccomp sandbox locks down).  Only connection 0 handles HTTPS. */
  fd_sshttp_load_ca_store( ctx->sshttp[ 0 ] );
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  if( FD_UNLIKELY( out_fds_cnt<6UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0;
  out_fds[ out_cnt++ ] = 2UL; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) ) {
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd();
  }
  out_fds[ out_cnt++ ] = FD_WAKER_OUTER_FD;                           /* waker outer epoll fd (rearm) */
  out_fds[ out_cnt++ ] = FD_WAKER_INNER_FD( tile->waker_client_idx ); /* waker inner epoll fd */

  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_snapld_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_snapld_tile_t), sizeof(fd_snapld_tile_t) );
  if( FD_LIKELY( -1!=ctx->local_full_fd ) ) out_fds[ out_cnt++ ] = ctx->local_full_fd;
  if( FD_LIKELY( -1!=ctx->local_incr_fd ) ) out_fds[ out_cnt++ ] = ctx->local_incr_fd;

  return out_cnt;
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_snapld_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_snapld_tile_t), sizeof(fd_snapld_tile_t) );

  uint epoll_inner_fd = (uint)FD_WAKER_INNER_FD( tile->waker_client_idx );
  uint epoll_outer_fd = (uint)FD_WAKER_OUTER_FD;
  populate_sock_filter_policy_fd_snapld_tile( out_cnt, out, (uint)fd_log_private_logfile_fd(), (uint)ctx->local_full_fd, (uint)ctx->local_incr_fd, epoll_inner_fd, epoll_outer_fd );
  return sock_filter_policy_fd_snapld_tile_instr_cnt;
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  ulong conn_cnt = snapld_conn_cnt( tile );
  ulong stage_sz = snapld_stage_sz( tile );
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_snapld_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_snapld_tile_t), sizeof(fd_snapld_tile_t) );
  for( ulong i=0UL; i<conn_cnt; i++ ) {
    FD_SCRATCH_ALLOC_APPEND( l, fd_sshttp_align(), fd_sshttp_footprint() );
  }
  FD_SCRATCH_ALLOC_APPEND( l, fd_alloc_align(), fd_alloc_footprint() );
  uchar * _stage_buf = stage_sz ? FD_SCRATCH_ALLOC_APPEND( l, FD_SHMEM_NORMAL_PAGE_SZ, stage_sz ) : NULL;

  fd_memcpy( ctx->config.path, tile->snapld.snapshots_path, PATH_MAX );
  ctx->config.min_download_speed_mibs = tile->snapld.min_download_speed_mibs;

  ctx->state          = FD_SNAPSHOT_STATE_IDLE;
  ctx->pipeline_ready = 0;

  ctx->conn_max            = conn_cnt;
  ctx->probe_conns         = FD_SNAPLD_PROBE_CONNS;
  ctx->chunk_sz            = FD_SNAPLD_CHUNK_SZ;
  ctx->par_min_sz          = FD_SNAPLD_PAR_MIN_SZ;
  ctx->par_warmup_ns       = FD_SNAPLD_PAR_WARMUP_NS;
  ctx->par_single_ns       = FD_SNAPLD_PAR_SINGLE_NS;
  ctx->par_probe_warmup_ns = FD_SNAPLD_PAR_PROBE_WARMUP_NS;
  ctx->par_probe_ns        = FD_SNAPLD_PAR_PROBE_NS;
  ctx->par_min_wait_pct    = FD_SNAPLD_PAR_MIN_WAIT_PCT;
  ctx->par_min_rem_ns      = FD_SNAPLD_PAR_MIN_REM_NS;
  ctx->stage_buf           = _stage_buf;
  ctx->waker_pending       = 0;
  reset_download_state( ctx );
  ctx->waker_client_idx = tile->waker_client_idx;
  FD_TEST( ctx->waker_client_idx!=ULONG_MAX );
  ctx->waker_fseq = fd_fseq_join( fd_topo_obj_laddr( topo, tile->waker_fseq_obj_id ) );
  FD_TEST( ctx->waker_fseq );
  fd_clock_tile_init( ctx->clock );

  ctx->download_speed_mibs = 0.0;
  ctx->bytes_in_batch      = 0UL;
  ctx->start_batch         = 0L;
  ctx->end_batch           = 0L;
  ctx->bytes_in_window     = 0UL;
  ctx->window_deadline     = LONG_MAX;
  ctx->min_bytes_in_window = ((ulong)ctx->config.min_download_speed_mibs * (FD_SNAPLD_DOWNLOAD_WINDOW_NS / (ulong)1e9))<<20UL;

  FD_TEST( tile->in_cnt==1UL );
  fd_topo_link_t const * in_link = &topo->links[ tile->in_link_id[ 0 ] ];
  FD_TEST( 0==strcmp( in_link->name, "snapct_ld" ) );
  ctx->in_rd.base = fd_topo_obj_wksp_base( topo, in_link->dcache_obj_id );

  FD_TEST( tile->out_cnt==1UL );
  fd_topo_link_t const * out_link = &topo->links[ tile->out_link_id[ 0 ] ];
  FD_TEST( 0==strcmp( out_link->name, "snapld_dc" ) );
  ctx->out_dc.mem    = fd_topo_obj_wksp_base( topo, out_link->dcache_obj_id );
  ctx->out_dc.chunk0 = fd_dcache_compact_chunk0( ctx->out_dc.mem, out_link->dcache );
  ctx->out_dc.wmark  = fd_dcache_compact_wmark ( ctx->out_dc.mem, out_link->dcache, out_link->mtu );
  ctx->out_dc.chunk  = ctx->out_dc.chunk0;
  ctx->out_dc.mtu    = out_link->mtu;

  FD_TEST( sizeof(fd_ssctrl_meta_t)<=ctx->out_dc.mtu );
  FD_TEST( fd_dcache_compact_next( 0UL, ctx->out_dc.mtu, 0UL, ULONG_MAX )*FD_CHUNK_SZ==ctx->out_dc.mtu );

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));
}

static int
should_shutdown( fd_snapld_tile_t * ctx ) {
  return ctx->state==FD_SNAPSHOT_STATE_SHUTDOWN;
}

static void
during_housekeeping( fd_snapld_tile_t * ctx ) {
  if( FD_UNLIKELY( fd_clock_tile_recal_due( ctx->clock ) ) ) fd_clock_tile_recal( ctx->clock );
}

static int
head_has_buffered( fd_snapld_tile_t const * ctx ) {
  if( !is_parallel_phase( ctx->par_phase ) || ctx->par_phase==FD_SNAPLD_PAR_HANDOFF ) return 0;
  fd_snapld_chunk_t const * h = &ctx->window[ ctx->publish_chunk % ctx->conn_max ];
  return (h->state==FD_SNAPLD_CHUNK_STAGING || h->state==FD_SNAPLD_CHUNK_READY) &&
         (h->published<h->received || h->state==FD_SNAPLD_CHUNK_READY);
}

static long
next_deadline( fd_snapld_tile_t * ctx ) {
  if( FD_LIKELY( ctx->state!=FD_SNAPSHOT_STATE_PROCESSING || ctx->load_file ) ) return LONG_MAX;
  if( FD_UNLIKELY( ctx->waker_pending || head_has_buffered( ctx ) ) ) return 0L;
  long  next     = ctx->window_deadline;
  ulong conn_cnt = is_parallel_phase( ctx->par_phase ) ? ctx->conn_max : 1UL;
  for( ulong i=0UL; i<conn_cnt; i++ ) {
    if( ctx->sshttp[ i ] ) next = fd_long_min( next, fd_sshttp_deadline( ctx->sshttp[ i ] ) );
  }
  return next==LONG_MAX ? LONG_MAX : fd_clock_tile_wallclock_to_tickcount( ctx->clock, next );
}

static void
metrics_write( fd_snapld_tile_t * ctx ) {
  FD_MGAUGE_SET( SNAPLD, STREAM_STATE,     (ulong)(ctx->state) );
}

static void
transition_malformed( fd_snapld_tile_t *  ctx,
                      fd_stem_context_t * stem ) {
  if( FD_UNLIKELY( ctx->state==FD_SNAPSHOT_STATE_ERROR ) ) return;
  ctx->state = FD_SNAPSHOT_STATE_ERROR;
  fd_stem_publish( stem, 0UL, FD_SNAPSHOT_MSG_CTRL_ERROR, 0UL, 0UL, 0UL, 0UL, 0UL );
}

static int
check_download_progress( fd_snapld_tile_t *  ctx,
                         fd_stem_context_t * stem,
                         int                 downloading,
                         long                now ) {
  if( FD_UNLIKELY( ctx->window_deadline==LONG_MAX && downloading ) ) {
    ctx->window_deadline = now + FD_SNAPLD_DOWNLOAD_WINDOW_NS;
    ctx->bytes_in_window = 0UL;
  }

  if( FD_UNLIKELY( now>ctx->window_deadline ) ) {
    if( FD_UNLIKELY( ctx->bytes_in_window<ctx->min_bytes_in_window ) ) {
      /* cancel the download if the download progress speed in the last
         window is less than the minimum download speed. */
      double download_speed_mibs = (double)ctx->bytes_in_window / (double)(FD_SNAPLD_DOWNLOAD_WINDOW_NS / 1e9) / (double)(1<<20UL);
      FD_LOG_WARNING(( "download progress of %.2f MiB/s in the last %lu seconds for %s snapshot "
                       "is below the minimum download speed %u MiB/s, cancelling download",
                       download_speed_mibs, FD_SNAPLD_DOWNLOAD_WINDOW_NS / (ulong)1e9,
                       ctx->load_full ? "full" : "incremental", ctx->config.min_download_speed_mibs ));
      transition_malformed( ctx, stem );
      cancel_all( ctx );
      return -1;
    }
    ctx->window_deadline = now + FD_SNAPLD_DOWNLOAD_WINDOW_NS;
    ctx->bytes_in_window = 0UL;
  }
  return 0;
}

static int
check_batch_speed( fd_snapld_tile_t *  ctx,
                   fd_stem_context_t * stem,
                   ulong               data_len ) {
  ctx->bytes_in_batch += data_len;
  if( ctx->bytes_in_batch>=(100UL<<20) ) {
    ctx->end_batch = fd_clock_tile_now( ctx->clock );
    /* as a precaution, make sure elapsed_batch is positive
       and larger than zero (to avoid division by zero). */
    long elapsed_batch = fd_long_if( ctx->end_batch > ctx->start_batch, ctx->end_batch - ctx->start_batch, 1L );
    /* download speed in MiB/s = bytes/nanoseconds * 1e9/(1 second) * 1/(1MiB = 1<<20UL) = 1e9/(1024*1024) ~= 954 */
    ctx->download_speed_mibs = (double)(ctx->bytes_in_batch*954) / (double)elapsed_batch;
    if( FD_UNLIKELY( ctx->download_speed_mibs<ctx->config.min_download_speed_mibs ) ) {
      FD_LOG_WARNING(( "download speed %.2f MiB/s on a batch of %lu MiB for %s snapshot is below the minimum threshold %.2f MiB/s. "
                       "cancelling snapshot download",
                       ctx->download_speed_mibs, ctx->bytes_in_batch>>20UL, ctx->load_full ? "full" : "incremental",
                       (double)(ctx->config.min_download_speed_mibs) ));
      transition_malformed( ctx, stem );
      cancel_all( ctx );
      return -1;
    }
    ctx->start_batch    = ctx->end_batch;
    ctx->bytes_in_batch = 0UL;
  }
  return 0;
}

/* rx_iov covers the next burst MTU sized frag slots with at most two
   iovecs, split only at the wrap to chunk0.  Returns the iov count. */

static ulong
rx_iov( fd_snapld_tile_t * ctx,
        struct iovec       iov[ static 2 ],
        ulong              burst ) {
  ulong mtu   = ctx->out_dc.mtu;
  ulong step  = fd_dcache_compact_next( 0UL, mtu, 0UL, ULONG_MAX );
  ulong pre   = fd_ulong_min( burst, (ctx->out_dc.wmark-ctx->out_dc.chunk)/step + 1UL );
  iov[0].iov_base = fd_chunk_to_laddr( ctx->out_dc.mem, ctx->out_dc.chunk );
  iov[0].iov_len  = pre*mtu;
  iov[1].iov_base = fd_chunk_to_laddr( ctx->out_dc.mem, ctx->out_dc.chunk0 );
  iov[1].iov_len  = (burst-pre)*mtu;
  return 1UL + (burst>pre);
}

/* rx_iov_capped clamps rx_iov so a read cannot cross a handoff cut
   boundary. */

static ulong
rx_iov_capped( fd_snapld_tile_t * ctx,
               struct iovec       iov[ static 2 ],
               ulong              burst,
               ulong              max_bytes ) {
  FD_TEST( max_bytes>0UL );
  ulong cnt = rx_iov( ctx, iov, burst );
  if( iov[0].iov_len>=max_bytes ) {
    iov[0].iov_len = max_bytes;
    return 1UL;
  }
  if( cnt==2UL ) {
    ulong rem = max_bytes - iov[0].iov_len;
    if( iov[1].iov_len>rem ) iov[1].iov_len = rem;
  }
  return cnt;
}

/* publish_data publishes sz bytes received via rx_iov as MTU sized
   frags. */

static void
publish_data( fd_snapld_tile_t *  ctx,
              fd_stem_context_t * stem,
              ulong               sz ) {
  ctx->stream_published += sz;
  while( sz ) {
    ulong frag_sz = fd_ulong_min( sz, ctx->out_dc.mtu );
    fd_stem_publish( stem, 0UL, FD_SNAPSHOT_MSG_DATA, ctx->out_dc.chunk, frag_sz, 0UL, 0UL, 0UL );
    ctx->out_dc.chunk = fd_dcache_compact_next( ctx->out_dc.chunk, frag_sz, ctx->out_dc.chunk0, ctx->out_dc.wmark );
    sz -= frag_sz;
  }
}

/* publish_from_buf copies sz bytes (at most FD_SNAPLD_RX_BURST * mtu)
   from a staging buffer into snapld_dc and publishes them. */

static void
publish_from_buf( fd_snapld_tile_t *  ctx,
                  fd_stem_context_t * stem,
                  uchar const *       src,
                  ulong               sz ) {
  struct iovec iov[ 2 ];
  ulong        iov_cnt = rx_iov( ctx, iov, FD_SNAPLD_RX_BURST );
  ulong        rem     = sz;
  for( ulong i=0UL; i<iov_cnt && rem; i++ ) {
    ulong n = fd_ulong_min( rem, iov[ i ].iov_len );
    fd_memcpy( iov[ i ].iov_base, src, n );
    src += n;
    rem -= n;
  }
  FD_TEST( !rem );
  publish_data( ctx, stem, sz );
}

static void
finish_http_download( fd_snapld_tile_t *  ctx,
                      fd_stem_context_t * stem ) {
  FD_LOG_INFO(( "finished downloading %s snapshot", ctx->load_full ? "full" : "incremental" ));
  cancel_all( ctx );
  ctx->state = FD_SNAPSHOT_STATE_FINISHING;
  fd_stem_publish( stem, 0UL, FD_SNAPSHOT_MSG_LOAD_COMPLETE, 0UL, 0UL, 0UL, 0UL, 0UL );
}

/* pick_idle_conn selects a free non-retired connection without
   exceeding active_conn_limit, preferring one with an open HTTP/1.1
   keep-alive socket so TCP cwnd stays warm. */

static ulong
pick_idle_conn( fd_snapld_tile_t const * ctx ) {
  ulong active_cnt = 0UL;
  for( ulong c=0UL; c<ctx->conn_max; c++ ) {
    if( ctx->conn[ c ].active ) active_cnt++;
  }
  if( active_cnt>=ctx->active_conn_limit ) return ULONG_MAX;

  ulong fallback = ULONG_MAX;
  for( ulong c=0UL; c<ctx->conn_max; c++ ) {
    if( ctx->conn[ c ].active || ctx->conn[ c ].retired || !ctx->sshttp[ c ] ) continue;
    if( fd_sshttp_is_keepalive( ctx->sshttp[ c ] ) ) return c;
    if( fallback==ULONG_MAX ) fallback = c;
  }
  return fallback;
}

static ulong
extra_workers_usable( fd_snapld_tile_t const * ctx ) {
  ulong cnt = 0UL;
  for( ulong c=1UL; c<ctx->conn_max; c++ ) {
    if( !ctx->conn[ c ].retired && ctx->sshttp[ c ] ) cnt++;
  }
  return cnt;
}

/* abort_handoff cancels prefetched extra workers when the peer refuses
   Range workers during PAR_HANDOFF.  If conn 0 is still the original
   200 OK full-archive stream, keep it in PAR_SINGLE; if conn 0 was
   already reopened as a bounded [off, handoff_cut-1] retry, replace it
   with an open-ended Range stream in PAR_REVERTED so total-size checks
   and full-length completion remain enforced.  Returns -1 on fatal
   reopen failure, 0 otherwise. */

static int
abort_handoff( fd_snapld_tile_t *  ctx,
               fd_stem_context_t * stem,
               long                now ) {
  int was_retried = ctx->handoff_retried;
  for( ulong c=1UL; c<ctx->conn_max; c++ ) {
    if( ctx->sshttp[ c ] ) fd_sshttp_cancel( ctx->sshttp[ c ] );
    ctx->conn[ c ] = (fd_snapld_conn_t){ .win_idx = UINT_MAX };
  }
  reset_window_and_stage( ctx );
  ctx->probe_eligible    = 0;
  ctx->handoff_retried   = 0;
  ctx->active_conn_limit = 1UL;
  ctx->handoff_cut       = 0UL;

  if( FD_UNLIKELY( was_retried ) ) {
    fd_sshttp_cancel( ctx->sshttp[ 0 ] );
    ctx->conn[ 0 ] = (fd_snapld_conn_t){ .win_idx = UINT_MAX };
    if( FD_UNLIKELY( !ctx->stream_published || ctx->stream_published>=ctx->total_sz ||
                     0!=fd_sshttp_init_range( ctx->sshttp[ 0 ], ctx->dl_addr, ctx->dl_hostname, ctx->dl_is_https,
                                              ctx->dl_path, ctx->dl_path_len,
                                              ctx->stream_published, ULONG_MAX, 0UL, now ) ) ) {
      FD_LOG_WARNING(( "failed to reopen open-ended Range stream at offset %lu after declined handoff", ctx->stream_published ));
      transition_malformed( ctx, stem );
      cancel_all( ctx );
      return -1;
    }
    FD_LOG_INFO(( "parallel snapshot handoff declined after conn 0 retry; resuming open-ended Range at offset %lu", ctx->stream_published ));
    ctx->par_phase        = FD_SNAPLD_PAR_REVERTED;
    ctx->conn[ 0 ].active = 1;
    rearm_waker_if_pending( ctx );
    return 0;
  }

  FD_LOG_INFO(( "parallel snapshot handoff declined by peer; continuing on single stream" ));
  ctx->conn[ 0 ] = (fd_snapld_conn_t){ .active = 1, .ever_ok = 1, .win_idx = UINT_MAX };
  ctx->par_phase = FD_SNAPLD_PAR_SINGLE;
  rearm_waker_if_pending( ctx );
  return 0;
}

/* dispatch_workers assigns idle connections to unassigned chunks in the
   sliding window [publish_chunk, publish_chunk + active_conn_limit).
   During PAR_REVERTING no chunks at or past revert_frontier_chunk are
   dispatched.  Returns -1 if no usable connections remain. */

static int
dispatch_workers( fd_snapld_tile_t * ctx,
                  long               now ) {
  ulong max_chunk = ctx->par_phase==FD_SNAPLD_PAR_REVERTING ? ctx->revert_frontier_chunk : ctx->total_chunks;
  ulong win_end   = fd_ulong_min( ctx->publish_chunk + ctx->active_conn_limit, max_chunk );
  for( ulong k=ctx->publish_chunk; k<win_end; k++ ) {
    uint                wi = (uint)(k % ctx->conn_max);
    fd_snapld_chunk_t * w  = &ctx->window[ wi ];
    if( w->state!=FD_SNAPLD_CHUNK_FREE ) continue;

    /* During PAR_HANDOFF conn 0 still owns snapld_dc up to handoff_cut,
       so even publish_chunk must stage until handoff completes. */
    int direct_head = (k==ctx->publish_chunk) && (ctx->par_phase!=FD_SNAPLD_PAR_HANDOFF);
    if( !direct_head && !ctx->stage_free_cnt ) continue;

    ulong off0      = k * ctx->chunk_sz;
    ulong off1      = fd_ulong_min( off0 + ctx->chunk_sz, ctx->total_sz );
    ulong published = (w->chunk_idx==k && w->off0==off0) ? w->published : 0UL;
    ulong req_start = off0 + published;
    ulong req_end   = off1 - 1UL;
    FD_TEST( req_start<=req_end );

    while( w->state==FD_SNAPLD_CHUNK_FREE ) {
      ulong c = pick_idle_conn( ctx );
      if( c==ULONG_MAX ) break;

      int err;
      if( fd_sshttp_is_keepalive( ctx->sshttp[ c ] ) ) {
        err = fd_sshttp_next_range( ctx->sshttp[ c ], req_start, req_end, now );
      } else {
        err = fd_sshttp_init_range( ctx->sshttp[ c ], ctx->dl_addr, ctx->dl_hostname, ctx->dl_is_https,
                                    ctx->dl_path, ctx->dl_path_len, req_start, req_end, 0UL, now );
      }
      if( FD_UNLIKELY( err ) ) {
        fd_sshttp_cancel( ctx->sshttp[ c ] );
        ctx->conn[ c ].retired = 1;
        continue;
      }

      w->chunk_idx          = k;
      w->off0               = off0;
      w->off1               = off1;
      w->received           = published;
      w->published          = published;
      w->conn_idx           = (uint)c;
      if( direct_head ) {
        w->stage_idx = UINT_MAX;
        w->state     = FD_SNAPLD_CHUNK_STREAMING;
      } else {
        w->stage_idx = stage_alloc( ctx );
        w->state     = FD_SNAPLD_CHUNK_STAGING;
      }
      ctx->conn[ c ].active  = 1;
      ctx->conn[ c ].win_idx = wi;
    }
    if( w->state==FD_SNAPLD_CHUNK_FREE ) break; /* no idle connections left */
  }

  if( ctx->par_phase==FD_SNAPLD_PAR_HANDOFF ) {
    return extra_workers_usable( ctx ) ? 0 : -1;
  }

  int any_usable = 0;
  for( ulong c=0UL; c<ctx->conn_max; c++ ) {
    if( !ctx->conn[ c ].retired && ctx->sshttp[ c ] ) { any_usable = 1; break; }
  }
  return any_usable ? 0 : -1;
}

/* enter_reverted_stream closes parallel workers after all in-flight
   probe chunks have drained and opens a single zero-copy open-ended
   Range: bytes=<revert_off>- stream to EOF on conn 0.  Returns 1 if
   transitioned (or finished), -1 on error. */

static int
enter_reverted_stream( fd_snapld_tile_t *  ctx,
                       fd_stem_context_t * stem,
                       long                now ) {
  if( ctx->publish_chunk>=ctx->total_chunks ) {
    finish_http_download( ctx, stem );
    return 1;
  }

  ulong revert_off = ctx->publish_chunk * ctx->chunk_sz;
  FD_TEST( revert_off==ctx->stream_published );

  for( ulong c=1UL; c<ctx->conn_max; c++ ) {
    if( ctx->sshttp[ c ] ) fd_sshttp_cancel( ctx->sshttp[ c ] );
    ctx->conn[ c ] = (fd_snapld_conn_t){ .win_idx = UINT_MAX };
  }
  for( ulong i=0UL; i<ctx->conn_max; i++ ) {
    FD_TEST( ctx->window[ i ].state==FD_SNAPLD_CHUNK_FREE );
  }
  ctx->conn[ 0 ] = (fd_snapld_conn_t){ .win_idx = UINT_MAX };

  int err;
  if( fd_sshttp_is_keepalive( ctx->sshttp[ 0 ] ) ) {
    err = fd_sshttp_next_range( ctx->sshttp[ 0 ], revert_off, ULONG_MAX, now );
  } else {
    fd_sshttp_cancel( ctx->sshttp[ 0 ] );
    err = fd_sshttp_init_range( ctx->sshttp[ 0 ], ctx->dl_addr, ctx->dl_hostname, ctx->dl_is_https,
                                ctx->dl_path, ctx->dl_path_len, revert_off, ULONG_MAX, 0UL, now );
  }
  if( FD_UNLIKELY( err ) ) {
    FD_LOG_WARNING(( "failed to open single-stream Range resume at offset %lu", revert_off ));
    transition_malformed( ctx, stem );
    cancel_all( ctx );
    return -1;
  }
  ctx->par_phase         = FD_SNAPLD_PAR_REVERTED;
  ctx->active_conn_limit = 1UL;
  ctx->conn[ 0 ].active  = 1;
  rearm_waker_if_pending( ctx );
  return 1;
}

/* maybe_start_handoff evaluates single-stream throughput and network
   starvation after warmup, transitioning network-bound Range-capable
   streams into PAR_HANDOFF. */

static void
maybe_start_handoff( fd_snapld_tile_t *  ctx,
                     fd_stem_context_t * stem,
                     long                now ) {
  if( !ctx->probe_eligible ) return;
  if( !ctx->single_mark_ns ) {
    if( now - ctx->single_start_ns >= ctx->par_warmup_ns ) {
      ctx->single_mark_ns     = now;
      ctx->single_mark_bytes  = ctx->stream_published;
      ctx->single_net_wait_ns = 0L;
      ctx->single_wait_since  = 0L;
    }
    return;
  }
  if( now - ctx->single_mark_ns < ctx->par_single_ns ) return;

  long  dt_ns        = fd_long_max( now - ctx->single_mark_ns, 1L );
  ulong dbytes       = ctx->stream_published - ctx->single_mark_bytes;
  ulong rate_1_bps   = (ulong)(((__uint128_t)dbytes * 1000000000UL) / (ulong)dt_ns);
  long  net_wait_ns  = fd_long_min( ctx->single_net_wait_ns, dt_ns );
  ulong net_wait_pct = (ulong)(((__uint128_t)net_wait_ns * 100UL) / (ulong)dt_ns);
  ulong rem_bytes    = ctx->total_sz > ctx->stream_published ? ctx->total_sz - ctx->stream_published : 0UL;
  int   short_rem    = rate_1_bps > 0UL &&
                       ((__uint128_t)rem_bytes * 1000000000UL < (__uint128_t)rate_1_bps * (ulong)ctx->par_min_rem_ns);
  ctx->probe_eligible = 0;

  /* Leave ~0.5 s of zero-copy lead on conn 0 (clamped to [chunk_sz,
     2*chunk_sz] so both slow links and high-RTT links finish extra
     worker handshakes behind conn 0 without stalling). */
  ulong lead      = fd_ulong_min( fd_ulong_max( ctx->chunk_sz, rate_1_bps / 2UL ), 2UL * ctx->chunk_sz );
  ulong cut_chunk = (ctx->stream_published + lead + ctx->chunk_sz - 1UL) / ctx->chunk_sz;
  if( net_wait_pct<ctx->par_min_wait_pct || short_rem || cut_chunk+4UL>ctx->total_chunks ) {
    FD_LOG_INFO(( "single-stream snapshot download at %.1f MiB/s (net_wait=%lu%%); keeping single connection",
                  (double)rate_1_bps / (double)(1UL<<20), net_wait_pct ));
    return;
  }

  ctx->rate_1_bps        = rate_1_bps;
  ctx->par_phase         = FD_SNAPLD_PAR_HANDOFF;
  ctx->handoff_cut       = cut_chunk * ctx->chunk_sz;
  ctx->publish_chunk     = cut_chunk;
  ctx->active_conn_limit = fd_ulong_min( ctx->probe_conns, ctx->conn_max );
  ctx->conn[ 0 ]         = (fd_snapld_conn_t){ .active = 1, .ever_ok = 1, .win_idx = UINT_MAX };
  FD_LOG_INFO(( "single-stream snapshot download at %.1f MiB/s (net_wait=%lu%%); probing %lu parallel Range connections from offset %lu",
                (double)rate_1_bps / (double)(1UL<<20), net_wait_pct, ctx->active_conn_limit, ctx->handoff_cut ));
  if( FD_UNLIKELY( dispatch_workers( ctx, now ) ) ) {
    abort_handoff( ctx, stem, now );
  }
}

/* parallel_rx_bytes returns total unique payload bytes received across
   all parallel connections (already published plus staged ahead), so
   probe throughput is not distorted by head-of-line chunk blocking. */

static ulong
parallel_rx_bytes( fd_snapld_tile_t const * ctx ) {
  ulong total = ctx->stream_published;
  for( ulong i=0UL; i<ctx->conn_max; i++ ) {
    fd_snapld_chunk_t const * w = &ctx->window[ i ];
    if( w->state==FD_SNAPLD_CHUNK_STAGING || w->state==FD_SNAPLD_CHUNK_READY ) {
      total += w->received - w->published;
    }
  }
  return total;
}

/* maybe_decide_probe compares parallel aggregate receive throughput
   against the single-stream baseline after the first cold-start wave
   (or 2x warmup cap) and either continues in PAR_FULL or reverts to a
   single open-ended Range stream.  Returns -1 on fatal dispatch error,
   1 if reverted/finished immediately, 0 otherwise. */

static int
maybe_decide_probe( fd_snapld_tile_t *  ctx,
                    fd_stem_context_t * stem,
                    long                now ) {
  if( ctx->par_phase!=FD_SNAPLD_PAR_PROBING ) return 0;
  if( !ctx->probe_mark_ns ) {
    ulong cut_chunk = ctx->handoff_cut / ctx->chunk_sz;
    int   wave_done = ctx->publish_chunk >= cut_chunk + ctx->active_conn_limit;
    long  elapsed   = now - ctx->probe_start_ns;
    if( (elapsed >= ctx->par_probe_warmup_ns && wave_done) ||
        elapsed >= 2L * ctx->par_probe_warmup_ns ) {
      ctx->probe_mark_ns    = now;
      ctx->probe_mark_bytes = parallel_rx_bytes( ctx );
    }
    return 0;
  }
  if( now - ctx->probe_mark_ns < ctx->par_probe_ns ) return 0;

  long  dt_ns        = fd_long_max( now - ctx->probe_mark_ns, 1L );
  ulong rx_now       = parallel_rx_bytes( ctx );
  ulong dbytes       = rx_now > ctx->probe_mark_bytes ? rx_now - ctx->probe_mark_bytes : 0UL;
  ulong rate_par_bps = (ulong)(((__uint128_t)dbytes * 1000000000UL) / (ulong)dt_ns);

  if( (__uint128_t)rate_par_bps * 100UL >= (__uint128_t)ctx->rate_1_bps * 120UL ) {
    ctx->par_phase         = FD_SNAPLD_PAR_FULL;
    ctx->active_conn_limit = ctx->conn_max;
    FD_LOG_INFO(( "parallel snapshot probe scaled %.1f -> %.1f MiB/s; using %lu connections",
                  (double)ctx->rate_1_bps / (double)(1UL<<20),
                  (double)rate_par_bps    / (double)(1UL<<20),
                  ctx->active_conn_limit ));
    if( FD_UNLIKELY( dispatch_workers( ctx, now ) ) ) {
      transition_malformed( ctx, stem );
      cancel_all( ctx );
      return -1;
    }
    return 0;
  }

  ulong frontier = ctx->publish_chunk;
  ulong win_end  = fd_ulong_min( ctx->publish_chunk + ctx->conn_max, ctx->total_chunks );
  for( ulong k=ctx->publish_chunk; k<win_end; k++ ) {
    if( ctx->window[ k % ctx->conn_max ].state!=FD_SNAPLD_CHUNK_FREE ) frontier = k + 1UL;
  }
  ctx->revert_frontier_chunk = frontier;
  ctx->par_phase             = FD_SNAPLD_PAR_REVERTING;
  FD_LOG_INFO(( "parallel snapshot probe did not scale (%.1f -> %.1f MiB/s); reverting to single stream at offset %lu",
                (double)ctx->rate_1_bps / (double)(1UL<<20),
                (double)rate_par_bps    / (double)(1UL<<20),
                fd_ulong_min( frontier * ctx->chunk_sz, ctx->total_sz ) ));
  if( ctx->publish_chunk>=ctx->revert_frontier_chunk ) {
    return enter_reverted_stream( ctx, stem, now );
  }
  return 0;
}

/* handle_conn_error handles a worker error in parallel mode.  If an
   extra worker was rejected before ever completing a 206 header (e.g.
   server per-IP connection limit or ignored Range), it is retired and
   its chunk is reassigned to remaining healthy workers.  If all extra
   workers are rejected during PAR_HANDOFF, handoff aborts seamlessly
   back to conn 0's open 200 OK stream.  Returns -1 on fatal error, 1 if
   handoff aborted back to single stream, 0 otherwise. */

static int
handle_conn_error( fd_snapld_tile_t *  ctx,
                   fd_stem_context_t * stem,
                   ulong               c,
                   long                now ) {
  uint                wi = ctx->conn[ c ].win_idx;
  fd_snapld_chunk_t * w  = &ctx->window[ wi ];

  fd_sshttp_cancel( ctx->sshttp[ c ] );
  ctx->conn[ c ].active  = 0;
  ctx->conn[ c ].win_idx = UINT_MAX;
  w->conn_idx            = UINT_MAX;

  if( w->stage_idx!=UINT_MAX ) {
    stage_free( ctx, w->stage_idx );
    w->stage_idx = UINT_MAX;
  }
  w->state    = FD_SNAPLD_CHUNK_FREE;
  w->received = w->published;

  ulong other_usable = 0UL;
  for( ulong i=0UL; i<ctx->conn_max; i++ ) {
    if( i!=c && !ctx->conn[ i ].retired && ctx->sshttp[ i ] ) other_usable++;
  }

  if( c>0UL && !ctx->conn[ c ].ever_ok && other_usable>0UL ) {
    ctx->conn[ c ].retired = 1;
    FD_LOG_INFO(( "retiring parallel snapshot worker %lu (%lu remaining)", c, other_usable ));
  } else {
    ctx->retries++;
    if( FD_UNLIKELY( ctx->retries>FD_SNAPLD_CHUNK_RETRY_MAX ) ) {
      FD_LOG_WARNING(( "HTTP range worker %lu failed after %lu retries for %s snapshot, entering error state",
                       c, ctx->retries, ctx->load_full ? "full" : "incremental" ));
      transition_malformed( ctx, stem );
      cancel_all( ctx );
      return -1;
    }
  }

  if( ctx->par_phase==FD_SNAPLD_PAR_HANDOFF && !extra_workers_usable( ctx ) ) {
    if( FD_UNLIKELY( abort_handoff( ctx, stem, now ) ) ) return -1;
    return 1;
  }

  if( FD_UNLIKELY( dispatch_workers( ctx, now ) ) ) {
    if( ctx->par_phase==FD_SNAPLD_PAR_HANDOFF ) {
      if( FD_UNLIKELY( abort_handoff( ctx, stem, now ) ) ) return -1;
      return 1;
    }
    FD_LOG_WARNING(( "all parallel snapshot workers failed for %s snapshot, entering error state",
                     ctx->load_full ? "full" : "incremental" ));
    transition_malformed( ctx, stem );
    cancel_all( ctx );
    return -1;
  }
  return 0;
}

static int
all_rx_parked( fd_snapld_tile_t const * ctx ) {
  int any_active = 0;
  for( ulong c=0UL; c<ctx->conn_max; c++ ) {
    if( !ctx->conn[ c ].active ) continue;
    any_active = 1;
    if( !fd_sshttp_rx_parked( ctx->sshttp[ c ] ) ) return 0;
  }
  return any_active;
}

static int
emit_http_meta( fd_snapld_tile_t *  ctx,
                fd_stem_context_t * stem,
                uchar *             out,
                ulong               data_len,
                long                now ) {
  fd_sshttp_t * http0 = ctx->sshttp[ 0 ];
  ctx->start_batch = now;
  FD_TEST( sizeof(fd_ssctrl_meta_t)<=ctx->out_dc.mtu );
  fd_ssctrl_meta_t * meta = (fd_ssctrl_meta_t *)out;
  ulong next_chunk = fd_dcache_compact_next( ctx->out_dc.chunk, sizeof(fd_ssctrl_meta_t), ctx->out_dc.chunk0, ctx->out_dc.wmark );
  memmove( fd_chunk_to_laddr( ctx->out_dc.mem, next_chunk ), out, data_len );
  meta->total_sz = fd_sshttp_total_sz( http0 );
  if( FD_UNLIKELY( meta->total_sz==ULONG_MAX || meta->total_sz==0UL ) ) {
    FD_LOG_WARNING(( "HTTP response for %s snapshot is missing Content-Length header", ctx->load_full ? "full" : "incremental" ));
    transition_malformed( ctx, stem );
    cancel_all( ctx );
    return -1;
  }

  /* Populate resolved redirect fields in META */
  meta->resolved_slot    = ULONG_MAX;
  meta->resolved_name[0] = '\0';
  fd_memset( meta->resolved_hash, 0, FD_HASH_FOOTPRINT );

  if( ctx->is_redirect ) {
    char const * resolved_name = fd_sshttp_snapshot_name( http0 );
    if( FD_UNLIKELY( !resolved_name || resolved_name[0]=='\0' ) ) {
      FD_LOG_WARNING(( "redirect-based download did not resolve to a snapshot filename for %s snapshot",
                       ctx->load_full ? "full" : "incremental" ));
      transition_malformed( ctx, stem );
      cancel_all( ctx );
      return -1;
    }
    int is_full_filename = !strncmp( resolved_name, "snapshot-", 9 );
    if( FD_UNLIKELY( is_full_filename!=ctx->load_full ) ) {
      FD_LOG_WARNING(( "resolved snapshot type mismatch: expected %s but got %s filename `%s`",
                       ctx->load_full ? "full" : "incremental", is_full_filename ? "full" : "incremental", resolved_name ));
      transition_malformed( ctx, stem );
      cancel_all( ctx );
      return -1;
    }
    ulong resolved_slot = fd_sshttp_resolved_slot( http0 );
    if( FD_UNLIKELY( resolved_slot<ctx->gossip_slot ) ) {
      FD_LOG_WARNING(( "resolved snapshot slot %lu is older than gossip slot %lu for %s snapshot, rejecting",
                       resolved_slot, ctx->gossip_slot, ctx->load_full ? "full" : "incremental" ));
      transition_malformed( ctx, stem );
      cancel_all( ctx );
      return -1;
    }
    if( FD_UNLIKELY( resolved_slot>=FD_SSPEER_PLAUSIBLE_MAX_SLOT ) ) {
      FD_LOG_WARNING(( "resolved snapshot slot %lu exceeds plausibility bound for %s snapshot, rejecting",
                       resolved_slot, ctx->load_full ? "full" : "incremental" ));
      transition_malformed( ctx, stem );
      cancel_all( ctx );
      return -1;
    }
    meta->resolved_slot = resolved_slot;
    fd_memcpy( meta->resolved_hash, fd_sshttp_resolved_hash( http0 ), FD_HASH_FOOTPRINT );
    fd_cstr_ncpy( meta->resolved_name, resolved_name, PATH_MAX );
    FD_LOG_INFO(( "redirect resolved to `%s` (slot %lu) for %s snapshot",
                  resolved_name, resolved_slot, ctx->load_full ? "full" : "incremental" ));
  }

  ctx->sent_meta = 1;
  fd_stem_publish( stem, 0UL, FD_SNAPSHOT_MSG_META, ctx->out_dc.chunk, sizeof(fd_ssctrl_meta_t), 0UL, 0UL, 0UL );
  ctx->out_dc.chunk = next_chunk;

  /* Record resolved target (after redirects) for potential adaptive
     parallel fan-out once single-stream throughput is measured. */
  ctx->total_sz     = meta->total_sz;
  ctx->total_chunks = ctx->chunk_sz ? (ctx->total_sz + ctx->chunk_sz - 1UL) / ctx->chunk_sz : 1UL;
  ctx->dl_addr      = fd_sshttp_addr( http0 );
  char const * resolved_path = fd_sshttp_path( http0, &ctx->dl_path_len );
  FD_TEST( ctx->dl_path_len<sizeof(ctx->dl_path) );
  fd_memcpy( ctx->dl_path, resolved_path, ctx->dl_path_len+1UL );

  ctx->probe_eligible  = ctx->load_full &&
                         !ctx->dl_is_https &&
                         fd_sshttp_accepts_ranges( http0 ) &&
                         ctx->chunk_sz>0UL &&
                         ctx->total_sz>=ctx->par_min_sz &&
                         ctx->total_chunks>=4UL &&
                         ctx->conn_max>1UL &&
                         ctx->stage_buf!=NULL;
  ctx->single_start_ns = now;
  return 0;
}

/* complete_head_chunk finalizes a finished head chunk, advances
   publish_chunk, and either completes the download, switches to
   PAR_REVERTED, or dispatches the next chunk.  Returns 1 if the
   download finished or reverted/errored (caller must return), 0
   otherwise. */

static int
complete_head_chunk( fd_snapld_tile_t *  ctx,
                     fd_stem_context_t * stem,
                     fd_snapld_chunk_t * h,
                     long                now ) {
  if( h->stage_idx!=UINT_MAX ) {
    stage_free( ctx, h->stage_idx );
    h->stage_idx = UINT_MAX;
  }
  if( h->conn_idx!=UINT_MAX ) {
    ctx->conn[ h->conn_idx ].active  = 0;
    ctx->conn[ h->conn_idx ].win_idx = UINT_MAX;
    h->conn_idx                      = UINT_MAX;
  }
  h->state = FD_SNAPLD_CHUNK_FREE;
  ctx->publish_chunk++;

  if( FD_UNLIKELY( ctx->publish_chunk>=ctx->total_chunks ) ) {
    finish_http_download( ctx, stem );
    return 1;
  }
  if( FD_UNLIKELY( ctx->par_phase==FD_SNAPLD_PAR_REVERTING &&
                   ctx->publish_chunk>=ctx->revert_frontier_chunk ) ) {
    return enter_reverted_stream( ctx, stem, now )!=0;
  }
  if( FD_UNLIKELY( dispatch_workers( ctx, now ) ) ) {
    transition_malformed( ctx, stem );
    cancel_all( ctx );
    return 1;
  }
  return 0;
}

static void
after_credit_parallel( fd_snapld_tile_t *  ctx,
                       fd_stem_context_t * stem,
                       int *               charge_busy,
                       long                now ) {
  int fired = fd_fseq_query( ctx->waker_fseq )==1UL;
  if( FD_LIKELY( !fired && all_rx_parked( ctx ) && !head_has_buffered( ctx ) ) ) {
    check_download_progress( ctx, stem, 1, now );
    rearm_waker_if_pending( ctx );
    return;
  }
  if( FD_LIKELY( fired ) ) {
    fd_fseq_update( ctx->waker_fseq, 0UL );
    ctx->waker_pending = 1;
  }

  /* Sweep parked workers when waker fired or at least every 1 ms while
     another socket keeps snapld busy so parked sockets never starve. */
  int poll_parked = fired || (now - ctx->last_parked_poll_ns >= FD_SNAPLD_PARKED_POLL_NS);
  if( poll_parked ) ctx->last_parked_poll_ns = now;

  int any_downloading = 0;

  /* 0. During PAR_HANDOFF, conn 0 streams the remaining [0, handoff_cut)
     zero-copy directly into snapld_dc while extra workers prefetch
     chunks starting at handoff_cut. */
  if( ctx->par_phase==FD_SNAPLD_PAR_HANDOFF ) {
    if( poll_parked || !fd_sshttp_rx_parked( ctx->sshttp[ 0 ] ) ) {
      ulong rem = ctx->handoff_cut - ctx->stream_published;
      FD_TEST( rem>0UL );
      struct iovec iov[ 2 ];
      ulong iov_cnt     = rx_iov_capped( ctx, iov, FD_SNAPLD_RX_BURST, rem );
      ulong data_len    = 0UL;
      int   downloading = 0;
      int   res         = fd_sshttp_advance( ctx->sshttp[ 0 ], iov, iov_cnt, &data_len, &downloading, now );
      any_downloading  |= downloading;
      switch( res ) {
        case FD_SSHTTP_ADVANCE_AGAIN:
          break;
        case FD_SSHTTP_ADVANCE_DATA:
          if( FD_UNLIKELY( ctx->handoff_retried &&
                           (!fd_sshttp_is_range_response( ctx->sshttp[ 0 ] ) ||
                            fd_sshttp_total_sz( ctx->sshttp[ 0 ] )!=ctx->total_sz) ) ) {
            FD_LOG_WARNING(( "snapshot size changed during handoff retry (%lu != %lu), cancelling",
                             fd_sshttp_total_sz( ctx->sshttp[ 0 ] ), ctx->total_sz ));
            transition_malformed( ctx, stem );
            cancel_all( ctx );
            return;
          }
          ctx->bytes_in_window += data_len;
          if( FD_UNLIKELY( -1==check_download_progress( ctx, stem, downloading, now ) ) ) return;
          if( FD_LIKELY( data_len ) ) {
            publish_data( ctx, stem, data_len );
            if( FD_UNLIKELY( -1==check_batch_speed( ctx, stem, data_len ) ) ) return;
          }
          *charge_busy = 1;
          if( FD_UNLIKELY( ctx->stream_published>=ctx->handoff_cut ) ) {
            FD_TEST( ctx->stream_published==ctx->handoff_cut );
            fd_sshttp_cancel( ctx->sshttp[ 0 ] );
            ctx->conn[ 0 ].active = 0;
            ctx->par_phase        = FD_SNAPLD_PAR_PROBING;
            ctx->probe_start_ns   = now;
            ctx->probe_mark_ns    = 0L;
            ctx->probe_mark_bytes = 0UL;
            if( FD_UNLIKELY( dispatch_workers( ctx, now ) ) ) {
              transition_malformed( ctx, stem );
              cancel_all( ctx );
              return;
            }
          }
          break;
        case FD_SSHTTP_ADVANCE_DONE:
          if( FD_LIKELY( ctx->stream_published==ctx->handoff_cut ) ) {
            fd_sshttp_cancel( ctx->sshttp[ 0 ] );
            ctx->conn[ 0 ].active = 0;
            ctx->par_phase        = FD_SNAPLD_PAR_PROBING;
            ctx->probe_start_ns   = now;
            ctx->probe_mark_ns    = 0L;
            ctx->probe_mark_bytes = 0UL;
            if( FD_UNLIKELY( dispatch_workers( ctx, now ) ) ) {
              transition_malformed( ctx, stem );
              cancel_all( ctx );
              return;
            }
          } else {
            FD_LOG_WARNING(( "HTTP stream ended prematurely at %lu before handoff cut %lu",
                             ctx->stream_published, ctx->handoff_cut ));
            transition_malformed( ctx, stem );
            cancel_all( ctx );
            return;
          }
          break;
        case FD_SSHTTP_ADVANCE_ERROR:
          ctx->retries++;
          if( FD_UNLIKELY( ctx->retries>FD_SNAPLD_CHUNK_RETRY_MAX ) ) {
            FD_LOG_WARNING(( "conn 0 failed during parallel handoff after %lu retries", ctx->retries ));
            transition_malformed( ctx, stem );
            cancel_all( ctx );
            return;
          }
          fd_sshttp_cancel( ctx->sshttp[ 0 ] );
          ctx->handoff_retried = 1;
          if( FD_UNLIKELY( fd_sshttp_init_range( ctx->sshttp[ 0 ], ctx->dl_addr, ctx->dl_hostname, ctx->dl_is_https,
                                                 ctx->dl_path, ctx->dl_path_len,
                                                 ctx->stream_published, ctx->handoff_cut-1UL, 0UL, now ) ) ) {
            transition_malformed( ctx, stem );
            cancel_all( ctx );
            return;
          }
          break;
        default:
          FD_LOG_ERR(( "unexpected fd_sshttp_advance result %d during handoff", res ));
      }
    } else {
      any_downloading = 1;
    }
  } else {
    /* 1. Service the head chunk (publish_chunk): drain buffered bytes
       from stage_buf or stream zero-copy straight into snapld_dc. */
    fd_snapld_chunk_t * h = &ctx->window[ ctx->publish_chunk % ctx->conn_max ];
    if( h->state==FD_SNAPLD_CHUNK_STAGING || h->state==FD_SNAPLD_CHUNK_READY ) {
      if( h->published < h->received ) {
        ulong max_pub = FD_SNAPLD_RX_BURST * ctx->out_dc.mtu;
        ulong to_pub  = fd_ulong_min( h->received - h->published, max_pub );
        publish_from_buf( ctx, stem, stage_buf_ptr( ctx, h->stage_idx ) + h->published, to_pub );
        h->published += to_pub;
        *charge_busy = 1;
      }
      if( h->published==h->received ) {
        if( h->state==FD_SNAPLD_CHUNK_READY ) {
          if( FD_UNLIKELY( complete_head_chunk( ctx, stem, h, now ) ) ) return;
        } else {
          /* Head caught up to its own active download: free its staging
             buffer and switch it to zero-copy direct-to-dcache streaming. */
          stage_free( ctx, h->stage_idx );
          h->stage_idx = UINT_MAX;
          h->state     = FD_SNAPLD_CHUNK_STREAMING;
          if( FD_UNLIKELY( dispatch_workers( ctx, now ) ) ) {
            transition_malformed( ctx, stem );
            cancel_all( ctx );
            return;
          }
        }
      }
    } else if( h->state==FD_SNAPLD_CHUNK_STREAMING ) {
      ulong c = h->conn_idx;
      if( poll_parked || !fd_sshttp_rx_parked( ctx->sshttp[ c ] ) ) {
        struct iovec iov[ 2 ];
        ulong iov_cnt     = rx_iov( ctx, iov, FD_SNAPLD_RX_BURST );
        ulong data_len    = 0UL;
        int   downloading = 0;
        int   res         = fd_sshttp_advance( ctx->sshttp[ c ], iov, iov_cnt, &data_len, &downloading, now );
        any_downloading  |= downloading;
        switch( res ) {
          case FD_SSHTTP_ADVANCE_AGAIN:
            break;
          case FD_SSHTTP_ADVANCE_DATA:
            if( FD_UNLIKELY( !fd_sshttp_is_range_response( ctx->sshttp[ c ] ) ||
                             fd_sshttp_total_sz( ctx->sshttp[ c ] )!=ctx->total_sz ) ) {
              FD_LOG_WARNING(( "snapshot size changed mid-download (%lu != %lu), cancelling",
                               fd_sshttp_total_sz( ctx->sshttp[ c ] ), ctx->total_sz ));
              transition_malformed( ctx, stem );
              cancel_all( ctx );
              return;
            }
            ctx->conn[ c ].ever_ok = 1;
            ctx->bytes_in_window  += data_len;
            if( FD_UNLIKELY( -1==check_download_progress( ctx, stem, downloading, now ) ) ) return;
            if( FD_LIKELY( data_len ) ) {
              publish_data( ctx, stem, data_len );
              h->received  += data_len;
              h->published += data_len;
              if( FD_UNLIKELY( -1==check_batch_speed( ctx, stem, data_len ) ) ) return;
            }
            *charge_busy = 1;
            /* Harvest DONE immediately on the final byte so the next
               Range request transmits in the same stem tick. */
            if( FD_UNLIKELY( h->received==h->off1-h->off0 ) ) {
              uchar dummy[ 1 ];
              struct iovec diov = { .iov_base = dummy, .iov_len = 1UL };
              ulong dlen = 0UL; int ddl = 0;
              int dres = fd_sshttp_advance( ctx->sshttp[ c ], &diov, 1UL, &dlen, &ddl, now );
              if( FD_LIKELY( dres==FD_SSHTTP_ADVANCE_DONE ) ) {
                if( FD_UNLIKELY( complete_head_chunk( ctx, stem, h, now ) ) ) return;
              } else if( FD_UNLIKELY( dres==FD_SSHTTP_ADVANCE_ERROR ) ) {
                if( FD_UNLIKELY( handle_conn_error( ctx, stem, c, now ) ) ) return;
              }
            }
            break;
          case FD_SSHTTP_ADVANCE_DONE:
            FD_TEST( h->received==h->off1-h->off0 );
            *charge_busy = 1;
            if( FD_UNLIKELY( complete_head_chunk( ctx, stem, h, now ) ) ) return;
            break;
          case FD_SSHTTP_ADVANCE_ERROR:
            if( FD_UNLIKELY( handle_conn_error( ctx, stem, c, now ) ) ) return;
            break;
          default:
            FD_LOG_ERR(( "unexpected fd_sshttp_advance result %d", res ));
        }
      } else {
        any_downloading = 1;
      }
    }
  }

  /* 2. Advance every active staging worker into its own stage_buf slot. */
  for( ulong c=0UL; c<ctx->conn_max; c++ ) {
    if( !ctx->conn[ c ].active || ctx->conn[ c ].win_idx==UINT_MAX ) continue;
    fd_snapld_chunk_t * w = &ctx->window[ ctx->conn[ c ].win_idx ];
    if( w->state!=FD_SNAPLD_CHUNK_STAGING ) continue;
    if( !poll_parked && fd_sshttp_rx_parked( ctx->sshttp[ c ] ) ) {
      any_downloading = 1;
      continue;
    }

    ulong        chunk_len = w->off1 - w->off0;
    ulong        rem       = chunk_len - w->received;
    uchar        dummy[ 1 ];
    struct iovec iov       = rem
      ? (struct iovec){ .iov_base = stage_buf_ptr( ctx, w->stage_idx ) + w->received,
                        .iov_len  = fd_ulong_min( rem, FD_SNAPLD_RX_BURST * ctx->out_dc.mtu ) }
      : (struct iovec){ .iov_base = dummy, .iov_len = 1UL };

    ulong data_len    = 0UL;
    int   downloading = 0;
    int   res         = fd_sshttp_advance( ctx->sshttp[ c ], &iov, 1UL, &data_len, &downloading, now );
    any_downloading  |= downloading;
    switch( res ) {
      case FD_SSHTTP_ADVANCE_AGAIN:
        break;
      case FD_SSHTTP_ADVANCE_DATA:
        if( FD_UNLIKELY( !fd_sshttp_is_range_response( ctx->sshttp[ c ] ) ||
                         fd_sshttp_total_sz( ctx->sshttp[ c ] )!=ctx->total_sz ) ) {
          FD_LOG_WARNING(( "snapshot size changed mid-download (%lu != %lu), cancelling",
                           fd_sshttp_total_sz( ctx->sshttp[ c ] ), ctx->total_sz ));
          transition_malformed( ctx, stem );
          cancel_all( ctx );
          return;
        }
        ctx->conn[ c ].ever_ok = 1;
        ctx->bytes_in_window  += data_len;
        if( FD_UNLIKELY( -1==check_download_progress( ctx, stem, downloading, now ) ) ) return;
        w->received += data_len;
        *charge_busy = 1;
        if( FD_UNLIKELY( data_len && -1==check_batch_speed( ctx, stem, data_len ) ) ) return;
        if( FD_UNLIKELY( w->received==chunk_len ) ) {
          struct iovec diov = { .iov_base = dummy, .iov_len = 1UL };
          ulong dlen = 0UL; int ddl = 0;
          int dres = fd_sshttp_advance( ctx->sshttp[ c ], &diov, 1UL, &dlen, &ddl, now );
          if( FD_LIKELY( dres==FD_SSHTTP_ADVANCE_DONE ) ) {
            ctx->conn[ c ].active  = 0;
            ctx->conn[ c ].win_idx = UINT_MAX;
            w->conn_idx            = UINT_MAX;
            w->state               = FD_SNAPLD_CHUNK_READY;
            if( FD_UNLIKELY( dispatch_workers( ctx, now ) ) ) {
              if( ctx->par_phase==FD_SNAPLD_PAR_HANDOFF ) {
                (void)abort_handoff( ctx, stem, now );
                return;
              }
              transition_malformed( ctx, stem );
              cancel_all( ctx );
              return;
            }
          } else if( FD_UNLIKELY( dres==FD_SSHTTP_ADVANCE_ERROR ) ) {
            if( FD_UNLIKELY( handle_conn_error( ctx, stem, c, now ) ) ) return;
          }
        }
        break;
      case FD_SSHTTP_ADVANCE_DONE:
        FD_TEST( w->received==chunk_len );
        ctx->conn[ c ].active  = 0;
        ctx->conn[ c ].win_idx = UINT_MAX;
        w->conn_idx            = UINT_MAX;
        w->state               = FD_SNAPLD_CHUNK_READY;
        *charge_busy           = 1;
        if( FD_UNLIKELY( dispatch_workers( ctx, now ) ) ) {
          if( ctx->par_phase==FD_SNAPLD_PAR_HANDOFF ) {
            (void)abort_handoff( ctx, stem, now );
            return;
          }
          transition_malformed( ctx, stem );
          cancel_all( ctx );
          return;
        }
        break;
      case FD_SSHTTP_ADVANCE_ERROR:
        if( FD_UNLIKELY( handle_conn_error( ctx, stem, c, now ) ) ) return;
        break;
      default:
        FD_LOG_ERR(( "unexpected fd_sshttp_advance result %d", res ));
    }
  }

  /* 3. Evaluate parallel scaling probe if active. */
  if( ctx->par_phase==FD_SNAPLD_PAR_PROBING ) {
    if( FD_UNLIKELY( maybe_decide_probe( ctx, stem, now ) ) ) return;
  }

  check_download_progress( ctx, stem, any_downloading, now );
  if( ctx->state!=FD_SNAPSHOT_STATE_PROCESSING || !*charge_busy || all_rx_parked( ctx ) ) {
    rearm_waker_if_pending( ctx );
  }
}

static void
after_credit_single( fd_snapld_tile_t *  ctx,
                     fd_stem_context_t * stem,
                     uchar *             out,
                     int *               charge_busy,
                     long                now ) {
  int measuring_single = ctx->par_phase==FD_SNAPLD_PAR_SINGLE && ctx->probe_eligible && ctx->single_mark_ns!=0L;
  int fired = fd_fseq_query( ctx->waker_fseq )==1UL;
  if( FD_LIKELY( !fired && fd_sshttp_rx_parked( ctx->sshttp[ 0 ] ) ) ) {
    /* The last read found the socket empty and the waker has not
       reported it readable since.  Bytes below the low-water mark may
       be queued, but skipping the read until the waker fires batches
       them into large reads instead of polling the socket in a loop. */
    if( measuring_single && !ctx->single_wait_since ) ctx->single_wait_since = now;
    check_download_progress( ctx, stem, 1, now );
    return;
  }
  if( FD_LIKELY( fired ) ) fd_fseq_update( ctx->waker_fseq, 0UL );

  /* Single chunk until META is sent, see emit_http_meta. */
  struct iovec iov[ 2 ];
  ulong iov_cnt     = rx_iov( ctx, iov, ctx->sent_meta ? FD_SNAPLD_RX_BURST : 1UL );
  int   downloading = 0;
  ulong data_len    = 0UL;
  int   result      = fd_sshttp_advance( ctx->sshttp[ 0 ], iov, iov_cnt, &data_len, &downloading, now );
  if( FD_LIKELY( fired ) ) fd_waker_client_rearm( ctx->waker_client_idx );
  switch( result ) {
    case FD_SSHTTP_ADVANCE_AGAIN:
      if( measuring_single && !ctx->single_wait_since ) ctx->single_wait_since = now;
      /* Return value ignored: on failure, check_download_progress
         already calls transition_malformed and cancel_all. */
      check_download_progress( ctx, stem, downloading, now );
      break;
    case FD_SSHTTP_ADVANCE_DATA: {
      if( measuring_single && ctx->single_wait_since ) {
        ctx->single_net_wait_ns += fd_long_max( now - ctx->single_wait_since, 0L );
        ctx->single_wait_since   = 0L;
      }
      if( FD_UNLIKELY( ctx->par_phase==FD_SNAPLD_PAR_REVERTED &&
                       (!fd_sshttp_is_range_response( ctx->sshttp[ 0 ] ) ||
                        fd_sshttp_total_sz( ctx->sshttp[ 0 ] )!=ctx->total_sz) ) ) {
        FD_LOG_WARNING(( "snapshot size changed on reverted single stream (%lu != %lu), cancelling",
                         fd_sshttp_total_sz( ctx->sshttp[ 0 ] ), ctx->total_sz ));
        transition_malformed( ctx, stem );
        cancel_all( ctx );
        break;
      }
      ctx->bytes_in_window += data_len;
      if( FD_UNLIKELY( -1==check_download_progress( ctx, stem, downloading, now ) ) ) break;
      if( FD_UNLIKELY( !ctx->sent_meta ) ) {
        if( FD_UNLIKELY( emit_http_meta( ctx, stem, out, data_len, now ) ) ) break;
      }
      if( FD_LIKELY( data_len!=0UL ) ) {
        publish_data( ctx, stem, data_len );
        if( FD_UNLIKELY( -1==check_batch_speed( ctx, stem, data_len ) ) ) break;
      }
      *charge_busy = 1;
      if( ctx->par_phase==FD_SNAPLD_PAR_SINGLE && ctx->probe_eligible ) {
        maybe_start_handoff( ctx, stem, now );
      }
      break;
    }
    case FD_SSHTTP_ADVANCE_DONE:
      if( FD_UNLIKELY( !ctx->sent_meta ) ) {
        FD_LOG_WARNING(( "zero-length HTTP response for %s snapshot", ctx->load_full ? "full" : "incremental" ));
        transition_malformed( ctx, stem );
        cancel_all( ctx );
        break;
      }
      if( FD_UNLIKELY( ctx->stream_published!=ctx->total_sz ) ) {
        FD_LOG_WARNING(( "HTTP stream ended at %lu != %lu", ctx->stream_published, ctx->total_sz ));
        transition_malformed( ctx, stem );
        cancel_all( ctx );
        break;
      }
      finish_http_download( ctx, stem );
      break;
    case FD_SSHTTP_ADVANCE_ERROR:
      if( ctx->par_phase==FD_SNAPLD_PAR_REVERTED &&
          ctx->stream_published<ctx->total_sz &&
          ++ctx->retries<=FD_SNAPLD_CHUNK_RETRY_MAX ) {
        fd_sshttp_cancel( ctx->sshttp[ 0 ] );
        if( FD_LIKELY( 0==fd_sshttp_init_range( ctx->sshttp[ 0 ], ctx->dl_addr, ctx->dl_hostname, ctx->dl_is_https,
                                                ctx->dl_path, ctx->dl_path_len,
                                                ctx->stream_published, ULONG_MAX, 0UL, now ) ) ) {
          break;
        }
      }
      FD_LOG_WARNING(( "HTTP advance error during %s snapshot download, entering error state",
                       ctx->load_full ? "full" : "incremental" ));
      transition_malformed( ctx, stem );
      cancel_all( ctx );
      break;
    default: FD_LOG_ERR(( "unexpected fd_sshttp_advance result %d for %s snapshot",
                          result, ctx->load_full ? "full" : "incremental" ));
  }
}

static void
after_credit( fd_snapld_tile_t *  ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in FD_PARAM_UNUSED,
              int *               charge_busy ) {
  if( ctx->state!=FD_SNAPSHOT_STATE_PROCESSING ) {
    if( FD_LIKELY( !stem->sleep ) ) fd_log_sleep( (long)1e6 );
    return;
  }

  if( FD_UNLIKELY( !ctx->pipeline_ready ) ) {
    return;
  }

  uchar * out = fd_chunk_to_laddr( ctx->out_dc.mem, ctx->out_dc.chunk );

  if( ctx->load_file ) {
    if( FD_UNLIKELY( !ctx->sent_meta ) ) {
      FD_TEST( sizeof(fd_ssctrl_meta_t)<=ctx->out_dc.mtu );
      fd_ssctrl_meta_t * meta = (fd_ssctrl_meta_t *)out;
      meta->total_sz         = ctx->file_sz;
      meta->resolved_slot    = ULONG_MAX;
      fd_memset( meta->resolved_hash, 0, FD_HASH_FOOTPRINT );
      meta->resolved_name[0] = '\0';
      ctx->sent_meta = 1;
      fd_stem_publish( stem, 0UL, FD_SNAPSHOT_MSG_META, ctx->out_dc.chunk, sizeof(fd_ssctrl_meta_t), 0UL, 0UL, 0UL );
      ctx->out_dc.chunk = fd_dcache_compact_next( ctx->out_dc.chunk, sizeof(fd_ssctrl_meta_t), ctx->out_dc.chunk0, ctx->out_dc.wmark );
      return;
    }
    struct iovec iov[2];
    ulong iov_cnt = rx_iov( ctx, iov, FD_SNAPLD_RX_BURST );
    long result = readv( ctx->load_full ? ctx->local_full_fd : ctx->local_incr_fd, iov, (int)iov_cnt );
    if( FD_UNLIKELY( result<=0L ) ) {
      if( result==0L ) {
        FD_LOG_INFO(( "finished reading %s snapshot from local file", ctx->load_full ? "full" : "incremental" ));
        ctx->state = FD_SNAPSHOT_STATE_FINISHING;
        fd_stem_publish( stem, 0UL, FD_SNAPSHOT_MSG_LOAD_COMPLETE, 0UL, 0UL, 0UL, 0UL, 0UL );
      } else if( FD_UNLIKELY( errno!=EAGAIN && errno!=EINTR ) ) {
        FD_LOG_WARNING(( "read() failed on %s snapshot file (%i-%s)", ctx->load_full ? "full" : "incremental", errno, fd_io_strerror( errno ) ));
        transition_malformed( ctx, stem );
        return; /* verbose return */
      }
    } else {
      publish_data( ctx, stem, (ulong)result );
      *charge_busy = 1;
      return; /* verbose return */
    }
  } else if( is_parallel_phase( ctx->par_phase ) ) {
    long now = fd_clock_tile_now( ctx->clock );
    after_credit_parallel( ctx, stem, charge_busy, now );
  } else {
    long now = fd_clock_tile_now( ctx->clock );
    after_credit_single( ctx, stem, out, charge_busy, now );
  }
}

static int
returnable_frag( fd_snapld_tile_t *  ctx,
                 ulong               in_idx FD_PARAM_UNUSED,
                 ulong               seq    FD_PARAM_UNUSED,
                 ulong               sig,
                 ulong               chunk,
                 ulong               sz,
                 ulong               ctl    FD_PARAM_UNUSED,
                 ulong               tsorig FD_PARAM_UNUSED,
                 ulong               tspub  FD_PARAM_UNUSED,
                 fd_stem_context_t * stem ) {
  if( ctx->state==FD_SNAPSHOT_STATE_ERROR && sig!=FD_SNAPSHOT_MSG_CTRL_FAIL ) {
    /* Control messages move along the snapshot load pipeline.  Since
       error conditions can be triggered by any tile in the pipeline,
       it is possible to be in error state and still receive otherwise
       valid messages.  Only a fail message can revert this. */
    return 0;
  };

  int forward_msg = 1;

  switch( sig ) {

    case FD_SNAPSHOT_MSG_CTRL_INIT_FULL:
    case FD_SNAPSHOT_MSG_CTRL_INIT_INCR: {
      FD_TEST( ctx->state==FD_SNAPSHOT_STATE_IDLE );
      ctx->state = FD_SNAPSHOT_STATE_PROCESSING;
      ctx->pipeline_ready = 0;
      FD_TEST( sz==sizeof(fd_ssctrl_init_t) && sz<=ctx->out_dc.mtu );
      fd_ssctrl_init_t const * msg_in = fd_chunk_to_laddr_const( ctx->in_rd.base, chunk );
      ctx->load_full   = sig==FD_SNAPSHOT_MSG_CTRL_INIT_FULL;
      ctx->load_file   = msg_in->file;
      ctx->sent_meta   = 0;
      ctx->gossip_slot = msg_in->slot;
      ctx->is_redirect = msg_in->is_redirect;
      ctx->file_sz     = msg_in->file_sz;

      ctx->window_deadline = LONG_MAX;
      ctx->bytes_in_window = 0UL;
      ctx->bytes_in_batch  = 0UL;
      reset_download_state( ctx );
      if( ctx->load_file ) {
        if( FD_UNLIKELY( 0!=lseek( ctx->load_full ? ctx->local_full_fd : ctx->local_incr_fd, 0, SEEK_SET ) ) )
          FD_LOG_ERR(( "lseek(0) failed on %s snapshot file (%i-%s)",
                       ctx->load_full ? "full" : "incremental", errno, fd_io_strerror( errno ) ));
      }
      fd_ssctrl_init_t * msg_out = fd_chunk_to_laddr( ctx->out_dc.mem, ctx->out_dc.chunk );
      fd_memcpy( msg_out, msg_in, sz );
      fd_stem_publish( stem, 0UL, sig, ctx->out_dc.chunk, sz, 0UL, 0UL, 0UL );
      ctx->out_dc.chunk = fd_dcache_compact_next( ctx->out_dc.chunk, ctx->out_dc.mtu, ctx->out_dc.chunk0, ctx->out_dc.wmark );
      forward_msg = 0; // we are forwarding the control message in the `fd_sstrl_init_t` message
      break;
    }

    case FD_SNAPSHOT_MSG_CTRL_START: {
      FD_TEST( ctx->state==FD_SNAPSHOT_STATE_PROCESSING );
      if( !ctx->load_file ) {
        FD_TEST( sz==sizeof(fd_ssctrl_start_t) );
        fd_ssctrl_start_t const * msg = fd_chunk_to_laddr_const( ctx->in_rd.base, chunk );
        reset_download_state( ctx );
        ctx->dl_addr     = msg->addr;
        ctx->dl_is_https = msg->is_https;
        fd_cstr_ncpy( ctx->dl_hostname, msg->hostname, sizeof(ctx->dl_hostname) );

        long now = fd_clock_tile_now( ctx->clock );
        int  err = fd_sshttp_init( ctx->sshttp[ 0 ], msg->addr, msg->hostname, msg->is_https,
                                   msg->path, msg->path_len, 4UL, now );
        if( FD_UNLIKELY( err ) ) {
          transition_malformed( ctx, stem );
          forward_msg = 0;
          break;
        }
        ctx->conn[ 0 ].active  = 1;
        ctx->conn[ 0 ].win_idx = UINT_MAX;
      }
      ctx->pipeline_ready = 1;
      forward_msg = 0;
      break;
    }

    case FD_SNAPSHOT_MSG_CTRL_FINI: {
      FD_TEST( ctx->state==FD_SNAPSHOT_STATE_FINISHING );
      break;
    }

    case FD_SNAPSHOT_MSG_CTRL_NEXT:
    case FD_SNAPSHOT_MSG_CTRL_DONE: {
      FD_TEST( ctx->state==FD_SNAPSHOT_STATE_FINISHING );
      ctx->state = FD_SNAPSHOT_STATE_IDLE;
      break;
    }

    case FD_SNAPSHOT_MSG_CTRL_ERROR: {
      FD_TEST( ctx->state!=FD_SNAPSHOT_STATE_SHUTDOWN );
      cancel_all( ctx );
      ctx->state = FD_SNAPSHOT_STATE_ERROR;
      break;
    }

    case FD_SNAPSHOT_MSG_CTRL_FAIL:
      FD_TEST( ctx->state!=FD_SNAPSHOT_STATE_SHUTDOWN );
      cancel_all( ctx );
      ctx->state = FD_SNAPSHOT_STATE_IDLE;
      ctx->pipeline_ready = 0;
      break;

    case FD_SNAPSHOT_MSG_CTRL_SHUTDOWN: {
      FD_TEST( ctx->state==FD_SNAPSHOT_STATE_IDLE );
      ctx->state = FD_SNAPSHOT_STATE_SHUTDOWN;
      break;
    }

    /* FD_SNAPSHOT_MSG_DATA is not possible */
    default: {
      FD_LOG_ERR(( "unexpected control frag %s (%lu) in state %s (%lu)",
                   fd_ssctrl_msg_ctrl_str( sig ), sig,
                   fd_ssctrl_state_str( (ulong)ctx->state ), (ulong)ctx->state ));
      break;
    }
  }

  /* Forward the control message down the pipeline */
  if( FD_LIKELY( forward_msg ) ) {
    fd_stem_publish( stem, 0UL, sig, 0UL, 0UL, 0UL, 0UL, 0UL );
  }

  return 0;
}

#define STEM_BURST (FD_SNAPLD_RX_BURST+2UL)

#define STEM_LAZY (128L*3000L)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_snapld_tile_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_snapld_tile_t)

#define STEM_CALLBACK_SHOULD_SHUTDOWN     should_shutdown
#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping
#define STEM_CALLBACK_NEXT_DEADLINE       next_deadline
#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_AFTER_CREDIT        after_credit
#define STEM_CALLBACK_RETURNABLE_FRAG     returnable_frag

#include "../../disco/stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_snapld = {
  .name                     = NAME,
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
  .keep_host_networking     = 1,
  .allow_connect            = 1,
  .rlimit_file_cnt          = 6UL + FD_SNAPLD_CONN_MAX, /* stderr, log, full/incr local files, spare, HTTP sockets */
};

#undef NAME
