#define _GNU_SOURCE
#include "../../disco/stem/fd_stem.h"
#include "../../disco/fd_clock_tile.h"
#include "utils/fd_sshttp_private.h"
#include "utils/fd_ssctrl.h"
#include "../../util/io/fd_io.h"

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <stdio.h>
#include <linux/sockios.h>
static ulong publish_cnt;
static ulong publish_sig;
static ulong init_cnt;
static ulong rearm_cnt;
static ulong published_total_sz;
static ulong published_data_len;
static uchar published_data[ 256UL<<10 ];
static uchar output[ 32UL*FD_SNAPSHOT_DATA_MTU ] __attribute__((aligned(FD_CHUNK_ALIGN)));
static fd_stem_context_t test_stem[1]; /* no sleep object: the tile nanosleeps when idle */

static ulong
test_stem_publish( fd_stem_context_t * stem FD_PARAM_UNUSED,
                   ulong               out_idx FD_PARAM_UNUSED,
                   ulong               sig,
                   ulong               chunk,
                   ulong               sz,
                   ulong               ctl     FD_PARAM_UNUSED,
                   ulong               tsorig  FD_PARAM_UNUSED,
                   ulong               tspub   FD_PARAM_UNUSED ) {
  publish_cnt++;
  publish_sig = sig;
  if( sig==FD_SNAPSHOT_MSG_CTRL_INIT_FULL || sig==FD_SNAPSHOT_MSG_CTRL_INIT_INCR ) {
    FD_TEST( sz==sizeof(fd_ssctrl_init_t) );
    fd_ssctrl_init_t const * init = fd_chunk_to_laddr_const( output, chunk );
    FD_TEST( init->slot==123UL );
  } else if( sig==FD_SNAPSHOT_MSG_META ) {
    FD_TEST( sz==sizeof(fd_ssctrl_meta_t) );
    fd_ssctrl_meta_t const * meta = fd_chunk_to_laddr_const( output, chunk );
    published_total_sz = meta->total_sz;
  } else if( sig==FD_SNAPSHOT_MSG_DATA ) {
    if( published_data_len+sz<=sizeof(published_data) ) {
      fd_memcpy( published_data+published_data_len, fd_chunk_to_laddr_const( output, chunk ), sz );
    }
    published_data_len += sz;
  }
  return 0UL;
}

static int
test_sshttp_init( fd_sshttp_t * http,
                  fd_ip4_port_t addr,
                  char const *  hostname,
                  int           is_https,
                  char const *  path,
                  ulong         path_len,
                  ulong         hops,
                  long          now ) {
  init_cnt++;
  return fd_sshttp_init( http, addr, hostname, is_https, path, path_len, hops, now );
}

static int  test_use_fake_clock;
static long test_fake_now_ns;

static long
test_clock_tile_now( fd_clock_tile_t const * clock ) {
  return test_use_fake_clock ? test_fake_now_ns : fd_clock_tile_now( clock );
}

static void
test_waker_client_rearm( ulong idx ) {
  FD_TEST( idx==7UL );
  rearm_cnt++;
}

#define fd_stem_publish       test_stem_publish
#define fd_sshttp_init        test_sshttp_init
#define fd_waker_client_rearm test_waker_client_rearm
#define fd_clock_tile_now     test_clock_tile_now
#include "fd_snapld_tile.c"

static int test_epoll_fd = -1;
#undef fd_clock_tile_now
#undef fd_waker_client_rearm
#undef fd_sshttp_init
#undef fd_stem_publish

static void
test_start( int file,
            int bad_target ) {
  static fd_sshttp_t http[1];
  static uchar      input[ sizeof(fd_ssctrl_start_t) ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  static ulong waker_fseq[ FD_FSEQ_FOOTPRINT/sizeof(ulong) ] __attribute__((aligned(FD_FSEQ_ALIGN)));
  fd_snapld_tile_t ctx[1] = {0};
  ctx->sshttp[ 0 ]   = fd_sshttp_join( fd_sshttp_new( http, test_epoll_fd ) );
  ctx->conn_max      = 1UL;
  ctx->chunk_sz      = FD_SNAPLD_CHUNK_SZ;
  ctx->waker_fseq    = fd_fseq_join( fd_fseq_new( waker_fseq, 0UL ) );
  fd_clock_tile_init( ctx->clock );
  ctx->in_rd.base    = input;
  ctx->out_dc.mem    = (fd_wksp_t *)output;
  ctx->out_dc.mtu    = FD_SNAPSHOT_DATA_MTU;
  ctx->out_dc.wmark  = 2UL*FD_SNAPSHOT_DATA_MTU/FD_CHUNK_SZ;
  ctx->local_full_fd = -1;
  int           server = -1;
  fd_ip4_port_t addr   = {0};
  if( file ) {
    ctx->local_full_fd = memfd_create( "snapshot-test", 0 );
    FD_TEST( ctx->local_full_fd>=0 );
    ulong wsz;
    FD_TEST( !fd_io_write( ctx->local_full_fd, "snapshot", 8UL, 8UL, &wsz ) );
    FD_TEST( wsz==8UL );
  } else if( !bad_target ) {
    server = socket( AF_INET, SOCK_STREAM, 0 );
    FD_TEST( server>=0 );
    struct sockaddr_in sa = {
      .sin_family = AF_INET,
      .sin_addr   = { .s_addr = htonl( INADDR_LOOPBACK ) }
    };
    FD_TEST( !bind( server, fd_type_pun( &sa ), sizeof(sa) ) );
    socklen_t sa_sz = sizeof(sa);
    FD_TEST( !getsockname( server, fd_type_pun( &sa ), &sa_sz ) );
    FD_TEST( !listen( server, 1 ) );
    addr.addr = sa.sin_addr.s_addr;
    addr.port = sa.sin_port;
  }
  fd_ssctrl_init_t * init = (fd_ssctrl_init_t *)input;
  fd_memset( init, 0, sizeof(*init) );
  init->file    = file;
  init->slot    = 123UL;
  init->file_sz = file ? 8UL : 0UL;
  publish_cnt = init_cnt = 0UL;
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_CTRL_INIT_FULL, 0UL, sizeof(*init), 0UL, 0UL, 0UL, NULL ) );
  FD_TEST( publish_cnt==1UL && publish_sig==FD_SNAPSHOT_MSG_CTRL_INIT_FULL );
  FD_TEST( !init_cnt && !ctx->pipeline_ready && http->state==FD_SSHTTP_STATE_INIT && http->sockfd==-1 );
  /* Spend some time waiting for START.  The request deadline must not
     start until then. */
  fd_log_sleep( 2000000L );
  int busy = 0;
  for( int i=0; i<3; i++ ) after_credit( ctx, test_stem, NULL, &busy );
  FD_TEST( publish_cnt==1UL && !init_cnt && !ctx->sent_meta );
  fd_ssctrl_start_t * start = (fd_ssctrl_start_t *)input;
  fd_memset( start, 0, sizeof(*start) );
  start->addr = addr;
  fd_cstr_ncpy( start->hostname, "localhost", sizeof(start->hostname) );
  fd_cstr_ncpy( start->path, "/snapshot.tar.bz2", sizeof(start->path) );
  start->path_len = strlen( start->path );
  if( bad_target ) {
    /* A path that cannot fit in an HTTP request fails
       deterministically. */
    fd_memset( start->path, 'x', sizeof(start->path) );
    start->path_len = sizeof(start->path);
  }
  long before = fd_clock_tile_now( ctx->clock );
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_CTRL_START, 0UL, file ? 0UL : sizeof(*start), 0UL, 0UL, 0UL, NULL ) );
  if( bad_target ) {
    FD_TEST( init_cnt==1UL && !ctx->pipeline_ready && ctx->state==FD_SNAPSHOT_STATE_ERROR );
    FD_TEST( publish_cnt==2UL && publish_sig==FD_SNAPSHOT_MSG_CTRL_ERROR );
    after_credit( ctx, test_stem, NULL, &busy );
    FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_CTRL_START, 0UL, sizeof(*start), 0UL, 0UL, 0UL, NULL ) );
    FD_TEST( publish_cnt==2UL && init_cnt==1UL );
  } else {
    FD_TEST( ctx->pipeline_ready && publish_cnt==1UL );
    FD_TEST( init_cnt==(file ? 0UL : 1UL) );
    if( !file ) {
      FD_TEST( http->deadline>=before+FD_SSHTTP_DEADLINE_NANOS );
      fd_memset( input, 0xa5, sizeof(input) );
      FD_TEST( !strcmp( http->hostname, "localhost" ) );
      FD_TEST( strstr( http->request, "GET /snapshot.tar.bz2 HTTP/1.1" ) );
    } else {
      after_credit( ctx, test_stem, NULL, &busy );
      FD_TEST( publish_cnt>1UL && ctx->sent_meta );
    }
  }
  fd_sshttp_cancel( http );
  if( server>=0 ) FD_TEST( !close( server ) );
  if( file      ) FD_TEST( !close( ctx->local_full_fd ) );
}

/* wait_queued waits until sz bytes are queued unread on fd */

static void
wait_queued( int   fd,
             ulong sz ) {
  for( ulong i=0UL;; i++ ) {
    int queued = 0;
    FD_TEST( !ioctl( fd, SIOCINQ, &queued ) );
    if( (ulong)queued==sz ) return;
    FD_TEST( i<5000UL );
    fd_log_sleep( (long)1e6 );
  }
}

/* Once a read finds the download socket empty, after_credit leaves
   queued bytes alone until the waker fires, then reads and rearms
   exactly once.  A download that is never woken again is still
   cancelled when its progress window runs out. */

static void
test_parked( void ) {
  static fd_sshttp_t http[1];
  static uchar      input[ sizeof(fd_ssctrl_start_t) ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  static ulong waker_fseq[ FD_FSEQ_FOOTPRINT/sizeof(ulong) ] __attribute__((aligned(FD_FSEQ_ALIGN)));
  fd_snapld_tile_t ctx[1] = {0};
  ctx->sshttp[ 0 ]         = fd_sshttp_join( fd_sshttp_new( http, test_epoll_fd ) );
  ctx->conn_max            = 1UL;
  ctx->chunk_sz            = FD_SNAPLD_CHUNK_SZ;
  ctx->waker_fseq          = fd_fseq_join( fd_fseq_new( waker_fseq, 0UL ) );
  ctx->waker_client_idx    = 7UL;
  fd_clock_tile_init( ctx->clock );
  ctx->in_rd.base          = input;
  ctx->out_dc.mem          = (fd_wksp_t *)output;
  ctx->out_dc.mtu          = FD_SNAPSHOT_DATA_MTU;
  ctx->out_dc.wmark        = 2UL*FD_SNAPSHOT_DATA_MTU/FD_CHUNK_SZ;
  ctx->local_full_fd       = -1;
  ctx->min_bytes_in_window = 1UL<<20;
  int listener = socket( AF_INET, SOCK_STREAM, 0 );
  FD_TEST( listener>=0 );
  struct sockaddr_in sa = {
    .sin_family = AF_INET,
    .sin_addr   = { .s_addr = htonl( INADDR_LOOPBACK ) }
  };
  FD_TEST( !bind( listener, fd_type_pun( &sa ), sizeof(sa) ) );
  socklen_t sa_sz = sizeof(sa);
  FD_TEST( !getsockname( listener, fd_type_pun( &sa ), &sa_sz ) );
  FD_TEST( !listen( listener, 1 ) );

  fd_ssctrl_init_t * init = (fd_ssctrl_init_t *)input;
  fd_memset( init, 0, sizeof(*init) );
  init->slot = 123UL;
  publish_cnt = init_cnt = rearm_cnt = 0UL;
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_CTRL_INIT_FULL, 0UL, sizeof(*init), 0UL, 0UL, 0UL, NULL ) );
  fd_ssctrl_start_t * start = (fd_ssctrl_start_t *)input;
  fd_memset( start, 0, sizeof(*start) );
  start->addr = (fd_ip4_port_t){ .addr = sa.sin_addr.s_addr, .port = sa.sin_port };
  fd_cstr_ncpy( start->hostname, "localhost", sizeof(start->hostname) );
  fd_cstr_ncpy( start->path, "/snapshot.tar.bz2", sizeof(start->path) );
  start->path_len = strlen( start->path );
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_CTRL_START, 0UL, sizeof(*start), 0UL, 0UL, 0UL, NULL ) );
  FD_TEST( ctx->pipeline_ready && init_cnt==1UL && publish_cnt==1UL );
  int server = accept( listener, NULL, NULL );
  FD_TEST( server>=0 );

  int  busy = 0;
  char request[ 4096 ] = {0};
  ulong request_len = 0UL;
  for( ulong i=0UL; !strstr( request, "\r\n\r\n" ); i++ ) {
    FD_TEST( i<1024UL );
    after_credit( ctx, test_stem, NULL, &busy );
    long n = recv( server, request+request_len, sizeof(request)-1UL-request_len, MSG_DONTWAIT );
    if( n>0L ) request_len += (ulong)n;
    else FD_TEST( n<0L && (errno==EAGAIN || errno==EINTR) );
    request[ request_len ] = '\0';
  }

  /* Headers and the first body bytes arrive together; the read after
     them finds the socket empty and parks. */
  ulong const chunk_sz = 100UL;
  char  resp[ 256 ];
  ulong resp_len;
  FD_TEST( fd_cstr_printf_check( resp, sizeof(resp)-chunk_sz, &resp_len, "HTTP/1.1 200 OK\r\nContent-Length: %lu\r\n\r\n", 3UL*chunk_sz ) );
  fd_memset( resp+resp_len, 'a', chunk_sz );
  resp_len += chunk_sz;
  FD_TEST( (long)resp_len==send( server, resp, resp_len, 0 ) );
  wait_queued( http->sockfd, resp_len );
  for( ulong i=0UL; !fd_sshttp_rx_parked( http ); i++ ) {
    FD_TEST( i<16UL );
    after_credit( ctx, test_stem, NULL, &busy );
  }
  FD_TEST( ctx->sent_meta && publish_cnt==3UL && publish_sig==FD_SNAPSHOT_MSG_DATA && !rearm_cnt );

  /* Parked and not woken: queued bytes are left alone */
  FD_TEST( (long)chunk_sz==send( server, resp, chunk_sz, 0 ) );
  wait_queued( http->sockfd, chunk_sz );
  for( int i=0; i<3; i++ ) after_credit( ctx, test_stem, NULL, &busy );
  FD_TEST( publish_cnt==3UL && !rearm_cnt && fd_sshttp_rx_parked( http ) );
  wait_queued( http->sockfd, chunk_sz );

  /* Woken: one read, one rearm, then parked again */
  fd_fseq_update( ctx->waker_fseq, 1UL );
  after_credit( ctx, test_stem, NULL, &busy );
  FD_TEST( publish_cnt==4UL && publish_sig==FD_SNAPSHOT_MSG_DATA && rearm_cnt==1UL );
  FD_TEST( !fd_fseq_query( ctx->waker_fseq ) );
  after_credit( ctx, test_stem, NULL, &busy );
  FD_TEST( publish_cnt==4UL && rearm_cnt==1UL && fd_sshttp_rx_parked( http ) );

  /* Never woken again: the progress window runs out and cancels */
  ctx->window_deadline = fd_clock_tile_now( ctx->clock )-1L;
  after_credit( ctx, test_stem, NULL, &busy );
  FD_TEST( ctx->state==FD_SNAPSHOT_STATE_ERROR && publish_cnt==5UL && publish_sig==FD_SNAPSHOT_MSG_CTRL_ERROR );
  FD_TEST( rearm_cnt==1UL && http->sockfd==-1 && !fd_sshttp_rx_parked( http ) );

  FD_TEST( !close( server ) );
  FD_TEST( !close( listener ) );
}

/* Miniature non-blocking HTTP test server for adaptive parallel snapld
   tests: supports 200 OK (with optional Accept-Ranges: bytes), bounded
   and open-ended 206 Partial Content (with keep-alive), per-connection
   or shared-aggregate pacing, out-of-order chunk delivery, 503 worker
   rejection, mid-chunk disconnect/resume, 302 redirect across ports,
   and mid-download size mutation. */

struct test_srv_conn {
  int   fd;
  char  req[ 2048 ];
  ulong req_len;
  ulong range_start;
  ulong range_end;
  ulong sent;
  ulong budget;
  int   has_resp;
  int   is_200;
  int   is_delayed;
};

static void
init_adaptive_ctx( fd_snapld_tile_t * ctx,
                   fd_sshttp_t *      https,
                   uchar *            stage,
                   uchar *            input,
                   ulong *            waker_fseq,
                   int                epoll_fd,
                   ulong              conn_cnt,
                   ulong              probe_conns,
                   ulong              chunk_sz,
                   long               min_rem_ns ) {
  fd_memset( ctx, 0, sizeof(*ctx) );
  for( ulong i=0UL; i<conn_cnt; i++ ) {
    ctx->sshttp[ i ] = fd_sshttp_join( fd_sshttp_new( &https[ i ], epoll_fd ) );
    FD_TEST( ctx->sshttp[ i ] );
  }
  ctx->conn_max            = conn_cnt;
  ctx->probe_conns         = probe_conns;
  ctx->chunk_sz            = chunk_sz;
  ctx->par_min_sz          = 4UL * chunk_sz;
  ctx->par_warmup_ns       = 3L  * 1000L * 1000L;  /* 3 ms */
  ctx->par_single_ns       = 12L * 1000L * 1000L;  /* 12 ms */
  ctx->par_probe_warmup_ns = 4L  * 1000L * 1000L;  /* 4 ms */
  ctx->par_probe_ns        = 15L * 1000L * 1000L;  /* 15 ms */
  ctx->par_min_wait_pct    = FD_SNAPLD_PAR_MIN_WAIT_PCT;
  ctx->par_min_rem_ns      = min_rem_ns;
  ctx->stage_buf           = stage;
  ctx->waker_fseq          = fd_fseq_join( fd_fseq_new( waker_fseq, 0UL ) );
  ctx->waker_client_idx    = 7UL;
  fd_clock_tile_init( ctx->clock );
  ctx->in_rd.base          = input;
  ctx->out_dc.mem          = (fd_wksp_t *)output;
  ctx->out_dc.mtu          = FD_SNAPSHOT_DATA_MTU;
  ctx->out_dc.wmark        = 28UL*FD_SNAPSHOT_DATA_MTU/FD_CHUNK_SZ;
  ctx->local_full_fd       = -1;
  ctx->local_incr_fd       = -1;
}

static void
test_adaptive_parallel( int mode ) {
  /* mode 0: slow per-conn link -> escalates SINGLE -> HANDOFF -> PROBING (3) -> FULL (6) with out-of-order chunk delivery
     mode 1: shared-aggregate cap -> SINGLE -> HANDOFF -> PROBING (3) -> REVERTING -> REVERTED (open-ended Range: bytes=<off>-)
     mode 2: CPU/downstream-bound single stream (socket never starves -> net_wait < 30%) -> stays SINGLE (1 conn, zero Range requests)
     mode 3: server omits Accept-Ranges: bytes -> stays SINGLE (1 conn)
     mode 4: server advertises Accept-Ranges: bytes then returns 503 to all extra workers -> aborts HANDOFF back to conn 0 seamlessly
     mode 5: server rejects connections >= 3 with 503 (partial worker retirement) AND drops first Range chunk mid-body once (byte-exact resume)
     mode 6: network-starved stream with remaining time < par_min_rem_ns -> stays SINGLE (1 conn, zero Range requests)
     mode 7: large incremental snapshot (>= par_min_sz) advertising Accept-Ranges: bytes -> not probe-eligible, stays SINGLE (1 conn) */
  ulong const conn_cnt    = 6UL;
  ulong const probe_conns = 3UL;
  ulong const chunk_sz    = 1024UL;
  ulong const total_sz    = 36UL*chunk_sz + 333UL; /* 37 chunks, uneven tail */

  static uchar payload[ 38UL*1024UL ];
  for( ulong i=0UL; i<total_sz; i++ ) payload[ i ] = (uchar)((i*131UL + (i>>8)*13UL + (i/chunk_sz)*29UL + 17UL) & 0xFFUL);

  static fd_sshttp_t https[ 6 ];
  static uchar       stage[ 6UL*1024UL ];
  static uchar       input[ sizeof(fd_ssctrl_start_t) ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  static ulong       waker_fseq[ FD_FSEQ_FOOTPRINT/sizeof(ulong) ] __attribute__((aligned(FD_FSEQ_ALIGN)));

  int epoll_fd = epoll_create1( 0 );
  FD_TEST( epoll_fd!=-1 );

  fd_snapld_tile_t ctx[1];
  long min_rem_ns = (mode==6) ? (500L*1000L*1000L) : (25L*1000L*1000L);
  init_adaptive_ctx( ctx, https, stage, input, waker_fseq, epoll_fd, conn_cnt, probe_conns, chunk_sz, min_rem_ns );
  test_use_fake_clock = 1;
  test_fake_now_ns    = 1000L * 1000L * 1000L;
  int listener = socket( AF_INET, SOCK_STREAM|SOCK_NONBLOCK, 0 );
  FD_TEST( listener>=0 );
  struct sockaddr_in sa = {
    .sin_family = AF_INET,
    .sin_addr   = { .s_addr = htonl( INADDR_LOOPBACK ) }
  };
  FD_TEST( !bind( listener, fd_type_pun( &sa ), sizeof(sa) ) );
  socklen_t sa_sz = sizeof(sa);
  FD_TEST( !getsockname( listener, fd_type_pun( &sa ), &sa_sz ) );
  FD_TEST( !listen( listener, 16 ) );

  publish_cnt = init_cnt = rearm_cnt = published_total_sz = published_data_len = 0UL;
  fd_ssctrl_init_t * init = (fd_ssctrl_init_t *)input;
  fd_memset( init, 0, sizeof(*init) );
  init->slot = 123UL;
  ulong init_sig = (mode==7) ? FD_SNAPSHOT_MSG_CTRL_INIT_INCR : FD_SNAPSHOT_MSG_CTRL_INIT_FULL;
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, init_sig, 0UL, sizeof(*init), 0UL, 0UL, 0UL, NULL ) );

  fd_ssctrl_start_t * start = (fd_ssctrl_start_t *)input;
  fd_memset( start, 0, sizeof(*start) );
  start->addr = (fd_ip4_port_t){ .addr = sa.sin_addr.s_addr, .port = sa.sin_port };
  fd_cstr_ncpy( start->hostname, "localhost", sizeof(start->hostname) );
  fd_cstr_ncpy( start->path, "/snapshot-100-11111111111111111111111111111112.tar.zst", sizeof(start->path) );
  start->path_len = strlen( start->path );
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_CTRL_START, 0UL, sizeof(*start), 0UL, 0UL, 0UL, NULL ) );

  struct test_srv_conn sconns[ 32 ];
  for( ulong i=0UL; i<32UL; i++ ) sconns[ i ].fd = -1;
  ulong accepted_cnt      = 0UL;
  ulong total_200_reqs    = 0UL;
  ulong bounded_206_reqs  = 0UL;
  ulong open_ended_reqs   = 0UL;
  ulong completed_range   = 0UL;
  int   delayed_assigned  = 0;
  int   dropped_once      = 0;
  int   saw_handoff       = 0;
  int   saw_probing       = 0;
  int   saw_full          = 0;
  int   saw_reverting     = 0;
  int   saw_reverted      = 0;

  ulong shared_budget     = 0UL;
  int   prev_idle         = 0;

  for( ulong iter=0UL; ctx->state==FD_SNAPSHOT_STATE_PROCESSING; iter++ ) {
    FD_TEST( iter<50000UL );
    if( ctx->par_phase==FD_SNAPLD_PAR_HANDOFF   ) saw_handoff   = 1;
    if( ctx->par_phase==FD_SNAPLD_PAR_PROBING   ) saw_probing   = 1;
    if( ctx->par_phase==FD_SNAPLD_PAR_FULL      ) saw_full      = 1;
    if( ctx->par_phase==FD_SNAPLD_PAR_REVERTING ) saw_reverting = 1;
    if( ctx->par_phase==FD_SNAPLD_PAR_REVERTED  ) saw_reverted  = 1;

    /* Advance synthetic virtual clock and refill deterministic pacing
       budgets only when all queued data has been drained so OS/CI
       scheduling delays cannot skew throughput measurements. */
    if( mode==2 ) {
      /* CPU/downstream-bound stream: keep conn 0 continuously fed so
         recv() never parks on EAGAIN while virtual time advances per
         busy chunk (simulating busy readv/downstream backpressure). */
      if( prev_idle ) {
        test_fake_now_ns += 100000L;
      } else {
        test_fake_now_ns += 500000L;
      }
      for( ulong s=0UL; s<accepted_cnt; s++ ) {
        if( sconns[ s ].fd>=0 ) sconns[ s ].budget = 1024UL;
      }
    } else if( prev_idle ) {
      test_fake_now_ns += 500000L; /* +0.5 ms virtual tick */
      if( mode==1 ) {
        shared_budget += 150UL;    /* 300 KiB/s shared aggregate cap */
        if( shared_budget>2048UL ) shared_budget = 2048UL;
      } else {
        for( ulong s=0UL; s<accepted_cnt; s++ ) {
          if( sconns[ s ].fd>=0 ) {
            sconns[ s ].budget += 100UL;  /* 200 KiB/s per socket */
            if( sconns[ s ].budget>2048UL ) sconns[ s ].budget = 2048UL;
          }
        }
      }
    }

    for(;;) {
      int fd = accept4( listener, NULL, NULL, SOCK_NONBLOCK );
      if( fd<0 ) { FD_TEST( errno==EAGAIN ); break; }
      int one = 1;
      FD_TEST( !setsockopt( fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one) ) );
      ulong slot = accepted_cnt++;
      FD_TEST( slot<32UL );
      sconns[ slot ] = (struct test_srv_conn){ .fd = fd, .budget = 256UL };
    }

    int sent_any = 0;
    for( ulong s=0UL; s<accepted_cnt; s++ ) {
      struct test_srv_conn * sc = &sconns[ s ];
      if( sc->fd<0 ) continue;
      if( !sc->has_resp ) {
        long n = recv( sc->fd, sc->req+sc->req_len, sizeof(sc->req)-1UL-sc->req_len, MSG_DONTWAIT );
        if( n>0L ) {
          sc->req_len += (ulong)n;
          sc->req[ sc->req_len ] = '\0';
        } else if( n==0L ) {
          FD_TEST( !close( sc->fd ) );
          sc->fd = -1;
          continue;
        }
        char * end = strstr( sc->req, "\r\n\r\n" );
        if( !end ) continue;

        if( (mode==4 && s>=1UL) || (mode==5 && s>=4UL && s<6UL) ) {
          /* mode 4: reject all extra workers; mode 5: reject workers s=4..5 with 503 */
          char const * r503 = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
          FD_TEST( (long)strlen( r503 )==send( sc->fd, r503, strlen( r503 ), MSG_NOSIGNAL ) );
          FD_TEST( !close( sc->fd ) );
          sc->fd = -1;
          sent_any = 1;
          continue;
        }

        char * rh = strstr( sc->req, "Range: bytes=" );
        if( !rh ) {
          char hdr[ 256 ];
          ulong hdr_len;
          char const * ar = (mode==3) ? "" : "Accept-Ranges: bytes\r\n";
          FD_TEST( fd_cstr_printf_check( hdr, sizeof(hdr), &hdr_len,
            "HTTP/1.1 200 OK\r\n%sContent-Length: %lu\r\n\r\n", ar, total_sz ) );
          FD_TEST( (long)hdr_len==send( sc->fd, hdr, hdr_len, MSG_NOSIGNAL ) );
          sc->range_start = 0UL;
          sc->range_end   = total_sz - 1UL;
          sc->sent        = 0UL;
          sc->has_resp    = 1;
          sc->is_200      = 1;
          sc->is_delayed  = 0;
          sc->req_len     = 0UL;
          sc->req[ 0 ]    = 0;
          total_200_reqs++;
          sent_any = 1;
          continue;
        }

        ulong r0 = 0UL, r1 = 0UL;
        int   parsed_cnt = sscanf( rh+13, "%lu-%lu", &r0, &r1 );
        if( parsed_cnt==1 ) {
          r1 = total_sz - 1UL;
          open_ended_reqs++;
        } else {
          FD_TEST( parsed_cnt==2 );
          if( r1>=total_sz ) r1 = total_sz - 1UL;
          bounded_206_reqs++;
        }
        sc->range_start = r0;
        sc->range_end   = r1;
        sc->sent        = 0UL;
        sc->has_resp    = 1;
        sc->is_200      = 0;
        sc->is_delayed  = (mode==0 && !delayed_assigned);
        if( sc->is_delayed ) delayed_assigned = 1;
        sc->req_len     = 0UL;
        sc->req[ 0 ]    = 0;

        char hdr[ 256 ];
        ulong hdr_len;
        FD_TEST( fd_cstr_printf_check( hdr, sizeof(hdr), &hdr_len,
          "HTTP/1.1 206 Partial Content\r\nAccept-Ranges: bytes\r\nContent-Range: bytes %lu-%lu/%lu\r\nContent-Length: %lu\r\n\r\n",
          r0, r1, total_sz, (r1-r0)+1UL ) );
        FD_TEST( (long)hdr_len==send( sc->fd, hdr, hdr_len, MSG_NOSIGNAL ) );
        sent_any = 1;
      }

      if( sc->has_resp ) {
        ulong total_len = (sc->range_end - sc->range_start) + 1UL;
        ulong limit     = total_len;
        if( sc->is_delayed && completed_range<2UL ) {
          limit = fd_ulong_min( 64UL, total_len );
        }
        if( mode==5 && !sc->is_200 && !dropped_once && sc->sent>=300UL ) {
          FD_TEST( !close( sc->fd ) );
          sc->fd = -1;
          dropped_once = 1;
          sent_any = 1;
          continue;
        }
        if( sc->sent<limit ) {
          ulong want = limit - sc->sent;
          if( mode==1 ) {
            if( want>shared_budget ) want = shared_budget;
          } else {
            if( want>sc->budget ) want = sc->budget;
          }
          if( mode==5 && !sc->is_200 && !dropped_once && sc->sent+want>300UL ) {
            want = 300UL - sc->sent;
          }
          if( want>0UL ) {
            long n = send( sc->fd, payload + sc->range_start + sc->sent, want, MSG_NOSIGNAL|MSG_DONTWAIT );
            if( n>0L ) {
              sc->sent += (ulong)n;
              if( mode==1 ) shared_budget -= (ulong)n;
              else sc->budget -= (ulong)n;
              sent_any = 1;
            } else if( n<0L && (errno==EPIPE || errno==ECONNRESET) ) {
              FD_TEST( !close( sc->fd ) );
              sc->fd = -1;
              continue;
            }
          }
        }
        if( sc->fd>=0 && sc->sent==total_len ) {
          if( !sc->is_200 ) completed_range++;
          sc->has_resp = 0;
        }
      }
    }

    struct epoll_event ev;
    if( sent_any || epoll_wait( epoll_fd, &ev, 1, 0 )>0 ) {
      fd_fseq_update( ctx->waker_fseq, 1UL );
    }
    int busy = 0;
    after_credit( ctx, test_stem, NULL, &busy );
    prev_idle = (!sent_any && !busy);
    if( prev_idle ) sched_yield();
  }

  FD_TEST( ctx->state==FD_SNAPSHOT_STATE_FINISHING );
  FD_TEST( publish_sig==FD_SNAPSHOT_MSG_LOAD_COMPLETE );
  FD_TEST( published_total_sz==total_sz );
  FD_TEST( published_data_len==total_sz );
  FD_TEST( !memcmp( published_data, payload, total_sz ) );
  FD_TEST( !ctx->waker_pending );

  if( mode==0 ) {
    FD_TEST( saw_handoff && saw_probing && saw_full && !saw_reverted );
    FD_TEST( accepted_cnt>=conn_cnt );
    FD_TEST( bounded_206_reqs>=10UL && completed_range>=2UL );
  } else if( mode==1 ) {
    FD_TEST( saw_handoff && saw_probing && saw_reverting && saw_reverted && !saw_full );
    FD_TEST( open_ended_reqs==1UL );
  } else if( mode==2 || mode==6 ) {
    /* Non-network-starved (mode 2) or short remaining time (mode 6)
       evaluated maybe_start_handoff and stayed single. */
    FD_TEST( !ctx->probe_eligible && !saw_handoff && !saw_probing && accepted_cnt==1UL && bounded_206_reqs==0UL );
  } else if( mode==3 || mode==7 ) {
    FD_TEST( !ctx->probe_eligible && !saw_handoff && !saw_probing && accepted_cnt==1UL && bounded_206_reqs==0UL );
  } else if( mode==4 ) {
    FD_TEST( saw_handoff && !saw_probing && !saw_full && total_200_reqs==1UL && bounded_206_reqs==0UL );
  } else if( mode==5 ) {
    FD_TEST( saw_handoff && saw_probing && dropped_once==1 && bounded_206_reqs>=10UL );
  }

  for( ulong s=0UL; s<accepted_cnt; s++ ) {
    if( sconns[ s ].fd>=0 ) FD_TEST( !close( sconns[ s ].fd ) );
  }
  FD_TEST( !close( listener ) );
  FD_TEST( !close( epoll_fd ) );
  test_use_fake_clock = 0;
}

static void
test_parallel_redirect_and_size_mismatch( void ) {
  ulong const conn_cnt    = 4UL;
  ulong const probe_conns = 3UL;
  ulong const chunk_sz    = 1024UL;
  ulong const total_sz    = 24UL*chunk_sz + 77UL;

  static uchar payload[ 25UL*1024UL ];
  for( ulong i=0UL; i<total_sz; i++ ) payload[ i ] = (uchar)((i*73UL + (i>>8)*13UL + (i/chunk_sz)*29UL + 9UL) & 0xFFUL);

  static fd_sshttp_t https[ 4 ];
  static uchar       stage[ 4UL*1024UL ];
  static uchar       input[ sizeof(fd_ssctrl_start_t) ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  static ulong       waker_fseq[ FD_FSEQ_FOOTPRINT/sizeof(ulong) ] __attribute__((aligned(FD_FSEQ_ALIGN)));

  /* Test A: 302 redirect from listener A (RPC port) to listener B
     (snapsv port) with snapshot filename resolution, followed by
     adaptive parallel Range fan-out directly to listener B. */
  int epoll_fd = epoll_create1( 0 );
  FD_TEST( epoll_fd!=-1 );
  int listen_a = socket( AF_INET, SOCK_STREAM|SOCK_NONBLOCK, 0 );
  int listen_b = socket( AF_INET, SOCK_STREAM|SOCK_NONBLOCK, 0 );
  FD_TEST( listen_a>=0 && listen_b>=0 );
  struct sockaddr_in sa_a = { .sin_family = AF_INET, .sin_addr = { .s_addr = htonl( INADDR_LOOPBACK ) } };
  struct sockaddr_in sa_b = { .sin_family = AF_INET, .sin_addr = { .s_addr = htonl( INADDR_LOOPBACK ) } };
  socklen_t sz_a = sizeof(sa_a), sz_b = sizeof(sa_b);
  FD_TEST( !bind( listen_a, fd_type_pun( &sa_a ), sizeof(sa_a) ) && !getsockname( listen_a, fd_type_pun( &sa_a ), &sz_a ) && !listen( listen_a, 8 ) );
  FD_TEST( !bind( listen_b, fd_type_pun( &sa_b ), sizeof(sa_b) ) && !getsockname( listen_b, fd_type_pun( &sa_b ), &sz_b ) && !listen( listen_b, 16 ) );

  fd_snapld_tile_t ctx[1];
  init_adaptive_ctx( ctx, https, stage, input, waker_fseq, epoll_fd, conn_cnt, probe_conns, chunk_sz, 25L*1000L*1000L );
  test_use_fake_clock = 1;
  test_fake_now_ns    = 1000L * 1000L * 1000L;
  publish_cnt = init_cnt = rearm_cnt = published_total_sz = published_data_len = 0UL;
  fd_ssctrl_init_t * init = (fd_ssctrl_init_t *)input;
  fd_memset( init, 0, sizeof(*init) );
  init->slot        = 123UL;
  init->is_redirect = 1;
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_CTRL_INIT_FULL, 0UL, sizeof(*init), 0UL, 0UL, 0UL, NULL ) );

  fd_ssctrl_start_t * start = (fd_ssctrl_start_t *)input;
  fd_memset( start, 0, sizeof(*start) );
  start->addr = (fd_ip4_port_t){ .addr = sa_a.sin_addr.s_addr, .port = sa_a.sin_port };
  fd_cstr_ncpy( start->hostname, "localhost", sizeof(start->hostname) );
  fd_cstr_ncpy( start->path, "/snapshot.tar.bz2", sizeof(start->path) );
  start->path_len = strlen( start->path );
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_CTRL_START, 0UL, sizeof(*start), 0UL, 0UL, 0UL, NULL ) );

  ulong accepted_a = 0UL;
  int   fd_a       = -1;
  char  req_a[ 1024 ]; req_a[ 0 ] = 0; ulong req_a_len = 0UL;
  struct test_srv_conn sconns[ 32 ];
  for( ulong i=0UL; i<32UL; i++ ) sconns[ i ].fd = -1;
  ulong accepted_b = 0UL;
  int   prev_idle  = 0;

  for( ulong iter=0UL; ctx->state==FD_SNAPSHOT_STATE_PROCESSING; iter++ ) {
    FD_TEST( iter<50000UL );
    if( prev_idle ) {
      test_fake_now_ns += 500000L;
      for( ulong s=0UL; s<accepted_b; s++ ) {
        if( sconns[ s ].fd>=0 ) {
          sconns[ s ].budget += 100UL;
          if( sconns[ s ].budget>2048UL ) sconns[ s ].budget = 2048UL;
        }
      }
    }
    int fa = accept4( listen_a, NULL, NULL, SOCK_NONBLOCK );
    if( fa>=0 ) { accepted_a++; fd_a = fa; }
    if( fd_a>=0 ) {
      long n = recv( fd_a, req_a+req_a_len, sizeof(req_a)-1UL-req_a_len, MSG_DONTWAIT );
      if( n>0L ) { req_a_len += (ulong)n; req_a[ req_a_len ] = 0; }
      if( strstr( req_a, "\r\n\r\n" ) ) {
        char redir[ 512 ];
        ulong rlen;
        FD_TEST( fd_cstr_printf_check( redir, sizeof(redir), &rlen,
          "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:%hu/snapshot-200-11111111111111111111111111111112.tar.zst\r\nContent-Length: 0\r\n\r\n",
          ntohs( sa_b.sin_port ) ) );
        FD_TEST( (long)rlen==send( fd_a, redir, rlen, MSG_NOSIGNAL ) );
        FD_TEST( !close( fd_a ) );
        fd_a = -1;
      }
    }
    for(;;) {
      int fb = accept4( listen_b, NULL, NULL, SOCK_NONBLOCK );
      if( fb<0 ) { FD_TEST( errno==EAGAIN ); break; }
      int one = 1;
      FD_TEST( !setsockopt( fb, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one) ) );
      sconns[ accepted_b++ ] = (struct test_srv_conn){ .fd = fb, .budget = 256UL };
    }
    int sent_any = 0;
    for( ulong s=0UL; s<accepted_b; s++ ) {
      struct test_srv_conn * sc = &sconns[ s ];
      if( sc->fd<0 ) continue;
      if( !sc->has_resp ) {
        long n = recv( sc->fd, sc->req+sc->req_len, sizeof(sc->req)-1UL-sc->req_len, MSG_DONTWAIT );
        if( n>0L ) { sc->req_len += (ulong)n; sc->req[ sc->req_len ] = 0; }
        else if( n==0L ) { FD_TEST( !close( sc->fd ) ); sc->fd = -1; continue; }
        if( !strstr( sc->req, "\r\n\r\n" ) ) continue;
        FD_TEST( strstr( sc->req, "GET /snapshot-200-11111111111111111111111111111112.tar.zst HTTP/1.1" ) );
        char * rh = strstr( sc->req, "Range: bytes=" );
        if( !rh ) {
          char hdr[ 256 ]; ulong hlen;
          FD_TEST( fd_cstr_printf_check( hdr, sizeof(hdr), &hlen,
            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: %lu\r\n\r\n", total_sz ) );
          FD_TEST( (long)hlen==send( sc->fd, hdr, hlen, MSG_NOSIGNAL ) );
          sc->range_start = 0UL; sc->range_end = total_sz - 1UL; sc->sent = 0UL; sc->has_resp = 1;
        } else {
          ulong r0 = 0UL, r1 = 0UL;
          int pc = sscanf( rh+13, "%lu-%lu", &r0, &r1 );
          if( pc==1 ) r1 = total_sz - 1UL;
          else if( r1>=total_sz ) r1 = total_sz - 1UL;
          sc->range_start = r0; sc->range_end = r1; sc->sent = 0UL; sc->has_resp = 1;
          char hdr[ 256 ]; ulong hlen;
          FD_TEST( fd_cstr_printf_check( hdr, sizeof(hdr), &hlen,
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes %lu-%lu/%lu\r\nContent-Length: %lu\r\n\r\n",
            r0, r1, total_sz, (r1-r0)+1UL ) );
          FD_TEST( (long)hlen==send( sc->fd, hdr, hlen, MSG_NOSIGNAL ) );
        }
        sc->req_len = 0UL; sc->req[ 0 ] = 0;
        sent_any = 1;
      }
      if( sc->has_resp ) {
        ulong total_len = (sc->range_end-sc->range_start)+1UL;
        ulong want = fd_ulong_min( total_len - sc->sent, sc->budget );
        if( want>0UL ) {
          long n = send( sc->fd, payload+sc->range_start+sc->sent, want, MSG_NOSIGNAL|MSG_DONTWAIT );
          if( n>0L ) { sc->sent += (ulong)n; sc->budget -= (ulong)n; sent_any = 1; }
          else if( n<0L && (errno==EPIPE || errno==ECONNRESET) ) { FD_TEST( !close( sc->fd ) ); sc->fd = -1; continue; }
        }
        if( sc->fd>=0 && sc->sent==total_len ) sc->has_resp = 0;
      }
    }
    struct epoll_event ev;
    if( sent_any || epoll_wait( epoll_fd, &ev, 1, 0 )>0 ) fd_fseq_update( ctx->waker_fseq, 1UL );
    int busy = 0;
    after_credit( ctx, test_stem, NULL, &busy );
    prev_idle = (!sent_any && !busy);
    if( prev_idle ) sched_yield();
  }
  FD_TEST( ctx->state==FD_SNAPSHOT_STATE_FINISHING );
  FD_TEST( accepted_a==1UL && accepted_b>=probe_conns );
  FD_TEST( published_total_sz==total_sz && published_data_len==total_sz );
  FD_TEST( !memcmp( published_data, payload, total_sz ) );
  for( ulong s=0UL; s<accepted_b; s++ ) if( sconns[ s ].fd>=0 ) FD_TEST( !close( sconns[ s ].fd ) );
  if( fd_a>=0 ) FD_TEST( !close( fd_a ) );
  FD_TEST( !close( listen_a ) );

  /* Test B: worker reports a different total_sz in Content-Range after
     handoff -> snapld must abort with FD_SNAPSHOT_MSG_CTRL_ERROR. */
  ctx->state = FD_SNAPSHOT_STATE_IDLE;
  publish_cnt = published_total_sz = published_data_len = 0UL;
  fd_memset( init, 0, sizeof(*init) );
  init->slot = 123UL;
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_CTRL_INIT_FULL, 0UL, sizeof(*init), 0UL, 0UL, 0UL, NULL ) );
  fd_memset( start, 0, sizeof(*start) );
  start->addr = (fd_ip4_port_t){ .addr = sa_b.sin_addr.s_addr, .port = sa_b.sin_port };
  fd_cstr_ncpy( start->hostname, "localhost", sizeof(start->hostname) );
  fd_cstr_ncpy( start->path, "/snapshot-200-11111111111111111111111111111112.tar.zst", sizeof(start->path) );
  start->path_len = strlen( start->path );
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_CTRL_START, 0UL, sizeof(*start), 0UL, 0UL, 0UL, NULL ) );

  accepted_b = 0UL;
  for( ulong i=0UL; i<32UL; i++ ) sconns[ i ].fd = -1;
  test_fake_now_ns = 1000L * 1000L * 1000L;
  prev_idle        = 0;
  for( ulong iter=0UL; ctx->state==FD_SNAPSHOT_STATE_PROCESSING; iter++ ) {
    FD_TEST( iter<50000UL );
    if( prev_idle ) {
      test_fake_now_ns += 500000L;
      for( ulong s=0UL; s<accepted_b; s++ ) {
        if( sconns[ s ].fd>=0 ) {
          sconns[ s ].budget += 100UL;
          if( sconns[ s ].budget>2048UL ) sconns[ s ].budget = 2048UL;
        }
      }
    }
    for(;;) {
      int fb = accept4( listen_b, NULL, NULL, SOCK_NONBLOCK );
      if( fb<0 ) { FD_TEST( errno==EAGAIN ); break; }
      int one = 1;
      FD_TEST( !setsockopt( fb, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one) ) );
      sconns[ accepted_b++ ] = (struct test_srv_conn){ .fd = fb, .budget = 256UL };
    }
    int sent_any = 0;
    for( ulong s=0UL; s<accepted_b; s++ ) {
      struct test_srv_conn * sc = &sconns[ s ];
      if( sc->fd<0 ) continue;
      if( !sc->has_resp ) {
        long n = recv( sc->fd, sc->req+sc->req_len, sizeof(sc->req)-1UL-sc->req_len, MSG_DONTWAIT );
        if( n>0L ) { sc->req_len += (ulong)n; sc->req[ sc->req_len ] = 0; }
        if( !strstr( sc->req, "\r\n\r\n" ) ) continue;
        char * rh = strstr( sc->req, "Range: bytes=" );
        if( !rh ) {
          char hdr[ 256 ]; ulong hlen;
          FD_TEST( fd_cstr_printf_check( hdr, sizeof(hdr), &hlen,
            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: %lu\r\n\r\n", total_sz ) );
          FD_TEST( (long)hlen==send( sc->fd, hdr, hlen, MSG_NOSIGNAL ) );
          sc->range_start = 0UL; sc->range_end = total_sz - 1UL; sc->sent = 0UL; sc->has_resp = 1;
        } else {
          ulong r0 = 0UL, r1 = 0UL;
          FD_TEST( sscanf( rh+13, "%lu-%lu", &r0, &r1 )==2 );
          ulong claimed_total = total_sz + 100UL;
          char hdr[ 256 ]; ulong hlen;
          FD_TEST( fd_cstr_printf_check( hdr, sizeof(hdr), &hlen,
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes %lu-%lu/%lu\r\nContent-Length: %lu\r\n\r\n",
            r0, r1, claimed_total, (r1-r0)+1UL ) );
          FD_TEST( (long)hlen==send( sc->fd, hdr, hlen, MSG_NOSIGNAL ) );
          FD_TEST( (long)((r1-r0)+1UL)==send( sc->fd, payload, (r1-r0)+1UL, MSG_NOSIGNAL ) );
          sc->has_resp = 1;
          sc->sent     = (r1-r0)+1UL;
        }
        sc->req_len = 0UL; sc->req[ 0 ] = 0;
        sent_any = 1;
      } else if( sc->range_start==0UL && sc->sent<total_sz ) {
        ulong want = fd_ulong_min( total_sz - sc->sent, sc->budget );
        if( want>0UL ) {
          long n = send( sc->fd, payload+sc->sent, want, MSG_NOSIGNAL|MSG_DONTWAIT );
          if( n>0L ) { sc->sent += (ulong)n; sc->budget -= (ulong)n; sent_any = 1; }
        }
      }
    }
    struct epoll_event ev;
    if( sent_any || epoll_wait( epoll_fd, &ev, 1, 0 )>0 ) fd_fseq_update( ctx->waker_fseq, 1UL );
    int busy = 0;
    after_credit( ctx, test_stem, NULL, &busy );
    prev_idle = (!sent_any && !busy);
    if( prev_idle ) sched_yield();
  }
  FD_TEST( ctx->state==FD_SNAPSHOT_STATE_ERROR && publish_sig==FD_SNAPSHOT_MSG_CTRL_ERROR );
  for( ulong i=0UL; i<conn_cnt; i++ ) FD_TEST( https[ i ].sockfd==-1 );
  for( ulong s=0UL; s<accepted_b; s++ ) if( sconns[ s ].fd>=0 ) FD_TEST( !close( sconns[ s ].fd ) );

  /* Test C: conn 0 drops during PAR_HANDOFF and server returns a
     mutated total_sz on conn 0's Range retry -> must abort cleanly. */
  ctx->state = FD_SNAPSHOT_STATE_IDLE;
  publish_cnt = published_total_sz = published_data_len = 0UL;
  fd_memset( init, 0, sizeof(*init) );
  init->slot = 123UL;
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_CTRL_INIT_FULL, 0UL, sizeof(*init), 0UL, 0UL, 0UL, NULL ) );
  fd_memset( start, 0, sizeof(*start) );
  start->addr = (fd_ip4_port_t){ .addr = sa_b.sin_addr.s_addr, .port = sa_b.sin_port };
  fd_cstr_ncpy( start->hostname, "localhost", sizeof(start->hostname) );
  fd_cstr_ncpy( start->path, "/snapshot-200-11111111111111111111111111111112.tar.zst", sizeof(start->path) );
  start->path_len = strlen( start->path );
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_CTRL_START, 0UL, sizeof(*start), 0UL, 0UL, 0UL, NULL ) );

  accepted_b = 0UL;
  for( ulong i=0UL; i<32UL; i++ ) sconns[ i ].fd = -1;
  test_fake_now_ns = 1000L * 1000L * 1000L;
  prev_idle        = 0;
  int dropped_c0   = 0;
  for( ulong iter=0UL; ctx->state==FD_SNAPSHOT_STATE_PROCESSING; iter++ ) {
    FD_TEST( iter<50000UL );
    if( prev_idle ) {
      test_fake_now_ns += 500000L;
      for( ulong s=0UL; s<accepted_b; s++ ) {
        if( sconns[ s ].fd>=0 ) {
          sconns[ s ].budget += 100UL;
          if( sconns[ s ].budget>2048UL ) sconns[ s ].budget = 2048UL;
        }
      }
    }
    for(;;) {
      int fb = accept4( listen_b, NULL, NULL, SOCK_NONBLOCK );
      if( fb<0 ) { FD_TEST( errno==EAGAIN ); break; }
      int one = 1;
      FD_TEST( !setsockopt( fb, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one) ) );
      sconns[ accepted_b++ ] = (struct test_srv_conn){ .fd = fb, .budget = 256UL };
    }
    int sent_any = 0;
    for( ulong s=0UL; s<accepted_b; s++ ) {
      struct test_srv_conn * sc = &sconns[ s ];
      if( sc->fd<0 ) continue;
      if( !sc->has_resp ) {
        long n = recv( sc->fd, sc->req+sc->req_len, sizeof(sc->req)-1UL-sc->req_len, MSG_DONTWAIT );
        if( n>0L ) { sc->req_len += (ulong)n; sc->req[ sc->req_len ] = 0; }
        if( !strstr( sc->req, "\r\n\r\n" ) ) continue;
        char * rh = strstr( sc->req, "Range: bytes=" );
        if( !rh ) {
          char hdr[ 256 ]; ulong hlen;
          FD_TEST( fd_cstr_printf_check( hdr, sizeof(hdr), &hlen,
            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: %lu\r\n\r\n", total_sz ) );
          FD_TEST( (long)hlen==send( sc->fd, hdr, hlen, MSG_NOSIGNAL ) );
          sc->range_start = 0UL; sc->range_end = total_sz - 1UL; sc->sent = 0UL; sc->has_resp = 1; sc->is_200 = 1;
        } else {
          ulong r0 = 0UL, r1 = 0UL;
          FD_TEST( sscanf( rh+13, "%lu-%lu", &r0, &r1 )==2 );
          if( r0<ctx->handoff_cut ) {
            ulong claimed_total = total_sz + 100UL;
            char hdr[ 256 ]; ulong hlen;
            FD_TEST( fd_cstr_printf_check( hdr, sizeof(hdr), &hlen,
              "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes %lu-%lu/%lu\r\nContent-Length: %lu\r\n\r\n",
              r0, r1, claimed_total, (r1-r0)+1UL ) );
            FD_TEST( (long)hlen==send( sc->fd, hdr, hlen, MSG_NOSIGNAL ) );
            FD_TEST( (long)((r1-r0)+1UL)==send( sc->fd, payload, (r1-r0)+1UL, MSG_NOSIGNAL ) );
            sc->sent = (r1-r0)+1UL;
          }
          sc->has_resp = 1;
        }
        sc->req_len = 0UL; sc->req[ 0 ] = 0;
        sent_any = 1;
      } else if( sc->is_200 ) {
        if( ctx->par_phase==FD_SNAPLD_PAR_HANDOFF && !dropped_c0 ) {
          FD_TEST( !close( sc->fd ) );
          sc->fd = -1;
          dropped_c0 = 1;
          sent_any = 1;
          continue;
        }
        ulong want = fd_ulong_min( total_sz - sc->sent, sc->budget );
        if( want>0UL ) {
          long n = send( sc->fd, payload+sc->sent, want, MSG_NOSIGNAL|MSG_DONTWAIT );
          if( n>0L ) { sc->sent += (ulong)n; sc->budget -= (ulong)n; sent_any = 1; }
        }
      }
    }
    struct epoll_event ev;
    if( sent_any || epoll_wait( epoll_fd, &ev, 1, 0 )>0 ) fd_fseq_update( ctx->waker_fseq, 1UL );
    int busy = 0;
    after_credit( ctx, test_stem, NULL, &busy );
    prev_idle = (!sent_any && !busy);
    if( prev_idle ) sched_yield();
  }
  FD_TEST( dropped_c0==1 && ctx->state==FD_SNAPSHOT_STATE_ERROR && publish_sig==FD_SNAPSHOT_MSG_CTRL_ERROR );
  for( ulong i=0UL; i<conn_cnt; i++ ) FD_TEST( https[ i ].sockfd==-1 );
  for( ulong s=0UL; s<accepted_b; s++ ) if( sconns[ s ].fd>=0 ) FD_TEST( !close( sconns[ s ].fd ) );

  /* Test D1 & D2: conn 0 drops during PAR_HANDOFF (handoff_retried=1),
     then all extra workers are rejected with 503 (forcing abort_handoff
     while conn 0 is on a bounded [off, handoff_cut-1] retry).
       mutate_sz=0 (D1): must reopen an open-ended Range in PAR_REVERTED
         and complete the full archive (not truncate at handoff_cut).
       mutate_sz=1 (D2): reopened open-ended Range reports mutated
         total_sz -> must abort with CTRL_ERROR. */
  for( int mutate_sz=0; mutate_sz<=1; mutate_sz++ ) {
    ctx->state = FD_SNAPSHOT_STATE_IDLE;
    publish_cnt = published_total_sz = published_data_len = 0UL;
    fd_memset( init, 0, sizeof(*init) );
    init->slot = 123UL;
    FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_CTRL_INIT_FULL, 0UL, sizeof(*init), 0UL, 0UL, 0UL, NULL ) );
    fd_memset( start, 0, sizeof(*start) );
    start->addr = (fd_ip4_port_t){ .addr = sa_b.sin_addr.s_addr, .port = sa_b.sin_port };
    fd_cstr_ncpy( start->hostname, "localhost", sizeof(start->hostname) );
    fd_cstr_ncpy( start->path, "/snapshot-200-11111111111111111111111111111112.tar.zst", sizeof(start->path) );
    start->path_len = strlen( start->path );
    FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_CTRL_START, 0UL, sizeof(*start), 0UL, 0UL, 0UL, NULL ) );

    accepted_b = 0UL;
    for( ulong i=0UL; i<32UL; i++ ) sconns[ i ].fd = -1;
    test_fake_now_ns   = 1000L * 1000L * 1000L;
    prev_idle          = 0;
    dropped_c0         = 0;
    ulong open_reqs_d  = 0UL;
    int   saw_rev_d    = 0;
    int   hold_workers = 1;
    for( ulong iter=0UL; ctx->state==FD_SNAPSHOT_STATE_PROCESSING; iter++ ) {
      FD_TEST( iter<50000UL );
      if( ctx->par_phase==FD_SNAPLD_PAR_REVERTED ) saw_rev_d = 1;
      if( prev_idle ) {
        test_fake_now_ns += 500000L;
        for( ulong s=0UL; s<accepted_b; s++ ) {
          if( sconns[ s ].fd>=0 ) {
            sconns[ s ].budget += 100UL;
            if( sconns[ s ].budget>2048UL ) sconns[ s ].budget = 2048UL;
          }
        }
      }
      for(;;) {
        int fb = accept4( listen_b, NULL, NULL, SOCK_NONBLOCK );
        if( fb<0 ) { FD_TEST( errno==EAGAIN ); break; }
        int one = 1;
        FD_TEST( !setsockopt( fb, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one) ) );
        sconns[ accepted_b++ ] = (struct test_srv_conn){ .fd = fb, .budget = 256UL };
      }
      /* Wait until conn 0 drops and retries bounded Range before
         rejecting the extra workers so abort_handoff runs with
         handoff_retried==1. */
      if( ctx->handoff_retried ) hold_workers = 0;
      int sent_any = 0;
      for( ulong s=0UL; s<accepted_b; s++ ) {
        struct test_srv_conn * sc = &sconns[ s ];
        if( sc->fd<0 ) continue;
        if( !sc->has_resp ) {
          long n = recv( sc->fd, sc->req+sc->req_len, sizeof(sc->req)-1UL-sc->req_len, MSG_DONTWAIT );
          if( n>0L ) { sc->req_len += (ulong)n; sc->req[ sc->req_len ] = 0; }
          if( !strstr( sc->req, "\r\n\r\n" ) ) continue;
          char * rh = strstr( sc->req, "Range: bytes=" );
          if( !rh ) {
            char hdr[ 256 ]; ulong hlen;
            FD_TEST( fd_cstr_printf_check( hdr, sizeof(hdr), &hlen,
              "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: %lu\r\n\r\n", total_sz ) );
            FD_TEST( (long)hlen==send( sc->fd, hdr, hlen, MSG_NOSIGNAL ) );
            sc->range_start = 0UL; sc->range_end = total_sz - 1UL; sc->sent = 0UL; sc->has_resp = 1; sc->is_200 = 1;
            sc->req_len = 0UL; sc->req[ 0 ] = 0;
            sent_any = 1;
          } else {
            ulong r0 = 0UL, r1 = 0UL;
            int   pcnt = sscanf( rh+13, "%lu-%lu", &r0, &r1 );
            if( pcnt==1 ) {
              open_reqs_d++;
              ulong claimed_total = mutate_sz ? total_sz - 100UL : total_sz;
              r1 = claimed_total - 1UL;
              char hdr[ 256 ]; ulong hlen;
              FD_TEST( fd_cstr_printf_check( hdr, sizeof(hdr), &hlen,
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes %lu-%lu/%lu\r\nContent-Length: %lu\r\n\r\n",
                r0, r1, claimed_total, (r1-r0)+1UL ) );
              FD_TEST( (long)hlen==send( sc->fd, hdr, hlen, MSG_NOSIGNAL ) );
              sc->range_start = r0; sc->range_end = r1; sc->sent = 0UL; sc->has_resp = 1; sc->is_200 = 0;
              sc->req_len = 0UL; sc->req[ 0 ] = 0;
              sent_any = 1;
            } else {
              FD_TEST( pcnt==2 );
              if( r0>=ctx->handoff_cut ) {
                if( hold_workers ) continue;
                char const * r503 = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                FD_TEST( (long)strlen( r503 )==send( sc->fd, r503, strlen( r503 ), MSG_NOSIGNAL ) );
                FD_TEST( !close( sc->fd ) );
                sc->fd = -1;
                sent_any = 1;
              } else {
                /* Hold conn 0's bounded retry response while extra
                   workers receive 503 and trigger abort_handoff. */
                continue;
              }
            }
          }
        } else if( sc->is_200 ) {
          if( ctx->par_phase==FD_SNAPLD_PAR_HANDOFF && !dropped_c0 ) {
            FD_TEST( !close( sc->fd ) );
            sc->fd = -1;
            dropped_c0 = 1;
            sent_any = 1;
            continue;
          }
          ulong want = fd_ulong_min( total_sz - sc->sent, sc->budget );
          if( want>0UL ) {
            long n = send( sc->fd, payload+sc->sent, want, MSG_NOSIGNAL|MSG_DONTWAIT );
            if( n>0L ) { sc->sent += (ulong)n; sc->budget -= (ulong)n; sent_any = 1; }
          }
        } else {
          ulong total_len = (sc->range_end - sc->range_start) + 1UL;
          ulong want      = fd_ulong_min( total_len - sc->sent, sc->budget );
          if( want>0UL ) {
            long n = send( sc->fd, payload + sc->range_start + sc->sent, want, MSG_NOSIGNAL|MSG_DONTWAIT );
            if( n>0L ) { sc->sent += (ulong)n; sc->budget -= (ulong)n; sent_any = 1; }
          }
        }
      }
      struct epoll_event ev;
      if( sent_any || epoll_wait( epoll_fd, &ev, 1, 0 )>0 ) fd_fseq_update( ctx->waker_fseq, 1UL );
      int busy = 0;
      after_credit( ctx, test_stem, NULL, &busy );
      prev_idle = (!sent_any && !busy);
      if( prev_idle ) sched_yield();
    }
    FD_TEST( dropped_c0==1 && open_reqs_d==1UL && saw_rev_d==1 );
    if( mutate_sz ) {
      FD_TEST( ctx->state==FD_SNAPSHOT_STATE_ERROR && publish_sig==FD_SNAPSHOT_MSG_CTRL_ERROR );
    } else {
      FD_TEST( ctx->state==FD_SNAPSHOT_STATE_FINISHING && publish_sig==FD_SNAPSHOT_MSG_LOAD_COMPLETE );
      FD_TEST( published_data_len==total_sz && !memcmp( published_data, payload, total_sz ) );
    }
    for( ulong i=0UL; i<conn_cnt; i++ ) FD_TEST( https[ i ].sockfd==-1 );
    for( ulong s=0UL; s<accepted_b; s++ ) if( sconns[ s ].fd>=0 ) FD_TEST( !close( sconns[ s ].fd ) );
  }

  /* Test E: HTTPS download must never be probe-eligible even when
     load_full=1, total_sz >= par_min_sz, and Accept-Ranges: bytes. */
  ctx->state = FD_SNAPSHOT_STATE_IDLE;
  publish_cnt = published_total_sz = published_data_len = 0UL;
  fd_memset( init, 0, sizeof(*init) );
  init->slot = 123UL;
  FD_TEST( !returnable_frag( ctx, 0UL, 0UL, FD_SNAPSHOT_MSG_CTRL_INIT_FULL, 0UL, sizeof(*init), 0UL, 0UL, 0UL, NULL ) );
  ctx->dl_is_https = 1;
  https[ 0 ].accepts_ranges = 1;
  https[ 0 ].total_sz       = total_sz;
  https[ 0 ].path_len       = strlen( "/snapshot-200-11111111111111111111111111111112.tar.zst" );
  fd_cstr_ncpy( https[ 0 ].path, "/snapshot-200-11111111111111111111111111111112.tar.zst", sizeof(https[ 0 ].path) );
  FD_TEST( !emit_http_meta( ctx, test_stem, output, 0UL, 1000L ) );
  FD_TEST( !ctx->probe_eligible );

  FD_TEST( !close( listen_b ) );
  FD_TEST( !close( epoll_fd ) );
  test_use_fake_clock = 0;
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  test_epoll_fd = epoll_create1( 0 );
  FD_TEST( test_epoll_fd!=-1 );
  test_start( 0, 0 );
  test_start( 0, 1 );
  test_start( 1, 0 );
  test_parked();
  test_adaptive_parallel( 0 );
  test_adaptive_parallel( 1 );
  test_adaptive_parallel( 2 );
  test_adaptive_parallel( 3 );
  test_adaptive_parallel( 4 );
  test_adaptive_parallel( 5 );
  test_adaptive_parallel( 6 );
  test_adaptive_parallel( 7 );
  test_parallel_redirect_and_size_mismatch();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
