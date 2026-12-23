#if !FD_HAS_HOSTED
#error "This target requires FD_HAS_HOSTED"
#endif

#define FD_TILE_TEST
#include "fd_snapsv_tile.c"
#include "../../disco/topo/fd_topob.h"
#include "../../util/sanitize/fd_fuzz.h"
#include "../../util/sanitize/fd_msan.h"
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/mman.h>

#define FUZZ_SNAP_MAX  (8UL)
#define FUZZ_CONN_MAX  (8UL)
#define FUZZ_SQ_DEPTH  (SQE_PER_CONN*FUZZ_CONN_MAX)
#define FUZZ_CQ_DEPTH  (CQE_PER_CONN*FUZZ_CONN_MAX)
#define FUZZ_OUT_DEPTH (128UL)
#define FUZZ_FILE_SZ   (16384UL)
#define FUZZ_MAX_ITERS (128U)
#define FUZZ_STEP_NS   (FD_SNAPSV_SYNC_PERIOD)

struct fuzz_client {
  uchar const * req;
  uint          req_sz;
  uint          req_cur;
  uint          chunk_max;
  uint          send_max;
  uint          closing:1;
};

typedef struct fuzz_client fuzz_client_t;

static struct {
  fd_topo_t         topo[1];
  fd_snapsv_t *     ctx;
  fd_stem_context_t stem[1];
  fd_stem_tile_in_t stem_in[1];
  ulong             stem_fseq;
  fd_frag_meta_t *  out_mcache[1];
  ulong             out_seq[1];
  ulong             out_depth[1];
  int               out_reliable[1];
  fd_io_uring_sqe_t accept_sqe;
  int               has_accept_sqe;
  atomic_uint       sq_ctrl[ 4 ];
  fd_io_uring_sqe_t sqes[ FUZZ_SQ_DEPTH ];
  atomic_uint       cq_ctrl[ 3 ];
  fd_io_uring_cqe_t cqes[ FUZZ_CQ_DEPTH ];
  uchar             snap_file[ FUZZ_FILE_SZ ];
} g_env;

static void
post_cqe( fd_io_uring_cq_t * cq,
          ulong              user_data,
          int                res ) {
  uint head = atomic_load_explicit( cq->khead, memory_order_relaxed );
  uint tail = atomic_load_explicit( cq->ktail, memory_order_relaxed );
  FD_TEST( tail - head < cq->depth );
  uint mask = cq->depth - 1U;
  cq->cqes[ tail & mask ] = (fd_io_uring_cqe_t) {
    .user_data = user_data,
    .res       = res,
    .flags     = 0U
  };
  atomic_store_explicit( cq->ktail, tail + 1U, memory_order_release );
}

static void
check_iobuf( ulong addr,
             ulong len ) {
  fd_snapsv_t const * ctx = g_env.ctx;
  ulong off = addr - (ulong)ctx->iobuf0;
  FD_TEST( off < 2UL*FUZZ_CONN_MAX*ctx->iobuf_sz );
  FD_TEST( len <= ctx->iobuf_sz - off%ctx->iobuf_sz );
}

static void
handle_sqe( fuzz_client_t *     client,
            fd_io_uring_sqe_t * sqe,
            fd_io_uring_cq_t *  cq ) {
  switch( sqe->opcode ) {
  case FD_IORING_OP_ACCEPT:
    FD_TEST( !g_env.has_accept_sqe );
    g_env.accept_sqe     = *sqe;
    g_env.has_accept_sqe = 1;
    break;
  case FD_IORING_OP_RECV:
    FD_TEST( sqe->flags & FD_IOSQE_FIXED_FILE );
    FD_TEST( sqe->len > 0U );
    if( !(sqe->msg_flags & MSG_TRUNC) ) {
      check_iobuf( sqe->addr, sqe->len );
    }
    if( !client->closing && client->req_cur < client->req_sz ) {
      uint avail = client->req_sz - client->req_cur;
      uint len   = fd_uint_min( sqe->len, avail );
      if( (sqe->msg_flags & MSG_PEEK) && client->chunk_max ) {
        len = fd_uint_min( len, client->chunk_max );
      }
      if( !(sqe->msg_flags & MSG_TRUNC) ) {
        memcpy( (void *)sqe->addr, client->req + client->req_cur, len );
      }
      if( !(sqe->msg_flags & MSG_PEEK) ) {
        client->req_cur += len;
      }
      post_cqe( cq, sqe->user_data, (int)len );
    } else {
      post_cqe( cq, sqe->user_data, 0 );
    }
    break;
  case FD_IORING_OP_SEND: {
    FD_TEST( sqe->flags & FD_IOSQE_FIXED_FILE );
    check_iobuf( sqe->addr, sqe->len );
    if( client->closing ) {
      post_cqe( cq, sqe->user_data, -EPIPE );
      break;
    }
    uint len = sqe->len;
    if( len ) {
      uchar const * buf = (uchar const *)sqe->addr;
      fd_msan_check( buf, len );
      uchar x = 0;
      for( uint i=0U; i<len; i++ ) x ^= buf[ i ];
      FD_COMPILER_FORGET( x );
    }
    if( client->send_max ) len = fd_uint_min( len, client->send_max );
    post_cqe( cq, sqe->user_data, (int)len );
    break;
  }
  case FD_IORING_OP_READ_FIXED: {
    FD_TEST( sqe->flags & FD_IOSQE_FIXED_FILE );
    FD_TEST( sqe->fd >= (int)FIXED_FD_CNT && sqe->fd < (int)(FIXED_FD_CNT + FUZZ_SNAP_MAX) );
    check_iobuf( sqe->addr, sqe->len );
    ulong off = fd_ulong_min( sqe->off, FUZZ_FILE_SZ );
    ulong len = fd_ulong_min( sqe->len, FUZZ_FILE_SZ - off );
    memcpy( (void *)sqe->addr, g_env.snap_file + off, len );
    post_cqe( cq, sqe->user_data, (int)len );
    break;
  }
  case FD_IORING_OP_SHUTDOWN:
    FD_TEST( sqe->flags & FD_IOSQE_FIXED_FILE );
    FD_TEST( sqe->len==SHUT_RDWR );
    client->closing = 1;
    post_cqe( cq, sqe->user_data, 0 );
    break;
  case FD_IORING_OP_LINK_TIMEOUT:
    post_cqe( cq, sqe->user_data, 0 );
    break;
  default:
    FD_LOG_CRIT(( "unhandled SQE op %u", sqe->opcode ));
  }
}

static void
drive_ring( fuzz_client_t * client ) {
  fd_io_uring_sq_t * sq      = g_env.ctx->ring->sq;
  fd_io_uring_cq_t * cq      = g_env.ctx->ring->cq;
  uint               sq_head = atomic_load_explicit( sq->khead, memory_order_relaxed );
  uint               sq_mask = sq->depth - 1U;
  for(;;) {
    fd_io_uring_sqe_t * sqe = &sq->sqes[ sq_head & sq_mask ];
    if( sqe->opcode==FD_IORING_OP_NOP ) break;
    handle_sqe( client, sqe, cq );
    memset( sqe, 0, sizeof(*sqe) );
    sq_head++;
  }
  atomic_store_explicit( sq->khead, sq_head, memory_order_release );
  sq->sqe_head = sq_head;
}

static void
add_snap( ulong        slot,
          ulong        base_slot,
          uint         pool_idx,
          char const * name ) {
  fd_snapsv_t *     ctx   = g_env.ctx;
  ulong             chunk = ctx->in[ 0 ].chunk0;
  fd_snapmk_msg_t * msg   = fd_chunk_to_laddr( ctx->in[ 0 ].mem, chunk );
  msg->found = (fd_snapmk_msg_found_t) {
    .slot         = slot,
    .base_slot    = base_slot,
    .sz           = FUZZ_FILE_SZ,
    .pool_idx     = pool_idx,
    .fs_timestamp = LONG_MAX
  };
  fd_cstr_ncpy( msg->found.name, name, FD_SNAP_NAME_MAX );
  returnable_frag( ctx, 0UL, 0UL, FD_SNAPMK_MSG_FOUND, chunk,
                   sizeof(fd_snapmk_msg_found_t), 0UL, 0UL, 0UL, NULL );
}

int
LLVMFuzzerInitialize( int *    argc,
                      char *** argv ) {
  (void)privileged_init;
  (void)populate_allowed_fds;
  (void)populate_allowed_seccomp;
  (void)rlimit_file_cnt;

  putenv( "FD_LOG_BACKTRACE=0" );
  setenv( "FD_LOG_PATH", "", 0 );
  fd_boot( argc, argv );
  atexit( fd_halt );
  fd_log_level_stderr_set( 4 );
  fd_log_level_core_set( 4 );

  static uchar metrics_scratch[ FD_METRICS_FOOTPRINT( 1UL ) ] __attribute__((aligned(FD_METRICS_ALIGN)));
  fd_metrics_register( (ulong *)fd_metrics_new( metrics_scratch, 1UL ) );

  for( ulong i=0UL; i<FUZZ_FILE_SZ; i++ ) g_env.snap_file[ i ] = (uchar)i;

  fd_topo_t * topo = g_env.topo;
  fd_topob_new( topo, "fuzz" );

  ulong  wksp_sz  = 16UL<<20;
  void * wksp_mem = mmap( NULL, wksp_sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( wksp_mem!=MAP_FAILED );
  ulong part_max = fd_wksp_part_max_est( wksp_sz, 64UL<<10 );
  ulong data_max = fd_wksp_data_max_est( wksp_sz, part_max );
  fd_wksp_t * wksp = fd_wksp_join( fd_wksp_new( wksp_mem, "snapsv", 1U, part_max, data_max ) );
  FD_TEST( wksp );
  FD_TEST( !fd_shmem_join_anonymous( "snapsv", FD_SHMEM_JOIN_MODE_READ_WRITE, wksp, wksp_mem,
                                     FD_SHMEM_NORMAL_PAGE_SZ, wksp_sz>>FD_SHMEM_NORMAL_LG_PAGE_SZ ) );
  fd_topo_wksp_t * topo_wksp = fd_topob_wksp( topo, "snapsv" );
  topo_wksp->wksp = wksp;

  fd_topo_link_t * in_link   = fd_topob_link( topo, "snapmk_out", "snapsv", 128UL,
                                              sizeof(fd_snapmk_msg_t), 1UL );
  void *           in_mcache = fd_wksp_alloc_laddr( wksp, fd_mcache_align(),
                                                    fd_mcache_footprint( 128UL, 0UL ), 1UL );
  in_link->mcache            = fd_mcache_join( fd_mcache_new( in_mcache, 128UL, 0UL, 0UL ) );
  topo->objs[ in_link->mcache_obj_id ].offset = fd_wksp_gaddr_fast( wksp, in_mcache );
  ulong  in_dcache_sz = fd_dcache_req_data_sz( sizeof(fd_snapmk_msg_t), 128UL, 1UL, 1 );
  void * in_dcache    = fd_wksp_alloc_laddr( wksp, fd_dcache_align(),
                                             fd_dcache_footprint( in_dcache_sz, 0UL ), 1UL );
  in_link->dcache     = fd_dcache_join( fd_dcache_new( in_dcache, in_dcache_sz, 0UL ) );
  topo->objs[ in_link->dcache_obj_id ].offset = fd_wksp_gaddr_fast( wksp, in_dcache );

  fd_topo_link_t * out_link   = fd_topob_link( topo, "snapsv_out", "snapsv", FUZZ_OUT_DEPTH,
                                               sizeof(fd_snapsv_msg_t), 1UL );
  void *           out_mcache = fd_wksp_alloc_laddr( wksp, fd_mcache_align(),
                                                     fd_mcache_footprint( FUZZ_OUT_DEPTH, 0UL ), 1UL );
  out_link->mcache            = fd_mcache_join( fd_mcache_new( out_mcache, FUZZ_OUT_DEPTH, 0UL, 0UL ) );
  topo->objs[ out_link->mcache_obj_id ].offset = fd_wksp_gaddr_fast( wksp, out_mcache );
  ulong  out_dcache_sz = fd_dcache_req_data_sz( sizeof(fd_snapsv_msg_t), FUZZ_OUT_DEPTH, 1UL, 1 );
  void * out_dcache    = fd_wksp_alloc_laddr( wksp, fd_dcache_align(),
                                              fd_dcache_footprint( out_dcache_sz, 0UL ), 1UL );
  out_link->dcache     = fd_dcache_join( fd_dcache_new( out_dcache, out_dcache_sz, 0UL ) );
  topo->objs[ out_link->dcache_obj_id ].offset = fd_wksp_gaddr_fast( wksp, out_dcache );

  fd_topo_tile_t * tile = fd_topob_tile( topo, "snapsv", "snapsv", "snapsv", 0UL, 0, 0, 0 );
  fd_topob_tile_in( topo, "snapsv", 0UL, "snapsv", "snapmk_out", 0UL,
                    FD_TOPOB_RELIABLE, FD_TOPOB_POLLED );
  fd_topob_tile_out( topo, "snapsv", 0UL, "snapsv_out", 0UL );
  tile->snapsv.snap_max             = FUZZ_SNAP_MAX;
  tile->snapsv.conn_max             = FUZZ_CONN_MAX;
  tile->snapsv.send_buffer_size_kib = 4UL;
  tile->snapsv.idle_timeout_millis  = 3000UL;
  tile->snapsv.send_timeout_millis  = 1000UL;

  fd_snapsv_t * ctx = fd_wksp_alloc_laddr( wksp, scratch_align(), scratch_footprint( tile ), 1UL );
  FD_TEST( ctx );
  topo->objs[ tile->tile_obj_id ].offset = fd_wksp_gaddr_fast( wksp, ctx );
  memset( ctx, 0, sizeof(*ctx) );
  ctx->conn_max              = FUZZ_CONN_MAX;
  ctx->conn0_fd_idx          = FIXED_FD_CNT + FUZZ_SNAP_MAX;
  ctx->accept_addr.ss_family = AF_INET;
  ctx->ring->ioring_fd       = -1;
  FD_TEST( snapsv_sq_depth( tile )==FUZZ_SQ_DEPTH );
  FD_TEST( snapsv_cq_depth( tile )==FUZZ_CQ_DEPTH );
  ctx->ring->sq->depth     = (uint)FUZZ_SQ_DEPTH;
  ctx->ring->cq->depth     = (uint)FUZZ_CQ_DEPTH;
  ctx->ring->sq->khead     = g_env.sq_ctrl;
  ctx->ring->sq->ktail     = g_env.sq_ctrl + 1;
  ctx->ring->sq->kflags    = g_env.sq_ctrl + 2;
  ctx->ring->sq->kdropped  = g_env.sq_ctrl + 3;
  ctx->ring->sq->sqes      = g_env.sqes;
  ctx->ring->cq->khead     = g_env.cq_ctrl;
  ctx->ring->cq->ktail     = g_env.cq_ctrl + 1;
  ctx->ring->cq->koverflow = g_env.cq_ctrl + 2;
  ctx->ring->cq->cqes      = g_env.cqes;

  unprivileged_init( topo, tile );
  g_env.ctx = ctx;

  g_env.stem_in[ 0 ]    = (fd_stem_tile_in_t){ .fseq = &g_env.stem_fseq };
  g_env.out_mcache[ 0 ] = out_link->mcache;
  g_env.out_depth[ 0 ]  = FUZZ_OUT_DEPTH;
  g_env.stem[ 0 ]       = (fd_stem_context_t) {
    .mcaches      = g_env.out_mcache,
    .seqs         = g_env.out_seq,
    .depths       = g_env.out_depth,
    .out_reliable = g_env.out_reliable,
    .in           = g_env.stem_in
  };

  add_snap( 100UL, ULONG_MAX, 0U, "snapshot-100-11111111111111111111111111111111.tar.zst" );
  add_snap( 200UL, 100UL,     1U, "incremental-snapshot-100-200-11111111111111111111111111111111.tar.zst" );

  /* Capture the initial accept SQE so every input starts in the same state. */
  fuzz_client_t boot = { .closing = 1 };
  drive_ring( &boot );
  FD_TEST( g_env.has_accept_sqe );

  return 0;
}

int
LLVMFuzzerTestOneInput( uchar const * data,
                        ulong         size ) {
  if( FD_UNLIKELY( size<2UL ) ) return 0;

  /* Byte 0 caps bytes returned per MSG_PEEK (0 = full buffer);
     byte 1 caps bytes accepted per SEND (0 = full buffer). */
  uint chunk_max = data[ 0 ];
  uint send_max  = data[ 1 ];
  data += 2UL;
  size -= 2UL;
  if( size > 16384UL ) size = 16384UL;

  fd_snapsv_t * ctx = g_env.ctx;
  fd_msan_poison( ctx->iobuf0, 2UL*FUZZ_CONN_MAX*ctx->iobuf_sz );
  ctx->out.next_heartbeat = FUZZ_STEP_NS;

  fuzz_client_t client = {
    .req       = data,
    .req_sz    = (uint)size,
    .chunk_max = chunk_max,
    .send_max  = send_max
  };

  FD_TEST( g_env.has_accept_sqe );
  g_env.has_accept_sqe = 0;
  post_cqe( ctx->ring->cq, g_env.accept_sqe.user_data, 1 );

  long now = 1L;
  for( uint iter=0U; iter<FUZZ_MAX_ITERS; iter++ ) {
    int charge_busy = 0;
    after_credit_pre( ctx, g_env.stem, &charge_busy, now );
    drive_ring( &client );
    after_credit_post( ctx, g_env.stem, &charge_busy, now );
    now += FUZZ_STEP_NS;
    if( !ctx->conn_cnt ) break;
  }

  /* Drain any still-open connection cleanly before the next input. */
  client.closing = 1;
  for( uint iter=0U; iter<64U && ctx->conn_cnt; iter++ ) {
    int charge_busy = 0;
    after_credit_pre( ctx, g_env.stem, &charge_busy, now );
    drive_ring( &client );
    after_credit_post( ctx, g_env.stem, &charge_busy, now );
    now += FUZZ_STEP_NS;
  }

  /* Complete any pending accept SQE into g_env.accept_sqe. */
  drive_ring( &client );
  FD_TEST( !ctx->conn_cnt );
  FD_TEST( ctx->accept_inflight );
  FD_TEST( g_env.has_accept_sqe );
  FD_TEST( ctx->conn_free_cnt == FUZZ_CONN_MAX - 1U );
  FD_TEST( ctx->iobuf_free_cnt == FUZZ_CONN_MAX * 2U );

  FD_FUZZ_MUST_BE_COVERED;
  return 0;
}
