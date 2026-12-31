/* Drives after_credit on a hand-built snaprd context with pread and
   io_uring replaced by an in-memory accounts.db.  Every read must be 4 KiB
   aligned in offset, length and buffer (O_DIRECT), must stay inside
   the partition it started in, and every frag must carry exactly the
   partition bytes in order, one partition at a time, in the order
   compaction wants them. */

#define _GNU_SOURCE
#include <unistd.h>
static long test_pread( int fd, void * buf, size_t len, off_t off );
#define pread test_pread
#pragma GCC diagnostic ignored "-Wunused-function"
#include "../../util/io_uring/fd_io_uring.h"
static int test_submit( fd_io_uring_sq_t * sq, int ring_fd, uint wait_cnt, uint flags );
#define fd_io_uring_submit test_submit
#include "fd_snaprd_tile.c"
#include "../../flamenco/accdb/fd_accdb_private.h"

#include <stdlib.h>
#include <sys/mman.h>

#define DIRECT_FD    (777)
#define RING_FD      (778)
#define PART_FULL_SZ (1UL<<30) /* accdb allocates whole partitions */
#define DEPTH        (4UL)
#define MTU          FD_BACKUP_RD_MTU
#define READ_MAX     (5UL<<20) /* short reads, still block multiples */

/* the fake file holds word hash(w) at byte offset 8*w */

static void
image_fill( uchar * buf,
            ulong   off,
            ulong   len ) {
  for( ulong i=0UL; i<len; i+=8UL ) FD_STORE( ulong, buf+i, fd_ulong_hash( (off+i)>>3 ) );
}

static void
image_check( uchar const * buf,
             ulong         off,
             ulong         len ) {
  ulong i;
  for( i=0UL; i+8UL<=len; i+=8UL ) FD_TEST( FD_LOAD( ulong, buf+i )==fd_ulong_hash( (off+i)>>3 ) );
  ulong tail = fd_ulong_hash( (off+i)>>3 );
  for( ulong j=0UL; i+j<len; j++ ) FD_TEST( buf[ i+j ]==(uchar)( tail>>(8UL*j) ) );
}

static ulong read_cnt;
static ulong read_bytes;

static long
test_pread( int    fd,
            void * buf,
            size_t len,
            off_t  off ) {
  FD_TEST( fd==DIRECT_FD );
  FD_TEST( fd_ulong_is_aligned( (ulong)off, 4096UL ) );
  FD_TEST( fd_ulong_is_aligned( len,        4096UL ) );
  FD_TEST( fd_ulong_is_aligned( (ulong)buf, 4096UL ) );
  FD_TEST( len && len<=MTU );
  FD_TEST( ((ulong)off % PART_FULL_SZ)+len<=PART_FULL_SZ );
  len = fd_ulong_min( len, READ_MAX );
  image_fill( buf, (ulong)off, len );
  read_cnt++;
  read_bytes += len;
  return (long)len;
}

/* The fake ring finishes one read per wait, newest first, and only then
   writes to its buffer. */

static fd_io_uring_sqe_t fake_sqes[ SNAPRD_IO_MAX ];
static fd_io_uring_cqe_t fake_cqes[ SNAPRD_IO_MAX ];
static atomic_uint       fake_reg[ 4 ]; /* sq head, sq tail, cq head, cq tail */
static fd_io_uring_sqe_t fake_pending[ SNAPRD_IO_MAX ];
static ulong             fake_pending_cnt;
static ulong             fake_pending_max;
static uint              fake_wait_cnt;
static ulong             fake_read_cnt;

static int
test_submit( fd_io_uring_sq_t * sq,
             int                ring_fd,
             uint               wait_cnt,
             uint               flags ) {
  FD_TEST( ring_fd==RING_FD && flags==FD_IORING_ENTER_GETEVENTS && wait_cnt<=1U );
  for( ; fake_reg[0]!=sq->sqe_tail; fake_reg[0]++ ) {
    fd_io_uring_sqe_t sqe = fake_sqes[ fake_reg[0] & (SNAPRD_IO_MAX-1UL) ];
    FD_TEST( sqe.opcode==FD_IORING_OP_READ && sqe.flags==FD_IOSQE_FIXED_FILE && !sqe.fd );
    FD_TEST( fake_pending_cnt<SNAPRD_IO_MAX );
    fake_pending[ fake_pending_cnt++ ] = sqe;
  }
  atomic_store( sq->ktail, sq->sqe_tail );
  fake_pending_max = fd_ulong_max( fake_pending_max, fake_pending_cnt );
  if( !wait_cnt ) return 0;
  if( !( ++fake_wait_cnt%5U ) ) { errno = EINTR; return -1; }

  FD_TEST( fake_pending_cnt ); /* would hang */
  fd_io_uring_sqe_t sqe = fake_pending[ --fake_pending_cnt ];
  int res;
  FD_TEST( sqe.len && sqe.len<=SNAPRD_IO_SZ );
  /* the tile must pread whatever is missing */
  if(      !( fake_wait_cnt% 7U ) ) res = -EAGAIN;
  else if( !( fake_wait_cnt%11U ) ) res = -ECANCELED;
  else {
    ulong len = fake_wait_cnt%13U ? sqe.len : fd_ulong_min( sqe.len, 8192UL );
    res = (int)test_pread( DIRECT_FD, (void *)sqe.addr, len, (off_t)sqe.off );
    fake_read_cnt++;
  }
  fake_cqes[ fake_reg[3] & (SNAPRD_IO_MAX-1UL) ] = (fd_io_uring_cqe_t){ .user_data = sqe.user_data, .res = res };
  fake_reg[3]++;
  return 0;
}

static fd_snaprd_t       ctx[1];
static fd_accdb_shmem_t *     shmem;
static fd_accdb_partition_t * pool;
static fd_stem_context_t stem[1];
static fd_frag_meta_t *  mcache;
static ulong             seqs[1];
static ulong             depths[1] = { DEPTH };
static ulong             cr_avail[1];
static ulong             min_cr_avail;
static int               out_reliable[1] = { 1 };

static void
setup( void ) {
  ulong data_sz = fd_dcache_req_data_sz( MTU, DEPTH, 1UL, 1 );
  FD_TEST( data_sz );
  ulong  dcache_fp = fd_dcache_footprint( data_sz, 0UL );
  void * mem       = mmap( NULL, dcache_fp, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( mem!=MAP_FAILED );
  uchar * dcache = fd_dcache_join( fd_dcache_new( mem, data_sz, 0UL ) );
  FD_TEST( dcache );

  void * mcache_mem = aligned_alloc( fd_mcache_align(), fd_mcache_footprint( DEPTH, 0UL ) );
  mcache = fd_mcache_join( fd_mcache_new( mcache_mem, DEPTH, 0UL, 0UL ) );
  FD_TEST( mcache );

  /* snaprd reads accdb's snapshot sync word and partition state */
  ulong shmem_fp = fd_accdb_shmem_footprint( 1024UL, 16UL, 128UL, 32UL, 42UL<<20, 1UL, 1UL, 0UL );
  FD_TEST( shmem_fp );
  void * shmem_mem = aligned_alloc( fd_accdb_shmem_align(), shmem_fp );
  shmem = fd_accdb_shmem_join(
      fd_accdb_shmem_new( shmem_mem, 1024UL, 16UL, 128UL, 32UL, PART_FULL_SZ,
                          42UL<<20, 1UL, 0, 42UL, 1UL, 0UL ) );
  FD_TEST( shmem );
  shmem->snapshot_sync = FD_ACCDB_SNAPSHOT_SYNC_RUNNING;
  pool = (fd_accdb_partition_t *)( (uchar *)shmem + shmem->partition_pool_off );

  ctx->accdb           = shmem;
  ctx->accdb_direct_fd = DIRECT_FD;
  ctx->ring->sq[0] = (fd_io_uring_sq_t) { .khead = &fake_reg[0], .ktail = &fake_reg[1], .sqes = fake_sqes, .depth = SNAPRD_IO_MAX };
  ctx->ring->cq[0] = (fd_io_uring_cq_t) { .khead = &fake_reg[2], .ktail = &fake_reg[3], .cqes = fake_cqes, .depth = SNAPRD_IO_MAX };
  ctx->out.mem         = mem;
  ctx->out.chunk0      = fd_dcache_compact_chunk0( mem, dcache );
  ctx->out.wmark       = fd_dcache_compact_wmark( mem, dcache, MTU );
  ctx->out.chunk       = ctx->out.chunk0;
  ctx->out.mtu         = MTU;

  stem[0] = (fd_stem_context_t) {
    .mcaches             = &mcache,
    .seqs                = seqs,
    .depths              = depths,
    .cr_avail            = cr_avail,
    .min_cr_avail        = &min_cr_avail,
    .cr_decrement_amount = 1UL,
    .out_reliable        = out_reliable,
  };
}

/* part_set makes accdb partition idx hold sz bytes. */

static fd_accdb_partition_t *
part_set( ulong idx,
          ulong sz ) {
  fd_accdb_partition_t * p = &pool[ idx ];
  p->write_offset      = sz;
  p->compaction_offset = 0UL;
  p->bytes_freed       = 0UL;
  p->queued            = 0;
  p->compacting_now    = 0;
  shmem->partition_max = fd_ulong_max( shmem->partition_max, idx+1UL );
  return p;
}

/* start_read has accdb mark the partitions to scan, as the accdb tile
   does on SCAN, and starts reading them. */

static void
start_read( void ) {
  memset( shmem->snap_unread_sz, 0, sizeof(shmem->snap_unread_sz) ); /* the last snapshot is done */
  FD_TEST( fd_accdb_shmem_snap_scan_begin( shmem ) );
  backup_disk_load( ctx );
  ctx->state = SNAPRD_STATE_READ;
  next_partition( ctx );
}

/* run_read reads every partition, checking each frag against the file
   as snapmk would see it.  order holds the cnt partitions to expect.
   The consumer checks and releases a frag once lag newer ones were
   published.  Returns the number of frags. */

static ulong
run_read( ulong         lag,
          ulong const * order,
          ulong         cnt ) {
  FD_TEST( lag<DEPTH );
  memset( &ctx->metrics, 0, sizeof(ctx->metrics) );
  start_read();
  read_bytes = 0UL;

  ulong expect_total = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) expect_total += pool[ order[ i ] ].write_offset;
  FD_TEST( ctx->metrics.export_total_bytes==expect_total );

  ulong expect_idx  = 0UL;
  ulong expect_cur  = 0UL;
  ulong expect_read = 0UL;
  ulong seq0        = seqs[0];
  ulong cons        = seq0;
  for(;;) {
    if( ctx->state==SNAPRD_STATE_READ ) {
      ulong seq = seqs[0];
      cr_avail[0] = DEPTH-(seq-cons);
      int poll_in = 1;
      int busy    = 0;
      after_credit( ctx, stem, &poll_in, &busy );
      FD_TEST( busy && poll_in && seqs[0]-seq<=1UL );
      if( ctx->state==SNAPRD_STATE_READ && seqs[0]-cons<=lag ) continue;
    }

    fd_frag_meta_t const * m = mcache + fd_mcache_line_idx( cons, DEPTH );
    FD_TEST( m->seq==cons );
    cons++;
    if( fd_frag_meta_ctl_orig( m->ctl )==FD_BACKUP_ORIG_DISK_END ) {
      FD_TEST( !m->sz && !m->tspub );
      break;
    }
    FD_TEST( expect_idx<cnt );
    ulong expect_sz = pool[ order[ expect_idx ] ].write_offset;
    ulong frag_sz   = fd_ulong_min( MTU, expect_sz-expect_cur );
    FD_TEST( m->tspub==frag_sz );
    FD_TEST( m->sz==fd_ulong_min( frag_sz, USHORT_MAX ) );
    FD_TEST( fd_frag_meta_ctl_orig( m->ctl )==FD_BACKUP_ORIG_DISK_FRAG );
    FD_TEST( m->chunk>=ctx->out.chunk0 && m->chunk<=ctx->out.wmark );
    FD_TEST( m->sig==order[ expect_idx ]*PART_FULL_SZ+expect_cur );
    image_check( fd_chunk_to_laddr_const( ctx->out.mem, m->chunk ), m->sig, frag_sz );
    expect_read += fd_ulong_align_up( frag_sz, 4096UL );
    expect_cur  += frag_sz;
    FD_TEST( fd_frag_meta_ctl_eom( m->ctl )==( expect_cur==expect_sz ) );
    if( expect_cur==expect_sz ) { expect_idx++; expect_cur = 0UL; }
  }

  FD_TEST( expect_idx==cnt );
  FD_TEST( ctx->state==SNAPRD_STATE_IDLE && cons==seqs[0] );
  FD_TEST( !fake_pending_cnt && ctx->read_head==ctx->read_tail );
  FD_TEST( ctx->metrics.bytes_read==expect_read );
  FD_TEST( read_bytes==expect_read );
  FD_TEST( ctx->metrics.export_progress_bytes==expect_total );
  return cons-seq0;
}

static void
test_read( void ) {
  /* a 1234 byte tail, an exact frag, a sub-block partition, empty
     partitions at both ends and one compacted away; 9 frags wrap the 4
     deep ring twice.  Idle ones go by bytes freed, most first. */
  part_set( 0UL, 0UL );
  part_set( 1UL, 6UL*MTU+1234UL )->bytes_freed = 10UL;
  part_set( 2UL, MTU );
  part_set( 3UL, 4095UL )->bytes_freed = 100UL;
  part_set( 4UL, 0UL );
  part_set( 5UL, MTU )->compaction_offset = MTU;
  ulong const order0[] = { 3UL, 1UL, 2UL };
  for( ulong lag=0UL; lag<DEPTH; lag++ ) {
    read_cnt = 0UL;
    FD_TEST( run_read( lag, order0, 3UL )==10UL );
    /* 7 full frags take 4 short preads each, the two tails one each */
    if( ctx->ring->ioring_fd<0 ) FD_TEST( read_cnt==7UL*4UL+2UL );
  }

  /* being compacted, then queued in queue order, then idle */
  part_set( 1UL, MTU )->bytes_freed = 900UL;
  part_set( 2UL, MTU )->queued = 1; pool[ 2 ].compaction_ready_epoch = 7UL;
  part_set( 3UL, MTU )->queued = 1; pool[ 3 ].compaction_ready_epoch = 5UL;
  part_set( 4UL, MTU )->compacting_now = 1;
  part_set( 5UL, MTU );
  ulong const order1[] = { 4UL, 3UL, 2UL, 1UL, 5UL };
  FD_TEST( run_read( 0UL, order1, 5UL )==6UL );

  /* no data on disk: just the end frag, no read */
  for( ulong i=0UL; i<6UL; i++ ) part_set( i, 0UL );
  read_cnt = 0UL;
  FD_TEST( run_read( 0UL, NULL, 0UL )==1UL );
  FD_TEST( !read_cnt );
}

/* ERROR stops reads.  FAIL acknowledges the reset exactly once. */

static void
test_error( void ) {
  uint const states[] = { SNAPRD_STATE_IDLE, SNAPRD_STATE_DRAIN, SNAPRD_STATE_READ };
  for( ulong i=0UL; i<3UL; i++ ) {
    ctx->state = states[ i ];
    ulong seq = seqs[0];
    ulong reads = read_cnt;
    int busy = 0;
    int poll_in = 1;
    cr_avail[0] = 1UL;
    after_frag( ctx, 0UL, 0UL, FD_SNAPMK_MSG_CTRL_ERROR, 0UL, 0UL, 0UL, stem );
    after_credit( ctx, stem, &poll_in, &busy );
    FD_TEST( ctx->state==SNAPRD_STATE_ERROR && seqs[0]==seq && read_cnt==reads );
    after_frag( ctx, 0UL, 1UL, FD_SNAPMK_MSG_CTRL_FAIL, 0UL, 0UL, 0UL, stem );
    FD_TEST( ctx->state==SNAPRD_STATE_IDLE && seqs[0]==seq+1UL );
    fd_frag_meta_t const * m = mcache + fd_mcache_line_idx( seq, DEPTH );
    FD_TEST( !m->sz && fd_frag_meta_ctl_orig( m->ctl )==FD_BACKUP_ORIG_FAIL );
  }
  part_set( 0UL, 4096UL );

  /* a write in flight holds back the reads */
  int busy = 0;
  int poll_in = 1;
  shmem->joiner_cnt             = 1UL;
  shmem->joiner_epochs[ 0 ].val = 5UL;
  after_frag( ctx, 0UL, 2UL, FD_SNAPMK_MSG_CTRL_READ, 0UL, 0UL, 0UL, stem );
  after_credit( ctx, stem, &poll_in, &busy );
  FD_TEST( ctx->state==SNAPRD_STATE_DRAIN );
  shmem->joiner_epochs[ 0 ].val = ULONG_MAX;
  after_credit( ctx, stem, &poll_in, &busy );
  FD_TEST( ctx->state==SNAPRD_STATE_READ );

  ulong const order[] = { 0UL };
  FD_TEST( run_read( 0UL, order, 1UL )==2UL && read_bytes==4096UL );
}

/* ERROR with reads in flight waits for them, and gives their buffers
   back. */

static void
test_cancel( void ) {
  part_set( 0UL, 8UL*MTU );
  start_read();

  ulong chunk = ctx->out.chunk;
  ulong seq   = seqs[0];
  int busy    = 0;
  int poll_in = 1;
  cr_avail[0] = DEPTH;
  after_credit( ctx, stem, &poll_in, &busy );
  FD_TEST( seqs[0]==seq && ctx->read_tail-ctx->read_head==SNAPRD_READ_MAX && fake_pending_cnt );
  read_cnt      = 0UL;
  fake_read_cnt = 0UL;

  after_frag( ctx, 0UL, 0UL, FD_SNAPMK_MSG_CTRL_ERROR, 0UL, 0UL, 0UL, stem );
  FD_TEST( ctx->state==SNAPRD_STATE_ERROR && seqs[0]==seq );
  FD_TEST( !fake_pending_cnt && fake_reg[0]==fake_reg[1] && ctx->read_head==ctx->read_tail && ctx->out.chunk==chunk );
  FD_TEST( read_cnt==fake_read_cnt ); /* no preads for dropped frags */
  after_frag( ctx, 0UL, 1UL, FD_SNAPMK_MSG_CTRL_FAIL, 0UL, 0UL, 0UL, stem );
  FD_TEST( ctx->state==SNAPRD_STATE_IDLE && seqs[0]==seq+1UL );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  setup();

  /* blocking preads */
  ctx->ring->ioring_fd = -1;
  ctx->read_max        = 1UL;
  ctx->io_sz           = MTU;
  test_read();
  test_error();
  FD_TEST( !fake_pending_max );

  ctx->ring->ioring_fd = RING_FD;
  ctx->read_max        = SNAPRD_READ_MAX;
  ctx->io_sz           = SNAPRD_IO_SZ;
  test_read();
  FD_TEST( fake_pending_max==SNAPRD_IO_MAX );
  test_error();
  test_cancel();
  test_read();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
