/* Drives after_credit on a hand-built snaprd context with pread
   replaced by an in-memory accounts.db.  Every read must be 4 KiB
   aligned in offset, length and buffer (O_DIRECT), must stay inside
   the partition it started in, and every frag must carry exactly the
   partition bytes in order, one partition at a time (som..eom), in
   compaction priority order.  Also checks which
   partitions are marked. */

#define _GNU_SOURCE
#include <unistd.h>
static long test_pread( int fd, void * buf, size_t len, off_t off );
#define pread test_pread
#pragma GCC diagnostic ignored "-Wunused-function"
#include "fd_snaprd_tile.c"
#include "../../flamenco/accdb/fd_accdb_private.h"

#include <stdlib.h>
#include <sys/mman.h>

#define DIRECT_FD    (777)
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

static fd_snaprd_t       ctx[1];
static fd_accdb_shmem_t * shmem;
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

/* run_read reads ctx->part[] to the end, one frag per after_credit
   like stem does with STEM_BURST 1, checking each frag against the
   file as snapmk would see it.  order[] is the expected partition
   order (empty partitions are not in ctx->part[]).  Returns the number
   of frags. */

static ulong
run_read( ulong const * order,
          ulong         order_cnt ) {
  ulong expect_total = 0UL;
  for( ulong i=0UL; i<ctx->part_cnt; i++ ) expect_total += ctx->part[ i ].sz;
  ulong part_sz[ SNAPRD_PART_MAX ] = {0};
  for( ulong i=0UL; i<ctx->part_cnt; i++ ) part_sz[ ctx->part[ i ].idx ] = ctx->part[ i ].sz;
  FD_TEST( order_cnt==ctx->part_cnt );

  ctx->state = SNAPRD_STATE_READ;
  next_partition( ctx );
  memset( &ctx->metrics, 0, sizeof(ctx->metrics) );
  read_bytes = 0UL;

  ulong expect_idx  = 0UL; /* into order[] */
  ulong expect_cur  = 0UL;
  ulong expect_read = 0UL;
  ulong frag_cnt    = 0UL;
  ulong seq0        = seqs[0];
  for(;;) {
    cr_avail[0] = 1UL;
    int poll_in = 1;
    int busy    = 0;
    after_credit( ctx, stem, &poll_in, &busy );
    FD_TEST( busy && poll_in && !cr_avail[0] );

    fd_frag_meta_t const * m = mcache + fd_mcache_line_idx( seq0+frag_cnt, DEPTH );
    FD_TEST( m->seq==seq0+frag_cnt );
    frag_cnt++;
    if( fd_frag_meta_ctl_orig( m->ctl )==FD_BACKUP_ORIG_DISK_END ) {
      FD_TEST( !m->sz && !m->tspub );
      break;
    }
    FD_TEST( fd_frag_meta_ctl_orig( m->ctl )==FD_BACKUP_ORIG_DISK_FRAG );
    FD_TEST( expect_idx<order_cnt );
    ulong p       = order[ expect_idx ];
    ulong frag_sz = fd_ulong_min( MTU, part_sz[ p ]-expect_cur );
    FD_TEST( frag_sz );
    FD_TEST( m->tspub==frag_sz );
    FD_TEST( m->sz==fd_ulong_min( frag_sz, USHORT_MAX ) );
    FD_TEST( m->chunk>=ctx->out.chunk0 && m->chunk<=ctx->out.wmark );
    FD_TEST( m->sig==p*PART_FULL_SZ+expect_cur );
    FD_TEST( fd_frag_meta_ctl_som( m->ctl )==!expect_cur );
    image_check( fd_chunk_to_laddr_const( ctx->out.mem, m->chunk ), m->sig, frag_sz );
    expect_read += fd_ulong_align_up( frag_sz, 4096UL );
    expect_cur  += frag_sz;
    FD_TEST( fd_frag_meta_ctl_eom( m->ctl )==(expect_cur==part_sz[ p ]) );
    if( expect_cur==part_sz[ p ] ) { expect_idx++; expect_cur = 0UL; }
  }

  FD_TEST( expect_idx==order_cnt );
  FD_TEST( ctx->state==SNAPRD_STATE_IDLE );
  FD_TEST( ctx->metrics.bytes_read==expect_read );
  FD_TEST( read_bytes==expect_read );
  FD_TEST( ctx->metrics.export_progress_bytes==expect_total );
  return frag_cnt;
}

/* part_set makes accdb partition idx hold sz bytes */

static void
part_set( ulong idx,
          ulong sz ) {
  fd_accdb_partition_t * p = &pool[ idx ];
  p->write_offset      = sz;
  p->compaction_offset = 0UL;
  p->bytes_freed       = 0UL;
  p->queued            = 0;
  p->compacting_now    = 0;
  shmem->partition_max = fd_ulong_max( shmem->partition_max, idx+1UL );
}

/* scan_begin has accdb mark the partitions to scan (as the accdb tile
   does on SCAN), then loads them into snaprd */

static void
scan_begin( void ) {
  FD_TEST( fd_accdb_shmem_snap_scan_begin( shmem ) );
  backup_disk_load( ctx );
  /* snaprd reads exactly the marked partitions, each to its write offset */
  ulong read[ SNAPRD_PART_MAX ] = {0};
  for( ulong i=0UL; i<ctx->part_cnt; i++ ) {
    ulong idx = ctx->part[ i ].idx;
    read[ idx ] = 1UL;
    FD_TEST( ctx->part[ i ].sz==pool[ idx ].write_offset );
  }
  for( ulong p=0UL; p<SNAPRD_PART_MAX; p++ ) {
    FD_TEST( (ulong)!!fd_accdb_shmem_snap_unread_sz( shmem, p )==read[ p ] );
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  setup();

  /* a 1234 byte tail, an exact frag, a sub-block partition, empty
     partitions at both ends and a compacted one; 9 frags wrap the 4
     deep ring twice */
  part_set( 0UL, 0UL );
  part_set( 1UL, 6UL*MTU+1234UL );
  part_set( 2UL, MTU );
  part_set( 3UL, 4095UL );
  part_set( 4UL, 0UL );
  part_set( 5UL, MTU ); pool[ 5 ].compaction_offset = MTU;
  scan_begin();
  FD_TEST( ctx->part_cnt==3UL );
  /* idle partitions go by bytes freed, most first */
  pool[ 3 ].bytes_freed = 100UL;
  pool[ 1 ].bytes_freed = 10UL;
  ulong order0[3] = { 3UL, 1UL, 2UL };
  FD_TEST( run_read( order0, 3UL )==10UL );
  /* 7 full frags take 4 short reads each, the two tails one each */
  FD_TEST( read_cnt==7UL*4UL+2UL );

  /* compacting, then queued by queue order, then idle */
  part_set( 1UL, MTU ); pool[ 1 ].bytes_freed = 900UL;
  part_set( 2UL, MTU ); pool[ 2 ].queued = 1; pool[ 2 ].compaction_ready_epoch = 7UL;
  part_set( 3UL, MTU ); pool[ 3 ].queued = 1; pool[ 3 ].compaction_ready_epoch = 5UL;
  part_set( 4UL, MTU ); pool[ 4 ].compacting_now = 1;
  part_set( 5UL, MTU );
  scan_begin();
  FD_TEST( ctx->part_cnt==5UL );
  ulong order1[5] = { 4UL, 3UL, 2UL, 1UL, 5UL };
  FD_TEST( run_read( order1, 5UL )==6UL );

  /* ERROR stops reads.  FAIL acknowledges the reset exactly once. */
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
  after_frag( ctx, 0UL, 2UL, FD_SNAPMK_MSG_CTRL_READ, 0UL, 0UL, 0UL, stem );
  FD_TEST( ctx->state==SNAPRD_STATE_DRAIN );
  for( ulong p=0UL; p<shmem->partition_max; p++ ) part_set( p, 0UL );
  part_set( 0UL, 4096UL );
  scan_begin();
  ulong order2[1] = { 0UL };
  FD_TEST( run_read( order2, 1UL )==2UL && read_bytes==4096UL );

  /* a write head mid-rotation (reservation past the partition end)
     makes accdb try again; otherwise its live tip is the size */
  shmem->has_partition[ 0 ] = 1;
  shmem->whead[ 0 ] = accdb_offset( 2UL, PART_FULL_SZ+64UL );
  FD_TEST( !fd_accdb_shmem_snap_scan_begin( shmem ) );
  shmem->whead[ 0 ] = accdb_offset( 2UL, 3UL*MTU );
  pool[ 2 ].write_offset = 3UL*MTU; /* what the head holds so far */
  scan_begin();
  FD_TEST( fd_accdb_shmem_snap_unread_sz( shmem, 2UL )==3UL*MTU );
  shmem->has_partition[ 0 ] = 0;
  for( ulong p=0UL; p<SNAPRD_PART_MAX; p++ ) fd_accdb_shmem_snap_scanned( shmem, p );

  /* no data on disk: just the end frag, no read; nothing marked */
  for( ulong p=0UL; p<shmem->partition_max; p++ ) part_set( p, 0UL );
  scan_begin();
  FD_TEST( !ctx->part_cnt );
  ulong read_cnt0 = read_cnt;
  FD_TEST( run_read( NULL, 0UL )==1UL );
  FD_TEST( read_cnt==read_cnt0 );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
