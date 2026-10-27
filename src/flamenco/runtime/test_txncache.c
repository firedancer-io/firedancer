#define _GNU_SOURCE /* MAP_ANONYMOUS */
#include "fd_txncache.h"

#include "../../disco/pack/fd_pack.h"
#include "../../disco/pack/fd_pack_cost.h"
#include "../../util/fd_util.h"
#include "fd_txncache_shmem.h"
#include "fd_txncache_private.h"

#include <sys/mman.h>
#include <unistd.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <fcntl.h>
#if FD_HAS_RACESAN
#include "../../util/racesan/fd_racesan.h"
#include <pthread.h>
#endif

FD_STATIC_ASSERT( FD_TXNCACHE_ALIGN==128UL, unit_test );

#define BLOCKHASH( x ) (&((fd_hash_t){ .ul = { (x) } }))->uc

#define TXNHASH( x ) (&((fd_hash_t){ .ul = { (x) } }))->uc

#define NULL_FORK ((fd_txncache_fork_id_t){ .val = USHORT_MAX })

static void
test_spill( void ) {
  ulong live = 4UL, txns = 256UL;
  FD_TEST( !fd_txncache_shmem_footprint( live, txns, 0UL ) );
  ulong shsz = fd_txncache_shmem_footprint( live, txns, 1UL*sizeof(fd_txncache_txnpage_t) );
  FD_TEST( fd_txncache_shmem_footprint( live, txns, 1UL )==shsz );
  FD_TEST( fd_txncache_shmem_footprint( live, txns, sizeof(fd_txncache_txnpage_t)+1UL )>shsz );
  ulong sz = shsz+fd_txncache_footprint( live );
  uchar * mem = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( mem!=MAP_FAILED );
  FD_TEST( !fd_txncache_shmem_new( mem, live, txns, 0UL, 0UL ) );
  fd_txncache_shmem_t * sh = fd_txncache_shmem_join( fd_txncache_shmem_new( mem, live, txns, 1UL*sizeof(fd_txncache_txnpage_t), 0UL ) );
  FD_TEST( sh->frames_max==1UL );
  char path[] = "/tmp/fd-txncache-test-XXXXXX";
  int fd = mkstemp( path );
  FD_TEST( fd>=0 );
  FD_TEST( !fcntl( fd, F_SETFL, O_DIRECT ) );
  FD_TEST( !unlink( path ) );
  fd_txncache_t * tc = fd_txncache_join( fd_txncache_new( mem+shsz, sh, fd ) );

  for( ulong round=0UL; round<2UL; round++ ) {
    fd_txncache_fork_id_t root = fd_txncache_attach_child( tc, NULL_FORK );
    fd_txncache_finalize_fork( tc, root, 0UL, BLOCKHASH(1UL) );
    fd_txncache_fork_id_t a = fd_txncache_attach_child( tc, root );
    fd_txncache_fork_id_t b = fd_txncache_attach_child( tc, root );
    for( ulong i=0UL; i<FD_TXNCACHE_TXNS_PER_PAGE+1UL; i++ ) fd_txncache_insert( tc, a, BLOCKHASH(1UL), TXNHASH(i) );
    fd_txncache_insert( tc, b, BLOCKHASH(1UL), TXNHASH(99999UL) );
    for( ulong i=0UL; i<FD_TXNCACHE_TXNS_PER_PAGE+1UL; i+=127UL ) {
      FD_TEST( fd_txncache_query( tc, a, BLOCKHASH(1UL), TXNHASH(i) ) );
      FD_TEST( !fd_txncache_query( tc, b, BLOCKHASH(1UL), TXNHASH(i) ) );
    }
    FD_TEST( fd_txncache_query( tc, b, BLOCKHASH(1UL), TXNHASH(99999UL) ) );
    fd_txncache_cancel_fork( tc, a );
    a = fd_txncache_attach_child( tc, root );
    FD_TEST( !fd_txncache_query( tc, a, BLOCKHASH(1UL), TXNHASH(0UL) ) );
    for( ulong i=0UL; i<4UL*FD_TXNCACHE_TXNS_PER_PAGE; i++ ) fd_txncache_insert( tc, a, BLOCKHASH(1UL), TXNHASH(100000UL+i) );
    FD_TEST( fd_txncache_query( tc, b, BLOCKHASH(1UL), TXNHASH(99999UL) ) );
    for( ulong i=0UL; i<4UL*FD_TXNCACHE_TXNS_PER_PAGE; i+=127UL )
      FD_TEST( fd_txncache_query( tc, a, BLOCKHASH(1UL), TXNHASH(100000UL+i) ) );
    fd_txncache_reset( tc );

    /* One frame: the first page stages in memory, the second in the
       spill file. */
    static uchar stage_in [ 2UL*sizeof(fd_txncache_txnpage_t) ] __attribute__((aligned(FD_TXNCACHE_SNAPIN_STAGE_ALIGN)));
    static uchar stage_out[ 2UL*sizeof(fd_txncache_txnpage_t) ] __attribute__((aligned(FD_TXNCACHE_SNAPIN_STAGE_ALIGN)));
    for( ulong i=0UL; i<sizeof(stage_in); i++ ) stage_in[ i ] = (uchar)(i*31UL);
    fd_txncache_snapin_stage( tc, 0UL, stage_in,  sizeof(stage_in),  1 );
    fd_txncache_snapin_stage( tc, 0UL, stage_out, sizeof(stage_out), 0 );
    FD_TEST( !memcmp( stage_in, stage_out, sizeof(stage_in) ) );

    /* Staged entries survive spilling the top pages, which sit just
       below them in the file. */
    fd_txncache_snapin_stage_entries( tc, 0UL, stage_in, sizeof(stage_in), 1 );
    root = fd_txncache_attach_child( tc, NULL_FORK );
    fd_txncache_finalize_fork( tc, root, 0UL, BLOCKHASH(1UL) );
    a = fd_txncache_attach_child( tc, root );
    for( ulong i=0UL; i<4UL*FD_TXNCACHE_TXNS_PER_PAGE; i++ ) fd_txncache_insert( tc, a, BLOCKHASH(1UL), TXNHASH(200000UL+i) );
    fd_memset( stage_out, 0, sizeof(stage_out) );
    FD_TEST( sh->page_spilled_cnt );
    fd_txncache_snapin_stage_entries( tc, 0UL, stage_out, sizeof(stage_out), 0 );
    FD_TEST( !memcmp( stage_in, stage_out, sizeof(stage_in) ) );
    fd_txncache_reset( tc );
  }
  FD_TEST( lseek( fd, 0, SEEK_END )>0 );
  FD_TEST( !close( fd ) );
  FD_TEST( !munmap( mem, sz ) );
  ulong cache_footprint = 640UL<<20; /* default runtime.transaction_cache_size_mib */
  ulong production_sz = fd_txncache_shmem_footprint( 2048UL, 196078UL, cache_footprint );
  FD_LOG_NOTICE(( "production txncache footprint %lu bytes", production_sz ));
  FD_TEST( production_sz<(1UL<<30) );
}

static void
test_spill_page_reuse( void ) {
  ulong shsz = fd_txncache_shmem_footprint( 4UL, 256UL, 2UL*sizeof(fd_txncache_txnpage_t) );
  ulong sz = shsz+fd_txncache_footprint( 4UL );
  uchar * mem = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( mem!=MAP_FAILED );
  fd_txncache_shmem_t * sh = fd_txncache_shmem_join( fd_txncache_shmem_new( mem, 4UL, 256UL, 2UL*sizeof(fd_txncache_txnpage_t), 0UL ) );
  char path[] = "/tmp/fd-txncache-free-XXXXXX";
  int fd = mkstemp( path );
  FD_TEST( fd>=0 );
  FD_TEST( !fcntl( fd, F_SETFL, O_DIRECT ) );
  FD_TEST( !unlink( path ) );
  fd_txncache_t * tc = fd_txncache_join( fd_txncache_new( mem+shsz, sh, fd ) );

  fd_txncache_fork_id_t root = fd_txncache_attach_child( tc, NULL_FORK );
  fd_txncache_finalize_fork( tc, root, 0UL, BLOCKHASH(1UL) );
  for( ulong i=0UL; i<8UL; i++ ) {
    fd_txncache_fork_id_t a = fd_txncache_attach_child( tc, root );
    fd_txncache_finalize_fork( tc, a, 0UL, BLOCKHASH(2UL) );
    fd_txncache_fork_id_t child = fd_txncache_attach_child( tc, a );
    fd_txncache_insert( tc, child, BLOCKHASH(1UL), TXNHASH(1UL+i) );
    fd_txncache_insert( tc, child, BLOCKHASH(2UL), TXNHASH(10UL+i) );
    FD_TEST( fd_txncache_query( tc, child, BLOCKHASH(2UL), TXNHASH(10UL+i) ) );
    FD_TEST( !fd_txncache_query( tc, child, BLOCKHASH(2UL), TXNHASH(9UL+i) ) );
    /* A returned frame must be reused before evicting a live dirty page. */
    FD_TEST( lseek( fd, 0, SEEK_END )==0L );
    fd_txncache_cancel_fork( tc, a );
    FD_TEST( sh->frames_free_cnt==1UL );
  }
  fd_txncache_reset( tc );
  FD_TEST( sh->txnpages_free_cnt==sh->txnpages_max );
  FD_TEST( sh->frames_free_cnt==2UL );
  root = fd_txncache_attach_child( tc, NULL_FORK );
  fd_txncache_finalize_fork( tc, root, 0UL, BLOCKHASH(1UL) );
  fd_txncache_fork_id_t child = fd_txncache_attach_child( tc, root );
  fd_txncache_insert( tc, child, BLOCKHASH(1UL), TXNHASH(99UL) );
  FD_TEST( !fd_txncache_query( tc, child, BLOCKHASH(1UL), TXNHASH(1UL) ) );
  FD_TEST( lseek( fd, 0, SEEK_END )==0L );
  FD_TEST( !close( fd ) );
  FD_TEST( !munmap( mem, sz ) );
}

/* Cached pages need no file access; eviction writes and later reloads whole pages. */
static void
test_spill_page_cache( void ) {
  ulong shsz = fd_txncache_shmem_footprint( 4UL, 4UL, sizeof(fd_txncache_txnpage_t) );
  ulong lsz = fd_txncache_footprint( 4UL );
  ulong sz = shsz+2UL*lsz;
  uchar * mem = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( mem!=MAP_FAILED );
  fd_txncache_shmem_t * sh = fd_txncache_shmem_join( fd_txncache_shmem_new( mem, 4UL, 4UL, sizeof(fd_txncache_txnpage_t), 0UL ) );
  char path[] = "/tmp/fd-txncache-query-XXXXXX";
  int fd = mkstemp( path );
  FD_TEST( fd>=0 );
  FD_TEST( !fcntl( fd, F_SETFL, O_DIRECT ) );
  FD_TEST( !unlink( path ) );
  fd_txncache_t * tc = fd_txncache_join( fd_txncache_new( mem+shsz, sh, fd ) );
  fd_txncache_t * cached = fd_txncache_join( fd_txncache_new( mem+shsz+lsz, sh, -1 ) );

  fd_txncache_fork_id_t root = fd_txncache_attach_child( tc, NULL_FORK );
  fd_txncache_finalize_fork( tc, root, 0UL, BLOCKHASH(1UL) );
  fd_txncache_fork_id_t a = fd_txncache_attach_child( tc, root );
  fd_txncache_finalize_fork( tc, a, 0UL, BLOCKHASH(2UL) );
  fd_txncache_fork_id_t b = fd_txncache_attach_child( tc, a );
  fd_txncache_insert( tc, b, BLOCKHASH(1UL), TXNHASH(1UL) );
  FD_TEST( lseek( fd, 0, SEEK_END )==0L );
  FD_TEST( fd_txncache_query( cached, b, BLOCKHASH(1UL), TXNHASH(1UL) ) );
  fd_txncache_insert( cached, b, BLOCKHASH(1UL), TXNHASH(2UL) );

  /* One frame forces blockhash 1 out when blockhash 2 first gets a page. */
  fd_txncache_insert( tc, b, BLOCKHASH(2UL), TXNHASH(3UL) );
  FD_TEST( lseek( fd, 0, SEEK_END )>0L );
  FD_TEST( fd_txncache_query( cached, b, BLOCKHASH(2UL), TXNHASH(3UL) ) );
  fd_txncache_insert( cached, b, BLOCKHASH(2UL), TXNHASH(4UL) );
  for( ulong i=5UL; i<100UL; i++ ) fd_txncache_insert( cached, b, BLOCKHASH(2UL), TXNHASH(i) );

  /* Reload after eviction and check the complete chain through another join. */
  FD_TEST( fd_txncache_query( tc, b, BLOCKHASH(1UL), TXNHASH(1UL) ) );
  FD_TEST( fd_txncache_query( cached, b, BLOCKHASH(1UL), TXNHASH(2UL) ) );
  FD_TEST( fd_txncache_query( tc, b, BLOCKHASH(2UL), TXNHASH(3UL) ) );
  for( ulong i=4UL; i<100UL; i++ ) FD_TEST( fd_txncache_query( cached, b, BLOCKHASH(2UL), TXNHASH(i) ) );
  FD_TEST( !fd_txncache_query( cached, b, BLOCKHASH(2UL), TXNHASH(100UL) ) );
  FD_TEST( !close( fd ) );
  FD_TEST( !munmap( mem, sz ) );
}

static void
test_spill_io_failure( int read_failure ) {
  pid_t pid = fork();
  FD_TEST( pid>=0 );
  if( !pid ) {
    ulong shsz = fd_txncache_shmem_footprint( 4UL, 256UL, 1UL*sizeof(fd_txncache_txnpage_t) );
    ulong sz = shsz+fd_txncache_footprint( 4UL );
    uchar * mem = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
    FD_TEST( mem!=MAP_FAILED );
    fd_txncache_shmem_t * sh = fd_txncache_shmem_join( fd_txncache_shmem_new( mem, 4UL, 256UL, 1UL*sizeof(fd_txncache_txnpage_t), 0UL ) );
    char path[] = "/tmp/fd-txncache-error-XXXXXX";
    int fd = mkstemp( path );
    FD_TEST( fd>=0 );
    FD_TEST( !fcntl( fd, F_SETFL, O_DIRECT ) );
    FD_TEST( !unlink( path ) );
    fd_txncache_t * tc = fd_txncache_join( fd_txncache_new( mem+shsz, sh, fd ) );

    fd_txncache_fork_id_t root = fd_txncache_attach_child( tc, NULL_FORK );
    fd_txncache_finalize_fork( tc, root, 0UL, BLOCKHASH(1UL) );
    fd_txncache_fork_id_t a = fd_txncache_attach_child( tc, root );
    fd_txncache_finalize_fork( tc, a, 0UL, BLOCKHASH(2UL) );
    fd_txncache_fork_id_t b = fd_txncache_attach_child( tc, a );
    fd_txncache_insert( tc, b, BLOCKHASH(1UL), TXNHASH(1UL) );
    if( !read_failure ) FD_TEST( !close( fd ) );
    fd_txncache_insert( tc, b, BLOCKHASH(2UL), TXNHASH(2UL) );
    if( read_failure ) {
      FD_TEST( !ftruncate( fd, 0 ) );
      (void)fd_txncache_query( tc, b, BLOCKHASH(1UL), TXNHASH(1UL) );
    }
    _exit( 0 ); /* A disk failure must never return to its caller. */
  }
  int status;
  FD_TEST( waitpid( pid, &status, 0 )==pid );
  FD_TEST( WIFSIGNALED(status) && WTERMSIG(status)==6 );
}

#if FD_HAS_RACESAN

struct fetch_io_inject {
  fd_txncache_t * tc;
  ulong           cnt;
};

static void
inject_fetch_io( void * ctx,
                 ulong  name_hash ) {
  (void)name_hash;
  struct fetch_io_inject * inject = ctx;
  FD_TEST( fd_rwlock_trywrite( inject->tc->shmem->lock ) );
  fd_rwlock_unwrite( inject->tc->shmem->lock );
  inject->cnt++;
}

/* A query that misses does its spill I/O without the lock. */

static void
test_fetch_unlocked( void ) {
  ulong shsz = fd_txncache_shmem_footprint( 4UL, 256UL, sizeof(fd_txncache_txnpage_t) );
  ulong sz   = shsz+fd_txncache_footprint( 4UL );
  uchar * mem = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( mem!=MAP_FAILED );
  fd_txncache_shmem_t * sh = fd_txncache_shmem_join( fd_txncache_shmem_new( mem, 4UL, 256UL, sizeof(fd_txncache_txnpage_t), 0UL ) );
  char path[] = "/tmp/fd-txncache-fetch-XXXXXX";
  int fd = mkstemp( path );
  FD_TEST( fd>=0 );
  FD_TEST( !fcntl( fd, F_SETFL, O_DIRECT ) );
  FD_TEST( !unlink( path ) );
  fd_txncache_t * tc = fd_txncache_join( fd_txncache_new( mem+shsz, sh, fd ) );
  fd_txncache_fork_id_t a = fd_txncache_attach_child( tc, NULL_FORK );
  fd_txncache_finalize_fork( tc, a, 0UL, BLOCKHASH(1UL) );
  fd_txncache_fork_id_t b = fd_txncache_attach_child( tc, a );
  fd_txncache_finalize_fork( tc, b, 0UL, BLOCKHASH(2UL) );
  fd_txncache_fork_id_t c = fd_txncache_attach_child( tc, b );
  fd_txncache_insert( tc, c, BLOCKHASH(1UL), TXNHASH(1UL) );
  fd_txncache_insert( tc, c, BLOCKHASH(2UL), TXNHASH(2UL) ); /* evicts the page of blockhash 1 */

  struct fetch_io_inject inject = { .tc = tc };
  fd_racesan_t racesan[ 1 ];
  FD_TEST( fd_racesan_new( racesan, &inject ) );
  fd_racesan_inject( racesan, "txncache:fetch_io", inject_fetch_io );
  FD_RACESAN_INJECT_BEGIN( racesan ) {
    FD_TEST( fd_txncache_query( tc, c, BLOCKHASH(1UL), TXNHASH(1UL) ) );
  } FD_RACESAN_INJECT_END;
  FD_TEST( inject.cnt==1UL );
  fd_racesan_delete( racesan );
  FD_TEST( !close( fd ) );
  FD_TEST( !munmap( mem, sz ) );
}

struct fetch_race {
  fd_txncache_t *       tc;
  fd_txncache_fork_id_t fork;
  uint                  page;
  int                   parked;
  int                   inserted;
};

/* The first fetch waits in its i/o until the second query misses. */

static void
race_first_fetch_io( void * ctx,
                     ulong  name_hash ) {
  (void)name_hash;
  struct fetch_race * race = ctx;
  ulong miss_cnt = FD_VOLATILE_CONST( race->tc->shmem->page_miss_cnt );
  FD_VOLATILE( race->parked ) = 1;
  while( FD_VOLATILE_CONST( race->tc->shmem->page_miss_cnt )==miss_cnt ) FD_SPIN_PAUSE();
}

/* The second fetch waits between its checks until the first fetch has
   published. */

static void
race_second_fetch_check( void * ctx,
                         ulong  name_hash ) {
  (void)name_hash;
  struct fetch_race * race = ctx;
  while( FD_VOLATILE_CONST( race->tc->page_meta[ race->page ].io ) ) FD_SPIN_PAUSE();
}

/* A second fetch that loads the page again waits for the insert. */

static void
race_second_fetch_io( void * ctx,
                      ulong  name_hash ) {
  (void)name_hash;
  struct fetch_race * race = ctx;
  while( !FD_VOLATILE_CONST( race->inserted ) ) FD_SPIN_PAUSE();
}

static void *
race_first_thread( void * ctx ) {
  struct fetch_race * race = ctx;
  fd_racesan_t racesan[ 1 ];
  FD_TEST( fd_racesan_new( racesan, race ) );
  fd_racesan_inject( racesan, "txncache:fetch_io", race_first_fetch_io );
  FD_RACESAN_INJECT_BEGIN( racesan ) {
    FD_TEST( fd_txncache_query( race->tc, race->fork, BLOCKHASH(1UL), TXNHASH(1UL) ) );
  } FD_RACESAN_INJECT_END;
  fd_racesan_delete( racesan );
  fd_txncache_insert( race->tc, race->fork, BLOCKHASH(1UL), TXNHASH(2UL) );
  FD_VOLATILE( race->inserted ) = 1;
  return NULL;
}

/* Two fetches of one page leave it in one frame and keep its inserts. */

static void
test_fetch_same_page( void ) {
  ulong shsz = fd_txncache_shmem_footprint( 4UL, 256UL, 2UL*sizeof(fd_txncache_txnpage_t) );
  ulong lsz  = fd_txncache_footprint( 4UL );
  ulong sz   = shsz+2UL*lsz;
  uchar * mem = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( mem!=MAP_FAILED );
  fd_txncache_shmem_t * sh = fd_txncache_shmem_join( fd_txncache_shmem_new( mem, 4UL, 256UL, 2UL*sizeof(fd_txncache_txnpage_t), 0UL ) );
  char path[] = "/tmp/fd-txncache-race-XXXXXX";
  int fd = mkstemp( path );
  FD_TEST( fd>=0 );
  FD_TEST( !fcntl( fd, F_SETFL, O_DIRECT ) );
  FD_TEST( !unlink( path ) );
  fd_txncache_t * tc  = fd_txncache_join( fd_txncache_new( mem+shsz,     sh, fd ) );
  fd_txncache_t * tc2 = fd_txncache_join( fd_txncache_new( mem+shsz+lsz, sh, fd ) );

  fd_txncache_fork_id_t root = fd_txncache_attach_child( tc, NULL_FORK );
  fd_txncache_finalize_fork( tc, root, 0UL, BLOCKHASH(1UL) );
  fd_txncache_fork_id_t tip = fd_txncache_attach_child( tc, root );
  fd_txncache_insert( tc, tip, BLOCKHASH(1UL), TXNHASH(1UL) );
  uint page = tc->blockcache_pool[ root.val ].shmem->page_head;

  /* Two pages of another fork push the page out to disk.  Cancelling
     that fork frees both frames. */
  fd_txncache_fork_id_t side = fd_txncache_attach_child( tc, root );
  fd_txncache_finalize_fork( tc, side, 0UL, BLOCKHASH(2UL) );
  fd_txncache_fork_id_t side_tip = fd_txncache_attach_child( tc, side );
  for( ulong i=0UL; i<FD_TXNCACHE_TXNS_PER_PAGE+1UL; i++ ) fd_txncache_insert( tc, side_tip, BLOCKHASH(2UL), TXNHASH(100UL+i) );
  fd_txncache_cancel_fork( tc, side );
  FD_TEST( tc->page_meta[ page ].frame==UINT_MAX );
  FD_TEST( sh->frames_free_cnt==2UL );

  struct fetch_race race = { .tc = tc2, .fork = tip, .page = page };
  pthread_t thread;
  FD_TEST( !pthread_create( &thread, NULL, race_first_thread, &race ) );
  while( !FD_VOLATILE_CONST( race.parked ) ) FD_SPIN_PAUSE();

  fd_racesan_t racesan[ 1 ];
  FD_TEST( fd_racesan_new( racesan, &race ) );
  fd_racesan_inject( racesan, "txncache:fetch_check", race_second_fetch_check );
  fd_racesan_inject( racesan, "txncache:fetch_io",    race_second_fetch_io    );
  FD_RACESAN_INJECT_BEGIN( racesan ) {
    FD_TEST( fd_txncache_query( tc, tip, BLOCKHASH(1UL), TXNHASH(1UL) ) );
  } FD_RACESAN_INJECT_END;
  fd_racesan_delete( racesan );
  FD_TEST( !pthread_join( thread, NULL ) );

  ulong frame_cnt = 0UL;
  for( ulong i=0UL; i<sh->frames_max; i++ ) frame_cnt += tc->frame_page[ i ]==page;
  FD_TEST( frame_cnt==1UL );
  FD_TEST( fd_txncache_query( tc, tip, BLOCKHASH(1UL), TXNHASH(1UL) ) );
  FD_TEST( fd_txncache_query( tc, tip, BLOCKHASH(1UL), TXNHASH(2UL) ) );
  FD_TEST( !close( fd ) );
  FD_TEST( !munmap( mem, sz ) );
}

#endif

static ulong
histf_cnt( fd_histf_t const * hist ) {
  ulong cnt = 0UL;
  for( ulong i=0UL; i<FD_HISTF_BUCKET_CNT; i++ ) cnt += fd_histf_cnt( hist, i );
  return cnt;
}

/* With one frame, a miss on each side is counted, and a query whose
   chain spans two pages cannot finish without holding the write lock. */

static void
test_join_metrics( void ) {
  ulong shsz = fd_txncache_shmem_footprint( 4UL, 256UL, sizeof(fd_txncache_txnpage_t) );
  ulong sz   = shsz+fd_txncache_footprint( 4UL );
  uchar * mem = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( mem!=MAP_FAILED );
  fd_txncache_shmem_t * sh = fd_txncache_shmem_join( fd_txncache_shmem_new( mem, 4UL, 256UL, sizeof(fd_txncache_txnpage_t), 0UL ) );
  char path[] = "/tmp/fd-txncache-metrics-XXXXXX";
  int fd = mkstemp( path );
  FD_TEST( fd>=0 );
  FD_TEST( !fcntl( fd, F_SETFL, O_DIRECT ) );
  FD_TEST( !unlink( path ) );
  fd_txncache_t * tc = fd_txncache_join( fd_txncache_new( mem+shsz, sh, fd ) );
  fd_txncache_join_metrics_t const * m = fd_txncache_join_metrics( tc );
  fd_txncache_fork_id_t a = fd_txncache_attach_child( tc, NULL_FORK );
  fd_txncache_finalize_fork( tc, a, 0UL, BLOCKHASH(1UL) );
  fd_txncache_fork_id_t b = fd_txncache_attach_child( tc, a );
  fd_txncache_finalize_fork( tc, b, 0UL, BLOCKHASH(2UL) );
  fd_txncache_fork_id_t c = fd_txncache_attach_child( tc, b );

  fd_txncache_insert( tc, c, BLOCKHASH(1UL), TXNHASH(1UL) );
  FD_TEST( !m->insert_miss_cnt && !m->query_miss_cnt && !m->stalled_cnt );
  fd_txncache_insert( tc, c, BLOCKHASH(2UL), TXNHASH(2UL) ); /* new page, no free frame */
  FD_TEST( m->insert_miss_cnt==1UL );
  FD_TEST( fd_txncache_query( tc, c, BLOCKHASH(1UL), TXNHASH(1UL) ) );
  FD_TEST( m->query_miss_cnt==1UL && !m->stalled_cnt );

  ulong const fill_cnt = FD_TXNCACHE_TXNS_PER_PAGE+FD_TXNCACHE_TXNS_PER_PAGE/2UL;
  for( ulong i=0UL; i<fill_cnt; i++ ) fd_txncache_insert( tc, c, BLOCKHASH(1UL), TXNHASH(100UL+i) );
  FD_TEST( tc->blockcache_pool[ a.val ].shmem->pages_cnt==2UL );
  ulong query_miss_cnt = m->query_miss_cnt;
  FD_TEST( !fd_txncache_query( tc, c, BLOCKHASH(1UL), TXNHASH(999999UL) ) );
  FD_TEST( m->query_miss_cnt==query_miss_cnt+1UL && m->stalled_cnt==1UL );

  FD_TEST( histf_cnt( m->query_ticks  )==2UL );
  FD_TEST( histf_cnt( m->insert_ticks )==2UL+fill_cnt );
  FD_TEST( !close( fd ) );
  FD_TEST( !munmap( mem, sz ) );
}

static void
test_bucket_cnt( void ) {
  FD_TEST( fd_txncache_bucket_cnt( 0UL )==1UL );
  FD_TEST( fd_txncache_bucket_cnt( 1UL )==1UL );
  FD_TEST( fd_txncache_bucket_cnt( 8UL )==1UL );
  FD_TEST( fd_txncache_bucket_cnt( 9UL )==2UL );
  FD_TEST( fd_txncache_bucket_cnt( FD_PACK_MAX_TXNCACHE_TXN_PER_SLOT )==12255UL );
}

static void
test_page_sizing( void ) {
  ulong const max_active_slots = 2199UL;
  ulong const max_txn_per_slot = FD_PACK_MAX_TXNCACHE_TXN_PER_SLOT;

  FD_TEST( fd_txncache_max_txnpages              ( max_active_slots, max_txn_per_slot )==17158UL );
  FD_TEST( fd_txncache_max_txnpages_per_blockhash( max_active_slots, max_txn_per_slot )==17158UL );
  FD_TEST( fd_txncache_shmem_footprint( 2048UL, max_txn_per_slot, ULONG_MAX )==4396961792UL ); /* production */

  /* development.bench.max_cost_per_block = 540M: 2*529,411 txns per
     slot. */
  ulong const bench_txn_per_slot = 1058822UL;
  FD_TEST( fd_txncache_max_txnpages              ( max_active_slots, bench_txn_per_slot )==163762UL );
  FD_TEST( fd_txncache_max_txnpages_per_blockhash( max_active_slots, bench_txn_per_slot )==163762UL );
  FD_TEST( 163762UL<=FD_TXNCACHE_MAX_TXNPAGES );
  FD_TEST( fd_txncache_shmem_footprint( 2048UL, bench_txn_per_slot, ULONG_MAX )==42088992768UL );
}

static void
test_bench_sizing( ulong max_live_slots ) {
  FD_LOG_NOTICE(( "TEST BENCH SIZING (max_live_slots=%lu)", max_live_slots ));

  /* Only the pages touched by the inserts below are faulted in, so
     use a lazily committed anonymous mapping rather than locked shmem. */

  ulong const max_txn_per_slot = 1058822UL;
  ulong footprint_shmem = fd_txncache_shmem_footprint( max_live_slots, max_txn_per_slot, ULONG_MAX );
  ulong footprint_local = fd_txncache_footprint( max_live_slots );
  FD_TEST( footprint_shmem );

  ulong   sz  = fd_ulong_align_up( footprint_shmem, FD_TXNCACHE_ALIGN )+footprint_local;
  uchar * mem = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0 );
  FD_TEST( mem!=MAP_FAILED );
  FD_TEST( fd_ulong_is_aligned( (ulong)mem, FD_TXNCACHE_SHMEM_ALIGN ) );

  fd_txncache_shmem_t * shtc = fd_txncache_shmem_join( fd_txncache_shmem_new( mem, max_live_slots, max_txn_per_slot, ULONG_MAX, 0UL ) );
  FD_TEST( shtc );
  fd_txncache_t * tc = fd_txncache_join( fd_txncache_new( mem+fd_ulong_align_up( footprint_shmem, FD_TXNCACHE_ALIGN ), shtc, -1 ) );
  FD_TEST( tc );

  ulong const max_active_slots = FD_TXNCACHE_MAX_BLOCKHASH_DISTANCE+max_live_slots;
  FD_TEST( shtc->txnpages_max==fd_txncache_max_txnpages( max_active_slots, max_txn_per_slot ) );
  FD_TEST( shtc->txnpages_free_cnt==shtc->txnpages_max );

  /* Root -> a -> b.  Inserts on b under a's blockhash land in a's
     blockcache and span three pages; cancelling a returns them. */

  fd_txncache_fork_id_t root = fd_txncache_attach_child( tc, NULL_FORK );
  fd_txncache_finalize_fork( tc, root, 0UL, BLOCKHASH(1UL) );
  fd_txncache_fork_id_t a = fd_txncache_attach_child( tc, root );
  fd_txncache_finalize_fork( tc, a, 0UL, BLOCKHASH(2UL) );
  fd_txncache_fork_id_t b = fd_txncache_attach_child( tc, a );

  ulong const txn_cnt = 2UL*FD_TXNCACHE_TXNS_PER_PAGE+1UL;
  for( ulong i=0UL; i<txn_cnt; i++ ) fd_txncache_insert( tc, b, BLOCKHASH(2UL), TXNHASH(i) );
  FD_TEST( shtc->txnpages_free_cnt==shtc->txnpages_max-3UL );
  for( ulong i=0UL; i<txn_cnt; i++ ) FD_TEST(  fd_txncache_query( tc, b, BLOCKHASH(2UL), TXNHASH(i)         ) );
  for( ulong i=0UL; i<64UL;     i++ ) FD_TEST( !fd_txncache_query( tc, b, BLOCKHASH(2UL), TXNHASH(txn_cnt+i) ) );

  fd_txncache_cancel_fork( tc, a );
  FD_TEST( shtc->txnpages_free_cnt==shtc->txnpages_max );

  fd_txncache_fork_id_t c = fd_txncache_attach_child( tc, root );
  fd_txncache_insert( tc, c, BLOCKHASH(1UL), TXNHASH(7UL) );
  FD_TEST(  fd_txncache_query( tc, c, BLOCKHASH(1UL), TXNHASH(7UL) ) );
  FD_TEST( !fd_txncache_query( tc, c, BLOCKHASH(1UL), TXNHASH(8UL) ) );

  fd_txncache_reset( tc );
  FD_TEST( shtc->txnpages_free_cnt==shtc->txnpages_max );

  FD_TEST( !munmap( mem, sz ) );
}

/* Run the existing pruning/compaction regressions with one RAM page
   as well as the fully resident configuration. */
static int test_spill_fd = -1;
static fd_txncache_shmem_t *
test_shmem_new( void * mem,
                ulong  live,
                ulong  txns,
                ulong  seed ) {
  ulong cache_footprint = test_spill_fd>=0 ? sizeof(fd_txncache_txnpage_t) : ULONG_MAX;
  fd_txncache_shmem_t * sh = fd_txncache_shmem_join( fd_txncache_shmem_new( mem, live, txns, cache_footprint, seed ) );
  return sh;
}

static fd_txncache_t *
test_join( void *                mem,
           fd_txncache_shmem_t * sh ) {
  fd_txncache_t * tc = fd_txncache_join( fd_txncache_new( mem, sh, test_spill_fd ) );
  return tc;
}

void
test0( uchar * scratch0,
       uchar * scratch1 ) {
  FD_LOG_NOTICE(( "TEST 0" ));

  fd_txncache_shmem_t * shtc = test_shmem_new( scratch0, 4UL, 4UL, 0UL );
  FD_TEST( shtc );
  fd_txncache_t * tc = test_join( scratch1, shtc );
  FD_TEST( tc );

  fd_txncache_fork_id_t root = fd_txncache_attach_child( tc, NULL_FORK );
  fd_txncache_finalize_fork( tc, root, 0UL, BLOCKHASH(1UL) );

  fd_txncache_fork_id_t slot1 = fd_txncache_attach_child( tc, root );
  fd_txncache_insert( tc, slot1, BLOCKHASH(1UL), TXNHASH(1UL) );
  fd_txncache_insert( tc, slot1, BLOCKHASH(1UL), TXNHASH(5UL) );
  fd_txncache_insert( tc, slot1, BLOCKHASH(1UL), TXNHASH(9UL) );
  fd_txncache_finalize_fork( tc, slot1, 0UL, BLOCKHASH(3UL) );

  FD_TEST(  fd_txncache_query( tc, slot1, BLOCKHASH(1UL), TXNHASH(1UL) ) );
  FD_TEST( !fd_txncache_query( tc, slot1, BLOCKHASH(1UL), TXNHASH(2UL) ) );
  FD_TEST( !fd_txncache_query( tc, slot1, BLOCKHASH(1UL), TXNHASH(3UL) ) );
  FD_TEST( !fd_txncache_query( tc, slot1, BLOCKHASH(1UL), TXNHASH(4UL) ) );
  FD_TEST(  fd_txncache_query( tc, slot1, BLOCKHASH(1UL), TXNHASH(5UL) ) );
  FD_TEST( !fd_txncache_query( tc, slot1, BLOCKHASH(1UL), TXNHASH(6UL) ) );
  FD_TEST(  fd_txncache_query( tc, slot1, BLOCKHASH(1UL), TXNHASH(9UL) ) );
}

void
test_new_join( uchar * scratch0 ) {
  FD_LOG_NOTICE(( "TEST NEW" ));

  FD_TEST( fd_txncache_shmem_new( NULL, 1UL, 1UL, ULONG_MAX, 0UL )==NULL );          /* null shmem         */
  FD_TEST( fd_txncache_shmem_new( (void *)0x1UL, 1UL, 1UL, ULONG_MAX, 0UL )==NULL ); /* misaligned shmem   */
  FD_TEST( fd_txncache_shmem_new( scratch0, 0UL, 1UL, ULONG_MAX, 0UL )==NULL );  /* 0 max_live_slots */
  FD_TEST( fd_txncache_shmem_new( scratch0, 2UL, 0UL, ULONG_MAX, 0UL )==NULL );  /* 0 max_txn_per_slot */

  FD_TEST( fd_txncache_shmem_new( scratch0, 1UL, 1UL, ULONG_MAX, 0UL ) );
  FD_TEST( fd_txncache_shmem_new( scratch0, 2UL, 2UL, ULONG_MAX, 0UL ) );
  FD_TEST( fd_txncache_shmem_new( scratch0, 2UL, 2UL, ULONG_MAX, 0UL ) );
  FD_TEST( fd_txncache_shmem_new( scratch0, 4096UL, fd_ulong_pow2_up( FD_MAX_TXN_PER_SLOT ), ULONG_MAX, 0UL ) );
  FD_TEST( fd_txncache_shmem_new( scratch0, 512UL, fd_ulong_pow2_up( FD_MAX_TXN_PER_SLOT ), ULONG_MAX, 0UL ) );
  FD_TEST( fd_txncache_shmem_new( scratch0, 512UL, 1UL, ULONG_MAX, 0UL ) );
  FD_TEST( fd_txncache_shmem_new( scratch0, 1UL, 1UL, ULONG_MAX, 0UL ) );

  FD_LOG_NOTICE(( "TEST JOIN" ));

  fd_txncache_shmem_t * shtc = fd_txncache_shmem_join( scratch0 );
  FD_TEST( shtc );
  FD_VOLATILE( shtc->magic ) = ~FD_TXNCACHE_SHMEM_MAGIC;
  FD_TEST( !fd_txncache_shmem_join( scratch0 ) );
  FD_VOLATILE( shtc->magic ) = FD_TXNCACHE_SHMEM_MAGIC;

  FD_TEST( fd_txncache_join( NULL )==NULL );          /* null shtc       */
  FD_TEST( fd_txncache_join( (void *)0x1UL )==NULL ); /* misaligned shtc */
  FD_TEST( fd_txncache_join( scratch0 ) );
}

static void
test_snapin_stage( uchar * scratch0,
                   uchar * scratch1 ) {
  FD_LOG_NOTICE(( "TEST SNAPIN STAGE" ));

  ulong const max_live_slots   = 4UL;
  ulong const max_txn_per_slot = FD_PACK_MAX_TXNCACHE_TXN_PER_SLOT;

  fd_txncache_shmem_t * shtc = test_shmem_new( scratch0, max_live_slots, max_txn_per_slot, 0UL );
  FD_TEST( shtc );
  fd_txncache_t * tc = test_join( scratch1, shtc );
  FD_TEST( tc );

  static uchar buf[ FD_TXNCACHE_SNAPIN_STAGE_ALIGN ] __attribute__((aligned(FD_TXNCACHE_SNAPIN_STAGE_ALIGN)));

  /* A fully in-memory cache stages snapshot loading's worst case, one
     40 byte group per transaction for every slot delta, without a spill
     file. */
  ulong row_sz   = fd_ulong_align_up( (max_txn_per_slot/2UL)*40UL, FD_TXNCACHE_SNAPIN_STAGE_ALIGN );
  ulong last_off = FD_TXNCACHE_MAX_SLOT_DELTAS*row_sz-sizeof(buf);
  fd_txncache_reset( tc );
  fd_memset( buf, 0x5A, sizeof(buf) );
  fd_txncache_snapin_stage( tc, last_off, buf, sizeof(buf), 1 );

  /* Inserts clobber the staging area. */
  fd_txncache_fork_id_t root = fd_txncache_attach_child( tc, NULL_FORK );
  fd_txncache_finalize_fork( tc, root, 0UL, BLOCKHASH(1UL) );

  fd_txncache_fork_id_t slot1 = fd_txncache_attach_child( tc, root );
  fd_txncache_insert( tc, slot1, BLOCKHASH(1UL), TXNHASH(1UL) );
  fd_txncache_insert( tc, slot1, BLOCKHASH(1UL), TXNHASH(5UL) );
  fd_txncache_finalize_fork( tc, slot1, 0UL, BLOCKHASH(3UL) );

  FD_TEST(  fd_txncache_query( tc, slot1, BLOCKHASH(1UL), TXNHASH(1UL) ) );
  FD_TEST( !fd_txncache_query( tc, slot1, BLOCKHASH(1UL), TXNHASH(2UL) ) );
  FD_TEST(  fd_txncache_query( tc, slot1, BLOCKHASH(1UL), TXNHASH(5UL) ) );

  /* Reset does not touch staged contents. */
  fd_txncache_reset( tc );
  fd_memset( buf, 0xA5, sizeof(buf) );
  fd_txncache_snapin_stage( tc, 0UL, buf, sizeof(buf), 1 );
  fd_txncache_reset( tc );
  fd_memset( buf, 0, sizeof(buf) );
  fd_txncache_snapin_stage( tc, 0UL, buf, sizeof(buf), 0 );
  for( ulong i=0UL; i<sizeof(buf); i++ ) FD_TEST( buf[ i ]==0xA5 );
}

void
test_advance_root( uchar * scratch0,
                   uchar * scratch1 ) {
  FD_LOG_NOTICE(( "TEST ADVANCE ROOT" ));

  fd_txncache_shmem_t * shtc = test_shmem_new( scratch0, 4UL, 4UL, 0UL );
  FD_TEST( shtc );
  fd_txncache_t * tc = test_join( scratch1, shtc );
  FD_TEST( tc );

  fd_txncache_fork_id_t slot = fd_txncache_attach_child( tc, NULL_FORK );
  fd_txncache_finalize_fork( tc, slot, 0UL, BLOCKHASH(0UL) );

  for( ulong i=0UL; i<8192UL; i++ ) {
    slot = fd_txncache_attach_child( tc, slot );
    fd_txncache_insert( tc, slot, BLOCKHASH(i), TXNHASH(i) );
    fd_txncache_finalize_fork( tc, slot, 0UL, BLOCKHASH(i+1UL) );
    fd_txncache_advance_root( tc, slot );
  }

  FD_TEST( !fd_txncache_query( tc, slot, BLOCKHASH(8191UL), TXNHASH(8190UL) ) );
  FD_TEST(  fd_txncache_query( tc, slot, BLOCKHASH(8191UL), TXNHASH(8191UL) ) );
  FD_TEST(  fd_txncache_query( tc, slot, BLOCKHASH(8190UL), TXNHASH(8190UL) ) );
  FD_TEST(  fd_txncache_query( tc, slot, BLOCKHASH(8160UL), TXNHASH(8160UL) ) );
  FD_TEST(  fd_txncache_query( tc, slot, BLOCKHASH(8150UL), TXNHASH(8150UL) ) );
  FD_TEST(  fd_txncache_query( tc, slot, BLOCKHASH(8042UL), TXNHASH(8042UL) ) );
  FD_TEST(  fd_txncache_query( tc, slot, BLOCKHASH(8041UL), TXNHASH(8041UL) ) );

  slot = fd_txncache_attach_child( tc, slot );
  fd_txncache_finalize_fork( tc, slot, 0UL, BLOCKHASH(8193UL) );
  fd_txncache_advance_root( tc, slot );
}

void
test_purge_stale( uchar * scratch0,
                  uchar * scratch1,
                  ulong   max_txn_per_slot,
                  ulong   stale_id_base ) {
  FD_LOG_NOTICE(( "TEST PURGE STALE (max_txn_per_slot=%lu)", max_txn_per_slot ));

  /* Fill the root's blockcache to its exact per-blockhash page limit.
     Competing forks insert transactions referencing the root's
     blockhash (BLOCKHASH(0)), then the root advances to the winner,
     pruning the loser and leaving its transactions stale.  Once every
     allowed page is full, the next insert must trigger purge_stale,
     which compacts the valid transactions into a single page and
     returns the rest to the pool: only the valid_pre_purge txns survive
     the purge, so ceil(valid_pre_purge/txns_per_page)==1. */

  fd_txncache_shmem_t * shtc = test_shmem_new( scratch0, 4UL, max_txn_per_slot, 0UL );
  FD_TEST( shtc );
  fd_txncache_t * tc = test_join( scratch1, shtc );
  FD_TEST( tc );

  ulong const max_active_slots = FD_TXNCACHE_MAX_BLOCKHASH_DISTANCE+4UL;
  ulong const pages            = fd_txncache_max_txnpages_per_blockhash( max_active_slots, max_txn_per_slot );
  ulong const max_txnpages     = fd_txncache_max_txnpages              ( max_active_slots, max_txn_per_slot );

  /* The intention of this test is to hit the per-blockhash page limit,
     not global exhaustion.  The test case should be kept relatively
     small (<=64) and fast. */
  FD_TEST( pages<max_txnpages );
  FD_TEST( pages<=64UL );

  ulong const capacity        = pages*FD_TXNCACHE_TXNS_PER_PAGE;
  ulong const valid_pre_purge = 4UL;
  ulong const total_stale     = capacity-valid_pre_purge;

  /* Spread the stale fill over the advance-root rounds, the first
     stale_extra rounds inserting one extra txn so any capacity is
     filled exactly. */
  ulong const stale_rounds = 130UL;
  ulong const stale_base   = total_stale/stale_rounds;
  ulong const stale_extra  = total_stale%stale_rounds;
  FD_TEST( stale_base>=1UL );

  /* The fill root must stay inside the root window, otherwise the
     advance after stale_rounds==FD_TXNCACHE_MAX_BLOCKHASH_DISTANCE
     would evict it.  This also bounds peak live forks:
     stale_rounds+2<=max_active_slots. */
  FD_TEST( stale_rounds<=FD_TXNCACHE_MAX_BLOCKHASH_DISTANCE );

  /* Create root with blockhash 0.  This root will stay alive throughout
     the test. */

  fd_txncache_fork_id_t root = fd_txncache_attach_child( tc, NULL_FORK );
  fd_txncache_finalize_fork( tc, root, 0UL, BLOCKHASH(0UL) );

  fd_txncache_fork_id_t prev = root;

  /* Now create stale transactions.  For each round we create two
     children off of prev: a "loser" and a "winner".  Then we advance
     root to the winner, pruning the loser.  The loser's transactions in
     the root's blockcache become stale. */

  FD_LOG_NOTICE(( "inserting %lu stale txns in %lu rounds to fill %lu page(s)", total_stale, stale_rounds, pages ));

  ulong stale_id = stale_id_base;
  for( ulong i=0UL; i<stale_rounds; i++ ) {
    fd_txncache_fork_id_t loser  = fd_txncache_attach_child( tc, prev );
    fd_txncache_fork_id_t winner = fd_txncache_attach_child( tc, prev );

    ulong stale_cnt = stale_base+(ulong)(i<stale_extra);
    for( ulong j=0UL; j<stale_cnt; j++ ) {
      fd_txncache_insert( tc, loser, BLOCKHASH(0UL), TXNHASH(stale_id++) );
    }

    fd_txncache_finalize_fork( tc, loser,  0UL, BLOCKHASH(10000UL+i) );
    fd_txncache_finalize_fork( tc, winner, 0UL, BLOCKHASH(i+1UL) );
    fd_txncache_advance_root( tc, winner );

    prev = winner;
  }
  FD_TEST( stale_id==stale_id_base+total_stale );

  /* Fill the remaining slots with valid txns that should survive the
     purge. */

  fd_txncache_fork_id_t query_fork = fd_txncache_attach_child( tc, prev );

  FD_LOG_NOTICE(( "inserting %lu valid txns to fill remaining slots", valid_pre_purge ));

  for( ulong i=0UL; i<valid_pre_purge; i++ ) {
    fd_txncache_insert( tc, query_fork, BLOCKHASH(0UL), TXNHASH(i) );
  }

  FD_TEST( (ulong)shtc->txnpages_free_cnt==max_txnpages-pages );

  /* Trigger purge_stale.  Purge drops the stale txns and compacts the
     valid ones into a single page, freeing the rest.  Then the insert
     retries and succeeds. */

  FD_LOG_NOTICE(( "inserting trigger txn (should trigger purge_stale)" ));
  fd_txncache_insert( tc, query_fork, BLOCKHASH(0UL), TXNHASH(valid_pre_purge) );

  FD_TEST( (ulong)shtc->txnpages_free_cnt==max_txnpages-1UL );

  FD_LOG_NOTICE(( "verifying %lu valid txns survived purge", valid_pre_purge+1UL ));

  for( ulong i=0UL; i<=valid_pre_purge; i++ ) {
    FD_TEST( fd_txncache_query( tc, query_fork, BLOCKHASH(0UL), TXNHASH(i) ) );
  }

  FD_LOG_NOTICE(( "inserting 20 more txns to verify purge freed up space" ));

  for( ulong i=valid_pre_purge+1UL; i<valid_pre_purge+21UL; i++ ) {
    fd_txncache_insert( tc, query_fork, BLOCKHASH(0UL), TXNHASH(i) );
  }

  for( ulong i=0UL; i<valid_pre_purge+21UL; i++ ) {
    FD_TEST( fd_txncache_query( tc, query_fork, BLOCKHASH(0UL), TXNHASH(i) ) );
  }

  /* Quickly verify just a small subset that stale txns are not
     queryable. */

  for( ulong i=0UL; i<10UL; i++ ) {
    FD_TEST( !fd_txncache_query( tc, query_fork, BLOCKHASH(0UL), TXNHASH(stale_id_base + i) ) );
  }

  if( test_spill_fd>=0 ) {
    /* Compaction with one frame must preserve both old and new blockcaches. */
    fd_txncache_finalize_fork( tc, query_fork, 0UL, BLOCKHASH(20000UL) );
    fd_txncache_fork_id_t child = fd_txncache_attach_child( tc, query_fork );
    fd_txncache_insert( tc, child, BLOCKHASH(20000UL), TXNHASH(20000UL) );
    uint page = tc->blockcache_pool[ query_fork.val ].shmem->page_head;
    while( tc->page_meta[ page ].next!=UINT_MAX ) page = tc->page_meta[ page ].next;
    FD_TEST( tc->page_meta[ page ].frame!=UINT_MAX );
    FD_TEST( fd_txncache_query( tc, child, BLOCKHASH(20000UL), TXNHASH(20000UL) ) );
  }
}

void
test_purge_stale_global( uchar * scratch0,
                         uchar * scratch1 ) {
  FD_LOG_NOTICE(( "TEST PURGE STALE GLOBAL" ));

  /* max_live_slots=4, max_txn_per_slot=FD_TXNCACHE_TXNS_PER_PAGE, so
     one slot's worth of transactions exactly fills one txnpage.

     Unlike test_purge_stale, which triggers purge_stale via the
     per-blockhash page limit, this test triggers purge_stale via the
     global max_txnpages limit.

     The root's blockcache is filled with one page less than the
     per-blockhash limit of stale txns.  The remaining page budget is
     filled with valid txns spread across a chain of child blockcaches,
     with the tip blockcache holding exactly 2 full pages.  The next
     insert then hits the global exhaustion path. */

  ulong const max_live_slots   = 4UL;
  ulong const max_txn_per_slot = FD_TXNCACHE_TXNS_PER_PAGE;
  ulong const max_active_slots = FD_TXNCACHE_MAX_BLOCKHASH_DISTANCE+max_live_slots;

  ulong const max_txnpages               = fd_txncache_max_txnpages              ( max_active_slots, max_txn_per_slot );
  ulong const max_txnpages_per_blockhash = fd_txncache_max_txnpages_per_blockhash( max_active_slots, max_txn_per_slot );

  fd_txncache_shmem_t * shtc = test_shmem_new( scratch0, max_live_slots, max_txn_per_slot, 0UL );
  FD_TEST( shtc );
  fd_txncache_t * tc = test_join( scratch1, shtc );
  FD_TEST( tc );

  /* Step 1: Create root R0 with blockhash 0. */

  fd_txncache_fork_id_t root = fd_txncache_attach_child( tc, NULL_FORK );
  fd_txncache_finalize_fork( tc, root, 0UL, BLOCKHASH(0UL) );

  /* Step 2: Fill R0's blockcache with stale txns via a single child
     fork that we cancel afterwards. */

  ulong const stale_id_base = 1000000UL;
  ulong const r0_pages      = max_txnpages_per_blockhash-1UL;
  ulong const total_stale   = r0_pages*FD_TXNCACHE_TXNS_PER_PAGE;

  uchar blockhash_buf[ 32UL ] = {0};
  uchar txnhash_buf  [ 32UL ] = {0};

  FD_LOG_NOTICE(( "inserting %lu stale txns into R0 (%lu pages)", total_stale, r0_pages ));

  fd_txncache_fork_id_t loser = fd_txncache_attach_child( tc, root );
  FD_STORE( ulong, blockhash_buf, 0UL );
  for( ulong i=0UL; i<total_stale; i++ ) {
    FD_STORE( ulong, txnhash_buf, stale_id_base+i );
    fd_txncache_insert( tc, loser, blockhash_buf, txnhash_buf );
  }
  fd_txncache_cancel_fork( tc, loser );

  /* Step 3: Build a chain of finalized child forks F_1..F_chain_len,
     each with its own blockhash, plus an unfinalized inserter fork at
     the tip.  The inserter is used to insert into ancestor blockcaches.

     Pool budget: 1 (R0) + chain_len + 1 (inserter) = max_active_slots,
     which exactly fills the blockcache pool. */

  ulong const chain_len = max_active_slots-2UL;
  fd_txncache_fork_id_t prev = root;
  for( ulong i=0UL; i<chain_len; i++ ) {
    fd_txncache_fork_id_t fork = fd_txncache_attach_child( tc, prev );
    fd_txncache_finalize_fork( tc, fork, 0UL, BLOCKHASH(2000UL+i) );
    prev = fork;
  }
  fd_txncache_fork_id_t inserter = fd_txncache_attach_child( tc, prev );

  /* Step 4: Insert valid txns through the inserter until every txnpage
     in the global pool is allocated.  The tip fork F_chain_len keeps
     exactly 2 full pages so the trigger txn forces a fresh page
     allocation, and F_1..F_{chain_len-1} split the remaining budget,
     off by at most one page from each other.

     After this, txnpages_free_cnt is 0. */

  ulong const f_last_pages = 2UL;
  ulong const rem_pages    = max_txnpages-r0_pages-f_last_pages;
  ulong const base_pages   = rem_pages/(chain_len-1UL);
  ulong const extra_forks  = rem_pages%(chain_len-1UL); /* F_1..F_extra_forks hold base_pages+1 */

  FD_TEST( max_txnpages>=r0_pages+f_last_pages );
  FD_TEST( base_pages+1UL<=max_txnpages_per_blockhash );
  FD_TEST( f_last_pages+1UL<=max_txnpages_per_blockhash );

  ulong const valid_id_base = 5000000UL;
  ulong const id_stride     = (base_pages+1UL)*FD_TXNCACHE_TXNS_PER_PAGE;

  FD_LOG_NOTICE(( "inserting %lu pages of valid txns into F_1..F_%lu", rem_pages, chain_len-1UL ));
  for( ulong i=0UL; i<chain_len-1UL; i++ ) {
    ulong fork_pages = base_pages+(ulong)(i<extra_forks);
    FD_STORE( ulong, blockhash_buf, 2000UL+i );
    for( ulong j=0UL; j<fork_pages*FD_TXNCACHE_TXNS_PER_PAGE; j++ ) {
      FD_STORE( ulong, txnhash_buf, valid_id_base+i*id_stride+j );
      fd_txncache_insert( tc, inserter, blockhash_buf, txnhash_buf );
    }
  }

  ulong const f_last_blockhash   = 2000UL+chain_len-1UL;
  ulong const f_last_valid_count = f_last_pages*FD_TXNCACHE_TXNS_PER_PAGE;
  ulong const f_last_id_base     = valid_id_base+(chain_len-1UL)*id_stride;

  FD_LOG_NOTICE(( "inserting %lu valid txns into F_%lu (filling %lu pages)", f_last_valid_count, chain_len, f_last_pages ));
  FD_STORE( ulong, blockhash_buf, f_last_blockhash );
  for( ulong i=0UL; i<f_last_valid_count; i++ ) {
    FD_STORE( ulong, txnhash_buf, f_last_id_base+i );
    fd_txncache_insert( tc, inserter, blockhash_buf, txnhash_buf );
  }

  /* Step 5: Trigger global exhaustion.  purge_stale() then compacts
     R0's blockcache, dropping all its stale txns and freeing its pages
     back to the global pool. */

  ulong const trigger_id = f_last_id_base+f_last_valid_count;
  FD_LOG_NOTICE(( "inserting trigger txn (should trigger global purge_stale)" ));
  FD_STORE( ulong, blockhash_buf, f_last_blockhash );
  FD_STORE( ulong, txnhash_buf,   trigger_id );
  fd_txncache_insert( tc, inserter, blockhash_buf, txnhash_buf );

  /* Step 6: Verify all valid txns survived. */

  FD_LOG_NOTICE(( "verifying valid txns survived purge" ));
  for( ulong i=0UL; i<chain_len-1UL; i++ ) {
    ulong fork_pages = base_pages+(ulong)(i<extra_forks);
    FD_STORE( ulong, blockhash_buf, 2000UL+i );
    for( ulong j=0UL; j<fork_pages*FD_TXNCACHE_TXNS_PER_PAGE; j++ ) {
      FD_STORE( ulong, txnhash_buf, valid_id_base+i*id_stride+j );
      FD_TEST( fd_txncache_query( tc, inserter, blockhash_buf, txnhash_buf ) );
    }
  }
  FD_STORE( ulong, blockhash_buf, f_last_blockhash );
  for( ulong i=0UL; i<f_last_valid_count; i++ ) {
    FD_STORE( ulong, txnhash_buf, f_last_id_base+i );
    FD_TEST( fd_txncache_query( tc, inserter, blockhash_buf, txnhash_buf ) );
  }
  FD_STORE( ulong, txnhash_buf, trigger_id );
  FD_TEST( fd_txncache_query( tc, inserter, blockhash_buf, txnhash_buf ) );

  /* Spot-check that stale txns in R0 are not queryable. */
  FD_STORE( ulong, blockhash_buf, 0UL );
  for( ulong i=0UL; i<10UL; i++ ) {
    FD_STORE( ulong, txnhash_buf, stale_id_base+i );
    FD_TEST( !fd_txncache_query( tc, inserter, blockhash_buf, txnhash_buf ) );
  }
}

void
test_advance_past_minority_then_purge( uchar * scratch0,
                                       uchar * scratch1 ) {
  FD_LOG_NOTICE(( "TEST ADVANCE ROOT LEAVES NO DANGLING LINKS" ));

  /* advance_root( winner ) frees loser_a and loser_b.  The purge walk
     from the oldest root then follows prev->child_id (must have been
     repointed from loser_b to winner) and winner->sibling_id (must
     have been reset from loser_a to none). */

  fd_txncache_shmem_t * shtc = test_shmem_new( scratch0, 4UL, 4UL, 0UL );
  FD_TEST( shtc );
  fd_txncache_t * tc = test_join( scratch1, shtc );
  FD_TEST( tc );

  fd_txncache_fork_id_t root = fd_txncache_attach_child( tc, NULL_FORK );
  fd_txncache_finalize_fork( tc, root, 0UL, BLOCKHASH(0UL) );

  fd_txncache_fork_id_t prev = root;

  ulong const max_active_slots = FD_TXNCACHE_MAX_BLOCKHASH_DISTANCE+4UL;
  ulong const pages            = fd_txncache_max_txnpages_per_blockhash( max_active_slots, 4UL );
  ulong const max_txnpages     = fd_txncache_max_txnpages              ( max_active_slots, 4UL );

  FD_TEST( pages<max_txnpages );
  FD_TEST( pages<=64UL );

  ulong const capacity        = pages*FD_TXNCACHE_TXNS_PER_PAGE;
  ulong const valid_pre_purge = 4UL;
  ulong const total_stale     = capacity-valid_pre_purge;
  ulong const stale_id_base   = 3000000UL;

  /* The fill root must stay inside the root window, as in
     test_purge_stale.  This also bounds peak live forks: stale_rounds+4
     (the last round attaches loser_a/winner/loser_b/ child) and
     max_active_slots is FD_TXNCACHE_MAX_BLOCKHASH_DISTANCE+4. */
  ulong const stale_rounds = 130UL;
  ulong const stale_base   = total_stale/stale_rounds;
  ulong const stale_extra  = total_stale%stale_rounds;/* first stale_extra rounds insert one extra */
  FD_TEST( stale_rounds<=FD_TXNCACHE_MAX_BLOCKHASH_DISTANCE );
  FD_TEST( stale_base>=1UL );

  /* Rounds 1..129: accumulate stale txns in the root's blockcache
     exactly like test_purge_stale, so that the purge triggered below
     frees enough slots for the trigger insert to complete. */

  FD_LOG_NOTICE(( "inserting %lu stale txns in %lu rounds", total_stale, stale_rounds ));

  ulong stale_id = stale_id_base;
  for( ulong i=0UL; i<stale_rounds-1UL; i++ ) {
    fd_txncache_fork_id_t loser  = fd_txncache_attach_child( tc, prev );
    fd_txncache_fork_id_t winner = fd_txncache_attach_child( tc, prev );

    ulong stale_cnt = stale_base+(ulong)(i<stale_extra);
    for( ulong j=0UL; j<stale_cnt; j++ ) {
      fd_txncache_insert( tc, loser, BLOCKHASH(0UL), TXNHASH(stale_id++) );
    }

    fd_txncache_finalize_fork( tc, loser,  0UL, BLOCKHASH(10000UL+i) );
    fd_txncache_finalize_fork( tc, winner, 0UL, BLOCKHASH(i+1UL) );
    fd_txncache_advance_root( tc, winner );

    prev = winner;
  }

  /* Last round: the winner sits in the middle of the parent's child
     list, and child is attached before the prune so the freed loser
     slots stay unreused until purge_stale runs.
     stale_extra<stale_rounds, so the last round inserts exactly
     stale_base. */

  fd_txncache_fork_id_t loser_a = fd_txncache_attach_child( tc, prev );
  fd_txncache_fork_id_t winner  = fd_txncache_attach_child( tc, prev );
  fd_txncache_fork_id_t loser_b = fd_txncache_attach_child( tc, prev );
  fd_txncache_fork_id_t child   = fd_txncache_attach_child( tc, winner );

  for( ulong j=0UL; j<stale_base; j++ ) {
    fd_txncache_insert( tc, loser_a, BLOCKHASH(0UL), TXNHASH(stale_id++) );
  }
  FD_TEST( stale_id==stale_id_base+total_stale );

  fd_txncache_finalize_fork( tc, loser_a, 0UL, BLOCKHASH(20000UL) );
  fd_txncache_finalize_fork( tc, loser_b, 0UL, BLOCKHASH(20001UL) );
  fd_txncache_finalize_fork( tc, winner,  0UL, BLOCKHASH(stale_rounds) );

  fd_txncache_advance_root( tc, winner );

  /* Fill the rest of the root's page with valid txns via the live
     child, then trigger purge_stale.  The purge walk visits every
     rooted blockcache and follows its child_id/sibling_id links. */

  FD_LOG_NOTICE(( "inserting %lu valid txns to fill page", valid_pre_purge ));

  for( ulong i=0UL; i<valid_pre_purge; i++ ) {
    fd_txncache_insert( tc, child, BLOCKHASH(0UL), TXNHASH(i) );
  }

  FD_LOG_NOTICE(( "inserting trigger txn (should trigger purge_stale)" ));
  fd_txncache_insert( tc, child, BLOCKHASH(0UL), TXNHASH(valid_pre_purge) );

  FD_LOG_NOTICE(( "verifying %lu valid txns survived purge", valid_pre_purge+1UL ));

  for( ulong i=0UL; i<=valid_pre_purge; i++ ) {
    FD_TEST( fd_txncache_query( tc, child, BLOCKHASH(0UL), TXNHASH(i) ) );
  }

  for( ulong i=0UL; i<10UL; i++ ) {
    FD_TEST( !fd_txncache_query( tc, child, BLOCKHASH(0UL), TXNHASH(stale_id_base+i) ) );
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_spill_page_cache();
  test_spill_page_reuse();
  test_spill_io_failure( 0 );
  test_spill_io_failure( 1 );
  test_spill();
# if FD_HAS_RACESAN
  test_fetch_unlocked();
  test_fetch_same_page();
# endif
  test_join_metrics();
  test_bucket_cnt();
  test_page_sizing();

  ulong max_footprint_shmem = fd_txncache_shmem_footprint( 4096UL, fd_ulong_pow2_up( FD_MAX_TXN_PER_SLOT ), ULONG_MAX );
  ulong max_footprint_local = fd_txncache_footprint( FD_MAX_TXN_PER_SLOT );

  ulong max_footprint = fd_ulong_align_up( max_footprint_shmem, 4096UL ) + max_footprint_local;
  /* Fully in-memory sizing tests reserve a large pool but touch only
     a small fraction of its pages. */
  uchar * scratch0 = mmap( NULL, max_footprint, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0 );
  FD_TEST( scratch0!=MAP_FAILED );

  uchar * scratch1 = scratch0+fd_ulong_align_up( max_footprint_shmem, 4096UL );

  test0( scratch0, scratch1 );
  test_new_join( scratch0 );
  test_snapin_stage( scratch0, scratch1 );
  test_advance_root( scratch0, scratch1 );
  test_purge_stale( scratch0, scratch1, 4UL,   1000000UL ); /* Single page per blockhash.  */
  test_purge_stale( scratch0, scratch1, 256UL, 2000000UL ); /* Several pages per blockhash. */
  test_purge_stale_global( scratch0, scratch1 );
  test_advance_past_minority_then_purge( scratch0, scratch1 );
  char path[] = "/tmp/fd-txncache-purge-XXXXXX";
  test_spill_fd = mkstemp( path );
  FD_TEST( test_spill_fd>=0 );
  FD_TEST( !fcntl( test_spill_fd, F_SETFL, O_DIRECT ) );
  FD_TEST( !unlink( path ) );
  test0( scratch0, scratch1 );
  test_advance_root( scratch0, scratch1 );
  test_purge_stale( scratch0, scratch1, 256UL, 2000000UL );
  test_advance_past_minority_then_purge( scratch0, scratch1 );
  FD_TEST( !close( test_spill_fd ) );
  test_spill_fd = -1;
  test_bench_sizing( 4UL   ); /* 29,624 txnpages */
  test_bench_sizing( 560UL ); /* 66,111 txnpages */
  FD_TEST( !munmap( scratch0, max_footprint ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
