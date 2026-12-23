#define _GNU_SOURCE
#include "fd_wksp_prefault.h"
#include "../../util/fd_util.h"
#include "../../util/shmem/fd_shmem_private.h" /* fd_numa_set_mempolicy */

#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>
#include <linux/mempolicy.h>
#include <sys/mman.h>
#include <sys/stat.h>

#ifndef MADV_POPULATE_WRITE
#define MADV_POPULATE_WRITE (23)
#endif

struct prefault {
  uchar * mem;
  ulong   sz;
  ulong   chunk_sz;
  ulong   numa_idx;
  ulong   next; /* offset of the next chunk, advanced atomically */
  int     go;   /* set once all threads were created */
  int     fail;

  fd_cpuset_t const * cpu_set; /* NULL to keep the affinity */
};

typedef struct prefault prefault_t;

static void *
prefault_main( void * _ctx ) {
  prefault_t * ctx = (prefault_t *)_ctx;

  /* Creating a thread maps its stack, which has to wait for the mmap
     lock held by a running populate.  So, start all at once. */

  while( !FD_VOLATILE_CONST( ctx->go ) ) FD_SPIN_PAUSE();

  /* The thread inherits the affinity of the caller, which is typically
     pinned to one CPU.  If this fails, it is only slower. */

  if( FD_LIKELY( ctx->cpu_set ) ) (void)fd_cpuset_setaffinity( 0UL, ctx->cpu_set );

  /* Pages are placed by the memory policy of the faulting thread */

  ulong nodemask[ (FD_SHMEM_NUMA_MAX+63UL)/64UL ] = {0};
  nodemask[ ctx->numa_idx>>6 ] = 1UL<<(ctx->numa_idx & 63UL);
  if( FD_UNLIKELY( fd_numa_set_mempolicy( MPOL_BIND|MPOL_F_STATIC_NODES, nodemask, FD_SHMEM_NUMA_MAX ) ) ) {
    FD_VOLATILE( ctx->fail ) = 1;
    return NULL;
  }

  while( !FD_VOLATILE_CONST( ctx->fail ) ) {
    ulong off = FD_ATOMIC_FETCH_AND_ADD( &ctx->next, ctx->chunk_sz );
    if( FD_UNLIKELY( off>=ctx->sz ) ) break;
    ulong sz = fd_ulong_min( ctx->chunk_sz, ctx->sz-off );
    if( FD_UNLIKELY( madvise( ctx->mem+off, sz, MADV_POPULATE_WRITE ) ) ) FD_VOLATILE( ctx->fail ) = 1;
  }
  return NULL;
}

int
fd_wksp_prefault( char const *        path,
                  ulong               page_sz,
                  ulong               page_cnt,
                  ulong               numa_idx,
                  ulong               thread_max,
                  ulong               chunk_sz,
                  fd_cpuset_t const * cpu_set ) {
  if( FD_UNLIKELY( !fd_shmem_is_page_sz( page_sz ) ) ) return -1;
  if( FD_UNLIKELY( !page_cnt || page_cnt>(ulong)LONG_MAX/page_sz || numa_idx>=FD_SHMEM_NUMA_MAX ) ) return -1;
  ulong sz = page_cnt*page_sz;
  chunk_sz = fd_ulong_align_up( fd_ulong_min( fd_ulong_max( chunk_sz, 1UL ), sz ), page_sz );
  if( FD_UNLIKELY( cpu_set && !fd_cpuset_cnt( cpu_set ) ) ) cpu_set = NULL;

  int fd = open( path, O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC, S_IRUSR|S_IWUSR );
  if( FD_UNLIKELY( -1==fd ) ) return -1;

  int    err = -1;
  void * mem = MAP_FAILED;
  if( FD_UNLIKELY( ftruncate( fd, (off_t)sz ) ) ) goto done;
  mem = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0L );
  if( FD_UNLIKELY( MAP_FAILED==mem ) ) goto done;

  prefault_t ctx[1] = {{ .mem = (uchar *)mem, .sz = sz, .chunk_sz = chunk_sz, .numa_idx = numa_idx, .cpu_set = cpu_set }};

  ulong chunk_cnt  = (sz+ctx->chunk_sz-1UL)/ctx->chunk_sz;
  ulong thread_cnt = fd_ulong_min( fd_ulong_min( thread_max, FD_WKSP_PREFAULT_THREAD_MAX ), chunk_cnt );

  pthread_t thread[ FD_WKSP_PREFAULT_THREAD_MAX ];
  ulong     created = 0UL;
  while( created<thread_cnt && !pthread_create( &thread[ created ], NULL, prefault_main, ctx ) ) created++;
  FD_COMPILER_MFENCE();
  FD_VOLATILE( ctx->go ) = 1;
  for( ulong i=0UL; i<created; i++ ) FD_TEST( !pthread_join( thread[ i ], NULL ) );

  if( FD_LIKELY( created && !ctx->fail ) ) err = 0;

done:
  if( FD_LIKELY( MAP_FAILED!=mem ) ) FD_TEST( !munmap( mem, sz ) );
  if( FD_UNLIKELY( err ) ) (void)unlink( path );
  FD_TEST( !close( fd ) );
  return err;
}
