#define _GNU_SOURCE
#include "fd_wksp_prefault.h"
#include "../../util/fd_util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

/* Uses a few MiB of normal pages on a tmpfs, so no huge pages are
   required.  Creates threads, so this is not an automatic unit test. */

#ifndef MADV_POPULATE_WRITE
#define MADV_POPULATE_WRITE (23)
#endif

#define CHUNK_SZ (1UL<<20)

/* Kernels before 5.14 do not have MADV_POPULATE_WRITE */

static int
populate_supported( void ) {
  void * mem = mmap( NULL, FD_SHMEM_NORMAL_PAGE_SZ, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0L );
  FD_TEST( mem!=MAP_FAILED );
  int err = madvise( mem, FD_SHMEM_NORMAL_PAGE_SZ, MADV_POPULATE_WRITE ) ? errno : 0;
  FD_TEST( !munmap( mem, FD_SHMEM_NORMAL_PAGE_SZ ) );
  FD_TEST( !err || err==EINVAL );
  return !err;
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  ulong numa_idx = fd_env_strip_cmdline_ulong( &argc, &argv, "--numa-idx", NULL, fd_shmem_numa_idx( fd_log_cpu_id() ) );
  FD_TEST( numa_idx<fd_shmem_numa_cnt() );

  FD_CPUSET_DECL( cpu_set );
  FD_TEST( !fd_cpuset_getaffinity( 0UL, cpu_set ) );

  char dir[] = "/dev/shm/fd_wksp_prefault_XXXXXX";
  FD_TEST( mkdtemp( dir ) );
  char path[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( path, PATH_MAX, NULL, "%s/test.wksp", dir ) );

  /* Last chunk is a partial one */
  ulong page_cnt = 3UL*(CHUNK_SZ/FD_SHMEM_NORMAL_PAGE_SZ)+5UL;

  if( FD_UNLIKELY( !populate_supported() ) ) {
    FD_TEST( -1==fd_wksp_prefault( path, FD_SHMEM_NORMAL_PAGE_SZ, page_cnt, numa_idx, 4UL, CHUNK_SZ, cpu_set ) );
    FD_TEST( -1==access( path, F_OK ) );
    FD_TEST( !rmdir( dir ) );
    FD_LOG_NOTICE(( "pass (kernel without MADV_POPULATE_WRITE, only tested the failure path)" ));
    fd_halt();
    return 0;
  }

  static ulong const thread_cnts[] = { 1UL, 3UL, 4UL, ULONG_MAX };
  for( ulong i=0UL; i<sizeof(thread_cnts)/sizeof(ulong); i++ ) {
    FD_TEST( !fd_wksp_prefault( path, FD_SHMEM_NORMAL_PAGE_SZ, page_cnt, numa_idx, thread_cnts[ i ], CHUNK_SZ, (i&1UL) ? cpu_set : NULL ) );

    struct stat st;
    FD_TEST( !stat( path, &st ) );
    FD_TEST( (ulong)st.st_size==page_cnt*FD_SHMEM_NORMAL_PAGE_SZ       ); /* right size ... */
    FD_TEST( (ulong)st.st_blocks*512UL==page_cnt*FD_SHMEM_NORMAL_PAGE_SZ ); /* ... and all pages allocated */
    FD_TEST( (st.st_mode & 0777)==(S_IRUSR|S_IWUSR) );

    int fd = open( path, O_RDONLY );
    FD_TEST( fd>=0 );
    uchar const * mem = mmap( NULL, (ulong)st.st_size, PROT_READ, MAP_SHARED, fd, 0L );
    FD_TEST( mem!=MAP_FAILED );
    for( ulong off=0UL; off<(ulong)st.st_size; off+=8UL ) FD_TEST( !FD_LOAD( ulong, mem+off ) );
    FD_TEST( !fd_shmem_numa_validate( mem, FD_SHMEM_NORMAL_PAGE_SZ, page_cnt, fd_shmem_cpu_idx( numa_idx ) ) );
    FD_TEST( !munmap( (void *)mem, (ulong)st.st_size ) );
    FD_TEST( !close( fd ) );

    /* An existing file is neither changed nor removed */
    FD_TEST( -1==fd_wksp_prefault( path, FD_SHMEM_NORMAL_PAGE_SZ, 1UL, numa_idx, 1UL, CHUNK_SZ, cpu_set ) );
    FD_TEST( !stat( path, &st ) && (ulong)st.st_size==page_cnt*FD_SHMEM_NORMAL_PAGE_SZ );
    FD_TEST( !unlink( path ) );
  }

  /* Failures leave no file behind */
  FD_TEST( -1==fd_wksp_prefault( path, 0UL,                     1UL,       numa_idx,          4UL, CHUNK_SZ, cpu_set ) ); FD_TEST( -1==access( path, F_OK ) );
  FD_TEST( -1==fd_wksp_prefault( path, 12345UL,                 1UL,       numa_idx,          4UL, CHUNK_SZ, cpu_set ) ); FD_TEST( -1==access( path, F_OK ) );
  FD_TEST( -1==fd_wksp_prefault( path, FD_SHMEM_NORMAL_PAGE_SZ, 0UL,       numa_idx,          4UL, CHUNK_SZ, cpu_set ) ); FD_TEST( -1==access( path, F_OK ) );
  FD_TEST( -1==fd_wksp_prefault( path, FD_SHMEM_NORMAL_PAGE_SZ, ULONG_MAX, numa_idx,          4UL, CHUNK_SZ, cpu_set ) ); FD_TEST( -1==access( path, F_OK ) );
  FD_TEST( -1==fd_wksp_prefault( path, FD_SHMEM_NORMAL_PAGE_SZ, 1UL,       FD_SHMEM_NUMA_MAX, 4UL, CHUNK_SZ, cpu_set ) ); FD_TEST( -1==access( path, F_OK ) );
  FD_TEST( -1==fd_wksp_prefault( path, FD_SHMEM_NORMAL_PAGE_SZ, 1UL<<40,   numa_idx,          4UL, CHUNK_SZ, cpu_set ) ); FD_TEST( -1==access( path, F_OK ) );
  FD_TEST( -1==fd_wksp_prefault( path, FD_SHMEM_NORMAL_PAGE_SZ, 1UL,       numa_idx,          0UL, CHUNK_SZ, cpu_set ) ); FD_TEST( -1==access( path, F_OK ) );

  FD_TEST( !rmdir( dir ) );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
