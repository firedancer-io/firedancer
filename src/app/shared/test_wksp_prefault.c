#define _GNU_SOURCE
#include "fd_wksp_prefault.h"
#include "../../util/fd_util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

/* Uses normal pages on a tmpfs, so no huge pages are required */

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  char dir[] = "/dev/shm/fd_wksp_prefault_XXXXXX";
  FD_TEST( mkdtemp( dir ) );
  char path[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( path, PATH_MAX, NULL, "%s/test.wksp", dir ) );

  /* Last chunk is a partial one */
  ulong page_cnt = (3UL<<14)+5UL;
  ulong numa_idx = fd_shmem_numa_idx( 0UL );

  static ulong const thread_cnts[] = { 1UL, 3UL, 4UL, ULONG_MAX };
  for( ulong i=0UL; i<sizeof(thread_cnts)/sizeof(ulong); i++ ) {
    FD_TEST( !fd_wksp_prefault( path, FD_SHMEM_NORMAL_PAGE_SZ, page_cnt, numa_idx, thread_cnts[ i ] ) );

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
    FD_TEST( -1==fd_wksp_prefault( path, FD_SHMEM_NORMAL_PAGE_SZ, 1UL, numa_idx, 1UL ) );
    FD_TEST( !stat( path, &st ) && (ulong)st.st_size==page_cnt*FD_SHMEM_NORMAL_PAGE_SZ );
    FD_TEST( !unlink( path ) );
  }

  /* Failures leave no file behind */
  FD_TEST( -1==fd_wksp_prefault( path, FD_SHMEM_NORMAL_PAGE_SZ, 0UL,       numa_idx,          4UL ) ); FD_TEST( -1==access( path, F_OK ) );
  FD_TEST( -1==fd_wksp_prefault( path, FD_SHMEM_NORMAL_PAGE_SZ, ULONG_MAX, numa_idx,          4UL ) ); FD_TEST( -1==access( path, F_OK ) );
  FD_TEST( -1==fd_wksp_prefault( path, FD_SHMEM_NORMAL_PAGE_SZ, 1UL,       FD_SHMEM_NUMA_MAX, 4UL ) ); FD_TEST( -1==access( path, F_OK ) );
  FD_TEST( -1==fd_wksp_prefault( path, FD_SHMEM_NORMAL_PAGE_SZ, 1UL<<40,   numa_idx,          4UL ) ); FD_TEST( -1==access( path, F_OK ) );
  FD_TEST( -1==fd_wksp_prefault( path, FD_SHMEM_NORMAL_PAGE_SZ, 1UL,       numa_idx,          0UL ) ); FD_TEST( -1==access( path, F_OK ) );

  FD_TEST( !rmdir( dir ) );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
