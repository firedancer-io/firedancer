#include "fd_util.h"
#include "fd_hash.h"

#include <stdlib.h>
#include <stdint.h>

int
LLVMFuzzerInitialize( int *argc,
                      char ***argv ) {
  putenv( "FD_LOG_BACKTRACE=0" );
  setenv( "FD_LOG_PATH", "", 0 );
  fd_boot( argc, argv );
  (void) atexit( fd_halt );
  fd_log_level_core_set( 1 );
  return 0;
}

int
LLVMFuzzerTestOneInput( uchar const *data,
                        ulong        size ) {
  ulong metadata_size = sizeof(ulong);
  if( size < metadata_size ) return 0;

  fd_hash_seed_t seed[1];
  fd_hash_seed_init( seed, FD_LOAD( ulong, data ) );
  size -= metadata_size;
  uchar * content = (uchar *)data + metadata_size;
  uchar * dst = malloc( size );
  if( !dst )  return 0;

  ulong hash0 = fd_hash_memcpy( seed, dst, content, size );
  ulong hash1 = fd_hash( seed, content, size );
  if( FD_UNLIKELY( hash0!=hash1 ) ) FD_LOG_CRIT(( "hash mismatch" ));
  if( size>=40UL ) {
    ulong tag = FD_LOAD( ulong, content+32UL );
    FD_TEST( fd_hash_tagged( seed, content, tag )==fd_hash( seed, content, 40UL ) );
  }
  free( dst );

  return 0;
}
