#include "fd_util.h"
#include "fd_hash32.h"

#include <stdlib.h>

int
LLVMFuzzerInitialize( int * argc, char *** argv ) {
  putenv( "FD_LOG_BACKTRACE=0" );
  setenv( "FD_LOG_PATH", "", 0 );
  fd_boot( argc, argv );
  (void)atexit( fd_halt );
  fd_log_level_core_set( 1 );
  return 0;
}

int
LLVMFuzzerTestOneInput( uchar const * data, ulong size ) {
  if( size<40UL ) return 0;
  fd_hash32_seed_t seed32[1];
  fd_hash32_seed_init( seed32, FD_LOAD( ulong, data ) );
  fd_hash32_seed_t copy = *seed32;
  ulong expected = fd_hash32( data+8UL, seed32 );
  uchar scratch[64];
  ulong offset = (ulong)data[0] & 31UL;
  fd_memcpy( scratch+offset, data+8UL, 32UL );
  FD_TEST( fd_hash32( scratch+offset, &copy )==expected );
  FD_TEST( !memcmp( seed32, &copy, sizeof(copy) ) );
#if !FD_HASH32_HAS_AES && FD_HAS_INT128
  FD_TEST( expected==fd_hash32_legacy( data+8UL, FD_LOAD( ulong, data ) ) );
#endif
  return 0;
}
