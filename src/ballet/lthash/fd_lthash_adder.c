#include "fd_lthash_adder.h"

fd_lthash_adder_t *
fd_lthash_adder_new( fd_lthash_adder_t * adder ) {
  if( FD_UNLIKELY( !adder ) ) {
    FD_LOG_WARNING(( "NULL lthash_adder" ));
    return NULL;
  }
  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)adder, FD_LTHASH_ADDER_ALIGN ) ) ) {
    FD_LOG_WARNING(( "misaligned lthash_adder" ));
    return NULL;
  }
  fd_blake3_pipe_init( &adder->pipe );
  return adder;
}

void *
fd_lthash_adder_delete( fd_lthash_adder_t * adder ) {
  (void)adder;
  return NULL;
}
