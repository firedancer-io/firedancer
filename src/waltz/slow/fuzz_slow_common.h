#ifndef HEADER_fd_src_waltz_slow_fuzz_slow_common_h
#define HEADER_fd_src_waltz_slow_fuzz_slow_common_h

/* fuzz_slow_common.h -- Shared libFuzzer setup and input readers */

#if !FD_HAS_HOSTED
#error "This target requires FD_HAS_HOSTED"
#endif

#include <stdlib.h>
#include <string.h>

#include "../../util/fd_util.h"
#include "../../util/sanitize/fd_fuzz.h"

static inline void
fuzz_slow_boot( int *    pargc,
                char *** pargv ) {
  putenv( "FD_LOG_BACKTRACE=0" );
  setenv( "FD_LOG_PATH", "", 0 );
  fd_boot( pargc, pargv );
  atexit( fd_halt );
# ifndef FD_DEBUG_MODE
  fd_log_level_core_set( 3 );
# endif
}

#ifndef FUZZ_SLOW_CUSTOM_INIT
int
LLVMFuzzerInitialize( int *    pargc,
                      char *** pargv ) {
  fuzz_slow_boot( pargc, pargv );
  return 0;
}
#endif

static inline ushort
read_u16_le( uchar const * p ) {
  ushort v;
  fd_memcpy( &v, p, sizeof(ushort) );
  return v;
}

static inline uint
read_u32_le( uchar const * p ) {
  uint v;
  fd_memcpy( &v, p, sizeof(uint) );
  return v;
}

static inline ulong
read_u64_le( uchar const * p ) {
  ulong v;
  fd_memcpy( &v, p, sizeof(ulong) );
  return v;
}

/* Fuzzer byte cursor *************************************************/

struct fuzz_cur {
  uchar const * data;
  ulong         sz;
  ulong         off;
};

typedef struct fuzz_cur fuzz_cur_t;

static inline ulong
fuzz_cur_rem( fuzz_cur_t const * c ) {
  return c->off < c->sz ? (c->sz - c->off) : 0UL;
}

static inline uchar
fuzz_cur_u8( fuzz_cur_t * c ) {
  if( FD_LIKELY( c->off < c->sz ) ) return c->data[ c->off++ ];
  return 0U;
}

static inline ushort
fuzz_cur_u16( fuzz_cur_t * c ) {
  ushort v = (ushort)fuzz_cur_u8( c );
  v |= (ushort)( (ushort)fuzz_cur_u8( c ) << 8 );
  return v;
}

static inline uchar const *
fuzz_cur_slice( fuzz_cur_t * c,
                ulong        want,
                ulong *      out_got ) {
  ulong rem = fuzz_cur_rem( c );
  ulong got = want < rem ? want : rem;
  uchar const * p = c->data + c->off;
  c->off += got;
  *out_got = got;
  return p;
}

#endif /* HEADER_fd_src_waltz_slow_fuzz_slow_common_h */
