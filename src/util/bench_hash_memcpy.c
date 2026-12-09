#include "fd_util.h"
#include "fd_hash.h"
#include <stdio.h>

static uchar input[66048];
static uchar output[66048];
static volatile ulong sink;

typedef ulong (*copy_hash_fn_t)( fd_hash_seed_t const *, void *, void const *, ulong );

/* Keep the old copy-then-hash implementation as an out-of-line baseline. */
static __attribute__((noinline)) ulong
copy_then_hash( fd_hash_seed_t const * seed,
                void *       FD_RESTRICT dst,
                void const * FD_RESTRICT src,
                ulong                    sz ) {
  if( sz ) memcpy( dst, src, sz );
  return fd_hash( seed, src, sz );
}

static __attribute__((noinline)) ulong
legacy_copy_hash( fd_hash_seed_t const * seed,
                  void *       FD_RESTRICT dst,
                  void const * FD_RESTRICT src,
                  ulong                    sz ) {
  (void)seed;
  return fd_hash_memcpy_legacy( 42UL, dst, src, sz );
}

static double
measure( copy_hash_fn_t fn, fd_hash_seed_t const * seed, ulong sz ) {
  ulong iterations = fd_ulong_min( 1048576UL, 33554432UL/fd_ulong_max( sz, 1UL ) );
  uchar const * src = input;
  uchar *       dst = output;
  ulong sum = 0UL;
  long start = fd_log_wallclock();
  for( ulong i=0UL; i<iterations; i++ ) {
    FD_COMPILER_FORGET( src );
    FD_COMPILER_FORGET( dst );
    ulong off = 64UL*(i&7UL);
    sum += fn( seed, dst+off, src+off, sz );
  }
  long elapsed = fd_log_wallclock()-start;
  sink += sum;
  return (double)elapsed/(double)iterations;
}

static double
median( double sample[7] ) {
  for( ulong i=1UL; i<7UL; i++ )
    for( ulong j=i; j && sample[j]<sample[j-1UL]; j-- ) {
      double x = sample[j]; sample[j] = sample[j-1UL]; sample[j-1UL] = x;
    }
  return sample[3];
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  for( ulong i=0UL; i<sizeof(input); i++ ) input[i] = (uchar)fd_ulong_hash( i );
  memset( output, 0, sizeof(output) );
  fd_hash_seed_t seed[1];
  fd_hash_seed_init( seed, 42UL );
  copy_hash_fn_t fn[] = { legacy_copy_hash, copy_then_hash, fd_hash_memcpy };
  ulong sizes[] = { 0UL, 1UL, 3UL, 4UL, 8UL, 16UL, 17UL, 32UL, 40UL,
                   64UL, 65UL, 128UL, 129UL, 1024UL, 8192UL, 65536UL };
  for( ulong mode=0UL; mode<3UL; mode++ ) (void)measure( fn[mode], seed, 32UL );

  /* Cache-hot copy+hash throughput, including a common indirect call.
     Setup is excluded.  Rotate the three variants, seven-sample medians.
     The r39 adapter adds a tail jump; compare two-pass versus fused to
     isolate the AES copy-loop change. */
  printf( "size,r39_ns,two_pass_ns,fused_ns,two_pass_over_fused\n" );
  for( ulong n=0UL; n<sizeof(sizes)/sizeof(ulong); n++ ) {
    double samples[3][7];
    for( ulong i=0UL; i<7UL; i++ )
      for( ulong j=0UL; j<3UL; j++ ) {
        ulong mode = (i+j)%3UL;
        samples[mode][i] = measure( fn[mode], seed, sizes[n] );
      }
    double old   = median( samples[0] );
    double split = median( samples[1] );
    double fused = median( samples[2] );
    FD_TEST( !memcmp( input, output, sizes[n] ) );
    printf( "%lu,%.3f,%.3f,%.3f,%.3f\n", sizes[n], old, split, fused, split/fused );
  }
  fd_halt();
  return 0;
}
