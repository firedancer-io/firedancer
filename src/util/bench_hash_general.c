#include "fd_util.h"
#include "fd_hash.h"
#include <stdio.h>

static uchar data[66048];
static volatile ulong sink;

static double
measure( fd_hash_seed_t const * seed, ulong sz, int legacy ) {
  ulong iterations = fd_ulong_min( 1048576UL, 33554432UL/fd_ulong_max( sz, 1UL ) );
  uchar const * p = data;
  ulong sum = 0UL;
  long start = fd_log_wallclock();
  if( legacy ) {
    for( ulong i=0UL; i<iterations; i++ ) {
      FD_COMPILER_FORGET( p );
      sum += fd_hash_legacy( 42UL, p+64UL*(i&7UL), sz );
    }
  } else {
    for( ulong i=0UL; i<iterations; i++ ) {
      FD_COMPILER_FORGET( p );
      sum += fd_hash( seed, p+64UL*(i&7UL), sz );
    }
  }
  long elapsed = fd_log_wallclock()-start;
  sink += sum;
  return (double)elapsed/(double)iterations;
}

static double
measure_dependent( fd_hash_seed_t const * seed, ulong sz, int legacy ) {
  ulong iterations = fd_ulong_min( 1048576UL, 33554432UL/fd_ulong_max( sz, 1UL ) );
  uchar const * p = data;
  ulong hash = 0UL;
  long start = fd_log_wallclock();
  if( legacy ) {
    for( ulong i=0UL; i<iterations; i++ ) {
      FD_COMPILER_FORGET( p );
      hash = fd_hash_legacy( 42UL, p+64UL*(hash&7UL), sz );
    }
  } else {
    for( ulong i=0UL; i<iterations; i++ ) {
      FD_COMPILER_FORGET( p );
      hash = fd_hash( seed, p+64UL*(hash&7UL), sz );
    }
  }
  long elapsed = fd_log_wallclock()-start;
  sink += hash;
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
  for( ulong i=0UL; i<sizeof(data); i++ ) data[i] = (uchar)fd_ulong_hash( i );
  fd_hash_seed_t seed[1];
  fd_hash_seed_init( seed, 42UL );
  ulong sizes[] = { 0UL, 1UL, 3UL, 4UL, 8UL, 16UL, 17UL, 32UL,
                   33UL, 40UL, 64UL, 65UL, 128UL, 129UL, 1024UL, 8192UL, 65536UL };
  (void)measure( seed, 32UL, 1 );
  (void)measure( seed, 32UL, 0 );
  /* Cache-hot throughput, actual public functions, setup excluded.
     Alternate implementations and report seven-sample medians.  The
     address chain measures dependency latency.  Size zero reports N/A
     because neither implementation reads the input address. */
  printf( "size,legacy_ns,new_ns,speedup,legacy_dep_ns,new_dep_ns\n" );
  for( ulong n=0UL; n<sizeof(sizes)/sizeof(ulong); n++ ) {
    double sample[2][7];
    double dependent[2][7];
    for( ulong i=0UL; i<7UL; i++ )
      for( ulong j=0UL; j<2UL; j++ ) {
        int legacy = (int)((i+j)&1UL);
        sample[legacy][i] = measure( seed, sizes[n], legacy );
        if( sizes[n] ) dependent[legacy][i] = measure_dependent( seed, sizes[n], legacy );
      }
    double old = median( sample[1] );
    double now = median( sample[0] );
    if( sizes[n] )
      printf( "%lu,%.3f,%.3f,%.3f,%.3f,%.3f\n", sizes[n], old, now, old/now,
              median( dependent[1] ), median( dependent[0] ) );
    else
      printf( "0,%.3f,%.3f,%.3f,N/A,N/A\n", old, now, old/now );
  }
  fd_halt();
  return 0;
}
