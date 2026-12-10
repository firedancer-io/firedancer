#include "fd_util.h"
#include "fd_hash32.h"

#include <stdio.h>

#define KEY_CNT (256UL)
#define ITER    (131072UL)
static volatile ulong sink;

#define OLD_HASH(k) fd_hash32_legacy( (k), 42UL )
#define NEW_HASH(k) fd_hash32( (k), seed32 )

static double
throughput( uchar const (* keys)[32], fd_hash32_seed_t const * seed32, int legacy ) {
  ulong a[8] = {0};
  long start = fd_log_wallclock();
#define RUN(HASH) do {                                             \
    for( ulong i=0UL; i<ITER; i++ ) {                              \
      FD_COMPILER_FORGET( keys );                                 \
      for( ulong j=0UL; j<8UL; j++ )                              \
        a[j] += HASH( keys[(8UL*i+j)&(KEY_CNT-1UL)] );              \
    }                                                             \
  } while(0)
  if( legacy ) { RUN( OLD_HASH ); }
  else        { RUN( NEW_HASH ); }
#undef RUN
  long elapsed = fd_log_wallclock()-start;
  for( ulong j=0UL; j<8UL; j++ ) sink += a[j];
  return (double)elapsed/(double)(8UL*ITER);
}

static double
latency( uchar const (* keys)[32], fd_hash32_seed_t const * seed32, int legacy ) {
  ulong hash = 0UL;
  long start = fd_log_wallclock();
  if( legacy ) {
    for( ulong i=0UL; i<8UL*ITER; i++ ) hash = OLD_HASH( keys[hash&(KEY_CNT-1UL)] );
  } else {
    for( ulong i=0UL; i<8UL*ITER; i++ ) hash = NEW_HASH( keys[hash&(KEY_CNT-1UL)] );
  }
  long elapsed = fd_log_wallclock()-start;
  sink += hash;
  return (double)elapsed/(double)(8UL*ITER);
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
  uchar keys[KEY_CNT][32];
  fd_rng_t rng[1];
  fd_rng_new( rng, 0U, 0UL );
  for( ulong i=0UL; i<KEY_CNT; i++ )
    for( ulong j=0UL; j<4UL; j++ ) FD_STORE( ulong, keys[i]+8UL*j, fd_rng_ulong( rng ) );
  fd_hash32_seed_t seed32[1];
  fd_hash32_seed_init( seed32, 42UL );

  /* Cache-hot independent hashes and a dependent-address chain.  Setup
     is excluded; alternate implementations, using seven-sample medians. */
  double t[2][7];
  double l[2][7];
  for( ulong sample=0UL; sample<7UL; sample++ ) {
    for( ulong j=0UL; j<2UL; j++ ) {
      int legacy = (int)((sample+j)&1UL);
      t[legacy][sample] = throughput( (uchar const (*)[32])keys, seed32, legacy );
      l[legacy][sample] = latency( (uchar const (*)[32])keys, seed32, legacy );
    }
  }
  double old_t = median( t[1] );
  double new_t = median( t[0] );
  double old_l = median( l[1] );
  double new_l = median( l[0] );
  printf( "metric,legacy_ns,new_ns,speedup\n" );
  printf( "throughput,%.3f,%.3f,%.3f\n", old_t, new_t, old_t/new_t );
  printf( "dependent_latency,%.3f,%.3f,%.3f\n", old_l, new_l, old_l/new_l );
  fd_halt();
  return 0;
}
