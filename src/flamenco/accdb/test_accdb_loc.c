#include "fd_accdb_loc.h"
#include "../../util/fd_util.h"
#include <stdlib.h>
#include <pthread.h>

/* Reference keys: pubkey i is derived from i, its "record offset" is
   i+1 (offsets name keys, so a candidate is verified by its offset). */

static void
key_of( ulong i,
        uchar out[ 32 ] ) {
  for( ulong j=0UL; j<4UL; j++ ) FD_STORE( ulong, out+8UL*j, fd_ulong_hash( i*4UL+j+1UL ) );
}

/* noinline: gcc 11 mis-sizes pk (stringop-overread) once inlined */
static __attribute__((noinline)) fd_accdb_loc_key_t
lkey( fd_accdb_loc_t const * loc,
      ulong                  i ) {
  uchar pk[ 32 ]; key_of( i, pk );
  return fd_accdb_loc_key( loc, pk );
}

/* walked_cnt counts walked slots: the key's offset names it (offset
   i+1 is key i), so check whether the slot is in its b0 or b1. */

static fd_accdb_loc_key_t lkey( fd_accdb_loc_t const * loc, ulong i );

static int
slot_walked( fd_accdb_loc_t const * loc,
             ulong                  b,
             ulong                  w ) {
  fd_accdb_loc_key_t k = lkey( loc, fd_accdb_loc_slot_off( w )-1UL );
  return b!=k.bkt[0] && b!=k.bkt[1];
}

static ulong
walked_cnt( fd_accdb_loc_t const * loc ) {
  ulong cnt = 0UL;
  for( ulong b=0UL; b<loc->bkt_cnt; b++ )
    for( ulong l=0UL; l<FD_ACCDB_LOC_BKT_SLOTS; l++ ) {
      ulong w = loc->bkt[ b*FD_ACCDB_LOC_BKT_WORDS+1UL+l ];
      cnt += (ulong)( w!=FD_ACCDB_LOC_FREE && slot_walked( loc, b, w ) );
    }
  return cnt;
}

/* lookup_cost returns the buckets an absent/present lookup of key
   touches: b0, b1, plus the walk. */

static ulong
lookup_bkts( fd_accdb_loc_t const * loc,
             fd_accdb_loc_key_t     key ) {
  ulong n = 2UL, x = key.bkt[0];
  while( loc->bkt[ x*FD_ACCDB_LOC_BKT_WORDS ] ) { x = fd_accdb_loc_next( loc, x ); n += (ulong)( x!=key.bkt[1] ); }
  return n;
}

/* find returns key i's slot (NULL if absent) and adds the number of
   candidates seen to *cand. */

static ulong *
find( fd_accdb_loc_t const * loc,
      ulong                  i,
      ulong *                cand ) {
  fd_accdb_loc_iter_t it[1];
  ulong * found = NULL;
  for( ulong * s=fd_accdb_loc_iter_init( loc, lkey( loc, i ), it ); s; s=fd_accdb_loc_iter_next( loc, it ) ) {
    if( cand ) (*cand)++;
    if( fd_accdb_loc_slot_off( FD_VOLATILE_CONST( *s ) )==i+1UL ) { FD_TEST( !found ); found = s; }
  }
  return found;
}

static fd_accdb_loc_t *
loc_new( fd_accdb_loc_t * loc,
         ulong            key_max,
         ulong            seed ) {
  ulong bkt_cnt = fd_accdb_loc_bkt_cnt( key_max );
  ulong sz      = fd_accdb_loc_footprint( bkt_cnt );
  void * mem    = aligned_alloc( FD_ACCDB_LOC_ALIGN, fd_ulong_align_up( sz, FD_ACCDB_LOC_ALIGN ) );
  FD_TEST( mem );
  fd_memset( mem, 0, sz );
  fd_accdb_loc_init( loc, mem, bkt_cnt, seed );
  FD_LOG_NOTICE(( "key_max %lu: bkt_cnt %lu, %.2f B/key", key_max, bkt_cnt, (double)sz/(double)key_max ));
  return loc;
}

static void
test_basic( void ) {
  ulong n = 1UL<<20;
  fd_accdb_loc_t loc[1]; loc_new( loc, n, 1234UL );
  FD_TEST( fd_accdb_loc_enabled( loc ) );

  for( ulong i=0UL; i<n; i++ ) FD_TEST( fd_accdb_loc_insert( loc, lkey( loc, i ), i+1UL ) );
  ulong walked = walked_cnt( loc );

  ulong cand = 0UL;
  for( ulong i=0UL; i<n; i++ ) FD_TEST( find( loc, i, &cand ) );
  ulong fp = 0UL;
  for( ulong i=n; i<2UL*n; i++ ) FD_TEST( !find( loc, i, &fp ) );
  FD_LOG_NOTICE(( "fill: walked %lu, present %.4f candidates, absent %.2e", walked, (double)cand/(double)n, (double)fp/(double)n ));
  FD_TEST( fp<n/1000UL );

  /* claim / unclaim / free / move / delete */
  for( ulong i=0UL; i<n; i+=2UL ) {
    ulong * s = find( loc, i, NULL );
    ulong   w = *s;
    switch( i&6UL ) {
    case 0UL:  /* promote */
      FD_TEST( fd_accdb_loc_claim( s, w ) );
      FD_TEST( !fd_accdb_loc_claim( s, *s ) );
      FD_TEST( !fd_accdb_loc_move( s, *s, 7UL ) );
      FD_TEST( !find( loc, i, NULL ) || fd_accdb_loc_slot_busy( *s ) );
      fd_accdb_loc_free( loc, lkey( loc, i ), s );
      break;
    case 2UL:  /* aborted promote */
      FD_TEST( fd_accdb_loc_claim( s, w ) );
      fd_accdb_loc_unclaim( s, w );
      break;
    case 4UL:  /* compaction move and back */
      FD_TEST( fd_accdb_loc_move( s, w, 1UL<<40 ) );
      FD_TEST( !fd_accdb_loc_move( s, w, 2UL ) );
      FD_TEST( fd_accdb_loc_move( s, *s, i+1UL ) );
      break;
    case 6UL:
      FD_TEST( fd_accdb_loc_delete( loc, lkey( loc, i ), s, w ) );
      break;
    }
  }
  for( ulong i=0UL; i<n; i++ ) {
    int gone = !(i&1UL) && ( (i&6UL)==0UL || (i&6UL)==6UL );
    FD_TEST( (!find( loc, i, NULL ))==gone );
  }
  for( ulong i=0UL; i<n; i+=2UL ) {
    if( (i&6UL)!=0UL && (i&6UL)!=6UL ) continue;
    FD_TEST( fd_accdb_loc_insert( loc, lkey( loc, i ), i+1UL ) );
  }
  for( ulong i=0UL; i<n; i++ ) FD_TEST( find( loc, i, NULL ) );

  /* Remove everything: all counts return to zero */
  for( ulong i=0UL; i<n; i++ ) fd_accdb_loc_free( loc, lkey( loc, i ), find( loc, i, NULL ) );
  for( ulong b=0UL; b<loc->bkt_cnt; b++ ) for( ulong l=0UL; l<FD_ACCDB_LOC_BKT_WORDS; l++ ) FD_TEST( !loc->bkt[ b*FD_ACCDB_LOC_BKT_WORDS+l ] );

  free( loc->bkt );
}

/* Churn: fill to key_max at load_pct of the default bucket count
   (load_pct>85 overfills it), then replace random keys by fresh ones,
   rounds*n times.  Reports walked fraction, absent and present lookup
   buckets (mean / max) and false candidates, checks every live key is
   found, then frees everything and checks every count is back to 0. */

static void
test_churn( ulong load_pct,
            ulong rounds ) {
  ulong n = 1UL<<20;
  fd_accdb_loc_t loc[1]; loc_new( loc, n*85UL/load_pct, 99UL );
  n = fd_ulong_min( n, loc->bkt_cnt*FD_ACCDB_LOC_BKT_SLOTS*load_pct/100UL );

  ulong * key = malloc( n*sizeof(ulong) );
  for( ulong i=0UL; i<n; i++ ) { key[ i ] = i; FD_TEST( fd_accdb_loc_insert( loc, lkey( loc, i ), i+1UL ) ); }
  ulong walked_fill = walked_cnt( loc );
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 7U, 0UL ) );
  ulong next = n;
  ulong max_walked = 0UL;
  for( ulong r=0UL; r<rounds; r++ ) {
    for( ulong k=0UL; k<n; k++ ) {
      ulong i = fd_rng_ulong_roll( rng, n );
      fd_accdb_loc_free( loc, lkey( loc, key[ i ] ), find( loc, key[ i ], NULL ) );
      key[ i ] = next++;
      if( FD_UNLIKELY( !fd_accdb_loc_insert( loc, lkey( loc, key[ i ] ), key[ i ]+1UL ) ) ) FD_LOG_ERR(( "insert failed at round %lu", r ));
    }
    max_walked = fd_ulong_max( max_walked, walked_cnt( loc ) );
  }
  ulong fp = 0UL, ab = 0UL, ab_max = 0UL, pb = 0UL, pb_max = 0UL;
  for( ulong i=0UL; i<n; i++ ) {
    fd_accdb_loc_key_t k = lkey( loc, next+i );
    fd_accdb_loc_iter_t it[1];
    for( ulong * s=fd_accdb_loc_iter_init( loc, k, it ); s; s=fd_accdb_loc_iter_next( loc, it ) ) fp++;
    ulong c = lookup_bkts( loc, k ); ab += c; ab_max = fd_ulong_max( ab_max, c );
    /* present: b0 hit = 1 bucket (iterator stops early), b1 = 2, walked = walk */
    fd_accdb_loc_key_t pk = lkey( loc, key[ i ] );
    ulong * s = find( loc, key[ i ], NULL );
    FD_TEST( s );
    ulong sb = (ulong)( s-loc->bkt )/FD_ACCDB_LOC_BKT_WORDS;
    ulong pc = sb==pk.bkt[0] ? 1UL : sb==pk.bkt[1] ? 2UL : lookup_bkts( loc, pk );
    pb += pc; pb_max = fd_ulong_max( pb_max, pc );
  }
  FD_LOG_NOTICE(( "churn lf %lu%% %lux: walked fill %.3f%% max %.3f%%, absent bkts %.3f / %lu, present bkts %.3f / %lu, false candidates %.2e",
                  load_pct, rounds, 100.*(double)walked_fill/(double)n, 100.*(double)max_walked/(double)n,
                  (double)ab/(double)n, ab_max, (double)pb/(double)n, pb_max, (double)fp/(double)n ));
  if( load_pct<=85UL ) FD_TEST( (double)ab/(double)n<=2.3 );

  for( ulong i=0UL; i<n; i++ ) fd_accdb_loc_free( loc, lkey( loc, key[ i ] ), find( loc, key[ i ], NULL ) );
  for( ulong b=0UL; b<loc->bkt_cnt; b++ ) for( ulong l=0UL; l<FD_ACCDB_LOC_BKT_WORDS; l++ ) FD_TEST( !loc->bkt[ b*FD_ACCDB_LOC_BKT_WORDS+l ] );
  fd_rng_delete( fd_rng_leave( rng ) );
  free( key );
  free( loc->bkt );
}

/* Concurrency: a table overfilled so most inserts walk.  Writers each
   own a set of keys and repeatedly free and reinsert them; readers look
   up stable keys (never freed) that are walked, and must always find
   them.  At the end every count must equal what the live walked
   entries account for. */

#define CC_W 4UL
static fd_accdb_loc_t cc_loc[1];
static ulong          cc_n, cc_stable;
static ulong volatile cc_stop;
static ulong          cc_fail;

static void *
cc_writer( void * arg ) {
  ulong t = (ulong)arg;
  ulong iter = 0UL;
  while( !cc_stop ) {
    for( ulong i=cc_stable+t; i<cc_n; i+=CC_W ) {
      ulong key = i + (iter&1UL)*cc_n;        /* alternate between two key spaces */
      ulong nkey = i + ((iter+1UL)&1UL)*cc_n;
      fd_accdb_loc_free( cc_loc, lkey( cc_loc, key ), find( cc_loc, key, NULL ) );
      FD_TEST( fd_accdb_loc_insert( cc_loc, lkey( cc_loc, nkey ), nkey+1UL ) );
    }
    iter++;
  }
  return NULL;
}

static void *
cc_reader( void * arg ) {
  (void)arg;
  ulong k = 0UL;
  while( !cc_stop ) {
    ulong i = fd_ulong_hash( k++ ) % cc_stable;
    if( FD_UNLIKELY( !find( cc_loc, i, NULL ) ) ) FD_ATOMIC_FETCH_AND_ADD( &cc_fail, 1UL );
  }
  return NULL;
}

static void
test_concurrent( void ) {
  ulong key_max = 1UL<<16;
  loc_new( cc_loc, key_max, 4242UL );
  cc_n      = cc_loc->bkt_cnt*FD_ACCDB_LOC_BKT_SLOTS*97UL/100UL;   /* 97% full: many walks */
  cc_stable = cc_n/2UL;
  for( ulong i=0UL; i<cc_n; i++ ) FD_TEST( fd_accdb_loc_insert( cc_loc, lkey( cc_loc, i ), i+1UL ) );
  FD_LOG_NOTICE(( "concurrent: %lu keys, %lu walked", cc_n, walked_cnt( cc_loc ) ));
  pthread_t th[ CC_W+2UL ];
  for( ulong t=0UL; t<CC_W; t++ ) FD_TEST( !pthread_create( &th[ t ], NULL, cc_writer, (void *)t ) );
  for( ulong t=0UL; t<2UL; t++ ) FD_TEST( !pthread_create( &th[ CC_W+t ], NULL, cc_reader, NULL ) );
  struct timespec ts = { .tv_sec = 2, .tv_nsec = 0 }; nanosleep( &ts, NULL );
  cc_stop = 1UL;
  for( ulong t=0UL; t<CC_W+2UL; t++ ) FD_TEST( !pthread_join( th[ t ], NULL ) );
  FD_LOG_NOTICE(( "concurrent: reader misses %lu", cc_fail ));
  FD_TEST( !cc_fail );
  /* Recompute every count from the live walked entries */
  ulong * want = calloc( cc_loc->bkt_cnt, sizeof(ulong) );
  for( ulong b=0UL; b<cc_loc->bkt_cnt; b++ ) for( ulong l=0UL; l<FD_ACCDB_LOC_BKT_SLOTS; l++ ) {
    ulong w = cc_loc->bkt[ b*FD_ACCDB_LOC_BKT_WORDS+1UL+l ];
    if( w==FD_ACCDB_LOC_FREE || !slot_walked( cc_loc, b, w ) ) continue;
    fd_accdb_loc_key_t k = lkey( cc_loc, fd_accdb_loc_slot_off( w )-1UL );
    for( ulong x=k.bkt[0]; x!=b; x=fd_accdb_loc_next( cc_loc, x ) ) want[ x ]++;
  }
  for( ulong b=0UL; b<cc_loc->bkt_cnt; b++ ) FD_TEST( cc_loc->bkt[ b*FD_ACCDB_LOC_BKT_WORDS ]==want[ b ] );
  free( want );
  free( cc_loc->bkt );
}

/* Lookup throughput, present and absent, out of cache; then absent
   lookups with buckets prefetched D keys ahead (the snapshot load's
   duplicate check), and dup-check + insert with prefetch. */

static void
bench( void ) {
  ulong n = 1UL<<25;
  fd_accdb_loc_t loc[1]; loc_new( loc, 2UL*n, 5UL );
  for( ulong i=0UL; i<n; i++ ) FD_TEST( fd_accdb_loc_insert( loc, lkey( loc, i ), i+1UL ) );
  ulong q = 1UL<<22;
  for( int absent=0; absent<2; absent++ ) {
    long  t0  = fd_log_wallclock();
    ulong hit = 0UL;
    for( ulong k=0UL; k<q; k++ ) {
      ulong i = absent ? n+k : fd_ulong_hash( k ) % n;
      hit += (ulong)!!find( loc, i, NULL );
    }
    long dt = fd_log_wallclock()-t0;
    FD_LOG_NOTICE(( "bench %s: %.1f ns/lookup (hits %lu)", absent ? "absent" : "present", (double)dt/(double)q, hit ));
  }
  static fd_accdb_loc_key_t keys[ 1UL<<22 ];
  for( ulong k=0UL; k<q; k++ ) keys[ k ] = lkey( loc, 2UL*n+k );
  for( ulong d=0UL; d<=64UL; d=d?d*2UL:4UL ) {
    long t0 = fd_log_wallclock();
    ulong c = 0UL;
    for( ulong k=0UL; k<q; k++ ) {
      if( d && k+d<q ) fd_accdb_loc_prefetch( loc, keys[ k+d ] );
      fd_accdb_loc_iter_t it[1];
      for( ulong * s=fd_accdb_loc_iter_init( loc, keys[ k ], it ); s; s=fd_accdb_loc_iter_next( loc, it ) ) c++;
    }
    long dt = fd_log_wallclock()-t0;
    FD_LOG_NOTICE(( "bench absent, prefetch %2lu ahead: %.1f ns/lookup (%lu)", d, (double)dt/(double)q, c ));
  }
  free( loc->bkt );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  test_basic();
  test_churn( 85UL, 6UL );
  test_churn( 90UL, 6UL );
  test_concurrent();
  if( fd_env_strip_cmdline_int( &argc, &argv, "--bench", NULL, 0 ) ) bench();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
