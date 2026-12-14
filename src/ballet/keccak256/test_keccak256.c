#include "fd_keccak256.h"
#include "fd_keccak256_test_vector.c"

FD_STATIC_ASSERT( FD_KECCAK256_ALIGN    ==128UL, unit_test );
FD_STATIC_ASSERT( FD_KECCAK256_FOOTPRINT==256UL, unit_test );

FD_STATIC_ASSERT( FD_KECCAK256_ALIGN    ==alignof(fd_keccak256_t), unit_test );
FD_STATIC_ASSERT( FD_KECCAK256_FOOTPRINT==sizeof (fd_keccak256_t), unit_test );

FD_STATIC_ASSERT( FD_KECCAK256_HASH_SZ==32UL, unit_test );

/* Keccak-p[1600,12] and Keccak-p[1600,24] of the all-zero state and of
   the state holding bytes 00 01 .. c7. */

/* p1600_ref applies the last round_cnt rounds of Keccak-f[1600] to
   state, following https://keccak.team/keccak_specs_summary.html.
   round_cnt is in [0,24]. */

static void
p1600_ref( ulong * state,
           ulong   round_cnt ) {
  static ulong const rc[24] = {
    0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808AUL, 0x8000000080008000UL,
    0x000000000000808BUL, 0x0000000080000001UL, 0x8000000080008081UL, 0x8000000000008009UL,
    0x000000000000008AUL, 0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000AUL,
    0x000000008000808BUL, 0x800000000000008BUL, 0x8000000000008089UL, 0x8000000000008003UL,
    0x8000000000008002UL, 0x8000000000000080UL, 0x000000000000800AUL, 0x800000008000000AUL,
    0x8000000080008081UL, 0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL
  };
  static uchar const rho[24] = {  1,  3,  6, 10, 15, 21, 28, 36, 45, 55,  2, 14, 27, 41, 56,  8, 25, 43, 62, 18, 39, 61, 20, 44 };
  static uchar const pi [24] = { 10,  7, 11, 17, 18,  3,  5, 16,  8, 21, 24,  4, 15, 23, 19, 13, 12,  2, 20, 14, 22,  9,  6,  1 };

  for( ulong round=24UL-round_cnt; round<24UL; round++ ) {
    ulong b[5];
    for( ulong i=0UL; i<5UL; i++ ) b[i] = state[i] ^ state[i+5UL] ^ state[i+10UL] ^ state[i+15UL] ^ state[i+20UL];
    for( ulong i=0UL; i<5UL; i++ ) {
      ulong t = b[(i+4UL)%5UL] ^ fd_ulong_rotate_left( b[(i+1UL)%5UL], 1 );
      for( ulong j=0UL; j<25UL; j+=5UL ) state[i+j] ^= t;
    }

    ulong t = state[1];
    for( ulong i=0UL; i<24UL; i++ ) {
      ulong u = state[ pi[i] ];
      state[ pi[i] ] = fd_ulong_rotate_left( t, (int)rho[i] );
      t = u;
    }

    for( ulong i=0UL; i<25UL; i+=5UL ) {
      for( ulong j=0UL; j<5UL; j++ ) b[j] = state[i+j];
      for( ulong j=0UL; j<5UL; j++ ) state[i+j] ^= (~b[(j+1UL)%5UL]) & b[(j+2UL)%5UL];
    }

    state[0] ^= rc[round];
  }
}

static ulong const p1600_zero_12[25] = {
  0x8e5e5438b9a78617UL, 0xd9cd6a50f259d01eUL, 0x87b8e7c652a91f35UL, 0x1093e067cde4e0c5UL,
  0xb033ab90f2d95a45UL, 0xe0a72f72a8dd1a45UL, 0xc53780aa14672f9cUL, 0x3edd47f50051071dUL,
  0xb3a31d310c178accUL, 0x79b586a59257aaa0UL, 0xbc4a7c3db3b1f99bUL, 0x68874063e68a6793UL,
  0x5c6c03332e0e2566UL, 0x9caa1202b9f030daUL, 0x5f3b9a782bcf7a9fUL, 0xe536c1e061ae7923UL,
  0x6de9b618b73c87ecUL, 0x2abed1f170918ac2UL, 0x6aabbd53daed24b7UL, 0xbfc1416a2c2ee15aUL,
  0xc6cfe036b90952afUL, 0x45503617dc7060d7UL, 0x625611b2c29f7ae4UL, 0xd43671db2c30647aUL,
  0xcffd0d76222ca01cUL
};

static ulong const p1600_zero_24[25] = {
  0xf1258f7940e1dde7UL, 0x84d5ccf933c0478aUL, 0xd598261ea65aa9eeUL, 0xbd1547306f80494dUL,
  0x8b284e056253d057UL, 0xff97a42d7f8e6fd4UL, 0x90fee5a0a44647c4UL, 0x8c5bda0cd6192e76UL,
  0xad30a6f71b19059cUL, 0x30935ab7d08ffc64UL, 0xeb5aa93f2317d635UL, 0xa9a6e6260d712103UL,
  0x81a57c16dbcf555fUL, 0x43b831cd0347c826UL, 0x01f22f1a11a5569fUL, 0x05e5635a21d9ae61UL,
  0x64befef28cc970f2UL, 0x613670957bc46611UL, 0xb87c5a554fd00ecbUL, 0x8c3ee88a1ccf32c8UL,
  0x940c7922ae3a2614UL, 0x1841f924a2c509e4UL, 0x16f53526e70465c2UL, 0x75f644e97f30a13bUL,
  0xeaf1ff7b5ceca249UL
};

static ulong const p1600_ptn_12[25] = {
  0x9f9081dc43edeaf4UL, 0x6e9859967ddc965eUL, 0x61fed0092014c85aUL, 0x1bee0f6dd5dfb472UL,
  0x2ea37cc9442f4394UL, 0x54d6f87182fe877dUL, 0x596c8aa0ded64b0bUL, 0x2b52d420abc5ecf8UL,
  0xa668ae64043541d8UL, 0x577af6e4dcf2cf76UL, 0xddcbdb57ccd025baUL, 0xd6e351d75858297cUL,
  0x5d7bb1b361a75167UL, 0x1c9cf0f979878ebfUL, 0x114d3fa3b38876c1UL, 0x9c405210d2010002UL,
  0xa7a9de9991488106UL, 0x74d11abee6b8f8d3UL, 0xacd595db84d99014UL, 0xa514db3e29d000c9UL,
  0x2b8ec11d6ccd05c8UL, 0x6694ecc291d77e45UL, 0x8d3f77c18024441eUL, 0x2102e74d7494f974UL,
  0x8f1744709b129428UL
};

static ulong const p1600_ptn_24[25] = {
  0x122891f5dad57cfaUL, 0xb8f8e5a7dc762921UL, 0x8fac0f8c0275b75eUL, 0x47ee039674314535UL,
  0x17d4a86dcb8c962cUL, 0x0e7fa72ab5443cb0UL, 0xecafb6d16b31283eUL, 0xcc03923408bc5109UL,
  0xf862da941de5023bUL, 0x95b69d6ef2c49c08UL, 0x5523acb79ece1706UL, 0x24006e24fc78de1aUL,
  0x290b3e06b019dab2UL, 0xe3b8412eeb2fd1b4UL, 0x31adaa412cc7b654UL, 0x21e5baa94b44b7e4UL,
  0x79dc818e955c039dUL, 0xe41cc4bd51315d43UL, 0x7c3ea0fce4fd40c2UL, 0x0ddf350d367861eaUL,
  0x92ca0ba3f32cf32aUL, 0xa3896702c577ccddUL, 0x6fc7c2e5dabca9deUL, 0x0fa18456f60f4159UL,
  0x070881d4e30fae16UL
};

/* turboshake128_32 computes the first 32 bytes of TurboSHAKE128( msg,
   domain ) (RFC 9861) with fd_keccak256_p1600. */

static void
turboshake128_32( uchar const * msg,
                  ulong         sz,
                  uchar         domain,
                  uchar         out[ 32 ] ) {
  ulong   state[ 25 ] = {0};
  uchar * bytes = (uchar *)state;
  ulong   idx   = 0UL;
  for( ulong i=0UL; i<sz; i++ ) {
    bytes[ idx++ ] ^= msg[ i ];
    if( idx==168UL ) { fd_keccak256_p1600( state, 12UL ); idx = 0UL; }
  }
  bytes[ idx   ] ^= domain;
  bytes[ 167UL ] ^= (uchar)0x80;
  fd_keccak256_p1600( state, 12UL );
  memcpy( out, bytes, 32UL );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0U, 0UL ) );

  fd_keccak256_t sha[1];

  uchar hash[ 32 ] __attribute__((aligned(32)));

  for( fd_keccak256_test_vector_t const * vec = fd_keccak256_test_vector; vec->msg; vec++ ) {
    char const *  msg      = vec->msg;
    ulong         sz       = vec->sz;
    uchar const * expected = vec->hash;

    /* test single shot hashing */

    FD_TEST( fd_keccak256_init( sha )==sha );
    FD_TEST( fd_keccak256_append( sha, msg, sz )==sha );
    FD_TEST( fd_keccak256_fini( sha, hash )==hash );
    if( FD_UNLIKELY( memcmp( hash, expected, 32UL ) ) )
      FD_LOG_ERR(( "FAIL (sz %lu)"
                   "\n\tGot"
                   "\n\t\t" FD_LOG_HEX16_FMT "  " FD_LOG_HEX16_FMT
                   "\n\tExpected"
                   "\n\t\t" FD_LOG_HEX16_FMT "  " FD_LOG_HEX16_FMT, sz,
                   FD_LOG_HEX16_FMT_ARGS(     hash    ), FD_LOG_HEX16_FMT_ARGS(     hash+16 ),
                   FD_LOG_HEX16_FMT_ARGS( expected    ), FD_LOG_HEX16_FMT_ARGS( expected+16 ) ));

    /* test incremental hashing */

    memset( hash, 0, 32UL );
    FD_TEST( fd_keccak256_init( sha )==sha );

    char const * nxt = msg;
    ulong        rem = sz;
    while( rem ) {
      ulong nxt_sz = fd_ulong_min( rem, fd_rng_ulong_roll( rng, sz+1UL ) );
      FD_TEST( fd_keccak256_append( sha, nxt, nxt_sz )==sha );
      nxt += nxt_sz;
      rem -= nxt_sz;
      if( fd_rng_uint( rng ) & 1UL ) FD_TEST( fd_keccak256_append( sha, NULL, 0UL )==sha ); /* test zero append too */
    }

    FD_TEST( fd_keccak256_fini( sha, hash )==hash );

    if( FD_UNLIKELY( memcmp( hash, expected, 32UL ) ) )
      FD_LOG_ERR(( "FAIL (sz %lu)"
                   "\n\tGot"
                   "\n\t\t" FD_LOG_HEX16_FMT "  " FD_LOG_HEX16_FMT
                   "\n\tExpected"
                   "\n\t\t" FD_LOG_HEX16_FMT "  " FD_LOG_HEX16_FMT, sz,
                   FD_LOG_HEX16_FMT_ARGS(     hash    ), FD_LOG_HEX16_FMT_ARGS(     hash+16 ),
                   FD_LOG_HEX16_FMT_ARGS( expected    ), FD_LOG_HEX16_FMT_ARGS( expected+16 ) ));

  }

  /* test the permutation */

  do {
    ulong state[ 25 ];
    ulong ptn  [ 25 ];
    for( ulong i=0UL; i<200UL; i++ ) ((uchar *)ptn)[ i ] = (uchar)i;

    memset( state, 0, sizeof(state) ); fd_keccak256_p1600( state, 12UL ); FD_TEST( !memcmp( state, p1600_zero_12, sizeof(state) ) );
    memset( state, 0, sizeof(state) ); fd_keccak256_p1600( state, 24UL ); FD_TEST( !memcmp( state, p1600_zero_24, sizeof(state) ) );
    memcpy( state, ptn, sizeof(state) ); fd_keccak256_p1600( state, 12UL ); FD_TEST( !memcmp( state, p1600_ptn_12, sizeof(state) ) );
    memcpy( state, ptn, sizeof(state) ); fd_keccak256_p1600( state, 24UL ); FD_TEST( !memcmp( state, p1600_ptn_24, sizeof(state) ) );

    /* p1600_ref agrees with fd_keccak256_p1600 for every round count */

    for( ulong round_cnt=0UL; round_cnt<=24UL; round_cnt++ ) {
      ulong ref[ 25 ];
      for( ulong i=0UL; i<25UL; i++ ) state[ i ] = ref[ i ] = fd_rng_ulong( rng );
      fd_keccak256_p1600   ( state, round_cnt );
      p1600_ref            ( ref,   round_cnt );
      FD_TEST( !memcmp( state, ref, sizeof(state) ) );
    }

    /* 0 rounds is the identity */

    memcpy( state, ptn, sizeof(state) ); fd_keccak256_p1600( state, 0UL ); FD_TEST( !memcmp( state, ptn, sizeof(state) ) );

    /* keccak256 is a sponge over the 24 round permutation */

    for( fd_keccak256_test_vector_t const * vec = fd_keccak256_test_vector; vec->msg; vec++ ) {
      memset( state, 0, sizeof(state) );
      uchar * bytes = (uchar *)state;
      ulong   idx   = 0UL;
      for( ulong i=0UL; i<vec->sz; i++ ) {
        bytes[ idx++ ] ^= (uchar)vec->msg[ i ];
        if( idx==136UL ) { fd_keccak256_p1600( state, 24UL ); idx = 0UL; }
      }
      bytes[ idx   ] ^= (uchar)0x01;
      bytes[ 135UL ] ^= (uchar)0x80;
      fd_keccak256_p1600( state, 24UL );
      FD_TEST( !memcmp( bytes, vec->hash, 32UL ) );
    }

    /* TurboSHAKE128 test vectors from RFC 9861 section 5 */

    static uchar const ts_empty[ 32 ] = {
      0x1e,0x41,0x5f,0x1c,0x59,0x83,0xaf,0xf2,0x16,0x92,0x17,0x27,0x7d,0x17,0xbb,0x53,
      0x8c,0xd9,0x45,0xa3,0x97,0xdd,0xec,0x54,0x1f,0x1c,0xe4,0x1a,0xf2,0xc1,0xb7,0x4c };
    static uchar const ts_ptn17[ 32 ] = {
      0x9c,0x97,0xd0,0x36,0xa3,0xba,0xc8,0x19,0xdb,0x70,0xed,0xe0,0xca,0x55,0x4e,0xc6,
      0xe4,0xc2,0xa1,0xa4,0xff,0xbf,0xd9,0xec,0x26,0x9c,0xa6,0xa1,0x11,0x16,0x12,0x33 };
    static uchar const ts_ptn289[ 32 ] = {
      0x96,0xc7,0x7c,0x27,0x9e,0x01,0x26,0xf7,0xfc,0x07,0xc9,0xb0,0x7f,0x5c,0xda,0xe1,
      0xe0,0xbe,0x60,0xbd,0xbe,0x10,0x62,0x00,0x40,0xe7,0x5d,0x72,0x23,0xa6,0x24,0xd2 };
    static uchar const ts_ff3_d01[ 32 ] = {
      0xbf,0x32,0x3f,0x94,0x04,0x94,0xe8,0x8e,0xe1,0xc5,0x40,0xfe,0x66,0x0b,0xe8,0xa0,
      0xc9,0x3f,0x43,0xd1,0x5e,0xc0,0x06,0x99,0x84,0x62,0xfa,0x99,0x4e,0xed,0x5d,0xab };

    uchar msg[ 289 ]; for( ulong i=0UL; i<289UL; i++ ) msg[ i ] = (uchar)( i%251UL );
    uchar out[ 32 ];
    turboshake128_32( msg,   0UL, 0x1f, out ); FD_TEST( !memcmp( out, ts_empty,   32UL ) );
    turboshake128_32( msg,  17UL, 0x1f, out ); FD_TEST( !memcmp( out, ts_ptn17,   32UL ) );
    turboshake128_32( msg, 289UL, 0x1f, out ); FD_TEST( !memcmp( out, ts_ptn289,  32UL ) );
    memset( msg, 0xff, 3UL );
    turboshake128_32( msg,   3UL, 0x01, out ); FD_TEST( !memcmp( out, ts_ff3_d01, 32UL ) );
  } while(0);

  /* do a quick benchmark of keccak-256 on small and large UDP payload
     packets from UDP/IP4/VLAN/Ethernet */

  static ulong const bench_sz[2] = { 14UL, 1472UL };

  uchar buf[ 1472 ] __attribute__((aligned(128)));
  for( ulong b=0UL; b<1472UL; b++ ) buf[b] = fd_rng_uchar( rng );

  FD_LOG_NOTICE(( "Benchmarking incremental (best case)" ));
  for( ulong idx=0U; idx<2UL; idx++ ) {
    ulong sz = bench_sz[ idx ];

    /* warmup */
    for( ulong rem=10UL; rem; rem-- ) fd_keccak256_fini( fd_keccak256_append( fd_keccak256_init( sha ), buf, sz ), hash );

    /* for real */
    ulong iter = 100000UL;
    long  dt   = -fd_log_wallclock();
    for( ulong rem=iter; rem; rem-- ) fd_keccak256_fini( fd_keccak256_append( fd_keccak256_init( sha ), buf, sz ), hash );
    dt += fd_log_wallclock();
    float gbps = ((float)(8UL*(70UL+sz)*iter)) / ((float)dt);
    FD_LOG_NOTICE(( "~%.3f Gbps Ethernet equiv throughput / core (sz %4lu)", (double)gbps, sz ));
  }

  FD_LOG_NOTICE(( "Benchmarking streamlined" ));
  for( ulong idx=0U; idx<2UL; idx++ ) {
    ulong sz = bench_sz[ idx ];

    /* warmup */
    for( ulong rem=10UL; rem; rem-- ) fd_keccak256_hash( buf, sz, hash );

    /* for real */
    ulong iter = 100000UL;
    long  dt   = -fd_log_wallclock();
    for( ulong rem=iter; rem; rem-- ) fd_keccak256_hash( buf, sz, hash );
    dt += fd_log_wallclock();
    float gbps = ((float)(8UL*(70UL+sz)*iter)) / ((float)dt);
    FD_LOG_NOTICE(( "~%.3f Gbps Ethernet equiv throughput / core (sz %4lu)", (double)gbps, sz ));
  }

  FD_LOG_NOTICE(( "Benchmarking permutation" ));
  for( ulong round_cnt=12UL; round_cnt<=24UL; round_cnt+=12UL ) {
    ulong state[ 25 ]; for( ulong i=0UL; i<25UL; i++ ) state[ i ] = fd_rng_ulong( rng );

    /* warmup */
    for( ulong rem=1000UL; rem; rem-- ) fd_keccak256_p1600( state, round_cnt );

    /* for real */
    ulong iter = 1000000UL;
    long  dt   = -fd_log_wallclock();
    for( ulong rem=iter; rem; rem-- ) fd_keccak256_p1600( state, round_cnt );
    dt += fd_log_wallclock();
    FD_LOG_NOTICE(( "~%.1f ns / permutation (%lu rounds)", (double)dt/(double)iter, round_cnt ));
  }

  fd_rng_delete( fd_rng_leave( rng ) );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}

