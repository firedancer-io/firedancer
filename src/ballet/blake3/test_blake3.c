#include "../fd_ballet.h"
#include <stdlib.h>
#include <string.h>
#include "fd_blake3.h"
#include "fd_blake3_private.h"
#include "fd_blake3_test_vector.c"

static uchar rand_buf[ 1<<24 ] __attribute__((aligned(64)));
#define lthash_1024_16_hash (0x565ac69fdbeb1154UL)

static fd_rng_t rng[1];

static void
check_fixture( uchar const * expected,
               uchar const * msg,
               ulong         sz,
               fd_blake3_t * blake,
               fd_rng_t *    rng ) {

  uchar hash[ 32 ] __attribute__((aligned(32)));

  /* test single shot hashing */

  FD_TEST( fd_blake3_init( blake )==blake );
  FD_TEST( fd_blake3_append( blake, msg, sz )==blake );
  FD_TEST( fd_blake3_fini( blake, hash )==hash );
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
  FD_TEST( fd_blake3_init( blake )==blake );

  uchar const * nxt = msg;
  ulong         rem = sz;
  while( rem ) {
    ulong nxt_sz = fd_ulong_min( rem, fd_rng_ulong_roll( rng, sz+1UL ) );
    FD_TEST( fd_blake3_append( blake, nxt, nxt_sz )==blake );
    nxt += nxt_sz;
    rem -= nxt_sz;
    if( fd_rng_uint( rng ) & 1UL ) FD_TEST( fd_blake3_append( blake, NULL, 0UL )==blake );
  }

  FD_TEST( fd_blake3_fini( blake, hash )==hash );

  if( FD_UNLIKELY( memcmp( hash, expected, 32UL ) ) )
    FD_LOG_ERR(( "FAIL (sz %lu)"
                  "\n\tGot"
                  "\n\t\t" FD_LOG_HEX16_FMT "  " FD_LOG_HEX16_FMT
                  "\n\tExpected"
                  "\n\t\t" FD_LOG_HEX16_FMT "  " FD_LOG_HEX16_FMT, sz,
                  FD_LOG_HEX16_FMT_ARGS(     hash    ), FD_LOG_HEX16_FMT_ARGS(     hash+16 ),
                  FD_LOG_HEX16_FMT_ARGS( expected    ), FD_LOG_HEX16_FMT_ARGS( expected+16 ) ));

  /* test streamlined hashing */

  FD_TEST( fd_blake3_hash( msg, sz, hash )==hash );
  if( FD_UNLIKELY( memcmp( hash, expected, 32UL ) ) )
    FD_LOG_ERR(( "FAIL (sz %lu)"
                  "\n\tGot"
                  "\n\t\t" FD_LOG_HEX16_FMT "  " FD_LOG_HEX16_FMT
                  "\n\tExpected"
                  "\n\t\t" FD_LOG_HEX16_FMT "  " FD_LOG_HEX16_FMT, sz,
                  FD_LOG_HEX16_FMT_ARGS(     hash    ), FD_LOG_HEX16_FMT_ARGS(     hash+16 ),
                  FD_LOG_HEX16_FMT_ARGS( expected    ), FD_LOG_HEX16_FMT_ARGS( expected+16 ) ));
}

static void
test_small_fixtures( void ) {
  fd_blake3_t blake[1];
  for( fd_blake3_test_vector_t const * vec = fd_blake3_test_vector; vec->msg; vec++ ) {
    check_fixture( vec->hash, (uchar const *)vec->msg, vec->sz, blake, rng );
  }
}

/* Run through random preimage tests */

static const struct { ulong sz; uchar hash[32]; } test_fixtures[] = {
    {     64, {0x8e,0x78,0x6e,0x0a,0x39,0x5b,0xff,0x26,0x43,0x11,0x5e,0x32,0x12,0xc0,0xb3,0x01,0xa9,0xf8,0xd7,0x82,0x9c,0xe5,0x55,0x7b,0x12,0x53,0x63,0x48,0x11,0xb3,0x07,0x0a} },
    {    128, {0x16,0xbb,0x9d,0x92,0x1f,0xf7,0x75,0x0b,0xd6,0xe1,0xf3,0x60,0xa2,0x7b,0x2f,0x5f,0xe7,0x85,0x38,0xb3,0xbf,0xfe,0xcb,0x4d,0x21,0x25,0xd9,0x4f,0x8a,0xc7,0xfb,0x99} },
    {    256, {0x69,0x33,0x78,0x3f,0xc6,0x50,0x4e,0x8c,0x19,0x06,0x96,0x1f,0x96,0xda,0xa6,0xcb,0xe3,0x30,0xa9,0x08,0xe4,0x4f,0x22,0x50,0x73,0x62,0x4e,0x2a,0xc7,0xf0,0xf4,0xc2} },
    {    512, {0x58,0xea,0xbd,0x0c,0xa7,0xea,0x6c,0x70,0x41,0xb3,0x21,0x7b,0x53,0x27,0xbd,0x00,0xda,0xc6,0xb2,0x15,0x72,0x9a,0xbe,0x19,0x74,0x30,0x17,0x05,0xd4,0xe2,0xfa,0xfd} },
    {   1024, {0xe6,0x0f,0x0a,0xd7,0xc9,0xdb,0x47,0xa9,0x1b,0x7c,0xe4,0x49,0xeb,0x1d,0xc6,0x5f,0xee,0xf2,0xcf,0x43,0x12,0xd6,0xe1,0xb1,0xfa,0xd7,0x3e,0x79,0x03,0xce,0xb2,0xe3} },
    {   1536, {0xcb,0xe6,0x93,0x8f,0x0d,0x73,0x6c,0xd9,0xad,0x5e,0x9f,0x0b,0x37,0x06,0x6c,0xfe,0xaa,0xfa,0x83,0x83,0x8a,0x13,0x95,0x53,0x49,0x3a,0xd8,0xb5,0xe3,0xa6,0x9d,0x2c} },
    {   2048, {0x46,0x24,0x6b,0xc2,0xf5,0xc0,0x5d,0xe6,0xbc,0xd8,0xad,0x81,0xc1,0x74,0xbe,0xe8,0x6f,0xe6,0xde,0xce,0xf9,0x0f,0xca,0x81,0x08,0x1a,0x97,0xc1,0x80,0xf2,0x34,0x25} },
    {   2560, {0x1a,0x75,0x49,0x9f,0x44,0x64,0xe4,0xe9,0xa9,0x3c,0xa6,0x9b,0x0c,0xc1,0x48,0xed,0x77,0xc7,0x6e,0x06,0xc0,0xb0,0x50,0xcd,0x92,0xbc,0x5b,0x62,0x72,0xbb,0xce,0x63} },
    {   3072, {0x91,0xaf,0x45,0x38,0x21,0x83,0xc4,0x6d,0xa1,0x22,0x28,0x8c,0x32,0x2b,0x80,0xf9,0xb1,0x9f,0x94,0xbc,0x24,0x06,0xe8,0xcc,0x9d,0x13,0xc9,0x4f,0xbe,0x2b,0x5d,0xe2} },
    {   4096, {0xbc,0xdb,0x49,0xf0,0x74,0x15,0x9b,0x24,0x20,0xaa,0x52,0x0a,0x9c,0x94,0x83,0x67,0xa5,0xe7,0xa0,0x17,0xa8,0x77,0x87,0xf9,0x4f,0x74,0x99,0x9e,0x75,0x40,0x15,0xcf} },
    {   5120, {0x62,0x62,0x30,0xf7,0x3f,0x2f,0x66,0x76,0x0c,0x28,0x50,0x8c,0xf5,0x21,0x69,0x92,0x41,0xf1,0xa7,0xe8,0x48,0x03,0x68,0xe0,0xe5,0x34,0xcd,0x43,0x36,0x0b,0xeb,0x2e} },
    {   6144, {0x31,0xbf,0x52,0x72,0x5d,0xf1,0xd6,0xc5,0xb7,0x08,0x05,0x99,0x1b,0x81,0x06,0xe9,0x25,0x57,0x42,0xaa,0x29,0xd2,0x96,0x9f,0x8f,0xb9,0x74,0xf4,0xf1,0xef,0x89,0x29} },
    {   7168, {0x9b,0x5a,0x42,0x31,0xda,0x7a,0x8d,0xf0,0x2d,0xa4,0x88,0x7a,0xd6,0x67,0x4d,0xa1,0x01,0x49,0x1d,0x43,0xa4,0x34,0xfc,0x21,0xbb,0x0b,0x8c,0x1d,0xcd,0x9d,0x0a,0xa5} },
    {   8192, {0x93,0x01,0x1d,0x11,0x98,0xfb,0x6a,0xe5,0xfc,0x93,0xc0,0x7a,0xf6,0x74,0xc8,0x79,0x30,0x8d,0xd2,0x4d,0x74,0x45,0x68,0xde,0xc9,0xc0,0x7d,0x52,0x81,0x57,0xb4,0xc9} },
    {   8704, {0x7e,0x1f,0x44,0x9b,0xc1,0x5b,0x33,0x7a,0x4f,0x59,0x37,0xfd,0x4a,0xa0,0xa6,0xfb,0x86,0xe0,0x8a,0xa6,0x4d,0x6b,0xde,0x1e,0x59,0x4e,0xc0,0x65,0x33,0xcc,0x25,0x96} },
    {   9216, {0xa8,0x8d,0xc5,0xe8,0xbd,0x3f,0xd9,0xd7,0x1e,0x58,0xcd,0x06,0x71,0x7d,0x37,0xd8,0x84,0xaa,0x04,0xd0,0xcf,0x4f,0x84,0x86,0xe4,0xbc,0x13,0x12,0xd5,0xf1,0x31,0x83} },
    {   9728, {0x1f,0xd1,0xf8,0x74,0xec,0xa7,0x73,0x18,0x17,0x1d,0x41,0x3a,0xf1,0x5b,0x47,0xe1,0x72,0xe6,0x87,0xcd,0x39,0x38,0xdb,0x55,0xb2,0x25,0x21,0xaa,0x54,0xdc,0x7f,0x80} },
    {  10240, {0x4f,0x97,0x7f,0x5f,0xa1,0x07,0xa2,0xb9,0xf9,0x74,0x88,0xae,0xc2,0xdd,0x96,0x17,0x72,0xb0,0xad,0x1c,0x3b,0xe1,0xb0,0x0f,0x71,0x5a,0x70,0xec,0x9e,0xa2,0x74,0x32} },
    {  10752, {0xc9,0xea,0xd9,0x36,0x34,0x7d,0xb7,0xf4,0xd2,0xb4,0xfe,0xd0,0xf7,0x2d,0x0b,0x63,0xc9,0x57,0x26,0x17,0x6e,0xda,0x2e,0x0a,0xeb,0x1d,0xb4,0x77,0x30,0xb9,0x19,0x43} },
    {  11264, {0x2a,0xb7,0x37,0x0b,0x8f,0x48,0xf2,0xa7,0x12,0x7c,0x3f,0xc3,0xad,0xcb,0x0f,0x89,0x98,0x8b,0x35,0xe6,0x0c,0x36,0x33,0x9d,0xd0,0xb5,0x13,0x29,0x2f,0xcc,0x0c,0x4d} },
    {  11776, {0x1f,0xc8,0x45,0xff,0x4a,0xe1,0xb6,0x3f,0x07,0xaa,0xd8,0xf2,0x1c,0x4f,0x5f,0x43,0x4c,0xd2,0x1f,0x61,0xd5,0x32,0x32,0xac,0x0c,0xaf,0x60,0x0b,0x95,0xa4,0xef,0x6d} },
    {  12288, {0x28,0x78,0x16,0xb9,0x63,0x6d,0x20,0xb0,0x61,0xab,0xb4,0x95,0xf4,0xc4,0x6a,0x0d,0xe3,0x5f,0x51,0x82,0x9c,0x60,0xe7,0x92,0xad,0xdf,0xf1,0x9f,0x24,0x9d,0x9e,0x41} },
    {  12800, {0xb2,0x86,0xff,0x43,0xbe,0x3b,0xbb,0xf0,0x60,0x05,0x00,0xdd,0x17,0x9e,0x6b,0xc6,0x3f,0x7f,0x3a,0x1e,0x29,0x3e,0xda,0x5a,0xcc,0x5c,0x67,0x87,0xea,0x72,0xe4,0xec} },
    {  13312, {0x31,0xf8,0x25,0x9d,0x9b,0x5f,0xe5,0xf8,0xac,0xaf,0x6d,0x1a,0xf7,0x53,0x48,0x6d,0x08,0x8e,0xcb,0x2d,0x38,0xbb,0xb7,0x29,0xf8,0xde,0xad,0x09,0x3d,0xc8,0xe0,0x55} },
    {  13824, {0x2c,0xa0,0x2a,0x8f,0x4b,0x78,0xf8,0x3b,0xf0,0x65,0x11,0xe0,0x21,0x31,0xb4,0xd9,0x5c,0xbc,0x33,0x64,0x33,0x87,0xbc,0x55,0xf5,0x1d,0x34,0xb4,0x02,0x27,0x2d,0x25} },
    {  14336, {0x6b,0x2e,0xb8,0xf6,0xf1,0x73,0x8b,0xe2,0x05,0xb5,0x5a,0x91,0xb8,0x66,0xac,0x1a,0x0b,0xcd,0x66,0xa2,0x79,0x42,0xff,0x4c,0xaa,0x28,0x9d,0xb3,0x3d,0x6a,0x14,0x5e} },
    {  14848, {0x34,0x20,0x76,0x40,0x87,0xdf,0xc1,0xda,0x72,0xd3,0xf7,0xf3,0xaa,0x0d,0xb9,0x51,0x73,0xb9,0x06,0x50,0x1b,0xe2,0x03,0x52,0xfd,0xfb,0xca,0x50,0xf5,0x3e,0xbc,0x77} },
    {  15360, {0x8f,0x81,0x9f,0x30,0x42,0x44,0x8d,0xc8,0xcf,0xc0,0xc6,0x4a,0x36,0x31,0x61,0x41,0x44,0x76,0x89,0x3b,0x9c,0x50,0x31,0x85,0xa3,0x65,0x9d,0x38,0xbc,0xdf,0xc1,0x32} },
    {  15872, {0xc6,0xd2,0x5b,0x4e,0x48,0xf3,0x77,0xef,0x42,0x5d,0xb4,0x9f,0xb4,0xe7,0x49,0x7d,0x8e,0x11,0xd9,0xa9,0x0c,0x22,0xf3,0x10,0xe5,0x3c,0xe2,0x2d,0x40,0xc1,0x28,0xe8} },
    {  16384, {0x18,0xdf,0x04,0xb9,0xd9,0x39,0x65,0x64,0x5a,0xd3,0x1d,0x32,0x31,0x71,0xf0,0x04,0x3b,0x52,0x7f,0x59,0x64,0x02,0x42,0x40,0xee,0x18,0xda,0x24,0xe1,0x02,0xe8,0xa2} },
    {  16385, {0xac,0xe0,0x15,0xdd,0xfa,0x44,0x1a,0x5c,0x30,0x90,0x89,0x74,0xd0,0xaf,0xe3,0x19,0xf6,0x82,0xa3,0x6d,0x8b,0xdd,0x6e,0x3a,0x19,0xc8,0xd4,0x2a,0xb7,0x09,0xeb,0x03} },
    {  24575, {0x2b,0x7d,0xe4,0x8d,0x19,0x74,0x8a,0x5e,0xac,0x1b,0x10,0xd1,0xcb,0x06,0x07,0x1a,0xc7,0x02,0x51,0x75,0x61,0x8d,0x76,0xd7,0x41,0xee,0x57,0x33,0x20,0xe9,0xc4,0x8f} },
    {  32768, {0x14,0x93,0x4b,0x79,0x56,0xa6,0x43,0x6a,0x67,0x9d,0x01,0x37,0x43,0x10,0x9c,0x28,0xea,0x2f,0x10,0x88,0xc7,0xfc,0xb3,0x31,0x87,0x38,0x6b,0xe0,0x00,0xe0,0x83,0x3d} },
    {  32769, {0x7b,0xdb,0xe3,0xc9,0xe9,0xcd,0x48,0x7d,0x8f,0xc5,0x03,0x0b,0x9c,0x16,0x46,0x14,0x72,0xb3,0x3e,0xae,0x42,0xa0,0x33,0xf3,0x9c,0x79,0x3f,0xe5,0xa7,0x7c,0x3b,0x87} },
    { 131072, {0x8a,0x98,0xa1,0x96,0x6a,0x97,0x30,0xb3,0xc8,0xb8,0x2e,0x2a,0xd6,0x06,0xed,0x57,0xfa,0xc2,0x12,0x27,0x3a,0xf3,0xcb,0x76,0xe1,0xf1,0x3f,0x7a,0x1e,0x44,0xfd,0xc6} },
    { 131073, {0x8f,0xd1,0x92,0x3a,0x05,0x03,0x09,0xe2,0x8f,0x99,0x0c,0x33,0xf9,0xa2,0x7b,0xb3,0x86,0x50,0x29,0xa6,0xdc,0x39,0x26,0x96,0x58,0xda,0x03,0x65,0xa3,0x60,0xbf,0x4a} },
    { 262144, {0x94,0xda,0x5d,0x5f,0xb7,0x48,0xe7,0x2e,0x94,0x47,0xfc,0x52,0x90,0x8f,0x6e,0xf0,0x51,0x91,0xd9,0xf8,0xee,0x4b,0x48,0x6a,0x50,0x41,0x6f,0xa7,0xa4,0x57,0x5d,0x24} },
    { 262145, {0xba,0xf8,0x15,0x48,0xde,0xc6,0x2b,0x7c,0xea,0x70,0xd1,0x71,0x98,0x31,0xae,0x21,0x2a,0xf0,0x8d,0xf8,0xb8,0xfe,0x46,0xe8,0x9d,0xce,0x7d,0xdc,0xac,0xd5,0x5f,0x28} },
    { 524288, {0xd3,0xb4,0x34,0xce,0x23,0x3d,0x85,0xa5,0xeb,0x07,0xe7,0x33,0x1d,0x9f,0xc1,0xcf,0x51,0xa6,0x3f,0x36,0x1d,0xa2,0x23,0xfb,0x35,0xea,0x6b,0x2f,0x84,0xaf,0x95,0xce} },
    { 524289, {0x9f,0x05,0x67,0xce,0xbe,0xce,0x9c,0xdf,0x80,0xb1,0x45,0x7f,0xd8,0x3a,0x45,0xaf,0x0b,0xfc,0xa2,0x51,0x23,0xd6,0xf8,0x57,0x62,0xc2,0xad,0x67,0xeb,0xad,0x73,0x8c} },
    {0}
};

static void
test_rand_fixtures( void ) {
  fd_blake3_t blake[1];
  for( ulong j=0UL; test_fixtures[j].sz; j++ ) {
    check_fixture( test_fixtures[j].hash, rand_buf, test_fixtures[j].sz, blake, rng );
  }
}

static void
test_reduced( void ) {
  fd_blake3_t blake[1];

  uchar hash [ 32 ] __attribute__((aligned(32)));
  uchar hash2[ 32 ] __attribute__((aligned(32)));

  static uchar buf[ 1<<24 ] __attribute__((aligned(32)));
  for( ulong b=0UL; b<sizeof(buf); b+=8 ) FD_STORE( ulong, buf+b, fd_rng_ulong( rng ) );

  for( ulong sz=0UL; sz<=524289; sz+=61 ) {
    fd_blake3_hash( buf, sz, hash );

    fd_blake3_fini( fd_blake3_append( fd_blake3_init( blake ), buf, sz ), hash2 );
    FD_TEST( 0==memcmp( hash, hash2, 32UL ) );

    fd_blake3_init( blake );
    uchar const * nxt = buf;
    ulong         rem = sz;
    while( rem ) {
      ulong nxt_sz = fd_ulong_min( rem, fd_rng_ulong_roll( rng, sz+1UL ) );
      fd_blake3_append( blake, nxt, nxt_sz );
      nxt += nxt_sz;
      rem -= nxt_sz;
      if( fd_rng_uint( rng ) & 1UL ) fd_blake3_append( blake, NULL, 0UL );
    }
    fd_blake3_fini( blake, hash2 );
    FD_TEST( 0==memcmp( hash, hash2, 32UL ) );
  }
}

static void
test_reduced_xof2048( void ) {
  fd_rng_t rng_[1];
  fd_rng_t * rng = fd_rng_join( fd_rng_new( rng_, 1U, 0UL ) );

  ulong acc = 0UL;
  uchar input[ 65536 ];
  uchar hash [  2048 ] __attribute__((aligned(64)));
  uchar hash2[  2048 ] __attribute__((aligned(64)));
  for( ulong sz=0UL; sz<=sizeof(input); sz++ ) {
    fd_blake3_t blake[1];
    fd_blake3_init( blake );
    for( ulong j=0UL; j<sz; j++ ) input[ j ] = fd_rng_uchar( rng );
    fd_blake3_append( blake, input, sz );
    fd_blake3_fini_2048( blake, hash );
    if( (sz & 255UL) == 0UL ) {
      fd_blake3_hash_2048( input, sz, hash2 );
      FD_TEST( fd_memeq( hash, hash2, 2048UL ) );
    }
    acc ^= fd_hash( 0UL, hash, sizeof(hash) );
  }
  FD_TEST( acc==0x79836ea1df1a342aUL );

  fd_rng_delete( fd_rng_leave( rng ) );
}

static void
test_lthash( void ) {
  fd_blake3_t blake[1];

  uchar const * in = rand_buf;
  ushort lthash[ 1024 ] __attribute__((aligned(64))) = {0};
  for( ulong i=0UL; i<16UL; i++ ) {
    fd_blake3_init( blake );
    fd_blake3_append( blake, in, 1024UL );
    uchar ele2[32];
    fd_blake3_fini( blake, ele2 );

    fd_blake3_init( blake );
    fd_blake3_append( blake, in, 1024UL );
    in += 1024UL;
    ushort ele[ 1024 ] = {0};
    fd_blake3_fini_2048( blake, ele );
    FD_TEST( fd_memeq( ele, ele2, 32UL ) );
    for( ulong j=0UL; j<1024UL; j++ ) lthash[ j ] = (ushort)( lthash[ j ] + ele[ j ] );
  }
  FD_TEST( fd_hash( 0UL, lthash, sizeof(lthash) )==lthash_1024_16_hash );

  /* Verify same result via fd_blake3_pipe_t */
  ushort pipe_lthash[ 1024 ] __attribute__((aligned(64))) = {0};
  fd_blake3_pipe_t pipe[1];
  fd_blake3_pipe_init( pipe );
  for( ulong i=0UL; i<16UL; i++ ) {
    fd_blake3_pipe_push_xof2048( pipe, rand_buf + 1024UL*i, 1024UL, NULL, pipe_lthash, 0, 1 );
  }
  fd_blake3_pipe_flush( pipe );
  FD_TEST( fd_hash( 0UL, pipe_lthash, sizeof(pipe_lthash) )==lthash_1024_16_hash );

  /* Verify fused 8-way and 16-way XOF accumulator fast paths across
     all-add, all-sub, and mixed add/sub bitmasks (<=64B and 273B). */
  static ulong const batch_lens[ 2 ] = { 48UL, 273UL };
  static ulong const batch_cnts[ 2 ] = {  8UL,  16UL };
  static uint  const sub_masks [ 4 ] = { 0x0000U, 0xffffU, 0x5555U, 0xaaaaU };
  for( ulong li=0UL; li<2UL; li++ ) {
    ulong len = batch_lens[ li ];
    for( ulong ci=0UL; ci<2UL; ci++ ) {
      ulong cnt = batch_cnts[ ci ];
      for( ulong mi=0UL; mi<4UL; mi++ ) {
        uint mask = sub_masks[ mi ];
        ushort ref_acc[ 1024 ] __attribute__((aligned(64))) = {0};
        ushort got_acc[ 1024 ] __attribute__((aligned(64))) = {0};
        fd_blake3_pipe_init( pipe );
        for( ulong i=0UL; i<cnt; i++ ) {
          int sub = (int)((mask >> i) & 1U);
          ushort tmp[ 1024 ];
          fd_blake3_hash_2048( rand_buf + 512UL*i, len, tmp );
          for( ulong j=0UL; j<1024UL; j++ ) {
            ref_acc[ j ] = sub ? (ushort)(ref_acc[ j ] - tmp[ j ]) : (ushort)(ref_acc[ j ] + tmp[ j ]);
          }
          fd_blake3_pipe_push_xof2048( pipe, rand_buf + 512UL*i, len, NULL, got_acc, sub, 1 );
        }
        fd_blake3_pipe_flush( pipe );
        FD_TEST( fd_memeq( ref_acc, got_acc, sizeof(ref_acc) ) );
      }
    }
  }
}

static ulong
pipe_rand_sz( void ) {
  switch( fd_rng_uint_roll( rng, 6U ) ) {
  case 0U: return fd_rng_ulong_roll( rng, 65UL );                                           /* 0..64 */
  case 1U: return fd_rng_ulong_roll( rng, 1025UL );                                         /* single chunk */
  case 2U: return 1024UL*fd_rng_ulong_roll( rng, 20UL ) + fd_rng_ulong_roll( rng, 3UL );    /* chunk edges */
  case 3U: return 3835UL + fd_rng_ulong_roll( rng, 3UL );                                   /* vote account */
  case 4U: return fd_rng_ulong_roll( rng, 70000UL );                                        /* multi-subtree */
  default: return fd_rng_ulong_roll( rng, 8192UL );                                         /* 0..8 KiB */
  }
}

/* test_pipe_mixed exercises fd_blake3_pipe_t with mixed 32B hashes,
   2048B XOF outputs, fused add/sub accumulators, 3-segment scatter-
   gather inputs, borrowed & ephemeral lifetimes, and sizes spanning
   0 bytes through multi-subtree trees (>64 KiB). */

static void
test_pipe_mixed( void ) {
  enum { BATCH_MAX = 48 };
  static uchar  out32  [ BATCH_MAX ][ 32   ] __attribute__((aligned(64)));
  static uchar  out2048[ BATCH_MAX ][ 2048 ] __attribute__((aligned(64)));
  static uchar  ref32  [ BATCH_MAX ][ 32   ] __attribute__((aligned(64)));
  static uchar  ref2048[ BATCH_MAX ][ 2048 ] __attribute__((aligned(64)));
  static uchar  ephem  [ 80000 ];
  static uchar  seg_ref[ 80000 ];

  fd_blake3_pipe_t pipe[1];

  for( ulong iter=0UL; iter<2000UL; iter++ ) {
    ulong n = 1UL + fd_rng_ulong_roll( rng, BATCH_MAX );
    ushort acc_got[ 1024 ] __attribute__((aligned(64))) = {0};
    ushort acc_ref[ 1024 ] __attribute__((aligned(64))) = {0};
    uchar  kind[ BATCH_MAX ];

    fd_blake3_pipe_init( pipe );

    for( ulong i=0UL; i<n; i++ ) {
      ulong sz  = pipe_rand_sz();
      ulong off = fd_rng_ulong_roll( rng, (1UL<<20) );
      uchar const * src = rand_buf + off;
      int borrowed = (int)(fd_rng_uint( rng ) & 1U);
      uint mode = fd_rng_uint_roll( rng, 5U );
      kind[ i ] = (uchar)mode;

      if( !borrowed ) {
        fd_memcpy( ephem, src, sz );
        src = ephem;
      }

      if( mode == 0U ) {
        /* 32-byte digest */
        fd_blake3_hash( src, sz, ref32[ i ] );
        memset( out32[ i ], 0xa5, 32UL );
        fd_blake3_pipe_push_hash( pipe, src, sz, out32[ i ], borrowed );
      } else if( mode == 1U ) {
        /* 2048-byte XOF -> out only */
        fd_blake3_hash_2048( src, sz, ref2048[ i ] );
        memset( out2048[ i ], 0xa5, 2048UL );
        fd_blake3_pipe_push_xof2048( pipe, src, sz, out2048[ i ], NULL, 0, borrowed );
      } else if( mode == 2U ) {
        /* 2048-byte XOF -> fused add/sub into acc only */
        int sub = (int)(fd_rng_uint( rng ) & 1U);
        fd_blake3_hash_2048( src, sz, ref2048[ i ] );
        ushort const * rw = (ushort const *)ref2048[ i ];
        for( ulong j=0UL; j<1024UL; j++ ) acc_ref[ j ] = (ushort)( sub ? (acc_ref[ j ] - rw[ j ]) : (acc_ref[ j ] + rw[ j ]) );
        fd_blake3_pipe_push_xof2048( pipe, src, sz, NULL, acc_got, sub, borrowed );
      } else if( mode == 3U ) {
        /* 2048-byte XOF -> both out AND fused add/sub into acc */
        int sub = (int)(fd_rng_uint( rng ) & 1U);
        fd_blake3_hash_2048( src, sz, ref2048[ i ] );
        ushort const * rw = (ushort const *)ref2048[ i ];
        for( ulong j=0UL; j<1024UL; j++ ) acc_ref[ j ] = (ushort)( sub ? (acc_ref[ j ] - rw[ j ]) : (acc_ref[ j ] + rw[ j ]) );
        memset( out2048[ i ], 0xa5, 2048UL );
        fd_blake3_pipe_push_xof2048( pipe, src, sz, out2048[ i ], acc_got, sub, borrowed );
      } else {
        /* 3-segment scatter-gather (hdr || body || ftr) -> out + acc */
        ulong hdr_sz  = fd_rng_ulong_roll( rng, 65UL );
        ulong ftr_sz  = fd_rng_ulong_roll( rng, 129UL );
        ulong body_sz = sz;
        uchar hdr[ 64 ];
        uchar ftr[ 128 ];
        for( ulong j=0UL; j<hdr_sz; j++ ) hdr[ j ] = fd_rng_uchar( rng );
        for( ulong j=0UL; j<ftr_sz; j++ ) ftr[ j ] = fd_rng_uchar( rng );
        if( hdr_sz  ) fd_memcpy( seg_ref,                  hdr, hdr_sz  );
        if( body_sz ) fd_memcpy( seg_ref + hdr_sz,         src, body_sz );
        if( ftr_sz  ) fd_memcpy( seg_ref + hdr_sz + body_sz, ftr, ftr_sz );
        int sub = (int)(fd_rng_uint( rng ) & 1U);
        fd_blake3_hash_2048( seg_ref, hdr_sz + body_sz + ftr_sz, ref2048[ i ] );
        ushort const * rw = (ushort const *)ref2048[ i ];
        for( ulong j=0UL; j<1024UL; j++ ) acc_ref[ j ] = (ushort)( sub ? (acc_ref[ j ] - rw[ j ]) : (acc_ref[ j ] + rw[ j ]) );
        memset( out2048[ i ], 0xa5, 2048UL );
        fd_blake3_pipe_push_xof2048_3( pipe, hdr, hdr_sz, src, body_sz, ftr, ftr_sz,
                                       out2048[ i ], acc_got, sub, borrowed );
        /* Clobber hdr/ftr immediately to verify they were copied on push */
        memset( hdr, 0xcc, sizeof(hdr) );
        memset( ftr, 0xdd, sizeof(ftr) );
      }

      /* Clobber ephemeral buffer immediately after push returns! */
      if( !borrowed ) memset( ephem, 0xee, sz );
    }

    fd_blake3_pipe_flush( pipe );

    for( ulong i=0UL; i<n; i++ ) {
      if( kind[ i ] == 0U ) {
        if( FD_UNLIKELY( !fd_memeq( out32[ i ], ref32[ i ], 32UL ) ) ) {
          FD_LOG_ERR(( "pipe hash32 mismatch (iter %lu i %lu)", iter, i ));
        }
      } else if( kind[ i ] != 2U ) {
        if( FD_UNLIKELY( !fd_memeq( out2048[ i ], ref2048[ i ], 2048UL ) ) ) {
          FD_LOG_ERR(( "pipe xof2048 mismatch (iter %lu i %lu mode %u)", iter, i, kind[ i ] ));
        }
      }
    }
    if( FD_UNLIKELY( !fd_memeq( acc_got, acc_ref, sizeof(acc_got) ) ) ) {
      FD_LOG_ERR(( "pipe acc mismatch (iter %lu n %lu)", iter, n ));
    }
  }
}

/* test_pipe_edges exhaustively checks tree boundaries (1..66 chunks)
   both in isolation and pipelined together. */

static void
test_pipe_edges( void ) {
  static uchar out[ 2048 ] __attribute__((aligned(64)));
  static uchar ref[ 2048 ] __attribute__((aligned(64)));
  fd_blake3_pipe_t pipe[1];

  ulong const edges[] = {
    0, 1, 63, 64, 65, 127, 128, 129, 511, 512, 513,
    1023, 1024, 1025, 2047, 2048, 2049, 3072, 3073, 3835,
    4096, 4097, 7168, 8192, 8193, 15360, 16383, 16384, 16385,
    17408, 31744, 32768, 32769, 49152, 49153, 65536, 65537, 66560
  };
  ulong cnt = sizeof(edges)/sizeof(edges[0]);

  for( ulong i=0UL; i<cnt; i++ ) {
    ulong sz = edges[ i ];
    fd_blake3_hash_2048( rand_buf, sz, ref );

    fd_blake3_pipe_init( pipe );
    fd_blake3_pipe_push_xof2048( pipe, rand_buf, sz, out, NULL, 0, 1 );
    fd_blake3_pipe_flush( pipe );
    FD_TEST( fd_memeq( out, ref, 2048UL ) );

    fd_blake3_pipe_init( pipe );
    fd_blake3_pipe_push_xof2048( pipe, rand_buf, sz, out, NULL, 0, 0 );
    fd_blake3_pipe_flush( pipe );
    FD_TEST( fd_memeq( out, ref, 2048UL ) );

    uchar h_ref[32], h_got[32];
    fd_blake3_hash( rand_buf, sz, h_ref );
    FD_TEST( fd_memeq( h_ref, ref, 32UL ) );

    fd_blake3_pipe_init( pipe );
    fd_blake3_pipe_push_hash( pipe, rand_buf, sz, h_got, 1 );
    fd_blake3_pipe_flush( pipe );
    FD_TEST( fd_memeq( h_got, h_ref, 32UL ) );
  }
}

static void
test_blake3_hash_para_tail( void ) {
  ulong const para = (ulong)FD_BLAKE3_PARA_MAX;

  for( ulong chunks=1UL; chunks<=3UL*para; chunks++ ) {
    ulong sz = chunks<<FD_BLAKE3_CHUNK_LG_SZ;

    uchar * data = malloc( sz );
    FD_TEST( data );
    for( ulong i=0UL; i<sz; i++ ) data[i] = (uchar)( i*7UL+chunks );

    uchar one_shot[ 32 ];
    fd_blake3_hash( data, sz, one_shot );

    fd_blake3_t sha[1];
    uchar streamed[ 32 ];
    fd_blake3_fini( fd_blake3_append( fd_blake3_init( sha ), data, sz ), streamed );

    FD_TEST( !memcmp( one_shot, streamed, 32UL ) );
    free( data );
  }
}

/* Benchmarks *********************************************************/

static ulong const bench_sz[] =
  {     64,    128,    256,    512,
      1024,   1536,   2048,   2560,
      3072,   4096,   5120,   6144,
      7168,   8192,   8704,   9216,
      9728,  10240,  10752,  11264,
     11776,  12288,  12800,  13312,
     13824,  14336,  14848,  15360,
     15872,  16384,  32768, 131072,
    262144, 524288 };
static ulong const bench_cnt = sizeof(bench_sz)/sizeof(bench_sz[0]);

static void
bench_incremental( void ) {
  fd_blake3_t blake[1];

  FD_LOG_NOTICE(( "Benchmarking incremental (best case)" ));

  for( ulong j=0UL; j<bench_cnt; j++ ) {
    ulong sz          = bench_sz[j];
    ulong iter_target = (1UL<<28)/sz;

    uchar hash[ 32 ];
    ulong iter = iter_target / 100;
    long dt = fd_log_wallclock();
    for( ulong rem=iter; rem; rem-- ) fd_blake3_fini( fd_blake3_append( fd_blake3_init( blake ), rand_buf, sz ), hash );
    dt = fd_log_wallclock() - dt;

    iter = iter_target;
    dt = fd_log_wallclock();
    for( ulong rem=iter; rem; rem-- ) fd_blake3_fini( fd_blake3_append( fd_blake3_init( blake ), rand_buf, sz ), hash );
    dt = fd_log_wallclock() - dt;

    FD_LOG_NOTICE(( "  ~%6.3f Gbps per core; %f ns per byte (sz %6lu)",
                    (double)(((float)(8UL*sz*iter))/((float)dt)),
                    (double)dt/((double)sz*(double)iter),
                    sz ));
  }
}

static void
bench_incremental_xof_2048( void ) {
  fd_blake3_t blake[1];

  FD_LOG_NOTICE(( "Benchmarking incremental XOF(2048) (best case)" ));

  for( ulong j=0UL; j<bench_cnt; j++ ) {
    ulong sz          = bench_sz[j];
    ulong iter_target = (1UL<<28)/sz;

    uchar hash[ 2048 ] __attribute__((aligned(64)));
    ulong iter = iter_target / 100;
    long dt = fd_log_wallclock();
    for( ulong rem=iter; rem; rem-- ) fd_blake3_fini_2048( fd_blake3_append( fd_blake3_init( blake ), rand_buf, sz ), hash );
    dt = fd_log_wallclock() - dt;

    iter = iter_target;
    dt = fd_log_wallclock();
    for( ulong rem=iter; rem; rem-- ) fd_blake3_fini_2048( fd_blake3_append( fd_blake3_init( blake ), rand_buf, sz ), hash );
    dt = fd_log_wallclock() - dt;

    FD_LOG_NOTICE(( "  ~%6.3f Gbps per core input;  ~%6.3f Gbps per core total;  %f ns per byte (sz %6lu)",
                    (double)(((float)( 8UL*sz      *iter))/((float)dt)),
                    (double)(((float)((8UL*sz+2048)*iter))/((float)dt)),
                    (double)dt/((double)sz*(double)iter),
                    sz ));
  }
}

static void
bench_streamlined( void ) {
  FD_LOG_NOTICE(( "Benchmarking streamlined" ));
  for( ulong j=0UL; j<bench_cnt; j++ ) {
    ulong sz          = bench_sz[j];
    ulong iter_target = (1UL<<28)/sz;

    uchar hash[ 32 ];
    ulong iter = iter_target / 100;
    long dt = fd_log_wallclock();
    for( ulong rem=iter; rem; rem-- ) fd_blake3_hash( rand_buf, sz, hash );
    dt = fd_log_wallclock() - dt;

    iter = iter_target;
    dt = fd_log_wallclock();
    for( ulong rem=iter; rem; rem-- ) fd_blake3_hash( rand_buf, sz, hash );
    dt = fd_log_wallclock() - dt;

    double gbps = (double)(((float)(8UL*sz*iter))/((float)dt));
    FD_LOG_NOTICE(( "  ~%6.3f Gbps per core; %f ns per byte (sz %6lu)",
                    gbps, (double)dt/((double)sz*(double)iter), sz ));
  }
}

/* bench_alpenglow_rewards mirrors the footer reward pass's lthash work
   (336 vote accounts, 3835B images, pre+post per account streamed into
   fd_blake3_pipe_t with ephemeral prior and memo-backed post). */

#define BENCH_AG_VOTER_CNT (336UL)
#define BENCH_AG_DATA_SZ   (3762UL)
#define BENCH_AG_IMAGE_SZ  (8UL+BENCH_AG_DATA_SZ+1UL+32UL+32UL)

static void
bench_alpenglow_rewards( void ) {
  FD_LOG_NOTICE(( "Benchmarking alpenglow rewards (%lu vote accounts, %lu byte lthash inputs)",
                  BENCH_AG_VOTER_CNT, BENCH_AG_IMAGE_SZ ));

  static uchar            out[ BENCH_AG_VOTER_CNT ][ 2048 ] __attribute__((aligned(64)));
  static ushort           acc[ 1024 ] __attribute__((aligned(64)));
  static fd_blake3_pipe_t pipe[ 1 ];

  ulong iter = 1000UL;
  long  dt   = 0L;
  for( ulong pass=0UL; pass<2UL; pass++ ) {
    dt = -fd_log_wallclock();
    for( ulong rem=iter; rem; rem-- ) {
      fd_blake3_pipe_init( pipe );
      for( ulong i=0UL; i<BENCH_AG_VOTER_CNT; i++ ) {
        uchar const * pre  = rand_buf + (2UL*i+0UL)*BENCH_AG_IMAGE_SZ;
        uchar const * post = rand_buf + (2UL*i+1UL)*BENCH_AG_IMAGE_SZ;
        /* prior: ephemeral sub; post: borrowed into memo out + add */
        fd_blake3_pipe_push_xof2048_3( pipe, pre, 8UL, pre+8UL, BENCH_AG_DATA_SZ,
                                       pre+8UL+BENCH_AG_DATA_SZ, 65UL, NULL, acc, 1, 0 );
        fd_blake3_pipe_push_xof2048_3( pipe, post, 8UL, post+8UL, BENCH_AG_DATA_SZ,
                                       post+8UL+BENCH_AG_DATA_SZ, 65UL, out[ i ], acc, 0, 1 );
      }
      fd_blake3_pipe_flush( pipe );
    }
    dt += fd_log_wallclock();
  }

  double ns_block = (double)dt/(double)iter;
  FD_LOG_NOTICE(( "  %8.1f us per block; %7.1f ns per account image",
                  ns_block*1e-3, ns_block/(double)(2UL*BENCH_AG_VOTER_CNT) ));
}

static void
bench_pipe_xof2048( void ) {
  static uchar            out[ 16 ][ 2048 ] __attribute__((aligned(64)));
  static ushort           acc[ 1024 ] __attribute__((aligned(64)));
  static fd_blake3_pipe_t pipe[ 1 ];

  FD_LOG_NOTICE(( "Benchmarking pipelined XOF(2048): 1x vs x2 vs x4 vs x16 (acc)" ));

  static ulong const sz_tbl[] = { 128, 273, 1024, 1536, 2048, 3835, 4096, 6144, 8192, 16384 };
  for( ulong j=0UL; j<sizeof(sz_tbl)/sizeof(sz_tbl[0]); j++ ) {
    ulong sz   = sz_tbl[j];
    ulong iter = 100000UL;
    long dt1 = 0L, dt2 = 0L, dt4 = 0L, dt16 = 0L;
    for( ulong pass=0UL; pass<2UL; pass++ ) {
      dt1 = -fd_log_wallclock();
      for( ulong rem=iter; rem; rem-- ) {
        fd_blake3_hash_2048( rand_buf,    sz, out[0] );
        fd_blake3_hash_2048( rand_buf+sz, sz, out[1] );
      }
      dt1 += fd_log_wallclock();

      dt2 = -fd_log_wallclock();
      for( ulong rem=iter; rem; rem-- ) {
        fd_blake3_pipe_init( pipe );
        fd_blake3_pipe_push_xof2048( pipe, rand_buf,    sz, out[0], NULL, 0, 1 );
        fd_blake3_pipe_push_xof2048( pipe, rand_buf+sz, sz, out[1], NULL, 0, 1 );
        fd_blake3_pipe_flush( pipe );
      }
      dt2 += fd_log_wallclock();

      dt4 = -fd_log_wallclock();
      for( ulong rem=iter/2UL; rem; rem-- ) {
        fd_blake3_pipe_init( pipe );
        for( ulong i=0UL; i<4UL; i++ ) fd_blake3_pipe_push_xof2048( pipe, rand_buf+i*sz, sz, out[i], NULL, 0, 1 );
        fd_blake3_pipe_flush( pipe );
      }
      dt4 += fd_log_wallclock();

      dt16 = -fd_log_wallclock();
      for( ulong rem=iter/8UL; rem; rem-- ) {
        fd_blake3_pipe_init( pipe );
        for( ulong i=0UL; i<16UL; i++ ) fd_blake3_pipe_push_xof2048( pipe, rand_buf+i*sz, sz, NULL, acc, 0, 1 );
        fd_blake3_pipe_flush( pipe );
      }
      dt16 += fd_log_wallclock();
    }
    FD_LOG_NOTICE(( "  sz %6lu: 2x seq %7.1f ns/pair, x2 %7.1f (%.2fx), x4 %7.1f (%.2fx), x16 %7.1f (%.2fx)",
                    sz,
                    (double)dt1/(double)iter,
                    (double)dt2/(double)iter,  (double)dt1/(double)dt2,
                    (double)dt4/(double)iter,  (double)dt1/(double)dt4,
                    (double)dt16/(double)iter, (double)dt1/(double)dt16 ));
  }
}

/* bench_execrp_mixed mirrors a realistic mainnet execrp LTHASH batch of
   32 mixed-size accounts (system 73B, SPL token 238B, stake 273B, vote
   3835B, and occasional larger accounts 8-16 KiB). */

static void
bench_execrp_mixed( void ) {
  static ulong const acct_sz[ 32 ] = {
     73,  238,  238,  273,   73,  238, 3835,  238,
    238,   73,  273,  238, 1536,  238,   73,  238,
    273,  238,   73, 3835,  238,  238,  512,   73,
    238,  273, 8192,  238,   73,  238,  238,  273,
  };
  static ushort           acc[ 1024 ] __attribute__((aligned(64)));
  static uchar            tmp[ 2048 ] __attribute__((aligned(64)));
  static fd_blake3_pipe_t pipe[ 1 ];

  ulong iter = 20000UL;
  long dt_seq = 0L, dt_pipe = 0L;
  for( ulong pass=0UL; pass<2UL; pass++ ) {
    dt_seq = -fd_log_wallclock();
    for( ulong rem=iter; rem; rem-- ) {
      ulong off = 0UL;
      for( ulong i=0UL; i<32UL; i++ ) {
        fd_blake3_hash_2048( rand_buf + off, acct_sz[ i ], tmp );
        ushort const * tw = (ushort const *)tmp;
        for( ulong j=0UL; j<1024UL; j++ ) acc[ j ] = (ushort)(acc[ j ] + tw[ j ]);
        off += acct_sz[ i ];
      }
    }
    dt_seq += fd_log_wallclock();

    dt_pipe = -fd_log_wallclock();
    for( ulong rem=iter; rem; rem-- ) {
      fd_blake3_pipe_init( pipe );
      ulong off = 0UL;
      for( ulong i=0UL; i<32UL; i++ ) {
        fd_blake3_pipe_push_xof2048( pipe, rand_buf + off, acct_sz[ i ], NULL, acc, 0, 1 );
        off += acct_sz[ i ];
      }
      fd_blake3_pipe_flush( pipe );
    }
    dt_pipe += fd_log_wallclock();
  }

  FD_LOG_NOTICE(( "Benchmarking execrp mixed 32-account batch:" ));
  FD_LOG_NOTICE(( "  serial: %7.1f us/batch (%6.1f ns/acct)  pipe: %7.1f us/batch (%6.1f ns/acct)  speedup: %.2fx",
                  (double)dt_seq /(double)iter*1e-3, (double)dt_seq /(double)(iter*32UL),
                  (double)dt_pipe/(double)iter*1e-3, (double)dt_pipe/(double)(iter*32UL),
                  (double)dt_seq /(double)dt_pipe ));
}

struct test_fn {
  char const * name;
  void (* fn)( void );
};

static struct test_fn const tests[] = {
  { "lthash",             test_lthash },
  { "small_fixtures",     test_small_fixtures },
  { "rand_fixtures",      test_rand_fixtures },
  { "reduced",            test_reduced },
  { "reduced xof2048",    test_reduced_xof2048 },
  { "hash_para_tail",     test_blake3_hash_para_tail },
  { "pipe edges",         test_pipe_edges },
  { "pipe mixed",         test_pipe_mixed },

  { "bench incremental",          bench_incremental },
  { "bench streamlined",          bench_streamlined },
  { "bench incremental xof 2048", bench_incremental_xof_2048 },
  { "bench pipe xof2048",         bench_pipe_xof2048 },
  { "bench alpenglow rewards",    bench_alpenglow_rewards },
  { "bench execrp mixed",         bench_execrp_mixed },

  {0}
};

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  do {
    fd_rng_t _rng2[1]; fd_rng_t * rng2 = fd_rng_join( fd_rng_new( _rng2, 0x6a09e667, 0UL ) );
    for( ulong b=0UL; b<sizeof(rand_buf); b++ ) rand_buf[b] = fd_rng_uchar( rng2 );
    fd_rng_delete( fd_rng_leave( rng2 ) );
  } while(0);

  int bench = fd_env_strip_cmdline_contains( &argc, &argv, "--bench" );

  fd_rng_join( fd_rng_new( rng, 0U, 0UL ) );
  for( struct test_fn const * t=tests; t->name; t++ ) {
    if( !bench && !strncmp( t->name, "bench", 5UL ) ) continue;
    t->fn();
    FD_LOG_NOTICE(( "OK: %s", t->name ));
  }
  fd_rng_delete( fd_rng_leave( rng ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
