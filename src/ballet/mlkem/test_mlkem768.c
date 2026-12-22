#include "fd_mlkem768.h"
#include "../hex/fd_hex.h"
#include "../sha256/fd_sha256.h"

/* Expected values generated with OpenSSL 3.5.5 */

static char const pk_hash_hex  [] = "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9";
static char const ct_hash_hex  [] = "dbf4e9aa48b078ad46ec1c9c47bda8c2d2fec9d0e7a21bd48d2238a2abedb856";
static char const ss_hex       [] = "9cddd089ffe70e3996e76f7c8d06746df34d07e8657bc0fcf2bb0e1c3084aea1";
static char const ss_reject_hex[] = "dcfc80c6db46ff7028e3a4398651c063ae7a42c107a6dc8cb07141861698ab92";

static void
check_hex( uchar const  actual[ 32 ],
           char const * expected_hex ) {
  uchar expected[ 32 ];
  FD_TEST( fd_hex_decode( expected, expected_hex, 32UL )==32UL );
  FD_TEST( fd_memeq( actual, expected, 32UL ) );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  uchar seed   [ FD_MLKEM768_SEED_SZ    ];
  uchar entropy[ FD_MLKEM768_ENTROPY_SZ ];
  for( ulong i=0UL; i<sizeof(seed);    i++ ) seed   [ i ] = (uchar)i;
  for( ulong i=0UL; i<sizeof(entropy); i++ ) entropy[ i ] = (uchar)( sizeof(seed)+i );

  uchar pk[ FD_MLKEM768_PUBKEY_SZ     ];
  uchar sk[ FD_MLKEM768_PRIVKEY_SZ    ];
  uchar ct[ FD_MLKEM768_CIPHERTEXT_SZ ];
  uchar ss[ FD_MLKEM768_SECRET_SZ     ];
  uchar hash[ 32 ];

  fd_mlkem768_keygen( pk, sk, seed );
  check_hex( fd_sha256_hash( pk, sizeof(pk), hash ), pk_hash_hex );

  FD_TEST( fd_mlkem768_encaps( ct, ss, pk, entropy )==ss );
  check_hex( fd_sha256_hash( ct, sizeof(ct), hash ), ct_hash_hex );
  check_hex( ss, ss_hex );

  fd_memset( ss, 0, sizeof(ss) );
  fd_mlkem768_decaps( ss, ct, sk );
  check_hex( ss, ss_hex );

  ct[ 0 ] ^= 1;
  fd_mlkem768_decaps( ss, ct, sk );
  check_hex( ss, ss_reject_hex );
  ct[ 0 ] ^= 1;

  /* Coefficient >= q */
  uchar bad_pk[ FD_MLKEM768_PUBKEY_SZ ];
  fd_memcpy( bad_pk, pk, sizeof(pk) );
  bad_pk[ 0 ] = 0xff; bad_pk[ 1 ] |= 0x0f;
  FD_TEST( !fd_mlkem768_encaps( ct, ss, bad_pk, entropy ) );

  ulong iter = 10000UL;
# define BENCH( name, stmt ) do {                                             \
    long dt = -fd_log_wallclock();                                            \
    for( ulong i=0UL; i<iter; i++ ) { stmt; FD_COMPILER_MFENCE(); }           \
    dt += fd_log_wallclock();                                                 \
    FD_LOG_NOTICE(( "%s: %.1f us", name, (double)dt/(double)iter/1e3 ));      \
  } while(0)
  BENCH( "keygen", fd_mlkem768_keygen( pk, sk, seed ) );
  BENCH( "encaps", FD_TEST( fd_mlkem768_encaps( ct, ss, pk, entropy ) ) );
  BENCH( "decaps", fd_mlkem768_decaps( ss, ct, sk ) );
# undef BENCH

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
