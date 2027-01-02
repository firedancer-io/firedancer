#include "fd_mldsa44.h"
#include "../hex/fd_hex.h"
#include "../sha256/fd_sha256.h"

/* Expected values generated with OpenSSL 3.5.5 */

static char const pk_hash_hex     [] = "9f107644c1084526af3bc8098680b05499a2325a644e388fb4f970e058d19d46";
static char const sk_hash_hex     [] = "04bf6b9f579166a627961dfc5c3bf9717df868db88863856356c4668c8b56b0b";
static char const sig_det_hash_hex[] = "676ae55fbfdd0613b38ca4f3ef110492d4cd446d4f45e3eec1a34f00c75de792";
static char const sig_rnd_hash_hex[] = "cf6aaf9df40fb110acc290550747c1236b6134fc6e35a9137d618ec1e0b5b46c";
static char const sig_int_hash_hex[] = "1dc31f1a69fc226a829c370e4f25ccbea362ec00ab71407859ecf7728f9183f8";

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

  uchar seed    [ FD_MLDSA44_SEED_SZ ];
  uchar rnd     [ FD_MLDSA44_RND_SZ  ];
  uchar zero_rnd[ FD_MLDSA44_RND_SZ  ] = { 0 };
  for( ulong i=0UL; i<sizeof(seed); i++ ) seed[ i ] = (uchar)i;
  for( ulong i=0UL; i<sizeof(rnd);  i++ ) rnd [ i ] = (uchar)( sizeof(seed)+i );

  uchar pk  [ FD_MLDSA44_PUBKEY_SZ  ];
  uchar sk  [ FD_MLDSA44_PRIVKEY_SZ ];
  uchar sig [ FD_MLDSA44_SIG_SZ     ];
  uchar sig2[ FD_MLDSA44_SIG_SZ     ];
  uchar hash[ 32 ];

  fd_mldsa44_keygen( pk, sk, seed );
  check_hex( fd_sha256_hash( pk, sizeof(pk), hash ), pk_hash_hex );
  check_hex( fd_sha256_hash( sk, sizeof(sk), hash ), sk_hash_hex );

  uchar const msg[] = "The quick brown fox jumps over the lazy dog";
  ulong const msg_sz = sizeof(msg)-1UL;
  uchar const ctx[] = "ALPENGLOW_PQF";
  ulong const ctx_sz = sizeof(ctx)-1UL;

  /* Deterministic pure ML-DSA-44 with context */
  FD_TEST( fd_mldsa44_sign( sig, msg, msg_sz, sk, ctx, ctx_sz, zero_rnd )==sig );
  check_hex( fd_sha256_hash( sig, sizeof(sig), hash ), sig_det_hash_hex );
  FD_TEST( fd_mldsa44_verify( msg, msg_sz, sig, pk, ctx, ctx_sz )==FD_MLDSA44_SUCCESS );

  /* Pure ML-DSA-44 matches internal API with 0x00 || ctx_sz || ctx */
  uchar dom_pre[ 2UL + sizeof(ctx) - 1UL ];
  dom_pre[ 0 ] = 0U;
  dom_pre[ 1 ] = (uchar)ctx_sz;
  fd_memcpy( dom_pre+2, ctx, ctx_sz );
  FD_TEST( fd_mldsa44_sign_internal( sig2, dom_pre, sizeof(dom_pre), msg, msg_sz, sk, zero_rnd )==sig2 );
  FD_TEST( fd_memeq( sig, sig2, sizeof(sig) ) );
  FD_TEST( fd_mldsa44_verify_internal( dom_pre, sizeof(dom_pre), msg, msg_sz, sig, pk )==FD_MLDSA44_SUCCESS );

  /* Hedged pure ML-DSA-44 with explicit rnd and empty context */
  FD_TEST( fd_mldsa44_sign( sig2, msg, msg_sz, sk, NULL, 0UL, rnd )==sig2 );
  check_hex( fd_sha256_hash( sig2, sizeof(sig2), hash ), sig_rnd_hash_hex );
  FD_TEST( fd_mldsa44_verify( msg, msg_sz, sig2, pk, NULL, 0UL )==FD_MLDSA44_SUCCESS );
  FD_TEST( fd_mldsa44_verify( msg, msg_sz, sig2, pk, ctx,  ctx_sz )==FD_MLDSA44_ERR_SIG );

  /* Internal API with arbitrary pre || msg split */
  uchar const pre[] = "prefix:";
  ulong const pre_sz = sizeof(pre)-1UL;
  FD_TEST( fd_mldsa44_sign_internal( sig2, pre, pre_sz, msg, msg_sz, sk, zero_rnd )==sig2 );
  check_hex( fd_sha256_hash( sig2, sizeof(sig2), hash ), sig_int_hash_hex );
  FD_TEST( fd_mldsa44_verify_internal( pre, pre_sz, msg, msg_sz, sig2, pk )==FD_MLDSA44_SUCCESS );
  uchar const combined[] = "prefix:The quick brown fox jumps over the lazy dog";
  FD_TEST( fd_mldsa44_verify_internal( NULL, 0UL, combined, sizeof(combined)-1UL, sig2, pk )==FD_MLDSA44_SUCCESS );
  FD_TEST( fd_mldsa44_verify_internal( combined, sizeof(combined)-1UL, NULL, 0UL, sig2, pk )==FD_MLDSA44_SUCCESS );
  FD_TEST( fd_mldsa44_verify_internal( pre, pre_sz-1UL, msg, msg_sz, sig2, pk )==FD_MLDSA44_ERR_SIG );

  /* Empty message and max-length context (255 bytes) */
  uchar max_ctx[ FD_MLDSA44_CTX_SZ_MAX+1UL ];
  for( ulong i=0UL; i<sizeof(max_ctx); i++ ) max_ctx[ i ] = (uchar)i;
  FD_TEST( fd_mldsa44_sign( sig2, NULL, 0UL, sk, max_ctx, FD_MLDSA44_CTX_SZ_MAX, zero_rnd )==sig2 );
  FD_TEST( fd_mldsa44_verify( NULL, 0UL, sig2, pk, max_ctx, FD_MLDSA44_CTX_SZ_MAX )==FD_MLDSA44_SUCCESS );
  FD_TEST( fd_mldsa44_verify( NULL, 0UL, sig2, pk, max_ctx, FD_MLDSA44_CTX_SZ_MAX+1UL )==FD_MLDSA44_ERR_SIG );

  /* Negative verification cases against sig */
  uchar bad_msg[ sizeof(msg) ];
  fd_memcpy( bad_msg, msg, msg_sz );
  bad_msg[ 0 ] ^= 1U;
  FD_TEST( fd_mldsa44_verify( bad_msg, msg_sz, sig, pk, ctx, ctx_sz )==FD_MLDSA44_ERR_SIG );

  uchar bad_ctx[ sizeof(ctx) ];
  fd_memcpy( bad_ctx, ctx, ctx_sz );
  bad_ctx[ 0 ] ^= 1U;
  FD_TEST( fd_mldsa44_verify( msg, msg_sz, sig, pk, bad_ctx, ctx_sz )==FD_MLDSA44_ERR_SIG );
  FD_TEST( fd_mldsa44_verify( msg, msg_sz, sig, pk, NULL,    0UL    )==FD_MLDSA44_ERR_SIG );

  uchar bad_pk[ FD_MLDSA44_PUBKEY_SZ ];
  fd_memcpy( bad_pk, pk, sizeof(pk) );
  bad_pk[ 0 ] ^= 1U;
  FD_TEST( fd_mldsa44_verify( msg, msg_sz, sig, bad_pk, ctx, ctx_sz )==FD_MLDSA44_ERR_SIG );
  bad_pk[ 0 ] ^= 1U;
  bad_pk[ sizeof(bad_pk)-1UL ] ^= 1U;
  FD_TEST( fd_mldsa44_verify( msg, msg_sz, sig, bad_pk, ctx, ctx_sz )==FD_MLDSA44_ERR_SIG );

  /* Tamper with c_tilde, z, and hint regions of sig */
  ulong const flip_offsets[] = { 0UL, 32UL, FD_MLDSA44_SIG_SZ-1UL };
  for( ulong i=0UL; i<sizeof(flip_offsets)/sizeof(flip_offsets[0]); i++ ) {
    sig[ flip_offsets[ i ] ] ^= 1U;
    FD_TEST( fd_mldsa44_verify( msg, msg_sz, sig, pk, ctx, ctx_sz )==FD_MLDSA44_ERR_SIG );
    sig[ flip_offsets[ i ] ] ^= 1U;
  }
  FD_TEST( fd_mldsa44_verify( msg, msg_sz, sig, pk, ctx, ctx_sz )==FD_MLDSA44_SUCCESS );

  fd_memset( sig2, 0, sizeof(sig2) );
  FD_TEST( fd_mldsa44_verify( msg, msg_sz, sig2, pk, ctx, ctx_sz )==FD_MLDSA44_ERR_SIG );

  ulong iter = 1000UL;
# define BENCH( name, stmt ) do {                                             \
    long dt = -fd_log_wallclock();                                            \
    for( ulong i=0UL; i<iter; i++ ) { stmt; FD_COMPILER_MFENCE(); }           \
    dt += fd_log_wallclock();                                                 \
    FD_LOG_NOTICE(( "%s: %.1f us", name, (double)dt/(double)iter/1e3 ));      \
  } while(0)
  BENCH( "keygen", fd_mldsa44_keygen( pk, sk, seed ) );
  BENCH( "sign",   FD_TEST( fd_mldsa44_sign( sig, msg, msg_sz, sk, ctx, ctx_sz, zero_rnd ) ) );
  BENCH( "verify", FD_TEST( fd_mldsa44_verify( msg, msg_sz, sig, pk, ctx, ctx_sz )==FD_MLDSA44_SUCCESS ) );
# undef BENCH

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
