#include "fd_txn_v2.h"
#include "../blake3/fd_blake3.h"
#include "../hex/fd_hex.h"

static uchar out_buf[ FD_TXN_MAX_SZ ] __attribute__((aligned(alignof(fd_txn_t))));
static uchar payload[ 2UL*FD_TXN_MTU ];
static uchar public_key[ FD_MLDSA44_PUBKEY_SZ ];

static void
unhex( uchar * out, char const * hex, ulong sz ) {
  FD_TEST( fd_hex_decode( out, hex, sz )==sz );
}

/* Reference vector from the solana-sdk ml-dsa-keypair crate
   (seed_to_address_vectors): bumps 255 and 254 are on curve, 253 is
   the canonical bump. */
static void
test_signer_addr_sdk_vector( void ) {
  uchar hash[ 32 ]; unhex( hash, "7b23206e4dcccb0e31ebf5983ea3690ef755e204341c8e726e7f8ec177869ca7", 32UL );
  uchar want[ 32 ]; unhex( want, "8b5300a23aec96a0df6a53d89db6eafad19d072fea3fac64fc8a87281a1f4fc7", 32UL );
  uchar addr[ 32 ];
  FD_TEST( !fd_txn_v2_signer_addr_from_hash( FD_TXN_SIG_SCHEME_MLDSA44, 255, hash, addr ) );
  FD_TEST( !fd_txn_v2_signer_addr_from_hash( FD_TXN_SIG_SCHEME_MLDSA44, 254, hash, addr ) );
  FD_TEST(  fd_txn_v2_signer_addr_from_hash( FD_TXN_SIG_SCHEME_MLDSA44, 253, hash, addr ) );
  FD_TEST( fd_memeq( addr, want, 32UL ) );

  /* A non-canonical bump derives a different valid address */
  unhex( want, "4f1897673070fa6b54ae440b0c314a7c6b22c19c1c5bb24774846496cd2b0f7a", 32UL );
  FD_TEST(  fd_txn_v2_signer_addr_from_hash( FD_TXN_SIG_SCHEME_MLDSA44, 252, hash, addr ) );
  FD_TEST( fd_memeq( addr, want, 32UL ) );

  /* The address commits to the scheme */
  FD_TEST( fd_txn_v2_signer_addr_from_hash( 2, 253, hash, addr )>=0 );
  unhex( want, "8b5300a23aec96a0df6a53d89db6eafad19d072fea3fac64fc8a87281a1f4fc7", 32UL );
  FD_TEST( !fd_memeq( addr, want, 32UL ) );
}

/* public_key[i] = 7*i+3 mod 256; expected values computed
   independently. */
static void
test_signer_addr( void ) {
  for( ulong i=0UL; i<FD_MLDSA44_PUBKEY_SZ; i++ ) public_key[ i ] = (uchar)(i*7UL+3UL);
  uchar addr[ 32 ];
  uchar want[ 32 ];
  FD_TEST( !fd_txn_v2_signer_addr( FD_TXN_SIG_SCHEME_MLDSA44, 255, public_key, FD_MLDSA44_PUBKEY_SZ, addr ) );
  unhex( want, "2e52a63dbca11f5e4c432282ef2bb7ef1e322cf320ef067d4c68db1e75088e99", 32UL );
  FD_TEST( fd_memeq( addr, want, 32UL ) );
  FD_TEST(  fd_txn_v2_signer_addr( FD_TXN_SIG_SCHEME_MLDSA44, 254, public_key, FD_MLDSA44_PUBKEY_SZ, addr ) );
  unhex( want, "dcde8431462a9f3df5bd9f54979ee09d94af601c9838189fb103c806fcadea6e", 32UL );
  FD_TEST( fd_memeq( addr, want, 32UL ) );
  FD_TEST( !fd_txn_v2_signer_addr( FD_TXN_SIG_SCHEME_MLDSA44, 249, public_key, FD_MLDSA44_PUBKEY_SZ, addr ) );
  FD_TEST(  fd_txn_v2_signer_addr( FD_TXN_SIG_SCHEME_MLDSA44, 247, public_key, FD_MLDSA44_PUBKEY_SZ, addr ) );
  unhex( want, "04002bc19f55af937908fac7234e3d3d3b2528334ca78c70606366a6a2410a7d", 32UL );
  FD_TEST( fd_memeq( addr, want, 32UL ) );
}

static void
test_sig_verify( void ) {
  for( ulong i=0UL; i<FD_MLDSA44_PUBKEY_SZ; i++ ) public_key[ i ] = (uchar)(i*7UL+3UL);
  static uchar signature[ FD_MLDSA44_SIG_SZ ];
  uchar msg[ 8 ] = { 1, 2, 3, 4, 5, 6, 7, 8 };

  uchar addr[ 32 ];
  FD_TEST( fd_txn_v2_signer_addr( FD_TXN_SIG_SCHEME_MLDSA44, 254, public_key, FD_MLDSA44_PUBKEY_SZ, addr ) );

  fd_txn_sig_t sig[1] = {{ .scheme = FD_TXN_SIG_SCHEME_MLDSA44, .bump = 254, .public_key = public_key, .sig = signature, .sig_sz = FD_MLDSA44_SIG_SZ }};
  FD_TEST( fd_txn_v2_sig_verify( sig, addr, msg, sizeof(msg) ) );

  /* Address of another signer */
  addr[ 0 ] ^= 1;
  FD_TEST( !fd_txn_v2_sig_verify( sig, addr, msg, sizeof(msg) ) );
  addr[ 0 ] ^= 1;

  /* Another valid bump of the same key derives a different address */
  sig->bump = 253;
  FD_TEST( !fd_txn_v2_sig_verify( sig, addr, msg, sizeof(msg) ) );

  /* On curve address, even if the signer address matches it */
  sig->bump = 255;
  uchar on_curve[ 32 ];
  FD_TEST( !fd_txn_v2_signer_addr( FD_TXN_SIG_SCHEME_MLDSA44, 255, public_key, FD_MLDSA44_PUBKEY_SZ, on_curve ) );
  FD_TEST( !fd_txn_v2_sig_verify( sig, on_curve, msg, sizeof(msg) ) );
  sig->bump = 254;

  /* Substituted public key */
  public_key[ 100 ] ^= 1;
  FD_TEST( !fd_txn_v2_sig_verify( sig, addr, msg, sizeof(msg) ) );
  public_key[ 100 ] ^= 1;

  /* Ed25519 signers are not verified here */
  sig->scheme = FD_TXN_SIG_SCHEME_ED25519;
  FD_TEST( !fd_txn_v2_sig_verify( sig, addr, msg, sizeof(msg) ) );
  sig->scheme = FD_TXN_SIG_SCHEME_MLDSA44;

  FD_TEST( fd_txn_v2_sig_verify( sig, addr, msg, sizeof(msg) ) );
}

/* Reference vectors from the solana-sdk message crate
   (test_txid_message_vectors): the V1 and V2 messages differ in the
   version byte only. */
static void
test_message_hash( void ) {
  char const * msg_hex =
    "0100010400000004040404040404040404040404040404040404040404040404"
    "0404040404040401030101010101010101010101010101010101010101010101"
    "0101010101010101010202020202020202020202020202020202020202020202"
    "0202020202020202020303030303030303030303030303030303030303030303"
    "03030303030303030310270000020203000001010203";
  ulong msg_sz = 1UL+strlen( msg_hex )/2UL;
  unhex( payload+1UL, msg_hex, msg_sz-1UL );

  struct { uchar version; ulong sig_sz; char const * hash; } const cases[2] = {
    { FD_TXN_V1, FD_TXN_SIGNATURE_SZ,         "63705e472420737f6eb598de74931caeb5d812981e798d593831413262153d96" },
    { FD_TXN_V2, FD_TXN_TYPED_SIG_SZ_ED25519, "d5fbdabcd1c7d623af43ddc21cf404e3e3ea62459c2520de5448ae318e5dac9f" },
  };
  for( ulong c=0UL; c<2UL; c++ ) {
    payload[ 0 ] = (uchar)(0x80U | cases[c].version);
    fd_memset( payload+msg_sz, 0, cases[c].sig_sz );
    ulong sz = msg_sz+cases[c].sig_sz;
    FD_TEST( fd_txn_parse( payload, sz, out_buf, NULL ) );
    fd_txn_t const * txn = (fd_txn_t const *)out_buf;
    FD_TEST( txn->transaction_version==cases[c].version );
    FD_TEST( txn->message_off==0 );
    FD_TEST( fd_txn_msg_sz( txn, sz )==msg_sz );

    uchar hash[ 32 ];
    uchar want[ 32 ]; unhex( want, cases[c].hash, 32UL );
    fd_blake3_t b3[1];
    fd_blake3_init( b3 );
    fd_blake3_append( b3, "solana-tx-message-v1", 20UL );
    fd_blake3_append( b3, payload+txn->message_off, fd_txn_msg_sz( txn, sz ) );
    fd_blake3_fini( b3, hash );
    FD_TEST( fd_memeq( hash, want, 32UL ) );
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_signer_addr_sdk_vector();
  test_signer_addr();
  test_sig_verify();
  test_message_hash();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
