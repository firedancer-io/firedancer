#include "fd_slow_crypto.h"
#include "fd_slow_pkt.h"
#include "test_slow_enc.h"
#include "../../util/fd_util.h"
#include "../../util/tmpl/fd_unit_test.c"

FD_IMPORT_BINARY( rfc9001_initial_payload,   "src/waltz/slow/fixtures/rfc9001-client-initial-payload.bin"   );
FD_IMPORT_BINARY( rfc9001_initial_encrypted, "src/waltz/slow/fixtures/rfc9001-client-initial-encrypted.bin" );

/* RFC 9001 Appendix A.1 / A.2 test vectors */

static uchar const rfc9001_odcid[ 8 ] = {
  0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08
};

static uchar const expected_initial_secret[ 32 ] = {
  0x7d, 0xb5, 0xdf, 0x06, 0xe7, 0xa6, 0x9e, 0x43,
  0x24, 0x96, 0xad, 0xed, 0xb0, 0x08, 0x51, 0x92,
  0x35, 0x95, 0x22, 0x15, 0x96, 0xae, 0x2a, 0xe9,
  0xfb, 0x81, 0x15, 0xc1, 0xe9, 0xed, 0x0a, 0x44
};

static uchar const expected_client_initial_secret[ 32 ] = {
  0xc0, 0x0c, 0xf1, 0x51, 0xca, 0x5b, 0xe0, 0x75,
  0xed, 0x0e, 0xbf, 0xb5, 0xc8, 0x03, 0x23, 0xc4,
  0x2d, 0x6b, 0x7d, 0xb6, 0x78, 0x81, 0x28, 0x9a,
  0xf4, 0x00, 0x8f, 0x1f, 0x6c, 0x35, 0x7a, 0xea
};

static uchar const expected_client_key[ 16 ] = {
  0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46,
  0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2, 0x2d
};

static uchar const expected_client_iv[ 12 ] = {
  0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b,
  0x46, 0xfb, 0x25, 0x5c
};

static uchar const expected_client_hp[ 16 ] = {
  0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10,
  0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed, 0xd2
};

static uchar const expected_server_initial_secret[ 32 ] = {
  0x3c, 0x19, 0x98, 0x28, 0xfd, 0x13, 0x9e, 0xfd,
  0x21, 0x6c, 0x15, 0x5a, 0xd8, 0x44, 0xcc, 0x81,
  0xfb, 0x82, 0xfa, 0x8d, 0x74, 0x46, 0xfa, 0x7d,
  0x78, 0xbe, 0x80, 0x3a, 0xcd, 0xda, 0x95, 0x1b
};

static uchar const expected_server_key[ 16 ] = {
  0xcf, 0x3a, 0x53, 0x31, 0x65, 0x3c, 0x36, 0x4c,
  0x88, 0xf0, 0xf3, 0x79, 0xb6, 0x06, 0x7e, 0x37
};

static uchar const expected_server_iv[ 12 ] = {
  0x0a, 0xc1, 0x49, 0x3c, 0xa1, 0x90, 0x58, 0x53,
  0xb0, 0xbb, 0xa0, 0x3e
};

static uchar const expected_server_hp[ 16 ] = {
  0xc2, 0x06, 0xb8, 0xd9, 0xb9, 0xf0, 0xf3, 0x76,
  0x44, 0x43, 0x0b, 0x49, 0x0e, 0xea, 0xa3, 0x14
};

static uchar const rfc9001_initial_hdr[ 22 ] = {
  0xc3, 0x00, 0x00, 0x00, 0x01, 0x08,
  0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08,
  0x00, 0x00, 0x44, 0x9e,
  0x00, 0x00, 0x00, 0x02
};

FD_UNIT_TEST( rfc9001_initial_keys ) {
  uchar init_secret[ FD_SLOW_SECRET_SZ ];
  uchar cli_secret [ FD_SLOW_SECRET_SZ ];
  uchar srv_secret [ FD_SLOW_SECRET_SZ ];

  fd_slow_initial_secret( init_secret, rfc9001_odcid, sizeof(rfc9001_odcid) );
  FD_TEST( fd_memeq( init_secret, expected_initial_secret, 32UL ) );

  fd_slow_initial_client_secret( cli_secret, init_secret );
  FD_TEST( fd_memeq( cli_secret, expected_client_initial_secret, 32UL ) );

  fd_slow_initial_server_secret( srv_secret, init_secret );
  FD_TEST( fd_memeq( srv_secret, expected_server_initial_secret, 32UL ) );

  uchar key[ 16 ];
  uchar iv[ 12 ];
  uchar hp[ 16 ];
  fd_slow_key_derive( key, iv, hp, cli_secret );
  FD_TEST( fd_memeq( key, expected_client_key, 16UL ) );
  FD_TEST( fd_memeq( iv,  expected_client_iv,  12UL ) );
  FD_TEST( fd_memeq( hp,  expected_client_hp,  16UL ) );

  fd_slow_key_derive( key, iv, hp, srv_secret );
  FD_TEST( fd_memeq( key, expected_server_key, 16UL ) );
  FD_TEST( fd_memeq( iv,  expected_server_iv,  12UL ) );
  FD_TEST( fd_memeq( hp,  expected_server_hp,  16UL ) );

  fd_slow_key_zero( init_secret, sizeof(init_secret) );
  fd_slow_key_zero( cli_secret,  sizeof(cli_secret)  );
  fd_slow_key_zero( srv_secret,  sizeof(srv_secret)  );
  for( ulong i=0UL; i<32UL; i++ ) {
    FD_TEST( init_secret[ i ] == 0U );
    FD_TEST( cli_secret [ i ] == 0U );
    FD_TEST( srv_secret [ i ] == 0U );
  }
}

FD_UNIT_TEST( rfc9001_client_initial_fixture ) {
  /* Assemble unprotected packet = header || payload */
  uchar plain[ 2048 ];
  ulong hdr_sz   = sizeof(rfc9001_initial_hdr);
  ulong plain_sz = hdr_sz + rfc9001_initial_payload_sz;
  FD_TEST( plain_sz + FD_SLOW_TAG_SZ == rfc9001_initial_encrypted_sz );
  fd_memcpy( plain,          rfc9001_initial_hdr,     hdr_sz );
  fd_memcpy( plain + hdr_sz, rfc9001_initial_payload, rfc9001_initial_payload_sz );

  /* Out-of-place encrypt using raw API */
  uchar enc[ 2048 ];
  ulong enc_sz = fd_slow_pkt_encrypt(
      plain, plain_sz, enc, sizeof(enc), hdr_sz, 2UL,
      expected_client_hp, expected_client_key, expected_client_iv );
  FD_TEST( enc_sz == rfc9001_initial_encrypted_sz );
  FD_TEST( fd_memeq( enc, rfc9001_initial_encrypted, rfc9001_initial_encrypted_sz ) );

  /* In-place encrypt using raw API */
  uchar enc_ip[ 2048 ];
  fd_memcpy( enc_ip, plain, plain_sz );
  ulong enc_ip_sz = fd_slow_pkt_encrypt(
      enc_ip, plain_sz, enc_ip, sizeof(enc_ip), hdr_sz, 2UL,
      expected_client_hp, expected_client_key, expected_client_iv );
  FD_TEST( enc_ip_sz == rfc9001_initial_encrypted_sz );
  FD_TEST( fd_memeq( enc_ip, rfc9001_initial_encrypted, rfc9001_initial_encrypted_sz ) );

  /* Decrypt header + payload via raw API */
  ulong const pn_off = 18UL;
  ulong dec_hdr_sz = fd_slow_pkt_decrypt_hdr( enc, enc_sz, pn_off, expected_client_hp );
  FD_TEST( dec_hdr_sz == hdr_sz );
  FD_TEST( fd_memeq( enc, rfc9001_initial_hdr, hdr_sz ) );
  FD_TEST( fd_slow_h0_reserved_bits_ok( enc[ 0 ] ) );

  ulong dec_sz = fd_slow_pkt_decrypt(
      enc, enc_sz, pn_off, 2UL, expected_client_key, expected_client_iv );
  FD_TEST( dec_sz == plain_sz );
  FD_TEST( fd_memeq( enc, plain, plain_sz ) );

  /* Compact raw fd_slow_key_t API */
  fd_slow_key_t k[1];
  fd_slow_key_init( k, expected_client_initial_secret );
  FD_TEST( k->aead_cnt == 0UL );

  uchar enc_k[ 2048 ];
  ulong enc_k_sz = fd_slow_pkt_encrypt_key( plain, plain_sz, enc_k, sizeof(enc_k), hdr_sz, 2UL, k );
  FD_TEST( enc_k_sz == rfc9001_initial_encrypted_sz );
  FD_TEST( k->aead_cnt == 1UL );
  FD_TEST( fd_memeq( enc_k, rfc9001_initial_encrypted, rfc9001_initial_encrypted_sz ) );

  ulong k_hdr_sz = fd_slow_pkt_decrypt_hdr( enc_k, enc_k_sz, pn_off, k->hp );
  FD_TEST( k_hdr_sz == hdr_sz );

  uchar out_k[ 2048 ];
  ulong k_dec_sz = fd_slow_pkt_decrypt_out( out_k, sizeof(out_k), enc_k, enc_k_sz, pn_off, 2UL, k->pkt, k->iv );
  FD_TEST( k_dec_sz == plain_sz );
  FD_TEST( fd_memeq( out_k, plain, plain_sz ) );

  /* Explicit zeroization via fd_slow_key_fini */
  fd_slow_key_fini( k );
  uchar const * kb = (uchar const *)k;
  for( ulong i=0UL; i<sizeof(*k); i++ ) FD_TEST( kb[ i ] == 0U );
}

FD_UNIT_TEST( rfc9001_key_update_preserves_hp ) {
  static uchar const secret[ 32 ] = {
    0x9a, 0xc3, 0x12, 0xa7, 0xf8, 0x77, 0x46, 0x8e,
    0xbe, 0x69, 0x42, 0x27, 0x48, 0xad, 0x00, 0xa1,
    0x54, 0x43, 0xf1, 0x82, 0x03, 0xa0, 0x7d, 0x60,
    0x60, 0xf6, 0x88, 0xf3, 0x0f, 0x21, 0x63, 0x2b
  };
  static uchar const expected_ku[ 32 ] = {
    0x12, 0x23, 0x50, 0x47, 0x55, 0x03, 0x6d, 0x55,
    0x63, 0x42, 0xee, 0x93, 0x61, 0xd2, 0x53, 0x42,
    0x1a, 0x82, 0x6c, 0x9e, 0xcd, 0xf3, 0xc7, 0x14,
    0x86, 0x84, 0xb3, 0x6b, 0x71, 0x48, 0x81, 0xf9
  };
  static uchar const expected_key[ 16 ] = {
    0x2d, 0xf9, 0xd0, 0xa3, 0x59, 0x21, 0x0f, 0x56,
    0x3d, 0xad, 0x80, 0x9f, 0xb6, 0x1a, 0x79, 0xbf
  };
  static uchar const expected_iv[ 12 ] = {
    0x41, 0x59, 0xd1, 0x8a, 0xfd, 0x01, 0x56, 0xa1,
    0xe5, 0x64, 0xd1, 0x6c
  };

  uchar next_secret[ 32 ];
  fd_slow_secret_update( next_secret, secret );
  FD_TEST( fd_memeq( next_secret, expected_ku, 32UL ) );

  fd_slow_key_t k0[ 1 ];
  fd_slow_key_t k1[ 1 ];
  fd_slow_key_init( k0, secret );
  fd_slow_key_update_pkt( k1, next_secret, k0->hp );

  FD_TEST( fd_memeq( k1->pkt, expected_key, 16UL ) );
  FD_TEST( fd_memeq( k1->iv,  expected_iv,  12UL ) );
  /* RFC 9001 §6.1: HP key MUST remain identical across Key Update */
  FD_TEST( fd_memeq( k1->hp, k0->hp, FD_SLOW_KEY_SZ ) );

  /* Verify key-phase trial decryption does not clobber ciphertext on failure */
  uchar dcid[ 8 ] = { 1, 2, 3, 4, 5, 6, 7, 8 };
  uchar pkt[ 256 ];
  ulong hdr_sz = fd_slow_enc_1rtt_hdr( pkt, sizeof(pkt), dcid, 8UL, 0x1234UL, 2U, /*kp*/1, /*spin*/0 );
  FD_TEST( hdr_sz == 11UL );
  uchar const msg[] = "hello-key-phase-trial-decrypt";
  fd_memcpy( pkt + hdr_sz, msg, sizeof(msg) );
  ulong plain_sz = hdr_sz + sizeof(msg);

  uchar wire[ 256 ];
  ulong wire_sz = fd_slow_pkt_encrypt_key( pkt, plain_sz, wire, sizeof(wire), hdr_sz, 0x1234UL, k1 );
  FD_TEST( wire_sz == plain_sz + FD_SLOW_TAG_SZ );

  /* Remove HP using k0's HP key (same as k1's HP key) */
  ulong pn_off = 9UL;
  FD_TEST( fd_slow_pkt_decrypt_hdr( wire, wire_sz, pn_off, k0->hp ) == hdr_sz );
  FD_TEST( fd_slow_h0_key_phase( wire[ 0 ] ) == 1U );

  /* Snapshot ciphertext before failed trial decrypt with k0 */
  uchar snap[ 256 ];
  fd_memcpy( snap, wire, wire_sz );

  /* Non-clobbering out-of-place trial decrypt with wrong key k0 leaves wire
     untouched and explicitly wipes trial_out on failure */
  uchar trial_out[ 256 ];
  fd_memset( trial_out, 0xaa, sizeof(trial_out) );
  FD_TEST( fd_slow_pkt_decrypt_out( trial_out, sizeof(trial_out), wire, wire_sz, pn_off, 0x1234UL, k0->pkt, k0->iv ) == 0UL );
  FD_TEST( fd_memeq( wire, snap, wire_sz ) );
  for( ulong i=hdr_sz; i<plain_sz; i++ ) FD_TEST( trial_out[ i ] == 0U );

  /* Direct in-place decrypt with wrong key k0 fails, increments aead_cnt,
     and explicitly zeroizes the payload bytes */
  uchar bad_ip[ 256 ];
  fd_memcpy( bad_ip, snap, wire_sz );
  FD_TEST( fd_slow_pkt_decrypt_key( bad_ip, wire_sz, pn_off, 0x1234UL, k0 ) == 0UL );
  FD_TEST( k0->aead_cnt == 1UL );
  for( ulong i=hdr_sz; i<plain_sz; i++ ) FD_TEST( bad_ip[ i ] == 0U );

  fd_memcpy( bad_ip, snap, wire_sz );
  FD_TEST( fd_slow_pkt_decrypt( bad_ip, wire_sz, pn_off, 0x1234UL, k0->pkt, k0->iv ) == 0UL );
  for( ulong i=hdr_sz; i<plain_sz; i++ ) FD_TEST( bad_ip[ i ] == 0U );

  /* Subsequent decrypt with correct key k1 must succeed */
  ulong dec_sz = fd_slow_pkt_decrypt_key( wire, wire_sz, pn_off, 0x1234UL, k1 );
  FD_TEST( dec_sz == plain_sz );
  FD_TEST( fd_memeq( wire + hdr_sz, msg, sizeof(msg) ) );

  fd_slow_key_fini( k0 );
  fd_slow_key_fini( k1 );
}

FD_UNIT_TEST( header_sample_bounds_and_all_pn_lengths ) {
  fd_slow_key_t k[1];
  fd_slow_key_init( k, expected_client_initial_secret );

  /* Test RFC 9001 §5.4.2 exact boundary: pn_sz + payload_sz >= 4 */
  uchar pkt[ 64 ];
  uchar out[ 128 ];
  for( uint pn_sz=1U; pn_sz<=4U; pn_sz++ ) {
    for( ulong pay_sz=0UL; pay_sz<=8UL; pay_sz++ ) {
      fd_memset( pkt, 0x5a, sizeof(pkt) );
      ulong hdr_sz = fd_slow_enc_1rtt_hdr(
          pkt, sizeof(pkt), rfc9001_odcid, 8UL, 0x05UL, pn_sz, 0, 0 );
      FD_TEST( hdr_sz == 9UL + pn_sz );
      ulong enc_sz = fd_slow_pkt_encrypt_key(
          pkt, hdr_sz + pay_sz, out, sizeof(out), hdr_sz, 0x05UL, k );
      if( pn_sz + pay_sz >= 4UL ) {
        FD_TEST( enc_sz == hdr_sz + pay_sz + FD_SLOW_TAG_SZ );
        ulong dec_hdr = fd_slow_pkt_decrypt_hdr( out, enc_sz, 9UL, k->hp );
        FD_TEST( dec_hdr == hdr_sz );
        FD_TEST( fd_slow_pn_read( out + 9UL, pn_sz ) == 0x05UL );
        ulong dec_sz = fd_slow_pkt_decrypt_key( out, enc_sz, 9UL, 0x05UL, k );
        FD_TEST( dec_sz == hdr_sz + pay_sz );
        FD_TEST( fd_memeq( out, pkt, hdr_sz + pay_sz ) );
      } else {
        FD_TEST( enc_sz == 0UL );
      }
    }
  }

  /* Zero-byte DCID 1-RTT packet (hdr_sz == 2UL: 1B h0 + 0B DCID + 1B PN) */
  for( ulong dcid_sz=0UL; dcid_sz<=3UL; dcid_sz++ ) {
    fd_memset( pkt, 0x77, sizeof(pkt) );
    ulong hdr_sz = fd_slow_enc_1rtt_hdr(
        pkt, sizeof(pkt), rfc9001_odcid, dcid_sz, 0x09UL, 1U, 0, 0 );
    FD_TEST( hdr_sz == 2UL + dcid_sz );
    ulong pay_sz = 3UL; /* pn(1) + pay(3) == 4 */
    ulong enc_sz = fd_slow_pkt_encrypt_key(
        pkt, hdr_sz + pay_sz, out, sizeof(out), hdr_sz, 0x09UL, k );
    FD_TEST( enc_sz == hdr_sz + pay_sz + FD_SLOW_TAG_SZ );
    FD_TEST( fd_slow_pkt_decrypt_hdr( out, enc_sz, 1UL + dcid_sz, k->hp ) == hdr_sz );
    FD_TEST( fd_slow_pkt_decrypt_key( out, enc_sz, 1UL + dcid_sz, 0x09UL, k ) == hdr_sz + pay_sz );
    FD_TEST( fd_memeq( out, pkt, hdr_sz + pay_sz ) );
  }

  /* Large packet (> 2048 B) exercises direct in-place decrypt without a stack copy */
  static uchar big_pkt[ 4096 ];
  static uchar big_enc[ 4096 ];
  static uchar big_bad[ 4096 ];
  static uchar big_out[ 4096 ];
  ulong big_hdr = fd_slow_enc_1rtt_hdr( big_pkt, sizeof(big_pkt), rfc9001_odcid, 8UL, 0x777UL, 4U, 0, 0 );
  for( ulong i=big_hdr; i<3500UL; i++ ) big_pkt[ i ] = (uchar)( i * 131UL );
  ulong big_enc_sz = fd_slow_pkt_encrypt_key( big_pkt, 3500UL, big_enc, sizeof(big_enc), big_hdr, 0x777UL, k );
  FD_TEST( big_enc_sz == 3500UL + FD_SLOW_TAG_SZ );
  FD_TEST( fd_slow_pkt_decrypt_hdr( big_enc, big_enc_sz, 9UL, k->hp ) == big_hdr );

  /* Non-clobbering out-of-place trial decrypt with wrong PN leaves big_enc intact */
  fd_memset( big_out, 0xaa, sizeof(big_out) );
  FD_TEST( fd_slow_pkt_decrypt_out( big_out, sizeof(big_out), big_enc, big_enc_sz, 9UL, 0x778UL, k->pkt, k->iv ) == 0UL );
  for( ulong i=big_hdr; i<3500UL; i++ ) FD_TEST( big_out[ i ] == 0U );

  /* Direct in-place decrypt with wrong PN fails and wipes payload bytes */
  fd_memcpy( big_bad, big_enc, big_enc_sz );
  FD_TEST( fd_slow_pkt_decrypt_key( big_bad, big_enc_sz, 9UL, 0x778UL, k ) == 0UL );
  for( ulong i=big_hdr; i<3500UL; i++ ) FD_TEST( big_bad[ i ] == 0U );

  /* Correct PN succeeds directly in-place */
  FD_TEST( fd_slow_pkt_decrypt_key( big_enc, big_enc_sz, 9UL, 0x777UL, k ) == 3500UL );
  FD_TEST( fd_memeq( big_enc, big_pkt, 3500UL ) );

  fd_slow_key_fini( k );
}

FD_UNIT_TEST( malformed_oob_and_limits ) {
  uchar buf[ 128 ];
  uchar out[ 128 ];
  fd_memset( buf, 0x41, sizeof(buf) );
  buf[ 0 ] = 0x43; /* Short header, 4B PN */

  /* Reject PN >= 2^62 (no silent masking or nonce reuse) */
  FD_TEST( fd_slow_pkt_encrypt( buf, 64UL, out, sizeof(out), 13UL, 1UL<<62,
                                expected_client_hp, expected_client_key, expected_client_iv ) == 0UL );
  FD_TEST( fd_slow_pkt_encrypt( buf, 64UL, out, sizeof(out), 13UL, ULONG_MAX,
                                expected_client_hp, expected_client_key, expected_client_iv ) == 0UL );
  FD_TEST( fd_slow_pkt_decrypt( buf, 64UL, 9UL, 1UL<<62,
                                expected_client_key, expected_client_iv ) == 0UL );

  /* Reject pkt_sz > FD_SLOW_PKT_SZ_MAX - FD_SLOW_TAG_SZ (so out_sz <= 65535) and overflow values */
  FD_TEST( fd_slow_pkt_encrypt( buf, FD_SLOW_PKT_SZ_MAX - FD_SLOW_TAG_SZ + 1UL, out, 70000UL, 13UL, 1UL,
                                expected_client_hp, expected_client_key, expected_client_iv ) == 0UL );
  FD_TEST( fd_slow_pkt_encrypt( buf, 65536UL, out, 70000UL, 13UL, 1UL,
                                expected_client_hp, expected_client_key, expected_client_iv ) == 0UL );
  FD_TEST( fd_slow_pkt_encrypt( buf, ULONG_MAX, out, ULONG_MAX, 13UL, 1UL,
                                expected_client_hp, expected_client_key, expected_client_iv ) == 0UL );
  FD_TEST( fd_slow_pkt_encrypt( buf, 64UL, out, 64UL, 13UL, 1UL,
                                expected_client_hp, expected_client_key, expected_client_iv ) == 0UL );
  FD_TEST( fd_slow_pkt_encrypt( buf, 64UL, out, 10UL, 13UL, 1UL,
                                expected_client_hp, expected_client_key, expected_client_iv ) == 0UL );

  /* decrypt_hdr bounds: pkt_sz==0, <20, pktnum_off==0, ULONG_MAX, pktnum_off+19==pkt_sz */
  FD_TEST( fd_slow_pkt_decrypt_hdr( buf, 0UL,  9UL,       expected_client_hp ) == 0UL );
  FD_TEST( fd_slow_pkt_decrypt_hdr( buf, 19UL, 1UL,       expected_client_hp ) == 0UL );
  FD_TEST( fd_slow_pkt_decrypt_hdr( buf, 64UL, 0UL,       expected_client_hp ) == 0UL );
  FD_TEST( fd_slow_pkt_decrypt_hdr( buf, 64UL, ULONG_MAX, expected_client_hp ) == 0UL );
  FD_TEST( fd_slow_pkt_decrypt_hdr( buf, 28UL, 9UL,       expected_client_hp ) == 0UL );

  /* decrypt bounds: pkt_sz==0, truncated tag, pktnum_off==0, ULONG_MAX */
  FD_TEST( fd_slow_pkt_decrypt( buf, 0UL,  9UL,       1UL, expected_client_key, expected_client_iv ) == 0UL );
  FD_TEST( fd_slow_pkt_decrypt( buf, 20UL, 9UL,       1UL, expected_client_key, expected_client_iv ) == 0UL );
  FD_TEST( fd_slow_pkt_decrypt( buf, 64UL, 0UL,       1UL, expected_client_key, expected_client_iv ) == 0UL );
  FD_TEST( fd_slow_pkt_decrypt( buf, 64UL, ULONG_MAX, 1UL, expected_client_key, expected_client_iv ) == 0UL );

  /* Bit-flip detection in header, ciphertext, and tag */
  ulong hdr_sz = fd_slow_enc_1rtt_hdr( buf, sizeof(buf), rfc9001_odcid, 8UL, 99UL, 2U, 0, 0 );
  ulong enc_sz = fd_slow_pkt_encrypt( buf, hdr_sz + 16UL, out, sizeof(out), hdr_sz, 99UL,
                                      expected_client_hp, expected_client_key, expected_client_iv );
  FD_TEST( enc_sz == hdr_sz + 16UL + FD_SLOW_TAG_SZ );
  FD_TEST( fd_slow_pkt_decrypt_hdr( out, enc_sz, 9UL, expected_client_hp ) == hdr_sz );

  for( ulong flip=0UL; flip<enc_sz; flip++ ) {
    uchar copy[ 128 ];
    fd_memcpy( copy, out, enc_sz );
    copy[ flip ] ^= 0x01U;
    /* Note: flipping byte 0 bits 0..1 changes pktnum_sz, still fails AEAD */
    FD_TEST( fd_slow_pkt_decrypt( copy, enc_sz, 9UL, 99UL,
                                  expected_client_key, expected_client_iv ) == 0UL );
  }

  /* RFC 9001 §6.6 AEAD limits */
  fd_slow_key_t k[1];
  fd_slow_key_init( k, expected_client_initial_secret );
  k->aead_cnt = FD_SLOW_AEAD_CONF_LIMIT;
  FD_TEST( fd_slow_key_conf_limit_reached( k ) );
  FD_TEST( fd_slow_pkt_encrypt_key( buf, hdr_sz + 16UL, out, sizeof(out), hdr_sz, 100UL, k ) == 0UL );

  k->aead_cnt = FD_SLOW_AEAD_INTG_LIMIT;
  FD_TEST( fd_slow_key_intg_limit_reached( k->aead_cnt ) );
  FD_TEST( fd_slow_pkt_decrypt_key( out, enc_sz, 9UL, 99UL, k ) == 0UL );
  fd_slow_key_fini( k );
}

FD_UNIT_TEST( pn_decode_rfc9000_appendix_a3 ) {
  /* RFC 9000 Appendix A.3 example */
  FD_TEST( fd_slow_pn_decode( 0xa82f30eaUL, 0x9b32UL, 16U ) == 0xa82f9b32UL );

  /* First packet (largest_pn == FD_SLOW_PN_NONE) */
  FD_TEST( fd_slow_pn_decode( FD_SLOW_PN_NONE, 0UL,    8U  ) == 0UL );
  FD_TEST( fd_slow_pn_decode( FD_SLOW_PN_NONE, 2UL,    32U ) == 2UL );
  FD_TEST( fd_slow_pn_decode( FD_SLOW_PN_NONE, 0xffUL, 8U  ) == 0xffUL );

  /* Forward wraparound across 16-bit window */
  FD_TEST( fd_slow_pn_decode( 0xa82f9b32UL, 0x0001UL, 16U ) == 0xa8300001UL );

  /* Backward reordering across 8-bit window */
  FD_TEST( fd_slow_pn_decode( 0x100UL, 0xffUL, 8U ) == 0xffUL );

  /* Reject overflow >= 2^62 and invalid pn_nbits */
  FD_TEST( fd_slow_pn_decode( FD_SLOW_PN_MAX, 0UL, 8U ) == FD_SLOW_PN_NONE );
  FD_TEST( fd_slow_pn_decode( 0UL, 0UL, 0U  ) == FD_SLOW_PN_NONE );
  FD_TEST( fd_slow_pn_decode( 0UL, 0UL, 12U ) == FD_SLOW_PN_NONE );
  FD_TEST( fd_slow_pn_decode( 0UL, 0UL, 40U ) == FD_SLOW_PN_NONE );

  /* Encoding length helper (RFC 9000 Appendix A.2) */
  FD_TEST( fd_slow_pn_enc_len( 0UL,        FD_SLOW_PN_NONE ) == 1U );
  FD_TEST( fd_slow_pn_enc_len( 126UL,      FD_SLOW_PN_NONE ) == 1U );
  FD_TEST( fd_slow_pn_enc_len( 127UL,      FD_SLOW_PN_NONE ) == 2U );
  FD_TEST( fd_slow_pn_enc_len( 0xac5c02UL, 0xabe8b3UL      ) == 2U );
  FD_TEST( fd_slow_pn_enc_len( 1UL<<20,    0UL             ) == 3U );
  FD_TEST( fd_slow_pn_enc_len( 1UL<<28,    0UL             ) == 4U );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_unit_tests( argc, argv );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
