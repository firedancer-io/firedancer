#include "fd_slow_retry.h"
#include "../../util/fd_util.h"
#include "../../util/tmpl/fd_unit_test.c"

static uchar const k_secret0[ 16 ] = {
  0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
  0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};
static uchar const k_iv0[ 12 ] = {
  0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
  0xa8, 0xa9, 0xaa, 0xab
};

static uchar const k_secret1[ 16 ] = {
  0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
  0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f
};
static uchar const k_iv1[ 12 ] = {
  0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7,
  0xb8, 0xb9, 0xba, 0xbb
};

static uchar const k_secret2[ 16 ] = {
  0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
  0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f
};
static uchar const k_iv2[ 12 ] = {
  0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
  0xc8, 0xc9, 0xca, 0xcb
};

static fd_slow_retry_t g_retry[ 1 ];

static fd_slow_retry_t *
make_retry( void ) {
  fd_slow_retry_t * r = fd_slow_retry_init( g_retry, k_secret0, k_iv0, 0x12345678U,
                                            0x0123456789abcdefUL, 0xfedcba9876543210UL );
  FD_TEST( r == g_retry );
  return r;
}

FD_UNIT_TEST( lifecycle_and_zeroization ) {
  FD_TEST( fd_slow_retry_init( NULL,    k_secret0, k_iv0, 1U, 2UL, 3UL )==NULL );
  FD_TEST( fd_slow_retry_init( g_retry, NULL,      k_iv0, 1U, 2UL, 3UL )==NULL );
  FD_TEST( fd_slow_retry_init( g_retry, k_secret0, NULL,  1U, 2UL, 3UL )==NULL );
  fd_slow_retry_fini( NULL );

  fd_slow_retry_t * r = make_retry();
  fd_slow_retry_fini( r );

  /* Verify all bytes (including AES-GCM schedules & SipHash keys) are zeroized */
  uchar const * raw = (uchar const *)g_retry;
  for( ulong i=0UL; i<sizeof(fd_slow_retry_t); i++ ) {
    FD_TEST( raw[ i ]==0U );
  }
}

/* RFC 9001 Appendix A.4 Retry Integrity Tag test vector:
   https://www.rfc-editor.org/rfc/rfc9001#appendix-A.4 */

FD_UNIT_TEST( rfc9001_appendix_a4 ) {
  static uchar const odcid_a4[ 8 ] = {
    0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08
  };
  static uchar const retry_a4[ 36 ] = {
    0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0,
    0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x74,
    0x6f, 0x6b, 0x65, 0x6e,
    /* Expected 16-byte Retry Integrity Tag: */
    0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82,
    0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24, 0x96, 0xba
  };
  static uchar const expected_pseudo[ 29 ] = {
    0x08,
    0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08,
    0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0,
    0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x74,
    0x6f, 0x6b, 0x65, 0x6e
  };

  uchar pseudo[ 64 ];
  ulong pseudo_sz = fd_slow_retry_pseudo( pseudo, sizeof(pseudo),
                                          odcid_a4, sizeof(odcid_a4),
                                          retry_a4, sizeof(retry_a4) - FD_SLOW_RETRY_TAG_SZ );
  FD_TEST( pseudo_sz==sizeof(expected_pseudo) );
  FD_TEST( 0==memcmp( pseudo, expected_pseudo, sizeof(expected_pseudo) ) );

  uchar tag[ FD_SLOW_RETRY_TAG_SZ ];
  fd_slow_retry_integrity_tag( tag, pseudo, pseudo_sz );
  FD_TEST( 0==memcmp( tag, retry_a4 + 20, FD_SLOW_RETRY_TAG_SZ ) );
  FD_TEST( fd_slow_retry_integrity_tag_verify( tag, pseudo, pseudo_sz )==FD_SLOW_RETRY_OK );

  /* Verify full client-side Retry packet parsing against RFC 9001 A.4 */
  uchar         rscid[ FD_SLOW_RETRY_CID_MAX ];
  ulong         rscid_len = 0UL;
  uchar const * tok       = NULL;
  ulong         tok_sz    = 0UL;
  FD_TEST( fd_slow_retry_pkt_client_verify( retry_a4, sizeof(retry_a4),
                                            odcid_a4, sizeof(odcid_a4),
                                            rscid, &rscid_len, &tok, &tok_sz )==FD_SLOW_RETRY_OK );
  FD_TEST( rscid_len==8UL );
  FD_TEST( 0==memcmp( rscid, retry_a4 + 7, 8UL ) );
  FD_TEST( tok_sz==5UL );
  FD_TEST( 0==memcmp( tok, "token", 5UL ) );

  /* Flip every single bit of retry_a4 and ensure client verification rejects it */
  uchar mutated[ sizeof(retry_a4) ];
  fd_memcpy( mutated, retry_a4, sizeof(retry_a4) );
  for( ulong byte=0UL; byte<sizeof(mutated); byte++ ) {
    for( uint bit=0U; bit<8U; bit++ ) {
      mutated[ byte ] ^= (uchar)( 1U << bit );
      FD_TEST( fd_slow_retry_pkt_client_verify( mutated, sizeof(mutated),
                                                odcid_a4, sizeof(odcid_a4),
                                                rscid, &rscid_len, &tok, &tok_sz )==FD_SLOW_RETRY_ERR_INVALID );
      mutated[ byte ] ^= (uchar)( 1U << bit );
    }
  }
}

FD_UNIT_TEST( token_roundtrip_and_cid_lengths ) {
  fd_slow_retry_t * r = make_retry();

  uint   ip4   = 0x01020304U;
  ushort port  = 4433U;
  ulong  rscid = 0xfeedfacecafebeefUL;
  long   now   = 1000000000000L;
  long   ttl   = 5000000000L; /* 5 s */

  /* 8-byte ODCID */
  uchar const odcid8[ 8 ] = { 1, 2, 3, 4, 5, 6, 7, 8 };
  uchar tok0[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok0, ip4, port, rscid, odcid8, 8UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );

  uchar out_odcid[ FD_SLOW_RETRY_CID_MAX ];
  ulong out_odcid_len = 99UL;
  ulong out_rscid     = 0UL;
  FD_TEST( fd_slow_retry_token_verify( r, tok0, sizeof(tok0), ip4, port, rscid,
                                       now + 1000L, ttl, out_odcid, &out_odcid_len, &out_rscid )==FD_SLOW_RETRY_OK );
  FD_TEST( out_odcid_len==8UL );
  FD_TEST( 0==memcmp( out_odcid, odcid8, 8UL ) );
  FD_TEST( out_rscid==rscid );

  /* 0-byte ODCID (NULL pointer with 0 len must be UBSan-clean) */
  uchar tok1[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok1, ip4, port, rscid, NULL, 0UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );
  /* Nonce counter must have advanced (no nonce reuse) */
  FD_TEST( 0!=memcmp( tok0 + 2, tok1 + 2, FD_SLOW_RETRY_NONCE_SZ ) );

  FD_TEST( fd_slow_retry_token_verify( r, tok1, sizeof(tok1), ip4, port, rscid,
                                       now, ttl, out_odcid, &out_odcid_len, &out_rscid )==FD_SLOW_RETRY_OK );
  FD_TEST( out_odcid_len==0UL );
  FD_TEST( out_rscid==rscid );

  /* 20-byte max ODCID */
  uchar odcid20[ 20 ];
  for( ulong i=0UL; i<20UL; i++ ) odcid20[ i ] = (uchar)( 0xa0U + i );
  uchar tok2[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok2, ip4, port, rscid, odcid20, 20UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );
  FD_TEST( fd_slow_retry_token_verify( r, tok2, sizeof(tok2), ip4, port, rscid,
                                       now + ttl - 1L, ttl, out_odcid, &out_odcid_len, &out_rscid )==FD_SLOW_RETRY_OK );
  FD_TEST( out_odcid_len==20UL );
  FD_TEST( 0==memcmp( out_odcid, odcid20, 20UL ) );

  /* Reject invalid mint arguments */
  FD_TEST( fd_slow_retry_token_mint( r, tok2, ip4, port, rscid, odcid20, 21UL, now, ttl )==0UL );
  FD_TEST( fd_slow_retry_token_mint( r, tok2, ip4, port, rscid, odcid20, 8UL, now, 0L )==0UL );
  FD_TEST( fd_slow_retry_token_mint( r, tok2, ip4, port, rscid, odcid20, 8UL, now, -1L )==0UL );
  FD_TEST( fd_slow_retry_token_mint( r, tok2, ip4, port, rscid, odcid20, 8UL, LONG_MAX - 10L, 100L )==0UL );

  fd_slow_retry_fini( r );
}

FD_UNIT_TEST( token_expiration_and_future ) {
  fd_slow_retry_t * r = make_retry();

  uint   ip4   = 0x7f000001U;
  ushort port  = 9000U;
  ulong  rscid = 0x1122334455667788UL;
  uchar  odcid[ 8 ] = { 9, 8, 7, 6, 5, 4, 3, 2 };
  long   t0    = 50000000000L;
  long   ttl   = 3000000000L;

  uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok, ip4, port, rscid, odcid, 8UL, t0, ttl )==FD_SLOW_RETRY_TOKEN_SZ );

  /* Future-dated token (now < issued_ts) -> ERR_INVALID, must NOT pollute Bloom */
  FD_TEST( fd_slow_retry_token_verify( r, tok, sizeof(tok), ip4, port, rscid,
                                       t0 - 1L, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_ERR_INVALID );
  FD_TEST( fd_slow_retry_token_verify( r, tok, sizeof(tok), ip4, port, rscid,
                                       0L, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_ERR_INVALID );

  /* Token TTL > max_ttl_ns -> ERR_INVALID, must NOT pollute Bloom */
  FD_TEST( fd_slow_retry_token_verify( r, tok, sizeof(tok), ip4, port, rscid,
                                       t0, ttl - 1L, NULL, NULL, NULL )==FD_SLOW_RETRY_ERR_INVALID );

  /* Expired at exact boundary and LONG_MAX -> ERR_EXPIRED, must NOT pollute Bloom */
  FD_TEST( fd_slow_retry_token_verify( r, tok, sizeof(tok), ip4, port, rscid,
                                       t0 + ttl, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_ERR_EXPIRED );
  FD_TEST( fd_slow_retry_token_verify( r, tok, sizeof(tok), ip4, port, rscid,
                                       LONG_MAX, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_ERR_EXPIRED );

  /* Valid timestamp STILL succeeds (proving prior failed checks did not set Bloom bits) */
  FD_TEST( fd_slow_retry_token_verify( r, tok, sizeof(tok), ip4, port, rscid,
                                       t0 + ttl - 1L, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_OK );

  /* Immediate replay now fails with ERR_REPLAY */
  FD_TEST( fd_slow_retry_token_verify( r, tok, sizeof(tok), ip4, port, rscid,
                                       t0 + ttl - 1L, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_ERR_REPLAY );

  fd_slow_retry_fini( r );
}

FD_UNIT_TEST( token_binding_and_malleability ) {
  fd_slow_retry_t * r = make_retry();

  uint   ip4   = 0x0a000105U;
  ushort port  = 12345U;
  ulong  rscid = 0xaabbccddeeff0011UL;
  uchar  odcid[ 12 ] = { 1, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144 };
  long   t0    = 1000000L;
  long   ttl   = 5000000L;

  uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok, ip4, port, rscid, odcid, 12UL, t0, ttl )==FD_SLOW_RETRY_TOKEN_SZ );

  /* Wrong IP, wrong port, wrong RSCID, wrong length */
  FD_TEST( fd_slow_retry_token_verify( r, tok, sizeof(tok), ip4 ^ 1U, port, rscid, t0, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_ERR_INVALID );
  FD_TEST( fd_slow_retry_token_verify( r, tok, sizeof(tok), ip4, (ushort)(port + 1U), rscid, t0, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_ERR_INVALID );
  FD_TEST( fd_slow_retry_token_verify( r, tok, sizeof(tok), ip4, port, rscid ^ 1UL, t0, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_ERR_INVALID );
  FD_TEST( fd_slow_retry_token_verify( r, tok, sizeof(tok) - 1UL, ip4, port, rscid, t0, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_ERR_INVALID );
  FD_TEST( fd_slow_retry_token_verify( r, tok, 0UL, ip4, port, rscid, t0, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_ERR_INVALID );

  /* Exhaustive single-bit flip malleability across all 82 * 8 = 656 bits */
  for( ulong byte=0UL; byte<sizeof(tok); byte++ ) {
    for( uint bit=0U; bit<8U; bit++ ) {
      tok[ byte ] ^= (uchar)( 1U << bit );
      FD_TEST( fd_slow_retry_token_verify( r, tok, sizeof(tok), ip4, port, rscid,
                                           t0 + 100L, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_ERR_INVALID );
      tok[ byte ] ^= (uchar)( 1U << bit );
    }
  }

  /* Original uncorrupted token still verifies */
  FD_TEST( fd_slow_retry_token_verify( r, tok, sizeof(tok), ip4, port, rscid,
                                       t0 + 100L, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_OK );

  fd_slow_retry_fini( r );
}

FD_UNIT_TEST( anti_replay_bloom ) {
  fd_slow_retry_t * r = make_retry();

  uint   ip4 = 0xc0a80101U;
  ushort port = 5555U;
  long   now = 1000000L;
  long   ttl = 10000000L;
  uchar  odcid[ 8 ] = { 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04 };

  ulong fp_cnt = 0UL;
  ulong total  = 2000UL;
  for( ulong i=0UL; i<total; i++ ) {
    uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
    ulong rscid = 0x100000UL + i;
    FD_TEST( fd_slow_retry_token_mint( r, tok, ip4, port, rscid, odcid, 8UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );

    int rc = fd_slow_retry_token_verify( r, tok, sizeof(tok), ip4, port, rscid, now, ttl, NULL, NULL, NULL );
    if( rc==FD_SLOW_RETRY_ERR_REPLAY ) {
      fp_cnt++;
    } else {
      FD_TEST( rc==FD_SLOW_RETRY_OK );
    }

    /* Second redemption MUST always be rejected as replay */
    FD_TEST( fd_slow_retry_token_verify( r, tok, sizeof(tok), ip4, port, rscid,
                                         now, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_ERR_REPLAY );
  }

  /* At 2000 entries in a 65536-bit k=4 Bloom filter, expected FP rate ~0.02% (< 1%) */
  FD_TEST( fp_cnt < 20UL );

  fd_slow_retry_fini( r );
}

FD_UNIT_TEST( key_rotation_grace_period ) {
  fd_slow_retry_t * r = make_retry();

  uint   ip4   = 0x08080808U;
  ushort port  = 443U;
  ulong  rscid = 0x5555555555555555UL;
  uchar  odcid[ 8 ] = { 10, 20, 30, 40, 50, 60, 70, 80 };
  long   now   = 1000000L;
  long   ttl   = 60000000000L;

  /* Mint two tokens under epoch 0 */
  uchar tok_e0_a[ FD_SLOW_RETRY_TOKEN_SZ ];
  uchar tok_e0_b[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok_e0_a, ip4, port, rscid, odcid, 8UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );
  FD_TEST( fd_slow_retry_token_mint( r, tok_e0_b, ip4, port, rscid, odcid, 8UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );

  /* Rotate to epoch 1 */
  fd_slow_retry_rotate_at( r, k_secret1, k_iv1, 0x87654321U, 0xaaaabbbbccccddddUL, 0x1111222233334444UL, now );
  FD_TEST( r->rotate_cnt==1UL );

  /* Mint two tokens under epoch 1 */
  uchar tok_e1_a[ FD_SLOW_RETRY_TOKEN_SZ ];
  uchar tok_e1_b[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok_e1_a, ip4, port, rscid, odcid, 8UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );
  FD_TEST( fd_slow_retry_token_mint( r, tok_e1_b, ip4, port, rscid, odcid, 8UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );

  /* Epoch 0 token still accepted in grace period, and still replay-protected */
  FD_TEST( fd_slow_retry_token_verify( r, tok_e0_a, sizeof(tok_e0_a), ip4, port, rscid, now, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_OK );
  FD_TEST( fd_slow_retry_token_verify( r, tok_e0_a, sizeof(tok_e0_a), ip4, port, rscid, now, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_ERR_REPLAY );

  /* Epoch 1 token accepted and replay-protected */
  FD_TEST( fd_slow_retry_token_verify( r, tok_e1_a, sizeof(tok_e1_a), ip4, port, rscid, now, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_OK );
  FD_TEST( fd_slow_retry_token_verify( r, tok_e1_a, sizeof(tok_e1_a), ip4, port, rscid, now, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_ERR_REPLAY );

  /* Rotate to epoch 2: epoch 0 slot is wiped and replaced */
  fd_slow_retry_rotate_at( r, k_secret2, k_iv2, 0xdeadbeefU, 0x9999888877776666UL, 0x5555444433332222UL, now );
  FD_TEST( r->rotate_cnt==2UL );

  uchar tok_e2[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok_e2, ip4, port, rscid, odcid, 8UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );

  /* Epoch 0 token now rejected (retired) */
  FD_TEST( fd_slow_retry_token_verify( r, tok_e0_b, sizeof(tok_e0_b), ip4, port, rscid, now, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_ERR_INVALID );
  /* Epoch 1 token still accepted in grace period */
  FD_TEST( fd_slow_retry_token_verify( r, tok_e1_b, sizeof(tok_e1_b), ip4, port, rscid, now, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_OK );
  /* Epoch 2 token accepted */
  FD_TEST( fd_slow_retry_token_verify( r, tok_e2,   sizeof(tok_e2),   ip4, port, rscid, now, ttl, NULL, NULL, NULL )==FD_SLOW_RETRY_OK );

  fd_slow_retry_fini( r );
}

FD_UNIT_TEST( full_retry_pkt_roundtrip ) {
  fd_slow_retry_t * r = make_retry();

  uint   ip4   = 0x0b0c0d0eU;
  ushort port  = 8000U;
  ulong  rscid = 0x0102030405060708UL;
  uchar  client_scid[ 10 ] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa };
  uchar  odcid[ 9 ]        = { 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9 };
  long   now   = 1000000000L;
  long   ttl   = 5000000000L;

  uchar pkt[ FD_SLOW_RETRY_PKT_LOCAL_MAX ];
  ulong pkt_sz = fd_slow_retry_pkt_create( r, pkt, sizeof(pkt),
                                           ip4, port,
                                           client_scid, sizeof(client_scid),
                                           odcid, sizeof(odcid),
                                           rscid, now, ttl );
  FD_TEST( pkt_sz == 1UL + 4UL + 1UL + 10UL + 1UL + 8UL + FD_SLOW_RETRY_TOKEN_SZ + FD_SLOW_RETRY_TAG_SZ );

  /* Client verifies Retry packet & extracts RSCID + opaque token */
  uchar         got_rscid[ FD_SLOW_RETRY_CID_MAX ];
  ulong         got_rscid_len = 0UL;
  uchar const * got_tok       = NULL;
  ulong         got_tok_sz    = 0UL;
  FD_TEST( fd_slow_retry_pkt_client_verify( pkt, pkt_sz, odcid, sizeof(odcid),
                                            got_rscid, &got_rscid_len,
                                            &got_tok, &got_tok_sz )==FD_SLOW_RETRY_OK );
  FD_TEST( got_rscid_len==8UL );
  FD_TEST( FD_LOAD( ulong, got_rscid )==rscid );
  FD_TEST( got_tok_sz==FD_SLOW_RETRY_TOKEN_SZ );

  /* Server verifies extracted token from client's retried Initial */
  uchar out_odcid[ FD_SLOW_RETRY_CID_MAX ];
  ulong out_odcid_len = 0UL;
  ulong out_rscid     = 0UL;
  FD_TEST( fd_slow_retry_token_verify( r, got_tok, got_tok_sz, ip4, port, rscid,
                                       now + 50000L, ttl,
                                       out_odcid, &out_odcid_len, &out_rscid )==FD_SLOW_RETRY_OK );
  FD_TEST( out_odcid_len==sizeof(odcid) );
  FD_TEST( 0==memcmp( out_odcid, odcid, sizeof(odcid) ) );
  FD_TEST( out_rscid==rscid );

  /* Client MUST reject Retry packet with zero-length Retry token (RFC 9000 §17.2.5) */
  uchar empty_tok_retry[ 7 + 8 + FD_SLOW_RETRY_TAG_SZ ];
  fd_memset( empty_tok_retry, 0, sizeof(empty_tok_retry) );
  empty_tok_retry[ 0 ] = 0xf0U;
  FD_STORE( uint, empty_tok_retry + 1, fd_uint_bswap( 1U ) );
  empty_tok_retry[ 5 ] = 0U; /* dcid_len = 0 */
  empty_tok_retry[ 6 ] = 8U; /* scid_len = 8 */
  uchar pseudo[ 64 ];
  ulong psz = fd_slow_retry_pseudo( pseudo, sizeof(pseudo), odcid, sizeof(odcid),
                                    empty_tok_retry, 7 + 8 );
  fd_slow_retry_integrity_tag( empty_tok_retry + 7 + 8, pseudo, psz );
  FD_TEST( fd_slow_retry_pkt_client_verify( empty_tok_retry, sizeof(empty_tok_retry),
                                            odcid, sizeof(odcid),
                                            got_rscid, &got_rscid_len,
                                            &got_tok, &got_tok_sz )==FD_SLOW_RETRY_ERR_INVALID );

  /* Client MUST reject Retry packet when SCID == ODCID (RFC 9000 §17.2.5.2) */
  uchar same_cid_retry[ 7 + 8 + 5 + FD_SLOW_RETRY_TAG_SZ ];
  fd_memset( same_cid_retry, 0, sizeof(same_cid_retry) );
  same_cid_retry[ 0 ] = 0xf0U;
  FD_STORE( uint, same_cid_retry + 1, fd_uint_bswap( 1U ) );
  same_cid_retry[ 5 ] = 0U; /* dcid_len = 0 */
  same_cid_retry[ 6 ] = 8U; /* scid_len = 8 */
  uchar const odcid8_match[ 8 ] = { 0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44 };
  fd_memcpy( same_cid_retry + 7, odcid8_match, 8UL );
  fd_memcpy( same_cid_retry + 15, "token", 5UL );
  ulong psz_same = fd_slow_retry_pseudo( pseudo, sizeof(pseudo), odcid8_match, 8UL,
                                         same_cid_retry, 20UL );
  fd_slow_retry_integrity_tag( same_cid_retry + 20, pseudo, psz_same );
  FD_TEST( fd_slow_retry_pkt_client_verify( same_cid_retry, sizeof(same_cid_retry),
                                            odcid8_match, 8UL,
                                            got_rscid, &got_rscid_len,
                                            &got_tok, &got_tok_sz )==FD_SLOW_RETRY_ERR_INVALID );

  /* Also reject 0-byte SCID matching 0-byte ODCID */
  uchar zero_cid_retry[ 7 + 5 + FD_SLOW_RETRY_TAG_SZ ];
  fd_memset( zero_cid_retry, 0, sizeof(zero_cid_retry) );
  zero_cid_retry[ 0 ] = 0xf0U;
  FD_STORE( uint, zero_cid_retry + 1, fd_uint_bswap( 1U ) );
  zero_cid_retry[ 5 ] = 0U;
  zero_cid_retry[ 6 ] = 0U;
  fd_memcpy( zero_cid_retry + 7, "token", 5UL );
  ulong psz_zero = fd_slow_retry_pseudo( pseudo, sizeof(pseudo), NULL, 0UL,
                                         zero_cid_retry, 12UL );
  fd_slow_retry_integrity_tag( zero_cid_retry + 12, pseudo, psz_zero );
  FD_TEST( fd_slow_retry_pkt_client_verify( zero_cid_retry, sizeof(zero_cid_retry),
                                            NULL, 0UL,
                                            got_rscid, &got_rscid_len,
                                            &got_tok, &got_tok_sz )==FD_SLOW_RETRY_ERR_INVALID );

  /* Reject insufficient output buffer */
  FD_TEST( fd_slow_retry_pkt_create( r, pkt, pkt_sz - 1UL, ip4, port,
                                     client_scid, sizeof(client_scid),
                                     odcid, sizeof(odcid), rscid, now, ttl )==0UL );

  fd_slow_retry_fini( r );
}

FD_UNIT_TEST( counter_exhaustion_prevents_nonce_reuse ) {
  fd_slow_retry_t * r = make_retry();
  long t = 100L;
  FD_TEST( fd_slow_retry_needs_rotate_at( r, t )==0 );

  /* Bloom saturation threshold triggers proactive rotation */
  r->slots[ r->cur_slot ].bloom_cnt = FD_SLOW_RETRY_BLOOM_ROTATE_THRES - 1UL;
  FD_TEST( fd_slow_retry_needs_rotate_at( r, t )==0 );
  uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
  uchar odcid[ 8 ] = { 1, 2, 3, 4, 5, 6, 7, 8 };
  FD_TEST( fd_slow_retry_token_mint( r, tok, 0x01010101U, 1234U, 42UL, odcid, 8UL, t, 1000L )==FD_SLOW_RETRY_TOKEN_SZ );
  FD_TEST( fd_slow_retry_token_verify( r, tok, sizeof(tok), 0x01010101U, 1234U, 42UL, t, 1000L, NULL, NULL, NULL )==FD_SLOW_RETRY_OK );
  FD_TEST( r->slots[ r->cur_slot ].bloom_cnt==FD_SLOW_RETRY_BLOOM_ROTATE_THRES );
  FD_TEST( fd_slow_retry_needs_rotate_at( r, t )==1 );

  /* Rotate resets bloom_cnt and needs_rotate */
  fd_slow_retry_rotate_at( r, k_secret1, k_iv1, 0x88888888U, 33UL, 44UL, t );
  FD_TEST( r->slots[ r->cur_slot ].bloom_cnt==0UL );
  FD_TEST( fd_slow_retry_needs_rotate_at( r, t )==0 );

  /* AES-GCM confidentiality counter threshold (2^23) triggers proactive rotation */
  r->slots[ r->cur_slot ].counter = FD_SLOW_RETRY_COUNTER_ROTATE_THRES;
  FD_TEST( fd_slow_retry_needs_rotate_at( r, t )==1 );

  /* Hard counter exhaustion prevents nonce wrap */
  r->slots[ r->cur_slot ].counter = ULONG_MAX;

  /* Final counter value ULONG_MAX succeeds once */
  FD_TEST( fd_slow_retry_token_mint( r, tok, 0x01010101U, 1234U, 42UL, odcid, 8UL, t, 1000L )==FD_SLOW_RETRY_TOKEN_SZ );
  /* Next mint MUST fail rather than wrap counter to 0 */
  FD_TEST( fd_slow_retry_token_mint( r, tok, 0x01010101U, 1234U, 42UL, odcid, 8UL, t, 1000L )==0UL );
  FD_TEST( fd_slow_retry_needs_rotate_at( r, t )==1 );

  /* Rotating installs a fresh key with counter = 0 */
  fd_slow_retry_rotate_at( r, k_secret2, k_iv2, 0x99999999U, 11UL, 22UL, t );
  FD_TEST( fd_slow_retry_needs_rotate_at( r, t )==0 );
  FD_TEST( fd_slow_retry_token_mint( r, tok, 0x01010101U, 1234U, 42UL, odcid, 8UL, t, 1000L )==FD_SLOW_RETRY_TOKEN_SZ );

  fd_slow_retry_fini( r );
}

FD_UNIT_TEST( two_phase_check_commit_and_min_rotate_interval ) {
  FD_TEST( FD_SLOW_RETRY_BLOOM_WORDS == 8192UL );
  FD_TEST( FD_SLOW_RETRY_BLOOM_BITS  == 524288UL );
  FD_TEST( FD_SLOW_RETRY_BLOOM_ROTATE_THRES == 32768UL );

  fd_slow_retry_t * r = make_retry();
  uint   ip4   = 0x0a000001U;
  ushort port  = 4321U;
  ulong  rscid = 0x1122334455667788UL;
  uchar  odcid[ 8 ] = { 9, 8, 7, 6, 5, 4, 3, 2 };
  long   t0    = 10000000000L;
  long   ttl   = 5000000000L;

  uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok, ip4, port, rscid, odcid, 8UL, t0, ttl ) == FD_SLOW_RETRY_TOKEN_SZ );

  /* Phase 1: check is read-only and does not touch Bloom or bloom_cnt */
  uchar got_odcid[ FD_SLOW_RETRY_CID_MAX ];
  ulong got_odcid_len = 0UL;
  ulong got_rscid     = 0UL;
  FD_TEST( fd_slow_retry_token_check( r, tok, sizeof(tok), ip4, port, rscid, t0, ttl,
                                      got_odcid, &got_odcid_len, &got_rscid ) == FD_SLOW_RETRY_OK );
  FD_TEST( got_odcid_len == 8UL );
  FD_TEST( memcmp( got_odcid, odcid, 8UL ) == 0 );
  FD_TEST( got_rscid == rscid );
  FD_TEST( r->slots[ r->cur_slot ].bloom_cnt == 0UL );
  FD_TEST( r->verify_ok_cnt == 0UL );

  /* Repeated check before commit still succeeds (e.g. after rejected trial_initial) */
  FD_TEST( fd_slow_retry_token_check( r, tok, sizeof(tok), ip4, port, rscid, t0, ttl,
                                      NULL, NULL, NULL ) == FD_SLOW_RETRY_OK );
  FD_TEST( r->slots[ r->cur_slot ].bloom_cnt == 0UL );

  /* Phase 2: commit sets Bloom bits and increments bloom_cnt */
  fd_slow_retry_token_commit( r, tok, sizeof(tok) );
  FD_TEST( r->slots[ r->cur_slot ].bloom_cnt == 1UL );
  FD_TEST( r->verify_ok_cnt == 1UL );

  /* Subsequent check rejects as replay */
  FD_TEST( fd_slow_retry_token_check( r, tok, sizeof(tok), ip4, port, rscid, t0, ttl,
                                      NULL, NULL, NULL ) == FD_SLOW_RETRY_ERR_REPLAY );
  FD_TEST( r->verify_replay_cnt == 1UL );

  /* First rotation is allowed immediately (prev_slot is invalid) */
  r->slots[ r->cur_slot ].bloom_cnt = FD_SLOW_RETRY_BLOOM_ROTATE_THRES;
  FD_TEST( fd_slow_retry_needs_rotate_at( r, t0 ) == 1 );
  fd_slow_retry_rotate_at( r, k_secret1, k_iv1, 0x22223333U, 0x111UL, 0x222UL, t0 );
  FD_TEST( r->last_rotate_ts == t0 );

  /* With prev_slot valid, saturating Bloom within 2s MUST NOT trigger rotation */
  r->slots[ r->cur_slot ].bloom_cnt = FD_SLOW_RETRY_BLOOM_ROTATE_THRES;
  FD_TEST( fd_slow_retry_needs_rotate_at( r, t0 ) == 0 );
  FD_TEST( fd_slow_retry_needs_rotate_at( r, t0 + 1000000000L ) == 0 );
  FD_TEST( fd_slow_retry_needs_rotate_at( r, t0 + FD_SLOW_RETRY_MIN_ROTATE_NS - 1L ) == 0 );

  /* Once min_rotate_ns (2s) has elapsed, Bloom saturation allows rotation */
  FD_TEST( fd_slow_retry_needs_rotate_at( r, t0 + FD_SLOW_RETRY_MIN_ROTATE_NS ) == 1 );

  /* Counter threshold (2^23) still forces immediate rotation even within 2s */
  r->slots[ r->cur_slot ].counter = FD_SLOW_RETRY_COUNTER_ROTATE_THRES;
  FD_TEST( fd_slow_retry_needs_rotate_at( r, t0 + 1L ) == 1 );

  /* Precomputed RFC 9001 Retry Integrity Tag produces identical output across calls */
  uchar tag1[ FD_SLOW_RETRY_TAG_SZ ];
  uchar tag2[ FD_SLOW_RETRY_TAG_SZ ];
  uchar sample[ 32 ];
  for( ulong i=0UL; i<sizeof(sample); i++ ) sample[ i ] = (uchar)i;
  fd_slow_retry_integrity_tag( tag1, sample, sizeof(sample) );
  fd_slow_retry_integrity_tag( tag2, sample, sizeof(sample) );
  FD_TEST( memcmp( tag1, tag2, FD_SLOW_RETRY_TAG_SZ ) == 0 );
  FD_TEST( fd_slow_retry_integrity_tag_verify( tag1, sample, sizeof(sample) ) == FD_SLOW_RETRY_OK );

  fd_slow_retry_fini( r );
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
