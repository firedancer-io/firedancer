#include "fd_slow_retry.h"
#include "../../util/fd_util.h"
#include "../../util/tmpl/fd_unit_test.c"

static fd_slow_retry_secret_t const k_secret0 = {
  .key         = { 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f },
  .iv_mask     = { 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab },
  .instance_id = 0x12345678U,
  .bloom_k0    = 0x0123456789abcdefUL,
  .bloom_k1    = 0xfedcba9876543210UL
};

static fd_slow_retry_secret_t const k_secret1 = {
  .key         = { 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f },
  .iv_mask     = { 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb },
  .instance_id = 0x87654321U,
  .bloom_k0    = 0xaaaabbbbccccddddUL,
  .bloom_k1    = 0x1111222233334444UL
};

static fd_slow_retry_secret_t const k_secret2 = {
  .key         = { 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f },
  .iv_mask     = { 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb },
  .instance_id = 0xdeadbeefU,
  .bloom_k0    = 0x9999888877776666UL,
  .bloom_k1    = 0x5555444433332222UL
};

static fd_slow_retry_t g_retry[ 1 ];

static fd_slow_retry_t *
make_retry( void ) {
  fd_slow_retry_init( g_retry, &k_secret0, 0L );
  return g_retry;
}

/* verify_token checks a token and commits it on success. */

static int
verify_token( fd_slow_retry_t *            r,
              uchar const *                tok,
              ulong                        tok_sz,
              fd_slow_retry_bind_t const * bind,
              long                         now,
              long                         max_ttl ) {
  fd_slow_cid_t odcid;
  int rc = fd_slow_retry_token_check( r, tok, tok_sz, bind, now, max_ttl, &odcid );
  if( rc==FD_SLOW_RETRY_OK ) fd_slow_retry_token_commit( r, tok );
  return rc;
}

FD_UNIT_TEST( lifecycle_and_zeroization ) {
  fd_slow_retry_t * r = make_retry();
  fd_slow_retry_fini( r );

  uchar const * raw = (uchar const *)g_retry;
  for( ulong i=0UL; i<sizeof(fd_slow_retry_t); i++ ) {
    FD_TEST( raw[ i ]==0U );
  }
}

/* RFC 9001 Appendix A.4 Retry Integrity Tag test vector */

FD_UNIT_TEST( rfc9001_appendix_a4 ) {
  static uchar const odcid_a4[ 8 ] = {
    0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08
  };
  static uchar const retry_a4[ 36 ] = {
    0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0,
    0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x74,
    0x6f, 0x6b, 0x65, 0x6e,
    /* Expected 16-byte Retry Integrity Tag */
    0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82,
    0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24, 0x96, 0xba
  };

  uchar tag[ FD_SLOW_TAG_SZ ];
  fd_slow_retry_integrity_tag( tag, odcid_a4, sizeof(odcid_a4), retry_a4, 20UL );
  FD_TEST( 0==memcmp( tag, retry_a4 + 20, FD_SLOW_TAG_SZ ) );

  fd_slow_long_pkt_t rpkt;
  FD_TEST( fd_slow_retry_pkt_client_verify( &rpkt, retry_a4, sizeof(retry_a4),
                                            odcid_a4, sizeof(odcid_a4) )==FD_SLOW_RETRY_OK );
  FD_TEST( rpkt.scid.len==8UL );
  FD_TEST( 0==memcmp( rpkt.scid.buf, retry_a4 + 7, 8UL ) );
  FD_TEST( rpkt.token_len==5UL );
  FD_TEST( 0==memcmp( retry_a4 + rpkt.token_off, "token", 5UL ) );

  uchar mutated[ sizeof(retry_a4) ];
  fd_memcpy( mutated, retry_a4, sizeof(retry_a4) );
  for( ulong byte=0UL; byte<sizeof(mutated); byte++ ) {
    for( uint bit=0U; bit<8U; bit++ ) {
      mutated[ byte ] ^= (uchar)( 1U << bit );
      FD_TEST( fd_slow_retry_pkt_client_verify( &rpkt, mutated, sizeof(mutated),
                                                odcid_a4, sizeof(odcid_a4) )==FD_SLOW_RETRY_ERR_INVALID );
      mutated[ byte ] ^= (uchar)( 1U << bit );
    }
  }
}

FD_UNIT_TEST( token_roundtrip_and_cid_lengths ) {
  fd_slow_retry_t * r = make_retry();

  fd_slow_retry_bind_t bind = { .ip4 = 0x01020304U, .port = 4433U, .rscid = 0xfeedfacecafebeefUL };
  long   now   = 1000000000000L;
  long   ttl   = 5000000000L; /* 5 s */

  uchar const odcid8[ 8 ] = { 1, 2, 3, 4, 5, 6, 7, 8 };
  uchar tok0[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok0, &bind, odcid8, 8UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );

  fd_slow_cid_t out_odcid = { .len = 99U };
  FD_TEST( fd_slow_retry_token_check( r, tok0, sizeof(tok0), &bind,
                                       now + 1000L, ttl, &out_odcid )==FD_SLOW_RETRY_OK );
  FD_TEST( out_odcid.len==8UL );
  FD_TEST( 0==memcmp( out_odcid.buf, odcid8, 8UL ) );

  /* Zero-length ODCID with NULL pointer */
  uchar tok1[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok1, &bind, NULL, 0UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );
  /* Nonce must advance across mints */
  FD_TEST( 0!=memcmp( tok0 + 2, tok1 + 2, FD_SLOW_RETRY_NONCE_SZ ) );

  FD_TEST( fd_slow_retry_token_check( r, tok1, sizeof(tok1), &bind,
                                       now, ttl, &out_odcid )==FD_SLOW_RETRY_OK );
  FD_TEST( out_odcid.len==0UL );

  uchar odcid20[ 20 ];
  for( ulong i=0UL; i<20UL; i++ ) odcid20[ i ] = (uchar)( 0xa0U + i );
  uchar tok2[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok2, &bind, odcid20, 20UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );
  FD_TEST( fd_slow_retry_token_check( r, tok2, sizeof(tok2), &bind,
                                       now + ttl - 1L, ttl, &out_odcid )==FD_SLOW_RETRY_OK );
  FD_TEST( out_odcid.len==20UL );
  FD_TEST( 0==memcmp( out_odcid.buf, odcid20, 20UL ) );

  FD_TEST( fd_slow_retry_token_mint( r, tok2, &bind, odcid20, 21UL, now, ttl )==0UL );
  FD_TEST( fd_slow_retry_token_mint( r, tok2, &bind, odcid20, 8UL, now, 0L )==0UL );
  FD_TEST( fd_slow_retry_token_mint( r, tok2, &bind, odcid20, 8UL, now, -1L )==0UL );
  FD_TEST( fd_slow_retry_token_mint( r, tok2, &bind, odcid20, 8UL, LONG_MAX - 10L, 100L )==0UL );

  fd_slow_retry_fini( r );
}

FD_UNIT_TEST( token_expiration_and_future ) {
  fd_slow_retry_t * r = make_retry();

  fd_slow_retry_bind_t bind = { .ip4 = 0x7f000001U, .port = 9000U, .rscid = 0x1122334455667788UL };
  uchar  odcid[ 8 ] = { 9, 8, 7, 6, 5, 4, 3, 2 };
  long   t0    = 50000000000L;
  long   ttl   = 3000000000L;

  uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok, &bind, odcid, 8UL, t0, ttl )==FD_SLOW_RETRY_TOKEN_SZ );

  /* Future-dated tokens must fail without updating Bloom */
  FD_TEST( verify_token( r, tok, sizeof(tok), &bind,
                                       t0 - 1L, ttl )==FD_SLOW_RETRY_ERR_INVALID );
  FD_TEST( verify_token( r, tok, sizeof(tok), &bind,
                                       0L, ttl )==FD_SLOW_RETRY_ERR_INVALID );

  /* Excess TTL must fail without updating Bloom */
  FD_TEST( verify_token( r, tok, sizeof(tok), &bind,
                                       t0, ttl - 1L )==FD_SLOW_RETRY_ERR_INVALID );

  /* Expired tokens must fail without updating Bloom */
  FD_TEST( verify_token( r, tok, sizeof(tok), &bind,
                                       t0 + ttl, ttl )==FD_SLOW_RETRY_ERR_EXPIRED );
  FD_TEST( verify_token( r, tok, sizeof(tok), &bind,
                                       LONG_MAX, ttl )==FD_SLOW_RETRY_ERR_EXPIRED );

  /* Token still verifies, confirming prior failures left Bloom clean */
  FD_TEST( verify_token( r, tok, sizeof(tok), &bind,
                                       t0 + ttl - 1L, ttl )==FD_SLOW_RETRY_OK );

  FD_TEST( verify_token( r, tok, sizeof(tok), &bind,
                                       t0 + ttl - 1L, ttl )==FD_SLOW_RETRY_ERR_REPLAY );

  fd_slow_retry_fini( r );
}

FD_UNIT_TEST( token_binding_and_malleability ) {
  fd_slow_retry_t * r = make_retry();

  fd_slow_retry_bind_t bind = { .ip4 = 0x0a000105U, .port = 12345U, .rscid = 0xaabbccddeeff0011UL };
  uchar  odcid[ 12 ] = { 1, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144 };
  long   t0    = 1000000L;
  long   ttl   = 5000000L;

  uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok, &bind, odcid, 12UL, t0, ttl )==FD_SLOW_RETRY_TOKEN_SZ );

  FD_TEST( verify_token( r, tok, sizeof(tok), &(fd_slow_retry_bind_t){ bind.ip4 ^ 1U, bind.port, bind.rscid }, t0, ttl )==FD_SLOW_RETRY_ERR_INVALID );
  FD_TEST( verify_token( r, tok, sizeof(tok), &(fd_slow_retry_bind_t){ bind.ip4, (ushort)(bind.port + 1U), bind.rscid }, t0, ttl )==FD_SLOW_RETRY_ERR_INVALID );
  FD_TEST( verify_token( r, tok, sizeof(tok), &(fd_slow_retry_bind_t){ bind.ip4, bind.port, bind.rscid ^ 1UL }, t0, ttl )==FD_SLOW_RETRY_ERR_INVALID );
  FD_TEST( verify_token( r, tok, sizeof(tok) - 1UL, &bind, t0, ttl )==FD_SLOW_RETRY_ERR_INVALID );
  FD_TEST( verify_token( r, tok, 0UL, &bind, t0, ttl )==FD_SLOW_RETRY_ERR_INVALID );

  for( ulong byte=0UL; byte<sizeof(tok); byte++ ) {
    for( uint bit=0U; bit<8U; bit++ ) {
      tok[ byte ] ^= (uchar)( 1U << bit );
      FD_TEST( verify_token( r, tok, sizeof(tok), &bind,
                                           t0 + 100L, ttl )==FD_SLOW_RETRY_ERR_INVALID );
      tok[ byte ] ^= (uchar)( 1U << bit );
    }
  }

  FD_TEST( verify_token( r, tok, sizeof(tok), &bind,
                                       t0 + 100L, ttl )==FD_SLOW_RETRY_OK );

  fd_slow_retry_fini( r );
}

FD_UNIT_TEST( anti_replay_bloom ) {
  fd_slow_retry_t * r = make_retry();

  long   now = 1000000L;
  long   ttl = 10000000L;
  uchar  odcid[ 8 ] = { 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04 };

  ulong fp_cnt = 0UL;
  ulong total  = 2000UL;
  for( ulong i=0UL; i<total; i++ ) {
    uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
    fd_slow_retry_bind_t bind = { .ip4 = 0xc0a80101U, .port = 5555U, .rscid = 0x100000UL + i };
    FD_TEST( fd_slow_retry_token_mint( r, tok, &bind, odcid, 8UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );

    int rc = verify_token( r, tok, sizeof(tok), &bind, now, ttl );
    if( rc==FD_SLOW_RETRY_ERR_REPLAY ) {
      fp_cnt++;
    } else {
      FD_TEST( rc==FD_SLOW_RETRY_OK );
    }

    FD_TEST( verify_token( r, tok, sizeof(tok), &bind,
                                         now, ttl )==FD_SLOW_RETRY_ERR_REPLAY );
  }

  /* Expected false-positive rate over 2000 entries is well below 1% */
  FD_TEST( fp_cnt < 20UL );

  fd_slow_retry_fini( r );
}

FD_UNIT_TEST( key_rotation_grace_period ) {
  fd_slow_retry_t * r = make_retry();

  fd_slow_retry_bind_t bind = { .ip4 = 0x08080808U, .port = 443U, .rscid = 0x5555555555555555UL };
  uchar  odcid[ 8 ] = { 10, 20, 30, 40, 50, 60, 70, 80 };
  long   now   = 1000000L;
  long   ttl   = 60000000000L;

  uchar tok_e0_a[ FD_SLOW_RETRY_TOKEN_SZ ];
  uchar tok_e0_b[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok_e0_a, &bind, odcid, 8UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );
  FD_TEST( fd_slow_retry_token_mint( r, tok_e0_b, &bind, odcid, 8UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );

  fd_slow_retry_rotate( r, &k_secret1, now );

  uchar tok_e1_a[ FD_SLOW_RETRY_TOKEN_SZ ];
  uchar tok_e1_b[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok_e1_a, &bind, odcid, 8UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );
  FD_TEST( fd_slow_retry_token_mint( r, tok_e1_b, &bind, odcid, 8UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );

  /* Epoch 0 remains valid during the one-slot grace period */
  FD_TEST( verify_token( r, tok_e0_a, sizeof(tok_e0_a), &bind, now, ttl )==FD_SLOW_RETRY_OK );
  FD_TEST( verify_token( r, tok_e0_a, sizeof(tok_e0_a), &bind, now, ttl )==FD_SLOW_RETRY_ERR_REPLAY );

  FD_TEST( verify_token( r, tok_e1_a, sizeof(tok_e1_a), &bind, now, ttl )==FD_SLOW_RETRY_OK );
  FD_TEST( verify_token( r, tok_e1_a, sizeof(tok_e1_a), &bind, now, ttl )==FD_SLOW_RETRY_ERR_REPLAY );

  /* Rotating to epoch 2 retires epoch 0 */
  fd_slow_retry_rotate( r, &k_secret2, now );

  uchar tok_e2[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok_e2, &bind, odcid, 8UL, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );

  FD_TEST( verify_token( r, tok_e0_b, sizeof(tok_e0_b), &bind, now, ttl )==FD_SLOW_RETRY_ERR_INVALID );
  FD_TEST( verify_token( r, tok_e1_b, sizeof(tok_e1_b), &bind, now, ttl )==FD_SLOW_RETRY_OK );
  FD_TEST( verify_token( r, tok_e2,   sizeof(tok_e2),   &bind, now, ttl )==FD_SLOW_RETRY_OK );

  fd_slow_retry_fini( r );
}

FD_UNIT_TEST( full_retry_pkt_roundtrip ) {
  fd_slow_retry_t * r = make_retry();

  fd_slow_retry_bind_t bind = { .ip4 = 0x0b0c0d0eU, .port = 8000U, .rscid = 0x0102030405060708UL };
  long   now   = 1000000000L;
  long   ttl   = 5000000000L;
  fd_slow_long_pkt_t ipkt = {
    .dcid = { .len =  9U, .buf = { 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9 } },
    .scid = { .len = 10U, .buf = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa } }
  };

  uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok, &bind, ipkt.dcid.buf, ipkt.dcid.len, now, ttl )==FD_SLOW_RETRY_TOKEN_SZ );
  uchar pkt[ 256 ];
  ulong pkt_sz = fd_slow_enc_retry_pkt( pkt, sizeof(pkt), &ipkt, (uchar const *)&bind.rscid, 8UL, tok, sizeof(tok) );
  FD_TEST( pkt_sz == 1UL + 4UL + 1UL + 10UL + 1UL + 8UL + FD_SLOW_RETRY_TOKEN_SZ + FD_SLOW_TAG_SZ );

  fd_slow_long_pkt_t rpkt;
  FD_TEST( fd_slow_retry_pkt_client_verify( &rpkt, pkt, pkt_sz, ipkt.dcid.buf, ipkt.dcid.len )==FD_SLOW_RETRY_OK );
  FD_TEST( rpkt.scid.len==8UL );
  FD_TEST( FD_LOAD( ulong, rpkt.scid.buf )==bind.rscid );
  FD_TEST( rpkt.token_len==FD_SLOW_RETRY_TOKEN_SZ );

  fd_slow_cid_t out_odcid;
  FD_TEST( fd_slow_retry_token_check( r, pkt + rpkt.token_off, rpkt.token_len, &bind,
                                      now + 50000L, ttl, &out_odcid )==FD_SLOW_RETRY_OK );
  FD_TEST( out_odcid.len==ipkt.dcid.len );
  FD_TEST( 0==memcmp( out_odcid.buf, ipkt.dcid.buf, ipkt.dcid.len ) );

  /* Output buffer too small */
  FD_TEST( fd_slow_enc_retry_pkt( pkt, pkt_sz - 1UL, &ipkt, (uchar const *)&bind.rscid, 8UL, tok, sizeof(tok) )==0UL );

  fd_slow_retry_fini( r );
}

/* Retry packets with a valid integrity tag that the client must reject */

FD_UNIT_TEST( client_rejects_empty_token_and_same_cid ) {
  static struct {
    uchar odcid_len;
    uchar scid_len;
    uchar token_len;
    int   expected;
  } const cases[ 4 ] = {
    { 8U, 0U, 5U, FD_SLOW_RETRY_OK          },
    { 9U, 8U, 0U, FD_SLOW_RETRY_ERR_INVALID }, /* RFC 9000 Section 17.2.5: empty token */
    { 8U, 8U, 5U, FD_SLOW_RETRY_ERR_INVALID }, /* RFC 9000 Section 17.2.5.2: SCID matches ODCID */
    { 0U, 0U, 5U, FD_SLOW_RETRY_ERR_INVALID }  /* both zero-length */
  };
  static uchar const cid[ 9 ] = { 0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44, 0x55 };

  for( ulong i=0UL; i<4UL; i++ ) {
    ulong scid_len  = cases[ i ].scid_len;
    ulong no_tag_sz = 7UL + scid_len + cases[ i ].token_len;
    uchar pkt[ 64 ] = { 0xf0, 0, 0, 0, 1, 0, cases[ i ].scid_len };
    fd_memcpy( pkt + 7, cid, scid_len );
    fd_memcpy( pkt + 7 + scid_len, "token", cases[ i ].token_len );
    fd_slow_retry_integrity_tag( pkt + no_tag_sz, cid, cases[ i ].odcid_len, pkt, no_tag_sz );
    fd_slow_long_pkt_t rpkt;
    FD_TEST( fd_slow_retry_pkt_client_verify( &rpkt, pkt, no_tag_sz + FD_SLOW_TAG_SZ,
                                              cid, cases[ i ].odcid_len )==cases[ i ].expected );
  }
}

FD_UNIT_TEST( counter_exhaustion_prevents_nonce_reuse ) {
  fd_slow_retry_t * r = make_retry();
  fd_slow_retry_bind_t bind = { .ip4 = 0x01010101U, .port = 1234U, .rscid = 42UL };
  long t = 100L;
  FD_TEST( fd_slow_retry_needs_rotate( r, t )==0 );

  /* Bloom saturation triggers rotation */
  r->slots[ r->cur_slot ].bloom_cnt = FD_SLOW_RETRY_BLOOM_ROTATE_THRES - 1UL;
  FD_TEST( fd_slow_retry_needs_rotate( r, t )==0 );
  uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
  uchar odcid[ 8 ] = { 1, 2, 3, 4, 5, 6, 7, 8 };
  FD_TEST( fd_slow_retry_token_mint( r, tok, &bind, odcid, 8UL, t, 1000L )==FD_SLOW_RETRY_TOKEN_SZ );
  FD_TEST( verify_token( r, tok, sizeof(tok), &bind, t, 1000L )==FD_SLOW_RETRY_OK );
  FD_TEST( r->slots[ r->cur_slot ].bloom_cnt==FD_SLOW_RETRY_BLOOM_ROTATE_THRES );
  FD_TEST( fd_slow_retry_needs_rotate( r, t )==1 );

  fd_slow_retry_rotate( r, &k_secret1, t );
  FD_TEST( r->slots[ r->cur_slot ].bloom_cnt==0UL );
  FD_TEST( fd_slow_retry_needs_rotate( r, t )==0 );

  /* Nonce counter threshold triggers rotation */
  r->slots[ r->cur_slot ].counter = FD_SLOW_RETRY_COUNTER_ROTATE_THRES;
  FD_TEST( fd_slow_retry_needs_rotate( r, t )==1 );

  /* Hard counter exhaustion prevents nonce wrap */
  r->slots[ r->cur_slot ].counter = ULONG_MAX - 1UL;

  /* Final counter value succeeds once; the next mint must fail */
  FD_TEST( fd_slow_retry_token_mint( r, tok, &bind, odcid, 8UL, t, 1000L )==FD_SLOW_RETRY_TOKEN_SZ );
  FD_TEST( fd_slow_retry_token_mint( r, tok, &bind, odcid, 8UL, t, 1000L )==0UL );
  FD_TEST( fd_slow_retry_needs_rotate( r, t )==1 );

  fd_slow_retry_rotate( r, &k_secret2, t );
  FD_TEST( fd_slow_retry_needs_rotate( r, t )==0 );
  FD_TEST( fd_slow_retry_token_mint( r, tok, &bind, odcid, 8UL, t, 1000L )==FD_SLOW_RETRY_TOKEN_SZ );

  fd_slow_retry_fini( r );
}

FD_UNIT_TEST( two_phase_check_commit_and_min_rotate_interval ) {
  FD_TEST( FD_SLOW_RETRY_BLOOM_WORDS == 8192UL );
  FD_TEST( FD_SLOW_RETRY_BLOOM_BITS  == 524288UL );
  FD_TEST( FD_SLOW_RETRY_BLOOM_ROTATE_THRES == 32768UL );

  fd_slow_retry_t * r = make_retry();
  fd_slow_retry_bind_t bind = { .ip4 = 0x0a000001U, .port = 4321U, .rscid = 0x1122334455667788UL };
  uchar  odcid[ 8 ] = { 9, 8, 7, 6, 5, 4, 3, 2 };
  long   t0    = 10000000000L;
  long   ttl   = 5000000000L;

  uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
  FD_TEST( fd_slow_retry_token_mint( r, tok, &bind, odcid, 8UL, t0, ttl ) == FD_SLOW_RETRY_TOKEN_SZ );

  /* Check is read-only and leaves Bloom state untouched */
  fd_slow_cid_t got_odcid = { 0 };
  FD_TEST( fd_slow_retry_token_check( r, tok, sizeof(tok), &bind, t0, ttl,
                                      &got_odcid ) == FD_SLOW_RETRY_OK );
  FD_TEST( got_odcid.len == 8UL );
  FD_TEST( memcmp( got_odcid.buf, odcid, 8UL ) == 0 );
  FD_TEST( r->slots[ r->cur_slot ].bloom_cnt == 0UL );

  /* Repeated check before commit still succeeds */
  FD_TEST( fd_slow_retry_token_check( r, tok, sizeof(tok), &bind, t0, ttl, &got_odcid ) == FD_SLOW_RETRY_OK );
  FD_TEST( r->slots[ r->cur_slot ].bloom_cnt == 0UL );

  fd_slow_retry_token_commit( r, tok );
  FD_TEST( r->slots[ r->cur_slot ].bloom_cnt == 1UL );

  FD_TEST( fd_slow_retry_token_check( r, tok, sizeof(tok), &bind, t0, ttl, &got_odcid ) == FD_SLOW_RETRY_ERR_REPLAY );

  /* First rotation is allowed immediately while the prior slot is unused */
  r->slots[ r->cur_slot ].bloom_cnt = FD_SLOW_RETRY_BLOOM_ROTATE_THRES;
  FD_TEST( fd_slow_retry_needs_rotate( r, t0 ) == 1 );
  fd_slow_retry_rotate( r, &k_secret1, t0 );
  FD_TEST( r->last_rotate_ts == t0 );

  /* Bloom saturation must not rotate again within the minimum interval */
  r->slots[ r->cur_slot ].bloom_cnt = FD_SLOW_RETRY_BLOOM_ROTATE_THRES;
  FD_TEST( fd_slow_retry_needs_rotate( r, t0 ) == 0 );
  FD_TEST( fd_slow_retry_needs_rotate( r, t0 + 1000000000L ) == 0 );
  FD_TEST( fd_slow_retry_needs_rotate( r, t0 + FD_SLOW_RETRY_MIN_ROTATE_NS - 1L ) == 0 );

  FD_TEST( fd_slow_retry_needs_rotate( r, t0 + FD_SLOW_RETRY_MIN_ROTATE_NS ) == 1 );

  /* Counter threshold still forces immediate rotation */
  r->slots[ r->cur_slot ].counter = FD_SLOW_RETRY_COUNTER_ROTATE_THRES;
  FD_TEST( fd_slow_retry_needs_rotate( r, t0 + 1L ) == 1 );

  /* Cached Retry Integrity Tag schedule is deterministic across calls */
  uchar tag1[ FD_SLOW_TAG_SZ ];
  uchar tag2[ FD_SLOW_TAG_SZ ];
  uchar sample[ 32 ];
  for( ulong i=0UL; i<sizeof(sample); i++ ) sample[ i ] = (uchar)i;
  fd_slow_retry_integrity_tag( tag1, odcid, 8UL, sample, sizeof(sample) );
  fd_slow_retry_integrity_tag( tag2, odcid, 8UL, sample, sizeof(sample) );
  FD_TEST( memcmp( tag1, tag2, FD_SLOW_TAG_SZ ) == 0 );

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
