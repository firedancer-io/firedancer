/* fuzz_slow_crypto.c -- Fuzzer for QUIC packet crypto, keys, and packet numbers */

#include "fuzz_slow_common.h"
#include "fd_slow_crypto.h"
#include "fd_slow_key.h"
#include "fd_slow_pkt.h"

static uchar g_plain [ FD_SLOW_PKT_SZ_MAX + 64UL ];
static uchar g_enc1  [ FD_SLOW_PKT_SZ_MAX + 64UL ];
static uchar g_enc2  [ FD_SLOW_PKT_SZ_MAX + 64UL ];
static uchar g_dec   [ FD_SLOW_PKT_SZ_MAX + 64UL ];

static int
is_all_zero( uchar const * p,
             ulong         sz ) {
  for( ulong i=0UL; i<sz; i++ ) {
    if( p[ i ] != 0U ) return 0;
  }
  return 1;
}

static void
fuzz_pn_decode( uchar const * data,
                ulong         size ) {
  if( size < 17UL ) return;

  ulong largest_pn = FD_LOAD( ulong, data );
  ulong trunc_pn   = FD_LOAD( ulong, data + 8UL );
  uint  raw_len    = data[ 16 ];

  ulong res_raw = fd_slow_pn_decode( largest_pn, trunc_pn, raw_len );
  FD_TEST( res_raw == FD_SLOW_PN_NONE || res_raw <= FD_SLOW_PN_MAX );

  uint  len = 1U + (raw_len & 3U);
  ulong res = fd_slow_pn_decode( largest_pn, trunc_pn, len );
  FD_TEST( res == FD_SLOW_PN_NONE || res <= FD_SLOW_PN_MAX );

  ulong res_none = fd_slow_pn_decode( FD_SLOW_PN_NONE, trunc_pn, len );
  FD_TEST( res_none == FD_SLOW_PN_NONE || res_none <= FD_SLOW_PN_MAX );

  /* Roundtrip check inside the 32-bit half-window */
  ulong base_pn = (raw_len & 4U) ? FD_SLOW_PN_NONE : (largest_pn & FD_SLOW_PN_MAX);
  ulong delta   = trunc_pn & ((1UL << 30) - 1UL);
  ulong target_pn;
  if( base_pn == FD_SLOW_PN_NONE ) {
    target_pn = delta;
  } else if( base_pn <= FD_SLOW_PN_MAX - delta ) {
    target_pn = base_pn + delta;
  } else {
    target_pn = FD_SLOW_PN_MAX;
    base_pn   = target_pn - delta;
  }

  uint pn_len = fd_slow_pn_enc_len( target_pn, base_pn );
  FD_TEST( pn_len >= 1U );
  FD_TEST( pn_len <= 4U );
  uchar pn_buf[ 4 ] = { 0 };
  fd_slow_pn_write( pn_buf, target_pn, pn_len );
  ulong read_back = fd_slow_pn_read( pn_buf, pn_len );
  ulong decoded   = fd_slow_pn_decode( base_pn, read_back, pn_len );
  FD_TEST( decoded == target_pn );
  FD_FUZZ_MUST_BE_COVERED;
}

static void
fuzz_key_derivation( uchar const * data,
                     ulong         size ) {
  ulong cid_sz = size > 24UL ? 24UL : size;
  uchar init_sec[ FD_SLOW_SECRET_SZ ];
  uchar cli_sec [ FD_SLOW_SECRET_SZ ];
  uchar srv_sec [ FD_SLOW_SECRET_SZ ];
  uchar ku_sec  [ FD_SLOW_SECRET_SZ ];

  fd_slow_initial_secret( init_sec, data, cid_sz );
  fd_slow_initial_client_secret( cli_sec, init_sec );
  fd_slow_initial_server_secret( srv_sec, init_sec );
  fd_slow_secret_update( ku_sec, srv_sec );

  uchar k1 [ FD_SLOW_KEY_SZ ];
  uchar iv1[ FD_SLOW_IV_SZ  ];
  uchar hp1[ FD_SLOW_KEY_SZ ];
  uchar k2 [ FD_SLOW_KEY_SZ ];
  uchar iv2[ FD_SLOW_IV_SZ  ];
  fd_slow_key_derive( k1, iv1, hp1, cli_sec );
  fd_slow_key_derive( k2, iv2, NULL, cli_sec );
  FD_TEST( memcmp( k1, k2, FD_SLOW_KEY_SZ ) == 0 );
  FD_TEST( memcmp( iv1, iv2, FD_SLOW_IV_SZ ) == 0 );

  uchar ku_k [ FD_SLOW_KEY_SZ ];
  uchar ku_iv[ FD_SLOW_IV_SZ  ];
  fd_slow_key_derive( ku_k, ku_iv, NULL, ku_sec );

  fd_slow_key_t key[ 1 ];
  fd_slow_key_init( key, srv_sec );
  fd_slow_key_t key_next[ 1 ] = { *key };
  key_next->aead_cnt = 7UL;
  fd_slow_key_update( key_next, ku_sec );

  /* RFC 9001 Section 6.1: header protection key stays fixed on Key Update. */
  FD_TEST( memcmp( key_next->hp, key->hp, FD_SLOW_KEY_SZ ) == 0 );
  FD_TEST( memcmp( key_next->pkt, ku_k, FD_SLOW_KEY_SZ ) == 0 );
  FD_TEST( memcmp( key_next->iv,  ku_iv, FD_SLOW_IV_SZ ) == 0 );
  FD_TEST( key_next->aead_cnt == 0UL );

  fd_slow_key_fini( key );
  fd_slow_key_fini( key_next );
  fd_memzero_explicit( init_sec, sizeof(init_sec) );
  fd_memzero_explicit( cli_sec,  sizeof(cli_sec)  );
  fd_memzero_explicit( srv_sec,  sizeof(srv_sec)  );
  fd_memzero_explicit( ku_sec,   sizeof(ku_sec)   );
  FD_FUZZ_MUST_BE_COVERED;
}

/* synth_plain_pkt writes an unprotected packet to g_plain and returns
   its size, which may be too small for its header.  tile_body repeats
   the body bytes up to sz_sel to reach large packet sizes from short
   fuzzer inputs. */

static ulong
synth_plain_pkt( uchar const * body,
                 ulong         body_sz,
                 int           tile_body,
                 ulong         sz_sel,
                 uchar         h0,
                 ulong         pktnum_off,
                 ulong         pktnum ) {
  ulong pkt_sz = fd_ulong_min( tile_body ? sz_sel : body_sz, FD_SLOW_PKT_SZ_MAX );
  for( ulong i=0UL; i<pkt_sz; i++ ) g_plain[ i ] = body_sz ? body[ i % body_sz ] : h0;
  uint pn_len = fd_slow_h0_pktnum_len( h0 );
  if( pkt_sz >= pktnum_off + pn_len ) {
    g_plain[ 0 ] = h0;
    fd_slow_pn_write( g_plain + pktnum_off, pktnum, pn_len );
  }
  return pkt_sz;
}

/* test_open_fails checks that pkt, which has its header protection
   removed, fails to authenticate, and that this wipes only the payload.
   pkt is unchanged on return. */

static void
test_open_fails( uchar const *         pkt,
                 ulong                 pkt_sz,
                 ulong                 pktnum_off,
                 ulong                 pktnum,
                 fd_slow_key_t const * key ) {
  ulong hdr_sz   = pktnum_off + fd_slow_h0_pktnum_len( pkt[ 0 ] );
  int   in_bound = hdr_sz + FD_SLOW_TAG_SZ <= pkt_sz;
  ulong c_sz     = in_bound ? pkt_sz - hdr_sz - FD_SLOW_TAG_SZ : 0UL;

  fd_memcpy( g_dec, pkt, pkt_sz );
  FD_TEST( fd_slow_pkt_decrypt( g_dec, pkt_sz, pktnum_off, pktnum, key->pkt, key->iv ) == 0UL );
  if( !in_bound ) {
    FD_TEST( memcmp( g_dec, pkt, pkt_sz ) == 0 );
    return;
  }
  FD_TEST( memcmp( g_dec, pkt, hdr_sz ) == 0 );
  FD_TEST( is_all_zero( g_dec + hdr_sz, c_sz ) );
  FD_TEST( memcmp( g_dec + hdr_sz + c_sz, pkt + hdr_sz + c_sz, FD_SLOW_TAG_SZ ) == 0 );
}

/* test_open_ok checks that pkt decrypts to g_plain. */

static void
test_open_ok( uchar const *         pkt,
              ulong                 pkt_sz,
              ulong                 pktnum_off,
              ulong                 pktnum,
              fd_slow_key_t const * key ) {
  ulong plain_sz = pkt_sz - FD_SLOW_TAG_SZ;
  fd_memcpy( g_dec, pkt, pkt_sz );
  FD_TEST( fd_slow_pkt_decrypt( g_dec, pkt_sz, pktnum_off, pktnum, key->pkt, key->iv ) == plain_sz );
  FD_TEST( memcmp( g_dec, g_plain, plain_sz ) == 0 );
}

static void
fuzz_crypto_roundtrip_and_trial( uchar const * data,
                                 ulong         size,
                                 int           synth_large ) {
  if( size < 48UL ) return;

  ulong pktnum     = FD_LOAD( ulong, data + 32UL ) & FD_SLOW_PN_MAX;
  ulong hdr_sel    = FD_LOAD( ushort, data + 40UL );
  ulong sz_sel     = FD_LOAD( ushort, data + 42UL );
  ulong flip_sel   = FD_LOAD( ushort, data + 44UL );
  uchar flags      = data[ 46 ];
  uchar h0         = data[ 47 ];
  ulong pktnum_off = 1UL + (hdr_sel % 48UL);
  if( flags & 1U ) {
    h0         = (uchar)( h0 & ~0x03U );
    pktnum_off = 1UL;
  }
  ulong hdr_sz = pktnum_off + fd_slow_h0_pktnum_len( h0 );
  ulong pkt_sz = synth_plain_pkt( data + 48UL, size - 48UL, synth_large, sz_sel, h0, pktnum_off, pktnum );

  uchar next_secret[ FD_SLOW_SECRET_SZ ];
  fd_slow_secret_update( next_secret, data );
  fd_slow_key_t k_cur[ 1 ];
  fd_slow_key_init( k_cur, data );
  fd_slow_key_t k_next[ 1 ] = { *k_cur };
  fd_slow_key_update( k_next, next_secret );

  ulong out_max = (flags & 2U) ? pkt_sz : sizeof(g_enc1);
  ulong enc_sz  = fd_slow_pkt_encrypt_key( g_plain, pkt_sz, g_enc1, out_max, hdr_sz, pktnum, k_cur );
  if( enc_sz == 0UL ) {
    FD_TEST( k_cur->aead_cnt == 0UL );
    FD_FUZZ_MUST_BE_COVERED;
    return;
  }
  FD_TEST( enc_sz == pkt_sz + FD_SLOW_TAG_SZ );
  FD_TEST( enc_sz <= FD_SLOW_PKT_SZ_MAX );
  FD_TEST( k_cur->aead_cnt == 1UL );

  /* Verify in-place encryption matches out-of-place output */
  fd_memcpy( g_enc2, g_plain, pkt_sz );
  FD_TEST( fd_slow_pkt_encrypt_key( g_enc2, pkt_sz, g_enc2, sizeof(g_enc2), hdr_sz, pktnum, k_cur ) == enc_sz );
  FD_TEST( memcmp( g_enc2, g_enc1, enc_sz ) == 0 );

  FD_TEST( fd_slow_pkt_decrypt_hdr( g_enc1, enc_sz, pktnum_off, k_cur->hp ) == hdr_sz );
  FD_TEST( memcmp( g_enc1, g_plain, hdr_sz ) == 0 );

  /* Wrong key and wrong packet number */
  test_open_fails( g_enc1, enc_sz, pktnum_off, pktnum,                          k_next );
  test_open_fails( g_enc1, enc_sz, pktnum_off, (pktnum ^ 1UL) & FD_SLOW_PN_MAX, k_cur  );
  test_open_ok   ( g_enc1, enc_sz, pktnum_off, pktnum,                          k_cur  );

  /* Single-bit tamper check across header, ciphertext, or tag */
  g_enc1[ flip_sel % enc_sz ] ^= (uchar)( 1U << (flags & 7U) );
  test_open_fails( g_enc1, enc_sz, pktnum_off, pktnum, k_cur );

  /* Key-phase trial decrypt across a Key Update */
  FD_TEST( fd_slow_pkt_encrypt_key( g_plain, pkt_sz, g_enc1, sizeof(g_enc1), hdr_sz, pktnum, k_next ) == enc_sz );
  FD_TEST( fd_slow_pkt_decrypt_hdr( g_enc1, enc_sz, pktnum_off, k_cur->hp ) == hdr_sz );
  test_open_fails( g_enc1, enc_sz, pktnum_off, pktnum, k_cur  );
  test_open_ok   ( g_enc1, enc_sz, pktnum_off, pktnum, k_next );

  /* RFC 9001 Section 6.6 confidentiality limit */
  k_cur->aead_cnt = FD_SLOW_AEAD_CONF_LIMIT;
  FD_TEST( fd_slow_pkt_encrypt_key( g_plain, pkt_sz, g_enc2, sizeof(g_enc2), hdr_sz, pktnum, k_cur ) == 0UL );
  FD_FUZZ_MUST_BE_COVERED;
}

static void
fuzz_raw_bounds( uchar const * data,
                 ulong         size ) {
  if( size < 24UL ) return;

  ulong arg0   = FD_LOAD( ulong, data );
  ulong arg1   = FD_LOAD( ulong, data + 8UL );
  ulong arg2   = FD_LOAD( ulong, data + 16UL );
  uchar const * body = data + 24UL;
  ulong body_sz = size - 24UL;
  if( body_sz > FD_SLOW_PKT_SZ_MAX + 32UL ) body_sz = FD_SLOW_PKT_SZ_MAX + 32UL;

  fd_slow_key_t key[ 1 ] = {{ .pkt = { 0x11, 0x22, 0x33, 0x44 }, .iv = { 0x55, 0x66, 0x77, 0x88 }, .hp = { 0x11, 0x22, 0x33, 0x44 } }};

  ulong pkt_sz     = body_sz;
  ulong hdr_sz     = arg0 % (pkt_sz + 32UL);
  ulong pktnum_off = arg1 % (pkt_sz + 32UL);
  ulong out_max    = arg2 % (sizeof(g_enc1) + 1UL);
  ulong pktnum     = arg2;

  fd_memcpy( g_plain, body, pkt_sz );
  (void)fd_slow_pkt_encrypt_key( g_plain, pkt_sz, g_enc1, out_max, hdr_sz, pktnum, key );

  fd_memcpy( g_enc2, body, pkt_sz );
  (void)fd_slow_pkt_decrypt_hdr( g_enc2, pkt_sz, pktnum_off, key->hp );

  if( pktnum_off >= 1UL && pktnum_off < pkt_sz && pkt_sz <= FD_SLOW_PKT_SZ_MAX && pktnum <= FD_SLOW_PN_MAX ) {
    fd_memcpy( g_dec, g_enc2, pkt_sz );
    if( !fd_slow_pkt_decrypt( g_dec, pkt_sz, pktnum_off, pktnum, key->pkt, key->iv ) ) {
      test_open_fails( g_enc2, pkt_sz, pktnum_off, pktnum, key );
    }
  } else {
    fd_memcpy( g_enc1, g_enc2, pkt_sz );
    FD_TEST( fd_slow_pkt_decrypt( g_enc2, pkt_sz, pktnum_off, pktnum, key->pkt, key->iv ) == 0UL );
    FD_TEST( memcmp( g_enc2, g_enc1, pkt_sz ) == 0 );
  }

  /* Oversized packet rejection */
  FD_TEST( fd_slow_pkt_encrypt_key( g_plain, FD_SLOW_PKT_SZ_MAX - FD_SLOW_TAG_SZ + 1UL,
                                    g_enc1, sizeof(g_enc1), 10UL, 0UL, key ) == 0UL );
  FD_TEST( fd_slow_pkt_decrypt_hdr( g_enc1, FD_SLOW_PKT_SZ_MAX + 1UL, 5UL, key->hp ) == 0UL );
  FD_TEST( fd_slow_pkt_decrypt( g_enc1, FD_SLOW_PKT_SZ_MAX + 1UL, 5UL, 0UL, key->pkt, key->iv ) == 0UL );
  FD_FUZZ_MUST_BE_COVERED;
}

int
LLVMFuzzerTestOneInput( uchar const * data,
                        ulong         size ) {
  if( !size ) return 0;

  uchar mode = data[ 0 ] & 3U;
  uchar const * sub    = data + 1UL;
  ulong         sub_sz = size - 1UL;

  switch( mode ) {
  case 0U:
    fuzz_crypto_roundtrip_and_trial( sub, sub_sz, 0 );
    break;
  case 1U:
    fuzz_crypto_roundtrip_and_trial( sub, sub_sz, 1 );
    break;
  case 2U:
    fuzz_raw_bounds( sub, sub_sz );
    fuzz_pn_decode( sub, sub_sz );
    break;
  default:
    fuzz_key_derivation( sub, sub_sz );
    fuzz_pn_decode( sub, sub_sz );
    break;
  }

  FD_FUZZ_MUST_BE_COVERED;
  return 0;
}
