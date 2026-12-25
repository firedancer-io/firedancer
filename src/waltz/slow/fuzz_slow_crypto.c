#include "fuzz_slow_common.h"
#include "fd_slow_crypto.h"
#include "fd_slow_key.h"
#include "fd_slow_pkt.h"

static uchar g_plain [ FD_SLOW_PKT_SZ_MAX + 64UL ];
static uchar g_enc1  [ FD_SLOW_PKT_SZ_MAX + 64UL ];
static uchar g_enc2  [ FD_SLOW_PKT_SZ_MAX + 64UL ];
static uchar g_snap  [ FD_SLOW_PKT_SZ_MAX + 64UL ];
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

  ulong largest_pn = read_u64_le( data );
  ulong trunc_pn   = read_u64_le( data + 8UL );
  uint  raw_nbits  = data[ 16 ];

  /* Test arbitrary raw nbits (including invalid values) */
  ulong res_raw = fd_slow_pn_decode( largest_pn, trunc_pn, raw_nbits );
  FD_TEST( res_raw == FD_SLOW_PN_NONE || res_raw <= FD_SLOW_PN_MAX );

  /* Test valid nbits {8, 16, 24, 32} */
  static uint const valid_nbits[ 4 ] = { 8U, 16U, 24U, 32U };
  uint nbits = valid_nbits[ raw_nbits & 3U ];
  ulong res = fd_slow_pn_decode( largest_pn, trunc_pn, nbits );
  FD_TEST( res == FD_SLOW_PN_NONE || res <= FD_SLOW_PN_MAX );

  /* Test FD_SLOW_PN_NONE largest_pn */
  ulong res_none = fd_slow_pn_decode( FD_SLOW_PN_NONE, trunc_pn, nbits );
  FD_TEST( res_none == FD_SLOW_PN_NONE || res_none <= FD_SLOW_PN_MAX );

  /* Roundtrip check for fd_slow_pn_enc_len / write / read / decode */
  ulong base_pn = (raw_nbits & 4U) ? FD_SLOW_PN_NONE : (largest_pn & FD_SLOW_PN_MAX);
  ulong delta   = trunc_pn & ((1UL << 30) - 1UL); /* < 2^30, well inside 32-bit half-window */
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
  ulong decoded   = fd_slow_pn_decode( base_pn, read_back, pn_len * 8U );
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
  fd_slow_key_derive_update( ku_k, ku_iv, ku_sec );

  fd_slow_key_t key[ 1 ];
  fd_slow_key_t key_next[ 1 ];
  fd_slow_key_init( key, srv_sec );
  fd_slow_key_update_pkt( key_next, ku_sec, key->hp );

  /* RFC 9001 §6.1: Header protection key is NEVER rotated on Key Update */
  FD_TEST( memcmp( key_next->hp, key->hp, FD_SLOW_KEY_SZ ) == 0 );
  FD_TEST( memcmp( key_next->pkt, ku_k, FD_SLOW_KEY_SZ ) == 0 );
  FD_TEST( memcmp( key_next->iv,  ku_iv, FD_SLOW_IV_SZ ) == 0 );
  FD_TEST( key_next->aead_cnt == 0UL );

  /* Verify in-place key update preserves hp as well */
  uchar saved_hp[ FD_SLOW_KEY_SZ ];
  fd_memcpy( saved_hp, key->hp, FD_SLOW_KEY_SZ );
  fd_slow_key_update_pkt( key, ku_sec, key->hp );
  FD_TEST( memcmp( key->hp, saved_hp, FD_SLOW_KEY_SZ ) == 0 );

  fd_slow_key_fini( key );
  fd_slow_key_fini( key_next );
  fd_slow_key_zero( init_sec, sizeof(init_sec) );
  fd_slow_key_zero( cli_sec,  sizeof(cli_sec)  );
  fd_slow_key_zero( srv_sec,  sizeof(srv_sec)  );
  fd_slow_key_zero( ku_sec,   sizeof(ku_sec)   );
  FD_FUZZ_MUST_BE_COVERED;
}

static void
fuzz_crypto_roundtrip_and_trial( uchar const * data,
                                 ulong         size,
                                 int           synth_large ) {
  if( size < 48UL ) return;

  uchar secret[ FD_SLOW_SECRET_SZ ];
  fd_memcpy( secret, data, FD_SLOW_SECRET_SZ );
  ulong pktnum_raw = read_u64_le( data + 32UL );
  ulong hdr_sel    = read_u16_le( data + 40UL );
  ulong sz_sel     = read_u16_le( data + 42UL );
  ulong flip_sel   = read_u16_le( data + 44UL );
  uchar flags      = data[ 46 ];
  uchar h0_seed    = data[ 47 ];

  uchar const * rest    = data + 48UL;
  ulong         rest_sz = size - 48UL;

  ulong pktnum = pktnum_raw & FD_SLOW_PN_MAX;
  ulong pkt_sz;
  if( synth_large ) {
    /* Exercise full 0..65535 range including >2048 large-buffer path and
       65535-16 max encryptable boundary */
    pkt_sz = (ulong)sz_sel;
    if( pkt_sz > FD_SLOW_PKT_SZ_MAX ) pkt_sz = FD_SLOW_PKT_SZ_MAX;
    if( rest_sz ) {
      for( ulong i=0UL; i<pkt_sz; i++ ) g_plain[ i ] = rest[ i % rest_sz ];
    } else {
      fd_memset( g_plain, (int)flags, pkt_sz );
    }
  } else {
    pkt_sz = rest_sz > FD_SLOW_PKT_SZ_MAX ? FD_SLOW_PKT_SZ_MAX : rest_sz;
    if( pkt_sz ) fd_memcpy( g_plain, rest, pkt_sz );
  }

  /* Pick header layout: support 0..20B DCID (hdr_sz down to 2B for 1-RTT) */
  uint  pn_len     = (uint)( h0_seed & 3U ) + 1U; /* 1..4 */
  ulong pktnum_off = 1UL + (hdr_sel % 48UL);
  if( flags & 1U ) {
    /* Force minimal 2-byte header case (0B DCID, 1B PN) */
    pn_len     = 1U;
    pktnum_off = 1UL;
  }
  ulong hdr_sz = pktnum_off + (ulong)pn_len;

  if( pkt_sz >= hdr_sz ) {
    g_plain[ 0 ] = (uchar)( (h0_seed & ~0x03U) | (pn_len - 1U) );
    fd_slow_pn_write( g_plain + pktnum_off, pktnum, pn_len );
  }

  /* Derive current & next (Key Update) keys */
  uchar next_secret[ FD_SLOW_SECRET_SZ ];
  fd_slow_secret_update( next_secret, secret );

  uchar pkt_key[ FD_SLOW_KEY_SZ ];
  uchar pkt_iv [ FD_SLOW_IV_SZ  ];
  uchar hp_key [ FD_SLOW_KEY_SZ ];
  fd_slow_key_derive( pkt_key, pkt_iv, hp_key, secret );

  fd_slow_key_t k_cur [ 1 ];
  fd_slow_key_t k_next[ 1 ];
  fd_slow_key_init( k_cur, secret );
  fd_slow_key_update_pkt( k_next, next_secret, k_cur->hp );

  ulong out_max = sizeof(g_enc1);
  if( flags & 2U ) {
    /* Occasionally test undersized out_max */
    out_max = pkt_sz;
  }

  ulong enc1_sz = fd_slow_pkt_encrypt(
      g_plain, pkt_sz, g_enc1, out_max, hdr_sz, pktnum, hp_key, pkt_key, pkt_iv );
  ulong enc2_sz = fd_slow_pkt_encrypt_key(
      g_plain, pkt_sz, g_enc2, out_max, hdr_sz, pktnum, k_cur );

  FD_TEST( enc1_sz == enc2_sz );

  if( enc1_sz == 0UL ) {
    /* Confirm expected rejection bounds */
    FD_TEST( k_cur->aead_cnt == 0UL );
    fd_slow_key_fini( k_cur );
    fd_slow_key_fini( k_next );
    FD_FUZZ_MUST_BE_COVERED;
    return;
  }

  FD_TEST( enc1_sz == pkt_sz + FD_SLOW_TAG_SZ );
  FD_TEST( enc1_sz <= FD_SLOW_PKT_SZ_MAX );
  FD_TEST( memcmp( g_enc1, g_enc2, enc1_sz ) == 0 );
  FD_TEST( k_cur->aead_cnt == 1UL );

  /* Verify in-place encryption produces identical output */
  fd_memcpy( g_dec, g_plain, pkt_sz );
  ulong enc_ip = fd_slow_pkt_encrypt(
      g_dec, pkt_sz, g_dec, sizeof(g_dec), hdr_sz, pktnum, hp_key, pkt_key, pkt_iv );
  FD_TEST( enc_ip == enc1_sz );
  FD_TEST( memcmp( g_dec, g_enc1, enc1_sz ) == 0 );

  /* Decrypt header and verify exact hdr_sz */
  ulong dec_hdr1 = fd_slow_pkt_decrypt_hdr( g_enc1, enc1_sz, pktnum_off, hp_key );
  ulong dec_hdr2 = fd_slow_pkt_decrypt_hdr( g_enc2, enc1_sz, pktnum_off, k_cur->hp );
  FD_TEST( dec_hdr1 == hdr_sz );
  FD_TEST( dec_hdr2 == hdr_sz );
  FD_TEST( memcmp( g_enc1, g_enc2, enc1_sz ) == 0 );
  FD_TEST( memcmp( g_enc1, g_plain, hdr_sz ) == 0 );

  /* Snapshot header-unprotected ciphertext for zeroization &
     non-clobbering checks */
  fd_memcpy( g_snap, g_enc1, enc1_sz );
  ulong c_sz = enc1_sz - hdr_sz - FD_SLOW_TAG_SZ;

  /* In-place trial decrypt with WRONG key (k_next) must fail and
     explicitly zeroize payload bytes while preserving header & tag */
  ulong wrong_ip = fd_slow_pkt_decrypt_key( g_enc1, enc1_sz, pktnum_off, pktnum, k_next );
  FD_TEST( wrong_ip == 0UL );
  FD_TEST( k_next->aead_cnt == 1UL );
  FD_TEST( memcmp( g_enc1, g_snap, hdr_sz ) == 0 );
  FD_TEST( is_all_zero( g_enc1 + hdr_sz, c_sz ) );
  FD_TEST( memcmp( g_enc1 + hdr_sz + c_sz, g_snap + hdr_sz + c_sz, FD_SLOW_TAG_SZ ) == 0 );

  fd_memcpy( g_enc1, g_snap, enc1_sz );
  ulong wrong_raw = fd_slow_pkt_decrypt( g_enc1, enc1_sz, pktnum_off, pktnum, k_next->pkt, k_next->iv );
  FD_TEST( wrong_raw == 0UL );
  FD_TEST( memcmp( g_enc1, g_snap, hdr_sz ) == 0 );
  FD_TEST( is_all_zero( g_enc1 + hdr_sz, c_sz ) );
  FD_TEST( memcmp( g_enc1 + hdr_sz + c_sz, g_snap + hdr_sz + c_sz, FD_SLOW_TAG_SZ ) == 0 );

  /* Out-of-place trial decrypt with wrong key must fail, preserve
     source ciphertext (g_snap), and wipe output payload */
  fd_memcpy( g_enc1, g_snap, enc1_sz );
  fd_memset( g_dec, 0xaa, pkt_sz );
  ulong wrong_out = fd_slow_pkt_decrypt_out( g_dec, sizeof(g_dec), g_enc1, enc1_sz, pktnum_off, pktnum, k_next->pkt, k_next->iv );
  FD_TEST( wrong_out == 0UL );
  FD_TEST( memcmp( g_enc1, g_snap, enc1_sz ) == 0 );
  FD_TEST( is_all_zero( g_dec + hdr_sz, c_sz ) );

  /* In-place trial decrypt with wrong pktnum must fail and zeroize payload */
  ulong bad_pn = (pktnum ^ 1UL) & FD_SLOW_PN_MAX;
  ulong wrong_pn = fd_slow_pkt_decrypt( g_enc1, enc1_sz, pktnum_off, bad_pn, pkt_key, pkt_iv );
  FD_TEST( wrong_pn == 0UL );
  FD_TEST( memcmp( g_enc1, g_snap, hdr_sz ) == 0 );
  FD_TEST( is_all_zero( g_enc1 + hdr_sz, c_sz ) );
  FD_TEST( memcmp( g_enc1 + hdr_sz + c_sz, g_snap + hdr_sz + c_sz, FD_SLOW_TAG_SZ ) == 0 );

  /* Restore g_enc1 from g_snap and decrypt with the RIGHT key */
  fd_memcpy( g_enc1, g_snap, enc1_sz );
  ulong ok_out = fd_slow_pkt_decrypt_out( g_dec, sizeof(g_dec), g_enc1, enc1_sz, pktnum_off, pktnum, pkt_key, pkt_iv );
  FD_TEST( ok_out == pkt_sz );
  FD_TEST( memcmp( g_dec, g_plain, pkt_sz ) == 0 );
  FD_TEST( memcmp( g_enc1, g_snap, enc1_sz ) == 0 );

  ulong ok_ip = fd_slow_pkt_decrypt( g_enc1, enc1_sz, pktnum_off, pktnum, pkt_key, pkt_iv );
  FD_TEST( ok_ip == pkt_sz );
  FD_TEST( memcmp( g_enc1, g_plain, pkt_sz ) == 0 );

  ulong ok_key_ip = fd_slow_pkt_decrypt_key( g_enc2, enc1_sz, pktnum_off, pktnum, k_cur );
  FD_TEST( ok_key_ip == pkt_sz );
  FD_TEST( memcmp( g_enc2, g_plain, pkt_sz ) == 0 );

  /* Bit-flip authentication check on g_snap: flipping any byte in
     header, ciphertext, or tag must fail.  Out-of-place leaves source
     unchanged; in-place zeroizes payload bytes when bounds pass. */
  fd_memcpy( g_enc1, g_snap, enc1_sz );
  ulong flip_idx = flip_sel % enc1_sz;
  g_enc1[ flip_idx ] ^= (uchar)( 1U << (flags & 7U) );
  fd_memcpy( g_enc2, g_enc1, enc1_sz );
  ulong tamper_out = fd_slow_pkt_decrypt_out( g_dec, sizeof(g_dec), g_enc2, enc1_sz, pktnum_off, pktnum, pkt_key, pkt_iv );
  FD_TEST( tamper_out == 0UL );
  FD_TEST( memcmp( g_enc2, g_enc1, enc1_sz ) == 0 );
  ulong tamper_res = fd_slow_pkt_decrypt( g_enc1, enc1_sz, pktnum_off, pktnum, pkt_key, pkt_iv );
  FD_TEST( tamper_res == 0UL );
  ulong tamper_pn_sz  = (ulong)fd_slow_h0_pktnum_len( g_enc2[ 0 ] ) + 1UL;
  ulong tamper_hdr_sz = pktnum_off + tamper_pn_sz;
  if( tamper_hdr_sz + FD_SLOW_TAG_SZ <= enc1_sz ) {
    ulong tamper_c_sz = enc1_sz - tamper_hdr_sz - FD_SLOW_TAG_SZ;
    FD_TEST( memcmp( g_enc1, g_enc2, tamper_hdr_sz ) == 0 );
    FD_TEST( is_all_zero( g_enc1 + tamper_hdr_sz, tamper_c_sz ) );
    FD_TEST( memcmp( g_enc1 + tamper_hdr_sz + tamper_c_sz,
                     g_enc2 + tamper_hdr_sz + tamper_c_sz, FD_SLOW_TAG_SZ ) == 0 );
  } else {
    FD_TEST( memcmp( g_enc1, g_enc2, enc1_sz ) == 0 );
  }

  /* Key-phase trial decrypt: encrypt under k_next, HP-unprotect using
     preserved hp key, fail out-of-place & in-place trial under k_cur,
     restore from g_snap, then succeed under k_next. */
  k_next->aead_cnt = 0UL;
  ulong ku_enc_sz = fd_slow_pkt_encrypt_key( g_plain, pkt_sz, g_enc1, sizeof(g_enc1), hdr_sz, pktnum, k_next );
  FD_TEST( ku_enc_sz == enc1_sz );
  ulong ku_hdr = fd_slow_pkt_decrypt_hdr( g_enc1, ku_enc_sz, pktnum_off, k_cur->hp );
  FD_TEST( ku_hdr == hdr_sz );
  fd_memcpy( g_snap, g_enc1, ku_enc_sz );
  fd_memset( g_dec, 0xaa, pkt_sz );
  FD_TEST( fd_slow_pkt_decrypt_out( g_dec, sizeof(g_dec), g_snap, ku_enc_sz, pktnum_off, pktnum, k_cur->pkt, k_cur->iv ) == 0UL );
  FD_TEST( memcmp( g_snap, g_enc1, ku_enc_sz ) == 0 );
  FD_TEST( is_all_zero( g_dec + hdr_sz, c_sz ) );
  FD_TEST( fd_slow_pkt_decrypt_key( g_enc1, ku_enc_sz, pktnum_off, pktnum, k_cur ) == 0UL );
  FD_TEST( memcmp( g_enc1, g_snap, hdr_sz ) == 0 );
  FD_TEST( is_all_zero( g_enc1 + hdr_sz, c_sz ) );
  FD_TEST( memcmp( g_enc1 + hdr_sz + c_sz, g_snap + hdr_sz + c_sz, FD_SLOW_TAG_SZ ) == 0 );
  fd_memcpy( g_enc1, g_snap, ku_enc_sz );
  FD_TEST( fd_slow_pkt_decrypt_key( g_enc1, ku_enc_sz, pktnum_off, pktnum, k_next ) == pkt_sz );
  FD_TEST( memcmp( g_enc1, g_plain, pkt_sz ) == 0 );

  /* RFC 9001 §6.6 AEAD limits */
  k_cur->aead_cnt = FD_SLOW_AEAD_CONF_LIMIT;
  FD_TEST( fd_slow_key_conf_limit_reached( k_cur ) );
  FD_TEST( fd_slow_pkt_encrypt_key( g_plain, pkt_sz, g_enc1, sizeof(g_enc1), hdr_sz, pktnum, k_cur ) == 0UL );

  k_cur->aead_cnt = FD_SLOW_AEAD_INTG_LIMIT;
  FD_TEST( fd_slow_key_intg_limit_reached( k_cur->aead_cnt ) );
  fd_memcpy( g_enc1, g_snap, ku_enc_sz );
  FD_TEST( fd_slow_pkt_decrypt_key( g_enc1, ku_enc_sz, pktnum_off, pktnum, k_cur ) == 0UL );
  FD_TEST( memcmp( g_enc1, g_snap, ku_enc_sz ) == 0 );

  fd_slow_key_fini( k_cur );
  fd_slow_key_fini( k_next );
  FD_FUZZ_MUST_BE_COVERED;
}

static void
fuzz_raw_bounds( uchar const * data,
                 ulong         size ) {
  if( size < 24UL ) return;

  ulong arg0   = read_u64_le( data );
  ulong arg1   = read_u64_le( data + 8UL );
  ulong arg2   = read_u64_le( data + 16UL );
  uchar const * body = data + 24UL;
  ulong body_sz = size - 24UL;
  if( body_sz > FD_SLOW_PKT_SZ_MAX + 32UL ) body_sz = FD_SLOW_PKT_SZ_MAX + 32UL;

  static uchar const zkey[ FD_SLOW_KEY_SZ ] = { 0x11, 0x22, 0x33, 0x44 };
  static uchar const ziv [ FD_SLOW_IV_SZ  ] = { 0x55, 0x66, 0x77, 0x88 };

  /* Arbitrary pkt_sz, out_max, hdr_sz, pktnum_off, pktnum */
  ulong pkt_sz     = body_sz;
  ulong hdr_sz     = arg0 % (pkt_sz + 32UL);
  ulong pktnum_off = arg1 % (pkt_sz + 32UL);
  ulong out_max    = arg2 % (sizeof(g_enc1) + 1UL);
  ulong pktnum     = arg2; /* intentionally may exceed FD_SLOW_PN_MAX */

  if( pkt_sz ) fd_memcpy( g_plain, body, pkt_sz );
  (void)fd_slow_pkt_encrypt( g_plain, pkt_sz, g_enc1, out_max, hdr_sz, pktnum, zkey, zkey, ziv );

  if( pkt_sz ) fd_memcpy( g_enc2, body, pkt_sz );
  (void)fd_slow_pkt_decrypt_hdr( g_enc2, pkt_sz, pktnum_off, zkey );

  if( pkt_sz ) fd_memcpy( g_snap, g_enc2, pkt_sz );
  ulong dec_res = fd_slow_pkt_decrypt( g_enc2, pkt_sz, pktnum_off, pktnum, zkey, ziv );
  if( dec_res == 0UL && pkt_sz ) {
    int bounds_ok = (pkt_sz <= FD_SLOW_PKT_SZ_MAX) &&
                    (pktnum <= FD_SLOW_PN_MAX) &&
                    (pktnum_off >= 1UL && pktnum_off < pkt_sz);
    ulong b_hdr_sz = 0UL;
    if( bounds_ok ) {
      ulong pn_sz = (ulong)fd_slow_h0_pktnum_len( g_snap[ 0 ] ) + 1UL;
      if( pn_sz > pkt_sz - pktnum_off ) {
        bounds_ok = 0;
      } else {
        b_hdr_sz = pktnum_off + pn_sz;
        if( pkt_sz - b_hdr_sz < FD_SLOW_TAG_SZ ) bounds_ok = 0;
      }
    }
    if( bounds_ok ) {
      ulong b_c_sz = pkt_sz - b_hdr_sz - FD_SLOW_TAG_SZ;
      FD_TEST( memcmp( g_enc2, g_snap, b_hdr_sz ) == 0 );
      FD_TEST( is_all_zero( g_enc2 + b_hdr_sz, b_c_sz ) );
      FD_TEST( memcmp( g_enc2 + b_hdr_sz + b_c_sz,
                       g_snap + b_hdr_sz + b_c_sz, FD_SLOW_TAG_SZ ) == 0 );
    } else {
      FD_TEST( memcmp( g_enc2, g_snap, pkt_sz ) == 0 );
    }
  }

  if( pkt_sz ) fd_memcpy( g_enc1, g_snap, pkt_sz );
  (void)fd_slow_pkt_decrypt_out( g_dec, out_max, g_snap, pkt_sz, pktnum_off, pktnum, zkey, ziv );
  if( pkt_sz ) {
    FD_TEST( memcmp( g_snap, g_enc1, pkt_sz ) == 0 );
  }

  /* Explicitly test > FD_SLOW_PKT_SZ_MAX rejection */
  FD_TEST( fd_slow_pkt_encrypt( g_plain, FD_SLOW_PKT_SZ_MAX - FD_SLOW_TAG_SZ + 1UL,
                                g_enc1, sizeof(g_enc1), 10UL, 0UL, zkey, zkey, ziv ) == 0UL );
  FD_TEST( fd_slow_pkt_decrypt_hdr( g_enc1, FD_SLOW_PKT_SZ_MAX + 1UL, 5UL, zkey ) == 0UL );
  FD_TEST( fd_slow_pkt_decrypt( g_enc1, FD_SLOW_PKT_SZ_MAX + 1UL, 5UL, 0UL, zkey, ziv ) == 0UL );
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
