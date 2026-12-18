#include "fd_slow_crypto.h"
#include "fd_slow_pkt.h"
#include "../../ballet/aes/fd_aes_gcm.h"

/* RFC 9001 §5.3 AEAD nonce construction:
   Left-pad 62-bit big-endian pktnum to 12 bytes and XOR with pkt_iv.
   Requires pktnum <= FD_SLOW_PN_MAX (enforced under CBMC). */

static inline void
fd_slow_pkt_nonce( uchar       nonce [ FD_SLOW_IV_SZ ],
                   uchar const pkt_iv[ FD_SLOW_IV_SZ ],
                   ulong       pktnum ) {
  __CPROVER_assert( pktnum <= FD_SLOW_PN_MAX, "pktnum <= FD_SLOW_PN_MAX" );
  __CPROVER_assert( __CPROVER_w_ok( nonce,  FD_SLOW_IV_SZ ), "nonce writable" );
  __CPROVER_assert( __CPROVER_r_ok( pkt_iv, FD_SLOW_IV_SZ ), "pkt_iv readable" );
  fd_memcpy( nonce, pkt_iv, 4UL );
  ulong hi = FD_LOAD( ulong, pkt_iv + 4UL );
  FD_STORE( ulong, nonce + 4UL, hi ^ fd_ulong_bswap( pktnum ) );
}

/* RFC 9001 §5.4 Header protection encryption (applied AFTER AEAD).
   Reads pktnum_sz from unprotected p[0] before masking.  Requires
   pktnum_off >= 1, pktnum_sz in [1, 4], and readable 16B sample at
   p + pktnum_off + 4 (enforced under CBMC). */

static inline void
fd_slow_hdr_protect( uchar *              p,
                     ulong                pktnum_off,
                     ulong                pktnum_sz,
                     fd_aes_key_t const * hp_ecb ) {
  __CPROVER_assert( pktnum_off >= 1UL, "pktnum_off >= 1" );
  __CPROVER_assert( pktnum_sz >= 1UL && pktnum_sz <= 4UL, "pktnum_sz in [1, 4]" );
  __CPROVER_assert( __CPROVER_w_ok( p, 1UL ), "hdr protect h0 writable" );
  __CPROVER_assert( __CPROVER_w_ok( p + pktnum_off, pktnum_sz ), "hdr protect pn writable" );
  __CPROVER_assert( __CPROVER_r_ok( p + pktnum_off + 4UL, FD_AES_BLOCK_SZ ), "hdr protect sample readable" );
  int   hdr_form = (int)fd_slow_h0_hdr_form( p[ 0 ] );
  uchar const * sample = p + pktnum_off + 4UL;
  uchar mask[ FD_AES_BLOCK_SZ ];
  fd_aes_encrypt( sample, mask, hp_ecb );

  p[ 0 ] ^= (uchar)( mask[ 0 ] & ( hdr_form ? 0x0fU : 0x1fU ) );
  for( ulong i=0UL; i<pktnum_sz; i++ ) {
    __CPROVER_assume( i < 4UL );
    p[ pktnum_off + i ] ^= mask[ 1UL + i ];
  }
  fd_memzero_explicit( mask, sizeof(mask) );
}

/* RFC 9001 §5.4 Header protection decryption (applied BEFORE AEAD).
   Unmasks p[0] FIRST before reading pktnum_sz, then unmasks only
   p[pktnum_off .. pktnum_off + pktnum_sz).  Requires pkt_sz >= 20 and
   pktnum_off in [1, pkt_sz - 20] (enforced under CBMC). */

static inline ulong
fd_slow_hdr_unprotect( uchar *              p,
                       ulong                pkt_sz,
                       ulong                pktnum_off,
                       fd_aes_key_t const * hp_ecb ) {
  __CPROVER_assert( pkt_sz >= 20UL, "pkt_sz >= 20" );
  __CPROVER_assert( pktnum_off >= 1UL && pktnum_off <= pkt_sz - 20UL, "pktnum_off in [1, pkt_sz - 20]" );
  __CPROVER_assert( __CPROVER_w_ok( p, pkt_sz ), "hdr unprotect p writable" );
  uchar const * sample = p + pktnum_off + 4UL;
  uchar mask[ FD_AES_BLOCK_SZ ];
  fd_aes_encrypt( sample, mask, hp_ecb );

  int hdr_form = (int)fd_slow_h0_hdr_form( p[ 0 ] );
  p[ 0 ] ^= (uchar)( mask[ 0 ] & ( hdr_form ? 0x0fU : 0x1fU ) );

  ulong pktnum_sz = (ulong)fd_slow_h0_pktnum_len( p[ 0 ] ) + 1UL; /* in [1,4] */
  if( FD_UNLIKELY( pktnum_sz > pkt_sz - pktnum_off - FD_SLOW_TAG_SZ ) ) {
    fd_memzero_explicit( mask, sizeof(mask) );
    return 0UL;
  }

  for( ulong i=0UL; i<pktnum_sz; i++ ) {
    __CPROVER_assume( i < 4UL );
    p[ pktnum_off + i ] ^= mask[ 1UL + i ];
  }
  fd_memzero_explicit( mask, sizeof(mask) );
  return pktnum_off + pktnum_sz;
}

static inline int
fd_slow_encrypt_check_bounds( uchar const * pkt,
                              ulong         pkt_sz,
                              ulong         out_max,
                              ulong         hdr_sz,
                              ulong         pktnum,
                              ulong *       out_pktnum_off,
                              ulong *       out_pktnum_sz,
                              ulong *       out_enc_sz ) {
  if( FD_UNLIKELY( pkt_sz > FD_SLOW_PKT_SZ_MAX - FD_SLOW_TAG_SZ ) ) return 0;
  if( FD_UNLIKELY( pktnum > FD_SLOW_PN_MAX                      ) ) return 0;
  if( FD_UNLIKELY( hdr_sz < 2UL || hdr_sz > pkt_sz              ) ) return 0;
  if( FD_UNLIKELY( out_max < FD_SLOW_TAG_SZ || pkt_sz > out_max - FD_SLOW_TAG_SZ ) ) return 0;

  ulong out_sz    = pkt_sz + FD_SLOW_TAG_SZ;
  ulong pktnum_sz = (ulong)fd_slow_h0_pktnum_len( pkt[ 0 ] ) + 1UL; /* in [1,4] */
  if( FD_UNLIKELY( pktnum_sz >= hdr_sz ) ) return 0; /* pktnum_off must be >= 1 */

  ulong pktnum_off = hdr_sz - pktnum_sz;
  if( FD_UNLIKELY( out_sz < 20UL || pktnum_off > out_sz - 20UL ) ) return 0;

  *out_pktnum_off = pktnum_off;
  *out_pktnum_sz  = pktnum_sz;
  *out_enc_sz     = out_sz;
  return 1;
}

ulong
fd_slow_pkt_encrypt( uchar const * pkt,
                     ulong         pkt_sz,
                     uchar *       out,
                     ulong         out_max,
                     ulong         hdr_sz,
                     ulong         pktnum,
                     uchar const   hp_key [ FD_SLOW_KEY_SZ ],
                     uchar const   pkt_key[ FD_SLOW_KEY_SZ ],
                     uchar const   pkt_iv [ FD_SLOW_IV_SZ  ] ) {
  ulong pktnum_off = 0UL;
  ulong pktnum_sz  = 0UL;
  ulong out_sz     = 0UL;
  if( FD_UNLIKELY( !fd_slow_encrypt_check_bounds(
      pkt, pkt_sz, out_max, hdr_sz, pktnum, &pktnum_off, &pktnum_sz, &out_sz ) ) ) {
    return 0UL;
  }

  /* Copy unprotected header if out-of-place */
  if( out != pkt ) fd_memcpy( out, pkt, hdr_sz );

  /* Step 1: AEAD encrypt FIRST using unprotected header as AAD */
  uchar nonce[ FD_SLOW_IV_SZ ];
  fd_slow_pkt_nonce( nonce, pkt_iv, pktnum );

  fd_aes_gcm_t aead[1];
  uchar *       c    = out    + hdr_sz;
  uchar const * p    = pkt    + hdr_sz;
  ulong         p_sz = pkt_sz - hdr_sz;
  uchar *       mac  = c      + p_sz;
  fd_aes_128_gcm_init( aead, pkt_key, nonce );
  fd_aes_gcm_encrypt( aead, c, p, p_sz, out, hdr_sz, mac );

  /* Step 2: Header protection SECOND, sampling ciphertext+tag in out */
  fd_aes_key_t ecb[1];
  fd_aes_set_encrypt_key( hp_key, 128UL, ecb );
  fd_slow_hdr_protect( out, pktnum_off, pktnum_sz, ecb );

  fd_memzero_explicit( nonce, sizeof(nonce) );
  fd_memzero_explicit( aead,  sizeof(aead)  );
  fd_memzero_explicit( ecb,   sizeof(ecb)   );
  return out_sz;
}

ulong
fd_slow_pkt_encrypt_key( uchar const *   pkt,
                         ulong           pkt_sz,
                         uchar *         out,
                         ulong           out_max,
                         ulong           hdr_sz,
                         ulong           pktnum,
                         fd_slow_key_t * key ) {
  if( FD_UNLIKELY( key->aead_cnt >= FD_SLOW_AEAD_CONF_LIMIT ) ) return 0UL;

  ulong out_sz = fd_slow_pkt_encrypt(
      pkt, pkt_sz, out, out_max, hdr_sz, pktnum,
      key->hp, key->pkt, key->iv );
  if( FD_LIKELY( out_sz ) ) key->aead_cnt++;
  return out_sz;
}

ulong
fd_slow_pkt_decrypt_hdr( uchar *     pkt,
                         ulong       pkt_sz,
                         ulong       pktnum_off,
                         uchar const hp_key[ FD_SLOW_KEY_SZ ] ) {
  if( FD_UNLIKELY( pkt_sz > FD_SLOW_PKT_SZ_MAX || pkt_sz < 20UL ) ) return 0UL;
  if( FD_UNLIKELY( pktnum_off < 1UL || pktnum_off > pkt_sz - 20UL ) ) return 0UL;

  fd_aes_key_t ecb[1];
  fd_aes_set_encrypt_key( hp_key, 128UL, ecb );
  ulong hdr_sz = fd_slow_hdr_unprotect( pkt, pkt_sz, pktnum_off, ecb );
  fd_memzero_explicit( ecb, sizeof(ecb) );
  return hdr_sz;
}

static inline int
fd_slow_decrypt_check_bounds( uchar const * pkt,
                              ulong         pkt_sz,
                              ulong         pktnum_off,
                              ulong         pktnum,
                              ulong *       out_hdr_sz,
                              ulong *       out_c_sz ) {
  if( FD_UNLIKELY( !pkt_sz || pkt_sz > FD_SLOW_PKT_SZ_MAX ) ) return 0;
  if( FD_UNLIKELY( pktnum > FD_SLOW_PN_MAX ) ) return 0;
  if( FD_UNLIKELY( pktnum_off < 1UL || pktnum_off >= pkt_sz ) ) return 0;

  ulong pktnum_sz = (ulong)fd_slow_h0_pktnum_len( pkt[ 0 ] ) + 1UL; /* in [1,4] */
  if( FD_UNLIKELY( pktnum_sz > pkt_sz - pktnum_off ) ) return 0;

  ulong hdr_sz = pktnum_off + pktnum_sz;
  if( FD_UNLIKELY( pkt_sz - hdr_sz < FD_SLOW_TAG_SZ ) ) return 0;

  *out_hdr_sz = hdr_sz;
  *out_c_sz   = pkt_sz - hdr_sz - FD_SLOW_TAG_SZ;
  return 1;
}

/* Out-of-line fallback for large (> 2048 B) in-place decrypts to keep
   the common MTU stack frame small without clobbering ciphertext on
   auth failure. */

__attribute__((noinline)) static int
fd_slow_decrypt_inplace_large( fd_aes_gcm_t * aead,
                               uchar *        pkt,
                               ulong          hdr_sz,
                               ulong          c_sz ) {
  uchar tmp[ FD_SLOW_PKT_SZ_MAX ];
  uchar *       c   = pkt + hdr_sz;
  uchar const * mac = c   + c_sz;
  int ok = fd_aes_gcm_decrypt( aead, c, tmp, c_sz, pkt, hdr_sz, mac );
  if( FD_LIKELY( ok ) ) {
    if( c_sz ) fd_memcpy( c, tmp, c_sz );
  }
  fd_memzero_explicit( tmp, c_sz );
  return ok;
}

static inline int
fd_slow_decrypt_inplace_core( fd_aes_gcm_t * aead,
                              uchar *        pkt,
                              ulong          hdr_sz,
                              ulong          c_sz ) {
  if( FD_UNLIKELY( c_sz > 2048UL ) ) {
    return fd_slow_decrypt_inplace_large( aead, pkt, hdr_sz, c_sz );
  }
  uchar tmp[ 2048UL ];
  uchar *       c   = pkt + hdr_sz;
  uchar const * mac = c   + c_sz;
  int ok = fd_aes_gcm_decrypt( aead, c, tmp, c_sz, pkt, hdr_sz, mac );
  if( FD_LIKELY( ok ) ) {
    if( c_sz ) fd_memcpy( c, tmp, c_sz );
  }
  fd_memzero_explicit( tmp, c_sz );
  return ok;
}

ulong
fd_slow_pkt_decrypt( uchar *     pkt,
                     ulong       pkt_sz,
                     ulong       pktnum_off,
                     ulong       pktnum,
                     uchar const pkt_key[ FD_SLOW_KEY_SZ ],
                     uchar const pkt_iv [ FD_SLOW_IV_SZ  ] ) {
  ulong hdr_sz = 0UL;
  ulong c_sz   = 0UL;
  if( FD_UNLIKELY( !fd_slow_decrypt_check_bounds(
      pkt, pkt_sz, pktnum_off, pktnum, &hdr_sz, &c_sz ) ) ) {
    return 0UL;
  }

  uchar nonce[ FD_SLOW_IV_SZ ];
  fd_slow_pkt_nonce( nonce, pkt_iv, pktnum );

  fd_aes_gcm_t aead[1];
  fd_aes_128_gcm_init( aead, pkt_key, nonce );
  int ok = fd_slow_decrypt_inplace_core( aead, pkt, hdr_sz, c_sz );

  fd_memzero_explicit( nonce, sizeof(nonce) );
  fd_memzero_explicit( aead,  sizeof(aead)  );
  return ok ? (hdr_sz + c_sz) : 0UL;
}

ulong
fd_slow_pkt_decrypt_out( uchar *       out,
                         ulong         out_max,
                         uchar const * pkt,
                         ulong         pkt_sz,
                         ulong         pktnum_off,
                         ulong         pktnum,
                         uchar const   pkt_key[ FD_SLOW_KEY_SZ ],
                         uchar const   pkt_iv [ FD_SLOW_IV_SZ  ] ) {
  ulong hdr_sz = 0UL;
  ulong c_sz   = 0UL;
  if( FD_UNLIKELY( !fd_slow_decrypt_check_bounds(
      pkt, pkt_sz, pktnum_off, pktnum, &hdr_sz, &c_sz ) ) ) {
    return 0UL;
  }
  ulong plain_sz = hdr_sz + c_sz;
  if( FD_UNLIKELY( out_max < plain_sz ) ) return 0UL;
  if( FD_UNLIKELY( out == pkt ) ) {
    return fd_slow_pkt_decrypt( out, pkt_sz, pktnum_off, pktnum, pkt_key, pkt_iv );
  }

  uchar nonce[ FD_SLOW_IV_SZ ];
  fd_slow_pkt_nonce( nonce, pkt_iv, pktnum );

  fd_aes_gcm_t aead[1];
  uchar const * c   = pkt + hdr_sz;
  uchar const * mac = c   + c_sz;
  fd_aes_128_gcm_init( aead, pkt_key, nonce );
  int ok = fd_aes_gcm_decrypt( aead, c, out + hdr_sz, c_sz, pkt, hdr_sz, mac );

  if( FD_LIKELY( ok ) ) {
    fd_memcpy( out, pkt, hdr_sz );
  } else {
    if( c_sz ) fd_memzero_explicit( out + hdr_sz, c_sz );
  }

  fd_memzero_explicit( nonce, sizeof(nonce) );
  fd_memzero_explicit( aead,  sizeof(aead)  );
  return ok ? plain_sz : 0UL;
}

ulong
fd_slow_pkt_decrypt_key( uchar *         pkt,
                         ulong           pkt_sz,
                         ulong           pktnum_off,
                         ulong           pktnum,
                         fd_slow_key_t * key ) {
  if( FD_UNLIKELY( key->aead_cnt >= FD_SLOW_AEAD_INTG_LIMIT ) ) return 0UL;

  ulong hdr_sz = 0UL;
  ulong c_sz   = 0UL;
  if( FD_UNLIKELY( !fd_slow_decrypt_check_bounds(
      pkt, pkt_sz, pktnum_off, pktnum, &hdr_sz, &c_sz ) ) ) {
    return 0UL;
  }

  ulong dec_sz = fd_slow_pkt_decrypt( pkt, pkt_sz, pktnum_off, pktnum, key->pkt, key->iv );
  if( FD_UNLIKELY( !dec_sz ) ) {
    key->aead_cnt++;
    return 0UL;
  }
  return dec_sz;
}

ulong
fd_slow_pkt_decrypt_key_out( uchar *         out,
                             ulong           out_max,
                             uchar const *   pkt,
                             ulong           pkt_sz,
                             ulong           pktnum_off,
                             ulong           pktnum,
                             fd_slow_key_t * key ) {
  if( FD_UNLIKELY( key->aead_cnt >= FD_SLOW_AEAD_INTG_LIMIT ) ) return 0UL;

  ulong hdr_sz = 0UL;
  ulong c_sz   = 0UL;
  if( FD_UNLIKELY( !fd_slow_decrypt_check_bounds(
      pkt, pkt_sz, pktnum_off, pktnum, &hdr_sz, &c_sz ) ) ) {
    return 0UL;
  }
  ulong plain_sz = hdr_sz + c_sz;
  if( FD_UNLIKELY( out_max < plain_sz ) ) return 0UL;

  ulong dec_sz = fd_slow_pkt_decrypt_out( out, out_max, pkt, pkt_sz, pktnum_off, pktnum, key->pkt, key->iv );
  if( FD_UNLIKELY( !dec_sz ) ) {
    key->aead_cnt++;
    return 0UL;
  }
  return dec_sz;
}
