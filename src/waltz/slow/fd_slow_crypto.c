#include "fd_slow_crypto.h"
#include "fd_slow_pkt.h"
#include "../../util/log/fd_log.h"

/* pkt_nonce constructs the 12-byte AEAD nonce by XORing the
   big-endian packet number into the low bytes of pkt_iv (RFC 9001
   Section 5.3). */

static inline void
pkt_nonce( uchar       nonce [ FD_SLOW_IV_SZ ],
           uchar const pkt_iv[ FD_SLOW_IV_SZ ],
           ulong       pktnum ) {
  __CPROVER_assert( pktnum <= FD_SLOW_PN_MAX, "pktnum <= FD_SLOW_PN_MAX" );
  __CPROVER_assert( __CPROVER_w_ok( nonce,  FD_SLOW_IV_SZ ), "nonce writable" );
  __CPROVER_assert( __CPROVER_r_ok( pkt_iv, FD_SLOW_IV_SZ ), "pkt_iv readable" );
  fd_memcpy( nonce, pkt_iv, 4UL );
  ulong hi = FD_LOAD( ulong, pkt_iv + 4UL );
  FD_STORE( ulong, nonce + 4UL, hi ^ fd_ulong_bswap( pktnum ) );
}

/* hdr_mask computes the header protection mask of the packet at
   p (RFC 9001 Section 5.4): mask[ 0 ] covers the protected bits of the
   first byte, mask[ 1 ] to mask[ 4 ] cover the packet number.  The
   caller must wipe mask. */

static inline void
hdr_mask( uchar         mask[ FD_AES_BLOCK_SZ ],
          uchar const * p,
          ulong         pktnum_off,
          uchar const   hp_key[ FD_SLOW_KEY_SZ ] ) {
  __CPROVER_assert( pktnum_off >= 1UL, "pktnum_off >= 1" );
  uchar const * sample = p + pktnum_off + 4UL;
  __CPROVER_assert( __CPROVER_r_ok( sample, FD_AES_BLOCK_SZ ), "hdr mask sample readable" );
  fd_aes_key_t ecb[1];
  fd_aes_set_encrypt_key( hp_key, 128UL, ecb );
  fd_aes_encrypt( sample, mask, ecb );
  fd_memzero_explicit( ecb, sizeof(ecb) );
  mask[ 0 ] &= fd_slow_h0_hdr_form( p[ 0 ] ) ? 0x0fU : 0x1fU;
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
  if( FD_UNLIKELY( pkt_sz > FD_SLOW_PKT_SZ_MAX - FD_SLOW_TAG_SZ ) ) return 0UL;
  if( FD_UNLIKELY( pktnum > FD_SLOW_PN_MAX                      ) ) return 0UL;
  if( FD_UNLIKELY( hdr_sz < 2UL || hdr_sz > pkt_sz              ) ) return 0UL;

  ulong out_sz    = pkt_sz + FD_SLOW_TAG_SZ;
  ulong pktnum_sz = fd_slow_h0_pktnum_len( pkt[ 0 ] );
  if( FD_UNLIKELY( out_sz > out_max || pktnum_sz >= hdr_sz ) ) return 0UL;

  /* The header protection sample must lie within the packet. */
  ulong pktnum_off = hdr_sz - pktnum_sz;
  if( FD_UNLIKELY( pktnum_off + 20UL > out_sz ) ) return 0UL;

  if( out != pkt ) fd_memcpy( out, pkt, hdr_sz );

  /* Encrypt payload first so header protection samples ciphertext and tag. */
  uchar nonce[ FD_SLOW_IV_SZ ];
  pkt_nonce( nonce, key->iv, pktnum );
  fd_aes_gcm_t aead[1];
  fd_aes_128_gcm_init( aead, key->pkt, nonce );
  fd_aes_gcm_encrypt( aead, out + hdr_sz, pkt + hdr_sz, pkt_sz - hdr_sz, out, hdr_sz, out + pkt_sz );

  uchar mask[ FD_AES_BLOCK_SZ ];
  hdr_mask( mask, out, pktnum_off, key->hp );
  out[ 0 ] ^= mask[ 0 ];
  for( ulong i=0UL; i<pktnum_sz; i++ ) {
    __CPROVER_assume( i < 4UL );
    out[ pktnum_off + i ] ^= mask[ 1UL + i ];
  }

  fd_memzero_explicit( nonce, sizeof(nonce) );
  fd_memzero_explicit( aead,  sizeof(aead)  );
  fd_memzero_explicit( mask,  sizeof(mask)  );
  key->aead_cnt++;
  return out_sz;
}

ulong
fd_slow_pkt_decrypt_hdr( uchar *     pkt,
                         ulong       pkt_sz,
                         ulong       pktnum_off,
                         uchar const hp_key[ FD_SLOW_KEY_SZ ] ) {
  if( FD_UNLIKELY( pkt_sz > FD_SLOW_PKT_SZ_MAX || pkt_sz < 20UL ) ) return 0UL;
  if( FD_UNLIKELY( pktnum_off < 1UL || pktnum_off > pkt_sz - 20UL ) ) return 0UL;

  uchar mask[ FD_AES_BLOCK_SZ ];
  hdr_mask( mask, pkt, pktnum_off, hp_key );
  pkt[ 0 ] ^= mask[ 0 ];

  /* pktnum_off is at least 20 bytes before the end, so a packet number
     of up to 4 bytes and the tag always fit. */
  ulong pktnum_sz = fd_slow_h0_pktnum_len( pkt[ 0 ] );
  for( ulong i=0UL; i<pktnum_sz; i++ ) {
    __CPROVER_assume( i < 4UL );
    pkt[ pktnum_off + i ] ^= mask[ 1UL + i ];
  }
  fd_memzero_explicit( mask, sizeof(mask) );
  return pktnum_off + pktnum_sz;
}

ulong
fd_slow_pkt_decrypt( uchar *     pkt,
                     ulong       pkt_sz,
                     ulong       pktnum_off,
                     ulong       pktnum,
                     uchar const pkt_key[ FD_SLOW_KEY_SZ ],
                     uchar const pkt_iv [ FD_SLOW_IV_SZ  ] ) {
  if( FD_UNLIKELY( !pkt_sz || pkt_sz > FD_SLOW_PKT_SZ_MAX ) ) return 0UL;
  if( FD_UNLIKELY( pktnum > FD_SLOW_PN_MAX ) ) return 0UL;
  if( FD_UNLIKELY( pktnum_off < 1UL || pktnum_off >= pkt_sz ) ) return 0UL;
  ulong hdr_sz = pktnum_off + fd_slow_h0_pktnum_len( pkt[ 0 ] );
  if( FD_UNLIKELY( hdr_sz + FD_SLOW_TAG_SZ > pkt_sz ) ) return 0UL;

  uchar nonce[ FD_SLOW_IV_SZ ];
  pkt_nonce( nonce, pkt_iv, pktnum );

  fd_aes_gcm_t aead[1];
  uchar * c    = pkt + hdr_sz;
  ulong   c_sz = pkt_sz - hdr_sz - FD_SLOW_TAG_SZ;
  fd_aes_128_gcm_init( aead, pkt_key, nonce );
  int ok = fd_aes_gcm_decrypt( aead, c, c, c_sz, pkt, hdr_sz, c + c_sz );
  if( FD_UNLIKELY( !ok && c_sz ) ) fd_memzero_explicit( c, c_sz );

  fd_memzero_explicit( nonce, sizeof(nonce) );
  fd_memzero_explicit( aead,  sizeof(aead)  );
  return ok ? hdr_sz + c_sz : 0UL;
}

/* RFC 9001 Section 5.8 QUIC v1 Retry integrity tag key and nonce */

static uchar const retry_v1_key[ 16 ] = {
  0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
  0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e
};

static uchar const retry_v1_nonce[ 12 ] = {
  0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2,
  0x23, 0x98, 0x25, 0xbb
};

static FD_TL fd_aes_gcm_t retry_v1_aead[ 1 ];
static FD_TL int          retry_v1_aead_init = 0;

void
fd_slow_retry_integrity_tag( uchar         tag_out[ FD_SLOW_TAG_SZ ],
                             uchar const * odcid,
                             ulong         odcid_len,
                             uchar const * retry_pkt,
                             ulong         retry_pkt_sz ) {
  FD_CHECK_CRIT( odcid_len<=FD_SLOW_CID_SZ_MAX && retry_pkt_sz<=FD_SLOW_RETRY_PKT_MAX, "invalid retry integrity tag args" );

  if( FD_UNLIKELY( !retry_v1_aead_init ) ) {
    fd_aes_128_gcm_init( retry_v1_aead, retry_v1_key, retry_v1_nonce );
    retry_v1_aead_init = 1;
  }

  /* Pseudo-packet: ODCID length, ODCID, Retry packet without its tag */
  uchar pseudo[ 1UL + FD_SLOW_CID_SZ_MAX + FD_SLOW_RETRY_PKT_MAX ];
  pseudo[ 0 ] = (uchar)odcid_len;
  fd_slow_cid_copy( pseudo + 1UL, odcid, odcid_len );
  fd_memcpy( pseudo + 1UL + odcid_len, retry_pkt, retry_pkt_sz );

  uchar dummy[ 1 ] = { 0 };
  fd_aes_gcm_set_iv( retry_v1_aead, retry_v1_nonce );
  fd_aes_gcm_encrypt( retry_v1_aead, dummy, dummy, 0UL, pseudo, 1UL + odcid_len + retry_pkt_sz, tag_out );
}
