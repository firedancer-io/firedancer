#include "fd_slow_pkt.h"
#include "fd_slow_key.h"
#include "fd_slow_crypto.h"
#include "fd_slow_retry.h"

/* Reuse precomputed RFC 9001 §5.8 Retry Integrity Tag schedule */

static inline void
fd_slow_pkt_retry_tag( uchar         tag_out[ 16 ],
                       uchar const * pseudo_pkt,
                       ulong         pseudo_pkt_sz ) {
  fd_slow_retry_integrity_tag( tag_out, pseudo_pkt, pseudo_pkt_sz );
}

/* Inline exact-bounds CID equality for len in [0, FD_SLOW_CID_SZ_MAX] */

static inline int
fd_slow_cid_eq( uchar const * a,
                uchar const * b,
                ulong         len ) {
  __CPROVER_assert( len <= FD_SLOW_CID_SZ_MAX, "cid len <= FD_SLOW_CID_SZ_MAX" );
  __CPROVER_assert( !len || __CPROVER_r_ok( a, len ), "cid_eq a readable" );
  __CPROVER_assert( !len || __CPROVER_r_ok( b, len ), "cid_eq b readable" );
  if( FD_LIKELY( len == 8UL ) ) {
    return FD_LOAD( ulong, a ) == FD_LOAD( ulong, b );
  }
  if( !len ) return 1;
#ifdef CBMC
  for( ulong i=0UL; i<FD_SLOW_CID_SZ_MAX; i++ ) {
    if( i < len && a[ i ] != b[ i ] ) return 0;
  }
  return 1;
#else
  return fd_memeq( a, b, len );
#endif
}

/* Unchecked varint encoder; requires v <= FD_SLOW_VARINT_MAX and
   fd_slow_varint_sz(v) writable bytes at out (enforced under CBMC). */

static inline ulong
fd_slow_varint_enc_unchecked( uchar * out,
                              ulong   v ) {
  __CPROVER_assert( v <= FD_SLOW_VARINT_MAX, "varint value <= FD_SLOW_VARINT_MAX" );
  __CPROVER_assert( __CPROVER_w_ok( out, fd_slow_varint_sz( v ) ), "pkt varint out writable" );
  if( FD_LIKELY( v < (1UL << 6) ) ) {
    out[ 0 ] = (uchar)v;
    return 1UL;
  }
  if( FD_LIKELY( v < (1UL << 14) ) ) {
    FD_STORE( ushort, out, fd_ushort_bswap( (ushort)( 0x4000U | (uint)v ) ) );
    return 2UL;
  }
  if( FD_LIKELY( v < (1UL << 30) ) ) {
    FD_STORE( uint, out, fd_uint_bswap( 0x80000000U | (uint)v ) );
    return 4UL;
  }
  FD_STORE( ulong, out, fd_ulong_bswap( 0xc000000000000000UL | v ) );
  return 8UL;
}

/* Parse common QUIC v1 Long Header prefix (h0, version, DCID, SCID).
   Returns offset immediately after SCID, or 0 on error. */

static inline __attribute__((always_inline)) ulong
fd_slow_parse_lh_prefix( uchar const * buf,
                         ulong         sz,
                         uint          expected_type,
                         uint *        out_h0,
                         uint *        out_dcid_len,
                         uchar         out_dcid[ FD_SLOW_CID_SZ_MAX ],
                         uint *        out_scid_len,
                         uchar         out_scid[ FD_SLOW_CID_SZ_MAX ] ) {
  if( FD_UNLIKELY( (sz - 7UL) > (FD_SLOW_PKT_SZ_MAX - 7UL) ) ) return 0UL;
  uchar h0 = buf[ 0 ];
  if( FD_UNLIKELY( (h0 & 0xf0U) != (0xc0U | (expected_type << 4)) ) ) return 0UL;
  if( FD_UNLIKELY( FD_LOAD( uint, buf + 1UL ) != fd_uint_bswap( FD_SLOW_QUIC_V1 ) ) ) return 0UL;

  ulong dcid_len = (ulong)buf[ 5 ];
  if( FD_UNLIKELY( dcid_len > FD_SLOW_CID_SZ_MAX || dcid_len >= sz - 6UL ) ) return 0UL;
  fd_slow_cid_copy( out_dcid, buf + 6UL, dcid_len );

  ulong off      = 6UL + dcid_len;
  ulong scid_len = (ulong)buf[ off++ ];
  if( FD_UNLIKELY( scid_len > FD_SLOW_CID_SZ_MAX || scid_len > sz - off ) ) return 0UL;
  fd_slow_cid_copy( out_scid, buf + off, scid_len );
  off += scid_len;

  *out_h0       = (uint)h0;
  *out_dcid_len = (uint)dcid_len;
  *out_scid_len = (uint)scid_len;
  return off;
}

ulong
fd_slow_parse_initial( fd_slow_initial_pkt_t * out,
                       uchar const *           buf,
                       ulong                   sz ) {
  uint  h0       = 0U;
  uint  dcid_len = 0U;
  uint  scid_len = 0U;
  ulong off = fd_slow_parse_lh_prefix(
      buf, sz, FD_SLOW_PKT_INITIAL,
      &h0, &dcid_len, out->dcid, &scid_len, out->scid );
  if( FD_UNLIKELY( !off ) ) return 0UL;

  /* Token Length varint + Token */
  ulong token_len = 0UL;
  ulong v_sz = fd_slow_varint_dec( buf + off, sz - off, &token_len );
  if( FD_UNLIKELY( !v_sz ) ) return 0UL;
  off += v_sz;
  if( FD_UNLIKELY( token_len > sz - off ) ) return 0UL;

  ushort tok_off = (ushort)off;
  ushort tok_len = (ushort)token_len;
  off += token_len;

  /* Length varint (PN + encrypted payload + 16B tag) */
  ulong payload_len = 0UL;
  v_sz = fd_slow_varint_dec( buf + off, sz - off, &payload_len );
  if( FD_UNLIKELY( !v_sz ) ) return 0UL;
  off += v_sz;

  /* Minimum 20 bytes required for 4B PN/payload + 16B tag (HP sample) */
  if( FD_UNLIKELY( payload_len < 20UL || payload_len > sz - off ) ) return 0UL;

  ulong total_sz   = off + payload_len;
  out->pktnum_off  = off;
  out->payload_len = payload_len;
  out->total_sz    = total_sz;
  out->h0          = h0 & 0xffU;
  out->dcid_len    = dcid_len & 31U;
  out->scid_len    = scid_len & 31U;
  out->_rsvd       = 0U;
  out->token_off   = tok_off;
  out->token_len   = tok_len;
  return total_sz;
}

static inline ulong
fd_slow_parse_lh_len_pkt( fd_slow_handshake_pkt_t * out,
                          uchar const *             buf,
                          ulong                     sz,
                          uint                      expected_type ) {
  uint  h0       = 0U;
  uint  dcid_len = 0U;
  uint  scid_len = 0U;
  ulong off = fd_slow_parse_lh_prefix(
      buf, sz, expected_type,
      &h0, &dcid_len, out->dcid, &scid_len, out->scid );
  if( FD_UNLIKELY( !off ) ) return 0UL;

  ulong payload_len = 0UL;
  ulong v_sz = fd_slow_varint_dec( buf + off, sz - off, &payload_len );
  if( FD_UNLIKELY( !v_sz ) ) return 0UL;
  off += v_sz;

  if( FD_UNLIKELY( payload_len < 20UL || payload_len > sz - off ) ) return 0UL;

  ulong total_sz   = off + payload_len;
  out->pktnum_off  = off;
  out->payload_len = payload_len;
  out->total_sz    = total_sz;
  out->h0          = h0 & 0xffU;
  out->dcid_len    = dcid_len & 31U;
  out->scid_len    = scid_len & 31U;
  out->_rsvd       = 0U;
  return total_sz;
}

ulong
fd_slow_parse_handshake( fd_slow_handshake_pkt_t * out,
                         uchar const *             buf,
                         ulong                     sz ) {
  return fd_slow_parse_lh_len_pkt( out, buf, sz, FD_SLOW_PKT_HANDSHAKE );
}

ulong
fd_slow_parse_zero_rtt( fd_slow_zero_rtt_pkt_t * out,
                        uchar const *            buf,
                        ulong                    sz ) {
  return fd_slow_parse_lh_len_pkt( out, buf, sz, FD_SLOW_PKT_ZERO_RTT );
}

ulong
fd_slow_parse_retry( fd_slow_retry_pkt_t * out,
                     uchar const *         buf,
                     ulong                 sz ) {
  uint  h0       = 0U;
  uint  dcid_len = 0U;
  uint  scid_len = 0U;
  ulong off = fd_slow_parse_lh_prefix(
      buf, sz, FD_SLOW_PKT_RETRY,
      &h0, &dcid_len, out->dcid, &scid_len, out->scid );
  if( FD_UNLIKELY( !off ) ) return 0UL;

  /* RFC 9000 §17.2.5: Retry Token must be non-empty, followed by 16B tag */
  ulong rem = sz - off;
  if( FD_UNLIKELY( rem <= FD_SLOW_TAG_SZ ) ) return 0UL;

  out->total_sz          = sz;
  out->h0                = h0 & 0xffU;
  out->dcid_len          = dcid_len & 31U;
  out->scid_len          = scid_len & 31U;
  out->_rsvd             = 0U;
  out->token_off         = (ushort)off;
  out->token_len         = (ushort)( rem - FD_SLOW_TAG_SZ );
  out->integrity_tag_off = (ushort)( sz  - FD_SLOW_TAG_SZ );
  return sz;
}

ulong
fd_slow_parse_1rtt( uchar const * buf,
                    ulong         sz,
                    ulong         dcid_sz,
                    ulong *       out_pktnum_off ) {
  if( FD_UNLIKELY( sz > FD_SLOW_PKT_SZ_MAX || dcid_sz > FD_SLOW_CID_SZ_MAX ) ) return 0UL;
  if( FD_UNLIKELY( sz < 21UL + dcid_sz ) ) return 0UL;
  if( FD_UNLIKELY( (buf[ 0 ] & 0xc0U) != 0x40U ) ) return 0UL;
  if( out_pktnum_off ) *out_pktnum_off = 1UL + dcid_sz;
  return sz;
}

int
fd_slow_coalesce_next( fd_slow_coalesce_t * iter,
                       uchar const **       out_pkt,
                       ulong *              out_pkt_sz,
                       uint *               out_pkt_type ) {
  ulong iter_off = iter->off;
  ulong iter_sz  = iter->sz;
  if( iter_off >= iter_sz ) return 0;
  uint pkt_cnt = iter->pkt_cnt;
  if( FD_UNLIKELY( pkt_cnt >= FD_SLOW_COALESCE_MAX ) ) return -1;

  uchar const * cur = iter->buf + iter_off;
  ulong         rem = iter_sz - iter_off;
  if( FD_UNLIKELY( rem > FD_SLOW_PKT_SZ_MAX ) ) return -1;

  uchar h0 = cur[ 0 ];

  /* Short Header (1-RTT), must be last packet in datagram */
  if( FD_LIKELY( !(h0 & 0x80U) ) ) {
    if( FD_UNLIKELY( !(h0 & 0x40U) ) ) return -1;
    ulong dcid_sz = (ulong)iter->short_dcid_sz;
    if( FD_UNLIKELY( dcid_sz > FD_SLOW_CID_SZ_MAX ) ) return -1;
    if( FD_UNLIKELY( rem < 21UL + dcid_sz ) ) return -1;

    uchar const * dcid_p = cur + 1UL;
    if( iter->has_dcid ) {
      if( FD_UNLIKELY( dcid_sz != (ulong)iter->dcid_len ) ) return -1;
      if( FD_UNLIKELY( !fd_slow_cid_eq( dcid_p, iter->dcid, dcid_sz ) ) ) return -1;
    } else {
      iter->has_dcid = 1U;
      iter->dcid_len = (uint)dcid_sz & 31U;
      fd_slow_cid_copy( iter->dcid, dcid_p, dcid_sz );
    }

    *out_pkt      = cur;
    *out_pkt_sz   = rem;
    *out_pkt_type = FD_SLOW_PKT_ONE_RTT;
    iter->off     = iter_sz;
    iter->pkt_cnt = (pkt_cnt + 1U) & 15U;
    return 1;
  }

  /* Long Header: requires Fixed Bit == 1 and QUIC v1 version */
  if( FD_UNLIKELY( rem < 7UL ) ) return -1;
  if( FD_UNLIKELY( !(h0 & 0x40U) ) ) return -1;
  if( FD_UNLIKELY( FD_LOAD( uint, cur + 1UL ) != fd_uint_bswap( FD_SLOW_QUIC_V1 ) ) ) return -1;

  ulong dcid_sz = (ulong)cur[ 5 ];
  if( FD_UNLIKELY( dcid_sz > FD_SLOW_CID_SZ_MAX || dcid_sz >= rem - 6UL ) ) return -1;

  /* Enforce RFC 9000 §12.2: single DCID per coalesced UDP datagram */
  uchar const * dcid_p = cur + 6UL;
  if( iter->has_dcid ) {
    if( FD_UNLIKELY( dcid_sz != (ulong)iter->dcid_len ) ) return -1;
    if( FD_UNLIKELY( !fd_slow_cid_eq( dcid_p, iter->dcid, dcid_sz ) ) ) return -1;
  } else {
    iter->has_dcid = 1U;
    iter->dcid_len = (uint)dcid_sz & 31U;
    fd_slow_cid_copy( iter->dcid, dcid_p, dcid_sz );
  }

  ulong off      = 6UL + dcid_sz;
  ulong scid_len = (ulong)cur[ off++ ];
  if( FD_UNLIKELY( scid_len > FD_SLOW_CID_SZ_MAX || scid_len > rem - off ) ) return -1;
  off += scid_len;

  uint  pkt_type = (uint)( (h0 >> 4) & 3U );
  ulong pkt_sz;

  if( pkt_type == FD_SLOW_PKT_RETRY ) {
    /* RFC 9000 §17.2.5: non-empty Retry Token + 16B tag */
    if( FD_UNLIKELY( rem - off <= FD_SLOW_TAG_SZ ) ) return -1;
    pkt_sz = rem;
  } else {
    if( pkt_type == FD_SLOW_PKT_INITIAL ) {
      ulong token_len = 0UL;
      ulong v_sz = fd_slow_varint_dec( cur + off, rem - off, &token_len );
      if( FD_UNLIKELY( !v_sz ) ) return -1;
      off += v_sz;
      if( FD_UNLIKELY( token_len > rem - off ) ) return -1;
      off += token_len;
    }
    ulong payload_len = 0UL;
    ulong v_sz = fd_slow_varint_dec( cur + off, rem - off, &payload_len );
    if( FD_UNLIKELY( !v_sz ) ) return -1;
    off += v_sz;
    if( FD_UNLIKELY( payload_len < 20UL || payload_len > rem - off ) ) return -1;
    pkt_sz = off + payload_len;
  }

  *out_pkt      = cur;
  *out_pkt_sz   = pkt_sz;
  *out_pkt_type = pkt_type;
  iter->off     = iter_off + pkt_sz;
  iter->pkt_cnt = (pkt_cnt + 1U) & 15U;
  return 1;
}

/* Encoders ***********************************************************/

static inline ulong
fd_slow_enc_lh_prefix( uchar *       out,
                       ulong         out_max,
                       uint          pkt_type,
                       uint          pn_len,
                       uchar const * dcid,
                       ulong         dcid_len,
                       uchar const * scid,
                       ulong         scid_len ) {
  __CPROVER_assert( pkt_type <= 3U, "lh pkt_type in [0, 3]" );
  __CPROVER_assert( pn_len >= 1U && pn_len <= 4U, "pn_len in [1, 4]" );
  if( FD_UNLIKELY( dcid_len > FD_SLOW_CID_SZ_MAX || scid_len > FD_SLOW_CID_SZ_MAX ) ) return 0UL;
  ulong need = 7UL + dcid_len + scid_len;
  if( FD_UNLIKELY( out_max < need ) ) return 0UL;

  /* Header Form=1 (0x80), Fixed Bit=1 (0x40), Type (2 bits), Reserved=00, PN len */
  out[ 0 ] = (uchar)( 0xc0U | ((pkt_type & 3U) << 4) | ((pn_len - 1U) & 3U) );
  FD_STORE( uint, out + 1UL, fd_uint_bswap( FD_SLOW_QUIC_V1 ) );

  out[ 5 ] = (uchar)dcid_len;
  fd_slow_cid_copy( out + 6UL, dcid, dcid_len );
  ulong off = 6UL + dcid_len;

  out[ off++ ] = (uchar)scid_len;
  fd_slow_cid_copy( out + off, scid, scid_len );
  return off + scid_len;
}

ulong
fd_slow_enc_initial_hdr( uchar *       out,
                         ulong         out_max,
                         uchar const * dcid,
                         ulong         dcid_len,
                         uchar const * scid,
                         ulong         scid_len,
                         uchar const * token,
                         ulong         token_len,
                         ulong         payload_len,
                         ulong         pktnum,
                         uint          pn_len ) {
  if( FD_UNLIKELY( (pn_len - 1U) > 3U ) ) return 0UL;
  if( FD_UNLIKELY( pktnum > FD_SLOW_PN_MAX ) ) return 0UL;
  if( FD_UNLIKELY( token_len && !token ) ) return 0UL;

  ulong tok_vsz = fd_slow_varint_sz( token_len );
  ulong len_vsz = fd_slow_varint_sz( payload_len );
  if( FD_UNLIKELY( !tok_vsz || !len_vsz ) ) return 0UL;

  ulong off = fd_slow_enc_lh_prefix(
      out, out_max, FD_SLOW_PKT_INITIAL, pn_len, dcid, dcid_len, scid, scid_len );
  if( FD_UNLIKELY( !off ) ) return 0UL;

  ulong fixed_tail = tok_vsz + len_vsz + (ulong)pn_len;
  if( FD_UNLIKELY( fixed_tail > out_max - off || token_len > out_max - off - fixed_tail ) ) {
    return 0UL;
  }

  off += fd_slow_varint_enc_unchecked( out + off, token_len );
  if( token_len ) {
    fd_memcpy( out + off, token, token_len );
    off += token_len;
  }
  off += fd_slow_varint_enc_unchecked( out + off, payload_len );
  fd_slow_pn_write( out + off, pktnum, pn_len );
  return off + (ulong)pn_len;
}

static inline ulong
fd_slow_enc_lh_len_hdr( uchar *       out,
                        ulong         out_max,
                        uint          pkt_type,
                        uchar const * dcid,
                        ulong         dcid_len,
                        uchar const * scid,
                        ulong         scid_len,
                        ulong         payload_len,
                        ulong         pktnum,
                        uint          pn_len ) {
  if( FD_UNLIKELY( (pn_len - 1U) > 3U ) ) return 0UL;
  if( FD_UNLIKELY( pktnum > FD_SLOW_PN_MAX ) ) return 0UL;

  ulong len_vsz = fd_slow_varint_sz( payload_len );
  if( FD_UNLIKELY( !len_vsz ) ) return 0UL;

  ulong off = fd_slow_enc_lh_prefix(
      out, out_max, pkt_type, pn_len, dcid, dcid_len, scid, scid_len );
  if( FD_UNLIKELY( !off ) ) return 0UL;

  if( FD_UNLIKELY( len_vsz + (ulong)pn_len > out_max - off ) ) return 0UL;
  off += fd_slow_varint_enc_unchecked( out + off, payload_len );
  fd_slow_pn_write( out + off, pktnum, pn_len );
  return off + (ulong)pn_len;
}

ulong
fd_slow_enc_handshake_hdr( uchar *       out,
                           ulong         out_max,
                           uchar const * dcid,
                           ulong         dcid_len,
                           uchar const * scid,
                           ulong         scid_len,
                           ulong         payload_len,
                           ulong         pktnum,
                           uint          pn_len ) {
  return fd_slow_enc_lh_len_hdr(
      out, out_max, FD_SLOW_PKT_HANDSHAKE,
      dcid, dcid_len, scid, scid_len, payload_len, pktnum, pn_len );
}

ulong
fd_slow_enc_zero_rtt_hdr( uchar *       out,
                          ulong         out_max,
                          uchar const * dcid,
                          ulong         dcid_len,
                          uchar const * scid,
                          ulong         scid_len,
                          ulong         payload_len,
                          ulong         pktnum,
                          uint          pn_len ) {
  return fd_slow_enc_lh_len_hdr(
      out, out_max, FD_SLOW_PKT_ZERO_RTT,
      dcid, dcid_len, scid, scid_len, payload_len, pktnum, pn_len );
}

ulong
fd_slow_enc_1rtt_hdr( uchar *       out,
                      ulong         out_max,
                      uchar const * dcid,
                      ulong         dcid_len,
                      ulong         pktnum,
                      uint          pn_len,
                      int           key_phase,
                      int           spin ) {
  if( FD_UNLIKELY( dcid_len > FD_SLOW_CID_SZ_MAX ) ) return 0UL;
  if( FD_UNLIKELY( (pn_len - 1U) > 3U ) ) return 0UL;
  if( FD_UNLIKELY( pktnum > FD_SLOW_PN_MAX ) ) return 0UL;
  ulong need = 1UL + dcid_len + (ulong)pn_len;
  if( FD_UNLIKELY( out_max < need ) ) return 0UL;

  /* Header Form=0, Fixed Bit=1 (0x40), Spin (0x20), Reserved=00, Key Phase (0x04), PN len */
  out[ 0 ] = (uchar)( 0x40U
                    | ( spin      ? 0x20U : 0U )
                    | ( key_phase ? 0x04U : 0U )
                    | ( (pn_len - 1U) & 3U ) );
  fd_slow_cid_copy( out + 1UL, dcid, dcid_len );
  fd_slow_pn_write( out + 1UL + dcid_len, pktnum, pn_len );
  return need;
}

static ulong
fd_slow_build_retry_pseudo( uchar *       pseudo,
                            ulong         pseudo_max,
                            uchar const * odcid,
                            ulong         odcid_len,
                            uchar const * retry_no_tag,
                            ulong         retry_no_tag_sz ) {
  if( FD_UNLIKELY( odcid_len > FD_SLOW_CID_SZ_MAX ) ) return 0UL;
  if( FD_UNLIKELY( 1UL + odcid_len > pseudo_max ) ) return 0UL;
  if( FD_UNLIKELY( retry_no_tag_sz > pseudo_max - 1UL - odcid_len ) ) return 0UL;

  ulong off = 0UL;
  pseudo[ off++ ] = (uchar)odcid_len;
  if( odcid_len ) {
    fd_memcpy( pseudo + off, odcid, odcid_len );
    off += odcid_len;
  }
  if( retry_no_tag_sz ) {
    fd_memcpy( pseudo + off, retry_no_tag, retry_no_tag_sz );
    off += retry_no_tag_sz;
  }
  return off;
}

ulong
fd_slow_enc_retry_pkt( uchar *       out,
                       ulong         out_max,
                       uchar const * odcid,
                       ulong         odcid_len,
                       uchar const * dcid,
                       ulong         dcid_len,
                       uchar const * scid,
                       ulong         scid_len,
                       uchar const * token,
                       ulong         token_len ) {
  if( FD_UNLIKELY( odcid_len > FD_SLOW_CID_SZ_MAX ) ) return 0UL;
  if( FD_UNLIKELY( !token || !token_len ) ) return 0UL;
  if( FD_UNLIKELY( token_len > 2048UL ) ) return 0UL;

  /* pn_len=1 sets low 4 unused bits to 0 (h0 = 0xf0) */
  ulong off = fd_slow_enc_lh_prefix(
      out, out_max, FD_SLOW_PKT_RETRY, 1U, dcid, dcid_len, scid, scid_len );
  if( FD_UNLIKELY( !off ) ) return 0UL;

  if( FD_UNLIKELY( token_len + FD_SLOW_TAG_SZ > out_max - off ) ) return 0UL;
  fd_memcpy( out + off, token, token_len );
  off += token_len;

  /* Compute Retry Integrity Tag over Retry Pseudo-Packet */
  uchar pseudo[ 1UL + FD_SLOW_CID_SZ_MAX + 7UL + 2UL * FD_SLOW_CID_SZ_MAX + 2048UL ];
  ulong pseudo_sz = fd_slow_build_retry_pseudo(
      pseudo, sizeof(pseudo), odcid, odcid_len, out, off );
  if( FD_UNLIKELY( !pseudo_sz ) ) return 0UL;

  fd_slow_pkt_retry_tag( out + off, pseudo, pseudo_sz );
  return off + FD_SLOW_TAG_SZ;
}

int
fd_slow_verify_retry_tag( uchar const * odcid,
                          ulong         odcid_len,
                          uchar const * retry_pkt,
                          ulong         retry_pkt_sz ) {
  if( FD_UNLIKELY( odcid_len > FD_SLOW_CID_SZ_MAX ) ) return 0;
  if( FD_UNLIKELY( retry_pkt_sz <= FD_SLOW_TAG_SZ || retry_pkt_sz > 2200UL ) ) return 0;

  ulong no_tag_sz = retry_pkt_sz - FD_SLOW_TAG_SZ;
  uchar pseudo[ 1UL + FD_SLOW_CID_SZ_MAX + 2200UL ];
  ulong pseudo_sz = fd_slow_build_retry_pseudo(
      pseudo, sizeof(pseudo), odcid, odcid_len, retry_pkt, no_tag_sz );
  if( FD_UNLIKELY( !pseudo_sz ) ) return 0;

  uchar expected[ FD_SLOW_TAG_SZ ];
  fd_slow_pkt_retry_tag( expected, pseudo, pseudo_sz );

  /* Constant-time comparison */
  uchar const * got = retry_pkt + no_tag_sz;
  uint diff = 0U;
  for( ulong i=0UL; i<FD_SLOW_TAG_SZ; i++ ) {
    diff |= (uint)( expected[ i ] ^ got[ i ] );
  }
  FD_COMPILER_FORGET( diff );
  fd_memzero_explicit( expected, sizeof(expected) );
  return diff == 0U;
}
