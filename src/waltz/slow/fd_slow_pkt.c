#include "fd_slow_pkt.h"
#include "fd_slow_crypto.h"

/* parse_lh_prefix parses the Long Header of a pkt_type packet through
   the SCID.  Returns the offset after the SCID, or 0 on error. */

static ulong
parse_lh_prefix( fd_slow_long_pkt_t * out,
                 uchar const *        buf,
                 ulong                sz,
                 uint                 pkt_type ) {
  if( FD_UNLIKELY( sz < 7UL || sz > FD_SLOW_PKT_SZ_MAX ) ) return 0UL;
  uint h0 = (uint)buf[ 0 ];
  if( FD_UNLIKELY( (h0 & 0xf0U) != (0xc0U | (pkt_type << 4)) ) ) return 0UL;
  if( FD_UNLIKELY( FD_LOAD( uint, buf + 1UL ) != fd_uint_bswap( FD_SLOW_QUIC_V1 ) ) ) return 0UL;

  ulong dcid_len = (ulong)buf[ 5 ];
  if( FD_UNLIKELY( dcid_len > FD_SLOW_CID_SZ_MAX || dcid_len >= sz - 6UL ) ) return 0UL;
  out->dcid.len = (uchar)dcid_len;
  fd_slow_cid_copy( out->dcid.buf, buf + 6UL, dcid_len );

  ulong off      = 6UL + dcid_len;
  ulong scid_len = (ulong)buf[ off++ ];
  if( FD_UNLIKELY( scid_len > FD_SLOW_CID_SZ_MAX || scid_len > sz - off ) ) return 0UL;
  out->scid.len = (uchar)scid_len;
  fd_slow_cid_copy( out->scid.buf, buf + off, scid_len );
  return off + scid_len;
}

/* parse_lh_len parses the Length field at buf+off and locates the packet
   number after it.  Returns the total packet size, or 0 on error. */

static ulong
parse_lh_len( fd_slow_long_pkt_t * out,
              uchar const *        buf,
              ulong                sz,
              ulong                off ) {
  ulong payload_len = 0UL;
  ulong n = fd_slow_varint_dec( buf + off, sz - off, &payload_len );
  if( FD_UNLIKELY( !n ) ) return 0UL;
  off += n;

  /* Require at least 20 bytes for header protection sampling and AEAD tag. */
  if( FD_UNLIKELY( payload_len < 20UL || payload_len > sz - off ) ) return 0UL;

  out->pktnum_off = off;
  out->total_sz   = off + payload_len;
  return out->total_sz;
}

ulong
fd_slow_parse_initial( fd_slow_long_pkt_t * out,
                       uchar const *        buf,
                       ulong                sz ) {
  ulong off = parse_lh_prefix( out, buf, sz, FD_SLOW_PKT_INITIAL );
  if( FD_UNLIKELY( !off ) ) return 0UL;

  ulong token_len = 0UL;
  ulong n = fd_slow_varint_dec( buf + off, sz - off, &token_len );
  if( FD_UNLIKELY( !n ) ) return 0UL;
  off += n;
  if( FD_UNLIKELY( token_len > sz - off ) ) return 0UL;

  out->token_off = (ushort)off;
  out->token_len = (ushort)token_len;
  return parse_lh_len( out, buf, sz, off + token_len );
}

ulong
fd_slow_parse_handshake( fd_slow_long_pkt_t * out,
                         uchar const *        buf,
                         ulong                sz ) {
  ulong off = parse_lh_prefix( out, buf, sz, FD_SLOW_PKT_HANDSHAKE );
  return FD_LIKELY( off ) ? parse_lh_len( out, buf, sz, off ) : 0UL;
}

ulong
fd_slow_parse_retry( fd_slow_long_pkt_t * out,
                     uchar const *        buf,
                     ulong                sz ) {
  ulong off = parse_lh_prefix( out, buf, sz, FD_SLOW_PKT_RETRY );
  if( FD_UNLIKELY( !off ) ) return 0UL;

  /* RFC 9000 Section 17.2.5: Retry packets require a non-empty token and tag. */
  if( FD_UNLIKELY( sz - off <= FD_SLOW_TAG_SZ ) ) return 0UL;

  out->total_sz          = sz;
  out->token_off         = (ushort)off;
  out->token_len         = (ushort)( sz - off - FD_SLOW_TAG_SZ );
  out->integrity_tag_off = (ushort)( sz - FD_SLOW_TAG_SZ );
  return sz;
}

int
fd_slow_coalesce_next( fd_slow_coalesce_t * iter,
                       ulong *              out_pkt_off,
                       ulong *              out_pkt_sz,
                       uint *               out_pkt_type ) {
  if( iter->off >= iter->sz ) return 0;
  if( FD_UNLIKELY( iter->pkt_cnt >= FD_SLOW_COALESCE_MAX ) ) return -1;

  uchar const * pkt = iter->buf + iter->off;
  ulong         rem = iter->sz  - iter->off;

  uint  pkt_type;
  ulong pkt_sz;
  if( FD_LIKELY( !fd_slow_h0_hdr_form( pkt[ 0 ] ) ) ) {
    /* Short Header consumes the remainder of the datagram. */
    pkt_type = FD_SLOW_PKT_ONE_RTT;
    pkt_sz   = fd_slow_parse_1rtt( pkt, rem, iter->short_dcid_sz, NULL );
  } else {
    fd_slow_long_pkt_t lh;
    pkt_type = (uint)( pkt[ 0 ] >> 4 ) & 3U;
    switch( pkt_type ) {
    case FD_SLOW_PKT_INITIAL: pkt_sz = fd_slow_parse_initial( &lh, pkt, rem ); break;
    case FD_SLOW_PKT_RETRY:   pkt_sz = fd_slow_parse_retry  ( &lh, pkt, rem ); break;
    default: { /* Handshake and 0-RTT */
      ulong off = parse_lh_prefix( &lh, pkt, rem, pkt_type );
      pkt_sz = off ? parse_lh_len( &lh, pkt, rem, off ) : 0UL;
    }
    }
  }
  if( FD_UNLIKELY( !pkt_sz ) ) return -1;

  /* RFC 9000 Section 12.2: all coalesced packets must share one DCID. */
  int           is_short = pkt_type == FD_SLOW_PKT_ONE_RTT;
  uchar const * dcid     = is_short ? pkt + 1UL           : pkt + 6UL;
  ulong         dcid_len = is_short ? iter->short_dcid_sz : (ulong)pkt[ 5 ];
  if( !iter->pkt_cnt ) {
    iter->dcid.len = (uchar)dcid_len;
    fd_slow_cid_copy( iter->dcid.buf, dcid, dcid_len );
  } else if( FD_UNLIKELY( dcid_len != (ulong)iter->dcid.len || !fd_memeq( dcid, iter->dcid.buf, dcid_len ) ) ) {
    return -1;
  }

  *out_pkt_off  = iter->off;
  *out_pkt_sz   = pkt_sz;
  *out_pkt_type = pkt_type;
  iter->off    += pkt_sz;
  iter->pkt_cnt++;
  return 1;
}

/* Encoders ***********************************************************/

ulong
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
fd_slow_enc_retry_pkt( uchar *                    out,
                       ulong                      out_max,
                       fd_slow_long_pkt_t const * ipkt,
                       uchar const *              scid,
                       ulong                      scid_len,
                       uchar const *              token,
                       ulong                      token_len ) {
  if( FD_UNLIKELY( ipkt->dcid.len > FD_SLOW_CID_SZ_MAX ) ) return 0UL;
  if( FD_UNLIKELY( !token_len || token_len > FD_SLOW_RETRY_TOKEN_MAX ) ) return 0UL;

  /* Use pn_len 1 to leave the four unused Retry header bits zero. */
  ulong off = fd_slow_enc_lh_prefix(
      out, out_max, FD_SLOW_PKT_RETRY, 1U, ipkt->scid.buf, ipkt->scid.len, scid, scid_len );
  if( FD_UNLIKELY( !off ) ) return 0UL;

  if( FD_UNLIKELY( token_len + FD_SLOW_TAG_SZ > out_max - off ) ) return 0UL;
  fd_memcpy( out + off, token, token_len );
  off += token_len;

  fd_slow_retry_integrity_tag( out + off, ipkt->dcid.buf, ipkt->dcid.len, out, off );
  return off + FD_SLOW_TAG_SZ;
}
