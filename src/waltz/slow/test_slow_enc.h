#ifndef HEADER_fd_src_waltz_slow_test_slow_enc_h
#define HEADER_fd_src_waltz_slow_test_slow_enc_h

/* test_slow_enc.h -- QUIC packet, frame, and ACK encoders for unit
   tests */

#include "fd_slow_ack.h"
#include "fd_slow_frame.h"
#include "fd_slow_pkt.h"

/* fd_slow_ack_range_t is the inclusive packet number range [lo,hi] */

struct fd_slow_ack_range {
  ulong lo;
  ulong hi;
};

typedef struct fd_slow_ack_range fd_slow_ack_range_t;

FD_PROTOTYPES_BEGIN

/* enc_len_pn appends the Length and packet number fields of a Long
   Header at out+off.  Returns the header size, or 0 on error. */

static inline ulong
enc_len_pn( uchar * out,
            ulong   out_max,
            ulong   off,
            ulong   payload_len,
            ulong   pktnum,
            uint    pn_len ) {
  ulong n = fd_slow_varint_enc( out + off, out_max - off, payload_len );
  if( !n || (ulong)pn_len > out_max - off - n ) return 0UL;
  fd_slow_pn_write( out + off + n, pktnum, pn_len );
  return off + n + (ulong)pn_len;
}

/* enc_varints encodes a frame made of a one byte type and the cnt varints
   at v into out.  Returns bytes written, or 0 on error. */

static inline ulong
enc_varints( uchar *       out,
             ulong         out_max,
             uchar         type,
             ulong const * v,
             ulong         cnt ) {
  if( FD_UNLIKELY( !out_max ) ) return 0UL;
  out[ 0 ] = type;
  ulong off = 1UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    ulong n = fd_slow_varint_enc( out + off, out_max - off, v[ i ] );
    if( FD_UNLIKELY( !n ) ) return 0UL;
    off += n;
  }
  return off;
}

/* fd_slow_enc_initial_hdr encodes an unprotected QUIC v1 Initial
   header into out.  Returns header bytes written, or 0 on error. */

static inline ulong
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
  if( (pn_len - 1U) > 3U || pktnum > FD_SLOW_PN_MAX || (token_len && !token) ) return 0UL;
  ulong off = fd_slow_enc_lh_prefix( out, out_max, FD_SLOW_PKT_INITIAL, pn_len, dcid, dcid_len, scid, scid_len );
  if( !off ) return 0UL;
  ulong n = fd_slow_varint_enc( out + off, out_max - off, token_len );
  if( !n || token_len > out_max - off - n ) return 0UL;
  off += n;
  if( token_len ) fd_memcpy( out + off, token, token_len );
  return enc_len_pn( out, out_max, off + token_len, payload_len, pktnum, pn_len );
}

/* fd_slow_enc_handshake_hdr encodes an unprotected QUIC v1 Handshake
   header into out.  Returns header bytes written, or 0 on error. */

static inline ulong
fd_slow_enc_handshake_hdr( uchar *       out,
                           ulong         out_max,
                           uchar const * dcid,
                           ulong         dcid_len,
                           uchar const * scid,
                           ulong         scid_len,
                           ulong         payload_len,
                           ulong         pktnum,
                           uint          pn_len ) {
  if( (pn_len - 1U) > 3U || pktnum > FD_SLOW_PN_MAX ) return 0UL;
  ulong off = fd_slow_enc_lh_prefix( out, out_max, FD_SLOW_PKT_HANDSHAKE, pn_len, dcid, dcid_len, scid, scid_len );
  return off ? enc_len_pn( out, out_max, off, payload_len, pktnum, pn_len ) : 0UL;
}

/* fd_slow_enc_1rtt_hdr encodes an unprotected QUIC v1 Short Header
   into out.  Returns header bytes written, or 0 on error. */

static inline ulong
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

  out[ 0 ] = (uchar)( 0x40U
                    | ( spin      ? 0x20U : 0U )
                    | ( key_phase ? 0x04U : 0U )
                    | ( (pn_len - 1U) & 3U ) );
  if( dcid_len ) fd_memcpy( out + 1UL, dcid, dcid_len );
  fd_slow_pn_write( out + 1UL + dcid_len, pktnum, pn_len );
  return need;
}

/* fd_slow_enc_padding encodes pad_sz PADDING bytes into out.  Returns
   bytes written, or 0 on insufficient space. */

static inline ulong
fd_slow_enc_padding( uchar * out,
                     ulong   out_max,
                     ulong   pad_sz ) {
  if( FD_UNLIKELY( pad_sz > out_max ) ) return 0UL;
  if( pad_sz ) fd_memset( out, 0, pad_sz );
  return pad_sz;
}

/* fd_slow_enc_ack encodes an ACK frame from strictly descending,
   non-adjacent ranges into out.  Returns bytes written, or 0 on error. */

static inline ulong
fd_slow_enc_ack( uchar *                     out,
                 ulong                       out_max,
                 fd_slow_ack_range_t const * ranges,
                 ulong                       range_cnt,
                 ulong                       ack_delay ) {
  if( FD_UNLIKELY( !ranges || !range_cnt ) ) return 0UL;
  ulong largest_acked = ranges[ 0 ].hi;
  ulong prev_lo       = ranges[ 0 ].lo;
  if( FD_UNLIKELY( prev_lo > largest_acked || largest_acked > FD_SLOW_PN_MAX ) ) return 0UL;

  ulong first_range = largest_acked - prev_lo;
  ulong addl_cnt    = range_cnt - 1UL;
  if( FD_UNLIKELY( ack_delay > FD_SLOW_VARINT_MAX || addl_cnt > FD_SLOW_VARINT_MAX ) ) return 0UL;

  ulong off = 0UL;
  ulong hdr_sz = 1UL + fd_slow_varint_sz( largest_acked )
                     + fd_slow_varint_sz( ack_delay )
                     + fd_slow_varint_sz( addl_cnt )
                     + fd_slow_varint_sz( first_range );
  if( FD_UNLIKELY( hdr_sz > out_max ) ) return 0UL;
  out[ off++ ] = FD_SLOW_FRAME_ACK;
  off += fd_slow_varint_enc( out + off, out_max - off, largest_acked );
  off += fd_slow_varint_enc( out + off, out_max - off, ack_delay );
  off += fd_slow_varint_enc( out + off, out_max - off, addl_cnt );
  off += fd_slow_varint_enc( out + off, out_max - off, first_range );

  for( ulong i=1UL; i<range_cnt; i++ ) {
    ulong lo = ranges[ i ].lo;
    ulong hi = ranges[ i ].hi;
    if( FD_UNLIKELY( lo > hi || prev_lo < 2UL || hi > prev_lo - 2UL ) ) return 0UL;
    ulong gap  = prev_lo - hi - 2UL;
    ulong rlen = hi - lo;

    if( FD_UNLIKELY( fd_slow_varint_sz( gap ) + fd_slow_varint_sz( rlen ) > out_max - off ) ) return 0UL;
    off += fd_slow_varint_enc( out + off, out_max - off, gap );
    off += fd_slow_varint_enc( out + off, out_max - off, rlen );
    prev_lo = lo;
  }
  return off;
}

/* fd_slow_enc_reset_stream encodes a RESET_STREAM frame into out.
   Returns bytes written, or 0 on error. */

static inline ulong
fd_slow_enc_reset_stream( uchar * out,
                          ulong   out_max,
                          ulong   stream_id,
                          ulong   app_err_code,
                          ulong   final_size ) {
  return enc_varints( out, out_max, FD_SLOW_FRAME_RESET_STREAM, (ulong[]){ stream_id, app_err_code, final_size }, 3UL );
}

/* fd_slow_enc_stop_sending encodes a STOP_SENDING frame into out.
   Returns bytes written, or 0 on error. */

static inline ulong
fd_slow_enc_stop_sending( uchar * out,
                          ulong   out_max,
                          ulong   stream_id,
                          ulong   app_err_code ) {
  return enc_varints( out, out_max, FD_SLOW_FRAME_STOP_SENDING, (ulong[]){ stream_id, app_err_code }, 2UL );
}

/* fd_slow_enc_max_data encodes a MAX_DATA frame into out.  Returns
   bytes written, or 0 on error. */

static inline ulong
fd_slow_enc_max_data( uchar * out,
                      ulong   out_max,
                      ulong   max_data ) {
  return enc_varints( out, out_max, FD_SLOW_FRAME_MAX_DATA, &max_data, 1UL );
}

/* fd_slow_enc_max_stream_data encodes a MAX_STREAM_DATA frame into out.
   Returns bytes written, or 0 on error. */

static inline ulong
fd_slow_enc_max_stream_data( uchar * out,
                             ulong   out_max,
                             ulong   stream_id,
                             ulong   max_stream_data ) {
  return enc_varints( out, out_max, FD_SLOW_FRAME_MAX_STREAM_DATA, (ulong[]){ stream_id, max_stream_data }, 2UL );
}

/* fd_slow_enc_max_streams encodes a unidirectional or bidirectional
   MAX_STREAMS frame into out.  Returns bytes written, or 0 on error. */

static inline ulong
fd_slow_enc_max_streams( uchar * out,
                         ulong   out_max,
                         int     is_uni,
                         ulong   max_streams ) {
  if( FD_UNLIKELY( max_streams > (1UL<<60) ) ) return 0UL;
  return enc_varints( out, out_max, is_uni ? FD_SLOW_FRAME_MAX_STREAMS_UNI : FD_SLOW_FRAME_MAX_STREAMS_BIDI, &max_streams, 1UL );
}

/* fd_slow_enc_new_cid encodes a NEW_CONNECTION_ID frame into out.
   Returns bytes written, or 0 on error. */

static inline ulong
fd_slow_enc_new_cid( uchar *       out,
                     ulong         out_max,
                     ulong         seq,
                     ulong         retire_prior_to,
                     uchar const * cid,
                     ulong         cid_len,
                     uchar const   reset_token[ 16 ] ) {
  if( FD_UNLIKELY( retire_prior_to > seq ) ) return 0UL;
  if( FD_UNLIKELY( cid_len < 1UL || cid_len > FD_SLOW_CID_SZ_MAX || !cid ) ) return 0UL;

  ulong sq_sz = fd_slow_varint_sz( seq );
  ulong rt_sz = fd_slow_varint_sz( retire_prior_to );
  if( FD_UNLIKELY( !sq_sz || !rt_sz ) ) return 0UL;
  ulong need = 1UL + sq_sz + rt_sz + 1UL + cid_len + 16UL;
  if( FD_UNLIKELY( need > out_max ) ) return 0UL;

  ulong off = 0UL;
  out[ off++ ] = FD_SLOW_FRAME_NEW_CID;
  off += fd_slow_varint_enc( out + off, out_max - off, seq );
  off += fd_slow_varint_enc( out + off, out_max - off, retire_prior_to );
  out[ off++ ] = (uchar)cid_len;
  fd_memcpy( out + off, cid, cid_len );
  off += cid_len;
  fd_memcpy( out + off, reset_token, 16UL );
  return off + 16UL;
}

/* fd_slow_enc_path_challenge encodes a PATH_CHALLENGE frame into out.
   Returns bytes written, or 0 on error. */

static inline ulong
fd_slow_enc_path_challenge( uchar *     out,
                            ulong       out_max,
                            uchar const data[ 8 ] ) {
  if( FD_UNLIKELY( out_max < 9UL ) ) return 0UL;
  out[ 0 ] = FD_SLOW_FRAME_PATH_CHALLENGE;
  FD_STORE( ulong, out + 1UL, FD_LOAD( ulong, data ) );
  return 9UL;
}

/* fd_slow_ack_extract_ranges extracts up to max_ranges descending
   contiguous packet number ranges into out_ranges.  Returns the count
   written. */

static inline uint
fd_slow_ack_extract_ranges( fd_slow_ack_t const * ack,
                            fd_slow_ack_range_t * out_ranges,
                            uint                  max_ranges ) {
  uint cnt = 0U;
  for( ulong k=0UL; k<FD_SLOW_ACK_WIN_BITS; k++ ) {
    if( !( ( ack->mask[ k>>6 ] >> (k & 63UL) ) & 1UL ) ) continue;
    ulong pn = ack->largest_rx_pn - k;
    if( !cnt || out_ranges[ cnt-1U ].lo != pn+1UL ) {
      if( cnt == max_ranges ) break;
      out_ranges[ cnt++ ].hi = pn;
    }
    out_ranges[ cnt-1U ].lo = pn;
  }
  return cnt;
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_test_slow_enc_h */
