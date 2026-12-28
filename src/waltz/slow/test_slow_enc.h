#ifndef HEADER_fd_src_waltz_slow_test_slow_enc_h
#define HEADER_fd_src_waltz_slow_test_slow_enc_h

/* test_slow_enc.h -- QUIC packet, frame, and ACK encoders for unit
   tests */

#include "fd_slow_ack.h"
#include "fd_slow_frame.h"
#include "fd_slow_pkt.h"

FD_PROTOTYPES_BEGIN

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
  if( dcid_len > FD_SLOW_CID_SZ_MAX || scid_len > FD_SLOW_CID_SZ_MAX ) return 0UL;
  if( (pn_len - 1U) > 3U || pktnum > FD_SLOW_PN_MAX ) return 0UL;
  ulong len_vsz = fd_slow_varint_sz( payload_len );
  if( !len_vsz || 7UL + dcid_len + scid_len + len_vsz + (ulong)pn_len > out_max ) return 0UL;

  ulong off = 0UL;
  out[ off ] = (uchar)( 0xc0U | (FD_SLOW_PKT_HANDSHAKE << 4) | (pn_len - 1U) );
  off += 1UL;
  FD_STORE( uint, out + off, fd_uint_bswap( FD_SLOW_QUIC_V1 ) );
  off += 4UL;
  out[ off++ ] = (uchar)dcid_len;
  if( dcid_len ) fd_memcpy( out + off, dcid, dcid_len );
  off += dcid_len;
  out[ off++ ] = (uchar)scid_len;
  if( scid_len ) fd_memcpy( out + off, scid, scid_len );
  off += scid_len;
  off += fd_slow_varint_enc( out + off, len_vsz, payload_len );
  fd_slow_pn_write( out + off, pktnum, pn_len );
  return off + (ulong)pn_len;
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
  ulong s_sz = fd_slow_varint_sz( stream_id );
  ulong e_sz = fd_slow_varint_sz( app_err_code );
  ulong f_sz = fd_slow_varint_sz( final_size );
  if( FD_UNLIKELY( !s_sz || !e_sz || !f_sz ) ) return 0UL;
  ulong need = 1UL + s_sz + e_sz + f_sz;
  if( FD_UNLIKELY( need > out_max ) ) return 0UL;

  ulong off = 0UL;
  out[ off++ ] = FD_SLOW_FRAME_RESET_STREAM;
  off += fd_slow_varint_enc( out + off, out_max - off, stream_id );
  off += fd_slow_varint_enc( out + off, out_max - off, app_err_code );
  off += fd_slow_varint_enc( out + off, out_max - off, final_size );
  return off;
}

/* fd_slow_enc_stop_sending encodes a STOP_SENDING frame into out.
   Returns bytes written, or 0 on error. */

static inline ulong
fd_slow_enc_stop_sending( uchar * out,
                          ulong   out_max,
                          ulong   stream_id,
                          ulong   app_err_code ) {
  ulong s_sz = fd_slow_varint_sz( stream_id );
  ulong e_sz = fd_slow_varint_sz( app_err_code );
  if( FD_UNLIKELY( !s_sz || !e_sz ) ) return 0UL;
  ulong need = 1UL + s_sz + e_sz;
  if( FD_UNLIKELY( need > out_max ) ) return 0UL;

  ulong off = 0UL;
  out[ off++ ] = FD_SLOW_FRAME_STOP_SENDING;
  off += fd_slow_varint_enc( out + off, out_max - off, stream_id );
  off += fd_slow_varint_enc( out + off, out_max - off, app_err_code );
  return off;
}

/* fd_slow_enc_max_data encodes a MAX_DATA frame into out.  Returns
   bytes written, or 0 on error. */

static inline ulong
fd_slow_enc_max_data( uchar * out,
                      ulong   out_max,
                      ulong   max_data ) {
  if( FD_UNLIKELY( out_max < 1UL ) ) return 0UL;
  out[ 0 ] = FD_SLOW_FRAME_MAX_DATA;
  ulong n = fd_slow_varint_enc( out + 1UL, out_max - 1UL, max_data );
  return n ? (1UL + n) : 0UL;
}

/* fd_slow_enc_max_stream_data encodes a MAX_STREAM_DATA frame into out.
   Returns bytes written, or 0 on error. */

static inline ulong
fd_slow_enc_max_stream_data( uchar * out,
                             ulong   out_max,
                             ulong   stream_id,
                             ulong   max_stream_data ) {
  ulong s_sz = fd_slow_varint_sz( stream_id );
  ulong m_sz = fd_slow_varint_sz( max_stream_data );
  if( FD_UNLIKELY( !s_sz || !m_sz ) ) return 0UL;
  ulong need = 1UL + s_sz + m_sz;
  if( FD_UNLIKELY( need > out_max ) ) return 0UL;

  ulong off = 0UL;
  out[ off++ ] = FD_SLOW_FRAME_MAX_STREAM_DATA;
  off += fd_slow_varint_enc( out + off, out_max - off, stream_id );
  off += fd_slow_varint_enc( out + off, out_max - off, max_stream_data );
  return off;
}

/* fd_slow_enc_max_streams encodes a unidirectional or bidirectional
   MAX_STREAMS frame into out.  Returns bytes written, or 0 on error. */

static inline ulong
fd_slow_enc_max_streams( uchar * out,
                         ulong   out_max,
                         int     is_uni,
                         ulong   max_streams ) {
  if( FD_UNLIKELY( out_max < 1UL || max_streams > (1UL<<60) ) ) return 0UL;
  out[ 0 ] = is_uni ? FD_SLOW_FRAME_MAX_STREAMS_UNI : FD_SLOW_FRAME_MAX_STREAMS_BIDI;
  ulong n = fd_slow_varint_enc( out + 1UL, out_max - 1UL, max_streams );
  return n ? (1UL + n) : 0UL;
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
  ulong hi_pn = ack->largest_rx_pn;
  if( FD_UNLIKELY( hi_pn == FD_SLOW_ACK_PN_NONE || !max_ranges ) ) {
    return 0U;
  }

  uint cap       = fd_uint_min( max_ranges, FD_SLOW_ACK_RANGE_MAX );
  uint cnt       = 0U;
  int  in_run    = 0;
  uint run_start = 0U;

  for( uint wi=0U; wi<FD_SLOW_ACK_WIN_WORDS; wi++ ) {
    ulong w    = ack->mask[ wi ];
    uint  base = wi << 6;

    if( w == ~0UL ) {
      if( !in_run ) {
        run_start = base;
        in_run    = 1;
      }
      continue;
    }
    if( w == 0UL ) {
      if( in_run ) {
        out_ranges[ cnt ].hi = hi_pn - (ulong)run_start;
        out_ranges[ cnt ].lo = hi_pn - (ulong)(base - 1U);
        cnt++;
        if( cnt >= cap ) return cnt;
        in_run = 0;
      }
      continue;
    }

    uint b = 0U;
    if( in_run ) {
      if( !(w & 1UL) ) {
        out_ranges[ cnt ].hi = hi_pn - (ulong)run_start;
        out_ranges[ cnt ].lo = hi_pn - (ulong)(base - 1U);
        cnt++;
        if( cnt >= cap ) return cnt;
        in_run = 0;
      } else {
        /* Partial word with bit 0 set always has a zero bit inside it. */
        uint z = (uint)fd_ulong_find_lsb( ~w );
        out_ranges[ cnt ].hi = hi_pn - (ulong)run_start;
        out_ranges[ cnt ].lo = hi_pn - (ulong)(base + z - 1U);
        cnt++;
        if( cnt >= cap ) return cnt;
        in_run = 0;
        b  = z;
        w >>= z;
      }
    }

    while( w ) {
      uint s = (uint)fd_ulong_find_lsb( w );
      b  += s;
      w >>= s;
      /* Bit 0 is set and the word is not all ones, so the run ends here. */
      uint run1 = (uint)fd_ulong_find_lsb( ~w );
      if( b + run1 == 64U ) {
        run_start = base + b;
        in_run    = 1;
        break;
      }
      out_ranges[ cnt ].hi = hi_pn - (ulong)(base + b);
      out_ranges[ cnt ].lo = hi_pn - (ulong)(base + b + run1 - 1U);
      cnt++;
      if( cnt >= cap ) return cnt;
      b  += run1;
      w >>= run1;
    }
  }

  if( in_run && cnt < cap ) {
    out_ranges[ cnt ].hi = hi_pn - (ulong)run_start;
    out_ranges[ cnt ].lo = hi_pn - 255UL;
    cnt++;
  }

  return cnt;
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_waltz_slow_test_slow_enc_h */
