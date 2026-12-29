#include "fd_slow_frame.h"

/* Frame types allowed at each encryption level, one bit per type
   (RFC 9000 Section 12.4, RFC 9221 Section 4).  1-RTT allows all. */

#define BIT( type ) ( 1UL<<FD_SLOW_FRAME_##type )

#define FRAMES_ALL ( 0x7fffffffUL | (3UL<<FD_SLOW_FRAME_DATAGRAM) )
#define FRAMES_HS  ( BIT(PADDING) | BIT(PING) | (3UL<<FD_SLOW_FRAME_ACK) | BIT(CRYPTO) | BIT(CONN_CLOSE_QUIC) )

static ulong const frames_allowed[ 4 ] = {
  [ FD_SLOW_ENC_INITIAL   ] = FRAMES_HS,
  [ FD_SLOW_ENC_HANDSHAKE ] = FRAMES_HS,
  [ FD_SLOW_ENC_APP       ] = FRAMES_ALL,
  [ FD_SLOW_ENC_ZERO_RTT  ] = FRAMES_ALL & ~( (3UL<<FD_SLOW_FRAME_ACK) | BIT(CRYPTO) | BIT(NEW_TOKEN) |
                                              BIT(PATH_RESPONSE) | BIT(HANDSHAKE_DONE) )
};

/* Frame Decoders *****************************************************/

/* The decoders below parse the frame body at buf+off into out.  They
   return the offset past the frame, or 0 if it is malformed.  Those
   marked noinline keep register spills out of the STREAM path. */

/* DEC_VARINT moves the varint at buf+off into dst. */

#define DEC_VARINT( dst ) do {                                    \
    ulong _n = fd_slow_varint_dec( buf + off, sz - off, &(dst) ); \
    if( FD_UNLIKELY( !_n ) ) return 0UL;                          \
    off += _n;                                                    \
  } while(0)

/* DEC_BYTES points dst to the len bytes at buf+off. */

#define DEC_BYTES( dst, len ) do {                    \
    if( FD_UNLIKELY( (len) > sz - off ) ) return 0UL; \
    (dst) = buf + off;                                \
    off  += (len);                                    \
  } while(0)

/* dec_padding coalesces a run of zero bytes. */

static ulong
dec_padding( fd_slow_frame_t * out,
             uchar const *     buf,
             ulong             sz,
             ulong             off ) {
  while( off + 8UL <= sz && !FD_LOAD( ulong, buf + off ) ) off += 8UL;
  while( off < sz && !buf[ off ] ) off++;
  out->type       = FD_SLOW_FRAME_PADDING;
  out->padding.sz = off;
  return off;
}

static ulong
dec_stream( fd_slow_frame_t * out,
            uchar const *     buf,
            ulong             sz,
            ulong             off,
            ulong             ftype ) {
  out->type       = FD_SLOW_FRAME_STREAM;
  out->stream.off = 0UL;
  out->stream.fin = (uchar)( ftype & 0x01UL );

  DEC_VARINT( out->stream.stream_id );
  if( ftype & 0x04UL ) DEC_VARINT( out->stream.off );
  if( ftype & 0x02UL ) DEC_VARINT( out->stream.sz );
  else                 out->stream.sz = sz - off;
  DEC_BYTES( out->stream.data, out->stream.sz );

  /* RFC 9000 Section 19.8: offset + length MUST NOT exceed 2^62 - 1 */
  if( FD_UNLIKELY( out->stream.off > FD_SLOW_VARINT_MAX - out->stream.sz ) ) return 0UL;
  return off;
}

static __attribute__((noinline)) ulong
dec_ack( fd_slow_frame_t * out,
         uchar const *     buf,
         ulong             sz,
         ulong             off,
         ulong             ftype ) {
  fd_slow_frame_ack_t * ack = &out->ack;
  out->type = FD_SLOW_FRAME_ACK;
  ack->has_ecn = (uchar)( ftype & 1UL );
  ack->ect0    = 0UL;
  ack->ect1    = 0UL;
  ack->ecn_ce  = 0UL;

  DEC_VARINT( ack->largest_acked );
  DEC_VARINT( ack->ack_delay     );
  DEC_VARINT( ack->range_cnt     );
  DEC_VARINT( ack->first_range   );
  if( FD_UNLIKELY( ack->first_range > ack->largest_acked ) ) return 0UL;

  /* Each additional range takes at least 2 bytes */
  if( FD_UNLIKELY( ack->range_cnt > ((sz - off) >> 1) ) ) return 0UL;

  ack->ranges_ptr = buf + off;
  ulong lo = ack->largest_acked - ack->first_range;
  ulong hi = 0UL;
  for( ulong i=0UL; i<ack->range_cnt; i++ ) {
    ulong n = fd_slow_ack_range_dec( buf + off, sz - off, &lo, &hi );
    if( FD_UNLIKELY( !n ) ) return 0UL;
    off += n;
  }
  ack->ranges_sz = (ulong)( buf + off - ack->ranges_ptr );

  if( ack->has_ecn ) {
    DEC_VARINT( ack->ect0   );
    DEC_VARINT( ack->ect1   );
    DEC_VARINT( ack->ecn_ce );
  }
  return off;
}

static ulong
dec_new_cid( fd_slow_frame_t * out,
             uchar const *     buf,
             ulong             sz,
             ulong             off ) {
  DEC_VARINT( out->new_cid.seq );
  DEC_VARINT( out->new_cid.retire_prior_to );
  if( FD_UNLIKELY( out->new_cid.retire_prior_to > out->new_cid.seq ) ) return 0UL;

  /* RFC 9000 Section 19.15: CID length MUST be in [1, 20] */
  if( FD_UNLIKELY( off >= sz ) ) return 0UL;
  ulong cid_len = (ulong)buf[ off++ ];
  if( FD_UNLIKELY( !cid_len || cid_len > FD_SLOW_CID_SZ_MAX ) ) return 0UL;
  if( FD_UNLIKELY( sz - off < cid_len + 16UL ) ) return 0UL;

  out->new_cid.cid.len = (uchar)cid_len;
  fd_memcpy( out->new_cid.cid.buf,     buf + off,           cid_len );
  fd_memcpy( out->new_cid.reset_token, buf + off + cid_len, 16UL    );
  return off + cid_len + 16UL;
}

static __attribute__((noinline)) ulong
dec_other( fd_slow_frame_t * out,
           uchar const *     buf,
           ulong             sz,
           ulong             off,
           ulong             ftype ) {
  out->type = (uchar)ftype;
  switch( ftype ) {
  case FD_SLOW_FRAME_RESET_STREAM:
    DEC_VARINT( out->reset_stream.stream_id    );
    DEC_VARINT( out->reset_stream.app_err_code );
    DEC_VARINT( out->reset_stream.final_size   );
    break;

  case FD_SLOW_FRAME_STOP_SENDING:
    DEC_VARINT( out->stop_sending.stream_id    );
    DEC_VARINT( out->stop_sending.app_err_code );
    break;

  case FD_SLOW_FRAME_CRYPTO:
    DEC_VARINT( out->crypto.off );
    DEC_VARINT( out->crypto.sz  );
    DEC_BYTES( out->crypto.data, out->crypto.sz );
    if( FD_UNLIKELY( out->crypto.off > FD_SLOW_VARINT_MAX - out->crypto.sz ) ) return 0UL;
    break;

  case FD_SLOW_FRAME_NEW_TOKEN:
    DEC_VARINT( out->new_token.sz );
    DEC_BYTES( out->new_token.token, out->new_token.sz );
    if( FD_UNLIKELY( !out->new_token.sz ) ) return 0UL; /* RFC 9000 Section 19.7 */
    break;

  case FD_SLOW_FRAME_MAX_DATA:
  case FD_SLOW_FRAME_DATA_BLOCKED:
    DEC_VARINT( out->max_data.max_data );
    break;

  case FD_SLOW_FRAME_MAX_STREAM_DATA:
  case FD_SLOW_FRAME_STREAM_DATA_BLOCKED:
    DEC_VARINT( out->max_stream_data.stream_id       );
    DEC_VARINT( out->max_stream_data.max_stream_data );
    break;

  case FD_SLOW_FRAME_MAX_STREAMS_BIDI:
  case FD_SLOW_FRAME_MAX_STREAMS_UNI:
  case FD_SLOW_FRAME_STREAMS_BLOCKED_BIDI:
  case FD_SLOW_FRAME_STREAMS_BLOCKED_UNI: /* RFC 9000 Sections 19.11, 19.14 */
    DEC_VARINT( out->max_streams.max_streams );
    if( FD_UNLIKELY( out->max_streams.max_streams > FD_SLOW_STATIC_STREAMS_MAX ) ) return 0UL;
    break;

  case FD_SLOW_FRAME_NEW_CID:
    return dec_new_cid( out, buf, sz, off );

  case FD_SLOW_FRAME_RETIRE_CID:
    DEC_VARINT( out->retire_cid.seq );
    break;

  case FD_SLOW_FRAME_PATH_CHALLENGE:
  case FD_SLOW_FRAME_PATH_RESPONSE:
    if( FD_UNLIKELY( sz - off < 8UL ) ) return 0UL;
    FD_STORE( ulong, out->path.data, FD_LOAD( ulong, buf + off ) );
    off += 8UL;
    break;

  case FD_SLOW_FRAME_CONN_CLOSE_QUIC:
  case FD_SLOW_FRAME_CONN_CLOSE_APP:
    out->conn_close.frame_type = 0UL;
    DEC_VARINT( out->conn_close.err_code );
    if( ftype == FD_SLOW_FRAME_CONN_CLOSE_QUIC ) DEC_VARINT( out->conn_close.frame_type );
    DEC_VARINT( out->conn_close.reason_sz );
    DEC_BYTES( out->conn_close.reason, out->conn_close.reason_sz );
    break;

  case FD_SLOW_FRAME_DATAGRAM:
  case FD_SLOW_FRAME_DATAGRAM | 1U: /* with length */
    out->type = FD_SLOW_FRAME_DATAGRAM;
    if( ftype & 1UL ) DEC_VARINT( out->dgram.sz );
    else              out->dgram.sz = sz - off;
    DEC_BYTES( out->dgram.data, out->dgram.sz );
    out->dgram.wire_sz = off;
    break;

  default: /* PING and HANDSHAKE_DONE have no body */
    break;
  }
  return off;
}

#undef DEC_VARINT
#undef DEC_BYTES

ulong
fd_slow_frame_dec( fd_slow_frame_t * out,
                   uchar const *     buf,
                   ulong             sz,
                   uint              enc_level,
                   uint *            err_out ) {
  *err_out = FD_SLOW_ERR_FRAME_ENCODING_ERROR;
  if( FD_UNLIKELY( !sz ) ) return 0UL;

  ulong ftype = (ulong)buf[ 0 ];
  ulong off   = 1UL;
  if( FD_UNLIKELY( ftype >= 64UL ) ) { /* non-minimal or unknown */
    off = fd_slow_varint_dec( buf, sz, &ftype );
    if( FD_UNLIKELY( !off || ftype >= 64UL ) ) return 0UL;
  }
  ulong allowed = enc_level <= FD_SLOW_ENC_ZERO_RTT ? frames_allowed[ enc_level ] : 0UL;
  if( FD_UNLIKELY( !((allowed >> ftype) & 1UL) ) ) {
    if( (FRAMES_ALL >> ftype) & 1UL ) *err_out = FD_SLOW_ERR_PROTOCOL_VIOLATION;
    return 0UL;
  }

  if(      (ftype & ~7UL) == FD_SLOW_FRAME_STREAM  ) off = dec_stream ( out, buf, sz, off, ftype );
  else if( (ftype & ~1UL) == FD_SLOW_FRAME_ACK     ) off = dec_ack    ( out, buf, sz, off, ftype );
  else if(  ftype         == FD_SLOW_FRAME_PADDING ) off = dec_padding( out, buf, sz, off );
  else                                               off = dec_other  ( out, buf, sz, off, ftype );

  if( FD_LIKELY( off ) ) *err_out = FD_SLOW_ERR_NO_ERROR;
  return off;
}

/* Frame Encoders *****************************************************/

/* ENC_VARINT appends varint v at out+off, or fails the encoder if v is
   out of range or does not fit. */

#define ENC_VARINT( v ) do {                                        \
    ulong _n = fd_slow_varint_enc( out + off, out_max - off, (v) ); \
    if( FD_UNLIKELY( !_n ) ) return 0UL;                            \
    off += _n;                                                      \
  } while(0)

/* ENC_BYTES appends the len bytes at src. */

#define ENC_BYTES( src, len ) do {                                                \
    if( FD_UNLIKELY( (len) > out_max - off || ( (len) && !(src) ) ) ) return 0UL; \
    if( (len) ) fd_memcpy( out + off, (src), (len) );                             \
    off += (len);                                                                 \
  } while(0)

ulong
fd_slow_enc_ping( uchar * out,
                  ulong   out_max ) {
  if( FD_UNLIKELY( !out_max ) ) return 0UL;
  out[ 0 ] = FD_SLOW_FRAME_PING;
  return 1UL;
}

ulong
fd_slow_enc_crypto( uchar *       out,
                    ulong         out_max,
                    ulong         c_off,
                    uchar const * data,
                    ulong         data_sz ) {
  if( FD_UNLIKELY( !out_max || c_off > FD_SLOW_VARINT_MAX || data_sz > FD_SLOW_VARINT_MAX - c_off ) ) return 0UL;
  out[ 0 ] = FD_SLOW_FRAME_CRYPTO;
  ulong off = 1UL;
  ENC_VARINT( c_off );
  ENC_VARINT( data_sz );
  ENC_BYTES( data, data_sz );
  return off;
}

ulong
fd_slow_enc_stream( uchar *       out,
                    ulong         out_max,
                    ulong         stream_id,
                    ulong         s_off,
                    uchar const * data,
                    ulong         data_sz,
                    int           fin,
                    int           with_len ) {
  if( FD_UNLIKELY( !out_max || s_off > FD_SLOW_VARINT_MAX || data_sz > FD_SLOW_VARINT_MAX - s_off ) ) return 0UL;
  out[ 0 ] = (uchar)( FD_SLOW_FRAME_STREAM
                    | ( s_off    ? 0x04U : 0U )
                    | ( with_len ? 0x02U : 0U )
                    | ( fin      ? 0x01U : 0U ) );
  ulong off = 1UL;
  ENC_VARINT( stream_id );
  if( s_off    ) ENC_VARINT( s_off );
  if( with_len ) ENC_VARINT( data_sz );
  ENC_BYTES( data, data_sz );
  return off;
}

ulong
fd_slow_enc_retire_cid( uchar * out,
                        ulong   out_max,
                        ulong   seq ) {
  if( FD_UNLIKELY( !out_max ) ) return 0UL;
  out[ 0 ] = FD_SLOW_FRAME_RETIRE_CID;
  ulong off = 1UL;
  ENC_VARINT( seq );
  return off;
}

ulong
fd_slow_enc_path_response( uchar *     out,
                           ulong       out_max,
                           uchar const data[ 8 ] ) {
  if( FD_UNLIKELY( out_max < 9UL ) ) return 0UL;
  out[ 0 ] = FD_SLOW_FRAME_PATH_RESPONSE;
  FD_STORE( ulong, out + 1UL, FD_LOAD( ulong, data ) );
  return 9UL;
}

ulong
fd_slow_enc_conn_close_quic( uchar *       out,
                             ulong         out_max,
                             ulong         err_code,
                             ulong         frame_type,
                             uchar const * reason,
                             ulong         reason_sz ) {
  if( FD_UNLIKELY( !out_max ) ) return 0UL;
  out[ 0 ] = FD_SLOW_FRAME_CONN_CLOSE_QUIC;
  ulong off = 1UL;
  ENC_VARINT( err_code );
  ENC_VARINT( frame_type );
  ENC_VARINT( reason_sz );
  ENC_BYTES( reason, reason_sz );
  return off;
}

ulong
fd_slow_enc_conn_close_app( uchar *       out,
                            ulong         out_max,
                            ulong         err_code,
                            uchar const * reason,
                            ulong         reason_sz ) {
  if( FD_UNLIKELY( !out_max ) ) return 0UL;
  out[ 0 ] = FD_SLOW_FRAME_CONN_CLOSE_APP;
  ulong off = 1UL;
  ENC_VARINT( err_code );
  ENC_VARINT( reason_sz );
  ENC_BYTES( reason, reason_sz );
  return off;
}

ulong
fd_slow_enc_hs_done( uchar * out,
                     ulong   out_max ) {
  if( FD_UNLIKELY( !out_max ) ) return 0UL;
  out[ 0 ] = FD_SLOW_FRAME_HANDSHAKE_DONE;
  return 1UL;
}

ulong
fd_slow_enc_dgram( uchar *       out,
                   ulong         out_max,
                   uchar const * data,
                   ulong         data_sz,
                   int           with_len ) {
  if( FD_UNLIKELY( !out_max ) ) return 0UL;
  out[ 0 ] = with_len ? 0x31U : 0x30U;
  ulong off = 1UL;
  if( with_len ) ENC_VARINT( data_sz );
  ENC_BYTES( data, data_sz );
  return off;
}

#undef ENC_VARINT
#undef ENC_BYTES
