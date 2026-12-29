#include "fd_slow_tp.h"

void
fd_slow_tp_init_defaults( fd_slow_tp_t * tp ) {
  fd_memset( tp, 0, sizeof(*tp) );
  tp->max_udp_payload_size       = FD_SLOW_TP_DEFAULT_MAX_UDP_PAYLOAD_SIZE;
  tp->ack_delay_exponent         = FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT;
  tp->max_ack_delay              = FD_SLOW_TP_DEFAULT_MAX_ACK_DELAY;
  tp->active_connection_id_limit = FD_SLOW_TP_DEFAULT_ACTIVE_CID_LIMIT;
}

/* tp_int returns the integer field of tp that holds parameter id, or NULL
   if id is not an integer parameter. */

static ulong *
tp_int( fd_slow_tp_t * tp,
        ulong          id ) {
  switch( id ) {
  case FD_SLOW_TP_MAX_IDLE_TIMEOUT:         return &tp->max_idle_timeout;
  case FD_SLOW_TP_MAX_UDP_PAYLOAD_SIZE:     return &tp->max_udp_payload_size;
  case FD_SLOW_TP_INIT_MAX_DATA:            return &tp->initial_max_data;
  case FD_SLOW_TP_INIT_MAX_STREAM_BIDI_LOC: return &tp->initial_max_stream_data_bidi_local;
  case FD_SLOW_TP_INIT_MAX_STREAM_BIDI_REM: return &tp->initial_max_stream_data_bidi_remote;
  case FD_SLOW_TP_INIT_MAX_STREAM_UNI:      return &tp->initial_max_stream_data_uni;
  case FD_SLOW_TP_INIT_MAX_STREAMS_BIDI:    return &tp->initial_max_streams_bidi;
  case FD_SLOW_TP_INIT_MAX_STREAMS_UNI:     return &tp->initial_max_streams_uni;
  case FD_SLOW_TP_ACK_DELAY_EXPONENT:       return &tp->ack_delay_exponent;
  case FD_SLOW_TP_MAX_ACK_DELAY:            return &tp->max_ack_delay;
  case FD_SLOW_TP_ACTIVE_CID_LIMIT:         return &tp->active_connection_id_limit;
  case FD_SLOW_TP_MAX_DATAGRAM_FRAME_SIZE:  return &tp->max_datagram_frame_size;
  default:                                  return NULL;
  }
}

/* tp_int_valid checks the RFC 9000 Section 18.2 bounds of integer
   parameter id. */

static int
tp_int_valid( ulong id,
              ulong v ) {
  switch( id ) {
  case FD_SLOW_TP_MAX_UDP_PAYLOAD_SIZE:  return v >= 1200UL;
  case FD_SLOW_TP_INIT_MAX_STREAMS_BIDI:
  case FD_SLOW_TP_INIT_MAX_STREAMS_UNI:  return v <= FD_SLOW_STATIC_STREAMS_MAX;
  case FD_SLOW_TP_ACK_DELAY_EXPONENT:    return v <= 20UL;
  case FD_SLOW_TP_MAX_ACK_DELAY:         return v <  16384UL;
  case FD_SLOW_TP_ACTIVE_CID_LIMIT:      return v >= 2UL;
  default:                               return 1;
  }
}

/* tp_cid returns the connection ID field of tp that holds parameter id,
   or NULL if id is not a connection ID parameter. */

static fd_slow_cid_t *
tp_cid( fd_slow_tp_t * tp,
        ulong          id ) {
  switch( id ) {
  case FD_SLOW_TP_ORIG_DCID:  return &tp->orig_dcid;
  case FD_SLOW_TP_INIT_SCID:  return &tp->init_scid;
  case FD_SLOW_TP_RETRY_SCID: return &tp->retry_scid;
  default:                    return NULL;
  }
}

/* Parameters only a server may send */

#define TP_SERVER_ONLY ( FD_SLOW_TP_BIT_ORIG_DCID | FD_SLOW_TP_BIT_STATELESS_RESET_TOKEN | \
                         FD_SLOW_TP_BIT_PREFERRED_ADDRESS | FD_SLOW_TP_BIT_RETRY_SCID )

/* tp_dec_one decodes the value of a known parameter into out.  Returns 1
   on success, or 0 if the value is invalid. */

static int
tp_dec_one( fd_slow_tp_t * out,
            ulong          id,
            uchar const *  val,
            ulong          val_len ) {
  ulong * num = tp_int( out, id );
  if( num ) {
    ulong n = fd_slow_varint_dec( val, val_len, num );
    return n != 0UL && n == val_len && tp_int_valid( id, *num );
  }

  fd_slow_cid_t * cid = tp_cid( out, id );
  if( cid ) {
    if( FD_UNLIKELY( val_len > FD_SLOW_CID_SZ_MAX ) ) return 0;
    cid->len = (uchar)val_len;
    if( val_len ) fd_memcpy( cid->buf, val, val_len );
    return 1;
  }

  switch( id ) {
  case FD_SLOW_TP_STATELESS_RESET_TOKEN:
    if( FD_UNLIKELY( val_len != 16UL ) ) return 0;
    fd_memcpy( out->stateless_reset_token, val, 16UL );
    return 1;
  case FD_SLOW_TP_DISABLE_ACTIVE_MIGRATION:
    return val_len == 0UL;
  case FD_SLOW_TP_PREFERRED_ADDRESS:
    /* IPv4(4) + Port(2) + IPv6(16) + Port(2) + CID Len(1) + CID(1..20) + Reset Token(16) */
    return val_len >= 41UL && val[ 24 ] && val[ 24 ] <= FD_SLOW_CID_SZ_MAX && val_len == 41UL + (ulong)val[ 24 ];
  default:
    return 0;
  }
}

uint
fd_slow_tp_dec( fd_slow_tp_t * out,
                uchar const *  buf,
                ulong          sz,
                int            peer_is_server ) {
  fd_slow_tp_init_defaults( out );

  ulong off = 0UL;
  while( off < sz ) {
    ulong id = 0UL;
    ulong n  = fd_slow_varint_dec( buf + off, sz - off, &id );
    if( FD_UNLIKELY( !n ) ) return FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
    off += n;

    ulong val_len = 0UL;
    n = fd_slow_varint_dec( buf + off, sz - off, &val_len );
    if( FD_UNLIKELY( !n || val_len > sz - off - n ) ) return FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
    off += n;

    uchar const * val = buf + off;
    off += val_len;

    /* RFC 9000 Section 18.1: ignore unknown parameters */
    uint bit = id <= FD_SLOW_TP_RETRY_SCID              ? 1U << id                               :
               id == FD_SLOW_TP_MAX_DATAGRAM_FRAME_SIZE ? FD_SLOW_TP_BIT_MAX_DATAGRAM_FRAME_SIZE : 0U;
    if( !bit ) continue;

    if( FD_UNLIKELY( ( out->present_mask & bit ) ||
                     ( !peer_is_server && ( bit & TP_SERVER_ONLY ) ) ||
                     !tp_dec_one( out, id, val, val_len ) ) ) {
      return FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
    }
    out->present_mask |= bit;
  }

  return FD_SLOW_ERR_NO_ERROR;
}

/* tp_enc_bytes appends one parameter to out.  Returns the new offset, or
   0 if there is not enough space. */

static ulong
tp_enc_bytes( uchar *       out,
              ulong         out_max,
              ulong         off,
              ulong         id,
              uchar const * bytes,
              ulong         len ) {
  ulong n = fd_slow_varint_enc( out + off, out_max - off, id );
  if( FD_UNLIKELY( !n ) ) return 0UL;
  off += n;
  n = fd_slow_varint_enc( out + off, out_max - off, len );
  if( FD_UNLIKELY( !n || len > out_max - off - n ) ) return 0UL;
  off += n;
  if( len ) fd_memcpy( out + off, bytes, len );
  return off + len;
}

ulong
fd_slow_tp_enc( uchar *              out,
                ulong                out_max,
                fd_slow_tp_t const * _tp,
                int                  is_server ) {
  fd_slow_tp_t tp[1] = { *_tp };
  uint m = tp->present_mask & ~FD_SLOW_TP_BIT_PREFERRED_ADDRESS;
  if( FD_UNLIKELY( !is_server && ( m & TP_SERVER_ONLY ) ) ) return 0UL;

  ulong off = 0UL;
  for( uint b=0U; b<FD_SLOW_TP_BIT_CNT; b++ ) {
    if( !( m & (1U<<b) ) ) continue;
    ulong id = (1U<<b)==FD_SLOW_TP_BIT_MAX_DATAGRAM_FRAME_SIZE ? FD_SLOW_TP_MAX_DATAGRAM_FRAME_SIZE : (ulong)b;

    uchar         num_buf[ 8 ];
    uchar const * val = NULL;
    ulong         len = 0UL;

    ulong const *         num = tp_int( tp, id );
    fd_slow_cid_t const * cid = tp_cid( tp, id );
    if( num ) {
      val = num_buf;
      len = fd_slow_varint_enc( num_buf, sizeof(num_buf), *num );
      if( FD_UNLIKELY( !len || !tp_int_valid( id, *num ) ) ) return 0UL;
    } else if( cid ) {
      val = cid->buf;
      len = cid->len;
      if( FD_UNLIKELY( len > FD_SLOW_CID_SZ_MAX ) ) return 0UL;
    } else if( id == FD_SLOW_TP_STATELESS_RESET_TOKEN ) {
      val = tp->stateless_reset_token;
      len = 16UL;
    }

    off = tp_enc_bytes( out, out_max, off, id, val, len );
    if( FD_UNLIKELY( !off ) ) return 0UL;
  }
  return off;
}
