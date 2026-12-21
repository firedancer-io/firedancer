#include "fd_slow_tp.h"

#define FD_SLOW_TP_MAX_STREAMS_LIMIT (1UL << 60)

void
fd_slow_tp_init_defaults( fd_slow_tp_t * tp ) {
  fd_memset( tp, 0, sizeof(*tp) );
  tp->max_udp_payload_size       = FD_SLOW_TP_DEFAULT_MAX_UDP_PAYLOAD_SIZE;
  tp->ack_delay_exponent         = FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT;
  tp->max_ack_delay              = FD_SLOW_TP_DEFAULT_MAX_ACK_DELAY;
  tp->active_connection_id_limit = FD_SLOW_TP_DEFAULT_ACTIVE_CID_LIMIT;
}

static inline int
dec_varint_exact( uchar const * val,
                  ulong         val_len,
                  ulong *       out_v ) {
  ulong n = fd_slow_varint_dec( val, val_len, out_v );
  return ( n != 0UL && n == val_len );
}

int
fd_slow_tp_dec( fd_slow_tp_t * out,
                uchar const *  buf,
                ulong          sz,
                int            peer_is_server ) {
  fd_slow_tp_init_defaults( out );

  ulong off = 0UL;
  while( off < sz ) {
    ulong id      = 0UL;
    ulong val_len = 0UL;
    ulong n;

    n = fd_slow_varint_dec( buf + off, sz - off, &id );
    if( FD_UNLIKELY( !n ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
    off += n;

    n = fd_slow_varint_dec( buf + off, sz - off, &val_len );
    if( FD_UNLIKELY( !n ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
    off += n;
    if( FD_UNLIKELY( val_len > sz - off ) ) {
      return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
    }

    uchar const * val = buf + off;
    off += val_len;

    uint  bit = 0U;
    ulong v   = 0UL;

    switch( id ) {
    case FD_SLOW_TP_ORIG_DCID:
      if( FD_UNLIKELY( !peer_is_server ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      bit = FD_SLOW_TP_BIT_ORIG_DCID;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( val_len > FD_SLOW_CID_SZ_MAX ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      out->orig_dcid.len = (uchar)val_len;
      if( val_len ) fd_memcpy( out->orig_dcid.buf, val, val_len );
      out->present_mask |= bit;
      break;

    case FD_SLOW_TP_MAX_IDLE_TIMEOUT:
      bit = FD_SLOW_TP_BIT_MAX_IDLE_TIMEOUT;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( !dec_varint_exact( val, val_len, &v ) ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      out->max_idle_timeout = v;
      out->present_mask |= bit;
      break;

    case FD_SLOW_TP_STATELESS_RESET_TOKEN:
      if( FD_UNLIKELY( !peer_is_server ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      bit = FD_SLOW_TP_BIT_STATELESS_RESET_TOKEN;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( val_len != 16UL ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      fd_memcpy( out->stateless_reset_token, val, 16UL );
      out->present_mask |= bit;
      break;

    case FD_SLOW_TP_MAX_UDP_PAYLOAD_SIZE:
      bit = FD_SLOW_TP_BIT_MAX_UDP_PAYLOAD_SIZE;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( !dec_varint_exact( val, val_len, &v ) || v < 1200UL ) ) {
        return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      }
      out->max_udp_payload_size = v;
      out->present_mask |= bit;
      break;

    case FD_SLOW_TP_INIT_MAX_DATA:
      bit = FD_SLOW_TP_BIT_INIT_MAX_DATA;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( !dec_varint_exact( val, val_len, &v ) ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      out->initial_max_data = v;
      out->present_mask |= bit;
      break;

    case FD_SLOW_TP_INIT_MAX_STREAM_BIDI_LOC:
      bit = FD_SLOW_TP_BIT_INIT_MAX_STREAM_BIDI_LOC;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( !dec_varint_exact( val, val_len, &v ) ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      out->initial_max_stream_data_bidi_local = v;
      out->present_mask |= bit;
      break;

    case FD_SLOW_TP_INIT_MAX_STREAM_BIDI_REM:
      bit = FD_SLOW_TP_BIT_INIT_MAX_STREAM_BIDI_REM;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( !dec_varint_exact( val, val_len, &v ) ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      out->initial_max_stream_data_bidi_remote = v;
      out->present_mask |= bit;
      break;

    case FD_SLOW_TP_INIT_MAX_STREAM_UNI:
      bit = FD_SLOW_TP_BIT_INIT_MAX_STREAM_UNI;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( !dec_varint_exact( val, val_len, &v ) ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      out->initial_max_stream_data_uni = v;
      out->present_mask |= bit;
      break;

    case FD_SLOW_TP_INIT_MAX_STREAMS_BIDI:
      bit = FD_SLOW_TP_BIT_INIT_MAX_STREAMS_BIDI;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( !dec_varint_exact( val, val_len, &v ) || v > FD_SLOW_TP_MAX_STREAMS_LIMIT ) ) {
        return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      }
      out->initial_max_streams_bidi = v;
      out->present_mask |= bit;
      break;

    case FD_SLOW_TP_INIT_MAX_STREAMS_UNI:
      bit = FD_SLOW_TP_BIT_INIT_MAX_STREAMS_UNI;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( !dec_varint_exact( val, val_len, &v ) || v > FD_SLOW_TP_MAX_STREAMS_LIMIT ) ) {
        return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      }
      out->initial_max_streams_uni = v;
      out->present_mask |= bit;
      break;

    case FD_SLOW_TP_ACK_DELAY_EXPONENT:
      bit = FD_SLOW_TP_BIT_ACK_DELAY_EXPONENT;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( !dec_varint_exact( val, val_len, &v ) || v > 20UL ) ) {
        return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      }
      out->ack_delay_exponent = v;
      out->present_mask |= bit;
      break;

    case FD_SLOW_TP_MAX_ACK_DELAY:
      bit = FD_SLOW_TP_BIT_MAX_ACK_DELAY;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( !dec_varint_exact( val, val_len, &v ) || v >= 16384UL ) ) {
        return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      }
      out->max_ack_delay = v;
      out->present_mask |= bit;
      break;

    case FD_SLOW_TP_DISABLE_ACTIVE_MIGRATION:
      bit = FD_SLOW_TP_BIT_DISABLE_ACTIVE_MIGRATION;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( val_len != 0UL ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      out->disable_active_migration = 1U;
      out->present_mask |= bit;
      break;

    case FD_SLOW_TP_PREFERRED_ADDRESS: {
      if( FD_UNLIKELY( !peer_is_server ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      bit = FD_SLOW_TP_BIT_PREFERRED_ADDRESS;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      /* IPv4(4) + Port(2) + IPv6(16) + Port(2) + CID Len(1) + CID(1..20) + Reset Token(16) */
      if( FD_UNLIKELY( val_len < 41UL ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      uchar cid_len = val[ 24 ];
      if( FD_UNLIKELY( !cid_len || cid_len > FD_SLOW_CID_SZ_MAX || val_len != 41UL + (ulong)cid_len ) ) {
        return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      }
      out->present_mask |= bit;
      break;
    }

    case FD_SLOW_TP_ACTIVE_CID_LIMIT:
      bit = FD_SLOW_TP_BIT_ACTIVE_CID_LIMIT;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( !dec_varint_exact( val, val_len, &v ) || v < 2UL ) ) {
        return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      }
      out->active_connection_id_limit = v;
      out->present_mask |= bit;
      break;

    case FD_SLOW_TP_INIT_SCID:
      bit = FD_SLOW_TP_BIT_INIT_SCID;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( val_len > FD_SLOW_CID_SZ_MAX ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      out->init_scid.len = (uchar)val_len;
      if( val_len ) fd_memcpy( out->init_scid.buf, val, val_len );
      out->present_mask |= bit;
      break;

    case FD_SLOW_TP_RETRY_SCID:
      if( FD_UNLIKELY( !peer_is_server ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      bit = FD_SLOW_TP_BIT_RETRY_SCID;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( val_len > FD_SLOW_CID_SZ_MAX ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      out->retry_scid.len = (uchar)val_len;
      if( val_len ) fd_memcpy( out->retry_scid.buf, val, val_len );
      out->present_mask |= bit;
      break;

    case FD_SLOW_TP_MAX_DATAGRAM_FRAME_SIZE:
      bit = FD_SLOW_TP_BIT_MAX_DATAGRAM_FRAME_SIZE;
      if( FD_UNLIKELY( out->present_mask & bit ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      if( FD_UNLIKELY( !dec_varint_exact( val, val_len, &v ) ) ) return (int)FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      out->max_datagram_frame_size = v;
      out->present_mask |= bit;
      break;

    default:
      /* RFC 9000 §18.1: Unknown / GREASE transport parameters are ignored */
      break;
    }
  }

  return (int)FD_SLOW_ERR_NO_ERROR;
}

/* Encoding helpers */

static inline int
enc_tp_varint( uchar * out,
               ulong   out_max,
               ulong * io_off,
               ulong   id,
               ulong   val ) {
  ulong off = *io_off;
  ulong vsz = fd_slow_varint_sz( val );
  if( FD_UNLIKELY( !vsz ) ) return 0;

  ulong n = fd_slow_varint_enc( out + off, out_max - off, id );
  if( FD_UNLIKELY( !n ) ) return 0;
  off += n;

  n = fd_slow_varint_enc( out + off, out_max - off, vsz );
  if( FD_UNLIKELY( !n ) ) return 0;
  off += n;

  n = fd_slow_varint_enc( out + off, out_max - off, val );
  if( FD_UNLIKELY( !n ) ) return 0;
  off += n;

  *io_off = off;
  return 1;
}

static inline int
enc_tp_bytes( uchar *       out,
              ulong         out_max,
              ulong *       io_off,
              ulong         id,
              uchar const * bytes,
              ulong         len ) {
  ulong off = *io_off;
  ulong n = fd_slow_varint_enc( out + off, out_max - off, id );
  if( FD_UNLIKELY( !n ) ) return 0;
  off += n;

  n = fd_slow_varint_enc( out + off, out_max - off, len );
  if( FD_UNLIKELY( !n ) ) return 0;
  off += n;

  if( FD_UNLIKELY( len > out_max - off ) ) return 0;
  if( len ) {
    fd_memcpy( out + off, bytes, len );
    off += len;
  }
  *io_off = off;
  return 1;
}

ulong
fd_slow_tp_enc( uchar *              out,
                ulong                out_max,
                fd_slow_tp_t const * tp,
                int                  is_server ) {
  ulong off = 0UL;
  uint  m   = tp->present_mask;

  if( m & FD_SLOW_TP_BIT_ORIG_DCID ) {
    if( FD_UNLIKELY( !is_server || tp->orig_dcid.len > FD_SLOW_CID_SZ_MAX ) ) return 0UL;
    if( FD_UNLIKELY( !enc_tp_bytes( out, out_max, &off, FD_SLOW_TP_ORIG_DCID,
                                    tp->orig_dcid.buf, tp->orig_dcid.len ) ) ) return 0UL;
  }
  if( m & FD_SLOW_TP_BIT_MAX_IDLE_TIMEOUT ) {
    if( FD_UNLIKELY( !enc_tp_varint( out, out_max, &off, FD_SLOW_TP_MAX_IDLE_TIMEOUT,
                                     tp->max_idle_timeout ) ) ) return 0UL;
  }
  if( m & FD_SLOW_TP_BIT_STATELESS_RESET_TOKEN ) {
    if( FD_UNLIKELY( !is_server ) ) return 0UL;
    if( FD_UNLIKELY( !enc_tp_bytes( out, out_max, &off, FD_SLOW_TP_STATELESS_RESET_TOKEN,
                                    tp->stateless_reset_token, 16UL ) ) ) return 0UL;
  }
  if( m & FD_SLOW_TP_BIT_MAX_UDP_PAYLOAD_SIZE ) {
    if( FD_UNLIKELY( tp->max_udp_payload_size < 1200UL ) ) return 0UL;
    if( FD_UNLIKELY( !enc_tp_varint( out, out_max, &off, FD_SLOW_TP_MAX_UDP_PAYLOAD_SIZE,
                                     tp->max_udp_payload_size ) ) ) return 0UL;
  }
  if( m & FD_SLOW_TP_BIT_INIT_MAX_DATA ) {
    if( FD_UNLIKELY( !enc_tp_varint( out, out_max, &off, FD_SLOW_TP_INIT_MAX_DATA,
                                     tp->initial_max_data ) ) ) return 0UL;
  }
  if( m & FD_SLOW_TP_BIT_INIT_MAX_STREAM_BIDI_LOC ) {
    if( FD_UNLIKELY( !enc_tp_varint( out, out_max, &off, FD_SLOW_TP_INIT_MAX_STREAM_BIDI_LOC,
                                     tp->initial_max_stream_data_bidi_local ) ) ) return 0UL;
  }
  if( m & FD_SLOW_TP_BIT_INIT_MAX_STREAM_BIDI_REM ) {
    if( FD_UNLIKELY( !enc_tp_varint( out, out_max, &off, FD_SLOW_TP_INIT_MAX_STREAM_BIDI_REM,
                                     tp->initial_max_stream_data_bidi_remote ) ) ) return 0UL;
  }
  if( m & FD_SLOW_TP_BIT_INIT_MAX_STREAM_UNI ) {
    if( FD_UNLIKELY( !enc_tp_varint( out, out_max, &off, FD_SLOW_TP_INIT_MAX_STREAM_UNI,
                                     tp->initial_max_stream_data_uni ) ) ) return 0UL;
  }
  if( m & FD_SLOW_TP_BIT_INIT_MAX_STREAMS_BIDI ) {
    if( FD_UNLIKELY( tp->initial_max_streams_bidi > FD_SLOW_TP_MAX_STREAMS_LIMIT ) ) return 0UL;
    if( FD_UNLIKELY( !enc_tp_varint( out, out_max, &off, FD_SLOW_TP_INIT_MAX_STREAMS_BIDI,
                                     tp->initial_max_streams_bidi ) ) ) return 0UL;
  }
  if( m & FD_SLOW_TP_BIT_INIT_MAX_STREAMS_UNI ) {
    if( FD_UNLIKELY( tp->initial_max_streams_uni > FD_SLOW_TP_MAX_STREAMS_LIMIT ) ) return 0UL;
    if( FD_UNLIKELY( !enc_tp_varint( out, out_max, &off, FD_SLOW_TP_INIT_MAX_STREAMS_UNI,
                                     tp->initial_max_streams_uni ) ) ) return 0UL;
  }
  if( m & FD_SLOW_TP_BIT_ACK_DELAY_EXPONENT ) {
    if( FD_UNLIKELY( tp->ack_delay_exponent > 20UL ) ) return 0UL;
    if( FD_UNLIKELY( !enc_tp_varint( out, out_max, &off, FD_SLOW_TP_ACK_DELAY_EXPONENT,
                                     tp->ack_delay_exponent ) ) ) return 0UL;
  }
  if( m & FD_SLOW_TP_BIT_MAX_ACK_DELAY ) {
    if( FD_UNLIKELY( tp->max_ack_delay >= 16384UL ) ) return 0UL;
    if( FD_UNLIKELY( !enc_tp_varint( out, out_max, &off, FD_SLOW_TP_MAX_ACK_DELAY,
                                     tp->max_ack_delay ) ) ) return 0UL;
  }
  if( (m & FD_SLOW_TP_BIT_DISABLE_ACTIVE_MIGRATION) || tp->disable_active_migration ) {
    if( FD_UNLIKELY( !enc_tp_bytes( out, out_max, &off, FD_SLOW_TP_DISABLE_ACTIVE_MIGRATION,
                                    NULL, 0UL ) ) ) return 0UL;
  }
  if( m & FD_SLOW_TP_BIT_ACTIVE_CID_LIMIT ) {
    if( FD_UNLIKELY( tp->active_connection_id_limit < 2UL ) ) return 0UL;
    if( FD_UNLIKELY( !enc_tp_varint( out, out_max, &off, FD_SLOW_TP_ACTIVE_CID_LIMIT,
                                     tp->active_connection_id_limit ) ) ) return 0UL;
  }
  if( m & FD_SLOW_TP_BIT_INIT_SCID ) {
    if( FD_UNLIKELY( tp->init_scid.len > FD_SLOW_CID_SZ_MAX ) ) return 0UL;
    if( FD_UNLIKELY( !enc_tp_bytes( out, out_max, &off, FD_SLOW_TP_INIT_SCID,
                                    tp->init_scid.buf, tp->init_scid.len ) ) ) return 0UL;
  }
  if( m & FD_SLOW_TP_BIT_RETRY_SCID ) {
    if( FD_UNLIKELY( !is_server || tp->retry_scid.len > FD_SLOW_CID_SZ_MAX ) ) return 0UL;
    if( FD_UNLIKELY( !enc_tp_bytes( out, out_max, &off, FD_SLOW_TP_RETRY_SCID,
                                    tp->retry_scid.buf, tp->retry_scid.len ) ) ) return 0UL;
  }
  if( m & FD_SLOW_TP_BIT_MAX_DATAGRAM_FRAME_SIZE ) {
    if( FD_UNLIKELY( !enc_tp_varint( out, out_max, &off, FD_SLOW_TP_MAX_DATAGRAM_FRAME_SIZE,
                                     tp->max_datagram_frame_size ) ) ) return 0UL;
  }
  return off;
}
