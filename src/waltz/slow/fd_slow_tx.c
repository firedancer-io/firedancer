#include "fd_slow_tx.h"

#define FD_SLOW_TX_PN_HARD_CAP (1UL << 60)

int
fd_slow_tx_pkt_begin( fd_slow_tx_pkt_t * pkt,
                      uchar *            buf,
                      ulong              buf_max,
                      fd_slow_conn_t *   conn,
                      fd_slow_hs_t *     hs,
                      uint               enc_level ) {
  if( FD_UNLIKELY( !pkt || !buf || !conn || buf_max < 32UL ) ) return 0;

  fd_slow_key_t * key       = NULL;
  ulong *         tx_pn_ptr = NULL;
  ulong           la_pn     = FD_SLOW_PN_NONE;

  if( enc_level == FD_SLOW_ENC_INITIAL ) {
    if( FD_UNLIKELY( !hs || !hs->has_init_keys || hs->init_discarded ) ) return 0;
    key       = &hs->init_tx;
    tx_pn_ptr = &hs->tx_pn[ 0 ];
    la_pn     = hs->largest_acked_pn[ 0 ];
  } else if( enc_level == FD_SLOW_ENC_HANDSHAKE ) {
    if( FD_UNLIKELY( !hs || !hs->has_hs_keys || hs->hs_discarded ) ) return 0;
    key       = &hs->hs_tx;
    tx_pn_ptr = &hs->tx_pn[ 1 ];
    la_pn     = hs->largest_acked_pn[ 1 ];
  } else if( enc_level == FD_SLOW_ENC_APP ) {
    if( FD_UNLIKELY( !conn->has_app_keys ) ) return 0;
    key       = &conn->tx_key;
    tx_pn_ptr = &conn->tx_pktnum;
    la_pn     = conn->largest_acked_pn;
  } else {
    return 0;
  }

  ulong pn = *tx_pn_ptr;
  if( FD_UNLIKELY( pn >= FD_SLOW_TX_PN_HARD_CAP ) ) return 0;
  if( FD_UNLIKELY( fd_slow_key_conf_limit_reached( key ) ) ) return 0;

  uint pn_len = fd_slow_pn_enc_len( pn, la_pn );

  ulong off           = 0UL;
  ulong len_field_off = 0UL;
  ulong pktnum_off    = 0UL;

  if( enc_level == FD_SLOW_ENC_INITIAL ) {
    uchar const * tok     = (!conn->is_server && hs->retry_token_len) ? hs->retry_token : NULL;
    ulong         tok_len = (!conn->is_server) ? (ulong)hs->retry_token_len : 0UL;
    ulong         tok_vsz = fd_slow_varint_sz( tok_len );
    ulong         hdr_need = 1UL + 4UL + 1UL + (ulong)conn->peer_cid.len +
                             1UL + FD_SLOW_CID_SZ + tok_vsz + tok_len + 2UL + (ulong)pn_len;
    if( FD_UNLIKELY( !tok_vsz || hdr_need + FD_SLOW_TAG_SZ + 4UL > buf_max ) ) return 0;

    buf[ off++ ] = (uchar)( 0xc0U | (pn_len - 1U) );
    FD_STORE( uint, buf + off, fd_uint_bswap( FD_SLOW_QUIC_V1 ) );
    off += 4UL;

    buf[ off++ ] = conn->peer_cid.len;
    if( conn->peer_cid.len ) {
      fd_memcpy( buf + off, conn->peer_cid.buf, conn->peer_cid.len );
      off += conn->peer_cid.len;
    }

    buf[ off++ ] = (uchar)FD_SLOW_CID_SZ;
    FD_STORE( ulong, buf + off, conn->our_cid );
    off += FD_SLOW_CID_SZ;

    off += fd_slow_varint_enc( buf + off, buf_max - off, tok_len );
    if( tok_len ) {
      fd_memcpy( buf + off, tok, tok_len );
      off += tok_len;
    }

    len_field_off = off;
    buf[ off++ ]  = 0x40U;
    buf[ off++ ]  = 0x00U;

    pktnum_off = off;
    fd_slow_pn_write( buf + off, pn, pn_len );
    off += (ulong)pn_len;

  } else if( enc_level == FD_SLOW_ENC_HANDSHAKE ) {
    ulong hdr_need = 1UL + 4UL + 1UL + (ulong)conn->peer_cid.len +
                     1UL + FD_SLOW_CID_SZ + 2UL + (ulong)pn_len;
    if( FD_UNLIKELY( hdr_need + FD_SLOW_TAG_SZ + 4UL > buf_max ) ) return 0;

    buf[ off++ ] = (uchar)( 0xe0U | (pn_len - 1U) );
    FD_STORE( uint, buf + off, fd_uint_bswap( FD_SLOW_QUIC_V1 ) );
    off += 4UL;

    buf[ off++ ] = conn->peer_cid.len;
    if( conn->peer_cid.len ) {
      fd_memcpy( buf + off, conn->peer_cid.buf, conn->peer_cid.len );
      off += conn->peer_cid.len;
    }

    buf[ off++ ] = (uchar)FD_SLOW_CID_SZ;
    FD_STORE( ulong, buf + off, conn->our_cid );
    off += FD_SLOW_CID_SZ;

    len_field_off = off;
    buf[ off++ ]  = 0x40U;
    buf[ off++ ]  = 0x00U;

    pktnum_off = off;
    fd_slow_pn_write( buf + off, pn, pn_len );
    off += (ulong)pn_len;

  } else {
    /* 1-RTT Short Header: Fixed Bit = 1, Spin Bit = 0 (always disabled) */
    ulong dcid_len = (ulong)conn->peer_cid.len;
    if( FD_UNLIKELY( dcid_len > FD_SLOW_CID_SZ_MAX ) ) return 0;
    ulong hdr_need = 1UL + dcid_len + (ulong)pn_len;
    if( FD_UNLIKELY( hdr_need + FD_SLOW_TAG_SZ + 4UL > buf_max ) ) return 0;

    buf[ off++ ] = (uchar)( 0x40U | (((uint)conn->key_phase & 1U) << 2) | (pn_len - 1U) );
    fd_slow_cid_copy( buf + off, conn->peer_cid.buf, dcid_len );
    off += dcid_len;

    pktnum_off = off;
    fd_slow_pn_write( buf + off, pn, pn_len );
    off += (ulong)pn_len;
  }

  *pkt = (fd_slow_tx_pkt_t) {
    .buf           = buf,
    .buf_max       = buf_max,
    .hdr_sz        = off,
    .pktnum_off    = pktnum_off,
    .len_field_off = len_field_off,
    .payload_off   = off,
    .pktnum        = pn,
    .pn_len        = pn_len & 7U,
    .enc_level     = enc_level & 3U,
    .ack_eliciting       = 0U,
    .has_unbounded_frame = 0U,
    .key           = key,
    .tx_pn_ptr     = tx_pn_ptr
  };

  return 1;
}

static __attribute__((noinline)) int
slow_tx_1rtt_begin_key_update( fd_slow_tx_pkt_t * pkt,
                               uchar *            buf,
                               ulong              buf_max,
                               fd_slow_conn_t *   conn,
                               long               now ) {
  (void)fd_slow_conn_initiate_key_update( conn, now );
  if( FD_UNLIKELY( fd_slow_key_conf_limit_reached( &conn->tx_key ) ) ) {
    return 0;
  }
  return fd_slow_tx_pkt_begin( pkt, buf, buf_max, conn, NULL, FD_SLOW_ENC_APP );
}

int
fd_slow_tx_1rtt_begin( fd_slow_tx_pkt_t * pkt,
                       uchar *            buf,
                       ulong              buf_max,
                       fd_slow_conn_t *   conn,
                       long               now ) {
  if( FD_UNLIKELY( !pkt || !buf || !conn || !conn->has_app_keys || buf_max < 32UL ) ) return 0;

  /* RFC 9001 §6.6: initiate Key Update before encrypting 2^23 packets */
  if( FD_UNLIKELY( conn->tx_key.aead_cnt >= FD_SLOW_AEAD_CONF_LIMIT - 1UL ) ) {
    return slow_tx_1rtt_begin_key_update( pkt, buf, buf_max, conn, now );
  }

  ulong pn = conn->tx_pktnum;
  if( FD_UNLIKELY( pn >= FD_SLOW_TX_PN_HARD_CAP ) ) return 0;

  uint  pn_len   = fd_slow_pn_enc_len( pn, conn->largest_acked_pn );
  ulong dcid_len = (ulong)conn->peer_cid.len;
  if( FD_UNLIKELY( dcid_len > FD_SLOW_CID_SZ_MAX ) ) return 0;
  ulong hdr_sz   = 1UL + dcid_len + (ulong)pn_len;
  if( FD_UNLIKELY( hdr_sz + FD_SLOW_TAG_SZ + 4UL > buf_max ) ) return 0;

  /* 1-RTT Short Header: Fixed Bit = 1, Spin Bit = 0 (always disabled) */
  buf[ 0 ] = (uchar)( 0x40U | (((uint)conn->key_phase & 1U) << 2) | (pn_len - 1U) );
  fd_slow_cid_copy( buf + 1UL, conn->peer_cid.buf, dcid_len );
  ulong pktnum_off = 1UL + dcid_len;
  fd_slow_pn_write( buf + pktnum_off, pn, pn_len );

  *pkt = (fd_slow_tx_pkt_t) {
    .buf                 = buf,
    .buf_max             = buf_max,
    .hdr_sz              = hdr_sz,
    .pktnum_off          = pktnum_off,
    .len_field_off       = 0UL,
    .payload_off         = hdr_sz,
    .pktnum              = pn,
    .pn_len              = pn_len & 7U,
    .enc_level           = FD_SLOW_ENC_APP & 3U,
    .ack_eliciting       = 0U,
    .has_unbounded_frame = 0U,
    .key                 = &conn->tx_key,
    .tx_pn_ptr           = &conn->tx_pktnum
  };

  return 1;
}

ulong
fd_slow_tx_pkt_ack( fd_slow_tx_pkt_t *    pkt,
                    fd_slow_ack_t const * ack,
                    long                  now,
                    uint                  ack_delay_exp,
                    uint                  max_ranges ) {
  ulong rem = fd_slow_tx_pkt_rem( pkt );
  if( !rem ) return 0UL;
  ulong n = fd_slow_ack_encode_ranges(
      ack, pkt->buf + pkt->payload_off, rem, now, ack_delay_exp, max_ranges );
  if( n ) pkt->payload_off += n;
  return n;
}

ulong
fd_slow_tx_pkt_crypto( fd_slow_tx_pkt_t * pkt,
                       ulong              off,
                       uchar const *      data,
                       ulong              data_sz ) {
  ulong rem = fd_slow_tx_pkt_rem( pkt );
  if( !rem ) return 0UL;
  ulong n = fd_slow_enc_crypto( pkt->buf + pkt->payload_off, rem, off, data, data_sz );
  if( n ) {
    pkt->payload_off  += n;
    pkt->ack_eliciting = 1U;
  }
  return n;
}

ulong
fd_slow_tx_pkt_stream( fd_slow_tx_pkt_t * pkt,
                       ulong              stream_id,
                       ulong              off,
                       uchar const *      data,
                       ulong              data_sz,
                       int                fin,
                       int                with_len ) {
  ulong rem = fd_slow_tx_pkt_rem( pkt );
  if( !rem ) return 0UL;
  ulong n = fd_slow_enc_stream(
      pkt->buf + pkt->payload_off, rem, stream_id, off, data, data_sz, fin, with_len );
  if( n ) {
    pkt->payload_off  += n;
    pkt->ack_eliciting = 1U;
    if( !with_len ) pkt->has_unbounded_frame = 1U;
  }
  return n;
}

ulong
fd_slow_tx_pkt_dgram( fd_slow_tx_pkt_t * pkt,
                      uchar const *      data,
                      ulong              data_sz,
                      int                with_len ) {
  ulong rem = fd_slow_tx_pkt_rem( pkt );
  if( !rem ) return 0UL;
  ulong n = fd_slow_enc_dgram( pkt->buf + pkt->payload_off, rem, data, data_sz, with_len );
  if( n ) {
    pkt->payload_off  += n;
    pkt->ack_eliciting = 1U;
    if( !with_len ) pkt->has_unbounded_frame = 1U;
  }
  return n;
}

ulong
fd_slow_tx_pkt_retire_cid( fd_slow_tx_pkt_t * pkt,
                           ulong              seq ) {
  ulong rem = fd_slow_tx_pkt_rem( pkt );
  if( !rem ) return 0UL;
  ulong n = fd_slow_enc_retire_cid( pkt->buf + pkt->payload_off, rem, seq );
  if( n ) {
    pkt->payload_off  += n;
    pkt->ack_eliciting = 1U;
  }
  return n;
}

ulong
fd_slow_tx_pkt_hs_done( fd_slow_tx_pkt_t * pkt ) {
  ulong rem = fd_slow_tx_pkt_rem( pkt );
  if( !rem ) return 0UL;
  ulong n = fd_slow_enc_hs_done( pkt->buf + pkt->payload_off, rem );
  if( n ) {
    pkt->payload_off  += n;
    pkt->ack_eliciting = 1U;
  }
  return n;
}

ulong
fd_slow_tx_pkt_ping( fd_slow_tx_pkt_t * pkt ) {
  ulong rem = fd_slow_tx_pkt_rem( pkt );
  if( !rem ) return 0UL;
  ulong n = fd_slow_enc_ping( pkt->buf + pkt->payload_off, rem );
  if( n ) {
    pkt->payload_off  += n;
    pkt->ack_eliciting = 1U;
  }
  return n;
}

ulong
fd_slow_tx_pkt_path_response( fd_slow_tx_pkt_t * pkt,
                              uchar const        data[ 8 ] ) {
  ulong rem = fd_slow_tx_pkt_rem( pkt );
  if( !rem ) return 0UL;
  ulong n = fd_slow_enc_path_response( pkt->buf + pkt->payload_off, rem, data );
  if( n ) {
    pkt->payload_off  += n;
    pkt->ack_eliciting = 1U;
  }
  return n;
}

ulong
fd_slow_tx_pkt_conn_close( fd_slow_tx_pkt_t * pkt,
                           ulong              err_code,
                           ulong              frame_type,
                           int                is_app ) {
  ulong rem = fd_slow_tx_pkt_rem( pkt );
  if( !rem ) return 0UL;

  /* RFC 9000 §12.5: never send APPLICATION_CLOSE (0x1d) before 1-RTT */
  ulong n;
  if( is_app && pkt->enc_level == FD_SLOW_ENC_APP ) {
    n = fd_slow_enc_conn_close_app( pkt->buf + pkt->payload_off, rem, err_code, NULL, 0UL );
  } else {
    ulong wire_err = is_app ? (ulong)FD_SLOW_ERR_APPLICATION_ERROR : err_code;
    n = fd_slow_enc_conn_close_quic( pkt->buf + pkt->payload_off, rem, wire_err, frame_type, NULL, 0UL );
  }
  if( n ) pkt->payload_off += n;
  return n;
}

static inline int
slow_tx_pkt_pad( fd_slow_tx_pkt_t * pkt,
                 ulong              pad ) {
  if( FD_UNLIKELY( pad > fd_slow_tx_pkt_rem( pkt ) ) ) return 0;
  if( FD_UNLIKELY( pkt->has_unbounded_frame ) ) {
    /* Length-less STREAM/DATAGRAM consumes to end of packet; prepend PADDING. */
    ulong pay_sz = pkt->payload_off - pkt->hdr_sz;
    memmove( pkt->buf + pkt->hdr_sz + pad, pkt->buf + pkt->hdr_sz, pay_sz );
    fd_memset( pkt->buf + pkt->hdr_sz, 0, pad );
  } else {
    fd_memset( pkt->buf + pkt->payload_off, 0, pad );
  }
  pkt->payload_off += pad;
  return 1;
}

ulong
fd_slow_tx_pkt_finish( fd_slow_tx_pkt_t * pkt,
                       ulong              min_total_sz ) {
  if( FD_UNLIKELY( !pkt || !pkt->buf || !pkt->key ) ) return 0UL;
  if( FD_UNLIKELY( pkt->payload_off <= pkt->hdr_sz ) ) return 0UL;

  /* RFC 9001 §5.4.2: pn_len + payload_sz must be >= 4 */
  ulong pn_plus_pay = (ulong)pkt->pn_len + (pkt->payload_off - pkt->hdr_sz);
  if( pn_plus_pay < 4UL ) {
    if( FD_UNLIKELY( !slow_tx_pkt_pad( pkt, 4UL - pn_plus_pay ) ) ) return 0UL;
  }

  /* Optional minimum total encrypted size (e.g. 1200B Initial) */
  if( min_total_sz > 0UL ) {
    ulong cur_total = pkt->payload_off + FD_SLOW_TAG_SZ;
    if( cur_total < min_total_sz ) {
      if( FD_UNLIKELY( !slow_tx_pkt_pad( pkt, min_total_sz - cur_total ) ) ) return 0UL;
    }
  }

  /* Backpatch 2-byte Long Header Length varint (PN + payload + 16B tag) */
  if( pkt->enc_level < FD_SLOW_ENC_APP ) {
    ulong qlen = (pkt->payload_off - pkt->pktnum_off) + FD_SLOW_TAG_SZ;
    if( FD_UNLIKELY( qlen >= (1UL << 14) ) ) return 0UL;
    ushort enc_len = fd_ushort_bswap( (ushort)( 0x4000U | (uint)qlen ) );
    FD_STORE( ushort, pkt->buf + pkt->len_field_off, enc_len );
  }

  ulong enc_sz = fd_slow_pkt_encrypt_key(
      pkt->buf, pkt->payload_off, pkt->buf, pkt->buf_max,
      pkt->hdr_sz, pkt->pktnum, pkt->key );
  if( FD_UNLIKELY( !enc_sz ) ) return 0UL;

  (*pkt->tx_pn_ptr)++;
  return enc_sz;
}

/* Direct caller-buffer TX helpers ************************************/

ulong
fd_slow_hs_tx_pkt( fd_slow_conn_t *          conn,
                   fd_slow_hs_t *            hs,
                   uchar *                   buf,
                   ulong                     buf_max,
                   fd_slow_inflight_page_t * inflight_pool,
                   uint                      max_inflight_pages,
                   long                      now,
                   int *                     out_amp_blocked ) {
  if( out_amp_blocked ) *out_amp_blocked = 0;
  if( FD_UNLIKELY( !conn || !hs || !buf || conn->state >= FD_SLOW_CONN_STATE_CLOSING ) ) {
    return 0UL;
  }

  for( uint lvl=0U; lvl<2U; lvl++ ) {
    if( (lvl == 0U && (!hs->has_init_keys || hs->init_discarded)) ||
        (lvl == 1U && (!hs->has_hs_keys   || hs->hs_discarded)) ) {
      continue;
    }

    int want_crypto     = fd_slow_tls_tx_has_pending( &hs->tls, lvl );
    int want_ack        = fd_slow_ack_should_send( &hs->ack_rx[ lvl ], now );
    int want_ping       = (lvl == 0U) ? (int)hs->send_init_ping : (int)hs->send_hs_ping;
    int padded_ack_only = (!conn->is_server && lvl == 0U);
    if( inflight_pool &&
        !fd_slow_inflight_avail( &hs->inflight[ lvl ], inflight_pool, hs->inflight_page_cnt[ lvl ],
                                 max_inflight_pages, hs->tx_pn[ lvl ] ) ) {
      want_crypto = 0;
      want_ping   = 0;
      if( padded_ack_only ) want_ack = 0;
    }
    /* RFC 9002 Section 7: cwnd gates in-flight packets; unpadded ACK-only
       and up to two PTO probes per expiry are exempt */
    int cwnd_ok = fd_slow_cc_can_send( &conn->cc, FD_SLOW_MTU_MIN );
    if( !cwnd_ok && !conn->pto_probe_budget ) {
      want_crypto = 0;
      want_ping   = 0;
      if( padded_ack_only ) want_ack = 0;
    }
    if( !want_crypto && !want_ack && !want_ping ) continue;

    ulong budget = conn->is_server ? fd_slow_hs_tx_budget( hs ) : ULONG_MAX;
    ulong cap    = FD_SLOW_MTU_MIN;
    if( cap > buf_max ) cap = buf_max;
    if( cap > budget  ) cap = budget;
    if( cap < FD_SLOW_HS_AMP_MIN_PKT_SZ ) {
      if( conn->is_server && budget < FD_SLOW_HS_AMP_MIN_PKT_SZ && out_amp_blocked ) *out_amp_blocked = 1;
      return 0UL;
    }
    if( lvl == 0U && cap < FD_SLOW_MTU_MIN ) {
      if( !conn->is_server ) return 0UL;
      /* RFC 9000 §14.1: ack-eliciting server Initial needs room for
         1200 B; an ACK-only Initial may still go out unpadded */
      if( (want_crypto || want_ping) && budget < FD_SLOW_MTU_MIN && out_amp_blocked ) *out_amp_blocked = 1;
      want_crypto = 0;
      want_ping   = 0;
      if( !want_ack ) continue;
    }

    uint enc_level = (lvl == 0U) ? FD_SLOW_ENC_INITIAL : FD_SLOW_ENC_HANDSHAKE;
    fd_slow_tx_pkt_t pkt;
    if( !fd_slow_tx_pkt_begin( &pkt, buf, cap, conn, hs, enc_level ) ) return 0UL;

    int sent_ack = 0;
    if( want_ack || ((want_crypto || want_ping) &&
                     hs->ack_rx[ lvl ].largest_rx_pn != FD_SLOW_ACK_PN_NONE &&
                     fd_slow_tx_pkt_rem( &pkt ) > 84UL) ) {
      uint ack_ranges = want_ack ? FD_SLOW_ACK_RANGE_DEF : 2U;
      sent_ack = fd_slow_tx_pkt_ack( &pkt, &hs->ack_rx[ lvl ], now,
                                     (uint)FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT,
                                     ack_ranges ) > 0UL;
    }

    int           sent_crypto = 0;
    ulong         c_off       = 0UL;
    uchar const * c_data      = NULL;
    ulong         c_sz        = 0UL;
    if( want_crypto ) {
      ulong rem = fd_slow_tx_pkt_rem( &pkt );
      if( rem > 17UL ) {
        if( fd_slow_tls_tx_peek( &hs->tls, lvl, rem - 17UL, &c_off, &c_data, &c_sz ) ) {
          if( fd_slow_tx_pkt_crypto( &pkt, c_off, c_data, c_sz ) > 0UL ) {
            sent_crypto = 1;
          }
        }
      }
    }

    int sent_ping = 0;
    if( want_ping && !sent_crypto ) {
      sent_ping = fd_slow_tx_pkt_ping( &pkt ) > 0UL;
    }

    /* RFC 9000 §14.1: pad client Initials and ack-eliciting server Initials */
    ulong min_sz = (lvl == 0U && (!conn->is_server || pkt.ack_eliciting)) ? FD_SLOW_MTU_MIN : 0UL;
    ulong enc_sz = fd_slow_tx_pkt_finish( &pkt, min_sz );
    if( !enc_sz ) return 0UL;

    if( conn->is_server && !hs->addr_validated ) {
      hs->tx_bytes_unval += enc_sz;
    }
    if( pkt.ack_eliciting ) {
      hs->last_ae_tx_ts[ lvl ] = now;
    }
    if( sent_ack ) fd_slow_ack_on_ack_sent( &hs->ack_rx[ lvl ] );
    if( sent_crypto || sent_ping ) {
      if( lvl == 0U ) hs->send_init_ping = 0U;
      else            hs->send_hs_ping   = 0U;
    }
    if( sent_crypto ) fd_slow_tls_tx_advance( &hs->tls, lvl, c_off, c_sz );
    int is_padded_ack = (padded_ack_only && sent_ack && !sent_crypto && !sent_ping);
    int is_in_flight  = (sent_crypto || sent_ping || is_padded_ack);
    if( is_in_flight && !cwnd_ok && conn->pto_probe_budget ) {
      conn->pto_probe_budget--;
    }
    if( is_in_flight && inflight_pool ) {
      uchar type  = (uchar)( sent_crypto ? FD_SLOW_INFLIGHT_TYPE_CRYPTO : FD_SLOW_INFLIGHT_TYPE_PING );
      uchar flags = (uchar)( FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT |
                             ( is_padded_ack ? 0U : FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING ) );
      fd_slow_inflight_t * ele = fd_slow_inflight_insert(
          &hs->inflight[ lvl ], inflight_pool,
          &hs->inflight_page_cnt[ lvl ], max_inflight_pages,
          pkt.pktnum, now, (ushort)enc_sz, type, flags );
      if( ele ) {
        if( sent_crypto ) {
          ele->crypto.off = (uint)c_off;
          ele->crypto.sz  = (uint)c_sz;
        }
        hs->inflight_bytes[ lvl ] += enc_sz;
        fd_slow_cc_on_sent( &conn->cc, enc_sz );
      }
    }

    /* RFC 9001 §4.9.1: client discards Initial keys when sending first Handshake pkt */
    if( !conn->is_server && lvl == 1U && !hs->init_discarded ) {
      fd_slow_hs_discard_init_keys( hs, inflight_pool, &conn->cc );
    }

    return enc_sz;
  }

  return 0UL;
}

ulong
fd_slow_tx_1rtt_ctrl( fd_slow_conn_t *          conn,
                      uchar *                   buf,
                      ulong                     buf_max,
                      fd_slow_inflight_page_t * inflight_pool,
                      uint                      max_inflight_pages,
                      long                      now ) {
  if( FD_UNLIKELY( !conn || !buf || !conn->has_app_keys ||
                   conn->state != FD_SLOW_CONN_STATE_ACTIVE ) ) {
    return 0UL;
  }

  int want_ack    = fd_slow_ack_should_send( &conn->ack_rx, now );
  int want_hsdone = conn->hs_done_queued && !conn->hs_done_acked;
  int want_rc     = conn->send_retire_cid && conn->cid_retire_mask != 0U;
  if( want_hsdone || want_rc ) { /* ctrl_pn covers both, so resend both */
    want_hsdone = conn->is_server && !conn->hs_done_acked;
    want_rc     = conn->cid_retire_mask != 0U;
  }
  int want_pr     = (int)conn->send_path_response;
  int want_ping   = (int)conn->send_ping;

  /* RFC 9002 Section 7: cwnd gates ack-eliciting control; ACK-only and
     bounded PTO probes are exempt */
  int cwnd_ok = fd_slow_cc_can_send( &conn->cc, FD_SLOW_MTU_MIN );
  if( !cwnd_ok && !conn->pto_probe_budget ) {
    want_hsdone = 0;
    want_rc     = 0;
    want_pr     = 0;
    want_ping   = 0;
  }
  if( want_ping && !want_hsdone && !want_rc && inflight_pool &&
      !fd_slow_inflight_avail( &conn->inflight, inflight_pool, conn->inflight_page_cnt,
                               max_inflight_pages, conn->tx_pktnum ) ) {
    want_ping = 0;
  }

  if( !want_ack && !want_hsdone && !want_rc && !want_pr && !want_ping ) {
    return 0UL;
  }

  ulong cap = conn->peer_max_udp_payload ? conn->peer_max_udp_payload : FD_SLOW_MTU_MIN;
  if( cap > FD_SLOW_UDP_PAYLOAD_MAX ) cap = FD_SLOW_UDP_PAYLOAD_MAX;
  if( cap > buf_max                 ) cap = buf_max;

  fd_slow_tx_pkt_t pkt;
  if( !fd_slow_tx_1rtt_begin( &pkt, buf, cap, conn, now ) ) return 0UL;

  int   sent_ack    = 0;
  int   sent_hsdone = 0;
  uchar sent_mask   = 0U;
  int   sent_pr     = 0;
  int   sent_ping   = 0;

  if( want_ack ) {
    sent_ack = fd_slow_tx_pkt_ack( &pkt, &conn->ack_rx, now,
                                   (uint)FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT,
                                   FD_SLOW_ACK_RANGE_DEF ) > 0UL;
  }
  if( want_hsdone ) sent_hsdone = fd_slow_tx_pkt_hs_done( &pkt ) > 0UL;
  if( want_rc     ) {
    uint m = (uint)conn->cid_retire_mask;
    while( m ) {
      uint b = (uint)fd_uint_find_lsb( m );
      if( !fd_slow_tx_pkt_retire_cid( &pkt, conn->peer_cid_base + (ulong)b ) ) break;
      sent_mask = (uchar)(sent_mask | (uchar)(1U << b));
      m &= m - 1U;
    }
  }
  if( want_pr     ) sent_pr     = fd_slow_tx_pkt_path_response( &pkt, conn->path_response_data ) > 0UL;
  if( want_ping   ) sent_ping   = fd_slow_tx_pkt_ping( &pkt ) > 0UL;

  ulong enc_sz = fd_slow_tx_1rtt_finish( &pkt );
  if( !enc_sz ) return 0UL;

  fd_slow_conn_on_1rtt_tx( conn, now );
  if( pkt.ack_eliciting ) {
    conn->last_ae_tx_ts = now;
    if( !cwnd_ok && conn->pto_probe_budget ) conn->pto_probe_budget--;
  }

  if( sent_ack ) {
    fd_slow_ack_on_ack_sent( &conn->ack_rx );
    conn->key_phase_ack_sent = 1U;
  }
  if( sent_pr     ) conn->send_path_response = 0U;
  if( sent_ping   ) conn->send_ping          = 0U;

  /* HANDSHAKE_DONE and RETIRE_CONNECTION_ID are tracked in conn, and
     PATH_RESPONSE is unretried, so peers cannot exhaust the inflight pool */
  if( sent_ping && !sent_hsdone && !sent_mask && inflight_pool ) {
    uchar flags = FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING;
    fd_slow_inflight_t * ele = fd_slow_inflight_insert(
        &conn->inflight, inflight_pool,
        &conn->inflight_page_cnt, max_inflight_pages,
        pkt.pktnum, now, (ushort)enc_sz, FD_SLOW_INFLIGHT_TYPE_PING, flags );
    if( ele ) fd_slow_cc_on_sent( &conn->cc, enc_sz );
  }
  if( sent_hsdone || sent_mask ) {
    /* Release bytes of a superseded control packet before replacing it */
    conn->cc.bytes_in_flight -= fd_ulong_min( conn->cc.bytes_in_flight, conn->ctrl_bytes );
    conn->ctrl_bytes       = enc_sz;
    fd_slow_cc_on_sent( &conn->cc, enc_sz );
    conn->ctrl_pn          = pkt.pktnum;
    conn->ctrl_sent_ts     = now;
    conn->ctrl_has_hs_done = sent_hsdone ? 1U : 0U;
    conn->cid_ctrl_mask    = sent_mask;
    if( sent_hsdone ) conn->hs_done_queued = 0U;
    conn->send_retire_cid  = ((conn->cid_retire_mask & (uchar)~sent_mask) != 0U) ? 1U : 0U;
  }

  return enc_sz;
}

ulong
fd_slow_tx_conn_close( fd_slow_conn_t * conn,
                       fd_slow_hs_t *   hs,
                       uchar *          buf,
                       ulong            buf_max,
                       ulong            err_code,
                       ulong            frame_type,
                       int              is_app,
                       int *            out_amp_blocked ) {
  if( out_amp_blocked ) *out_amp_blocked = 0;
  if( FD_UNLIKELY( !conn || !buf ) ) return 0UL;

  uint enc_level = FD_SLOW_ENC_CNT;
  if( conn->has_app_keys && conn->state == FD_SLOW_CONN_STATE_ACTIVE ) {
    enc_level = FD_SLOW_ENC_APP;
  } else if( hs && hs->has_hs_keys && !hs->hs_discarded ) {
    enc_level = FD_SLOW_ENC_HANDSHAKE;
  } else if( hs && hs->has_init_keys && !hs->init_discarded ) {
    enc_level = FD_SLOW_ENC_INITIAL;
  } else {
    return 0UL;
  }

  ulong budget = (conn->is_server && hs) ? fd_slow_hs_tx_budget( hs ) : ULONG_MAX;
  ulong cap    = conn->peer_max_udp_payload ? conn->peer_max_udp_payload : FD_SLOW_MTU_MIN;
  if( cap > FD_SLOW_UDP_PAYLOAD_MAX ) cap = FD_SLOW_UDP_PAYLOAD_MAX;
  if( cap > buf_max                 ) cap = buf_max;
  if( cap > budget                  ) cap = budget;
  if( cap < 64UL ) {
    if( conn->is_server && budget < 64UL && out_amp_blocked ) *out_amp_blocked = 1;
    return 0UL;
  }

  fd_slow_tx_pkt_t pkt;
  if( !fd_slow_tx_pkt_begin( &pkt, buf, cap, conn, hs, enc_level ) ) return 0UL;
  if( !fd_slow_tx_pkt_conn_close( &pkt, err_code, frame_type, is_app ) ) return 0UL;

  ulong min_sz = (!conn->is_server && enc_level == FD_SLOW_ENC_INITIAL) ? FD_SLOW_MTU_MIN : 0UL;
  ulong enc_sz = fd_slow_tx_pkt_finish( &pkt, min_sz );
  if( enc_sz && conn->is_server && hs && !hs->addr_validated ) {
    hs->tx_bytes_unval += enc_sz;
  }
  return enc_sz;
}

ulong
fd_slow_tx_invalid_token( uchar *                       buf,
                          ulong                         buf_max,
                          fd_slow_initial_pkt_t const * ipkt,
                          ulong                         server_scid ) {
  if( FD_UNLIKELY( !buf || !ipkt || buf_max < 64UL ) ) return 0UL;

  uchar init_sec[ FD_SLOW_SECRET_SZ ];
  uchar srv_sec [ FD_SLOW_SECRET_SZ ];
  fd_slow_key_t tx_key;

  fd_slow_initial_secret( init_sec, ipkt->dcid, ipkt->dcid_len );
  fd_slow_initial_server_secret( srv_sec, init_sec );
  fd_slow_key_init( &tx_key, srv_sec );
  fd_slow_key_zero( init_sec, sizeof(init_sec) );
  fd_slow_key_zero( srv_sec,  sizeof(srv_sec)  );

  uchar scid_b[ FD_SLOW_CID_SZ ];
  FD_STORE( ulong, scid_b, server_scid );

  uchar frame[ 16 ];
  ulong fsz = fd_slow_enc_conn_close_quic( frame, sizeof(frame), FD_SLOW_ERR_INVALID_TOKEN, 0UL, NULL, 0UL );
  ulong pad = (1UL + fsz < 4UL) ? (4UL - 1UL - fsz) : 0UL;
  ulong qlen = 1UL + fsz + pad + FD_SLOW_TAG_SZ;

  ulong hdr_sz = fd_slow_enc_initial_hdr(
      buf, buf_max, ipkt->scid, ipkt->scid_len, scid_b, FD_SLOW_CID_SZ, NULL, 0UL, qlen, 0UL, 1U );
  ulong enc_sz = 0UL;
  if( hdr_sz && hdr_sz + fsz + pad + FD_SLOW_TAG_SZ <= buf_max ) {
    fd_memcpy( buf + hdr_sz, frame, fsz );
    if( pad ) fd_memset( buf + hdr_sz + fsz, 0, pad );
    enc_sz = fd_slow_pkt_encrypt_key( buf, hdr_sz + fsz + pad, buf, buf_max, hdr_sz, 0UL, &tx_key );
  }

  fd_slow_key_fini( &tx_key );
  return enc_sz;
}
