#include "fd_slow_tx.h"

#define CRYPTO_HDR_MAX    (17UL) /* CRYPTO type, offset, and length */
#define SPARE_ACK_MIN_REM (84UL) /* min packet space left to add an ACK that is not due */
#define CLOSE_PKT_MIN     (64UL) /* min space to build a CONNECTION_CLOSE packet in */

/* hs_tx_key returns the TX key of hs for FD_SLOW_ENC_INITIAL or
   FD_SLOW_ENC_HANDSHAKE, or NULL if hs is NULL or has no such key. */

static inline fd_slow_key_t *
hs_tx_key( fd_slow_hs_t * hs,
           uint           enc_level ) {
  return hs && (hs->has_keys & (1U<<enc_level)) ? &hs->tx_key[ enc_level ] : NULL;
}

/* tx_long_hdr writes the Long Header of an Initial or Handshake packet
   to buf, leaving the Length and packet number fields unset.  Returns
   the header size, or 0 if the packet can't fit. */

static __attribute__((noinline)) ulong
tx_long_hdr( uchar *                buf,
             ulong                  buf_max,
             fd_slow_conn_t const * conn,
             fd_slow_hs_t const *   hs,
             uint                   enc_level,
             uint                   pn_len ) {
  int   is_initial = enc_level == FD_SLOW_ENC_INITIAL;
  ulong cid_len    = conn->peer_cid.len;
  ulong token_len  = conn->is_server ? 0UL : (ulong)hs->retry_token_len;
  ulong hdr_sz     = 1UL + 4UL + 1UL + cid_len + 1UL + FD_SLOW_CID_SZ + 2UL + (ulong)pn_len;
  if( is_initial ) hdr_sz += fd_slow_varint_sz( token_len ) + token_len;
  if( FD_UNLIKELY( hdr_sz + 4UL + FD_SLOW_TAG_SZ > buf_max ) ) return 0UL;

  ulong off = fd_slow_enc_lh_prefix( buf, buf_max, is_initial ? FD_SLOW_PKT_INITIAL : FD_SLOW_PKT_HANDSHAKE, pn_len,
                                     conn->peer_cid.buf, cid_len, (uchar const *)&conn->our_cid, FD_SLOW_CID_SZ );
  if( is_initial ) {
    off += fd_slow_varint_enc( buf + off, buf_max - off, token_len );
    fd_memcpy( buf + off, hs->retry_token, token_len );
  }
  return hdr_sz;
}

int
fd_slow_tx_pkt_begin( fd_slow_tx_pkt_t * pkt,
                      uchar *            buf,
                      ulong              buf_max,
                      fd_slow_conn_t *   conn,
                      fd_slow_hs_t *     hs,
                      uint               enc_level ) {
  int             is_app = enc_level == FD_SLOW_ENC_APP;
  fd_slow_key_t * key;
  ulong *         tx_pn_ptr;
  ulong           largest_acked;
  if( FD_LIKELY( is_app ) ) {
    key           = conn->has_app_keys ? &conn->tx_key : NULL;
    tx_pn_ptr     = &conn->tx_pktnum;
    largest_acked = conn->largest_acked_pn;
  } else {
    key           = hs_tx_key( hs, enc_level );
    tx_pn_ptr     = &hs->tx_pn[ enc_level ];
    largest_acked = hs->largest_acked_pn[ enc_level ];
  }
  if( FD_UNLIKELY( !key || key->aead_cnt >= FD_SLOW_AEAD_CONF_LIMIT ) ) return 0;

  ulong pn      = *tx_pn_ptr;
  ulong cid_len = conn->peer_cid.len;
  if( FD_UNLIKELY( pn > FD_SLOW_PN_MAX || cid_len > FD_SLOW_CID_SZ_MAX ) ) return 0;
  uint  pn_len  = fd_slow_pn_enc_len( pn, largest_acked );

  ulong hdr_sz;
  if( FD_LIKELY( is_app ) ) {
    /* Short header with fixed bit set and spin bit disabled. */
    hdr_sz = 1UL + cid_len + (ulong)pn_len;
    if( FD_UNLIKELY( hdr_sz + 4UL + FD_SLOW_TAG_SZ > buf_max ) ) return 0;
    buf[ 0 ] = (uchar)( 0x40U | ((uint)conn->key_phase << 2) | (pn_len - 1U) );
    fd_slow_cid_copy( buf + 1UL, conn->peer_cid.buf, cid_len );
  } else {
    hdr_sz = tx_long_hdr( buf, buf_max, conn, hs, enc_level, pn_len );
    if( FD_UNLIKELY( !hdr_sz ) ) return 0;
  }
  fd_slow_pn_write( buf + hdr_sz - pn_len, pn, pn_len );

  *pkt = (fd_slow_tx_pkt_t) {
    .buf         = buf,
    .buf_max     = buf_max,
    .hdr_sz      = hdr_sz,
    .payload_off = hdr_sz,
    .pktnum      = pn,
    .pn_len      = pn_len & 7U,
    .enc_level   = enc_level & 3U,
    .key         = key,
    .tx_pn_ptr   = tx_pn_ptr
  };
  return 1;
}

/* Hot path: flatten specializes fd_slow_tx_pkt_begin for 1-RTT */

__attribute__((flatten)) int
fd_slow_tx_1rtt_begin( fd_slow_tx_pkt_t * pkt,
                       uchar *            buf,
                       ulong              buf_max,
                       fd_slow_conn_t *   conn ) {
  /* RFC 9001 Section 6.6: rotate keys before hitting the AEAD confidentiality limit.
     Reserves the last packet for CONNECTION_CLOSE. */
  if( FD_UNLIKELY( conn->tx_key.aead_cnt >= FD_SLOW_AEAD_CONF_LIMIT - 1UL &&
                   fd_slow_conn_initiate_key_update( conn ) < 0 ) ) {
    return 0;
  }
  return fd_slow_tx_pkt_begin( pkt, buf, buf_max, conn, NULL, FD_SLOW_ENC_APP );
}

/* tx_pkt_commit accounts for a frame of n bytes just encoded at the
   write cursor of pkt.  Returns n (0 if the frame did not fit). */

static inline ulong
tx_pkt_commit( fd_slow_tx_pkt_t * pkt,
               ulong              n,
               int                ack_eliciting ) {
  pkt->payload_off += n;
  if( n && ack_eliciting ) pkt->ack_eliciting = 1U;
  return n;
}

ulong
fd_slow_tx_pkt_ack( fd_slow_tx_pkt_t *    pkt,
                    fd_slow_ack_t const * ack,
                    long                  now,
                    uint                  ack_delay_exp,
                    uint                  max_ranges ) {
  ulong n = fd_slow_ack_encode_ranges( ack, pkt->buf + pkt->payload_off, fd_slow_tx_pkt_rem( pkt ),
                                       now, ack_delay_exp, max_ranges );
  return tx_pkt_commit( pkt, n, 0 );
}

ulong
fd_slow_tx_pkt_crypto( fd_slow_tx_pkt_t * pkt,
                       ulong              off,
                       uchar const *      data,
                       ulong              data_sz ) {
  ulong n = fd_slow_enc_crypto( pkt->buf + pkt->payload_off, fd_slow_tx_pkt_rem( pkt ), off, data, data_sz );
  return tx_pkt_commit( pkt, n, 1 );
}

ulong
fd_slow_tx_pkt_stream( fd_slow_tx_pkt_t * pkt,
                       ulong              stream_id,
                       ulong              off,
                       uchar const *      data,
                       ulong              data_sz,
                       int                fin,
                       int                with_len ) {
  ulong n = fd_slow_enc_stream( pkt->buf + pkt->payload_off, fd_slow_tx_pkt_rem( pkt ),
                                stream_id, off, data, data_sz, fin, with_len );
  if( n && !with_len ) pkt->has_unbounded_frame = 1U;
  return tx_pkt_commit( pkt, n, 1 );
}

ulong
fd_slow_tx_pkt_dgram( fd_slow_tx_pkt_t * pkt,
                      uchar const *      data,
                      ulong              data_sz,
                      int                with_len ) {
  ulong n = fd_slow_enc_dgram( pkt->buf + pkt->payload_off, fd_slow_tx_pkt_rem( pkt ), data, data_sz, with_len );
  if( n && !with_len ) pkt->has_unbounded_frame = 1U;
  return tx_pkt_commit( pkt, n, 1 );
}

ulong
fd_slow_tx_pkt_retire_cid( fd_slow_tx_pkt_t * pkt,
                           ulong              seq ) {
  ulong n = fd_slow_enc_retire_cid( pkt->buf + pkt->payload_off, fd_slow_tx_pkt_rem( pkt ), seq );
  return tx_pkt_commit( pkt, n, 1 );
}

ulong
fd_slow_tx_pkt_hs_done( fd_slow_tx_pkt_t * pkt ) {
  ulong n = fd_slow_enc_hs_done( pkt->buf + pkt->payload_off, fd_slow_tx_pkt_rem( pkt ) );
  return tx_pkt_commit( pkt, n, 1 );
}

ulong
fd_slow_tx_pkt_ping( fd_slow_tx_pkt_t * pkt ) {
  ulong n = fd_slow_enc_ping( pkt->buf + pkt->payload_off, fd_slow_tx_pkt_rem( pkt ) );
  return tx_pkt_commit( pkt, n, 1 );
}

ulong
fd_slow_tx_pkt_path_response( fd_slow_tx_pkt_t * pkt,
                              uchar const        data[ 8 ] ) {
  ulong n = fd_slow_enc_path_response( pkt->buf + pkt->payload_off, fd_slow_tx_pkt_rem( pkt ), data );
  return tx_pkt_commit( pkt, n, 1 );
}

ulong
fd_slow_tx_pkt_conn_close( fd_slow_tx_pkt_t * pkt,
                           ulong              err_code,
                           ulong              frame_type,
                           int                is_app ) {
  uchar * dst = pkt->buf + pkt->payload_off;
  ulong   rem = fd_slow_tx_pkt_rem( pkt );
  ulong   n;
  if( is_app && pkt->enc_level == FD_SLOW_ENC_APP ) {
    n = fd_slow_enc_conn_close_app( dst, rem, err_code, NULL, 0UL );
  } else {
    /* RFC 9000 Section 12.5: downgrade application close before 1-RTT. */
    if( is_app ) err_code = FD_SLOW_ERR_APPLICATION_ERROR;
    n = fd_slow_enc_conn_close_quic( dst, rem, err_code, frame_type, NULL, 0UL );
  }
  return tx_pkt_commit( pkt, n, 0 );
}

ulong
fd_slow_tx_pkt_finish( fd_slow_tx_pkt_t * pkt,
                       ulong              min_total_sz ) {
  if( FD_UNLIKELY( pkt->payload_off <= pkt->hdr_sz ) ) return 0UL;

  /* RFC 9001 Section 5.4.2: header protection samples from 4 bytes after the start of the packet number. */
  ulong pktnum_off = pkt->hdr_sz - pkt->pn_len;
  ulong total_sz   = pkt->payload_off + FD_SLOW_TAG_SZ;
  ulong min_sz     = fd_ulong_max( min_total_sz, pktnum_off + 4UL + FD_SLOW_TAG_SZ );
  if( total_sz < min_sz ) {
    if( FD_UNLIKELY( min_sz > pkt->buf_max ) ) return 0UL;
    ulong   pad     = min_sz - total_sz;
    uchar * pad_ptr = pkt->buf + pkt->payload_off;
    if( pkt->has_unbounded_frame ) {
      /* Length-less STREAM/DATAGRAM consumes to end of packet; prepend PADDING. */
      pad_ptr = pkt->buf + pkt->hdr_sz;
      memmove( pad_ptr + pad, pad_ptr, pkt->payload_off - pkt->hdr_sz );
    }
    fd_memset( pad_ptr, 0, pad );
    pkt->payload_off += pad;
    total_sz          = min_sz;
  }

  /* The 2-byte Length field of a Long Header sits right before the packet number. */
  if( pkt->enc_level != FD_SLOW_ENC_APP ) {
    ulong len = total_sz - pktnum_off;
    if( FD_UNLIKELY( len >= (1UL << 14) ) ) return 0UL;
    FD_STORE( ushort, pkt->buf + pktnum_off - 2UL, fd_ushort_bswap( (ushort)( 0x4000U | (uint)len ) ) );
  }

  ulong enc_sz = fd_slow_pkt_encrypt_key(
      pkt->buf, pkt->payload_off, pkt->buf, pkt->buf_max,
      pkt->hdr_sz, pkt->pktnum, pkt->key );
  if( FD_LIKELY( enc_sz ) ) (*pkt->tx_pn_ptr)++;
  return enc_sz;
}

ulong
fd_slow_tx_1rtt_finish( fd_slow_tx_pkt_t * pkt,
                        fd_slow_conn_t *   conn,
                        int                ack_sent,
                        long               now ) {
  ulong enc_sz = fd_slow_tx_pkt_finish( pkt, 0UL );
  if( FD_UNLIKELY( !enc_sz ) ) return 0UL;

  fd_slow_conn_refresh_keepalive( conn, now );
  if( pkt->ack_eliciting ) {
    conn->last_ae_tx_ts = now;
    if( conn->pto_probe_budget && !fd_slow_cc_can_send( &conn->cc, FD_SLOW_MTU_MIN ) ) conn->pto_probe_budget--;
  }
  if( ack_sent ) {
    fd_slow_ack_on_ack_sent( &conn->ack_rx );
    conn->key_phase_ack_sent = 1U;
  }
  return enc_sz;
}

/* Direct caller-buffer TX helpers ************************************/

#define HS_WANT_ACK    (1U)
#define HS_WANT_CRYPTO (2U)
#define HS_WANT_PING   (4U)

/* hs_tx_want returns the set of HS_WANT_* frames that are due at lvl
   and that congestion control and the inflight tracker permit. */

static uint
hs_tx_want( fd_slow_conn_t const *          conn,
            fd_slow_hs_t const *            hs,
            uint                            lvl,
            fd_slow_inflight_page_t const * inflight_pool,
            uint                            max_inflight_pages,
            long                            now ) {
  if( !(hs->has_keys & (1U<<lvl)) || conn->state >= FD_SLOW_CONN_STATE_CLOSING ) return 0U;

  uint want = 0U;
  if( fd_slow_ack_should_send( &hs->ack_rx[ lvl ], now ) ) want |= HS_WANT_ACK;
  if( fd_slow_tls_tx_has_pending( &hs->tls, lvl )        ) want |= HS_WANT_CRYPTO;
  if( hs->send_ping & (1U<<lvl)                          ) want |= HS_WANT_PING;

  /* RFC 9002 Section 7: cwnd gates in-flight packets except PTO probes. */
  int may_track = ( fd_slow_cc_can_send( &conn->cc, FD_SLOW_MTU_MIN ) || conn->pto_probe_budget ) &&
                  fd_slow_inflight_avail( &hs->inflight[ lvl ], inflight_pool, hs->inflight_page_cnt[ lvl ],
                                          max_inflight_pages, hs->tx_pn[ lvl ] );
  if( may_track ) return want;

  /* Padding makes even an ACK-only client Initial count as in flight. */
  if( !conn->is_server && lvl == FD_SLOW_ENC_INITIAL ) return 0U;
  return want & HS_WANT_ACK;
}

/* hs_tx_cap returns the max size of the next packet at lvl, or 0 if
   nothing can be sent at any level.  Removes frames from want that do not
   fit the anti-amplification budget. */

static ulong
hs_tx_cap( fd_slow_conn_t const * conn,
           fd_slow_hs_t const *   hs,
           uint                   lvl,
           ulong                  buf_max,
           uint *                 want,
           int *                  flags ) {
  ulong budget = conn->is_server ? fd_slow_hs_tx_budget( hs ) : ULONG_MAX;
  ulong cap    = fd_ulong_min( fd_ulong_min( buf_max, budget ), FD_SLOW_MTU_MIN );
  if( cap < FD_SLOW_HS_AMP_MIN_PKT_SZ ) {
    if( budget < FD_SLOW_HS_AMP_MIN_PKT_SZ ) *flags |= FD_SLOW_HS_TX_AMP_BLOCKED;
    return 0UL;
  }
  if( lvl == FD_SLOW_ENC_INITIAL && cap < FD_SLOW_MTU_MIN ) {
    /* RFC 9000 Section 14.1: only ACK-only server Initials can go out unpadded. */
    if( !conn->is_server ) return 0UL;
    if( (*want & ~HS_WANT_ACK) && budget < FD_SLOW_MTU_MIN ) *flags |= FD_SLOW_HS_TX_AMP_BLOCKED;
    *want &= HS_WANT_ACK;
  }
  return cap;
}

/* hs_tx_frames appends the frames in want to pkt and marks them as
   sent.  Returns the number of CRYPTO bytes appended and stores their
   stream offset in crypto_off. */

static ulong
hs_tx_frames( fd_slow_hs_t *     hs,
              fd_slow_tx_pkt_t * pkt,
              uint               want,
              long               now,
              ulong *            crypto_off,
              int *              flags ) {
  uint            lvl = pkt->enc_level;
  fd_slow_ack_t * ack = &hs->ack_rx[ lvl ];

  /* If no ACK is due, add a short one if there is plenty of room */
  int  ack_due    = !!( want & HS_WANT_ACK );
  uint ack_ranges = ack_due ? FD_SLOW_ACK_RANGE_DEF : 2U;
  if( ( ack_due || ( ack->largest_rx_pn != FD_SLOW_PN_NONE && fd_slow_tx_pkt_rem( pkt ) > SPARE_ACK_MIN_REM ) ) &&
      fd_slow_tx_pkt_ack( pkt, ack, now, (uint)FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT, ack_ranges ) ) {
    fd_slow_ack_on_ack_sent( ack );
  }

  ulong         crypto_sz = 0UL;
  uchar const * data      = NULL;
  ulong         data_max  = fd_ulong_sat_sub( fd_slow_tx_pkt_rem( pkt ), CRYPTO_HDR_MAX );
  if( (want & HS_WANT_CRYPTO) &&
      fd_slow_tls_tx_peek( &hs->tls, lvl, data_max, crypto_off, &data, &crypto_sz ) ) {
    fd_slow_tx_pkt_crypto( pkt, *crypto_off, data, crypto_sz );
    if( fd_slow_tls_tx_retx_rem( &hs->tls, lvl ) ) {
      *flags |= lvl == FD_SLOW_ENC_INITIAL ? FD_SLOW_HS_TX_RETX_INITIAL : FD_SLOW_HS_TX_RETX_HANDSHAKE;
    }
    fd_slow_tls_tx_advance( &hs->tls, lvl, *crypto_off, crypto_sz );
  } else if( want & HS_WANT_PING ) {
    fd_slow_tx_pkt_ping( pkt );
  }

  if( pkt->ack_eliciting ) {
    hs->last_ae_tx_ts[ lvl ] = now;
    hs->send_ping           &= ~(1U<<lvl);
  }
  return crypto_sz;
}

/* hs_tx_track charges a finished packet to congestion control and
   records it for loss detection if it counts as in flight.  crypto_sz is
   the number of CRYPTO bytes it carries, starting at crypto_off. */

static void
hs_tx_track( fd_slow_conn_t *          conn,
             fd_slow_hs_t *            hs,
             fd_slow_tx_pkt_t const *  pkt,
             ulong                     crypto_off,
             ulong                     crypto_sz,
             fd_slow_inflight_page_t * inflight_pool,
             uint                      max_inflight_pages,
             long                      now ) {
  uint lvl = pkt->enc_level;
  if( !pkt->ack_eliciting && ( conn->is_server || lvl != FD_SLOW_ENC_INITIAL ) ) return;

  if( !fd_slow_cc_can_send( &conn->cc, FD_SLOW_MTU_MIN ) ) conn->pto_probe_budget--;

  ulong pkt_sz = pkt->payload_off + FD_SLOW_TAG_SZ;
  uchar type   = crypto_sz          ? FD_SLOW_INFLIGHT_TYPE_CRYPTO :
                 pkt->ack_eliciting ? FD_SLOW_INFLIGHT_TYPE_PING   : FD_SLOW_INFLIGHT_TYPE_PADDING;
  fd_slow_inflight_t * ele = fd_slow_inflight_insert(
      &hs->inflight[ lvl ], inflight_pool, &hs->inflight_page_cnt[ lvl ], max_inflight_pages,
      pkt->pktnum, now, (ushort)pkt_sz, type );
  if( FD_UNLIKELY( !ele ) ) return;
  ele->crypto.off = (uint)crypto_off;
  ele->crypto.sz  = (uint)crypto_sz;
  fd_slow_cc_on_sent( &conn->cc, pkt_sz );
}

ulong
fd_slow_hs_tx_pkt( fd_slow_conn_t *          conn,
                   fd_slow_hs_t *            hs,
                   uchar *                   buf,
                   ulong                     buf_max,
                   fd_slow_inflight_page_t * inflight_pool,
                   uint                      max_inflight_pages,
                   long                      now,
                   int *                     opt_flags ) {
  int   _flags[1];
  int * flags = opt_flags ? opt_flags : _flags;
  *flags = 0;

  /* Pick the lowest level with something to send */
  uint  lvl;
  uint  want = 0U;
  ulong cap  = 0UL;
  for( lvl=0U; lvl<2U; lvl++ ) {
    want = hs_tx_want( conn, hs, lvl, inflight_pool, max_inflight_pages, now );
    if( !want ) continue;
    cap = hs_tx_cap( conn, hs, lvl, buf_max, &want, flags );
    if( !cap ) return 0UL;
    if( want ) break;
  }
  if( !want ) return 0UL;

  fd_slow_tx_pkt_t pkt;
  if( FD_UNLIKELY( !fd_slow_tx_pkt_begin( &pkt, buf, cap, conn, hs, lvl ) ) ) return 0UL;
  ulong crypto_off = 0UL;
  ulong crypto_sz  = hs_tx_frames( hs, &pkt, want, now, &crypto_off, flags );

  /* RFC 9000 Section 14.1: pad client Initials and ack-eliciting server Initials.
     This only fails if no frame fit, as begin checked the key and cap has room to pad. */
  int   pad    = lvl == FD_SLOW_ENC_INITIAL && ( !conn->is_server || pkt.ack_eliciting );
  ulong enc_sz = fd_slow_tx_pkt_finish( &pkt, pad ? FD_SLOW_MTU_MIN : 0UL );
  if( FD_UNLIKELY( !enc_sz ) ) return 0UL;

  if( !hs->addr_validated ) hs->tx_bytes_unval += enc_sz;
  hs_tx_track( conn, hs, &pkt, crypto_off, crypto_sz, inflight_pool, max_inflight_pages, now );

  /* RFC 9001 Section 4.9.1: client discards Initial keys on first Handshake TX. */
  if( !conn->is_server && lvl == FD_SLOW_ENC_HANDSHAKE ) {
    fd_slow_hs_discard_keys( hs, FD_SLOW_ENC_INITIAL, inflight_pool, &conn->cc );
  }
  return enc_sz;
}

/* Sets of 1-RTT control frames, as bit masks of frame types */

#define SLOW_CTRL_PING          (1U << FD_SLOW_FRAME_PING)
#define SLOW_CTRL_ACK           (1U << FD_SLOW_FRAME_ACK)
#define SLOW_CTRL_RETIRE_CID    (1U << FD_SLOW_FRAME_RETIRE_CID)
#define SLOW_CTRL_PATH_RESPONSE (1U << FD_SLOW_FRAME_PATH_RESPONSE)
#define SLOW_CTRL_HS_DONE       (1U << FD_SLOW_FRAME_HANDSHAKE_DONE)

/* can_track_ping returns 1 if a PING without HANDSHAKE_DONE or
   RETIRE_CONNECTION_ID can be tracked.  It takes an inflight entry.  If
   there is none, a PTO probe can use ctrl_pn, unless that tracks those
   frames. */

static inline int
can_track_ping( fd_slow_conn_t const *          conn,
                fd_slow_inflight_page_t const * inflight_pool,
                uint                            max_inflight_pages ) {
  if( conn->pto_probe_budget && !conn->ctrl_has_hs_done && !conn->cid_ctrl_mask ) return 1;
  return fd_slow_inflight_avail( &conn->inflight, inflight_pool, conn->inflight_page_cnt,
                                 max_inflight_pages, conn->tx_pktnum );
}

/* ctrl_want returns the SLOW_CTRL_* set of frames that conn has pending
   and may send now. */

static uint
ctrl_want( fd_slow_conn_t const *          conn,
           fd_slow_inflight_page_t const * inflight_pool,
           uint                            max_inflight_pages,
           long                            now ) {
  uint ack = fd_slow_ack_should_send( &conn->ack_rx, now ) ? SLOW_CTRL_ACK : 0U;

  /* RFC 9002 Section 7: cwnd gates ack-eliciting control except PTO probes. */
  if( !fd_slow_cc_can_send( &conn->cc, FD_SLOW_MTU_MIN ) && !conn->pto_probe_budget ) return ack;

  uint want = 0U;
  if( conn->hs_done_queued || conn->send_retire_cid ) {
    /* ctrl_pn covers both, so resend both */
    if( conn->is_server && !conn->hs_done_acked ) want |= SLOW_CTRL_HS_DONE;
    if( conn->cid_retire_mask                   ) want |= SLOW_CTRL_RETIRE_CID;
  }
  if( conn->send_ping && ( want || can_track_ping( conn, inflight_pool, max_inflight_pages ) ) ) want |= SLOW_CTRL_PING;
  if( conn->send_path_response ) want |= SLOW_CTRL_PATH_RESPONSE;
  return want | ack;
}

/* ctrl_frames appends the frames in want to pkt.  Returns the SLOW_CTRL_*
   set that fit and sets retired to the peer CIDs retired. */

static uint
ctrl_frames( fd_slow_tx_pkt_t *     pkt,
             fd_slow_conn_t const * conn,
             uint                   want,
             long                   now,
             uint *                 retired ) {
  uint sent = 0U;
  if( want & SLOW_CTRL_ACK &&
      fd_slow_tx_pkt_ack( pkt, &conn->ack_rx, now, (uint)FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT,
                          FD_SLOW_ACK_RANGE_DEF ) ) {
    sent |= SLOW_CTRL_ACK;
  }
  if( want & SLOW_CTRL_HS_DONE && fd_slow_tx_pkt_hs_done( pkt ) ) sent |= SLOW_CTRL_HS_DONE;
  *retired = 0U;
  if( want & SLOW_CTRL_RETIRE_CID ) {
    for( uint m=conn->cid_retire_mask; m; m&=m-1U ) {
      uint b = (uint)fd_uint_find_lsb( m );
      if( !fd_slow_tx_pkt_retire_cid( pkt, conn->peer_cid_base + (ulong)b ) ) break;
      *retired |= 1U << b;
      sent     |= SLOW_CTRL_RETIRE_CID;
    }
  }
  if( want & SLOW_CTRL_PATH_RESPONSE &&
      fd_slow_tx_pkt_path_response( pkt, conn->path_response_data ) ) {
    sent |= SLOW_CTRL_PATH_RESPONSE;
  }
  if( want & SLOW_CTRL_PING && fd_slow_tx_pkt_ping( pkt ) ) sent |= SLOW_CTRL_PING;
  return sent;
}

ulong
fd_slow_tx_1rtt_ctrl( fd_slow_conn_t *          conn,
                      uchar *                   buf,
                      ulong                     buf_max,
                      fd_slow_inflight_page_t * inflight_pool,
                      uint                      max_inflight_pages,
                      long                      now,
                      int *                     opt_is_retx ) {
  if( opt_is_retx ) *opt_is_retx = 0;
  if( FD_UNLIKELY( conn->state != FD_SLOW_CONN_STATE_ACTIVE ) ) return 0UL;
  /* Elicit an ACK to complete the key update before the next one is due */
  if( FD_UNLIKELY( conn->tx_key.aead_cnt == FD_SLOW_AEAD_CONF_LIMIT/2UL && conn->key_update_in_flight ) ) conn->send_ping = 1U;
  uint want = ctrl_want( conn, inflight_pool, max_inflight_pages, now );
  if( !want ) return 0UL;

  fd_slow_tx_pkt_t pkt;
  ulong            cap = fd_ulong_min( conn->peer_max_udp_payload, buf_max );
  if( FD_UNLIKELY( !fd_slow_tx_1rtt_begin( &pkt, buf, cap, conn ) ) ) return 0UL;
  uint  retired;
  uint  sent   = ctrl_frames( &pkt, conn, want, now, &retired );
  ulong enc_sz = fd_slow_tx_1rtt_finish( &pkt, conn, !!( sent & SLOW_CTRL_ACK ), now );
  if( FD_UNLIKELY( !enc_sz ) ) return 0UL;

  if( sent & SLOW_CTRL_PATH_RESPONSE ) conn->send_path_response = 0U;
  if( sent & SLOW_CTRL_PING          ) conn->send_ping          = 0U;

  uint reliable = sent & (SLOW_CTRL_HS_DONE | SLOW_CTRL_RETIRE_CID);
  if( !reliable && !( sent & SLOW_CTRL_PING ) ) return enc_sz;

  if( !reliable &&
      fd_slow_inflight_insert(
          &conn->inflight, inflight_pool, &conn->inflight_page_cnt, max_inflight_pages,
          pkt.pktnum, now, (ushort)enc_sz, FD_SLOW_INFLIGHT_TYPE_PING ) ) {
    fd_slow_cc_on_sent( &conn->cc, enc_sz );
    return enc_sz;
  }

  /* Track these frames inline so peers cannot exhaust the inflight
     pool.  Release bytes of a superseded control packet first. */
  conn->cc.bytes_in_flight = fd_ulong_sat_sub( conn->cc.bytes_in_flight, conn->ctrl_bytes );
  fd_slow_cc_on_sent( &conn->cc, enc_sz );
  conn->ctrl_bytes        = enc_sz;
  conn->ctrl_pn           = pkt.pktnum;
  conn->ctrl_sent_ts      = now;
  conn->ctrl_has_hs_done  = !!( sent & SLOW_CTRL_HS_DONE );
  conn->cid_ctrl_mask     = (uchar)retired;
  if( conn->ctrl_has_hs_done ) conn->hs_done_queued = 0U;
  conn->send_retire_cid   = !!( conn->cid_retire_mask & ~retired );
  if( opt_is_retx ) *opt_is_retx = conn->ctrl_retx_pending;
  conn->ctrl_retx_pending = 0U;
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
                       int *            opt_amp_blocked ) {
  if( opt_amp_blocked ) *opt_amp_blocked = 0;

  uint enc_level;
  if(      conn->has_app_keys && conn->state == FD_SLOW_CONN_STATE_ACTIVE ) enc_level = FD_SLOW_ENC_APP;
  else if( hs_tx_key( hs, FD_SLOW_ENC_HANDSHAKE )                         ) enc_level = FD_SLOW_ENC_HANDSHAKE;
  else if( hs_tx_key( hs, FD_SLOW_ENC_INITIAL   )                         ) enc_level = FD_SLOW_ENC_INITIAL;
  else return 0UL;

  ulong budget = conn->is_server ? fd_slow_hs_tx_budget( hs ) : ULONG_MAX;
  ulong cap    = fd_ulong_min( fd_ulong_min( conn->peer_max_udp_payload, buf_max ), budget );
  if( FD_UNLIKELY( cap < CLOSE_PKT_MIN ) ) {
    if( opt_amp_blocked ) *opt_amp_blocked = budget < CLOSE_PKT_MIN;
    return 0UL;
  }

  fd_slow_tx_pkt_t pkt;
  if( FD_UNLIKELY( !fd_slow_tx_pkt_begin( &pkt, buf, cap, conn, hs, enc_level ) ) ) return 0UL;
  if( FD_UNLIKELY( !fd_slow_tx_pkt_conn_close( &pkt, err_code, frame_type, is_app ) ) ) return 0UL;

  ulong min_sz = (!conn->is_server && enc_level == FD_SLOW_ENC_INITIAL) ? FD_SLOW_MTU_MIN : 0UL;
  ulong enc_sz = fd_slow_tx_pkt_finish( &pkt, min_sz );
  if( budget != ULONG_MAX ) hs->tx_bytes_unval += enc_sz;
  return enc_sz;
}
