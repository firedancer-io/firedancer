#include "fd_slow_conn.h"
#include "fd_slow_crypto.h"
#include "fd_slow_retry.h"
#include "../../ballet/hex/fd_hex.h"

/* Direct-mapped local CID table **************************************/

void
fd_slow_cid_map_init( fd_slow_cid_map_t *   map,
                      fd_slow_cid_entry_t * tbl,
                      uint                  tbl_cnt ) {
  FD_CHECK_CRIT( map && tbl && fd_uint_is_pow2( tbl_cnt ), "invalid cid map" );
  map->tbl      = tbl;
  map->tbl_mask = tbl_cnt - 1U;
  for( uint i=0U; i<tbl_cnt; i++ ) {
    tbl[ i ].idx = FD_SLOW_IDX_NULL;
    tbl[ i ].tag = 0U;
  }
}

int
fd_slow_cid_map_alloc( fd_slow_cid_map_t * map,
                       fd_chacha_rng_t *   rng,
                       uint                conn_idx,
                       ulong *             out_cid ) {
  if( FD_UNLIKELY( !map || !rng || !out_cid || conn_idx == FD_SLOW_IDX_NULL ) ) return -1;
  for( uint tries=0U; tries<FD_SLOW_CID_ALLOC_MAX_TRIES; tries++ ) {
    ulong cid = fd_chacha_rng_ulong( rng );
    if( FD_UNLIKELY( !cid ) ) continue;
    fd_slow_cid_entry_t * e = &map->tbl[ cid & (ulong)map->tbl_mask ];
    if( FD_LIKELY( e->idx == FD_SLOW_IDX_NULL ) ) {
      e->idx   = conn_idx;
      e->tag   = (uint)( cid >> 32 );
      *out_cid = cid;
      return 0;
    }
  }
  return -1;
}

void
fd_slow_cid_map_remove( fd_slow_cid_map_t * map,
                        uint                conn_idx,
                        ulong               cid ) {
  if( FD_UNLIKELY( !map || conn_idx == FD_SLOW_IDX_NULL ) ) return;
  fd_slow_cid_entry_t * e = &map->tbl[ cid & (ulong)map->tbl_mask ];
  if( FD_LIKELY( e->idx == conn_idx && e->tag == (uint)( cid >> 32 ) ) ) {
    e->idx = FD_SLOW_IDX_NULL;
    e->tag = 0U;
  }
}

/* Handshake lifecycle and key management *****************************/

void
fd_slow_hs_init( fd_slow_hs_t * hs,
                 uint           conn_idx,
                 uchar const *  odcid,
                 ulong          odcid_len,
                 int            addr_validated,
                 long           now ) {
  fd_memset( hs, 0, sizeof(fd_slow_hs_t) );
  hs->conn_idx       = conn_idx;
  hs->addr_validated = addr_validated ? 1U : 0U;
  hs->birthtime      = now;

  hs->odcid.len = (uchar)odcid_len;
  fd_slow_cid_copy( hs->odcid.buf, odcid, odcid_len );

  for( uint lvl=0U; lvl<2U; lvl++ ) {
    hs->largest_acked_pn[ lvl ] = FD_SLOW_PN_NONE;
    hs->last_ae_tx_ts[ lvl ]    = -1L;
    fd_slow_ack_init( &hs->ack_rx[ lvl ] );
    fd_slow_inflight_list_new( &hs->inflight[ lvl ] );
  }
}

void
fd_slow_hs_set_keys( fd_slow_hs_t * hs,
                     uint           enc_level,
                     uchar const    rx_secret[ FD_SLOW_SECRET_SZ ],
                     uchar const    tx_secret[ FD_SLOW_SECRET_SZ ] ) {
  fd_slow_key_init( &hs->rx_key[ enc_level ], rx_secret );
  fd_slow_key_init( &hs->tx_key[ enc_level ], tx_secret );
  hs->has_keys |= 1U<<enc_level;
}

void
fd_slow_hs_derive_init_keys( fd_slow_hs_t * hs,
                             uchar const *  dcid,
                             ulong          dcid_len,
                             int            is_server ) {
  uchar init_sec[ FD_SLOW_SECRET_SZ ];
  uchar cli_sec [ FD_SLOW_SECRET_SZ ];
  uchar srv_sec [ FD_SLOW_SECRET_SZ ];

  fd_slow_initial_secret( init_sec, dcid, dcid_len );
  fd_slow_initial_client_secret( cli_sec, init_sec );
  fd_slow_initial_server_secret( srv_sec, init_sec );
  fd_slow_hs_set_keys( hs, FD_SLOW_ENC_INITIAL, is_server ? cli_sec : srv_sec, is_server ? srv_sec : cli_sec );

  fd_memzero_explicit( init_sec, sizeof(init_sec) );
  fd_memzero_explicit( cli_sec,  sizeof(cli_sec)  );
  fd_memzero_explicit( srv_sec,  sizeof(srv_sec)  );
}

/* slow_conn_close moves conn to CLOSING or DRAINING. */

static void
slow_conn_close( fd_slow_conn_t * conn,
                 uint             state,
                 ulong            err_code,
                 long             now ) {
  if( conn->state>=FD_SLOW_CONN_STATE_CLOSING ) return;
  conn->state              = state & 7U;
  conn->close_err_code     = err_code;
  conn->expire_deadline    = fd_long_sat_add( now, fd_slow_conn_drain_duration( conn ) );
  conn->keepalive_deadline = LONG_MAX;
}

void
fd_slow_hs_discard_keys( fd_slow_hs_t *            hs,
                         uint                      enc_level,
                         fd_slow_inflight_page_t * inflight_pool,
                         fd_slow_cc_t *            cc ) {
  uint bit = 1U<<enc_level;
  if( !(hs->has_keys & bit) ) return;
  fd_slow_key_fini( &hs->rx_key[ enc_level ] );
  fd_slow_key_fini( &hs->tx_key[ enc_level ] );
  hs->has_keys  &= ~bit;
  hs->send_ping &= ~bit;
  hs->last_ae_tx_ts[ enc_level ] = -1L;
  hs->tls.tx[ enc_level ].retx_lo  = hs->tls.tx[ enc_level ].retx_hi;
  hs->tls.tx[ enc_level ].sent_off = hs->tls.tx[ enc_level ].len;
  ulong dropped = fd_slow_inflight_remove_all( &hs->inflight[ enc_level ], inflight_pool, &hs->inflight_page_cnt[ enc_level ] );
  cc->bytes_in_flight = fd_ulong_sat_sub( cc->bytes_in_flight, dropped );
  cc->pto_cnt         = 0U; /* RFC 9002 Section 6.4 */
  fd_slow_ack_on_ack_sent( &hs->ack_rx[ enc_level ] );
}

void
fd_slow_hs_fini( fd_slow_hs_t *            hs,
                 fd_slow_inflight_page_t * inflight_pool,
                 fd_slow_cc_t *            cc ) {
  fd_slow_hs_discard_keys( hs, FD_SLOW_ENC_INITIAL,   inflight_pool, cc );
  fd_slow_hs_discard_keys( hs, FD_SLOW_ENC_HANDSHAKE, inflight_pool, cc );
  fd_slow_tls_hs_fini( &hs->tls );
  fd_memzero_explicit( hs, sizeof(fd_slow_hs_t) );
  hs->conn_idx = FD_SLOW_IDX_NULL;
}

/* Transport parameter construction and peer validation ***************/

void
fd_slow_tp_build( fd_slow_tp_t *         tp,
                  fd_slow_conn_t const * conn,
                  fd_slow_hs_t const *   hs,
                  long                   ack_delay_ns ) {
  fd_slow_tp_init_defaults( tp );

  if( ack_delay_ns<=0L ) ack_delay_ns = 25000000L;
  ack_delay_ns = fd_long_min( ack_delay_ns, 16383000000L );

  tp->present_mask = FD_SLOW_TP_BIT_MAX_IDLE_TIMEOUT |
                     FD_SLOW_TP_BIT_MAX_UDP_PAYLOAD_SIZE |
                     FD_SLOW_TP_BIT_INIT_MAX_DATA |
                     FD_SLOW_TP_BIT_INIT_MAX_STREAM_UNI |
                     FD_SLOW_TP_BIT_INIT_MAX_STREAMS_UNI |
                     FD_SLOW_TP_BIT_ACK_DELAY_EXPONENT |
                     FD_SLOW_TP_BIT_MAX_ACK_DELAY |
                     FD_SLOW_TP_BIT_DISABLE_ACTIVE_MIGRATION |
                     FD_SLOW_TP_BIT_ACTIVE_CID_LIMIT |
                     FD_SLOW_TP_BIT_INIT_SCID;

  tp->max_idle_timeout            = conn->idle_timeout_ns > 0L ? (ulong)(conn->idle_timeout_ns / 1000000L) : 0UL;
  tp->max_udp_payload_size        = FD_SLOW_UDP_PAYLOAD_MAX;
  tp->initial_max_data            = conn->rx_max_data;
  tp->initial_max_stream_data_uni = conn->rx_init_max_stream_data_uni;
  tp->initial_max_streams_uni     = conn->rx_max_streams_uni;
  tp->ack_delay_exponent          = FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT;
  tp->max_ack_delay               = (ulong)(ack_delay_ns / 1000000L);
  tp->active_connection_id_limit  = 2UL;

  tp->init_scid.len = (uchar)FD_SLOW_CID_SZ;
  FD_STORE( ulong, tp->init_scid.buf, conn->our_cid );

  if( conn->rx_max_dgram_sz > 0UL ) {
    tp->present_mask |= FD_SLOW_TP_BIT_MAX_DATAGRAM_FRAME_SIZE;
    tp->max_datagram_frame_size = conn->rx_max_dgram_sz;
  }

  if( conn->is_server ) {
    tp->present_mask |= FD_SLOW_TP_BIT_ORIG_DCID;
    tp->orig_dcid = hs->odcid;
    if( hs->has_rscid ) {
      tp->present_mask |= FD_SLOW_TP_BIT_RETRY_SCID;
      tp->retry_scid = hs->rscid;
    }
  }
}

static inline int
slow_cid_eq( fd_slow_cid_t const * cid,
             uchar const *         buf,
             ulong                 len ) {
  return len==cid->len && fd_memeq( buf, cid->buf, len );
}

/* slow_hs_peer_tp_auth checks the connection IDs that the peer echoes in
   its transport parameters (RFC 9000 Section 7.3).  Returns 1 if they
   match the ones seen on the wire, or 0. */

static int
slow_hs_peer_tp_auth( fd_slow_conn_t const * conn,
                      fd_slow_hs_t const *   hs,
                      fd_slow_tp_t const *   tp ) {
  if( FD_UNLIKELY( !(tp->present_mask & FD_SLOW_TP_BIT_INIT_SCID) ||
                   !slow_cid_eq( &conn->peer_cid, tp->init_scid.buf, tp->init_scid.len ) ) ) return 0;
  if( conn->is_server ) return 1;

  if( FD_UNLIKELY( !(tp->present_mask & FD_SLOW_TP_BIT_ORIG_DCID) ||
                   !slow_cid_eq( &hs->odcid, tp->orig_dcid.buf, tp->orig_dcid.len ) ) ) return 0;

  int has_retry_scid = !!( tp->present_mask & FD_SLOW_TP_BIT_RETRY_SCID );
  if( FD_UNLIKELY( has_retry_scid != (int)hs->has_rscid ) ) return 0;
  return !has_retry_scid || slow_cid_eq( &hs->rscid, tp->retry_scid.buf, tp->retry_scid.len );
}

static void
slow_conn_apply_peer_tp( fd_slow_conn_t *     conn,
                         fd_slow_tp_t const * tp ) {
  conn->peer_ack_delay_exp          = (uint)tp->ack_delay_exponent;
  conn->peer_max_ack_delay_ns       = (long)tp->max_ack_delay * 1000000L;
  conn->peer_max_udp_payload        = fd_ulong_min( tp->max_udp_payload_size, FD_SLOW_UDP_PAYLOAD_MAX );
  conn->tx_max_data                 = tp->initial_max_data;
  conn->tx_max_streams_uni          = tp->initial_max_streams_uni;
  conn->tx_init_max_stream_data_uni = tp->initial_max_stream_data_uni;
  conn->tx_max_dgram_sz             = tp->max_datagram_frame_size;
  conn->peer_idle_timeout_ns        = ( tp->max_idle_timeout <= (ulong)LONG_MAX / 1000000UL )
                                      ? (long)( tp->max_idle_timeout * 1000000UL )
                                      : LONG_MAX;
  fd_slow_conn_update_keepalive_interval( conn );
}

/* NSS SSLKEYLOGFILE drain ********************************************/

ulong
fd_slow_hs_keylog_drain( fd_slow_hs_t * hs,
                         char *         dst,
                         ulong          dst_max ) {
  static char const * const labels[ FD_SLOW_ENC_CNT ][ 2 ] = {
    [ FD_SLOW_ENC_HANDSHAKE ] = { "CLIENT_HANDSHAKE_TRAFFIC_SECRET ", "SERVER_HANDSHAKE_TRAFFIC_SECRET " },
    [ FD_SLOW_ENC_APP       ] = { "CLIENT_TRAFFIC_SECRET_0 ",         "SERVER_TRAFFIC_SECRET_0 "         }
  };

  if( FD_LIKELY( !hs->keylog_ready || dst_max < FD_SLOW_KEYLOG_FMT_MAX ) ) return 0UL;

  char * p = dst;
  for( uint lvl=FD_SLOW_ENC_HANDSHAKE; lvl<=FD_SLOW_ENC_APP; lvl++ ) {
    if( !(hs->keylog_ready & (1U<<lvl)) ) continue;
    for( uint is_server=0U; is_server<2U; is_server++ ) {
      uchar * secret = is_server==hs->tls.is_server ? hs->tls.tx_secret[ lvl ] : hs->tls.rx_secret[ lvl ];
      p = fd_cstr_append_cstr( p, labels[ lvl ][ is_server ] );
      p = fd_hex_encode( p, hs->tls.estate.base.client_random, 32UL );
      *p++ = ' ';
      p = fd_hex_encode( p, secret, FD_SLOW_SECRET_SZ );
      *p++ = '\n';
      fd_memzero_explicit( secret, FD_SLOW_SECRET_SZ );
    }
  }
  hs->keylog_ready = 0U;
  return (ulong)( p-dst );
}

/* slow_hs_sync_tls moves transport parameters, keys, and completion from
   the TLS handshake to conn and hs.  Returns 0, or -1 if the peer's
   transport parameters are invalid, which fails the TLS handshake. */

static int
slow_hs_sync_tls( fd_slow_conn_t * conn,
                  fd_slow_hs_t *   hs,
                  long             now ) {
  fd_slow_tls_hs_t * tls = &hs->tls;

  /* Validate and apply peer transport parameters before installing keys. */
  if( tls->has_peer_tp ) {
    if( FD_UNLIKELY( !slow_hs_peer_tp_auth( conn, hs, &tls->peer_tp ) ) ) {
      return fd_slow_tls_hs_fail( tls, FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR );
    }
    slow_conn_apply_peer_tp( conn, &tls->peer_tp );
    tls->has_peer_tp = 0U;
  }

  /* Install derived keys; retain staging secrets only for keylog */
  for( uint lvl=FD_SLOW_ENC_HANDSHAKE; lvl<=FD_SLOW_ENC_APP; lvl++ ) {
    if( !(tls->has_secrets & (1U<<lvl)) ) continue;
    uchar * rx_secret = tls->rx_secret[ lvl ];
    uchar * tx_secret = tls->tx_secret[ lvl ];
    if( lvl==FD_SLOW_ENC_HANDSHAKE ) fd_slow_hs_set_keys( hs, lvl, rx_secret, tx_secret );
    else                             fd_slow_conn_set_app_keys( conn, rx_secret, tx_secret );
    if( FD_UNLIKELY( tls->slow_tls->keylog_enabled ) ) {
      hs->keylog_ready |= 1U<<lvl;
    } else {
      fd_memzero_explicit( rx_secret, FD_SLOW_SECRET_SZ );
      fd_memzero_explicit( tx_secret, FD_SLOW_SECRET_SZ );
    }
  }
  tls->has_secrets = 0U;

  /* Transition to active on TLS completion without resurrecting closing state. */
  if( tls->hs_complete && conn->state == FD_SLOW_CONN_STATE_HANDSHAKING ) {
    conn->state           = FD_SLOW_CONN_STATE_ACTIVE;
    conn->has_peer_pubkey = fd_slow_tls_hs_peer_pubkey( tls, conn->peer_pubkey ) ? 1U : 0U;
    conn->last_rx_ts      = now;
    fd_slow_conn_refresh_idle( conn, now );
    if( conn->is_server ) {
      conn->hs_confirmed   = 1U;
      conn->hs_done_queued = 1U;
    } else {
      fd_slow_conn_refresh_keepalive( conn, now );
    }
  }
  return 0;
}

/* Caller-driven Handshake Init and RX ********************************/

/* slow_hs_tls_start starts TLS on an hs whose connection IDs are known.
   Returns 0 on success, or -1 on failure. */

static int
slow_hs_tls_start( fd_slow_conn_t const * conn,
                   fd_slow_hs_t *         hs,
                   fd_slow_tls_t const *  tls,
                   uchar const *          opt_pin_pubkey,
                   long                   ack_delay_ns ) {
  fd_slow_tp_t self_tp;
  fd_slow_tp_build( &self_tp, conn, hs, ack_delay_ns );
  return fd_slow_tls_hs_init( &hs->tls, tls, (int)conn->is_server, &self_tp, opt_pin_pubkey );
}

int
fd_slow_hs_client_init( fd_slow_conn_t *      conn,
                        fd_slow_hs_t *        hs,
                        fd_slow_tls_t const * tls,
                        uchar const           odcid[ FD_SLOW_CID_SZ ],
                        uchar const *         opt_pin_pubkey,
                        long                  ack_delay_ns,
                        long                  now ) {
  conn->peer_cid.len = (uchar)FD_SLOW_CID_SZ;
  fd_memcpy( conn->peer_cid.buf, odcid, FD_SLOW_CID_SZ );

  fd_slow_hs_init( hs, conn->conn_idx, odcid, FD_SLOW_CID_SZ, 1, now );
  fd_slow_hs_derive_init_keys( hs, odcid, FD_SLOW_CID_SZ, 0 );
  return slow_hs_tls_start( conn, hs, tls, opt_pin_pubkey, ack_delay_ns );
}

int
fd_slow_hs_server_trial_initial( fd_slow_long_pkt_t const * ipkt,
                                 uchar *                    work,
                                 fd_slow_rx_pkt_t *         out ) {
  uchar init_sec[ FD_SLOW_SECRET_SZ ];
  uchar cli_sec [ FD_SLOW_SECRET_SZ ];
  fd_slow_key_t key;

  fd_slow_initial_secret( init_sec, ipkt->dcid.buf, ipkt->dcid.len );
  fd_slow_initial_client_secret( cli_sec, init_sec );
  fd_slow_key_init( &key, cli_sec );
  fd_memzero_explicit( init_sec, sizeof(init_sec) );
  fd_memzero_explicit( cli_sec,  sizeof(cli_sec)  );

  /* No packet was received yet, so the encoded packet number is complete */
  ulong pn     = 0UL;
  ulong dec_sz = 0UL;
  ulong hdr_sz = fd_slow_pkt_decrypt_hdr( work, ipkt->total_sz, ipkt->pktnum_off, key.hp );
  if( FD_LIKELY( hdr_sz ) ) {
    pn     = fd_slow_pn_read( work + ipkt->pktnum_off, (uint)( hdr_sz - ipkt->pktnum_off ) );
    dec_sz = fd_slow_pkt_decrypt( work, ipkt->total_sz, ipkt->pktnum_off, pn, key.pkt, key.iv );
  }
  fd_slow_key_fini( &key );
  if( FD_UNLIKELY( !dec_sz || !fd_slow_h0_reserved_bits_ok( work[ 0 ] ) ) ) return 0;

  *out = (fd_slow_rx_pkt_t){ .pn = pn, .payload = work + hdr_sz, .payload_sz = dec_sz - hdr_sz };
  return 1;
}

int
fd_slow_hs_server_init( fd_slow_conn_t *           conn,
                        fd_slow_hs_t *             hs,
                        fd_slow_tls_t const *      tls,
                        fd_slow_long_pkt_t const * ipkt,
                        fd_slow_cid_t const *      opt_retry_odcid,
                        ulong                      dgram_sz,
                        long                       ack_delay_ns,
                        long                       now ) {
  conn->peer_cid = ipkt->scid;

  if( opt_retry_odcid ) {
    /* A client that followed a Retry uses the Retry SCID as its DCID. */
    fd_slow_hs_init( hs, conn->conn_idx, opt_retry_odcid->buf, opt_retry_odcid->len, 1, now );
    hs->has_rscid = 1U;
    hs->rscid     = ipkt->dcid;
  } else {
    fd_slow_hs_init( hs, conn->conn_idx, ipkt->dcid.buf, ipkt->dcid.len, 0, now );
  }
  if( FD_UNLIKELY( dgram_sz < FD_SLOW_MTU_MIN ) ) return -1;

  hs->odcid_key      = fd_slow_odcid_key( conn->peer_ip4, conn->peer_port, ipkt->dcid.buf, ipkt->dcid.len );
  hs->has_peer_scid  = 1U;
  hs->rx_bytes_unval = dgram_sz;

  /* Derive Initial keys from this packet's DCID (RFC 9001 Section 5.2). */
  fd_slow_hs_derive_init_keys( hs, ipkt->dcid.buf, ipkt->dcid.len, 1 );
  return slow_hs_tls_start( conn, hs, tls, NULL, ack_delay_ns );
}

/* slow_peer_addr_validated returns 1 once peer address validation
   completes per RFC 9002 Section 6.2.2.1. */

static inline int
slow_peer_addr_validated( fd_slow_conn_t const * conn,
                          fd_slow_hs_t const *   hs ) {
  return conn->is_server || conn->hs_confirmed ||
         hs->largest_acked_pn[ FD_SLOW_ENC_HANDSHAKE ] != FD_SLOW_PN_NONE;
}

/* slow_hs_server_amp_blocked returns 1 if unvalidated server TX is
   blocked by RFC 9002 Section 6.2.1 anti-amplification. */

static inline int
slow_hs_server_amp_blocked( fd_slow_conn_t const * conn,
                            fd_slow_hs_t const *   hs ) {
  return conn->is_server && fd_slow_hs_tx_budget( hs ) < FD_SLOW_HS_AMP_MIN_PKT_SZ;
}

/* slow_hs_detect_loss_level pops lost packets from one Initial/Handshake
   encryption level, marks lost CRYPTO ranges, and updates CC state. */

static ulong
slow_hs_detect_loss_level( fd_slow_conn_t *          conn,
                           fd_slow_hs_t *            hs,
                           uint                      enc_level,
                           fd_slow_inflight_page_t * inflight_pool,
                           long                      now,
                           long                      loss_delay ) {
  fd_slow_inflight_loss_res_t lres;
  fd_slow_inflight_loss_res_init( &lres );
  fd_slow_inflight_t lost_ele;
  while( fd_slow_inflight_loss_pop(
      &hs->inflight[ enc_level ], inflight_pool, &hs->inflight_page_cnt[ enc_level ],
      hs->largest_acked_pn[ enc_level ], now, loss_delay, &lres, &lost_ele ) ) {
    if( lost_ele.type == FD_SLOW_INFLIGHT_TYPE_CRYPTO ) {
      fd_slow_tls_tx_mark_lost( &hs->tls, enc_level, lost_ele.crypto.off, lost_ele.crypto.sz );
    }
  }
  fd_slow_conn_loss_finish( conn, &lres, now );
  return lres.lost_cnt;
}

static int
slow_hs_handle_ack( fd_slow_conn_t *            conn,
                    fd_slow_hs_t *              hs,
                    uint                        enc_level,
                    fd_slow_frame_ack_t const * ack,
                    fd_slow_inflight_page_t *   inflight_pool,
                    long                        now ) {
  /* RFC 9000 Section 13.1: reject ACKs for unsent packet numbers. */
  if( FD_UNLIKELY( ack->largest_acked >= hs->tx_pn[ enc_level ] ) ) {
    return -1;
  }

  fd_slow_inflight_ack_res_t res;
  fd_slow_inflight_ack_res_init( &res );

  fd_slow_inflight_ack_iter_t iter;
  fd_slow_inflight_ack_iter_init( &iter, &hs->inflight[ enc_level ], inflight_pool, ack );
  fd_slow_inflight_t acked_ele;
  while( fd_slow_inflight_ack_iter_pop( &iter, &hs->inflight[ enc_level ], inflight_pool,
                                        &hs->inflight_page_cnt[ enc_level ], &res, &acked_ele ) ) {
    if( acked_ele.type == FD_SLOW_INFLIGHT_TYPE_CRYPTO ) {
      fd_slow_tls_tx_mark_acked( &hs->tls, enc_level, acked_ele.crypto.off, acked_ele.crypto.sz );
    }
  }

  if( hs->largest_acked_pn[ enc_level ] == FD_SLOW_PN_NONE ||
      ack->largest_acked > hs->largest_acked_pn[ enc_level ] ) {
    hs->largest_acked_pn[ enc_level ] = ack->largest_acked;
  }

  if( res.acked_cnt ) {
    if( res.ack_eliciting_cnt && res.largest_acked_pn == ack->largest_acked ) {
      long latest_rtt = now - res.largest_acked_sent_ts;
      fd_slow_rtt_update( &conn->rtt, latest_rtt, 0L,
                          conn->peer_max_ack_delay_ns, (int)conn->hs_confirmed, now );
    }

    uint saved_pto_cnt = conn->cc.pto_cnt;
    fd_slow_cc_on_acked( &conn->cc, res.acked_bytes, res.largest_acked_sent_ts );
    conn->pto_probe_budget = 0U;
    /* RFC 9002 Section 6.2.1: preserve client PTO backoff until address validated */
    if( enc_level == FD_SLOW_ENC_INITIAL && !slow_peer_addr_validated( conn, hs ) ) {
      conn->cc.pto_cnt = saved_pto_cnt;
    }
  }

  (void)slow_hs_detect_loss_level(
      conn, hs, enc_level, inflight_pool, now, fd_slow_loss_delay( &conn->rtt ) );

  return 0;
}

int
fd_slow_hs_rx_frames( fd_slow_conn_t *          conn,
                      fd_slow_hs_t *            hs,
                      uint                      enc_level,
                      fd_slow_rx_pkt_t const *  pkt,
                      fd_slow_inflight_page_t * inflight_pool,
                      long                      now,
                      fd_slow_rx_err_t *        err ) {
  fd_slow_frame_iter_t it;
  fd_slow_frame_iter_init( &it, pkt->payload, pkt->payload_sz, enc_level, (uint)FD_SLOW_FRAME_CNT_MAX );

  int             ack_eliciting = 0;
  int             skip_ack      = 0;
  uint            err_code      = FD_SLOW_ERR_PROTOCOL_VIOLATION;
  fd_slow_frame_t f;
  int             rc;

  while( (rc = fd_slow_frame_iter_next( &it, &f )) > 0 ) {
    ack_eliciting |= fd_slow_frame_is_ack_eliciting( f.type );

    switch( f.type ) {
    case FD_SLOW_FRAME_PADDING:
    case FD_SLOW_FRAME_PING:
      break;

    case FD_SLOW_FRAME_ACK:
      if( FD_UNLIKELY( slow_hs_handle_ack( conn, hs, enc_level, &f.ack, inflight_pool, now ) < 0 ) ) goto fail;
      break;

    case FD_SLOW_FRAME_CRYPTO: {
      int tls_rc = fd_slow_tls_hs_rx( &hs->tls, enc_level, f.crypto.off, f.crypto.data, f.crypto.sz );
      if( FD_UNLIKELY( tls_rc == FD_SLOW_TLS_RX_SKIP_ACK ) ) {
        skip_ack = 1;
        break;
      }
      if( FD_UNLIKELY( tls_rc < 0 || slow_hs_sync_tls( conn, hs, now ) < 0 ) ) {
        hs->keylog_ready = 0U;
        err_code         = hs->tls.err_code;
        goto fail;
      }
      break;
    }

    case FD_SLOW_FRAME_CONN_CLOSE_QUIC:
    case FD_SLOW_FRAME_CONN_CLOSE_APP:
      slow_conn_close( conn, FD_SLOW_CONN_STATE_DRAINING, f.conn_close.err_code, now );
      return FD_SLOW_RX_CLOSED;

    default:
      goto fail;
    }
  }

  if( FD_UNLIKELY( rc < 0 ) ) {
    f.type   = 0U;
    err_code = it.err;
    goto fail;
  }

  if( FD_LIKELY( !skip_ack ) ) {
    fd_slow_ack_recv( &hs->ack_rx[ enc_level ], pkt->pn, now, ack_eliciting, 0L );
  }
  conn->last_rx_ts = now;
  fd_slow_conn_refresh_idle( conn, now );
  return FD_SLOW_RX_OK;

fail:
  *err = (fd_slow_rx_err_t){ .code = err_code, .frame_type = f.type };
  return FD_SLOW_RX_ERR_PROTOCOL;
}

/* slow_conn_aead_failed counts a packet that failed authentication.
   Returns FD_SLOW_RX_DROP_DECRYPT, or a fatal error once conn reaches
   the RFC 9001 Section 6.6 integrity limit. */

static int
slow_conn_aead_failed( fd_slow_conn_t *   conn,
                       fd_slow_rx_err_t * err ) {
  conn->rx_aead_fail_cnt++;
  if( FD_LIKELY( conn->rx_aead_fail_cnt < FD_SLOW_AEAD_INTG_LIMIT ) ) return FD_SLOW_RX_DROP_DECRYPT;
  *err = (fd_slow_rx_err_t){ .code = FD_SLOW_ERR_AEAD_LIMIT_REACHED };
  return FD_SLOW_RX_ERR_AEAD_LIMIT;
}

/* slow_hs_pkt_decrypt removes packet protection from an Initial or
   Handshake packet in place and describes the plaintext in out.  Returns
   FD_SLOW_RX_OK, or another FD_SLOW_RX code if the packet is unusable.
   FD_SLOW_RX_ERR_PROTOCOL implies that the packet was authentic. */

static int
slow_hs_pkt_decrypt( fd_slow_conn_t *   conn,
                     fd_slow_hs_t *     hs,
                     uint               enc_level,
                     uchar *            work,
                     ulong              pkt_sz,
                     ulong              pktnum_off,
                     fd_slow_rx_pkt_t * out,
                     fd_slow_rx_err_t * err ) {
  fd_slow_key_t const * key = &hs->rx_key[ enc_level ];
  fd_slow_ack_t const * ack = &hs->ack_rx[ enc_level ];

  ulong hdr_sz = fd_slow_pkt_decrypt_hdr( work, pkt_sz, pktnum_off, key->hp );
  if( FD_UNLIKELY( !hdr_sz ) ) return FD_SLOW_RX_DROP_DECRYPT;

  uint  pn_len   = (uint)( hdr_sz - pktnum_off );
  ulong trunc_pn = fd_slow_pn_read( work + pktnum_off, pn_len );
  ulong pn       = fd_slow_pn_decode( ack->largest_rx_pn, trunc_pn, pn_len );
  if( FD_UNLIKELY( pn == FD_SLOW_PN_NONE         ) ) return FD_SLOW_RX_DROP_DECRYPT;
  if( FD_UNLIKELY( fd_slow_ack_is_dup( ack, pn ) ) ) return FD_SLOW_RX_DROP_DUP;

  ulong dec_sz = fd_slow_pkt_decrypt( work, pkt_sz, pktnum_off, pn, key->pkt, key->iv );
  if( FD_UNLIKELY( !dec_sz ) ) return slow_conn_aead_failed( conn, err );

  if( FD_UNLIKELY( !fd_slow_h0_reserved_bits_ok( work[ 0 ] ) ) ) {
    *err = (fd_slow_rx_err_t){ .code = FD_SLOW_ERR_PROTOCOL_VIOLATION };
    return FD_SLOW_RX_ERR_PROTOCOL;
  }

  *out = (fd_slow_rx_pkt_t){ .pn = pn, .payload = work + hdr_sz, .payload_sz = dec_sz - hdr_sz };
  return FD_SLOW_RX_OK;
}

int
fd_slow_hs_rx_initial( fd_slow_conn_t *           conn,
                       fd_slow_hs_t *             hs,
                       fd_slow_long_pkt_t const * ipkt,
                       uchar *                    work,
                       ulong *                    dgram_credit,
                       fd_slow_inflight_page_t *  inflight_pool,
                       long                       now,
                       fd_slow_rx_err_t *         err ) {
  if( FD_UNLIKELY( !(hs->has_keys & (1U<<FD_SLOW_ENC_INITIAL)) ||
                   conn->state >= ( conn->is_server ? FD_SLOW_CONN_STATE_ACTIVE : FD_SLOW_CONN_STATE_CLOSING ) ) ) {
    return FD_SLOW_RX_DROP_STATE;
  }
  /* RFC 9000 Section 14.1: server discards undersized Initial datagrams. */
  if( FD_UNLIKELY( conn->is_server && *dgram_credit && *dgram_credit < FD_SLOW_MTU_MIN ) ) {
    return FD_SLOW_RX_DROP_HDR;
  }
  /* RFC 9000 Section 17.2.2: only clients send Initial tokens. */
  if( FD_UNLIKELY( !conn->is_server && ipkt->token_len ) ) return FD_SLOW_RX_DROP_HDR;
  /* RFC 9000 Section 7.2: discard Initial packets whose peer SCID changed. */
  if( FD_UNLIKELY( hs->has_peer_scid && !slow_cid_eq( &conn->peer_cid, ipkt->scid.buf, ipkt->scid.len ) ) ) {
    return FD_SLOW_RX_DROP_HDR;
  }

  fd_slow_rx_pkt_t pkt;
  int rc = slow_hs_pkt_decrypt( conn, hs, FD_SLOW_ENC_INITIAL, work, ipkt->total_sz, ipkt->pktnum_off, &pkt, err );

  /* Only authentic packets raise the anti-amplification limit */
  if( rc == FD_SLOW_RX_OK || rc == FD_SLOW_RX_ERR_PROTOCOL ) {
    hs->rx_bytes_unval += *dgram_credit;
    *dgram_credit       = 0UL;
  }
  if( FD_UNLIKELY( rc != FD_SLOW_RX_OK ) ) return rc;

  /* Latch the server SCID on the first authenticated Server Initial. */
  if( !hs->has_peer_scid ) {
    conn->peer_cid    = ipkt->scid;
    hs->has_peer_scid = 1U;
  }

  return fd_slow_hs_rx_frames( conn, hs, FD_SLOW_ENC_INITIAL, &pkt, inflight_pool, now, err );
}

int
fd_slow_hs_rx_handshake( fd_slow_conn_t *           conn,
                         fd_slow_hs_t *             hs,
                         fd_slow_long_pkt_t const * hpkt,
                         uchar *                    work,
                         fd_slow_inflight_page_t *  inflight_pool,
                         long                       now,
                         fd_slow_rx_err_t *         err ) {
  if( FD_UNLIKELY( !(hs->has_keys & (1U<<FD_SLOW_ENC_HANDSHAKE)) ||
                   conn->state >= FD_SLOW_CONN_STATE_CLOSING ) ) {
    return FD_SLOW_RX_DROP_STATE;
  }
  /* RFC 9000 Section 7.2: discard Handshake packets whose peer SCID changed. */
  if( FD_UNLIKELY( hs->has_peer_scid && !slow_cid_eq( &conn->peer_cid, hpkt->scid.buf, hpkt->scid.len ) ) ) {
    return FD_SLOW_RX_DROP_HDR;
  }

  fd_slow_rx_pkt_t pkt;
  int rc = slow_hs_pkt_decrypt( conn, hs, FD_SLOW_ENC_HANDSHAKE, work, hpkt->total_sz, hpkt->pktnum_off, &pkt, err );
  if( FD_UNLIKELY( rc != FD_SLOW_RX_OK ) ) return rc;

  /* An authenticated Handshake packet validates the client address and discards Initial keys. */
  if( conn->is_server ) {
    hs->addr_validated = 1U;
    fd_slow_hs_discard_keys( hs, FD_SLOW_ENC_INITIAL, inflight_pool, &conn->cc );
  }

  return fd_slow_hs_rx_frames( conn, hs, FD_SLOW_ENC_HANDSHAKE, &pkt, inflight_pool, now, err );
}

int
fd_slow_hs_rx_client_retry( fd_slow_conn_t *          conn,
                            fd_slow_hs_t *            hs,
                            uchar const *             pkt_buf,
                            ulong                     pkt_sz,
                            fd_slow_inflight_page_t * inflight_pool ) {
  if( FD_UNLIKELY( conn->is_server || conn->state != FD_SLOW_CONN_STATE_HANDSHAKING ) ) return -1;

  /* RFC 9000 Section 17.2.5.2: ignore duplicate or late Retry packets. */
  if( FD_UNLIKELY( hs->has_rscid || (hs->has_keys & (1U<<FD_SLOW_ENC_HANDSHAKE)) ||
                   hs->ack_rx[ 0 ].largest_rx_pn != FD_SLOW_PN_NONE ) ) {
    return 1;
  }

  fd_slow_long_pkt_t rpkt;
  int vrc = fd_slow_retry_pkt_client_verify( &rpkt, pkt_buf, pkt_sz, hs->odcid.buf, hs->odcid.len );
  if( FD_UNLIKELY( vrc != FD_SLOW_RETRY_OK || rpkt.token_len > FD_SLOW_RETRY_TOKEN_CAP ) ) {
    return -1;
  }

  hs->has_rscid  = 1U;
  hs->rscid      = rpkt.scid;
  conn->peer_cid = rpkt.scid;

  hs->retry_token_len = rpkt.token_len & 0x3ffU;
  fd_memcpy( hs->retry_token, pkt_buf + rpkt.token_off, rpkt.token_len );

  /* Forget the Initial packets sent so far and restart with keys derived from the RSCID. */
  fd_slow_hs_discard_keys( hs, FD_SLOW_ENC_INITIAL, inflight_pool, &conn->cc );
  fd_slow_hs_derive_init_keys( hs, rpkt.scid.buf, rpkt.scid.len, 0 );
  fd_slow_tls_tx_reset_for_retry( &hs->tls );

  return 0;
}

/* Connection lifecycle and 1-RTT key rotation ************************/

void
fd_slow_conn_init( fd_slow_conn_t *           conn,
                   ulong                      our_cid,
                   uint                       peer_ip4,
                   ushort                     peer_port,
                   uint                       self_ip4,
                   ushort                     self_port,
                   fd_slow_conn_cfg_t const * cfg,
                   long                       now ) {
  uint idx = conn->conn_idx;
  uint gen = conn->conn_gen;
  fd_memset( conn, 0, sizeof(fd_slow_conn_t) );

  conn->conn_idx = idx;
  conn->conn_gen = gen;
  conn->hs_idx   = FD_SLOW_IDX_NULL;

  conn->our_cid   = our_cid;
  conn->peer_ip4  = peer_ip4;
  conn->peer_port = peer_port;
  conn->self_ip4  = self_ip4;
  conn->self_port = self_port;

  conn->state           = FD_SLOW_CONN_STATE_HANDSHAKING;
  conn->is_server       = cfg->is_server ? 1U : 0U;
  conn->cid_active_mask = 1U;

  conn->largest_acked_pn = FD_SLOW_PN_NONE;
  conn->ctrl_pn          = FD_SLOW_PN_NONE;
  conn->ctrl_sent_ts     = -1L;
  conn->last_ae_tx_ts    = -1L;
  fd_slow_ack_init( &conn->ack_rx );
  fd_slow_rtt_init( &conn->rtt );
  fd_slow_cc_init( &conn->cc );
  fd_slow_inflight_list_new( &conn->inflight );

  conn->peer_ack_delay_exp    = (uint)FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT;
  conn->peer_max_ack_delay_ns = (long)FD_SLOW_TP_DEFAULT_MAX_ACK_DELAY * 1000000L;
  conn->peer_max_udp_payload  = FD_SLOW_MTU_MIN;

  conn->rx_max_data                 = cfg->rx_max_data;
  conn->rx_init_max_stream_data_uni = cfg->rx_max_stream_data_uni;
  conn->rx_max_streams_uni          = cfg->rx_max_streams_uni;
  conn->rx_max_dgram_sz             = cfg->rx_max_dgram_sz;
  conn->tx_next_uni_stream_id       = cfg->is_server ? 3UL : 2UL;

  conn->idle_timeout_ns       = fd_long_max( cfg->idle_timeout_ns, 0L );
  conn->last_rx_ts            = now;
  conn->expire_deadline       = fd_long_sat_add( now, cfg->hs_ttl_ns );
  conn->keepalive_interval_ns = LONG_MAX;
  conn->keepalive_deadline    = LONG_MAX;
  conn->rx_prev_discard_ts    = LONG_MAX;
}

void
fd_slow_conn_fini( fd_slow_conn_t *          conn,
                   fd_slow_inflight_page_t * inflight_pool ) {
  uint idx = conn->conn_idx;
  uint gen = conn->conn_gen + 1U;
  (void)fd_slow_inflight_remove_all( &conn->inflight, inflight_pool, &conn->inflight_page_cnt );
  fd_memzero_explicit( conn, sizeof(fd_slow_conn_t) );
  conn->conn_idx           = idx;
  conn->conn_gen           = gen;
  conn->hs_idx             = FD_SLOW_IDX_NULL;
  conn->state              = FD_SLOW_CONN_STATE_INVALID;
  conn->expire_deadline    = LONG_MAX;
  conn->keepalive_deadline = LONG_MAX;
  conn->rx_prev_discard_ts = LONG_MAX;
}

void
fd_slow_conn_set_app_keys( fd_slow_conn_t * conn,
                           uchar const      rx_secret[ FD_SLOW_SECRET_SZ ],
                           uchar const      tx_secret[ FD_SLOW_SECRET_SZ ] ) {
  fd_memcpy( conn->tx_secret, tx_secret, FD_SLOW_SECRET_SZ );
  fd_slow_key_init( &conn->rx_key, rx_secret );
  fd_slow_key_init( &conn->tx_key, tx_secret );

  /* Pre-derive next RX key for trial decryption on peer key update */
  fd_slow_secret_update( conn->rx_secret_next, rx_secret );
  fd_slow_key_derive( conn->rx_next_pkt, conn->rx_next_iv, NULL, conn->rx_secret_next );

  conn->has_app_keys       = 1U;
  conn->key_phase_ack_sent = 1U; /* permits the first key update */
}

/* slow_conn_arm_rx_prev_discard keeps the previous RX key for three PTOs
   (RFC 9001 Section 6.5). */

static inline void
slow_conn_arm_rx_prev_discard( fd_slow_conn_t * conn,
                               long             now ) {
  long pto = fd_slow_pto_ns( &conn->rtt, conn->peer_max_ack_delay_ns, 0U );
  conn->rx_prev_discard_ts = fd_long_sat_add( now, fd_long_sat_mul( 3L, pto ) );
}

/* slow_conn_rotate_keys retains the current RX key as previous and
   advances the 1-RTT RX and TX keys to the next key phase. */

static void
slow_conn_rotate_keys( fd_slow_conn_t * conn,
                       ulong            first_rx_pn ) {
  fd_memcpy( conn->rx_prev_pkt, conn->rx_key.pkt, FD_SLOW_KEY_SZ );
  fd_memcpy( conn->rx_prev_iv,  conn->rx_key.iv,  FD_SLOW_IV_SZ  );
  conn->has_rx_prev = 1U;

  /* Header protection keys stay (RFC 9001 Section 6.1) */
  fd_memcpy( conn->rx_key.pkt, conn->rx_next_pkt, FD_SLOW_KEY_SZ );
  fd_memcpy( conn->rx_key.iv,  conn->rx_next_iv,  FD_SLOW_IV_SZ  );

  uchar next[ FD_SLOW_SECRET_SZ ];
  fd_slow_secret_update( next, conn->rx_secret_next );
  fd_memcpy( conn->rx_secret_next, next, FD_SLOW_SECRET_SZ );
  fd_slow_key_derive( conn->rx_next_pkt, conn->rx_next_iv, NULL, conn->rx_secret_next );

  fd_slow_secret_update( next, conn->tx_secret );
  fd_memcpy( conn->tx_secret, next, FD_SLOW_SECRET_SZ );
  fd_slow_key_update( &conn->tx_key, conn->tx_secret );
  fd_memzero_explicit( next, sizeof(next) );

  conn->key_phase             = (conn->key_phase ^ 1U) & 1U;
  conn->key_update_in_flight  = 1U;
  conn->key_phase_ack_sent    = 0U;
  conn->key_phase_first_tx_pn = conn->tx_pktnum;
  conn->key_phase_first_rx_pn = first_rx_pn;
}

int
fd_slow_conn_initiate_key_update( fd_slow_conn_t * conn ) {
  /* RFC 9001 Section 6.1: disallow key updates until handshake confirmation. */
  if( FD_UNLIKELY( !conn->has_app_keys || !conn->hs_confirmed || conn->key_update_in_flight ) ) return -1;

  slow_conn_rotate_keys( conn, FD_SLOW_PN_NONE );
  /* RFC 9001 Section 6.5: defer previous-key discard until the new phase receives a packet. */
  conn->rx_prev_discard_ts = LONG_MAX;
  return 0;
}

void
fd_slow_conn_discard_prev_rx_key( fd_slow_conn_t * conn ) {
  fd_memzero_explicit( conn->rx_prev_pkt, sizeof(conn->rx_prev_pkt) );
  fd_memzero_explicit( conn->rx_prev_iv,  sizeof(conn->rx_prev_iv)  );
  conn->has_rx_prev        = 0U;
  conn->rx_prev_discard_ts = LONG_MAX;
}

/* 1-RTT RX and Control Frame Helpers *********************************/

/* slow_conn_rx_open decrypts a 1-RTT packet with the key of the phase it
   was sent in, and commits a peer key update.  Returns FD_SLOW_RX_OK or
   FD_SLOW_RX_OK_KEY_UPDATE and sets out_sz to the decrypted packet size,
   or returns another FD_SLOW_RX code and sets err if it is fatal. */

static int
slow_conn_rx_open( fd_slow_conn_t *   conn,
                   uchar *            buf,
                   ulong              sz,
                   ulong              pktnum_off,
                   ulong              pn,
                   long               now,
                   ulong *            out_sz,
                   fd_slow_rx_err_t * err ) {
  int   is_cur  = (uint)fd_slow_h0_key_phase( buf[ 0 ] ) == conn->key_phase;
  int   is_next = 0;
  ulong dec_sz;
  if( FD_LIKELY( is_cur ) ) {
    dec_sz = fd_slow_pkt_decrypt( buf, sz, pktnum_off, pn, conn->rx_key.pkt, conn->rx_key.iv );
  } else if( conn->has_rx_prev && pn < conn->key_phase_first_rx_pn ) {
    /* Reordered packet of the previous phase */
    dec_sz = fd_slow_pkt_decrypt( buf, sz, pktnum_off, pn, conn->rx_prev_pkt, conn->rx_prev_iv );
  } else {
    dec_sz  = fd_slow_pkt_decrypt( buf, sz, pktnum_off, pn, conn->rx_next_pkt, conn->rx_next_iv );
    is_next = 1;
  }

  if( FD_UNLIKELY( !dec_sz ) ) return slow_conn_aead_failed( conn, err );
  *out_sz = dec_sz;

  /* Check reserved bits after AEAD before committing any key update. */
  if( FD_UNLIKELY( !fd_slow_h0_reserved_bits_ok( buf[ 0 ] ) ) ) {
    *err = (fd_slow_rx_err_t){ .code = FD_SLOW_ERR_PROTOCOL_VIOLATION };
    return FD_SLOW_RX_ERR_PROTOCOL;
  }

  if( FD_UNLIKELY( is_next ) ) {
    /* RFC 9001 Section 6.2: reject back-to-back peer key updates before ACKing. */
    if( FD_UNLIKELY( !conn->key_phase_ack_sent ) ) {
      *err = (fd_slow_rx_err_t){ .code = FD_SLOW_ERR_KEY_UPDATE_ERROR };
      return FD_SLOW_RX_ERR_KEY_UPDATE;
    }
    /* TX key rotates immediately so our ACK of this packet uses the new phase */
    slow_conn_rotate_keys( conn, pn );
    slow_conn_arm_rx_prev_discard( conn, now );
    return FD_SLOW_RX_OK_KEY_UPDATE;
  }
  if( FD_UNLIKELY( is_cur && conn->key_phase_first_rx_pn == FD_SLOW_PN_NONE ) ) {
    /* First packet of a key phase that we initiated */
    conn->key_phase_first_rx_pn = pn;
    slow_conn_arm_rx_prev_discard( conn, now );
  }
  return FD_SLOW_RX_OK;
}

int
fd_slow_conn_rx_1rtt( fd_slow_conn_t *   conn,
                      uchar *            buf,
                      ulong              sz,
                      long               now,
                      fd_slow_rx_pkt_t * out,
                      fd_slow_rx_err_t * err ) {
  /* RFC 9001 Section 5.7: server cannot process 1-RTT before TLS completes. */
  int ready = conn->state == FD_SLOW_CONN_STATE_ACTIVE ||
              ( conn->state == FD_SLOW_CONN_STATE_HANDSHAKING && !conn->is_server );
  if( FD_UNLIKELY( !ready || !conn->has_app_keys ) ) return FD_SLOW_RX_DROP_STATE;

  ulong pktnum_off = 0UL;
  if( FD_UNLIKELY( !fd_slow_parse_1rtt( buf, sz, FD_SLOW_CID_SZ, &pktnum_off ) ) ) return FD_SLOW_RX_DROP_HDR;

  ulong hdr_sz = fd_slow_pkt_decrypt_hdr( buf, sz, pktnum_off, conn->rx_key.hp );
  if( FD_UNLIKELY( !hdr_sz ) ) return FD_SLOW_RX_DROP_DECRYPT;

  uint  pn_len   = fd_slow_h0_pktnum_len( buf[ 0 ] );
  ulong trunc_pn = fd_slow_pn_read( buf + pktnum_off, pn_len );
  ulong pn       = fd_slow_pn_decode( conn->ack_rx.largest_rx_pn, trunc_pn, pn_len );
  if( FD_UNLIKELY( pn == FD_SLOW_PN_NONE ) ) return FD_SLOW_RX_DROP_DECRYPT;

  /* Reject duplicate packet numbers before AEAD decryption. */
  if( FD_UNLIKELY( fd_slow_ack_is_dup( &conn->ack_rx, pn ) ) ) return FD_SLOW_RX_DROP_DUP;

  ulong dec_sz = 0UL;
  int   rc     = slow_conn_rx_open( conn, buf, sz, pktnum_off, pn, now, &dec_sz, err );
  if( FD_UNLIKELY( rc < 0 ) ) return rc;
  *out = (fd_slow_rx_pkt_t){ .pn = pn, .payload = buf + hdr_sz, .payload_sz = dec_sz - hdr_sz };
  return rc;
}

/* slow_conn_cid_shift slides peer_cid_base up to the lowest active or
   pending-retirement CID without passing the retire_prior_to watermark. */

static inline void
slow_conn_cid_shift( fd_slow_conn_t * conn ) {
  uint used = (uint)(conn->cid_active_mask | conn->cid_retire_mask);
  if( !used ) return;
  uint sh = fd_uint_min( (uint)fd_uint_find_lsb( used ), conn->peer_cid_rpt_off );
  if( !sh ) return;
  conn->peer_cid_base   += (ulong)sh;
  conn->cid_active_mask  = (uchar)(conn->cid_active_mask >> sh);
  conn->cid_retire_mask  = (uchar)(conn->cid_retire_mask >> sh);
  conn->cid_ctrl_mask    = (uchar)(conn->cid_ctrl_mask   >> sh);
  conn->peer_cid_cur_off = (conn->cid_active_mask && conn->peer_cid_cur_off >= sh)
                         ? ((uint)(conn->peer_cid_cur_off - sh) & 7U) : 0U;
  conn->peer_cid_rpt_off = (uint)(conn->peer_cid_rpt_off - sh) & 7U;
}

/* slow_conn_rx_new_cid validates NEW_CONNECTION_ID against the active
   CID limit and updates the sliding peer CID bitmap. */

static uint
slow_conn_rx_new_cid( fd_slow_conn_t *        conn,
                      fd_slow_frame_t const * f ) {
  ulong seq = f->new_cid.seq;
  ulong rpt = f->new_cid.retire_prior_to;
  if( FD_UNLIKELY( !conn->peer_cid.len ||
                   f->new_cid.cid.len == 0U ||
                   f->new_cid.cid.len > FD_SLOW_CID_SZ_MAX ||
                   seq > FD_SLOW_VARINT_MAX ||
                   rpt > seq ) ) {
    return FD_SLOW_ERR_PROTOCOL_VIOLATION;
  }

  ulong base = conn->peer_cid_base;
  if( seq < base ) return FD_SLOW_ERR_NO_ERROR;
  if( FD_UNLIKELY( seq - base >= 8UL ) ) return FD_SLOW_ERR_CONNECTION_ID_LIMIT_ERROR;

  /* Retire everything below the retire_prior_to watermark */
  uint off     = (uint)( seq - base );
  uint bit     = 1U << off;
  uint rpt_off = (uint)( fd_ulong_max( base + conn->peer_cid_rpt_off, rpt ) - base );
  uint below   = (1U << rpt_off) - 1U;
  uint active  = conn->cid_active_mask & ~below;
  uint retire  = conn->cid_retire_mask | ( conn->cid_active_mask & below );
  int  adopt   = !( active & (1U << conn->peer_cid_cur_off) ); /* the installed CID was retired */

  if( !( (active | retire) & bit ) ) {
    if( off < rpt_off ) {
      retire |= bit; /* out-of-order CID that is retired already */
    } else {
      /* Enforce the advertised active connection ID limit of two. */
      if( FD_UNLIKELY( fd_uint_popcnt( active ) >= 2 ) ) return FD_SLOW_ERR_CONNECTION_ID_LIMIT_ERROR;
      active |= bit;
    }
  }

  if( adopt && (active & bit) ) {
    conn->peer_cid         = f->new_cid.cid;
    conn->peer_cid_cur_off = off & 7U;
  }
  conn->cid_active_mask  = (uchar)active;
  conn->cid_retire_mask  = (uchar)retire;
  conn->peer_cid_rpt_off = rpt_off & 7U;
  slow_conn_cid_shift( conn );

  if( conn->cid_retire_mask & ~conn->cid_ctrl_mask ) conn->send_retire_cid = 1U;
  return FD_SLOW_ERR_NO_ERROR;
}

uint
fd_slow_conn_rx_ctrl_frame( fd_slow_conn_t *        conn,
                            fd_slow_frame_t const * f,
                            long                    now,
                            int *                   out_skip_ack ) {
  *out_skip_ack = 0;

  switch( f->type ) {
  case FD_SLOW_FRAME_PADDING:
  case FD_SLOW_FRAME_PING:
  case FD_SLOW_FRAME_DATA_BLOCKED:
  case FD_SLOW_FRAME_STREAM_DATA_BLOCKED:
  case FD_SLOW_FRAME_STREAMS_BLOCKED_BIDI:
  case FD_SLOW_FRAME_STREAMS_BLOCKED_UNI:
  case FD_SLOW_FRAME_PATH_RESPONSE:
  case FD_SLOW_FRAME_MAX_STREAMS_BIDI:
  case FD_SLOW_FRAME_MAX_STREAM_DATA:
    return FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_CRYPTO:
    return fd_slow_tls_rx_1rtt_crypto(
        &conn->post_hs, (int)conn->is_server,
        f->crypto.off, f->crypto.data, f->crypto.sz, out_skip_ack );

  case FD_SLOW_FRAME_NEW_TOKEN:
    return conn->is_server ? FD_SLOW_ERR_PROTOCOL_VIOLATION : FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_MAX_DATA:
    conn->tx_max_data = fd_ulong_max( conn->tx_max_data, f->max_data.max_data );
    return FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_MAX_STREAMS_UNI:
    conn->tx_max_streams_uni = fd_ulong_max( conn->tx_max_streams_uni, f->max_streams.max_streams );
    return FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_RESET_STREAM:
    return fd_slow_conn_rx_stream_check( conn, f->reset_stream.stream_id, f->reset_stream.final_size, 0UL );

  case FD_SLOW_FRAME_STOP_SENDING:
    /* A peer cannot stop its own unidirectional stream */
    return ( f->stop_sending.stream_id & 3UL ) == ( conn->is_server ? 2UL : 3UL )
           ? FD_SLOW_ERR_STREAM_STATE_ERROR : FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_NEW_CID:
    return slow_conn_rx_new_cid( conn, f );

  case FD_SLOW_FRAME_RETIRE_CID:
    /* The CID with sequence number 0 is the only one we issue */
    return f->retire_cid.seq ? FD_SLOW_ERR_PROTOCOL_VIOLATION : FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_PATH_CHALLENGE:
    fd_memcpy( conn->path_response_data, f->path.data, 8UL );
    conn->send_path_response = 1U;
    return FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_HANDSHAKE_DONE:
    if( conn->is_server ) return FD_SLOW_ERR_PROTOCOL_VIOLATION;
    conn->hs_confirmed = 1U;
    return FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_CONN_CLOSE_QUIC:
  case FD_SLOW_FRAME_CONN_CLOSE_APP:
    slow_conn_close( conn, FD_SLOW_CONN_STATE_DRAINING, f->conn_close.err_code, now );
    return FD_SLOW_ERR_NO_ERROR;

  default:
    return FD_SLOW_ERR_FRAME_ENCODING_ERROR;
  }
}

/* 1-RTT ACK, Loss, and PTO Helpers ***********************************/

static inline int
slow_ack_contains_pn( fd_slow_frame_ack_t const * ack,
                      ulong                       pn ) {
  fd_slow_ack_range_iter_t it;
  fd_slow_ack_range_iter_init( &it, ack, FD_SLOW_FRAME_ACK_RANGE_MAX );
  ulong lo = 0UL;
  ulong hi = 0UL;
  while( fd_slow_ack_range_iter_next( &it, &lo, &hi ) ) {
    if( pn >= lo ) return pn <= hi; /* ranges descend */
  }
  return 0;
}

/* slow_conn_ack_ctrl adds the control packet to res if ack covers it. */

static inline void
slow_conn_ack_ctrl( fd_slow_conn_t *             conn,
                    fd_slow_frame_ack_t const *  ack,
                    fd_slow_inflight_ack_res_t * res ) {
  ulong pn = conn->ctrl_pn;
  if( FD_LIKELY( pn == FD_SLOW_PN_NONE ) ) return;
  if( !slow_ack_contains_pn( ack, pn ) ) return;

  if( conn->ctrl_has_hs_done ) {
    conn->hs_done_acked  = 1U;
    conn->hs_done_queued = 0U;
  }
  if( conn->cid_ctrl_mask ) {
    conn->cid_retire_mask = (uchar)(conn->cid_retire_mask & (uchar)~conn->cid_ctrl_mask);
    conn->cid_ctrl_mask   = 0U;
    slow_conn_cid_shift( conn );
  }
  conn->send_retire_cid   = (conn->cid_retire_mask != 0U) ? 1U : 0U;
  conn->ctrl_pn           = FD_SLOW_PN_NONE;
  conn->ctrl_has_hs_done  = 0U;
  conn->ctrl_retx_pending = 0U;

  res->acked_cnt++;
  res->ack_eliciting_cnt++;
  res->acked_bytes += conn->ctrl_bytes;
  conn->ctrl_bytes  = 0UL;
  if( res->largest_acked_pn == ULONG_MAX || pn > res->largest_acked_pn ) {
    res->largest_acked_pn      = pn;
    res->largest_acked_sent_ts = conn->ctrl_sent_ts;
  }
}

void
fd_slow_conn_ack_finish( fd_slow_conn_t *             conn,
                         fd_slow_frame_ack_t const *  ack,
                         fd_slow_inflight_ack_res_t * res,
                         long                         now ) {
  if( conn->largest_acked_pn == FD_SLOW_PN_NONE || ack->largest_acked > conn->largest_acked_pn ) {
    conn->largest_acked_pn = ack->largest_acked;
  }

  slow_conn_ack_ctrl( conn, ack, res );

  /* RFC 9001 Section 6.2: an ACK in the new phase completes the key update. */
  if( FD_UNLIKELY( conn->key_update_in_flight &&
                   ack->largest_acked >= conn->key_phase_first_tx_pn &&
                   ack->largest_acked <  conn->tx_pktnum ) ) {
    conn->key_update_in_flight = 0U;
  }

  if( res->acked_cnt == 0UL ) return;

  /* RFC 9001 Section 4.1.2: a 1-RTT ACK confirms the client handshake. */
  if( !conn->is_server ) conn->hs_confirmed = 1U;

  if( res->ack_eliciting_cnt > 0UL && res->largest_acked_pn == ack->largest_acked ) {
    ulong ack_delay_ns = fd_ulong_sat_mul( ack->ack_delay, 1000UL << conn->peer_ack_delay_exp );
    fd_slow_rtt_update( &conn->rtt, now - res->largest_acked_sent_ts,
                        (long)fd_ulong_min( ack_delay_ns, (ulong)LONG_MAX ),
                        conn->peer_max_ack_delay_ns, (int)conn->hs_confirmed, now );
  }

  fd_slow_cc_on_acked( &conn->cc, res->acked_bytes, res->largest_acked_sent_ts );
  conn->pto_probe_budget = 0U;
}

int
fd_slow_conn_on_ack( fd_slow_conn_t *            conn,
                     fd_slow_frame_ack_t const * ack,
                     fd_slow_inflight_page_t *   inflight_pool,
                     long                        now ) {
  if( FD_UNLIKELY( ack->largest_acked >= conn->tx_pktnum ) ) return -1;

  fd_slow_inflight_ack_res_t res;
  fd_slow_inflight_ack_res_init( &res );
  fd_slow_inflight_ack_iter_t iter;
  fd_slow_inflight_ack_iter_init( &iter, &conn->inflight, inflight_pool, ack );
  while( fd_slow_inflight_ack_iter_pop( &iter, &conn->inflight, inflight_pool, &conn->inflight_page_cnt, &res, NULL ) ) {}

  fd_slow_conn_ack_finish( conn, ack, &res, now );
  return 0;
}

void
fd_slow_conn_loss_finish( fd_slow_conn_t *                    conn,
                          fd_slow_inflight_loss_res_t const * lres,
                          long                                now ) {
  if( lres->lost_cnt == 0UL ) return;
  fd_slow_cc_on_lost( &conn->cc, lres->lost_bytes, lres->largest_lost_sent_ts, now );
  fd_slow_cc_on_persistent_congestion( &conn->cc, &conn->rtt, conn->peer_max_ack_delay_ns,
                                       lres->pc_earliest_ts, lres->pc_latest_ts );
}

/* slow_conn_requeue_ctrl queues unacknowledged control frames again.
   HANDSHAKE_DONE is included if hs_done is set.  Frames that were part
   of the control packet count as retransmissions. */

static void
slow_conn_requeue_ctrl( fd_slow_conn_t * conn,
                        uint             hs_done ) {
  if( hs_done && !conn->hs_done_acked ) {
    conn->hs_done_queued = 1U;
    if( conn->ctrl_has_hs_done ) conn->ctrl_retx_pending = 1U;
  }
  if( conn->cid_retire_mask ) {
    conn->send_retire_cid = 1U;
    if( conn->cid_ctrl_mask ) conn->ctrl_retx_pending = 1U;
  }
}

ulong
fd_slow_conn_detect_ctrl_loss( fd_slow_conn_t * conn,
                               long             now ) {
  if( !fd_slow_inflight_is_lost( conn->ctrl_pn, conn->ctrl_sent_ts, conn->largest_acked_pn,
                                 now, fd_slow_loss_delay( &conn->rtt ) ) ) {
    return 0UL;
  }

  slow_conn_requeue_ctrl( conn, conn->ctrl_has_hs_done );
  fd_slow_cc_on_lost( &conn->cc, conn->ctrl_bytes, conn->ctrl_sent_ts, now );
  conn->ctrl_bytes       = 0UL;
  conn->ctrl_pn          = FD_SLOW_PN_NONE;
  conn->ctrl_has_hs_done = 0U;
  conn->cid_ctrl_mask    = 0U;
  return 1UL;
}

ulong
fd_slow_conn_detect_loss( fd_slow_conn_t *          conn,
                          fd_slow_inflight_page_t * inflight_pool,
                          long                      now ) {
  long loss_delay = fd_slow_loss_delay( &conn->rtt );
  fd_slow_inflight_loss_res_t res;
  fd_slow_inflight_loss_res_init( &res );
  while( fd_slow_inflight_loss_pop( &conn->inflight, inflight_pool, &conn->inflight_page_cnt,
                                    conn->largest_acked_pn, now, loss_delay, &res, NULL ) ) {}
  fd_slow_conn_loss_finish( conn, &res, now );
  return res.lost_cnt + fd_slow_conn_detect_ctrl_loss( conn, now );
}

/* slow_conn_loss_deadline returns the earliest time-loss deadline across
   all packet number spaces, or LONG_MAX.  Discarded spaces have nothing
   in flight. */

static long
slow_conn_loss_deadline( fd_slow_conn_t const *          conn,
                         fd_slow_hs_t const *            hs,
                         fd_slow_inflight_page_t const * inflight_pool ) {
  long loss_delay = fd_slow_loss_delay( &conn->rtt );
  long deadline   = fd_long_min(
      fd_slow_inflight_next_loss_ts( &conn->inflight, inflight_pool, conn->largest_acked_pn, loss_delay ),
      fd_slow_inflight_loss_ts( conn->ctrl_pn, conn->ctrl_sent_ts, conn->largest_acked_pn, loss_delay ) );
  for( uint lvl=0U; hs && lvl<2U; lvl++ ) {
    deadline = fd_long_min( deadline, fd_slow_inflight_next_loss_ts(
        &hs->inflight[ lvl ], inflight_pool, hs->largest_acked_pn[ lvl ], loss_delay ) );
  }
  return deadline;
}

/* slow_conn_pto_deadline returns the 1-RTT PTO deadline, or LONG_MAX. */

static long
slow_conn_pto_deadline( fd_slow_conn_t const *          conn,
                        fd_slow_inflight_page_t const * inflight_pool ) {
  /* RFC 9002 Section 6.2.1: do not arm 1-RTT PTO before confirmation. */
  if( !conn->hs_confirmed ) return LONG_MAX;
  if( conn->ctrl_pn == FD_SLOW_PN_NONE && fd_slow_inflight_list_is_empty( &conn->inflight, inflight_pool ) ) return LONG_MAX;
  return fd_long_sat_add( conn->last_ae_tx_ts, fd_slow_pto_ns( &conn->rtt, conn->peer_max_ack_delay_ns, conn->cc.pto_cnt ) );
}

/* slow_hs_pto_deadline returns the PTO deadline of the Initial or
   Handshake space, or LONG_MAX. */

static long
slow_hs_pto_deadline( fd_slow_conn_t const *          conn,
                      fd_slow_hs_t const *            hs,
                      uint                            lvl,
                      fd_slow_inflight_page_t const * inflight_pool ) {
  /* RFC 9002 Section 6.2.1: suppress server PTO while amplification-blocked. */
  if( slow_hs_server_amp_blocked( conn, hs ) ) return LONG_MAX;

  long anchor = hs->last_ae_tx_ts[ lvl ];
  if( fd_slow_inflight_list_is_empty( &hs->inflight[ lvl ], inflight_pool ) ) {
    /* RFC 9002 Section 6.2.2.1: with nothing in flight, a client keeps
       probing at its latest level until its address is validated, as the
       server might be amplification-blocked. */
    uint probe_lvl = hs->has_keys & (1U<<FD_SLOW_ENC_HANDSHAKE) ? FD_SLOW_ENC_HANDSHAKE : FD_SLOW_ENC_INITIAL;
    if( lvl != probe_lvl || slow_peer_addr_validated( conn, hs ) ||
        !fd_slow_inflight_list_is_empty( &hs->inflight[ lvl^1U ], inflight_pool ) ) {
      return LONG_MAX;
    }
    if( anchor < 0L ) anchor = hs->last_ae_tx_ts[ FD_SLOW_ENC_INITIAL ];
    if( anchor < 0L ) anchor = hs->birthtime;
  }
  return fd_long_sat_add( anchor, fd_slow_pto_ns( &conn->rtt, 0L, conn->cc.pto_cnt ) );
}

/* slow_hs_queue_pto_probe marks unacked CRYPTO bytes lost or queues a
   PING probe at lvl. */

static inline void
slow_hs_queue_pto_probe( fd_slow_hs_t * hs,
                         uint           lvl ) {
  fd_slow_crypto_tx_buf_t const * tx = &hs->tls.tx[ lvl ];
  fd_slow_tls_tx_mark_lost( &hs->tls, lvl, tx->acked.end, tx->sent_off ); /* clamps to sent bytes */
  if( !fd_slow_tls_tx_has_pending( &hs->tls, lvl ) ) hs->send_ping |= 1U<<lvl;
}

ulong
fd_slow_conn_on_pto( fd_slow_conn_t *          conn,
                     fd_slow_hs_t *            hs,
                     fd_slow_inflight_page_t * inflight_pool,
                     long                      now ) {
  if( conn->state >= FD_SLOW_CONN_STATE_CLOSING ) return 0UL;

  if( now >= conn->rx_prev_discard_ts ) fd_slow_conn_discard_prev_rx_key( conn );

  ulong cnt = 0UL;

  /* RFC 9002 Section 6.2.1: any active time-loss deadline runs loss detection instead of PTO. */
  if( slow_conn_loss_deadline( conn, hs, inflight_pool ) != LONG_MAX ) {
    long loss_delay = fd_slow_loss_delay( &conn->rtt );
    for( uint lvl=0U; hs && lvl<2U; lvl++ ) {
      cnt += slow_hs_detect_loss_level( conn, hs, lvl, inflight_pool, now, loss_delay );
    }
    return cnt + fd_slow_conn_detect_loss( conn, inflight_pool, now );
  }

  for( uint lvl=0U; hs && lvl<2U; lvl++ ) {
    if( now < slow_hs_pto_deadline( conn, hs, lvl, inflight_pool ) ) continue;
    slow_hs_queue_pto_probe( hs, lvl );
    hs->last_ae_tx_ts[ lvl ] = now;
    cnt++;
  }

  if( now >= slow_conn_pto_deadline( conn, inflight_pool ) ) {
    slow_conn_requeue_ctrl( conn, conn->is_server );
    if( !conn->hs_done_queued && !conn->send_retire_cid ) conn->send_ping = 1U;
    conn->last_ae_tx_ts = now;
    cnt++;
  }

  if( cnt ) {
    fd_slow_cc_on_pto( &conn->cc );
    conn->pto_probe_budget = 2U;
  }
  return cnt;
}

long
fd_slow_conn_next_pto_deadline( fd_slow_conn_t const *          conn,
                                fd_slow_hs_t const *            hs,
                                fd_slow_inflight_page_t const * inflight_pool ) {
  if( conn->state >= FD_SLOW_CONN_STATE_CLOSING ) return LONG_MAX;
  if( FD_LIKELY( !hs && conn->ctrl_pn == FD_SLOW_PN_NONE && !conn->inflight_page_cnt ) ) return conn->rx_prev_discard_ts;

  /* A time-loss deadline suppresses PTO, but not the previous key discard. */
  long deadline = slow_conn_loss_deadline( conn, hs, inflight_pool );
  if( deadline == LONG_MAX ) {
    deadline = slow_conn_pto_deadline( conn, inflight_pool );
    for( uint lvl=0U; hs && lvl<2U; lvl++ ) {
      deadline = fd_long_min( deadline, slow_hs_pto_deadline( conn, hs, lvl, inflight_pool ) );
    }
  }
  return fd_long_min( deadline, conn->rx_prev_discard_ts );
}

long
fd_slow_conn_drain_duration( fd_slow_conn_t const * conn ) {
  long mad = fd_long_min( conn->peer_max_ack_delay_ns, FD_SLOW_DRAIN_MAX_ACK_DELAY_NS );
  long d   = fd_long_sat_mul( 3L, fd_slow_pto_ns( &conn->rtt, mad, 0U ) );
  return fd_long_min( fd_long_max( d, FD_SLOW_MIN_DRAIN_NS ), FD_SLOW_MAX_DRAIN_NS );
}

void
fd_slow_conn_enter_closing( fd_slow_conn_t * conn,
                            ulong            err_code,
                            long             now ) {
  slow_conn_close( conn, FD_SLOW_CONN_STATE_CLOSING, err_code, now );
}
