#include "fd_slow_cli.h"
#include "../../../ballet/ed25519/fd_ed25519.h"

static void
fd_slow_cli_sign( void *      ctx,
                  uchar       sig[ FD_ED25519_SIG_SZ ],
                  uchar const payload[ FD_TLS_CV_SIGN_SZ ] ) {
  fd_slow_cli_t * cli = ctx;
  fd_ed25519_sign( sig, payload, FD_TLS_CV_SIGN_SZ, cli->public_key, cli->private_key, cli->sha512 );
}

/* fd_slow_cli_reset drops the connection, if any. */

static void
fd_slow_cli_reset( fd_slow_cli_t * cli ) {
  if( cli->hs->active ) {
    fd_slow_hs_fini( cli->hs, cli->inflight_pool, &cli->conn->cc );
  }
  if( cli->conn->state != FD_SLOW_CONN_STATE_INVALID ) {
    fd_slow_conn_fini( cli->conn, cli->inflight_pool );
  }
  cli->close_pending = 0;
}

fd_slow_cli_t *
fd_slow_cli_init( fd_slow_cli_t * cli,
                  char const *    alpn ) {
  fd_memset( cli, 0, sizeof(fd_slow_cli_t) );

  uchar alpn_wire[ 32 ];
  ulong alpn_sz = fd_slow_alpn_from_cstr( alpn_wire, sizeof(alpn_wire), alpn );
  if( FD_UNLIKELY( !alpn_sz ) ) return NULL;

  uchar rng_key[ 32 ];
  if( FD_UNLIKELY( !fd_rng_secure( rng_key, sizeof(rng_key) ) ) ) return NULL;
  if( FD_UNLIKELY( !fd_rng_secure( cli->private_key, sizeof(cli->private_key) ) ) ) return NULL;

  FD_TEST( fd_chacha_rng_join( fd_chacha_rng_new( cli->rng, FD_CHACHA_RNG_MODE_SHIFT ) ) );
  fd_chacha_rng_init( cli->rng, rng_key, FD_CHACHA_RNG_ALGO_CHACHA20 );
  fd_memzero_explicit( rng_key, sizeof(rng_key) );

  FD_TEST( fd_sha512_join( fd_sha512_new( cli->sha512 ) ) );
  fd_ed25519_public_from_private( cli->public_key, cli->private_key, cli->sha512 );

  FD_TEST( fd_slow_inflight_pool_footprint( FD_SLOW_CLI_INFLIGHT_PAGE_MAX ) <= sizeof(cli->inflight_mem) );
  void * shpool = fd_slow_inflight_pool_new( cli->inflight_mem, FD_SLOW_CLI_INFLIGHT_PAGE_MAX );
  cli->inflight_pool = fd_slow_inflight_pool_join( shpool );
  FD_TEST( cli->inflight_pool );

  fd_slow_tls_cfg_t tls_cfg = {
    .rng      = cli->rng,
    .signer   = { .ctx = cli, .sign_fn = fd_slow_cli_sign },
    .alpn     = alpn_wire,
    .alpn_sz  = alpn_sz,
    .has_cert = 1U,
  };
  fd_memcpy( tls_cfg.cert_public_key, cli->public_key, 32UL );
  if( FD_UNLIKELY( !fd_slow_tls_init( cli->tls, &tls_cfg ) ) ) {
    fd_slow_cli_fini( cli );
    return NULL;
  }

  return cli;
}

void
fd_slow_cli_fini( fd_slow_cli_t * cli ) {
  fd_slow_cli_reset( cli );
  fd_slow_tls_fini( cli->tls );
  fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( cli->inflight_pool ) );
  fd_sha512_delete( fd_sha512_leave( cli->sha512 ) );
  fd_chacha_rng_delete( fd_chacha_rng_leave( cli->rng ) );
  fd_memzero_explicit( cli, sizeof(fd_slow_cli_t) );
}

int
fd_slow_cli_connect( fd_slow_cli_t * cli,
                     uint            peer_ip4,
                     ushort          peer_port,
                     long            now ) {
  fd_slow_cli_reset( cli );
  cli->stream_pkts_sent  = 0UL;
  cli->stream_pkts_acked = 0UL;

  ulong our_cid = fd_chacha_rng_ulong( cli->rng );
  uchar odcid[ FD_SLOW_CID_SZ ];
  FD_STORE( ulong, odcid, fd_chacha_rng_ulong( cli->rng ) );

  /* The local address is informational, and the kernel picks it */
  uint   self_ip4  = 0U;
  ushort self_port = 0;

  ulong rx_max_data            = 65536UL;
  ulong rx_max_stream_data_uni = 4096UL;
  ulong rx_max_streams_uni     = 16UL;
  ulong rx_max_dgram_sz        = 0UL;
  long  idle_timeout_ns        = 0L;
  fd_slow_conn_init( cli->conn, 0U, our_cid, peer_ip4, peer_port, self_ip4, self_port, 0,
                     rx_max_data, rx_max_stream_data_uni, rx_max_streams_uni, rx_max_dgram_sz,
                     idle_timeout_ns, now );

  if( FD_UNLIKELY( fd_slow_hs_client_init( cli->conn, cli->hs, cli->tls, 0U, odcid, NULL,
                                           FD_SLOW_CLI_ACK_DELAY_NS, now ) < 0 ) ) {
    fd_slow_cli_reset( cli );
    return -1;
  }
  return 0;
}

void
fd_slow_cli_close( fd_slow_cli_t * cli,
                   ulong           err_code,
                   ulong           frame_type ) {
  uint state = cli->conn->state;
  if( state != FD_SLOW_CONN_STATE_HANDSHAKING && state != FD_SLOW_CONN_STATE_ACTIVE ) return;
  if( cli->close_pending ) return;

  cli->close_pending    = 1;
  cli->close_err        = err_code;
  cli->close_frame_type = frame_type;
}

/* fd_slow_cli_rx_ack handles an ACK frame and counts the acknowledged
   stream packets.  Returns a QUIC error code. */

static uint
fd_slow_cli_rx_ack( fd_slow_cli_t *             cli,
                    fd_slow_frame_ack_t const * ack,
                    long                        now ) {
  fd_slow_conn_t * conn = cli->conn;
  if( FD_UNLIKELY( ack->largest_acked >= conn->tx_pktnum ) ) return FD_SLOW_ERR_PROTOCOL_VIOLATION;

  fd_slow_inflight_ack_res_t res;
  fd_slow_inflight_ack_res_init( &res );

  fd_slow_inflight_ack_cursor_t cursor;
  fd_slow_inflight_ack_cursor_init( &cursor, &conn->inflight );

  fd_slow_ack_range_iter_t iter;
  fd_slow_ack_range_iter_init( &iter, ack, FD_SLOW_FRAME_ACK_RANGE_MAX );

  ulong lo = 0UL;
  ulong hi = 0UL;
  while( fd_slow_ack_range_iter_next( &iter, &lo, &hi ) ) {
    fd_slow_inflight_t acked;
    while( fd_slow_inflight_ack_range_pop( &cursor, &conn->inflight, cli->inflight_pool,
                                           &conn->inflight_page_cnt, lo, hi, &res, &acked ) ) {
      if( acked.type == FD_SLOW_INFLIGHT_TYPE_STREAM ) cli->stream_pkts_acked++;
    }
  }

  fd_slow_conn_ack_finish( conn, ack, &res, now );
  fd_slow_conn_detect_loss( conn, cli->inflight_pool, now, NULL );
  return FD_SLOW_ERR_NO_ERROR;
}

/* fd_slow_cli_rx_frame handles a 1-RTT frame, discarding stream data.
   Returns a QUIC error code. */

static uint
fd_slow_cli_rx_frame( fd_slow_cli_t *         cli,
                      fd_slow_frame_t const * frame,
                      long                    now,
                      int *                   out_skip_ack ) {
  switch( frame->type ) {
  case FD_SLOW_FRAME_ACK:
    return fd_slow_cli_rx_ack( cli, &frame->ack, now );
  case FD_SLOW_FRAME_STREAM:
    return fd_slow_conn_rx_stream_check( cli->conn, frame->stream.stream_id,
                                         frame->stream.off, frame->stream.sz );
  case FD_SLOW_FRAME_DATAGRAM:
    return FD_SLOW_ERR_PROTOCOL_VIOLATION; /* support not advertised */
  default:
    return fd_slow_conn_rx_ctrl_frame( cli->conn, frame, now, out_skip_ack );
  }
}

static void
fd_slow_cli_rx_1rtt( fd_slow_cli_t * cli,
                     uchar *         pkt,
                     ulong           pkt_sz,
                     long            now ) {
  fd_slow_conn_t * conn = cli->conn;

  ulong         pktnum     = 0UL;
  uchar const * payload    = NULL;
  ulong         payload_sz = 0UL;
  switch( fd_slow_conn_rx_1rtt( conn, pkt, pkt_sz, now, &pktnum, &payload, &payload_sz ) ) {
  case FD_SLOW_RX_OK:
  case FD_SLOW_RX_OK_KEY_UPDATE:
    break;
  case FD_SLOW_RX_ERR_PROTOCOL:
    fd_slow_cli_close( cli, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0UL );
    return;
  case FD_SLOW_RX_ERR_KEY_UPDATE:
    fd_slow_cli_close( cli, FD_SLOW_ERR_KEY_UPDATE_ERROR, 0UL );
    return;
  case FD_SLOW_RX_ERR_AEAD_LIMIT:
    fd_slow_cli_close( cli, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0UL );
    return;
  default:
    return;
  }

  fd_slow_frame_iter_t iter;
  fd_slow_frame_iter_init( &iter, payload, payload_sz, FD_SLOW_ENC_APP, 0U );

  fd_slow_frame_t frame;
  int             ack_eliciting = 0;
  int             skip_ack      = 0;
  while( fd_slow_frame_iter_next_padded( &iter, &frame ) > 0 ) {
    if( fd_slow_frame_is_ack_eliciting( frame.type ) ) ack_eliciting = 1;

    int  frame_skip_ack = 0;
    uint err            = fd_slow_cli_rx_frame( cli, &frame, now, &frame_skip_ack );
    if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) {
      fd_slow_cli_close( cli, err, frame.type );
      return;
    }
    if( FD_UNLIKELY( frame_skip_ack ) ) skip_ack = 1;
    if( FD_UNLIKELY( conn->state == FD_SLOW_CONN_STATE_DRAINING ) ) return;
  }
  if( FD_UNLIKELY( iter.err ) ) {
    fd_slow_cli_close( cli, iter.err, 0UL );
    return;
  }

  if( FD_LIKELY( !skip_ack ) ) {
    fd_slow_conn_rx_ack_record( conn, pktnum, now, ack_eliciting, FD_SLOW_CLI_ACK_DELAY_NS );
  }
}

/* fd_slow_cli_rx_hs handles an Initial, Handshake, or Retry packet. */

static void
fd_slow_cli_rx_hs( fd_slow_cli_t * cli,
                   uint            pkt_type,
                   uchar *         pkt,
                   ulong           pkt_sz,
                   ulong           dgram_sz,
                   long            now ) {
  int   rc         = FD_SLOW_RX_OK;
  ulong err_code   = 0UL;
  ulong frame_type = 0UL;

  switch( pkt_type ) {
  case FD_SLOW_PKT_INITIAL: {
    fd_slow_initial_pkt_t initial;
    if( FD_UNLIKELY( !fd_slow_parse_initial( &initial, pkt, pkt_sz ) ) ) return;
    rc = fd_slow_hs_rx_initial( cli->conn, cli->hs, &initial, pkt, pkt_sz, dgram_sz, NULL,
                                cli->inflight_pool, now, &err_code, &frame_type );
    break;
  }
  case FD_SLOW_PKT_HANDSHAKE: {
    fd_slow_handshake_pkt_t handshake;
    if( FD_UNLIKELY( !fd_slow_parse_handshake( &handshake, pkt, pkt_sz ) ) ) return;
    rc = fd_slow_hs_rx_handshake( cli->conn, cli->hs, &handshake, pkt, pkt_sz,
                                  cli->inflight_pool, now, &err_code, &frame_type );
    break;
  }
  case FD_SLOW_PKT_RETRY:
    fd_slow_hs_rx_client_retry( cli->conn, cli->hs, pkt, pkt_sz, cli->inflight_pool );
    break;
  default:
    break;
  }

  if( FD_UNLIKELY( rc == FD_SLOW_RX_ERR_PROTOCOL || rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) ) {
    fd_slow_cli_close( cli, err_code, frame_type );
  }
}

void
fd_slow_cli_rx( fd_slow_cli_t * cli,
                uchar *         dgram,
                ulong           dgram_sz,
                long            now ) {
  fd_slow_coalesce_t iter;
  fd_slow_coalesce_init( &iter, dgram, dgram_sz, FD_SLOW_CID_SZ );

  uchar const * pkt_ro   = NULL;
  ulong         pkt_sz   = 0UL;
  uint          pkt_type = 0U;
  while( !cli->close_pending && fd_slow_coalesce_next( &iter, &pkt_ro, &pkt_sz, &pkt_type ) > 0 ) {
    if( FD_UNLIKELY( iter.dcid_len != FD_SLOW_CID_SZ ) ) return;
    if( FD_UNLIKELY( FD_LOAD( ulong, iter.dcid ) != cli->conn->our_cid ) ) return;

    uchar * pkt = dgram + (pkt_ro - dgram);
    if( FD_LIKELY( pkt_type == FD_SLOW_PKT_ONE_RTT ) ) {
      fd_slow_cli_rx_1rtt( cli, pkt, pkt_sz, now );
    } else {
      fd_slow_cli_rx_hs( cli, pkt_type, pkt, pkt_sz, dgram_sz, now );
    }
  }
}

ulong
fd_slow_cli_tx_next( fd_slow_cli_t * cli,
                     uchar *         dst,
                     ulong           dst_max,
                     long            now ) {
  fd_slow_conn_t * conn = cli->conn;
  fd_slow_hs_t *   hs   = cli->hs->active ? cli->hs : NULL;

  if( FD_UNLIKELY( conn->state == FD_SLOW_CONN_STATE_INVALID ) ) return 0UL;

  if( FD_UNLIKELY( cli->close_pending ) ) {
    ulong sz = fd_slow_tx_conn_close( conn, hs, dst, dst_max, cli->close_err,
                                      cli->close_frame_type, 0, NULL );
    fd_slow_conn_enter_closing( conn, cli->close_err, 0, now );
    cli->close_pending = 0;
    return sz;
  }

  if( FD_UNLIKELY( conn->state >= FD_SLOW_CONN_STATE_CLOSING ) ) {
    if( now >= conn->drain_deadline ) fd_slow_cli_reset( cli );
    return 0UL;
  }

  if( FD_UNLIKELY( hs && !conn->hs_confirmed && now - hs->birthtime >= FD_SLOW_CLI_HS_TTL_NS ) ) {
    fd_slow_cli_reset( cli );
    return 0UL;
  }

  fd_slow_conn_on_keepalive( conn, now );

  if( FD_UNLIKELY( now >= fd_slow_conn_next_pto_deadline( conn, hs, cli->inflight_pool, now ) ) ) {
    fd_slow_conn_on_pto( conn, hs, cli->inflight_pool, now );
    if( FD_UNLIKELY( conn->cc.pto_cnt > FD_SLOW_PTO_CNT_MAX ) ) {
      fd_slow_cli_reset( cli );
      return 0UL;
    }
  }

  if( hs ) {
    ulong sz = fd_slow_hs_tx_pkt( conn, hs, dst, dst_max, cli->inflight_pool,
                                  FD_SLOW_CLI_INFLIGHT_PAGE_MAX, now, NULL );
    if( sz ) return sz;

    if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->hs_confirmed &&
        !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_INITIAL   ) &&
        !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_HANDSHAKE ) ) {
      fd_slow_hs_fini( hs, cli->inflight_pool, &conn->cc );
      conn->hs_idx = FD_SLOW_IDX_NULL;
    }
  }

  return fd_slow_tx_1rtt_ctrl( conn, dst, dst_max, cli->inflight_pool, FD_SLOW_CLI_INFLIGHT_PAGE_MAX, now );
}

ulong
fd_slow_cli_tx_stream( fd_slow_cli_t * cli,
                       uchar const *   frames,
                       ulong           frames_sz,
                       ulong           data_sz,
                       uchar *         dst,
                       ulong           dst_max,
                       long            now ) {
  fd_slow_conn_t * conn = cli->conn;
  if( FD_UNLIKELY( conn->state != FD_SLOW_CONN_STATE_ACTIVE || cli->close_pending ) ) return 0UL;

  fd_slow_tx_pkt_t pkt;
  ulong            pkt_max = fd_ulong_min( dst_max, conn->peer_max_udp_payload );
  if( FD_UNLIKELY( !fd_slow_tx_1rtt_begin( &pkt, dst, pkt_max, conn, now ) ) ) return 0UL;
  if( FD_UNLIKELY( frames_sz > fd_slow_tx_pkt_rem( &pkt ) ) ) return 0UL;
  fd_memcpy( pkt.buf + pkt.payload_off, frames, frames_sz );
  pkt.payload_off   += frames_sz;
  pkt.ack_eliciting  = 1U;

  /* Piggyback a pending ACK if there is room */
  ulong ack_sz = 0UL;
  if( conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE ) {
    ack_sz = fd_slow_tx_pkt_ack( &pkt, &conn->ack_rx, now, (uint)FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT,
                                 FD_SLOW_ACK_RANGE_DEF );
  }

  ulong pkt_sz = fd_slow_tx_1rtt_finish( &pkt );
  if( FD_UNLIKELY( !pkt_sz ) ) return 0UL;

  conn->tx_data_sent  += data_sz;
  conn->last_ae_tx_ts  = now;
  fd_slow_conn_on_1rtt_tx( conn, now );
  if( ack_sz ) {
    fd_slow_ack_on_ack_sent( &conn->ack_rx );
    conn->key_phase_ack_sent = 1U;
  }

  /* Packets sent while the inflight pool is exhausted are untracked */
  uchar flags = FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING;
  if( FD_LIKELY( fd_slow_inflight_insert( &conn->inflight, cli->inflight_pool, &conn->inflight_page_cnt,
                                          FD_SLOW_CLI_INFLIGHT_PAGE_MAX, pkt.pktnum, now, (ushort)pkt_sz,
                                          FD_SLOW_INFLIGHT_TYPE_STREAM, flags ) ) ) {
    fd_slow_cc_on_sent( &conn->cc, pkt_sz );
    cli->stream_pkts_sent++;
  }
  return pkt_sz;
}
