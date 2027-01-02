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
  if( cli->conn->state != FD_SLOW_CONN_STATE_INVALID ) {
    if( cli->conn->hs_idx != FD_SLOW_IDX_NULL ) fd_slow_hs_fini( cli->hs, cli->inflight_pool, &cli->conn->cc );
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

  static fd_slow_conn_cfg_t const cfg = {
    .rx_max_data            = 65536UL,
    .rx_max_stream_data_uni = 4096UL,
    .rx_max_streams_uni     = 16UL,
    .hs_ttl_ns              = FD_SLOW_CLI_HS_TTL_NS,
  };
  /* The local address is informational, and the kernel picks it */
  fd_slow_conn_init( cli->conn, our_cid, peer_ip4, peer_port, 0U, 0, &cfg, now );
  cli->conn->hs_idx = 0U;

  if( FD_UNLIKELY( fd_slow_hs_client_init( cli->conn, cli->hs, cli->tls, odcid, NULL,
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

  fd_slow_inflight_ack_iter_t iter;
  fd_slow_inflight_ack_iter_init( &iter, &conn->inflight, cli->inflight_pool, ack );

  fd_slow_inflight_t acked;
  while( fd_slow_inflight_ack_iter_pop( &iter, &conn->inflight, cli->inflight_pool,
                                        &conn->inflight_page_cnt, &res, &acked ) ) {
    if( acked.type == FD_SLOW_INFLIGHT_TYPE_STREAM ) cli->stream_pkts_acked++;
  }

  fd_slow_conn_ack_finish( conn, ack, &res, now );
  fd_slow_conn_detect_loss( conn, cli->inflight_pool, now );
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

/* fd_slow_cli_rx_1rtt handles a 1-RTT packet.  Sets err if the
   connection must be closed. */

static void
fd_slow_cli_rx_1rtt( fd_slow_cli_t *    cli,
                     uchar *            buf,
                     ulong              buf_sz,
                     long               now,
                     fd_slow_rx_err_t * err ) {
  fd_slow_conn_t * conn = cli->conn;
  fd_slow_rx_pkt_t pkt;
  if( FD_UNLIKELY( fd_slow_conn_rx_1rtt( conn, buf, buf_sz, now, &pkt, err ) < 0 ) ) return;

  fd_slow_frame_iter_t iter;
  fd_slow_frame_iter_init( &iter, pkt.payload, pkt.payload_sz, FD_SLOW_ENC_APP, 0U );

  fd_slow_frame_t frame;
  int             ack_eliciting = 0;
  int             skip_ack      = 0;
  while( fd_slow_frame_iter_next( &iter, &frame ) > 0 ) {
    if( fd_slow_frame_is_ack_eliciting( frame.type ) ) ack_eliciting = 1;

    int  frame_skip_ack = 0;
    uint code           = fd_slow_cli_rx_frame( cli, &frame, now, &frame_skip_ack );
    if( FD_UNLIKELY( code != FD_SLOW_ERR_NO_ERROR ) ) {
      *err = (fd_slow_rx_err_t){ .code = code, .frame_type = frame.type };
      return;
    }
    if( FD_UNLIKELY( frame_skip_ack ) ) skip_ack = 1;
    if( FD_UNLIKELY( conn->state == FD_SLOW_CONN_STATE_DRAINING ) ) return;
  }
  if( FD_UNLIKELY( iter.err ) ) {
    err->code = iter.err;
    return;
  }

  if( FD_LIKELY( !skip_ack ) ) {
    fd_slow_conn_rx_ack_record( conn, pkt.pn, now, ack_eliciting, FD_SLOW_CLI_ACK_DELAY_NS );
  }
}

/* fd_slow_cli_rx_hs handles an Initial, Handshake, or Retry packet.
   Sets err if the connection must be closed. */

static void
fd_slow_cli_rx_hs( fd_slow_cli_t *    cli,
                   uint               pkt_type,
                   uchar *            pkt,
                   ulong              pkt_sz,
                   ulong              dgram_sz,
                   long               now,
                   fd_slow_rx_err_t * err ) {
  if( FD_UNLIKELY( cli->conn->hs_idx==FD_SLOW_IDX_NULL ) ) return;
  switch( pkt_type ) {
  case FD_SLOW_PKT_INITIAL: {
    fd_slow_long_pkt_t initial;
    if( FD_UNLIKELY( !fd_slow_parse_initial( &initial, pkt, pkt_sz ) ) ) return;
    fd_slow_hs_rx_initial( cli->conn, cli->hs, &initial, pkt, &dgram_sz, cli->inflight_pool, now, err );
    break;
  }
  case FD_SLOW_PKT_HANDSHAKE: {
    fd_slow_long_pkt_t handshake;
    if( FD_UNLIKELY( !fd_slow_parse_handshake( &handshake, pkt, pkt_sz ) ) ) return;
    fd_slow_hs_rx_handshake( cli->conn, cli->hs, &handshake, pkt, cli->inflight_pool, now, err );
    break;
  }
  case FD_SLOW_PKT_RETRY:
    fd_slow_hs_rx_client_retry( cli->conn, cli->hs, pkt, pkt_sz, cli->inflight_pool );
    break;
  default:
    break;
  }
}

void
fd_slow_cli_rx( fd_slow_cli_t * cli,
                uchar *         dgram,
                ulong           dgram_sz,
                long            now ) {
  fd_slow_coalesce_t iter;
  fd_slow_coalesce_init( &iter, dgram, dgram_sz, FD_SLOW_CID_SZ );

  ulong pkt_off  = 0UL;
  ulong pkt_sz   = 0UL;
  uint  pkt_type = 0U;
  while( !cli->close_pending && fd_slow_coalesce_next( &iter, &pkt_off, &pkt_sz, &pkt_type ) > 0 ) {
    if( FD_UNLIKELY( iter.dcid.len != FD_SLOW_CID_SZ ) ) return;
    if( FD_UNLIKELY( FD_LOAD( ulong, iter.dcid.buf ) != cli->conn->our_cid ) ) return;

    uchar *          pkt = dgram + pkt_off;
    fd_slow_rx_err_t err = {0};
    if( FD_LIKELY( pkt_type == FD_SLOW_PKT_ONE_RTT ) ) {
      fd_slow_cli_rx_1rtt( cli, pkt, pkt_sz, now, &err );
    } else {
      fd_slow_cli_rx_hs( cli, pkt_type, pkt, pkt_sz, dgram_sz, now, &err );
    }
    if( FD_UNLIKELY( err.code ) ) fd_slow_cli_close( cli, err.code, err.frame_type );
  }
}

/* fd_slow_cli_service_timers handles expired timers, dropping the
   connection if it timed out.  hs is NULL after the handshake. */

static void
fd_slow_cli_service_timers( fd_slow_cli_t * cli,
                            fd_slow_hs_t *  hs,
                            long            now ) {
  fd_slow_conn_t * conn = cli->conn;
  if( FD_UNLIKELY( conn->state >= FD_SLOW_CONN_STATE_CLOSING ) ) {
    if( now >= conn->expire_deadline ) fd_slow_cli_reset( cli );
    return;
  }
  if( FD_UNLIKELY( hs && !conn->hs_confirmed && now - hs->birthtime >= FD_SLOW_CLI_HS_TTL_NS ) ) {
    fd_slow_cli_reset( cli );
    return;
  }

  fd_slow_conn_on_keepalive( conn, now );
  if( FD_LIKELY( now < fd_slow_conn_next_pto_deadline( conn, hs, cli->inflight_pool ) ) ) return;
  fd_slow_conn_on_pto( conn, hs, cli->inflight_pool, now );
  if( FD_UNLIKELY( conn->cc.pto_cnt > FD_SLOW_PTO_CNT_MAX ) ) fd_slow_cli_reset( cli );
}

ulong
fd_slow_cli_tx_next( fd_slow_cli_t * cli,
                     uchar *         dst,
                     ulong           dst_max,
                     long            now ) {
  fd_slow_conn_t * conn = cli->conn;
  fd_slow_hs_t *   hs   = conn->hs_idx != FD_SLOW_IDX_NULL ? cli->hs : NULL;

  if( FD_UNLIKELY( conn->state == FD_SLOW_CONN_STATE_INVALID ) ) return 0UL;

  if( FD_UNLIKELY( fd_slow_conn_tx_exhausted( conn ) ) ) fd_slow_cli_close( cli, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0UL );

  if( FD_UNLIKELY( cli->close_pending ) ) {
    ulong sz = fd_slow_tx_conn_close( conn, hs, dst, dst_max, cli->close_err,
                                      cli->close_frame_type, 0, NULL );
    fd_slow_conn_enter_closing( conn, cli->close_err, now );
    cli->close_pending = 0;
    return sz;
  }

  fd_slow_cli_service_timers( cli, hs, now );
  if( FD_UNLIKELY( conn->state != FD_SLOW_CONN_STATE_HANDSHAKING &&
                   conn->state != FD_SLOW_CONN_STATE_ACTIVE ) ) return 0UL;

  if( hs ) {
    ulong sz = fd_slow_hs_tx_pkt( conn, hs, dst, dst_max, cli->inflight_pool,
                                  FD_SLOW_CLI_INFLIGHT_PAGE_MAX, now, NULL );
    if( sz ) return sz;

    if( fd_slow_hs_is_done( conn, hs ) ) {
      fd_slow_hs_fini( hs, cli->inflight_pool, &conn->cc );
      conn->hs_idx = FD_SLOW_IDX_NULL;
    }
  }

  return fd_slow_tx_1rtt_ctrl( conn, dst, dst_max, cli->inflight_pool, FD_SLOW_CLI_INFLIGHT_PAGE_MAX, now, NULL );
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
  if( FD_UNLIKELY( !fd_slow_tx_1rtt_begin( &pkt, dst, pkt_max, conn ) ) ) return 0UL;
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

  ulong pkt_sz = fd_slow_tx_1rtt_finish( &pkt, conn, !!ack_sz, now );
  if( FD_UNLIKELY( !pkt_sz ) ) return 0UL;

  conn->tx_data_sent += data_sz;

  /* Packets sent while the inflight pool is exhausted are untracked */
  if( FD_LIKELY( fd_slow_inflight_insert( &conn->inflight, cli->inflight_pool, &conn->inflight_page_cnt,
                                          FD_SLOW_CLI_INFLIGHT_PAGE_MAX, pkt.pktnum, now, (ushort)pkt_sz,
                                          FD_SLOW_INFLIGHT_TYPE_STREAM ) ) ) {
    fd_slow_cc_on_sent( &conn->cc, pkt_sz );
    cli->stream_pkts_sent++;
  }
  return pkt_sz;
}
