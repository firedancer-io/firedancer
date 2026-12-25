#include "test_slow_harness.h"
#include "../../util/fd_util.h"
#include "../../util/tmpl/fd_unit_test.c"

/* Minimal conformance test harness ***********************************/

static void
conf_init( slow_test_owned_ep_t * e,
           int                    is_server,
           int                    retry_enabled,
           uint                   seed,
           long                   now ) {
  slow_test_cfg_t cfg = {
    .is_server          = is_server,
    .retry_enabled      = retry_enabled,
    .conn_cnt           = 8U,
    .handshake_cnt      = 4U,
    .idle_timeout_ns    = 2000000000L, /* 2 s */
    .retry_ttl_ns       = 5000000000L, /* 5 s */
    .hs_ttl_ns          = 3000000000L, /* 3 s */
    .max_dgram_frame_sz = 1200UL
  };
  slow_test_owned_ep_create( e, &cfg, seed, now );
}

static fd_slow_conn_t *
conf_pair_up( slow_test_owned_ep_t * srv,
              slow_test_owned_ep_t * cli,
              uint                   seed,
              uint                   sip,
              uint                   cip,
              ushort                 cport,
              long *                 now ) {
  conf_init( srv, 1, 0, seed,      *now );
  conf_init( cli, 0, 0, seed + 1U, *now );
  fd_slow_conn_t * cc = slow_test_ep_connect( &cli->ep, sip, 8000U, cip, cport, NULL, *now );
  FD_TEST( cc );
  slow_test_pump_pair( cli, srv, now, 20UL );
  return cc;
}

/* Helper: craft and encrypt a custom 1-RTT packet from cli -> srv */
static ulong
craft_1rtt_pkt( uchar *          out,
                ulong            out_max,
                fd_slow_conn_t * cli_conn,
                ulong            pn,
                uchar            extra_h0_bits,
                int              key_phase,
                uchar const *    payload,
                ulong            payload_sz,
                fd_slow_key_t *  key ) {
  uint  pn_len = payload_sz ? 1U : 4U;
  ulong off    = 0UL;
  out[ off++ ] = (uchar)( 0x40U | extra_h0_bits | (((uint)key_phase & 1U) << 2) | (pn_len - 1U) );
  fd_memcpy( out + off, cli_conn->peer_cid.buf, cli_conn->peer_cid.len );
  off += cli_conn->peer_cid.len;
  fd_slow_pn_write( out + off, pn, pn_len );
  off += (ulong)pn_len;
  ulong hdr_sz = off;
  if( payload_sz ) {
    fd_memcpy( out + off, payload, payload_sz );
    off += payload_sz;
    if( 1UL + payload_sz < 4UL ) {
      ulong pad = 4UL - (1UL + payload_sz);
      fd_memset( out + off, 0, pad );
      off += pad;
    }
  }
  return fd_slow_pkt_encrypt_key( out, off, out, out_max, hdr_sz, pn, key );
}

/* Conformance 1: Initial < 1200B drop, Retry max-1, forged/expired/replayed tokens */

FD_UNIT_TEST( conf_initial_min_sz_and_retry_hardening ) {
  long now = 10000000000L;
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  conf_init( &srv, 1, 1, 11U, now );
  conf_init( &cli, 0, 0, 12U, now );

  uint sip = slow_test_ip4( 10, 10, 0, 1 );
  uint cip = slow_test_ip4( 10, 10, 0, 2 );

  /* 1. Initial < 1200B MUST be silently dropped */
  uchar short_init[ 1199 ];
  fd_memset( short_init, 0, sizeof(short_init) );
  short_init[ 0 ] = 0xc0U;
  FD_STORE( uint, short_init + 1, fd_uint_bswap( FD_SLOW_QUIC_V1 ) );
  short_init[ 5 ] = 8U;
  short_init[ 14 ] = 8U;
  FD_TEST( slow_test_ep_rx_pkt( &srv.ep, cip, 50000U, sip, 8000U, short_init, sizeof(short_init), now ) == FD_SLOW_QOS_TIER_DROP );
  slow_test_ep_service( &srv.ep, now );
  FD_TEST( srv.tx_q.cnt == 0UL );
  FD_TEST( srv.ep.metrics.conn_retry_cnt == 0UL );

  /* 2. Valid Initial -> server emits exactly 1 Retry */
  fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 50001U, NULL, now );
  FD_TEST( cc );
  slow_test_pkt_t init1;
  FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &init1 ) );
  slow_test_tx_q_init( &cli.tx_q );
  FD_TEST( init1.sz >= 1200UL );

  slow_test_ep_rx_pkt( &srv.ep, init1.src_ip4, init1.src_port, init1.dst_ip4, init1.dst_port, init1.buf, init1.sz, now );
  slow_test_ep_service( &srv.ep, now );
  slow_test_pkt_t retry_pkt;
  FD_TEST( slow_test_tx_q_pop( &srv.tx_q, &retry_pkt ) );
  FD_TEST( srv.tx_q.cnt == 0UL );
  FD_TEST( srv.ep.metrics.conn_retry_cnt == 1UL );

  /* Client accepts Retry and emits retried Initial with token */
  slow_test_ep_rx_pkt( &cli.ep, retry_pkt.src_ip4, retry_pkt.src_port, retry_pkt.dst_ip4, retry_pkt.dst_port, retry_pkt.buf, retry_pkt.sz, now );
  slow_test_ep_service( &cli.ep, now );
  slow_test_pkt_t retried_init;
  FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &retried_init ) );
  slow_test_tx_q_init( &cli.tx_q );

  /* Late/duplicate Retry MUST be ignored */
  slow_test_ep_rx_pkt( &cli.ep, retry_pkt.src_ip4, retry_pkt.src_port, retry_pkt.dst_ip4, retry_pkt.dst_port, retry_pkt.buf, retry_pkt.sz, now );
  slow_test_ep_service( &cli.ep, now );
  FD_TEST( cli.tx_q.cnt == 0UL );

  /* 3. Malleated (1-bit flipped) Retry token MUST be rejected */
  slow_test_pkt_t tampered = retried_init;
  fd_slow_initial_pkt_t parsed;
  FD_TEST( fd_slow_parse_initial( &parsed, tampered.buf, tampered.sz ) );
  FD_TEST( parsed.token_len == FD_SLOW_RETRY_TOKEN_SZ );
  tampered.buf[ parsed.token_off + 10U ] ^= 0x01U;
  slow_test_ep_rx_pkt( &srv.ep, tampered.src_ip4, tampered.src_port, tampered.dst_ip4, tampered.dst_port, tampered.buf, tampered.sz, now );
  slow_test_ep_service( &srv.ep, now );
  FD_TEST( srv.ep.metrics.conn_err_retry_fail_cnt == 1UL );
  FD_TEST( srv.ep.metrics.hs_active_cnt == 0UL );
  slow_test_tx_q_init( &srv.tx_q );

  /* 4. Valid Retry token from WRONG IP MUST be rejected */
  slow_test_ep_rx_pkt( &srv.ep, slow_test_ip4( 10, 10, 0, 99 ), retried_init.src_port, retried_init.dst_ip4, retried_init.dst_port, retried_init.buf, retried_init.sz, now );
  slow_test_ep_service( &srv.ep, now );
  FD_TEST( srv.ep.metrics.conn_err_retry_fail_cnt == 2UL );
  FD_TEST( srv.ep.metrics.hs_active_cnt == 0UL );
  slow_test_tx_q_init( &srv.tx_q );

  /* 5. Valid Retry token accepted once, then replay rejected */
  slow_test_ep_rx_pkt( &srv.ep, retried_init.src_ip4, retried_init.src_port, retried_init.dst_ip4, retried_init.dst_port, retried_init.buf, retried_init.sz, now );
  slow_test_ep_service( &srv.ep, now );
  FD_TEST( srv.ep.metrics.hs_active_cnt == 1UL );
  slow_test_tx_q_init( &srv.tx_q );

  now += 3500000000L; /* +3.5s > 3s hs_ttl, < 5s retry_ttl */
  slow_test_ep_service( &srv.ep, now );
  FD_TEST( srv.ep.metrics.hs_active_cnt == 0UL );

  slow_test_ep_rx_pkt( &srv.ep, retried_init.src_ip4, retried_init.src_port, retried_init.dst_ip4, retried_init.dst_port, retried_init.buf, retried_init.sz, now );
  slow_test_ep_service( &srv.ep, now );
  FD_TEST( srv.ep.metrics.conn_err_retry_replay_cnt == 1UL );
  FD_TEST( srv.ep.metrics.hs_active_cnt == 0UL );
  slow_test_tx_q_init( &srv.tx_q );

  /* 6. Expired Retry token -> CONNECTION_CLOSE(INVALID_TOKEN) */
  fd_slow_conn_t * cc2 = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 50002U, NULL, now );
  FD_TEST( cc2 );
  FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &init1 ) );
  slow_test_tx_q_init( &cli.tx_q );
  slow_test_ep_rx_pkt( &srv.ep, init1.src_ip4, init1.src_port, init1.dst_ip4, init1.dst_port, init1.buf, init1.sz, now );
  slow_test_ep_service( &srv.ep, now );
  FD_TEST( slow_test_tx_q_pop( &srv.tx_q, &retry_pkt ) );
  slow_test_ep_rx_pkt( &cli.ep, retry_pkt.src_ip4, retry_pkt.src_port, retry_pkt.dst_ip4, retry_pkt.dst_port, retry_pkt.buf, retry_pkt.sz, now );
  slow_test_ep_service( &cli.ep, now );
  FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &retried_init ) );

  now += 6000000000L;
  slow_test_ep_rx_pkt( &srv.ep, retried_init.src_ip4, retried_init.src_port, retried_init.dst_ip4, retried_init.dst_port, retried_init.buf, retried_init.sz, now );
  slow_test_ep_service( &srv.ep, now );
  FD_TEST( srv.ep.metrics.conn_err_retry_expired_cnt == 1UL );
  FD_TEST( srv.ep.metrics.hs_active_cnt == 0UL );
  FD_TEST( slow_test_tx_q_pop( &srv.tx_q, &retry_pkt ) );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

/* Conformance 2: 1-RTT before HS, replay drop, IP pinning, bad fixed bit */

FD_UNIT_TEST( conf_pre_hs_1rtt_replay_and_ip_pinning ) {
  long now = 20000000000L;
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  conf_init( &srv, 1, 0, 21U, now );
  conf_init( &cli, 0, 0, 22U, now );

  uint sip = slow_test_ip4( 10, 20, 0, 1 );
  uint cip = slow_test_ip4( 10, 20, 0, 2 );

  uchar bad_fb[ 64 ];
  fd_memset( bad_fb, 0, sizeof(bad_fb) );
  FD_TEST( slow_test_ep_rx_pkt( &srv.ep, cip, 50000U, sip, 8000U, bad_fb, sizeof(bad_fb), now ) == FD_SLOW_QOS_TIER_DROP );

  fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 50010U, NULL, now );
  FD_TEST( cc );
  slow_test_pkt_t p;
  while( slow_test_tx_q_pop( &cli.tx_q, &p ) ) {
    slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  }
  slow_test_ep_service( &srv.ep, now );

  fd_slow_conn_t * sc = &srv.ep.conn_pool[ 0 ];
  FD_TEST( sc->state == FD_SLOW_CONN_STATE_HANDSHAKING );
  FD_TEST( sc->has_app_keys == 1U );

  uchar fake_1rtt[ 64 ];
  fd_memset( fake_1rtt, 0x55, sizeof(fake_1rtt) );
  fake_1rtt[ 0 ] = 0x40U;
  FD_STORE( ulong, fake_1rtt + 1UL, sc->our_cid );
  slow_test_ep_rx_pkt( &srv.ep, cip, 50010U, sip, 8000U, fake_1rtt, sizeof(fake_1rtt), now );
  FD_TEST( srv.ep.metrics.pkt_no_key_cnt[ FD_SLOW_ENC_APP ] == 1UL );
  FD_TEST( srv.ep.rec.dgram_rx_cnt == 0UL );

  slow_test_pump_pair( &cli, &srv, &now, 20UL );
  FD_TEST( cli.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( srv.ep.rec.hs_complete_cnt == 1UL );

  uchar d[ 16 ] = "unique-vote-msg";
  FD_TEST( slow_test_ep_send_dgram( &cli.ep, cc, d, 16UL, NULL, now ) == SLOW_TEST_SEND_OK );
  slow_test_pkt_t dpkt;
  FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &dpkt ) );

  slow_test_ep_rx_pkt( &srv.ep, slow_test_ip4( 10, 20, 0, 99 ), dpkt.src_port, dpkt.dst_ip4, dpkt.dst_port, dpkt.buf, dpkt.sz, now );
  FD_TEST( srv.ep.metrics.pkt_wrong_src_cnt == 1UL );
  FD_TEST( srv.ep.rec.dgram_rx_cnt == 0UL );

  slow_test_ep_rx_pkt( &srv.ep, dpkt.src_ip4, (ushort)(dpkt.src_port + 1U), dpkt.dst_ip4, dpkt.dst_port, dpkt.buf, dpkt.sz, now );
  FD_TEST( srv.ep.metrics.pkt_wrong_src_cnt == 2UL );
  FD_TEST( srv.ep.rec.dgram_rx_cnt == 0UL );

  slow_test_ep_rx_pkt( &srv.ep, dpkt.src_ip4, dpkt.src_port, dpkt.dst_ip4, dpkt.dst_port, dpkt.buf, dpkt.sz, now );
  FD_TEST( srv.ep.rec.dgram_rx_cnt == 1UL );

  slow_test_ep_rx_pkt( &srv.ep, dpkt.src_ip4, dpkt.src_port, dpkt.dst_ip4, dpkt.dst_port, dpkt.buf, dpkt.sz, now );
  FD_TEST( srv.ep.metrics.pkt_dup_cnt == 1UL );
  FD_TEST( srv.ep.rec.dgram_rx_cnt == 1UL );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

/* Conformance 3: Frameless packet, reserved bits, optimistic ACK *****/

FD_UNIT_TEST( conf_frameless_reserved_bits_and_optimistic_ack ) {
  long now = 30000000000L;
  uint sip = slow_test_ip4( 10, 30, 0, 1 );
  uint cip = slow_test_ip4( 10, 30, 0, 2 );

  /* Subcase A: Frameless (empty) 1-RTT packet -> PROTOCOL_VIOLATION */
  {
    slow_test_owned_ep_t srv;
    slow_test_owned_ep_t cli;
    fd_slow_conn_t * cc = conf_pair_up( &srv, &cli, 31U, sip, cip, 50020U, &now );
    fd_slow_conn_t * sc = srv.ep.rec.last_conn;

    uchar buf[ 128 ];
    ulong sz = craft_1rtt_pkt( buf, sizeof(buf), cc, cc->tx_pktnum++, 0U, (int)cc->key_phase, NULL, 0UL, &cc->tx_key );
    FD_TEST( sz > 0UL );
    slow_test_ep_rx_pkt( &srv.ep, cip, 50020U, sip, 8000U, buf, sz, now );
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_CLOSING );
    FD_TEST( sc->close_err_code == FD_SLOW_ERR_PROTOCOL_VIOLATION );
    slow_test_owned_ep_destroy( &cli );
    slow_test_owned_ep_destroy( &srv );
  }

  /* Subcase B: Non-zero reserved bits (0x18) in authenticated 1-RTT -> PROTOCOL_VIOLATION */
  {
    slow_test_owned_ep_t srv;
    slow_test_owned_ep_t cli;
    fd_slow_conn_t * cc = conf_pair_up( &srv, &cli, 33U, sip, cip, 50021U, &now );
    fd_slow_conn_t * sc = srv.ep.rec.last_conn;

    uchar ping[ 1 ] = { FD_SLOW_FRAME_PING };
    uchar buf[ 128 ];
    ulong sz = craft_1rtt_pkt( buf, sizeof(buf), cc, cc->tx_pktnum++, 0x18U, (int)cc->key_phase, ping, 1UL, &cc->tx_key );
    FD_TEST( sz > 0UL );
    slow_test_ep_rx_pkt( &srv.ep, cip, 50021U, sip, 8000U, buf, sz, now );
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_CLOSING );
    FD_TEST( sc->close_err_code == FD_SLOW_ERR_PROTOCOL_VIOLATION );
    slow_test_owned_ep_destroy( &cli );
    slow_test_owned_ep_destroy( &srv );
  }

  /* Subcase B2: Peer key update packet with non-zero reserved bits aborts BEFORE rotation */
  {
    slow_test_owned_ep_t srv;
    slow_test_owned_ep_t cli;
    fd_slow_conn_t * cc = conf_pair_up( &srv, &cli, 37U, sip, cip, 50023U, &now );
    fd_slow_conn_t * sc = srv.ep.rec.last_conn;
    FD_TEST( sc->key_phase == 0U );

    uchar sec1[ 32 ];
    fd_slow_secret_update( sec1, cc->tx_secret );
    fd_slow_key_t k1;
    fd_slow_key_init( &k1, sec1 );
    fd_slow_key_update_pkt( &k1, sec1, cc->tx_key.hp );

    uchar ping[ 1 ] = { FD_SLOW_FRAME_PING };
    uchar buf[ 128 ];
    ulong sz = craft_1rtt_pkt( buf, sizeof(buf), cc, cc->tx_pktnum++, 0x18U, 1, ping, 1UL, &k1 );
    FD_TEST( sz > 0UL );
    slow_test_ep_rx_pkt( &srv.ep, cip, 50023U, sip, 8000U, buf, sz, now );
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_CLOSING );
    FD_TEST( sc->close_err_code == FD_SLOW_ERR_PROTOCOL_VIOLATION );
    FD_TEST( sc->key_phase == 0U );

    fd_slow_key_fini( &k1 );
    fd_slow_key_zero( sec1, sizeof(sec1) );
    slow_test_owned_ep_destroy( &cli );
    slow_test_owned_ep_destroy( &srv );
  }

  /* Subcase C: ACK with largest_acked >= tx_pktnum -> PROTOCOL_VIOLATION */
  {
    slow_test_owned_ep_t srv;
    slow_test_owned_ep_t cli;
    fd_slow_conn_t * cc = conf_pair_up( &srv, &cli, 35U, sip, cip, 50022U, &now );
    fd_slow_conn_t * sc = srv.ep.rec.last_conn;

    fd_slow_ack_range_t bogus = { .lo = sc->tx_pktnum + 10UL, .hi = sc->tx_pktnum + 10UL };
    uchar ack_f[ 32 ];
    ulong asz = fd_slow_enc_ack( ack_f, sizeof(ack_f), &bogus, 1UL, 0UL );
    FD_TEST( asz > 0UL );

    uchar buf[ 128 ];
    ulong sz = craft_1rtt_pkt( buf, sizeof(buf), cc, cc->tx_pktnum++, 0U, (int)cc->key_phase, ack_f, asz, &cc->tx_key );
    FD_TEST( sz > 0UL );
    slow_test_ep_rx_pkt( &srv.ep, cip, 50022U, sip, 8000U, buf, sz, now );
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_CLOSING );
    FD_TEST( sc->close_err_code == FD_SLOW_ERR_PROTOCOL_VIOLATION );
    slow_test_owned_ep_destroy( &cli );
    slow_test_owned_ep_destroy( &srv );
  }
}

/* Conformance 4: Consecutive peer Key Updates & forged Key Phase bit */

FD_UNIT_TEST( conf_consecutive_peer_key_update_and_forged_phase ) {
  long now = 40000000000L;
  uint sip = slow_test_ip4( 10, 40, 0, 1 );
  uint cip = slow_test_ip4( 10, 40, 0, 2 );

  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  fd_slow_conn_t * cc = conf_pair_up( &srv, &cli, 41U, sip, cip, 50030U, &now );
  fd_slow_conn_t * sc = srv.ep.rec.last_conn;

  /* 1. Forged 1-RTT packet with bad tag -> MUST NOT rotate keys */
  uchar d[ 16 ] = "probe-msg-12345";
  FD_TEST( slow_test_ep_send_dgram( &cli.ep, cc, d, 16UL, NULL, now ) == SLOW_TEST_SEND_OK );
  slow_test_pkt_t p;
  FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &p ) );
  p.buf[ p.sz - 1UL ] ^= 0xffU;
  slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  FD_TEST( sc->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( sc->key_phase == 0U );
  FD_TEST( sc->rx_aead_fail_cnt == 1UL );

  /* 2. Legitimate first peer Key Update (phase 0 -> 1) */
  uchar sec1[ 32 ];
  uchar sec2[ 32 ];
  fd_slow_secret_update( sec1, cc->tx_secret );
  fd_slow_secret_update( sec2, sec1 );
  fd_slow_key_t k1;
  fd_slow_key_t k2;
  fd_slow_key_init( &k1, sec1 );
  fd_slow_key_update_pkt( &k1, sec1, cc->tx_key.hp );
  fd_slow_key_init( &k2, sec2 );
  fd_slow_key_update_pkt( &k2, sec2, cc->tx_key.hp );

  uchar ping[ 1 ] = { FD_SLOW_FRAME_PING };
  uchar buf1[ 128 ];
  uchar buf2[ 128 ];
  ulong sz1 = craft_1rtt_pkt( buf1, sizeof(buf1), cc, cc->tx_pktnum++, 0U, 1, ping, 1UL, &k1 );
  FD_TEST( sz1 > 0UL );
  slow_test_ep_rx_pkt( &srv.ep, cip, 50030U, sip, 8000U, buf1, sz1, now );
  FD_TEST( sc->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( sc->key_phase == 1U );
  FD_TEST( sc->key_update_in_flight == 1U );

  /* 3. Second consecutive peer Key Update -> KEY_UPDATE_ERROR */
  ulong sz2 = craft_1rtt_pkt( buf2, sizeof(buf2), cc, cc->tx_pktnum++, 0U, 0, ping, 1UL, &k2 );
  FD_TEST( sz2 > 0UL );
  slow_test_ep_rx_pkt( &srv.ep, cip, 50030U, sip, 8000U, buf2, sz2, now );
  FD_TEST( sc->state == FD_SLOW_CONN_STATE_CLOSING );
  FD_TEST( sc->close_err_code == FD_SLOW_ERR_KEY_UPDATE_ERROR );
  FD_TEST( srv.ep.metrics.key_update_err_cnt == 1UL );

  fd_slow_key_fini( &k1 );
  fd_slow_key_fini( &k2 );
  fd_slow_key_zero( sec1, sizeof(sec1) );
  fd_slow_key_zero( sec2, sizeof(sec2) );
  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

/* Conformance 5: CRYPTO overflow, illegal frames, idle timeout, 2^52 AEAD limit */

FD_UNIT_TEST( conf_crypto_overflow_illegal_frames_idle_and_aead_intg ) {
  long now = 50000000000L;
  uint sip = slow_test_ip4( 10, 50, 0, 1 );
  uint cip = slow_test_ip4( 10, 50, 0, 2 );

  /* Subcase A: CRYPTO buffer overflow -> CRYPTO_BUFFER_EXCEEDED */
  {
    slow_test_owned_ep_t srv;
    slow_test_owned_ep_t cli;
    conf_init( &srv, 1, 0, 51U, now );
    conf_init( &cli, 0, 0, 52U, now );
    fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 50040U, NULL, now );
    slow_test_pkt_t p;
    FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &p ) );
    slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
    slow_test_ep_service( &srv.ep, now );

    fd_slow_hs_t * shs = &srv.ep.hs_pool[ 0 ];
    FD_TEST( shs->active );
    uchar dummy[ 8 ] = {1,2,3,4,5,6,7,8};
    FD_TEST( fd_slow_tls_hs_rx( &shs->tls, FD_SLOW_ENC_INITIAL, FD_SLOW_CRYPTO_RX_MAX, dummy, 8UL ) == -1 );
    FD_TEST( shs->tls.err_code == FD_SLOW_ERR_CRYPTO_BUFFER_EXCEEDED );
    (void)cc;
    slow_test_owned_ep_destroy( &cli );
    slow_test_owned_ep_destroy( &srv );
  }

  /* Subcase B: Server rejects 1-RTT NEW_TOKEN, HANDSHAKE_DONE, and 1-RTT CRYPTO */
  uchar illegal_frames[ 3 ][ 8 ] = {
    { FD_SLOW_FRAME_NEW_TOKEN, 0x01U, 0xaaU },
    { FD_SLOW_FRAME_HANDSHAKE_DONE },
    { FD_SLOW_FRAME_CRYPTO, 0x00U, 0x04U, 0x18U, 0x00U, 0x00U, 0x00U }
  };
  ulong illegal_sz[ 3 ] = { 3UL, 1UL, 7UL };
  ulong expected_err[ 3 ] = {
    FD_SLOW_ERR_PROTOCOL_VIOLATION,
    FD_SLOW_ERR_PROTOCOL_VIOLATION,
    FD_SLOW_ERR_CRYPTO_BASE + FD_TLS_ALERT_UNEXPECTED_MESSAGE
  };

  for( uint k=0U; k<3U; k++ ) {
    slow_test_owned_ep_t srv;
    slow_test_owned_ep_t cli;
    fd_slow_conn_t * cc = conf_pair_up( &srv, &cli, 60U + k*2U, sip, cip, (ushort)(50050U + k), &now );
    fd_slow_conn_t * sc = srv.ep.rec.last_conn;

    uchar buf[ 128 ];
    ulong sz = craft_1rtt_pkt( buf, sizeof(buf), cc, cc->tx_pktnum++, 0U, (int)cc->key_phase,
                               illegal_frames[ k ], illegal_sz[ k ], &cc->tx_key );
    FD_TEST( sz > 0UL );
    slow_test_ep_rx_pkt( &srv.ep, cip, (ushort)(50050U + k), sip, 8000U, buf, sz, now );
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_CLOSING );
    FD_TEST( sc->close_err_code == expected_err[ k ] );
    slow_test_owned_ep_destroy( &cli );
    slow_test_owned_ep_destroy( &srv );
  }

  /* Subcase C: Client 1-RTT CRYPTO post-handshake state machine */
  {
    fd_slow_post_hs_t st = {0};
    int skip = 0;
    uchar nst_full[ 8 ] = { 0x04U, 0x00U, 0x00U, 0x04U, 0xaaU, 0xbbU, 0xccU, 0xddU };
    FD_TEST( fd_slow_tls_rx_1rtt_crypto( &st, 0, 0UL, nst_full, 2UL, &skip ) == FD_SLOW_ERR_NO_ERROR );
    FD_TEST( !skip );
    FD_TEST( fd_slow_tls_rx_1rtt_crypto( &st, 0, 2UL, nst_full + 2, 3UL, &skip ) == FD_SLOW_ERR_NO_ERROR );
    FD_TEST( !skip );
    FD_TEST( fd_slow_tls_rx_1rtt_crypto( &st, 0, 5UL, nst_full + 5, 3UL, &skip ) == FD_SLOW_ERR_NO_ERROR );
    FD_TEST( !skip );
    FD_TEST( st.rx_off == 8UL );
    FD_TEST( st.remaining == 0U );
    FD_TEST( st.hdr_used == 0U );

    fd_slow_post_hs_t st2 = {0};
    uchar packed[ 13 ] = {
      0x04U, 0x00U, 0x00U, 0x04U, 0x11U, 0x22U, 0x33U, 0x44U,
      0x18U, 0x00U, 0x00U, 0x01U, 0x00U
    };
    FD_TEST( fd_slow_tls_rx_1rtt_crypto( &st2, 0, 0UL, packed, sizeof(packed), &skip ) ==
             FD_SLOW_ERR_CRYPTO_BASE + FD_TLS_ALERT_UNEXPECTED_MESSAGE );
  }

  /* Subcase C2: static RX stream ID and per-stream data limits */
  {
    fd_slow_conn_t c;
    fd_slow_conn_init( &c, 0U, 1UL, cip, 1000U, sip, 8000U, 1, 6000UL, 4096UL, 8UL, 0UL, 30000000000L, now );
    FD_TEST( fd_slow_conn_rx_stream_check( &c, (7UL << 2) | 2UL, 0UL, 4096UL ) == FD_SLOW_ERR_NO_ERROR );
    FD_TEST( fd_slow_conn_rx_stream_check( &c, (8UL << 2) | 2UL, 0UL,    1UL ) == FD_SLOW_ERR_STREAM_LIMIT_ERROR );
    FD_TEST( fd_slow_conn_rx_stream_check( &c, (6UL << 2) | 2UL, 0UL, 4097UL ) == FD_SLOW_ERR_FLOW_CONTROL_ERROR );
    FD_TEST( fd_slow_conn_rx_stream_check( &c, (6UL << 2) | 2UL, 4096UL, 1UL ) == FD_SLOW_ERR_FLOW_CONTROL_ERROR );
    FD_TEST( fd_slow_conn_rx_stream_check( &c, (6UL << 2) | 2UL, 4095UL, 1UL ) == FD_SLOW_ERR_NO_ERROR );
    FD_TEST( fd_slow_conn_rx_stream_check( &c, (6UL << 2) | 3UL, 0UL,    1UL ) == FD_SLOW_ERR_STREAM_STATE_ERROR );
    FD_TEST( fd_slow_conn_rx_stream_check( &c, (6UL << 2) | 0UL, 0UL,    1UL ) == FD_SLOW_ERR_STREAM_LIMIT_ERROR );
  }

  /* Subcase D: Idle timeout & connection-wide 2^52 RX AEAD integrity limit */
  {
    slow_test_owned_ep_t srv;
    slow_test_owned_ep_t cli;
    fd_slow_conn_t * cc = conf_pair_up( &srv, &cli, 71U, sip, cip, 50060U, &now );
    fd_slow_conn_t * sc = srv.ep.rec.last_conn;

    sc->rx_aead_fail_cnt = FD_SLOW_AEAD_INTG_LIMIT - 1UL;
    uchar d[ 16 ] = "aead-limit-test";
    FD_TEST( slow_test_ep_send_dgram( &cli.ep, cc, d, 16UL, NULL, now ) == SLOW_TEST_SEND_OK );
    slow_test_pkt_t p;
    FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &p ) );
    p.buf[ p.sz - 1UL ] ^= 0x55U;
    slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_CLOSING );
    FD_TEST( sc->close_err_code == FD_SLOW_ERR_AEAD_LIMIT_REACHED );
    FD_TEST( srv.ep.metrics.aead_limit_err_cnt == 1UL );

    now += 3000000000L;
    slow_test_ep_service( &cli.ep, now );
    FD_TEST( cli.ep.rec.conn_final_cnt == 1UL );
    FD_TEST( cli.ep.metrics.conn_timeout_cnt == 1UL );
    FD_TEST( cli.ep.metrics.conn_active_cnt == 0UL );

    slow_test_owned_ep_destroy( &cli );
    slow_test_owned_ep_destroy( &srv );
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_unit_tests( argc, argv );
  fd_halt();
  return 0;
}
