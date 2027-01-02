#include "test_slow_harness.h"
#include "../../ballet/siphash13/fd_siphash13.h"
#include "../../util/fd_util.h"
#include "../../util/tmpl/fd_unit_test.c"

/* Test 1: Full handshake + uni-stream + RFC 9221 DATAGRAM + close ****/

FD_UNIT_TEST( full_handshake_stream_dgram_and_close ) {
  long now = 1000000000L;

  slow_test_cfg_t srv_cfg = {
    .is_server                   = 1,
    .retry_enabled               = 0,
    .conn_cnt                    = 8U,
    .handshake_cnt               = 4U,
    .max_dgram_frame_sz          = 1200UL,
    .initial_max_streams_uni     = 16UL,
    .initial_max_data            = 65536UL,
    .initial_max_stream_data_uni = 4096UL
  };
  slow_test_cfg_t cli_cfg = {
    .is_server                   = 0,
    .conn_cnt                    = 8U,
    .handshake_cnt               = 4U,
    .max_dgram_frame_sz          = 1200UL,
    .initial_max_streams_uni     = 16UL,
    .initial_max_data            = 65536UL,
    .initial_max_stream_data_uni = 4096UL
  };

  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &srv_cfg, 101U, now );
  slow_test_owned_ep_create( &cli, &cli_cfg, 202U, now );

  uint srv_ip = slow_test_ip4( 10, 0, 0, 1 );
  uint cli_ip = slow_test_ip4( 10, 0, 0, 2 );

  fd_slow_conn_t * cconn = slow_test_ep_connect( &cli.ep, srv_ip, 8000U, cli_ip, 50001U, srv.sign->public_key, now );
  FD_TEST( cconn );
  slow_test_pump_pair( &cli, &srv, &now, 16UL );

  FD_TEST( cli.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( srv.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( cconn->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( srv.ep.rec.last_conn );
  FD_TEST( srv.ep.rec.last_conn->state == FD_SLOW_CONN_STATE_ACTIVE );

  /* Server frees HS immediately; client frees HS upon HANDSHAKE_DONE */
  FD_TEST( srv.ep.rec.last_conn->hs_idx == FD_SLOW_IDX_NULL );
  FD_TEST( srv.ep.metrics.hs_active_cnt == 0UL );
  FD_TEST( cconn->hs_confirmed == 1U );
  FD_TEST( cconn->hs_idx == FD_SLOW_IDX_NULL );
  FD_TEST( cli.ep.metrics.hs_active_cnt == 0UL );

  /* Send uni-stream from client -> server */
  uchar msg[ 500 ];
  for( ulong i=0UL; i<sizeof(msg); i++ ) msg[ i ] = (uchar)(i * 7U + 3U);
  ulong sid = 0UL;
  ulong pn  = 0UL;
  FD_TEST( slow_test_ep_send_uni_stream( &cli.ep, cconn, &sid, msg, sizeof(msg), 1, &pn, now ) == SLOW_TEST_SEND_OK );
  FD_TEST( sid == 2UL );

  /* Send chunked multi-frame uni-stream */
  ulong sid2 = 0UL;
  ulong pn2  = 0UL;
  FD_TEST( slow_test_ep_send_uni_stream( &cli.ep, cconn, &sid2, msg, 200UL, 0, &pn2, now ) == SLOW_TEST_SEND_OK );
  FD_TEST( sid2 == 6UL );
  FD_TEST( slow_test_ep_send_stream_frame( &cli.ep, cconn, sid2, 200UL, msg + 200UL, 300UL, 1, 0, &pn2, now ) == SLOW_TEST_SEND_OK );

  /* Advance past delayed ACK so server emits ACK */
  slow_test_pump_pair( &cli, &srv, &now, 4UL );
  now += 30000000L;
  slow_test_ep_service( &srv.ep, now );
  slow_test_pump_pair( &cli, &srv, &now, 4UL );

  FD_TEST( srv.ep.rec.stream_rx_cnt == 3UL );
  FD_TEST( srv.ep.rec.stream_rx_bytes == 1000UL );
  FD_TEST( memcmp( srv.ep.rec.stream_buf, msg, sizeof(msg) ) == 0 );
  FD_TEST( cli.ep.rec.ack_range_cnt >= 1UL );
  FD_TEST( cli.ep.rec.pkt_acked_cnt >= 3UL );

  /* RFC 9221 DATAGRAM bidirectional TX/RX */
  uchar vote[ 128 ];
  for( ulong i=0UL; i<sizeof(vote); i++ ) vote[ i ] = (uchar)(0xa5U ^ i);
  ulong dpn = 0UL;
  FD_TEST( slow_test_ep_send_dgram( &cli.ep, cconn, vote, sizeof(vote), &dpn, now ) == SLOW_TEST_SEND_OK );
  FD_TEST( slow_test_ep_send_dgram( &srv.ep, srv.ep.rec.last_conn, vote, 64UL, NULL, now ) == SLOW_TEST_SEND_OK );
  slow_test_pump_pair( &cli, &srv, &now, 4UL );

  FD_TEST( srv.ep.rec.dgram_rx_cnt == 1UL );
  FD_TEST( srv.ep.rec.dgram_rx_bytes == 128UL );
  FD_TEST( memcmp( srv.ep.rec.last_dgram, vote, 128UL ) == 0 );
  FD_TEST( cli.ep.rec.dgram_rx_cnt == 1UL );
  FD_TEST( cli.ep.rec.dgram_rx_bytes == 64UL );
  FD_TEST( memcmp( cli.ep.rec.last_dgram, vote, 64UL ) == 0 );

  /* Clean close + draining */
  slow_test_ep_close_conn( &cli.ep, cconn, 0UL, 1, now );
  slow_test_pump_pair( &cli, &srv, &now, 4UL );
  FD_TEST( srv.ep.rec.last_conn->state == FD_SLOW_CONN_STATE_DRAINING );
  now += 4000000000L;
  slow_test_ep_service( &cli.ep, now );
  slow_test_ep_service( &srv.ep, now );
  FD_TEST( cli.ep.rec.conn_final_cnt == 1UL );
  FD_TEST( srv.ep.rec.conn_final_cnt == 1UL );
  FD_TEST( cli.ep.metrics.conn_active_cnt == 0UL );
  FD_TEST( srv.ep.metrics.conn_active_cnt == 0UL );
  FD_TEST( fd_wheel_cnt( &cli.ep.wheel ) == 0UL );
  FD_TEST( fd_wheel_cnt( &srv.ep.wheel ) == 0UL );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

/* Test 2: Retry ON + mTLS + pinned pubkey mismatch + ALPN mismatch ***/

FD_UNIT_TEST( retry_mtls_pinning_and_alpn ) {
  long now = 2000000000L;

  slow_test_cfg_t srv_cfg = {
    .is_server          = 1,
    .retry_enabled      = 1,
    .req_client_cert    = 1,
    .conn_cnt           = 8U,
    .handshake_cnt      = 4U,
    .max_dgram_frame_sz = 1200UL
  };
  srv_cfg.alpn_sz = fd_slow_alpn_from_cstr( srv_cfg.alpn, sizeof(srv_cfg.alpn), "alpenglow-v1" );

  slow_test_cfg_t cli_cfg = {
    .is_server          = 0,
    .has_client_cert    = 1,
    .conn_cnt           = 8U,
    .handshake_cnt      = 4U,
    .max_dgram_frame_sz = 1200UL
  };
  cli_cfg.alpn_sz = fd_slow_alpn_from_cstr( cli_cfg.alpn, sizeof(cli_cfg.alpn), "alpenglow-v1" );

  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &srv_cfg, 301U, now );
  slow_test_owned_ep_create( &cli, &cli_cfg, 302U, now );

  uint srv_ip = slow_test_ip4( 10, 1, 0, 1 );
  uint cli_ip = slow_test_ip4( 10, 1, 0, 2 );

  fd_slow_conn_t * cconn = slow_test_ep_connect( &cli.ep, srv_ip, 9000U, cli_ip, 41000U, srv.sign->public_key, now );
  FD_TEST( cconn );
  slow_test_pump_pair( &cli, &srv, &now, 20UL );

  FD_TEST( srv.ep.metrics.conn_retry_cnt == 2UL ); /* one per ClientHello packet */
  FD_TEST( cli.ep.metrics.conn_retry_cnt == 1UL );
  FD_TEST( cli.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( srv.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( srv.ep.rec.has_peer_pubkey );
  FD_TEST( memcmp( srv.ep.rec.peer_pubkey, cli.sign->public_key, 32UL ) == 0 );
  FD_TEST( cli.ep.rec.has_peer_pubkey );
  FD_TEST( memcmp( cli.ep.rec.peer_pubkey, srv.sign->public_key, 32UL ) == 0 );

  /* Retry + HS confirm + HANDSHAKE_DONE ACK leaves bytes_in_flight == 0 */
  now += 30000000L;
  slow_test_ep_service( &cli.ep, now );
  slow_test_pump_pair( &cli, &srv, &now, 4UL );
  FD_TEST( cconn->hs_confirmed == 1U );
  FD_TEST( cconn->cc.bytes_in_flight == 0UL );
  FD_TEST( srv.ep.rec.last_conn->cc.bytes_in_flight == 0UL );

  /* Verify UID helpers, byte metrics, identity hot-swap */
  ulong uid = fd_slow_conn_uid( srv.ep.rec.last_conn );
  FD_TEST( &srv.ep.conn_pool[ fd_slow_conn_uid_idx( uid ) ] == srv.ep.rec.last_conn );
  FD_TEST( (uint)( uid >> 32 ) == srv.ep.rec.last_conn->conn_gen );
  FD_TEST( srv.ep.metrics.pkt_rx_byte_cnt > 0UL );
  FD_TEST( srv.ep.metrics.pkt_tx_byte_cnt > 0UL );
  FD_TEST( cli.ep.metrics.pkt_rx_byte_cnt > 0UL );
  FD_TEST( cli.ep.metrics.pkt_tx_byte_cnt > 0UL );
  uchar new_id[ 32 ];
  fd_memset( new_id, 0x77, 32UL );
  slow_test_ep_set_identity_pubkey( &cli.ep, new_id );
  FD_TEST( memcmp( cli.ep.tls->tls.cert_public_key, new_id, 32UL ) == 0 );
  slow_test_ep_set_identity_pubkey( &cli.ep, cli.sign->public_key );

  /* Client pinning wrong server pubkey MUST fail handshake */
  uchar wrong_pk[ 32 ];
  fd_memset( wrong_pk, 0x42, 32UL );
  fd_slow_conn_t * bad_pin = slow_test_ep_connect( &cli.ep, srv_ip, 9000U, cli_ip, 41001U, wrong_pk, now );
  FD_TEST( bad_pin );
  slow_test_pump_pair( &cli, &srv, &now, 20UL );
  FD_TEST( cli.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( bad_pin->state == FD_SLOW_CONN_STATE_CLOSING || bad_pin->state == FD_SLOW_CONN_STATE_DRAINING );

  /* ALPN mismatch MUST fail handshake */
  slow_test_owned_ep_t bad_alpn_cli;
  slow_test_cfg_t bad_cfg = { .is_server = 0, .has_client_cert = 1, .conn_cnt = 8U, .handshake_cnt = 4U };
  bad_cfg.alpn_sz = fd_slow_alpn_from_cstr( bad_cfg.alpn, sizeof(bad_cfg.alpn), "wrong-proto" );
  slow_test_owned_ep_create( &bad_alpn_cli, &bad_cfg, 303U, now );
  fd_slow_conn_t * ac = slow_test_ep_connect( &bad_alpn_cli.ep, srv_ip, 9000U, cli_ip, 41002U, NULL, now );
  FD_TEST( ac );
  slow_test_pump_pair( &bad_alpn_cli, &srv, &now, 20UL );
  FD_TEST( bad_alpn_cli.ep.rec.hs_complete_cnt == 0UL );
  FD_TEST( srv.ep.rec.hs_complete_cnt == 1UL );

  slow_test_owned_ep_destroy( &bad_alpn_cli );
  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

/* Test 3: Packet loss, PTO retransmission & out-of-order delivery ****/

FD_UNIT_TEST( packet_loss_pto_retransmit_and_ooo ) {
  long now = 3000000000L;
  slow_test_cfg_t srv_cfg = { .is_server = 1, .retry_enabled = 0, .conn_cnt = 8U, .handshake_cnt = 4U };
  slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U };

  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &srv_cfg, 401U, now );
  slow_test_owned_ep_create( &cli, &cli_cfg, 402U, now );

  /* Drop both packets of client's first ClientHello flight -> PTO recovers */
  cli.tx_q.drop_next_mask = 3UL;

  uint srv_ip = slow_test_ip4( 10, 2, 0, 1 );
  uint cli_ip = slow_test_ip4( 10, 2, 0, 2 );

  fd_slow_conn_t * cconn = slow_test_ep_connect( &cli.ep, srv_ip, 8000U, cli_ip, 42000U, NULL, now );
  FD_TEST( cconn );
  FD_TEST( cli.tx_q.cnt == 0UL );

  long wakeup = slow_test_ep_next_wakeup( &cli.ep );
  FD_TEST( wakeup > now );
  FD_TEST( wakeup < now + 2000000000L );
  now = wakeup + 10000000L;
  slow_test_ep_service( &cli.ep, now );
  FD_TEST( cli.tx_q.cnt >= 1UL );
  FD_TEST( cli.ep.metrics.pkt_retransmissions_cnt >= 1UL );

  slow_test_pump_pair( &cli, &srv, &now, 20UL );
  FD_TEST( cli.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( srv.ep.rec.hs_complete_cnt == 1UL );

  /* Out-of-order 1-RTT delivery */
  uchar d0[ 32 ];
  uchar d1[ 32 ];
  uchar d2[ 32 ];
  fd_memset( d0, 0x10, 32UL );
  fd_memset( d1, 0x20, 32UL );
  fd_memset( d2, 0x30, 32UL );
  FD_TEST( slow_test_ep_send_uni_stream( &cli.ep, cconn, NULL, d0, 32UL, 1, NULL, now ) == SLOW_TEST_SEND_OK );
  FD_TEST( slow_test_ep_send_uni_stream( &cli.ep, cconn, NULL, d1, 32UL, 1, NULL, now ) == SLOW_TEST_SEND_OK );
  FD_TEST( slow_test_ep_send_uni_stream( &cli.ep, cconn, NULL, d2, 32UL, 1, NULL, now ) == SLOW_TEST_SEND_OK );
  FD_TEST( cli.tx_q.cnt == 3UL );

  slow_test_pkt_t p0;
  slow_test_pkt_t p1;
  slow_test_pkt_t p2;
  FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &p0 ) );
  FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &p1 ) );
  FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &p2 ) );

  slow_test_ep_rx_pkt( &srv.ep, p2.src_ip4, p2.src_port, p2.dst_ip4, p2.dst_port, p2.buf, p2.sz, now );
  slow_test_ep_rx_pkt( &srv.ep, p1.src_ip4, p1.src_port, p1.dst_ip4, p1.dst_port, p1.buf, p1.sz, now );
  slow_test_ep_rx_pkt( &srv.ep, p0.src_ip4, p0.src_port, p0.dst_ip4, p0.dst_port, p0.buf, p0.sz, now );
  FD_TEST( srv.ep.rec.stream_rx_cnt == 3UL );
  FD_TEST( srv.ep.rec.stream_rx_bytes == 96UL );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

/* Test 4: Key Update (TX-initiated, peer-initiated, auto 2^23) *******/

FD_UNIT_TEST( key_update_and_aead_auto_rotation ) {
  long now = 4000000000L;
  slow_test_cfg_t srv_cfg = { .is_server = 1, .conn_cnt = 8U, .handshake_cnt = 4U, .max_dgram_frame_sz = 1200UL };
  slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U, .max_dgram_frame_sz = 1200UL };

  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &srv_cfg, 501U, now );
  slow_test_owned_ep_create( &cli, &cli_cfg, 502U, now );

  uint srv_ip = slow_test_ip4( 10, 3, 0, 1 );
  uint cli_ip = slow_test_ip4( 10, 3, 0, 2 );
  fd_slow_conn_t * cconn = slow_test_ep_connect( &cli.ep, srv_ip, 8000U, cli_ip, 43000U, NULL, now );
  slow_test_pump_pair( &cli, &srv, &now, 20UL );
  fd_slow_conn_t * sconn = srv.ep.rec.last_conn;
  FD_TEST( cconn->key_phase == 0U );
  FD_TEST( sconn->key_phase == 0U );

  /* Save pre-update packet for reordered old-phase decryption test */
  uchar old_msg[ 16 ] = "old-phase-msg!!";
  FD_TEST( slow_test_ep_send_dgram( &cli.ep, cconn, old_msg, 16UL, NULL, now ) == SLOW_TEST_SEND_OK );
  slow_test_pkt_t old_pkt;
  FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &old_pkt ) );

  /* Client initiates Key Update (phase 0 -> 1) */
  FD_TEST( slow_test_ep_key_update( &cli.ep, cconn ) == 0 );
  FD_TEST( cconn->key_phase == 1U );
  FD_TEST( cconn->key_update_in_flight == 1U );
  FD_TEST( slow_test_ep_key_update( &cli.ep, cconn ) == -1 );

  uchar new_msg[ 16 ] = "new-phase-msg!!";
  FD_TEST( slow_test_ep_send_dgram( &cli.ep, cconn, new_msg, 16UL, NULL, now ) == SLOW_TEST_SEND_OK );
  slow_test_pump_pair( &cli, &srv, &now, 4UL );
  FD_TEST( sconn->key_phase == 1U );
  FD_TEST( srv.ep.metrics.key_update_rx_cnt == 1UL );
  FD_TEST( srv.ep.rec.dgram_rx_cnt == 1UL );

  /* Reordered old-phase packet decrypts via rx_prev */
  slow_test_ep_rx_pkt( &srv.ep, old_pkt.src_ip4, old_pkt.src_port, old_pkt.dst_ip4, old_pkt.dst_port, old_pkt.buf, old_pkt.sz, now );
  FD_TEST( srv.ep.rec.dgram_rx_cnt == 2UL );
  FD_TEST( sconn->key_phase == 1U );

  /* Flush ACKs so both sides clear key_update_in_flight */
  now += 40000000L;
  slow_test_ep_service( &srv.ep, now );
  slow_test_pump_pair( &cli, &srv, &now, 6UL );
  now += 40000000L;
  slow_test_ep_service( &cli.ep, now );
  slow_test_pump_pair( &cli, &srv, &now, 6UL );
  FD_TEST( cconn->key_update_in_flight == 0U );

  /* RFC 9001 §6.6 automatic key update at 2^23 TX packets */
  cconn->tx_key.aead_cnt = FD_SLOW_AEAD_CONF_LIMIT - 1UL;
  FD_TEST( slow_test_ep_send_dgram( &cli.ep, cconn, new_msg, 16UL, NULL, now ) == SLOW_TEST_SEND_OK );
  FD_TEST( cconn->key_phase == 0U );
  FD_TEST( cli.ep.metrics.key_update_tx_cnt == 2UL );
  slow_test_pump_pair( &cli, &srv, &now, 6UL );
  FD_TEST( sconn->key_phase == 0U );
  FD_TEST( srv.ep.rec.dgram_rx_cnt == 3UL );

  /* Advance past 3*PTO -> rx_prev keys zeroized & discarded */
  now += 4000000000L;
  slow_test_ep_service( &srv.ep, now );
  FD_TEST( sconn->has_rx_prev == 0U );
  uchar zeros[ 16 ] = {0};
  FD_TEST( memcmp( sconn->rx_prev_pkt, zeros, 16UL ) == 0 );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

/* Test 5: DoS: 1-RTT traffic unstarved under Initial flood ***********/

FD_UNIT_TEST( dos_1rtt_priority_under_initial_flood ) {
  long now = 5000000000L;

  slow_test_cfg_t srv_cfg = {
    .is_server             = 1,
    .retry_enabled         = 1,
    .conn_cnt              = 32U,
    .handshake_cnt         = 24U,
    .rx_hs_ring_cnt        = 64UL,
    .rx_init_ring_cnt      = 64UL,
    .max_long_hdr_per_tick = 4UL,
    .max_dgram_frame_sz    = 1200UL
  };
  slow_test_cfg_t cli_cfg = {
    .is_server          = 0,
    .conn_cnt           = 32U,
    .handshake_cnt      = 24U,
    .max_dgram_frame_sz = 1200UL
  };

  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &srv_cfg, 601U, now );
  slow_test_owned_ep_create( &cli, &cli_cfg, 602U, now );

  uint srv_ip = slow_test_ip4( 10, 4, 0, 1 );
  uint cli_ip = slow_test_ip4( 10, 4, 0, 2 );
  fd_slow_conn_t * cconn = slow_test_ep_connect( &cli.ep, srv_ip, 8000U, cli_ip, 44000U, NULL, now );
  slow_test_pump_pair( &cli, &srv, &now, 20UL );
  FD_TEST( cli.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( srv.ep.rec.hs_complete_cnt == 1UL );

  uchar flood_init[ 1200 ];
  fd_memset( flood_init, 0xaa, sizeof(flood_init) );
  flood_init[ 0 ] = 0xc0U;
  FD_STORE( uint, flood_init + 1, fd_uint_bswap( FD_SLOW_QUIC_V1 ) );
  flood_init[ 5 ] = 8U;
  flood_init[ 14 ] = 8U;

  ulong sent_dgrams = 0UL;
  for( ulong i=0UL; i<1000UL; i++ ) {
    uint spoof_ip = slow_test_ip4( 192, 168, (uchar)(i >> 8), (uchar)(i & 0xffU) );
    uint tier = slow_test_ep_rx_pkt( &srv.ep, spoof_ip, (ushort)(10000U + (i & 0x3fffU)),
                                     srv_ip, 8000U, flood_init, sizeof(flood_init), now );
    FD_TEST( tier == FD_SLOW_QOS_TIER_INITIAL );

    if( (i % 20UL) == 0UL ) {
      uchar payload[ 64 ];
      FD_STORE( ulong, payload, sent_dgrams );
      FD_TEST( slow_test_ep_send_dgram( &cli.ep, cconn, payload, sizeof(payload), NULL, now ) == SLOW_TEST_SEND_OK );
      slow_test_pkt_t p;
      FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &p ) );
      uint t1 = slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
      FD_TEST( t1 == FD_SLOW_QOS_TIER_1RTT );
      sent_dgrams++;
      FD_TEST( srv.ep.rec.dgram_rx_cnt == sent_dgrams );
      if( (sent_dgrams % 8UL) == 0UL ) {
        while( slow_test_tx_q_pop( &srv.tx_q, &p ) ) {
          if( p.dst_ip4 == cli_ip ) {
            slow_test_ep_rx_pkt( &cli.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
          }
        }
      }
    }
  }

  FD_TEST( sent_dgrams == 50UL );
  FD_TEST( srv.ep.rec.dgram_rx_cnt == 50UL );
  FD_TEST( srv.ep.qos->metrics.ring_full_cnt[ FD_SLOW_QOS_TIER_INITIAL ] == 1000UL - 64UL );
  ulong drained = slow_test_ep_service_lh( &srv.ep, srv.ep.cfg.max_long_hdr_per_tick, now );
  FD_TEST( drained == 4UL );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

/* Test 6: DoS: Single IPv4 cannot squat handshake slots **************/

FD_UNIT_TEST( dos_per_ip_handshake_squatting ) {
  long now = 6000000000L;

  slow_test_cfg_t srv_cfg = {
    .is_server               = 1,
    .retry_enabled           = 0,
    .conn_cnt                = 32U,
    .handshake_cnt           = 24U,
    .max_hs_per_ip           = 3U,
    .per_ip_evict_min_age_ns = 500000000L,
    .max_long_hdr_per_tick   = 64UL
  };
  slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 32U, .handshake_cnt = 24U };

  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t attacker;
  slow_test_owned_ep_t honest;
  slow_test_owned_ep_create( &srv,      &srv_cfg, 701U, now );
  slow_test_owned_ep_create( &attacker, &cli_cfg, 702U, now );
  slow_test_owned_ep_create( &honest,   &cli_cfg, 703U, now );

  uint srv_ip    = slow_test_ip4( 10, 5, 0, 1 );
  uint bad_ip    = slow_test_ip4( 203, 0, 113, 10 );
  uint honest_ip = slow_test_ip4( 198, 51, 100, 7 );

  for( uint i=0U; i<10U; i++ ) {
    FD_TEST( slow_test_ep_connect( &attacker.ep, srv_ip, 8000U, bad_ip, (ushort)(30000U + i), NULL, now ) );
  }
  slow_test_pkt_t p;
  while( slow_test_tx_q_pop( &attacker.tx_q, &p ) ) {
    slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  }
  slow_test_ep_service( &srv.ep, now );

  FD_TEST( fd_slow_ip_guard_ip_cnt( srv.ep.ip_guard, bad_ip ) == 3U );
  FD_TEST( srv.ep.metrics.hs_active_cnt == 3UL );
  FD_TEST( srv.ep.metrics.hs_err_ip_limit_cnt == 14UL ); /* two ClientHello packets per conn */
  FD_TEST( fd_slow_ip_guard_verify( srv.ep.ip_guard ) == 0 );

  now += 600000000L;
  FD_TEST( slow_test_ep_connect( &attacker.ep, srv_ip, 8000U, bad_ip, 30999U, NULL, now ) );
  while( slow_test_tx_q_pop( &attacker.tx_q, &p ) ) {
    slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  }
  slow_test_ep_service( &srv.ep, now );
  FD_TEST( fd_slow_ip_guard_ip_cnt( srv.ep.ip_guard, bad_ip ) == 3U );
  FD_TEST( srv.ep.metrics.hs_evicted_cnt == 1UL );
  FD_TEST( srv.ep.metrics.hs_active_cnt == 3UL );
  FD_TEST( fd_slow_ip_guard_verify( srv.ep.ip_guard ) == 0 );

  slow_test_tx_q_init( &srv.tx_q );
  fd_slow_conn_t * hc = slow_test_ep_connect( &honest.ep, srv_ip, 8000U, honest_ip, 55000U, NULL, now );
  FD_TEST( hc );
  slow_test_pump_pair( &honest, &srv, &now, 20UL );
  FD_TEST( honest.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( srv.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( hc->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( fd_slow_ip_guard_verify( srv.ep.ip_guard ) == 0 );

  slow_test_owned_ep_destroy( &honest );
  slow_test_owned_ep_destroy( &attacker );
  slow_test_owned_ep_destroy( &srv );
}

/* Test 7: RFC 9000 §8.1 3x Pre-Validation Anti-Amplification *********/

FD_UNIT_TEST( dos_3x_anti_amplification_enforced ) {
  long now = 7000000000L;
  slow_test_cfg_t srv_cfg = {
    .is_server     = 1,
    .retry_enabled = 0,
    .conn_cnt      = 8U,
    .handshake_cnt = 4U,
    .hs_ttl_ns     = 600000000000L
  };
  slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U };

  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &srv_cfg, 801U, now );
  slow_test_owned_ep_create( &cli, &cli_cfg, 802U, now );

  uint srv_ip = slow_test_ip4( 10, 6, 0, 1 );
  uint cli_ip = slow_test_ip4( 10, 6, 0, 2 );

  FD_TEST( slow_test_ep_connect( &cli.ep, srv_ip, 8000U, cli_ip, 45000U, NULL, now ) );
  slow_test_pkt_t p;
  ulong rx_bytes = 0UL;
  while( slow_test_tx_q_pop( &cli.tx_q, &p ) ) {
    rx_bytes += p.sz;
    slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  }
  FD_TEST( rx_bytes == 2400UL );
  slow_test_ep_service( &srv.ep, now );

  for( uint step=0U; step<16U; step++ ) {
    long wu = slow_test_ep_next_wakeup( &srv.ep );
    if( wu == LONG_MAX ) break;
    now = (wu > now ? wu : now) + 20000000L;
    slow_test_ep_service( &srv.ep, now );
    FD_TEST( srv.tx_q.total_tx_bytes <= 3UL * rx_bytes );
  }
  /* Retransmits used up the budget, so further TX is blocked */
  ulong tx_bytes = srv.tx_q.total_tx_bytes;
  FD_TEST( tx_bytes + FD_SLOW_HS_AMP_MIN_PKT_SZ > 3UL * rx_bytes );
  fd_slow_conn_t * sc = &srv.ep.conn_pool[ 0 ];
  srv.ep.hs_pool[ sc->hs_idx ].send_ping |= 1U<<FD_SLOW_ENC_INITIAL;
  slow_test_flush_hs_tx( &srv.ep, sc, now );
  FD_TEST( srv.ep.metrics.amplification_blocked_cnt >= 1UL );
  FD_TEST( srv.tx_q.total_tx_bytes == tx_bytes );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

/* Test 8: Retransmission, key-update, and page-cap regressions *******/

FD_UNIT_TEST( regression_audit_fixes ) {
  long now = 8000000000L;
  uint sip = slow_test_ip4( 10, 7, 0, 1 );
  uint cip = slow_test_ip4( 10, 7, 0, 2 );

  /* 1. Post-Retry Initial retransmission matches odcid_map without Bloom replay */
  {
    slow_test_cfg_t scfg = { .is_server = 1, .retry_enabled = 1, .conn_cnt = 8U, .handshake_cnt = 4U };
    slow_test_cfg_t ccfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U };
    slow_test_owned_ep_t srv;
    slow_test_owned_ep_t cli;
    slow_test_owned_ep_create( &srv, &scfg, 901U, now );
    slow_test_owned_ep_create( &cli, &ccfg, 902U, now );

    fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 46000U, NULL, now );
    FD_TEST( cc );
    slow_test_pkt_t p;
    FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &p ) );
    slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
    slow_test_ep_service( &srv.ep, now );
    FD_TEST( slow_test_tx_q_pop( &srv.tx_q, &p ) );
    slow_test_ep_rx_pkt( &cli.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
    slow_test_ep_service( &cli.ep, now );

    FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &p ) ); /* unretried ClientHello part 2 */
    while( slow_test_tx_q_pop( &cli.tx_q, &p ) ) {
      slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
    }
    slow_test_ep_service( &srv.ep, now );
    slow_test_tx_q_init( &srv.tx_q ); /* drop server Initial+Handshake */

    now = slow_test_ep_next_wakeup( &cli.ep ) + 10000000L;
    slow_test_ep_service( &cli.ep, now );
    FD_TEST( cli.tx_q.cnt >= 1UL );

    slow_test_pump_pair( &cli, &srv, &now, 20UL );
    FD_TEST( srv.ep.metrics.conn_err_retry_replay_cnt == 0UL );
    FD_TEST( cli.ep.rec.hs_complete_cnt == 1UL );
    FD_TEST( srv.ep.rec.hs_complete_cnt == 1UL );
    FD_TEST( cc->cc.bytes_in_flight == 0UL );
    slow_test_owned_ep_destroy( &cli );
    slow_test_owned_ep_destroy( &srv );
  }

  /* 2. Local-initiated Key Update preserves in-flight peer old-phase packets */
  {
    slow_test_cfg_t scfg = { .is_server = 1, .conn_cnt = 8U, .handshake_cnt = 4U, .max_dgram_frame_sz = 1200UL };
    slow_test_cfg_t ccfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U, .max_dgram_frame_sz = 1200UL };
    slow_test_owned_ep_t srv;
    slow_test_owned_ep_t cli;
    slow_test_owned_ep_create( &srv, &scfg, 903U, now );
    slow_test_owned_ep_create( &cli, &ccfg, 904U, now );

    fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 46001U, NULL, now );
    slow_test_pump_pair( &cli, &srv, &now, 20UL );
    fd_slow_conn_t * sc = srv.ep.rec.last_conn;

    FD_TEST( slow_test_ep_key_update( &cli.ep, cc ) == 0 );
    FD_TEST( cc->key_phase == 1U );
    FD_TEST( cc->key_phase_first_rx_pn == FD_SLOW_PN_NONE );

    uchar msg[ 16 ] = "inflight-old-kp";
    FD_TEST( slow_test_ep_send_dgram( &srv.ep, sc, msg, 16UL, NULL, now ) == SLOW_TEST_SEND_OK );
    FD_TEST( slow_test_ep_send_dgram( &srv.ep, sc, msg, 16UL, NULL, now ) == SLOW_TEST_SEND_OK );
    slow_test_pkt_t p;
    while( slow_test_tx_q_pop( &srv.tx_q, &p ) ) {
      slow_test_ep_rx_pkt( &cli.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
    }
    FD_TEST( cli.ep.rec.dgram_rx_cnt == 2UL );
    FD_TEST( cc->key_phase == 1U );
    FD_TEST( cc->key_phase_first_rx_pn == FD_SLOW_PN_NONE );

    FD_TEST( slow_test_ep_send_dgram( &cli.ep, cc, msg, 16UL, NULL, now ) == SLOW_TEST_SEND_OK );
    slow_test_pump_pair( &cli, &srv, &now, 4UL );
    FD_TEST( sc->key_phase == 1U );
    FD_TEST( slow_test_ep_send_dgram( &srv.ep, sc, msg, 16UL, NULL, now ) == SLOW_TEST_SEND_OK );
    slow_test_pump_pair( &cli, &srv, &now, 4UL );
    FD_TEST( cli.ep.rec.dgram_rx_cnt == 3UL );
    FD_TEST( cc->key_phase_first_rx_pn != FD_SLOW_PN_NONE );
    slow_test_owned_ep_destroy( &cli );
    slow_test_owned_ep_destroy( &srv );
  }

  /* 3. Inflight page cap, bytes_in_flight accounting, and arg validation */
  {
    slow_test_cfg_t scfg = { .is_server = 1, .conn_cnt = 4U, .handshake_cnt = 2U, .max_inflight_pages_per_conn = 1U, .max_dgram_frame_sz = 1200UL };
    slow_test_cfg_t ccfg = { .is_server = 0, .conn_cnt = 4U, .handshake_cnt = 2U, .max_inflight_pages_per_conn = 1U, .max_dgram_frame_sz = 1200UL };
    slow_test_owned_ep_t srv;
    slow_test_owned_ep_t cli;
    slow_test_owned_ep_create( &srv, &scfg, 905U, now );
    slow_test_owned_ep_create( &cli, &ccfg, 906U, now );

    fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 46002U, NULL, now );
    slow_test_pump_pair( &cli, &srv, &now, 20UL );
    FD_TEST( cc->cc.bytes_in_flight == 0UL );

    uchar small[ 8 ] = {1,2,3,4,5,6,7,8};
    FD_TEST( slow_test_ep_send_stream_frame( &cli.ep, cc, 2UL, 0UL, small, ULONG_MAX - 10UL, 1, 0, NULL, now ) == SLOW_TEST_SEND_ERR_INVAL );
    FD_TEST( slow_test_ep_send_dgram( &cli.ep, cc, small, ULONG_MAX - 10UL, NULL, now ) == SLOW_TEST_SEND_ERR_INVAL );
    FD_TEST( slow_test_ep_send_stream_frame( &cli.ep, cc, 3UL, 0UL, small, 8UL, 1, 0, NULL, now ) == SLOW_TEST_SEND_ERR_INVAL );
    FD_TEST( slow_test_ep_send_stream_frame( &cli.ep, cc, 0UL, 0UL, small, 8UL, 1, 0, NULL, now ) == SLOW_TEST_SEND_ERR_INVAL );
    FD_TEST( slow_test_ep_send_stream_frame( &cli.ep, cc, (cc->tx_max_streams_uni << 2) | 2UL, 0UL, small, 8UL, 1, 0, NULL, now ) == SLOW_TEST_SEND_ERR_FLOW_CTRL );

    for( uint i=0U; i<FD_SLOW_INFLIGHT_PAGE_ELE_CNT; i++ ) {
      FD_TEST( slow_test_ep_send_dgram( &cli.ep, cc, small, 8UL, NULL, now ) == SLOW_TEST_SEND_OK );
    }
    ulong bif_before = cc->cc.bytes_in_flight;
    FD_TEST( slow_test_ep_send_dgram( &cli.ep, cc, small, 8UL, NULL, now ) == SLOW_TEST_SEND_ERR_TX_FULL );
    FD_TEST( cc->cc.bytes_in_flight == bif_before );

    slow_test_pump_pair( &cli, &srv, &now, 6UL );
    now += 40000000L;
    slow_test_ep_service( &srv.ep, now );
    slow_test_pump_pair( &cli, &srv, &now, 6UL );
    FD_TEST( cc->cc.bytes_in_flight == 0UL );
    FD_TEST( cc->inflight_page_cnt == 0U );
    slow_test_owned_ep_destroy( &cli );
    slow_test_owned_ep_destroy( &srv );
  }

  /* 4. Immediate close on new server conn aborts handshake */
  {
    slow_test_cfg_t scfg = { .is_server = 1, .conn_cnt = 4U, .handshake_cnt = 2U };
    slow_test_cfg_t ccfg = { .is_server = 0, .conn_cnt = 4U, .handshake_cnt = 2U };
    slow_test_owned_ep_t srv;
    slow_test_owned_ep_t cli;
    slow_test_owned_ep_create( &srv, &scfg, 907U, now );
    slow_test_owned_ep_create( &cli, &ccfg, 908U, now );
    srv.ep.ban_on_new = 1;

    FD_TEST( slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 46003U, NULL, now ) );
    slow_test_pump_pair( &cli, &srv, &now, 10UL );
    FD_TEST( srv.ep.rec.conn_new_cnt == 1UL );
    FD_TEST( srv.ep.rec.hs_complete_cnt == 0UL );
    FD_TEST( cli.ep.rec.hs_complete_cnt == 0UL );
    slow_test_owned_ep_destroy( &cli );
    slow_test_owned_ep_destroy( &srv );
  }
}

/* Test 9: Stack-only single-connection client ************************/

FD_UNIT_TEST( stack_only_minimal_client ) {
  long now = 9000000000L;
  uint sip = slow_test_ip4( 10, 9, 0, 1 );
  uint cip = slow_test_ip4( 10, 9, 0, 2 );

  /* Standard server */
  slow_test_cfg_t scfg = { .is_server = 1, .retry_enabled = 1, .conn_cnt = 4U, .handshake_cnt = 2U, .max_dgram_frame_sz = 1200UL };
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_create( &srv, &scfg, 950U, now );

  /* Client state on the stack, without qos, ip_guard, retry, or wheel */
  fd_chacha_rng_t rng[ 1 ];
  FD_TEST( fd_chacha_rng_join( fd_chacha_rng_new( rng, FD_CHACHA_RNG_MODE_SHIFT ) ) == rng );
  uchar seed[ 32 ] = { 42 };
  fd_chacha_rng_init( rng, seed, FD_CHACHA_RNG_ALGO_CHACHA20 );

  uchar alpn[ 32 ];
  ulong alpn_sz = fd_slow_alpn_from_cstr( alpn, sizeof(alpn), "solana-tpu" );
  fd_slow_tls_cfg_t tcfg;
  fd_memset( &tcfg, 0, sizeof(tcfg) );
  tcfg.rng     = rng;
  tcfg.alpn    = alpn;
  tcfg.alpn_sz = alpn_sz;
  fd_slow_tls_t tls;
  FD_TEST( fd_slow_tls_init( &tls, &tcfg ) == &tls );

  fd_slow_conn_t conn = {0};
  fd_slow_hs_t   hs;
  ulong our_cid = 0x123456789abcdef0UL;
  uchar odcid[ 8 ] = { 1,2,3,4,5,6,7,8 };
  fd_slow_conn_init( &conn, our_cid, sip, 8000U, cip, 51234U,
                     &(fd_slow_conn_cfg_t){ 0, 65536UL, 4096UL, 16UL, 1200UL, 30000000000L, 3000000000L }, now );
  FD_TEST( fd_slow_hs_client_init( &conn, &hs, &tls, odcid, NULL, 25000000L, now ) == 0 );

  void * pool_mem = aligned_alloc( fd_slow_inflight_pool_align(), fd_slow_inflight_pool_footprint( 4UL ) );
  FD_TEST( pool_mem );
  fd_slow_inflight_page_t * pool = fd_slow_inflight_pool_join( fd_slow_inflight_pool_new( pool_mem, 4UL ) );
  FD_TEST( pool );

  /* Drive handshake directly on stack buffers */
  uchar tx_buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  for( uint round=0U; round<16U && !conn.hs_confirmed; round++ ) {
    ulong sz;
    while( (sz = fd_slow_hs_tx_pkt( &conn, &hs, tx_buf, sizeof(tx_buf), pool, 2U, now, NULL )) > 0UL ) {
      slow_test_ep_rx_pkt( &srv.ep, cip, 51234U, sip, 8000U, tx_buf, sz, now );
    }
    slow_test_ep_service( &srv.ep, now );
    now += 1000000L;

    slow_test_pkt_t p;
    while( slow_test_tx_q_pop( &srv.tx_q, &p ) ) {
      ulong credit = p.sz;
      fd_slow_coalesce_t cit;
      fd_slow_coalesce_init( &cit, p.buf, p.sz, FD_SLOW_CID_SZ );
      ulong off = 0UL;
      ulong psz = 0UL;
      uint  pt  = 0U;
      while( fd_slow_coalesce_next( &cit, &off, &psz, &pt ) > 0 ) {
        uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
        fd_memcpy( work, p.buf + off, psz );
        if( pt == FD_SLOW_PKT_ONE_RTT ) {
          fd_slow_rx_err_t rx_err = {0};
          fd_slow_rx_pkt_t rx_pkt;
          if( fd_slow_conn_rx_1rtt( &conn, work, psz, now, &rx_pkt, &rx_err ) >= 0 ) {
            fd_slow_frame_iter_t it;
            fd_slow_frame_iter_init( &it, rx_pkt.payload, rx_pkt.payload_sz, FD_SLOW_ENC_APP, 0U );
            fd_slow_frame_t f;
            while( fd_slow_frame_iter_next( &it, &f ) > 0 ) {
              int sk = 0;
              FD_TEST( fd_slow_conn_rx_ctrl_frame( &conn, &f, now, &sk ) == FD_SLOW_ERR_NO_ERROR );
            }
          }
          break;
        }
        fd_slow_rx_err_t err = {0};
        if( pt == FD_SLOW_PKT_RETRY ) {
          /* The server answers both ClientHello packets, only the first Retry counts */
          int first = !hs.retry_token_len;
          if( first ) {
            /* Corrupted Retry tag must return -1 (validation error) */
            uchar bad_retry[ FD_SLOW_UDP_PAYLOAD_MAX ];
            fd_memcpy( bad_retry, work, psz );
            bad_retry[ psz - 1UL ] ^= 0x01U;
            FD_TEST( fd_slow_hs_rx_client_retry( &conn, &hs, bad_retry, psz, pool ) == -1 );
          }
          FD_TEST( fd_slow_hs_rx_client_retry( &conn, &hs, work, psz, pool ) == (first ? 0 : 1) );
        } else if( pt == FD_SLOW_PKT_INITIAL ) {
          fd_slow_long_pkt_t ip;
          FD_TEST( fd_slow_parse_initial( &ip, work, psz ) );
          FD_TEST( fd_slow_hs_rx_initial( &conn, &hs, &ip, work, &credit, pool, now, &err ) == FD_SLOW_RX_OK );
        } else if( pt == FD_SLOW_PKT_HANDSHAKE ) {
          fd_slow_long_pkt_t hp;
          FD_TEST( fd_slow_parse_handshake( &hp, work, psz ) );
          FD_TEST( fd_slow_hs_rx_handshake( &conn, &hs, &hp, work, pool, now, &err ) == FD_SLOW_RX_OK );
        }
      }
    }
  }

  FD_TEST( conn.state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( conn.hs_confirmed == 1U );
  fd_slow_hs_fini( &hs, pool, &conn.cc );

  /* Send one 1-RTT uni-stream directly into stack tx_buf */
  uchar hello[] = "hello-composable-quic!";
  fd_slow_tx_pkt_t pkt;
  FD_TEST( fd_slow_tx_1rtt_begin( &pkt, tx_buf, sizeof(tx_buf), &conn ) );
  FD_TEST( fd_slow_tx_pkt_stream( &pkt, 2UL, 0UL, hello, sizeof(hello), 1, 0 ) > 0UL );
  ulong enc_sz = fd_slow_tx_pkt_finish( &pkt, 0UL );
  FD_TEST( enc_sz > 0UL );
  slow_test_ep_rx_pkt( &srv.ep, cip, 51234U, sip, 8000U, tx_buf, enc_sz, now );
  FD_TEST( srv.ep.rec.stream_rx_cnt == 1UL );
  FD_TEST( memcmp( srv.ep.rec.stream_buf, hello, sizeof(hello) ) == 0 );

  fd_slow_conn_fini( &conn, pool );
  FD_TEST( fd_slow_inflight_pool_free( pool ) == 4UL );
  free( fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( pool ) ) );
  fd_slow_tls_fini( &tls );
  fd_chacha_rng_delete( fd_chacha_rng_leave( rng ) );
  slow_test_owned_ep_destroy( &srv );
}

/* Test 10: Direct-mapped CID table and tag rejection */

FD_UNIT_TEST( cid_direct_map ) {
  enum { N_CONNS = 512U, TBL_CNT = 1024U };

  fd_chacha_rng_t rng[ 1 ];
  FD_TEST( fd_chacha_rng_join( fd_chacha_rng_new( rng, FD_CHACHA_RNG_MODE_SHIFT ) ) == rng );
  uchar seed[ 32 ];
  for( ulong i=0UL; i<32UL; i++ ) seed[ i ] = (uchar)( 0x5aU ^ (i * 13U) );
  fd_chacha_rng_init( rng, seed, FD_CHACHA_RNG_ALGO_CHACHA20 );

  fd_slow_cid_entry_t * tbl   = (fd_slow_cid_entry_t *)aligned_alloc( 64UL, TBL_CNT * sizeof(fd_slow_cid_entry_t) );
  fd_slow_conn_t *      conns = (fd_slow_conn_t *)     aligned_alloc( 64UL, N_CONNS * sizeof(fd_slow_conn_t) );
  ulong                 cids[ N_CONNS ];
  FD_TEST( tbl );
  FD_TEST( conns );
  fd_memset( conns, 0, N_CONNS * sizeof(fd_slow_conn_t) );

  fd_slow_cid_map_t map;
  fd_slow_cid_map_init( &map, tbl, TBL_CNT );
  for( uint i=0U; i<TBL_CNT; i++ ) FD_TEST( tbl[ i ].idx == FD_SLOW_IDX_NULL );

  /* Fill to exact 50% load and measure empirical rejection-sampling draws */
  ulong total_draws = 0UL;
  for( uint i=0U; i<N_CONNS; i++ ) {
    fd_chacha_rng_t probe_rng = *rng;
    FD_TEST( fd_slow_cid_map_alloc( &map, rng, i, &cids[ i ] ) == 0 );
    FD_TEST( cids[ i ] != 0UL );
    uint draws = 0U;
    for( uint t=0U; t<FD_SLOW_CID_ALLOC_MAX_TRIES; t++ ) {
      draws++;
      ulong cand = fd_chacha_rng_ulong( &probe_rng );
      if( cand == cids[ i ] ) break;
    }
    total_draws += (ulong)draws;

    ulong slot = cids[ i ] & (TBL_CNT - 1UL);
    FD_TEST( tbl[ slot ].idx == i );
    FD_TEST( tbl[ slot ].tag == (uint)( cids[ i ] >> 32 ) );

    conns[ i ].conn_idx = i;
    conns[ i ].our_cid  = cids[ i ];
  }

  /* E[tries] filling 0..50% is 2*ln(2) ~= 1.386, strictly <= 2.0 */
  FD_TEST( total_draws <= 2UL * N_CONNS );

  /* Verify exact 50% occupancy and 0 collisions */
  uint occupied = 0U;
  for( uint s=0U; s<TBL_CNT; s++ ) {
    if( tbl[ s ].idx != FD_SLOW_IDX_NULL ) occupied++;
  }
  FD_TEST( occupied == N_CONNS );

  /* Steady-state 50% load churn: 1000 remove + alloc cycles */
  ulong churn_draws = 0UL;
  for( uint k=0U; k<1000U; k++ ) {
    uint victim = k % N_CONNS;
    fd_slow_cid_map_remove( &map, victim, cids[ victim ] );
    FD_TEST( fd_slow_cid_map_query_idx( &map, cids[ victim ] ) == FD_SLOW_IDX_NULL );
    fd_chacha_rng_t probe_rng = *rng;
    FD_TEST( fd_slow_cid_map_alloc( &map, rng, victim, &cids[ victim ] ) == 0 );
    for( uint t=0U; t<FD_SLOW_CID_ALLOC_MAX_TRIES; t++ ) {
      churn_draws++;
      if( fd_chacha_rng_ulong( &probe_rng ) == cids[ victim ] ) break;
    }
    conns[ victim ].our_cid = cids[ victim ];
  }
  /* Steady-state E[tries] at 50% load is 2.0; allow generous 3-sigma headroom */
  FD_TEST( churn_draws <= 2300UL );

  /* Query every active CID via query_idx and query */
  for( uint i=0U; i<N_CONNS; i++ ) {
    FD_TEST( fd_slow_cid_map_query_idx( &map, cids[ i ] ) == i );
    FD_TEST( fd_slow_cid_map_query( &map, conns, cids[ i ] ) == &conns[ i ] );
  }

  /* CIDs that match in slot and tag are told apart by our_cid */
  FD_TEST( fd_slow_cid_map_query( &map, conns, cids[ 0 ] ^ (1UL<<31) ) == NULL );
  conns[ 0 ].our_cid ^= 1UL;
  FD_TEST( fd_slow_cid_map_query_idx( &map, cids[ 0 ] ) == 0U );
  FD_TEST( fd_slow_cid_map_query( &map, conns, cids[ 0 ] ) == NULL );
  conns[ 0 ].our_cid = cids[ 0 ];

  /* Tag rejection on forged DCIDs: 100k random probes + explicit occupied-bucket probe */
  ulong false_idx_hits    = 0UL;
  ulong occupied_tag_rejs = 0UL;
  for( ulong p=0UL; p<100000UL; p++ ) {
    ulong forged = fd_chacha_rng_ulong( rng );
    fd_slow_cid_entry_t e = tbl[ forged & (TBL_CNT - 1UL) ];
    if( e.idx != FD_SLOW_IDX_NULL && conns[ e.idx ].our_cid == forged ) continue;
    uint res = fd_slow_cid_map_query_idx( &map, forged );
    if( res != FD_SLOW_IDX_NULL ) {
      false_idx_hits++;
    } else if( e.idx != FD_SLOW_IDX_NULL ) {
      occupied_tag_rejs++;
    }
  }
  FD_TEST( false_idx_hits == 0UL );
  FD_TEST( occupied_tag_rejs > 40000UL ); /* ~50% land on occupied buckets and are rejected by 32-bit tag */

  /* Stale remove with mismatched conn_idx or mismatched tag must not clobber owner */
  fd_slow_cid_map_remove( &map, 1U, cids[ 0 ] );
  FD_TEST( fd_slow_cid_map_query_idx( &map, cids[ 0 ] ) == 0U );
  fd_slow_cid_map_remove( &map, 0U, cids[ 0 ] ^ (1UL<<32) );
  FD_TEST( fd_slow_cid_map_query_idx( &map, cids[ 0 ] ) == 0U );

  /* Remove all active entries and verify table is empty */
  for( uint i=0U; i<N_CONNS; i++ ) {
    fd_slow_cid_map_remove( &map, i, cids[ i ] );
  }
  for( uint s=0U; s<TBL_CNT; s++ ) {
    FD_TEST( tbl[ s ].idx == FD_SLOW_IDX_NULL );
  }

  /* Full-table safety cap returns -1 cleanly */
  fd_slow_cid_entry_t small_tbl[ 8 ];
  fd_slow_cid_map_t   small_map;
  fd_slow_cid_map_init( &small_map, small_tbl, 8U );
  for( uint i=0U; i<8U; i++ ) {
    ulong c = 0UL;
    FD_TEST( fd_slow_cid_map_alloc( &small_map, rng, i, &c ) == 0 );
  }
  ulong extra_cid = 0UL;
  FD_TEST( fd_slow_cid_map_alloc( &small_map, rng, 8U, &extra_cid ) == -1 );

  free( conns );
  free( tbl );
  fd_chacha_rng_delete( fd_chacha_rng_leave( rng ) );
}

/* Test 11: Retry with freshly sampled our_cid != tok_rscid and post-Retry retx */

FD_UNIT_TEST( retry_distinct_cid_and_retx ) {
  long now = 9000000000L;
  uint sip = slow_test_ip4( 10, 9, 0, 1 );
  uint cip = slow_test_ip4( 10, 9, 0, 2 );

  slow_test_cfg_t scfg = { .is_server = 1, .retry_enabled = 1, .conn_cnt = 8U, .handshake_cnt = 4U, .max_dgram_frame_sz = 1200UL };
  slow_test_cfg_t ccfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U, .max_dgram_frame_sz = 1200UL };
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &scfg, 1101U, now );
  slow_test_owned_ep_create( &cli, &ccfg, 1102U, now );

  fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 47000U, NULL, now );
  FD_TEST( cc );
  FD_TEST( cc->hs_idx != FD_SLOW_IDX_NULL );
  fd_slow_cid_t orig_odcid = cli.ep.hs_pool[ cc->hs_idx ].odcid;

  /* 1. Client Initial #1 -> Server emits Retry carrying tok_rscid */
  slow_test_pkt_t p;
  FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &p ) );
  slow_test_tx_q_init( &cli.tx_q );
  slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  slow_test_ep_service( &srv.ep, now );

  FD_TEST( slow_test_tx_q_pop( &srv.tx_q, &p ) );
  fd_slow_long_pkt_t rp;
  FD_TEST( fd_slow_parse_retry( &rp, p.buf, p.sz ) );
  FD_TEST( rp.scid.len == FD_SLOW_CID_SZ );
  ulong tok_rscid = FD_LOAD( ulong, rp.scid.buf );

  /* 2. Client receives Retry and emits post-Retry Initial #2 (DCID == tok_rscid) */
  slow_test_ep_rx_pkt( &cli.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  slow_test_ep_service( &cli.ep, now );
  FD_TEST( cc->peer_cid.len == FD_SLOW_CID_SZ );
  FD_TEST( FD_LOAD( ulong, cc->peer_cid.buf ) == tok_rscid );

  FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &p ) );
  fd_slow_long_pkt_t init2;
  FD_TEST( fd_slow_parse_initial( &init2, p.buf, p.sz ) );
  FD_TEST( init2.dcid.len == FD_SLOW_CID_SZ );
  FD_TEST( FD_LOAD( ulong, init2.dcid.buf ) == tok_rscid );
  FD_TEST( init2.token_len > 0UL );

  /* 3. Server verifies Retry token and freshly rejection-samples our_cid != tok_rscid */
  slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  while( slow_test_tx_q_pop( &cli.tx_q, &p ) ) {
    slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  }
  slow_test_ep_service( &srv.ep, now );
  fd_slow_conn_t * sc = srv.ep.rec.last_conn;
  FD_TEST( sc );
  FD_TEST( sc->hs_idx != FD_SLOW_IDX_NULL );
  FD_TEST( sc->our_cid != tok_rscid );

  /* Verify server odcid_map keys on tok_rscid while cid_map keys on sc->our_cid */
  fd_slow_hs_t * shs = &srv.ep.hs_pool[ sc->hs_idx ];
  FD_TEST( shs->has_rscid == 1U );
  FD_TEST( shs->rscid.len == FD_SLOW_CID_SZ );
  FD_TEST( FD_LOAD( ulong, shs->rscid.buf ) == tok_rscid );
  FD_TEST( shs->odcid.len == orig_odcid.len );
  FD_TEST( memcmp( shs->odcid.buf, orig_odcid.buf, orig_odcid.len ) == 0 );
  FD_TEST( fd_slow_cid_map_query( &srv.ep.cid_map, srv.ep.conn_pool, sc->our_cid ) == sc );
  FD_TEST( fd_slow_cid_map_query( &srv.ep.cid_map, srv.ep.conn_pool, tok_rscid   ) == NULL );
  uchar rscid_b[ FD_SLOW_CID_SZ ];
  FD_STORE( ulong, rscid_b, tok_rscid );
  FD_TEST( slow_test_odcid_query( &srv.ep, cip, 47000U, rscid_b, FD_SLOW_CID_SZ ) == sc->conn_idx );
  FD_TEST( fd_slow_odcid_map_verify( srv.ep.odcid_map, srv.ep.cfg.handshake_cnt, srv.ep.hs_pool ) == 0 );

  /* 4. Drop Server Initial+Handshake; client PTO retransmits post-Retry Initial */
  slow_test_tx_q_init( &srv.tx_q );
  now = slow_test_ep_next_wakeup( &cli.ep ) + 10000000L;
  slow_test_ep_service( &cli.ep, now );
  FD_TEST( cli.tx_q.cnt >= 1UL );

  /* 5. Complete handshake: odcid_map matches retx without Bloom replay, client
        latches sc->our_cid per RFC 9000 §7.2 and validates all TPs per §7.3 */
  slow_test_pump_pair( &cli, &srv, &now, 24UL );
  FD_TEST( srv.ep.metrics.conn_err_retry_replay_cnt == 0UL );
  FD_TEST( cli.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( srv.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( sc->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( cc->peer_cid.len == FD_SLOW_CID_SZ );
  FD_TEST( FD_LOAD( ulong, cc->peer_cid.buf ) == sc->our_cid );

  /* 6. Bidirectional 1-RTT traffic routed through direct-mapped cid_map */
  uchar cmsg[] = "post-retry-client-dgram";
  uchar smsg[] = "post-retry-server-dgram";
  FD_TEST( slow_test_ep_send_dgram( &cli.ep, cc, cmsg, sizeof(cmsg), NULL, now ) == SLOW_TEST_SEND_OK );
  FD_TEST( slow_test_ep_send_dgram( &srv.ep, sc, smsg, sizeof(smsg), NULL, now ) == SLOW_TEST_SEND_OK );
  slow_test_pump_pair( &cli, &srv, &now, 6UL );
  FD_TEST( srv.ep.rec.dgram_rx_cnt == 1UL );
  FD_TEST( memcmp( srv.ep.rec.last_dgram, cmsg, sizeof(cmsg) ) == 0 );
  FD_TEST( cli.ep.rec.dgram_rx_cnt == 1UL );
  FD_TEST( memcmp( cli.ep.rec.last_dgram, smsg, sizeof(smsg) ) == 0 );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

/* Test 12: fd_slow_odcid_map and multi-packet ClientHello */

static ulong
build_client_initial_frag( fd_slow_conn_t * cc,
                           fd_slow_hs_t *   chs,
                           uchar *          out,
                           ulong            out_max,
                           ulong            crypto_off,
                           uchar const *    crypto_data,
                           ulong            crypto_sz ) {
  fd_slow_tx_pkt_t tpkt;
  FD_TEST( fd_slow_tx_pkt_begin( &tpkt, out, out_max, cc, chs, FD_SLOW_ENC_INITIAL ) );
  FD_TEST( fd_slow_tx_pkt_crypto( &tpkt, crypto_off, crypto_data, crypto_sz ) > 0UL );
  ulong sz = fd_slow_tx_pkt_finish( &tpkt, FD_SLOW_MTU_MIN );
  FD_TEST( sz >= FD_SLOW_MTU_MIN );
  return sz;
}

FD_UNIT_TEST( odcid_map_and_multipkt_client_hello ) {
  /* 1. Direct fd_slow_odcid_map operations: insert, query, remove,
        all-zero CIDs, (ip4, port) isolation, 8B and 20B CIDs, and verify */
  {
    enum { HS_CNT = 29 };
    uint ip_a = slow_test_ip4( 10, 10, 0, 1 );
    uint ip_b = slow_test_ip4( 10, 10, 0, 2 );

    uchar cid_zero[  8 ] = { 0 };
    uchar cid8    [  8 ] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    uchar cid20   [ 20 ] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20 };

    fd_slow_hs_t * hs = aligned_alloc( alignof(fd_slow_hs_t), HS_CNT*sizeof(fd_slow_hs_t) );
    FD_TEST( hs );
    fd_memset( hs, 0, HS_CNT*sizeof(fd_slow_hs_t) );

    /* All-zero CID, 8B and 20B CIDs, and distinct-peer same-CID isolation */
    hs[ 0 ].odcid_key = fd_slow_odcid_key( ip_a, 1000U, cid_zero, 8UL );
    hs[ 1 ].odcid_key = fd_slow_odcid_key( ip_a, 1000U, cid8,     8UL );
    hs[ 2 ].odcid_key = fd_slow_odcid_key( ip_b, 1000U, cid8,     8UL );
    hs[ 3 ].odcid_key = fd_slow_odcid_key( ip_a, 1001U, cid8,     8UL );
    hs[ 4 ].odcid_key = fd_slow_odcid_key( ip_a, 1000U, cid20,   20UL );
    for( uint i=5U; i<HS_CNT; i++ ) {
      uchar c[ 8 ];
      FD_STORE( ulong, c, 0xaaaa000000000000UL | (ulong)i );
      hs[ i ].odcid_key = fd_slow_odcid_key( ip_a, (ushort)(2000U + i), c, 8UL );
    }

    /* Chains longer than one entry, up to all entries in a single chain */
    for( ulong chain_cnt=1UL; chain_cnt<=16UL; chain_cnt*=4UL ) {
      void * mem = aligned_alloc( fd_slow_odcid_map_align(), fd_slow_odcid_map_footprint( chain_cnt ) );
      fd_slow_odcid_map_t * map = fd_slow_odcid_map_join( fd_slow_odcid_map_new( mem, chain_cnt, 0x0123456789abcdefUL ) );
      FD_TEST( map );
      for( uint i=0U; i<HS_CNT; i++ ) {
        FD_TEST( !fd_slow_odcid_map_ele_query_const( map, &hs[ i ].odcid_key, NULL, hs ) );
        fd_slow_odcid_map_ele_insert( map, &hs[ i ], hs );
      }
      FD_TEST( fd_slow_odcid_map_verify( map, HS_CNT, hs ) == 0 );
      for( uint i=0U; i<HS_CNT; i++ ) FD_TEST( fd_slow_odcid_map_ele_query_const( map, &hs[ i ].odcid_key, NULL, hs ) == &hs[ i ] );
      fd_slow_odcid_key_t absent = fd_slow_odcid_key( ip_b, 1001U, cid8, 8UL );
      FD_TEST( !fd_slow_odcid_map_ele_query_const( map, &absent, NULL, hs ) );
      FD_TEST( !fd_slow_odcid_map_ele_remove( map, &absent, NULL, hs ) );

      for( uint i=0U; i<HS_CNT; i+=2U ) FD_TEST( fd_slow_odcid_map_ele_remove( map, &hs[ i ].odcid_key, NULL, hs ) == &hs[ i ] );
      FD_TEST( fd_slow_odcid_map_verify( map, HS_CNT, hs ) == 0 );
      for( uint i=0U; i<HS_CNT; i++ ) {
        FD_TEST( fd_slow_odcid_map_ele_query_const( map, &hs[ i ].odcid_key, NULL, hs ) == ((i & 1U) ? &hs[ i ] : NULL) );
      }
      free( fd_slow_odcid_map_delete( fd_slow_odcid_map_leave( map ) ) );
    }
    free( hs );
  }

  /* 2. Multi-packet ClientHello split across 2 Initial packets (direct ODCID) */
  {
    long now = 10000000000L;
    uint sip = slow_test_ip4( 10, 10, 1, 1 );
    uint cip = slow_test_ip4( 10, 10, 1, 2 );

    slow_test_cfg_t scfg = { .is_server = 1, .retry_enabled = 0, .conn_cnt = 8U, .handshake_cnt = 4U, .max_dgram_frame_sz = 1200UL };
    slow_test_cfg_t ccfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U, .max_dgram_frame_sz = 1200UL };
    slow_test_owned_ep_t srv;
    slow_test_owned_ep_t cli;
    slow_test_owned_ep_create( &srv, &scfg, 1201U, now );
    slow_test_owned_ep_create( &cli, &ccfg, 1202U, now );

    fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 48001U, NULL, now );
    FD_TEST( cc );
    FD_TEST( cc->hs_idx != FD_SLOW_IDX_NULL );
    fd_slow_hs_t * chs = &cli.ep.hs_pool[ cc->hs_idx ];
    uchar const * ch_buf = chs->tls.tx[ FD_SLOW_ENC_INITIAL ].buf;
    ulong         ch_len = chs->tls.tx[ FD_SLOW_ENC_INITIAL ].len;
    FD_TEST( ch_len >= 64UL );
    ulong split = ch_len / 2UL;

    /* Discard the single-packet Initial and send 2 fragments carrying the same ODCID */
    slow_test_tx_q_init( &cli.tx_q );
    uchar pkt1[ FD_SLOW_UDP_PAYLOAD_MAX ];
    uchar pkt2[ FD_SLOW_UDP_PAYLOAD_MAX ];
    ulong sz1 = build_client_initial_frag( cc, chs, pkt1, sizeof(pkt1), 0UL,   ch_buf,         split );
    ulong sz2 = build_client_initial_frag( cc, chs, pkt2, sizeof(pkt2), split, ch_buf + split, ch_len - split );

    /* Fragment 1 admits the connection and indexes ODCID in odcid_map */
    slow_test_ep_rx_pkt( &srv.ep, cip, 48001U, sip, 8000U, pkt1, sz1, now );
    slow_test_ep_service( &srv.ep, now );
    FD_TEST( srv.ep.metrics.conn_created_cnt == 1UL );
    fd_slow_conn_t * sc = srv.ep.rec.last_conn;
    FD_TEST( sc );
    FD_TEST( sc->hs_idx != FD_SLOW_IDX_NULL );
    fd_slow_hs_t * shs = &srv.ep.hs_pool[ sc->hs_idx ];
    FD_TEST( !(shs->has_keys & (1U<<FD_SLOW_ENC_HANDSHAKE)) );
    FD_TEST( slow_test_odcid_query( &srv.ep, cip, 48001U,
                                    chs->odcid.buf, chs->odcid.len ) == sc->conn_idx );
    FD_TEST( fd_slow_odcid_map_verify( srv.ep.odcid_map, srv.ep.cfg.handshake_cnt, srv.ep.hs_pool ) == 0 );

    /* Fragment 2 carries client ODCID (not sc->our_cid), correlates via odcid_map,
       and completes ClientHello reassembly without allocating a second conn */
    slow_test_ep_rx_pkt( &srv.ep, cip, 48001U, sip, 8000U, pkt2, sz2, now );
    slow_test_ep_service( &srv.ep, now );
    FD_TEST( srv.ep.metrics.conn_created_cnt == 1UL );
    FD_TEST( shs->has_keys & (1U<<FD_SLOW_ENC_HANDSHAKE) );

    slow_test_pump_pair( &cli, &srv, &now, 24UL );
    FD_TEST( cli.ep.rec.hs_complete_cnt == 1UL );
    FD_TEST( srv.ep.rec.hs_complete_cnt == 1UL );
    FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( sc->hs_idx == FD_SLOW_IDX_NULL );
    FD_TEST( slow_test_odcid_query( &srv.ep, cip, 48001U,
                                    chs->odcid.buf, chs->odcid.len ) == FD_SLOW_IDX_NULL );
    FD_TEST( fd_slow_odcid_map_verify( srv.ep.odcid_map, srv.ep.cfg.handshake_cnt, srv.ep.hs_pool ) == 0 );

    uchar msg[] = "multipkt-ch-direct-ok";
    FD_TEST( slow_test_ep_send_dgram( &cli.ep, cc, msg, sizeof(msg), NULL, now ) == SLOW_TEST_SEND_OK );
    slow_test_pump_pair( &cli, &srv, &now, 6UL );
    FD_TEST( srv.ep.rec.dgram_rx_cnt == 1UL );
    FD_TEST( memcmp( srv.ep.rec.last_dgram, msg, sizeof(msg) ) == 0 );

    slow_test_owned_ep_destroy( &cli );
    slow_test_owned_ep_destroy( &srv );
  }

  /* 3. Multi-packet ClientHello split across 2 post-Retry Initial packets
        (correlates on Retry rscid without triggering Retry Bloom replay) */
  {
    long now = 11000000000L;
    uint sip = slow_test_ip4( 10, 10, 2, 1 );
    uint cip = slow_test_ip4( 10, 10, 2, 2 );

    slow_test_cfg_t scfg = { .is_server = 1, .retry_enabled = 1, .conn_cnt = 8U, .handshake_cnt = 4U, .max_dgram_frame_sz = 1200UL };
    slow_test_cfg_t ccfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U, .max_dgram_frame_sz = 1200UL };
    slow_test_owned_ep_t srv;
    slow_test_owned_ep_t cli;
    slow_test_owned_ep_create( &srv, &scfg, 1203U, now );
    slow_test_owned_ep_create( &cli, &ccfg, 1204U, now );

    fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 48002U, NULL, now );
    FD_TEST( cc );
    FD_TEST( cc->hs_idx != FD_SLOW_IDX_NULL );
    fd_slow_hs_t * chs = &cli.ep.hs_pool[ cc->hs_idx ];

    /* Complete stateless Retry exchange */
    slow_test_pkt_t p;
    FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &p ) );
    slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
    slow_test_ep_service( &srv.ep, now );
    FD_TEST( slow_test_tx_q_pop( &srv.tx_q, &p ) );
    fd_slow_long_pkt_t rp;
    FD_TEST( fd_slow_parse_retry( &rp, p.buf, p.sz ) );
    FD_TEST( rp.scid.len == FD_SLOW_CID_SZ );
    ulong tok_rscid = FD_LOAD( ulong, rp.scid.buf );
    uchar rscid_b[ FD_SLOW_CID_SZ ];
    FD_STORE( ulong, rscid_b, tok_rscid );

    slow_test_ep_rx_pkt( &cli.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
    slow_test_ep_service( &cli.ep, now );
    FD_TEST( cc->peer_cid.len == FD_SLOW_CID_SZ );
    FD_TEST( FD_LOAD( ulong, cc->peer_cid.buf ) == tok_rscid );

    /* Replace single post-Retry Initial with 2 Initial fragments carrying tok_rscid + token */
    slow_test_tx_q_init( &cli.tx_q );
    uchar const * ch_buf = chs->tls.tx[ FD_SLOW_ENC_INITIAL ].buf;
    ulong         ch_len = chs->tls.tx[ FD_SLOW_ENC_INITIAL ].len;
    ulong         split  = ch_len / 2UL;
    uchar pkt1[ FD_SLOW_UDP_PAYLOAD_MAX ];
    uchar pkt2[ FD_SLOW_UDP_PAYLOAD_MAX ];
    ulong sz1 = build_client_initial_frag( cc, chs, pkt1, sizeof(pkt1), 0UL,   ch_buf,         split );
    ulong sz2 = build_client_initial_frag( cc, chs, pkt2, sizeof(pkt2), split, ch_buf + split, ch_len - split );

    /* Fragment 1 validates Retry token, admits conn, and keys odcid_map on tok_rscid */
    slow_test_ep_rx_pkt( &srv.ep, cip, 48002U, sip, 8000U, pkt1, sz1, now );
    slow_test_ep_service( &srv.ep, now );
    FD_TEST( srv.ep.metrics.conn_created_cnt == 1UL );
    fd_slow_conn_t * sc = srv.ep.rec.last_conn;
    FD_TEST( sc );
    FD_TEST( sc->hs_idx != FD_SLOW_IDX_NULL );
    FD_TEST( sc->our_cid != tok_rscid );
    fd_slow_hs_t * shs = &srv.ep.hs_pool[ sc->hs_idx ];
    FD_TEST( !(shs->has_keys & (1U<<FD_SLOW_ENC_HANDSHAKE)) );
    FD_TEST( shs->has_rscid == 1U );
    FD_TEST( slow_test_odcid_query( &srv.ep, cip, 48002U,
                                    rscid_b, FD_SLOW_CID_SZ ) == sc->conn_idx );
    FD_TEST( fd_slow_odcid_map_verify( srv.ep.odcid_map, srv.ep.cfg.handshake_cnt, srv.ep.hs_pool ) == 0 );

    /* Fragment 2 hits odcid_map on tok_rscid before Retry Bloom check */
    slow_test_ep_rx_pkt( &srv.ep, cip, 48002U, sip, 8000U, pkt2, sz2, now );
    slow_test_ep_service( &srv.ep, now );
    FD_TEST( srv.ep.metrics.conn_created_cnt == 1UL );
    FD_TEST( srv.ep.metrics.conn_err_retry_replay_cnt == 0UL );
    FD_TEST( shs->has_keys & (1U<<FD_SLOW_ENC_HANDSHAKE) );

    slow_test_pump_pair( &cli, &srv, &now, 24UL );
    FD_TEST( cli.ep.rec.hs_complete_cnt == 1UL );
    FD_TEST( srv.ep.rec.hs_complete_cnt == 1UL );
    FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( sc->hs_idx == FD_SLOW_IDX_NULL );
    FD_TEST( slow_test_odcid_query( &srv.ep, cip, 48002U,
                                    rscid_b, FD_SLOW_CID_SZ ) == FD_SLOW_IDX_NULL );
    FD_TEST( fd_slow_odcid_map_verify( srv.ep.odcid_map, srv.ep.cfg.handshake_cnt, srv.ep.hs_pool ) == 0 );

    uchar msg[] = "multipkt-ch-retry-ok";
    FD_TEST( slow_test_ep_send_dgram( &cli.ep, cc, msg, sizeof(msg), NULL, now ) == SLOW_TEST_SEND_OK );
    slow_test_pump_pair( &cli, &srv, &now, 6UL );
    FD_TEST( srv.ep.rec.dgram_rx_cnt == 1UL );
    FD_TEST( memcmp( srv.ep.rec.last_dgram, msg, sizeof(msg) ) == 0 );

    slow_test_owned_ep_destroy( &cli );
    slow_test_owned_ep_destroy( &srv );
  }
}

FD_UNIT_TEST( unbounded_frame_leading_padding ) {
  long now = 100000000000L;
  uint sip = slow_test_ip4( 10, 0, 14, 1 );
  uint cip = slow_test_ip4( 10, 0, 14, 2 );

  slow_test_cfg_t scfg = { .is_server = 1, .conn_cnt = 8U, .handshake_cnt = 4U, .max_dgram_frame_sz = 1200UL };
  slow_test_cfg_t ccfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U, .max_dgram_frame_sz = 1200UL };
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &scfg, 1301U, now );
  slow_test_owned_ep_create( &cli, &ccfg, 1302U, now );

  fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 49001U, NULL, now );
  FD_TEST( cc != NULL );
  slow_test_pump_pair( &cli, &srv, &now, 20UL );
  FD_TEST( cli.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( srv.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( cc->tx_pktnum < 64UL );

  /* 1. 0-byte with_len=0 DATAGRAM with pn_len==1 (1B frame -> 2B leading PADDING) */
  {
    uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
    fd_slow_tx_pkt_t pkt;
    FD_TEST( fd_slow_tx_1rtt_begin( &pkt, buf, sizeof(buf), cc ) );
    FD_TEST( pkt.pn_len == 1U );
    FD_TEST( fd_slow_tx_pkt_dgram( &pkt, NULL, 0UL, 0 ) == 1UL );
    FD_TEST( pkt.has_unbounded_frame == 1U );
    ulong enc_sz = fd_slow_tx_pkt_finish( &pkt, 0UL );
    FD_TEST( enc_sz == 1UL + FD_SLOW_CID_SZ + 4UL + FD_SLOW_TAG_SZ );

    slow_test_ep_rx_pkt( &srv.ep, cip, 49001U, sip, 8000U, buf, enc_sz, now );
    FD_TEST( srv.ep.rec.dgram_rx_cnt == 1UL );
    FD_TEST( srv.ep.rec.last_dgram_sz == 0UL );
  }

  /* 2. 1-byte with_len=0 DATAGRAM with pn_len==1 (2B frame -> 1B leading PADDING) */
  {
    uchar b = 0xB0U;
    uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
    fd_slow_tx_pkt_t pkt;
    FD_TEST( fd_slow_tx_1rtt_begin( &pkt, buf, sizeof(buf), cc ) );
    FD_TEST( pkt.pn_len == 1U );
    FD_TEST( fd_slow_tx_pkt_dgram( &pkt, &b, 1UL, 0 ) == 2UL );
    ulong enc_sz = fd_slow_tx_pkt_finish( &pkt, 0UL );
    FD_TEST( enc_sz == 1UL + FD_SLOW_CID_SZ + 4UL + FD_SLOW_TAG_SZ );

    slow_test_ep_rx_pkt( &srv.ep, cip, 49001U, sip, 8000U, buf, enc_sz, now );
    FD_TEST( srv.ep.rec.dgram_rx_cnt == 2UL );
    FD_TEST( srv.ep.rec.last_dgram_sz == 1UL );
    FD_TEST( srv.ep.rec.last_dgram[ 0 ] == 0xB0U );
  }

  /* 3. 0-byte FIN-only with_len=0 STREAM with pn_len==1 (2B frame -> 1B leading PADDING) */
  {
    uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
    fd_slow_tx_pkt_t pkt;
    FD_TEST( fd_slow_tx_1rtt_begin( &pkt, buf, sizeof(buf), cc ) );
    FD_TEST( pkt.pn_len == 1U );
    FD_TEST( fd_slow_tx_pkt_stream( &pkt, 2UL, 0UL, NULL, 0UL, 1, 0 ) == 2UL );
    FD_TEST( pkt.has_unbounded_frame == 1U );
    ulong enc_sz = fd_slow_tx_pkt_finish( &pkt, 0UL );
    FD_TEST( enc_sz == 1UL + FD_SLOW_CID_SZ + 4UL + FD_SLOW_TAG_SZ );

    slow_test_ep_rx_pkt( &srv.ep, cip, 49001U, sip, 8000U, buf, enc_sz, now );
    FD_TEST( srv.ep.rec.stream_rx_cnt == 1UL );
    FD_TEST( srv.ep.rec.stream_fin_cnt == 1UL );
    FD_TEST( srv.ep.rec.stream_rx_bytes == 0UL );
  }

  /* 4. 1-byte with_len=0 DATAGRAM with explicit min_total_sz padding */
  {
    uchar b = 0x5AU;
    uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
    fd_slow_tx_pkt_t pkt;
    FD_TEST( fd_slow_tx_1rtt_begin( &pkt, buf, sizeof(buf), cc ) );
    FD_TEST( fd_slow_tx_pkt_dgram( &pkt, &b, 1UL, 0 ) == 2UL );
    ulong enc_sz = fd_slow_tx_pkt_finish( &pkt, 64UL );
    FD_TEST( enc_sz == 64UL );

    slow_test_ep_rx_pkt( &srv.ep, cip, 49001U, sip, 8000U, buf, enc_sz, now );
    FD_TEST( srv.ep.rec.dgram_rx_cnt == 3UL );
    FD_TEST( srv.ep.rec.last_dgram_sz == 1UL );
    FD_TEST( srv.ep.rec.last_dgram[ 0 ] == 0x5AU );
  }

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

/* Test 14: No default protocol idle timeout + client keepalive PING probes */

FD_UNIT_TEST( no_default_idle_and_keepalive_ping ) {
  long now = 10000000000L;
  uint sip = slow_test_ip4( 10, 14, 0, 1 );
  uint cip = slow_test_ip4( 10, 14, 0, 2 );

  /* Subtest A: Both endpoints default to idle_timeout_ns == 0L (disabled).
     Established connections survive 120 s idle with zero armed wheel timers. */
  {
    slow_test_cfg_t srv_cfg = { .is_server = 1, .conn_cnt = 8U, .handshake_cnt = 4U };
    slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U };
    slow_test_owned_ep_t srv;
    slow_test_owned_ep_t cli;
    slow_test_owned_ep_create( &srv, &srv_cfg, 111U, now );
    slow_test_owned_ep_create( &cli, &cli_cfg, 112U, now );

    FD_TEST( srv.ep.cfg.idle_timeout_ns == 0L );
    FD_TEST( cli.ep.cfg.idle_timeout_ns == 0L );

    fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 54001U, NULL, now );
    FD_TEST( cc != NULL );
    slow_test_pump_pair( &cli, &srv, &now, 24UL );

    fd_slow_conn_t * sc = srv.ep.rec.last_conn;
    FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( cc->idle_timeout_ns == 0L );
    FD_TEST( cc->peer_idle_timeout_ns == 0L );
    FD_TEST( sc->idle_timeout_ns == 0L );
    FD_TEST( sc->peer_idle_timeout_ns == 0L );
    FD_TEST( cc->expire_deadline == LONG_MAX );
    FD_TEST( cc->keepalive_deadline == LONG_MAX );
    FD_TEST( sc->expire_deadline == LONG_MAX );
    FD_TEST( sc->keepalive_deadline == LONG_MAX );

    /* Drain any delayed ACK timer so wheel becomes completely empty */
    now += 100000000L;
    slow_test_pump_pair( &cli, &srv, &now, 8UL );
    FD_TEST( fd_wheel_cnt( &srv.ep.wheel ) == 0UL );
    FD_TEST( fd_wheel_cnt( &cli.ep.wheel ) == 0UL );

    /* Advance 120 s with zero traffic: both sides remain ACTIVE */
    now += 120000000000L;
    slow_test_ep_service( &srv.ep, now );
    slow_test_ep_service( &cli.ep, now );
    FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( srv.ep.metrics.conn_timeout_cnt == 0UL );
    FD_TEST( cli.ep.metrics.conn_timeout_cnt == 0UL );

    /* 1-RTT data still flows cleanly after 120 s idle */
    uchar msg[] = "still-alive-after-120s";
    FD_TEST( slow_test_ep_send_uni_stream( &cli.ep, cc, NULL, msg, sizeof(msg), 1, NULL, now ) == SLOW_TEST_SEND_OK );
    slow_test_pump_pair( &cli, &srv, &now, 8UL );
    FD_TEST( srv.ep.rec.stream_rx_cnt == 1UL );
    FD_TEST( memcmp( srv.ep.rec.stream_buf, msg, sizeof(msg) ) == 0 );

    /* Handshake TTL still expires stalled handshakes when idle_timeout_ns == 0L */
    fd_slow_conn_t * stalled = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 54002U, NULL, now );
    FD_TEST( stalled != NULL );
    FD_TEST( stalled->state == FD_SLOW_CONN_STATE_HANDSHAKING );
    cli.tx_q.cnt = 0UL; /* drop Initial so handshake never progresses */
    now += cli.ep.cfg.hs_ttl_ns + 50000000L;
    slow_test_ep_service( &cli.ep, now );
    FD_TEST( stalled->state == FD_SLOW_CONN_STATE_INVALID );
    FD_TEST( cli.ep.metrics.conn_timeout_cnt == 1UL );
    FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );

    slow_test_owned_ep_destroy( &cli );
    slow_test_owned_ep_destroy( &srv );
  }

  /* Subtest B: Server enforces 1 s idle timeout; client keeps default
     idle_timeout_ns == 0L and automatically sends 1-RTT PING keepalive
     probes at peer_idle_timeout_ns / 2 (500 ms), keeping conn alive > 3 s. */
  {
    slow_test_cfg_t srv_cfg = { .is_server = 1, .conn_cnt = 8U, .handshake_cnt = 4U, .idle_timeout_ns = 1000000000L };
    slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U };
    slow_test_owned_ep_t srv;
    slow_test_owned_ep_t cli;
    slow_test_owned_ep_create( &srv, &srv_cfg, 113U, now );
    slow_test_owned_ep_create( &cli, &cli_cfg, 114U, now );

    fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 54010U, NULL, now );
    FD_TEST( cc != NULL );
    slow_test_pump_pair( &cli, &srv, &now, 24UL );

    fd_slow_conn_t * sc = srv.ep.rec.last_conn;
    FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_ACTIVE );
    /* Client did NOT overwrite local idle_timeout_ns with peer's TP */
    FD_TEST( cc->idle_timeout_ns == 0L );
    FD_TEST( cc->peer_idle_timeout_ns == 1000000000L );
    FD_TEST( sc->idle_timeout_ns == 1000000000L );
    FD_TEST( sc->peer_idle_timeout_ns == 0L );
    FD_TEST( cc->keepalive_interval_ns == 500000000L );
    /* Server never arms client keepalive */
    FD_TEST( sc->keepalive_interval_ns == LONG_MAX );
    FD_TEST( sc->keepalive_deadline == LONG_MAX );

    /* Step clock forward 3.5 s in 100 ms increments with zero app traffic */
    for( uint step=0U; step<35U; step++ ) {
      now += 100000000L;
      slow_test_pump_pair( &cli, &srv, &now, 8UL );
    }

    FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( srv.ep.metrics.conn_timeout_cnt == 0UL );
    FD_TEST( cli.ep.metrics.conn_timeout_cnt == 0UL );
    FD_TEST( cli.ep.metrics.keepalive_ping_tx_cnt >= 5UL );
    FD_TEST( srv.ep.metrics.ping_rx_cnt >= 5UL );
    FD_TEST( cli.ep.metrics.ping_rx_cnt == 0UL );

    /* Verify explicit keepalive_ns override and hostile small peer TP floor */
    fd_slow_conn_set_keepalive( cc, 200000000L, now );
    FD_TEST( cc->keepalive_interval_ns == 200000000L );
    cc->peer_idle_timeout_ns = 1000000L; /* hostile 1 ms peer TP */
    fd_slow_conn_update_keepalive_interval( cc );
    FD_TEST( cc->keepalive_interval_ns == FD_SLOW_MIN_KEEPALIVE_NS );

    slow_test_owned_ep_destroy( &cli );
    slow_test_owned_ep_destroy( &srv );
  }
}

FD_UNIT_TEST( pto_anchor_time_loss_gate_and_rearm ) {
  void * pool_mem = aligned_alloc( fd_slow_inflight_pool_align(), fd_slow_inflight_pool_footprint( 16UL ) );
  FD_TEST( pool_mem != NULL );
  fd_slow_inflight_page_t * pool = fd_slow_inflight_pool_join(
      fd_slow_inflight_pool_new( pool_mem, 16UL ) );
  FD_TEST( pool != NULL );

  fd_slow_conn_t conn;
  fd_memset( &conn, 0, sizeof(conn) );
  long t0 = 100000000L; /* 100 ms */
  fd_slow_conn_init( &conn, 0x1111UL, 0x0a000001U, 1234U, 0x0a000002U, 8000U,
                     &(fd_slow_conn_cfg_t){ 0, 65536UL, 65536UL, 64UL, 0UL, 0L, 3000000000L }, t0 );
  conn.state                 = FD_SLOW_CONN_STATE_ACTIVE;
  conn.hs_confirmed          = 1U;
  conn.peer_max_ack_delay_ns = 25000000L; /* 25 ms */

  /* Seed 1 ms RTT so loss_delay = 1.125 ms << PTO (~27 ms) */
  fd_slow_rtt_update( &conn.rtt, 1000000L, 0L, conn.peer_max_ack_delay_ns, 1, t0 );
  long loss_delay = fd_slow_loss_delay( &conn.rtt );
  long pto_app    = fd_slow_pto_ns( &conn.rtt, conn.peer_max_ack_delay_ns, 0U );
  FD_TEST( loss_delay < 2000000L );
  FD_TEST( pto_app   >= 25000000L );

  /* (a) Time-loss gate: no spin when head->pktnum >= largest_acked_pn */
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    0UL, t0, 1200U, FD_SLOW_INFLIGHT_TYPE_PING ) != NULL );
  conn.tx_pktnum     = 1UL;
  conn.last_ae_tx_ts = t0;
  fd_slow_frame_ack_t ack0 = { .largest_acked = 0UL, .first_range = 0UL };
  FD_TEST( fd_slow_conn_on_ack( &conn, &ack0, pool, t0 + 1000000L ) == 0 );
  FD_TEST( conn.largest_acked_pn == 0UL );

  /* Send PN 1 at t1 = 200 ms; head->pktnum (1) >= largest_acked (0) */
  long t1 = 200000000L;
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    1UL, t1, 1200U, FD_SLOW_INFLIGHT_TYPE_PING ) != NULL );
  conn.tx_pktnum     = 2UL;
  conn.last_ae_tx_ts = t1;
  pto_app = fd_slow_pto_ns( &conn.rtt, conn.peer_max_ack_delay_ns, 0U );

  /* At t1 + 5 ms (past loss_delay = 1.125 ms during honest delayed ACK),
     deadline MUST be t1 + pto_app (NOT t1 + loss_delay <= now). */
  long dl_delayed = fd_slow_conn_next_pto_deadline( &conn, NULL, pool );
  FD_TEST( dl_delayed == t1 + pto_app );
  FD_TEST( dl_delayed > t1 + 5000000L );

  /* Send PN 2 at t1 + 6 ms and ACK PN 2 ONLY -> now head (1) < largest_acked (2):
     legitimate time-loss deadline t1 + loss_delay (<= now) MUST be returned. */
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    2UL, t1 + 6000000L, 1200U, FD_SLOW_INFLIGHT_TYPE_PING ) != NULL );
  conn.tx_pktnum     = 3UL;
  conn.last_ae_tx_ts = t1 + 6000000L;
  fd_slow_frame_ack_t ack2 = { .largest_acked = 2UL, .first_range = 0UL };
  FD_TEST( fd_slow_conn_on_ack( &conn, &ack2, pool, t1 + 7000000L ) == 0 );
  FD_TEST( conn.largest_acked_pn == 2UL );
  loss_delay = fd_slow_loss_delay( &conn.rtt );
  long dl_loss = fd_slow_conn_next_pto_deadline( &conn, NULL, pool );
  FD_TEST( dl_loss == t1 + loss_delay );
  FD_TEST( dl_loss <= t1 + 7000000L );

  /* Drain PN 1 loss */
  FD_TEST( fd_slow_conn_detect_loss( &conn, pool, t1 + 7000000L ) == 1UL );
  FD_TEST( conn.inflight_page_cnt == 0U );

  /* (b) PTO anchor uses last_ae_tx_ts, not oldest inflight sent_ts */
  long t2 = 500000000L;
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    3UL, t2,            1200U, FD_SLOW_INFLIGHT_TYPE_PING ) != NULL );
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    4UL, t2 + 10000000L, 1200U, FD_SLOW_INFLIGHT_TYPE_PING ) != NULL );
  conn.tx_pktnum     = 5UL;
  conn.last_ae_tx_ts = t2 + 10000000L;
  pto_app = fd_slow_pto_ns( &conn.rtt, conn.peer_max_ack_delay_ns, 0U );
  long dl_anchor = fd_slow_conn_next_pto_deadline( &conn, NULL, pool );
  FD_TEST( dl_anchor == t2 + 10000000L + pto_app );

  /* Even if PTO fires without aborting at max backoff and without sending a
     new probe packet, re-arm deadline is strictly > now (never spins). */
  conn.cc.pto_cnt = FD_SLOW_PTO_CNT_MAX;
  long far_now = t2 + 100000000000L; /* +100 s */
  FD_TEST( fd_slow_conn_on_pto( &conn, NULL, pool, far_now ) >= 1UL );
  FD_TEST( conn.last_ae_tx_ts == far_now );
  long dl_rearm = fd_slow_conn_next_pto_deadline( &conn, NULL, pool );
  FD_TEST( dl_rearm > far_now );
  FD_TEST( dl_rearm != LONG_MAX );

  fd_slow_conn_fini( &conn, pool );
  fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( pool ) );
  free( pool_mem );
}

FD_UNIT_TEST( inline_hs_done_and_path_response_zero_inflight ) {
  long now = 1000000000L;
  uint sip = 0x0100007fU;
  uint cip = 0x0200007fU;

  slow_test_cfg_t srv_cfg = { .is_server = 1, .conn_cnt = 8U, .handshake_cnt = 4U };
  slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U };
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &srv_cfg, 121U, now );
  slow_test_owned_ep_create( &cli, &cli_cfg, 122U, now );

  fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 55001U, NULL, now );
  FD_TEST( cc != NULL );
  slow_test_pump_pair( &cli, &srv, &now, 24UL );

  fd_slow_conn_t * sc = srv.ep.rec.last_conn;
  FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( sc->state == FD_SLOW_CONN_STATE_ACTIVE );
  /* Before client delayed ACK arrives, HANDSHAKE_DONE is tracked inline with 0 inflight pages */
  FD_TEST( sc->inflight_page_cnt == 0U );
  FD_TEST( sc->ctrl_pn != FD_SLOW_PN_NONE );
  FD_TEST( fd_slow_conn_next_pto_deadline( sc, NULL, srv.ep.inflight_pool ) != LONG_MAX );

  /* Advance past client 25 ms delayed ACK so client ACKs HANDSHAKE_DONE */
  now += 30000000L;
  slow_test_ep_service( &cli.ep, now );
  slow_test_pump_pair( &cli, &srv, &now, 8UL );

  FD_TEST( sc->hs_done_acked == 1U );
  FD_TEST( sc->ctrl_pn == FD_SLOW_PN_NONE );
  /* Established TPU server conn holds 0 inflight pages and 0 PTO timers */
  FD_TEST( sc->inflight_page_cnt == 0U );
  FD_TEST( fd_slow_conn_next_pto_deadline( sc, NULL, srv.ep.inflight_pool ) == LONG_MAX );

  /* Simulate inline HANDSHAKE_DONE send, PTO resend, and ACK with 0 inflight pages */
  sc->hs_done_acked  = 0U;
  sc->hs_done_queued = 1U;
  sc->ctrl_pn        = FD_SLOW_PN_NONE;
  uchar tx_buf[ 256 ];
  ulong sz1 = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now, NULL );
  FD_TEST( sz1 > 0UL );
  FD_TEST( sc->hs_done_queued == 0U );
  FD_TEST( sc->ctrl_pn != FD_SLOW_PN_NONE );
  FD_TEST( sc->inflight_page_cnt == 0U ); /* 0 inflight pages allocated */
  ulong first_pn = sc->ctrl_pn;

  long pto_dl = fd_slow_conn_next_pto_deadline( sc, NULL, srv.ep.inflight_pool );
  FD_TEST( pto_dl != LONG_MAX );
  FD_TEST( pto_dl > now );

  /* Advance past PTO -> fd_slow_conn_on_pto re-queues HANDSHAKE_DONE */
  now = pto_dl + 1000L;
  FD_TEST( fd_slow_conn_on_pto( sc, NULL, srv.ep.inflight_pool, now ) == 1UL );
  FD_TEST( sc->hs_done_queued == 1U );

  ulong sz2 = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now, NULL );
  FD_TEST( sz2 > 0UL );
  FD_TEST( sc->ctrl_pn == first_pn + 1UL );
  FD_TEST( sc->inflight_page_cnt == 0U );

  /* ACK covering ctrl_pn via fd_slow_conn_ack_finish clears ctrl_pn & timers */
  fd_slow_frame_ack_t ack = { .largest_acked = sc->ctrl_pn, .first_range = 0UL };
  fd_slow_inflight_ack_res_t empty_res;
  fd_slow_inflight_ack_res_init( &empty_res );
  fd_slow_conn_ack_finish( sc, &ack, &empty_res, now + 500000L );
  FD_TEST( sc->hs_done_acked == 1U );
  FD_TEST( sc->ctrl_pn == FD_SLOW_PN_NONE );
  FD_TEST( sc->inflight_page_cnt == 0U );
  FD_TEST( fd_slow_conn_next_pto_deadline( sc, NULL, srv.ep.inflight_pool ) == LONG_MAX );

  /* PATH_RESPONSE MUST NEVER consume an inflight page or arm a PTO timer */
  fd_memset( sc->path_response_data, 0xab, 8UL );
  sc->send_path_response = 1U;
  ulong sz3 = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now + 1000000L, NULL );
  FD_TEST( sz3 > 0UL );
  FD_TEST( sc->send_path_response == 0U );
  FD_TEST( sc->inflight_page_cnt == 0U );
  FD_TEST( fd_slow_conn_next_pto_deadline( sc, NULL, srv.ep.inflight_pool ) == LONG_MAX );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

static uint
rx_new_cid( fd_slow_conn_t * conn,
            ulong            seq,
            ulong            retire_prior_to,
            uchar            cid,
            long             now ) {
  fd_slow_frame_t f = { .type = FD_SLOW_FRAME_NEW_CID };
  f.new_cid.seq             = seq;
  f.new_cid.retire_prior_to = retire_prior_to;
  f.new_cid.cid.len         = 4U;
  fd_memset( f.new_cid.cid.buf, cid, 4UL );
  int skip_ack;
  return fd_slow_conn_rx_ctrl_frame( conn, &f, now, &skip_ack );
}

FD_UNIT_TEST( rfc9000_peer_cid_rotation ) {
  FD_TEST( sizeof(fd_slow_conn_t) == 832UL );
  long now = 1000000000L;
  slow_test_cfg_t srv_cfg = { .is_server = 1, .conn_cnt = 8U, .handshake_cnt = 4U };
  slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U };
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &srv_cfg, 131U, now );
  slow_test_owned_ep_create( &cli, &cli_cfg, 132U, now );
  FD_TEST( slow_test_ep_connect( &cli.ep, 0x0a000001U, 8000U, 0x0a000002U, 55001U, NULL, now ) );
  slow_test_pump_pair( &cli, &srv, &now, 24UL );
  now += 30000000L;
  slow_test_ep_service( &cli.ep, now );
  slow_test_pump_pair( &cli, &srv, &now, 8UL );
  fd_slow_conn_t * sc = srv.ep.rec.last_conn;
  FD_TEST( sc->hs_done_acked );
  FD_TEST( sc->peer_cid_base==0UL && sc->cid_active_mask==0x01U &&
           sc->cid_retire_mask==0U && sc->cid_ctrl_mask==0U &&
           sc->peer_cid_cur_off==0U && sc->peer_cid_rpt_off==0U );

  /* Unused CIDs are stored up to active_connection_id_limit=2 without switching */
  FD_TEST( rx_new_cid( sc, 1UL, 0UL, 0x11, now )==FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_base==0UL && sc->cid_active_mask==0x03U &&
           sc->peer_cid_cur_off==0U && !sc->send_retire_cid );
  FD_TEST( rx_new_cid( sc, 2UL, 1UL, 0x22, now )==FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_base==0UL && sc->cid_active_mask==0x06U &&
           sc->peer_cid_cur_off==2U && sc->peer_cid_rpt_off==1U &&
           sc->cid_retire_mask==0x01U && sc->send_retire_cid );
  /* Duplicate seq=1 without raising rpt is ignored */
  FD_TEST( rx_new_cid( sc, 1UL, 0UL, 0x11, now )==FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_cur_off==2U && sc->cid_active_mask==0x06U &&
           sc->cid_retire_mask==0x01U );

  /* A lost RETIRE_CONNECTION_ID is resent without inflight pages */
  uchar tx_buf[ 256 ];
  FD_TEST( fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now, NULL ) );
  FD_TEST( !memcmp( tx_buf+1, "\x22\x22\x22\x22", 4UL ) );
  FD_TEST( !sc->send_retire_cid && sc->inflight_page_cnt==0U );
  FD_TEST( sc->cid_ctrl_mask==0x01U && !sc->ctrl_has_hs_done );
  now = fd_slow_conn_next_pto_deadline( sc, NULL, srv.ep.inflight_pool );
  FD_TEST( now!=LONG_MAX );
  FD_TEST( fd_slow_conn_on_pto( sc, NULL, srv.ep.inflight_pool, now )==1UL );
  FD_TEST( sc->send_retire_cid && !sc->hs_done_queued );

  /* Fill 8-bit sliding window to 7 pending retirements (seq 0..6) + active seq 7, then seq 8 fails */
  FD_TEST( rx_new_cid( sc, 3UL, 3UL, 0x33, now )==FD_SLOW_ERR_NO_ERROR ); /* retires 1, 2 -> mask=0x07 */
  FD_TEST( sc->cid_retire_mask==0x07U && sc->cid_active_mask==0x08U && sc->peer_cid_cur_off==3U );
  FD_TEST( rx_new_cid( sc, 4UL, 4UL, 0x44, now )==FD_SLOW_ERR_NO_ERROR );
  FD_TEST( rx_new_cid( sc, 5UL, 5UL, 0x55, now )==FD_SLOW_ERR_NO_ERROR );
  FD_TEST( rx_new_cid( sc, 6UL, 6UL, 0x66, now )==FD_SLOW_ERR_NO_ERROR );
  FD_TEST( rx_new_cid( sc, 7UL, 7UL, 0x77, now )==FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_base==0UL && sc->cid_retire_mask==0x7fU &&
           sc->cid_active_mask==0x80U && sc->peer_cid_cur_off==7U );
  FD_TEST( rx_new_cid( sc, 8UL, 8UL, 0x88, now )==FD_SLOW_ERR_CONNECTION_ID_LIMIT_ERROR );
  FD_TEST( sc->peer_cid_base==0UL && sc->cid_retire_mask==0x7fU &&
           sc->cid_active_mask==0x80U && sc->peer_cid_cur_off==7U );

  FD_TEST( fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now, NULL ) );
  FD_TEST( sc->cid_ctrl_mask==0x7fU && !sc->send_retire_cid );
  fd_slow_frame_ack_t ack = { .largest_acked = sc->ctrl_pn };
  FD_TEST( !fd_slow_conn_on_ack( sc, &ack, srv.ep.inflight_pool, now+1000000L ) );
  FD_TEST( sc->cid_retire_mask==0U && sc->cid_ctrl_mask==0U &&
           !sc->send_retire_cid && sc->ctrl_pn==FD_SLOW_PN_NONE );
  FD_TEST( sc->peer_cid_base==7UL && sc->cid_active_mask==0x01U &&
           sc->peer_cid_cur_off==0U && sc->peer_cid_rpt_off==0U );

  /* Window shifted to base=7: seq=8 now succeeds */
  FD_TEST( rx_new_cid( sc, 8UL, 8UL, 0x88, now )==FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_base==7UL && sc->cid_active_mask==0x02U &&
           sc->peer_cid_cur_off==1U && sc->cid_retire_mask==0x01U );
  FD_TEST( fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now, NULL ) );
  ack.largest_acked = sc->ctrl_pn;
  FD_TEST( !fd_slow_conn_on_ack( sc, &ack, srv.ep.inflight_pool, now+2000000L ) );
  FD_TEST( sc->peer_cid_base==8UL && sc->cid_active_mask==0x01U &&
           sc->cid_retire_mask==0U && sc->peer_cid_cur_off==0U );

  /* Re-sent duplicate active CID with higher retire_prior_to retires current CID and switches */
  FD_TEST( rx_new_cid( sc, 9UL, 8UL, 0x99, now )==FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_base==8UL && sc->cid_active_mask==0x03U &&
           sc->peer_cid_cur_off==0U && !sc->send_retire_cid );
  FD_TEST( !memcmp( sc->peer_cid.buf, "\x88\x88\x88\x88", 4UL ) );
  FD_TEST( rx_new_cid( sc, 9UL, 9UL, 0x99, now )==FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_base==8UL && sc->cid_active_mask==0x02U &&
           sc->peer_cid_cur_off==1U && sc->peer_cid_rpt_off==1U &&
           sc->cid_retire_mask==0x01U && sc->send_retire_cid );
  FD_TEST( !memcmp( sc->peer_cid.buf, "\x99\x99\x99\x99", 4UL ) );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

FD_UNIT_TEST( rfc9000_peer_cid_same_pkt_ack_and_16x_rotations ) {
  long now = 1000000000L;
  slow_test_cfg_t srv_cfg = { .is_server = 1, .conn_cnt = 8U, .handshake_cnt = 4U };
  slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U };
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &srv_cfg, 133U, now );
  slow_test_owned_ep_create( &cli, &cli_cfg, 134U, now );
  FD_TEST( slow_test_ep_connect( &cli.ep, 0x0a000001U, 8000U, 0x0a000002U, 55002U, NULL, now ) );
  slow_test_pump_pair( &cli, &srv, &now, 24UL );
  now += 30000000L;
  slow_test_ep_service( &cli.ep, now );
  slow_test_pump_pair( &cli, &srv, &now, 8UL );
  fd_slow_conn_t * sc = srv.ep.rec.last_conn;
  FD_TEST( sc->hs_done_acked && sc->ctrl_pn == FD_SLOW_PN_NONE );

  /* Rotate 16 times back-to-back (crossing 8-bit bitmap wraparound twice) where
     each peer packet carries [NEW_CONNECTION_ID(seq=k, rpt=k), ACK(prev ctrl_pn)].
     NEW_CONNECTION_ID MUST NOT clobber ctrl_pn or cid_ctrl_mask before ACK runs. */
  uchar tx_buf[ 256 ];
  for( ulong k=1UL; k<=16UL; k++ ) {
    ulong prev_ctrl_pn = sc->ctrl_pn;
    FD_TEST( rx_new_cid( sc, k, k, (uchar)(0x10U + k), now ) == FD_SLOW_ERR_NO_ERROR );
    FD_TEST( sc->peer_cid_base + (ulong)sc->peer_cid_cur_off == k );
    if( prev_ctrl_pn != FD_SLOW_PN_NONE ) {
      FD_TEST( sc->ctrl_pn == prev_ctrl_pn );
      FD_TEST( sc->cid_ctrl_mask == 0x01U );
      FD_TEST( sc->cid_retire_mask == 0x03U && sc->peer_cid_base == k - 2UL );
      fd_slow_frame_ack_t ack = { .largest_acked = prev_ctrl_pn };
      FD_TEST( !fd_slow_conn_on_ack( sc, &ack, srv.ep.inflight_pool, now + 100000L ) );
      FD_TEST( sc->ctrl_pn == FD_SLOW_PN_NONE && sc->cid_ctrl_mask == 0U );
      FD_TEST( sc->peer_cid_base == k - 1UL && sc->cid_retire_mask == 0x01U &&
               sc->cid_active_mask == 0x02U && sc->peer_cid_cur_off == 1U );
      FD_TEST( sc->send_retire_cid == 1U );
    } else {
      FD_TEST( sc->peer_cid_base == 0UL && sc->cid_retire_mask == 0x01U &&
               sc->cid_active_mask == 0x02U && sc->peer_cid_cur_off == 1U );
    }

    FD_TEST( fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now, NULL ) > 0UL );
    FD_TEST( sc->ctrl_pn != FD_SLOW_PN_NONE );
    FD_TEST( sc->cid_ctrl_mask == 0x01U && !sc->send_retire_cid );
    now += 1000000L;
  }

  /* Final ACK clears the last retirement and shifts base to 16 */
  fd_slow_frame_ack_t fin_ack = { .largest_acked = sc->ctrl_pn };
  FD_TEST( !fd_slow_conn_on_ack( sc, &fin_ack, srv.ep.inflight_pool, now + 100000L ) );
  FD_TEST( sc->cid_retire_mask == 0U && sc->cid_ctrl_mask == 0U &&
           !sc->send_retire_cid && sc->ctrl_pn == FD_SLOW_PN_NONE );
  FD_TEST( sc->peer_cid_base == 16UL && sc->cid_active_mask == 0x01U &&
           sc->peer_cid_cur_off == 0U && sc->peer_cid_rpt_off == 0U );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

FD_UNIT_TEST( rfc9000_ctrl_bundle_partial_fit ) {
  long now = 1000000000L;
  slow_test_cfg_t srv_cfg = { .is_server = 1, .conn_cnt = 8U, .handshake_cnt = 4U };
  slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U };
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &srv_cfg, 135U, now );
  slow_test_owned_ep_create( &cli, &cli_cfg, 136U, now );
  FD_TEST( slow_test_ep_connect( &cli.ep, 0x0a000001U, 8000U, 0x0a000002U, 55003U, NULL, now ) );
  slow_test_pump_pair( &cli, &srv, &now, 24UL );
  now += 30000000L;
  slow_test_ep_service( &cli.ep, now );
  slow_test_pump_pair( &cli, &srv, &now, 8UL );
  fd_slow_conn_t * sc = srv.ep.rec.last_conn;
  FD_TEST( sc->hs_done_acked );

  /* Anchor window at 2^30 (valid invariant: active seq 2^30 at offset 0) and
     queue two 9-byte (8B varint) CID retirements at (1<<30) and (1<<30)+2
     plus HANDSHAKE_DONE.
     With 8B peer_cid + 1B hdr + 1B pn + 16B tag = 26B overhead:
     - 6B payload: HANDSHAKE_DONE (1B) fits, 9B RETIRE_CID does not.
     - 10B payload: exactly 1 of 2 9B RETIRE_CID frames fits. */
  sc->peer_cid_base    = 1UL << 30;
  sc->cid_active_mask  = 0x01U;
  sc->cid_retire_mask  = 0U;
  sc->cid_ctrl_mask    = 0U;
  sc->peer_cid_cur_off = 0U;
  sc->peer_cid_rpt_off = 0U;

  int             skip_ack;
  fd_slow_frame_t nf = { .type = FD_SLOW_FRAME_NEW_CID };
  nf.new_cid.cid.len = 8U;
  fd_memset( nf.new_cid.cid.buf, 0x22, 8UL );
  nf.new_cid.seq = (1UL << 30) + 2UL; nf.new_cid.retire_prior_to = 0UL;
  FD_TEST( fd_slow_conn_rx_ctrl_frame( sc, &nf, now, &skip_ack ) == FD_SLOW_ERR_NO_ERROR );
  fd_memset( nf.new_cid.cid.buf, 0x33, 8UL );
  nf.new_cid.seq = (1UL << 30) + 3UL; nf.new_cid.retire_prior_to = (1UL << 30) + 3UL;
  FD_TEST( fd_slow_conn_rx_ctrl_frame( sc, &nf, now, &skip_ack ) == FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_base == (1UL << 30) && sc->cid_retire_mask == 0x05U &&
           sc->cid_active_mask == 0x08U && sc->peer_cid_cur_off == 3U );

  sc->hs_done_acked   = 0U;
  sc->hs_done_queued  = 1U;
  sc->send_retire_cid = 1U;
  sc->ctrl_pn         = FD_SLOW_PN_NONE;

  uchar tx_buf[ 256 ];
  uint  pn_len  = fd_slow_pn_enc_len( sc->tx_pktnum, sc->largest_acked_pn );
  ulong tight_0 = 1UL + (ulong)sc->peer_cid.len + (ulong)pn_len + 6UL + FD_SLOW_TAG_SZ;
  FD_TEST( tight_0 >= 32UL );
  FD_TEST( fd_slow_tx_1rtt_ctrl( sc, tx_buf, tight_0, srv.ep.inflight_pool, 8U, now, NULL ) > 0UL );
  FD_TEST( sc->ctrl_has_hs_done == 1U && sc->cid_ctrl_mask == 0U );
  FD_TEST( sc->hs_done_queued == 0U && sc->send_retire_cid == 1U );

  /* ACKing ctrl_pn MUST confirm HANDSHAKE_DONE without dropping the 2 unsent retirements */
  fd_slow_frame_ack_t ack0 = { .largest_acked = sc->ctrl_pn };
  FD_TEST( !fd_slow_conn_on_ack( sc, &ack0, srv.ep.inflight_pool, now + 100000L ) );
  FD_TEST( sc->hs_done_acked == 1U );
  FD_TEST( sc->peer_cid_base == (1UL << 30) && sc->cid_retire_mask == 0x05U &&
           sc->send_retire_cid == 1U );

  /* Now allow 10B payload room: exactly 1 of the 2 9-byte RETIRE_CONNECTION_ID frames fits */
  pn_len        = fd_slow_pn_enc_len( sc->tx_pktnum, sc->largest_acked_pn );
  ulong tight_1 = 1UL + (ulong)sc->peer_cid.len + (ulong)pn_len + 10UL + FD_SLOW_TAG_SZ;
  FD_TEST( fd_slow_tx_1rtt_ctrl( sc, tx_buf, tight_1, srv.ep.inflight_pool, 8U, now + 200000L, NULL ) > 0UL );
  FD_TEST( sc->ctrl_has_hs_done == 0U && sc->cid_ctrl_mask == 0x01U && sc->send_retire_cid == 1U );

  /* ACKing ctrl_pn pops ONLY (1<<30) and shifts base to (1<<30)+2 */
  fd_slow_frame_ack_t ack1 = { .largest_acked = sc->ctrl_pn };
  FD_TEST( !fd_slow_conn_on_ack( sc, &ack1, srv.ep.inflight_pool, now + 300000L ) );
  FD_TEST( sc->peer_cid_base == (1UL << 30) + 2UL && sc->cid_retire_mask == 0x01U &&
           sc->cid_active_mask == 0x02U && sc->peer_cid_cur_off == 1U &&
           sc->send_retire_cid == 1U );

  /* Full-size buffer sends and retires the remaining entry */
  FD_TEST( fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now + 400000L, NULL ) > 0UL );
  FD_TEST( sc->cid_ctrl_mask == 0x01U && sc->send_retire_cid == 0U );
  fd_slow_frame_ack_t ack2 = { .largest_acked = sc->ctrl_pn };
  FD_TEST( !fd_slow_conn_on_ack( sc, &ack2, srv.ep.inflight_pool, now + 500000L ) );
  FD_TEST( sc->cid_retire_mask == 0U && sc->cid_ctrl_mask == 0U &&
           sc->send_retire_cid == 0U && sc->ctrl_pn == FD_SLOW_PN_NONE );
  FD_TEST( sc->peer_cid_base == (1UL << 30) + 3UL && sc->cid_active_mask == 0x01U &&
           sc->peer_cid_cur_off == 0U );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

FD_UNIT_TEST( rfc9000_peer_cid_62bit_non_contiguous_and_limit ) {
  long now = 1000000000L;
  slow_test_cfg_t srv_cfg = { .is_server = 1, .conn_cnt = 8U, .handshake_cnt = 4U };
  slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U };
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &srv_cfg, 137U, now );
  slow_test_owned_ep_create( &cli, &cli_cfg, 138U, now );
  fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, 0x0a000001U, 8000U, 0x0a000002U, 55004U, NULL, now );
  FD_TEST( cc != NULL );
  slow_test_pump_pair( &cli, &srv, &now, 24UL );
  now += 30000000L;
  slow_test_ep_service( &cli.ep, now );
  slow_test_pump_pair( &cli, &srv, &now, 8UL );
  fd_slow_conn_t * sc = srv.ep.rec.last_conn;
  FD_TEST( sc->hs_done_acked );

  /* RFC 9000 §5.1.1: active_connection_id_limit = 2 enforcement */
  FD_TEST( rx_new_cid( sc, 1UL, 0UL, 0x11, now ) == FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_base == 0UL && sc->cid_active_mask == 0x03U && sc->peer_cid_cur_off == 0U );
  /* 3rd unretired CID MUST fail with CONNECTION_ID_LIMIT_ERROR without mutating state */
  FD_TEST( rx_new_cid( sc, 2UL, 0UL, 0x22, now ) == FD_SLOW_ERR_CONNECTION_ID_LIMIT_ERROR );
  FD_TEST( sc->peer_cid_base == 0UL && sc->cid_active_mask == 0x03U && sc->cid_retire_mask == 0U );

  /* Invalid NEW_CONNECTION_ID frames return PROTOCOL_VIOLATION */
  int             skip_ack;
  fd_slow_frame_t bad = { .type = FD_SLOW_FRAME_NEW_CID };
  bad.new_cid.seq = 2UL; bad.new_cid.retire_prior_to = 3UL; bad.new_cid.cid.len = 4U;
  FD_TEST( fd_slow_conn_rx_ctrl_frame( sc, &bad, now, &skip_ack ) == FD_SLOW_ERR_PROTOCOL_VIOLATION );
  bad.new_cid.seq = FD_SLOW_VARINT_MAX + 1UL; bad.new_cid.retire_prior_to = 0UL; bad.new_cid.cid.len = 4U;
  FD_TEST( fd_slow_conn_rx_ctrl_frame( sc, &bad, now, &skip_ack ) == FD_SLOW_ERR_PROTOCOL_VIOLATION );
  bad.new_cid.seq = 2UL; bad.new_cid.retire_prior_to = 2UL; bad.new_cid.cid.len = 0U;
  FD_TEST( fd_slow_conn_rx_ctrl_frame( sc, &bad, now, &skip_ack ) == FD_SLOW_ERR_PROTOCOL_VIOLATION );
  bad.new_cid.cid.len = (uchar)(FD_SLOW_CID_SZ_MAX + 1UL);
  FD_TEST( fd_slow_conn_rx_ctrl_frame( sc, &bad, now, &skip_ack ) == FD_SLOW_ERR_PROTOCOL_VIOLATION );

  /* Gap >= 8 while tracked CIDs exist fails with CONNECTION_ID_LIMIT_ERROR without mutating state */
  FD_TEST( rx_new_cid( sc, 8UL, 8UL, 0x88, now ) == FD_SLOW_ERR_CONNECTION_ID_LIMIT_ERROR );
  FD_TEST( rx_new_cid( sc, 10000000000UL, 5000000000UL, 0xaa, now ) == FD_SLOW_ERR_CONNECTION_ID_LIMIT_ERROR );
  FD_TEST( sc->peer_cid_base == 0UL && sc->cid_active_mask == 0x03U && sc->cid_retire_mask == 0U );

  /* Non-contiguous gap within 8-slot window (seq=5, rpt=3) retires ONLY issued seqs (0, 1), not 2..4 */
  FD_TEST( rx_new_cid( sc, 5UL, 3UL, 0x55, now ) == FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_base == 0UL && sc->cid_active_mask == 0x20U &&
           sc->peer_cid_cur_off == 5U && sc->peer_cid_rpt_off == 3U &&
           sc->cid_retire_mask == 0x03U );

  /* Out-of-order NEW_CONNECTION_ID with seq=2 < rpt=3 queues directly for retirement */
  FD_TEST( rx_new_cid( sc, 2UL, 0UL, 0x42, now ) == FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_base == 0UL && sc->cid_active_mask == 0x20U &&
           sc->peer_cid_cur_off == 5U && sc->cid_retire_mask == 0x07U );

  /* Emit 1-RTT control packet with 8B peer CID matching client's our_cid so client decrypts it */
  uchar saved_cid[ FD_SLOW_CID_SZ_MAX ];
  uchar saved_len = sc->peer_cid.len;
  fd_memcpy( saved_cid, sc->peer_cid.buf, saved_len );
  sc->peer_cid.len = (uchar)FD_SLOW_CID_SZ;
  FD_STORE( ulong, sc->peer_cid.buf, cc->our_cid );

  uchar tx_buf[ 256 ];
  ulong enc_sz = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now, NULL );
  FD_TEST( enc_sz > 0UL && sc->cid_ctrl_mask == 0x07U );

  fd_slow_rx_err_t rx_err = {0};
  fd_slow_rx_pkt_t rx_pkt;
  FD_TEST( fd_slow_conn_rx_1rtt( cc, tx_buf, enc_sz, now, &rx_pkt, &rx_err ) == FD_SLOW_RX_OK );
  fd_slow_frame_iter_t it;
  fd_slow_frame_iter_init( &it, rx_pkt.payload, rx_pkt.payload_sz, FD_SLOW_ENC_APP, 0U );
  fd_slow_frame_t f;
  ulong got_seqs[ 4 ];
  ulong got_cnt = 0UL;
  while( fd_slow_frame_iter_next( &it, &f ) > 0 ) {
    if( f.type == FD_SLOW_FRAME_RETIRE_CID ) {
      FD_TEST( got_cnt < 4UL );
      got_seqs[ got_cnt++ ] = f.retire_cid.seq;
    }
  }
  FD_TEST( got_cnt == 3UL && got_seqs[ 0 ] == 0UL && got_seqs[ 1 ] == 1UL && got_seqs[ 2 ] == 2UL );

  /* ACK shifts base from 0 to rpt=3 (clamped so base <= cur_rpt; never skips unretired holes 3..4).
     Late active seq=4 >= 3 MUST be tracked against active_connection_id_limit = 2,
     while stale seq=2 < base=3 is ignored. */
  fd_slow_frame_ack_t ack = { .largest_acked = sc->ctrl_pn };
  FD_TEST( !fd_slow_conn_on_ack( sc, &ack, srv.ep.inflight_pool, now + 100000L ) );
  FD_TEST( sc->peer_cid_base == 3UL && sc->cid_active_mask == 0x04U &&
           sc->cid_retire_mask == 0U && sc->peer_cid_cur_off == 2U &&
           sc->peer_cid_rpt_off == 0U );
  FD_TEST( rx_new_cid( sc, 4UL, 0UL, 0x44, now ) == FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_base == 3UL && sc->cid_active_mask == 0x06U &&
           sc->cid_retire_mask == 0U && sc->peer_cid_cur_off == 2U );
  FD_TEST( rx_new_cid( sc, 6UL, 3UL, 0x66, now ) == FD_SLOW_ERR_CONNECTION_ID_LIMIT_ERROR );
  FD_TEST( rx_new_cid( sc, 2UL, 0UL, 0x22, now ) == FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_base == 3UL && sc->cid_active_mask == 0x06U && sc->cid_retire_mask == 0U );

  /* Anchor window at 62-bit base = 10000000000UL (valid invariant: active at off 0) */
  sc->peer_cid_base    = 10000000000UL;
  sc->cid_active_mask  = 0x01U;
  sc->cid_retire_mask  = 0U;
  sc->cid_ctrl_mask    = 0U;
  sc->peer_cid_cur_off = 0U;
  sc->peer_cid_rpt_off = 0U;
  sc->peer_cid.len     = 4U;
  fd_memset( sc->peer_cid.buf, 0xaa, 4UL );

  /* Non-contiguous gap at 62-bit base retires only 10000000000UL, not unissued 10000000001UL */
  FD_TEST( rx_new_cid( sc, 10000000003UL, 10000000002UL, 0xbb, now ) == FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_base == 10000000000UL && sc->cid_active_mask == 0x08U &&
           sc->peer_cid_cur_off == 3U && sc->peer_cid_rpt_off == 2U &&
           sc->cid_retire_mask == 0x01U );
  sc->peer_cid.len = (uchar)FD_SLOW_CID_SZ;
  FD_STORE( ulong, sc->peer_cid.buf, cc->our_cid );
  enc_sz = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now + 200000L, NULL );
  FD_TEST( enc_sz > 0UL && sc->cid_ctrl_mask == 0x01U );
  FD_TEST( fd_slow_conn_rx_1rtt( cc, tx_buf, enc_sz, now + 200000L, &rx_pkt, &rx_err ) == FD_SLOW_RX_OK );
  fd_slow_frame_iter_init( &it, rx_pkt.payload, rx_pkt.payload_sz, FD_SLOW_ENC_APP, 0U );
  got_cnt = 0UL;
  while( fd_slow_frame_iter_next( &it, &f ) > 0 ) {
    if( f.type == FD_SLOW_FRAME_RETIRE_CID ) {
      FD_TEST( got_cnt < 4UL );
      got_seqs[ got_cnt++ ] = f.retire_cid.seq;
    }
  }
  FD_TEST( got_cnt == 1UL && got_seqs[ 0 ] == 10000000000UL );

  sc->peer_cid.len = saved_len;
  fd_memcpy( sc->peer_cid.buf, saved_cid, saved_len );

  /* Zero-length peer_cid rejects NEW_CONNECTION_ID with PROTOCOL_VIOLATION (RFC 9000 §19.15) */
  sc->peer_cid.len = 0U;
  FD_TEST( rx_new_cid( sc, 10000000004UL, 10000000004UL, 0xcc, now ) == FD_SLOW_ERR_PROTOCOL_VIOLATION );

  /* Signed-overflow-safe ctrl loss detection */
  sc->ctrl_pn          = 1UL;
  sc->largest_acked_pn = 2UL; /* gap < 3 -> time-loss check */
  sc->ctrl_sent_ts     = LONG_MIN + 1000L;
  FD_TEST( fd_slow_conn_detect_ctrl_loss( sc, 1000L ) == 1UL );
  FD_TEST( sc->cid_ctrl_mask == 0U && sc->ctrl_pn == FD_SLOW_PN_NONE );
  sc->ctrl_pn          = 1UL;
  sc->largest_acked_pn = 2UL;
  sc->ctrl_sent_ts     = 5000000000L;
  FD_TEST( fd_slow_conn_detect_ctrl_loss( sc, 1000L ) == 0UL ); /* now < ctrl_sent_ts */

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

FD_UNIT_TEST( rfc9000_peer_cid_reorder_and_dup_inflight ) {
  long now = 1000000000L;
  slow_test_cfg_t srv_cfg = { .is_server = 1, .conn_cnt = 8U, .handshake_cnt = 4U };
  slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U };
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &srv_cfg, 141U, now );
  slow_test_owned_ep_create( &cli, &cli_cfg, 142U, now );
  FD_TEST( slow_test_ep_connect( &cli.ep, 0x0a000001U, 8000U, 0x0a000002U, 55007U, NULL, now ) );
  slow_test_pump_pair( &cli, &srv, &now, 24UL );
  now += 30000000L;
  slow_test_ep_service( &cli.ep, now );
  slow_test_pump_pair( &cli, &srv, &now, 8UL );
  fd_slow_conn_t * sc = srv.ep.rec.last_conn;
  FD_TEST( sc->hs_done_acked && sc->ctrl_pn == FD_SLOW_PN_NONE );

  /* Peer sends NEW_CID(seq=1, rpt=0) (delayed) and NEW_CID(seq=2, rpt=1) (arrives first). */
  FD_TEST( rx_new_cid( sc, 2UL, 1UL, 0x22, now ) == FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_base == 0UL && sc->cid_active_mask == 0x04U &&
           sc->cid_retire_mask == 0x01U && sc->peer_cid_cur_off == 2U &&
           sc->peer_cid_rpt_off == 1U && sc->send_retire_cid == 1U );

  /* Send RETIRE_CONNECTION_ID(0); duplicate NEW_CID(seq=2, rpt=1) while RETIRE(0)
     is in-flight MUST NOT spuriously re-arm send_retire_cid or overwrite ctrl_pn. */
  uchar tx_buf[ 256 ];
  FD_TEST( fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now, NULL ) > 0UL );
  ulong in_flight_pn = sc->ctrl_pn;
  FD_TEST( in_flight_pn != FD_SLOW_PN_NONE && sc->cid_ctrl_mask == 0x01U && sc->send_retire_cid == 0U );
  FD_TEST( rx_new_cid( sc, 2UL, 1UL, 0x22, now ) == FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->send_retire_cid == 0U && sc->ctrl_pn == in_flight_pn );

  /* ACK RETIRE(0): base MUST clamp at cur_rpt = 1 (NOT jump to 2). */
  fd_slow_frame_ack_t ack = { .largest_acked = in_flight_pn };
  FD_TEST( !fd_slow_conn_on_ack( sc, &ack, srv.ep.inflight_pool, now + 100000L ) );
  FD_TEST( sc->peer_cid_base == 1UL && sc->cid_active_mask == 0x02U &&
           sc->cid_retire_mask == 0U && sc->peer_cid_cur_off == 1U &&
           sc->peer_cid_rpt_off == 0U );

  /* Late NEW_CID(seq=1, rpt=0) arrives: tracked as active CID (2 active total). */
  FD_TEST( rx_new_cid( sc, 1UL, 0UL, 0x11, now ) == FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_base == 1UL && sc->cid_active_mask == 0x03U &&
           sc->cid_retire_mask == 0U && sc->peer_cid_cur_off == 1U &&
           sc->send_retire_cid == 0U );

  /* 3rd unretired CID (seq=3, rpt=1) MUST fail with CONNECTION_ID_LIMIT_ERROR. */
  FD_TEST( rx_new_cid( sc, 3UL, 1UL, 0x33, now ) == FD_SLOW_ERR_CONNECTION_ID_LIMIT_ERROR );
  FD_TEST( sc->cid_active_mask == 0x03U && sc->cid_retire_mask == 0U );

  /* Retiring seq=1 via (seq=3, rpt=2) succeeds and queues RETIRE_CONNECTION_ID(1). */
  FD_TEST( rx_new_cid( sc, 3UL, 2UL, 0x33, now ) == FD_SLOW_ERR_NO_ERROR );
  FD_TEST( sc->peer_cid_base == 1UL && sc->cid_active_mask == 0x06U &&
           sc->cid_retire_mask == 0x01U && sc->peer_cid_cur_off == 1U &&
           sc->peer_cid_rpt_off == 1U && sc->send_retire_cid == 1U );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

FD_UNIT_TEST( rfc9000_hybrid_retry_dup_ignored_no_error_metric ) {
  long now = 1000000000L;
  uint sip = 0x0a000001U;
  uint cip = 0x0a000002U;

  slow_test_cfg_t srv_cfg = { .is_server = 1, .conn_cnt = 8U, .handshake_cnt = 4U, .retry_enabled = 1 };
  slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U };
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &srv_cfg, 139U, now );
  slow_test_owned_ep_create( &cli, &cli_cfg, 140U, now );

  fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 55005U, NULL, now );
  FD_TEST( cc != NULL );
  slow_test_pump_pair( &cli, &srv, &now, 24UL );

  /* 2-packet hybrid ClientHello triggers 2 Retry packets from server; the 2nd is
     silently ignored (rc==1) and MUST NOT increment conn_err_retry_fail_cnt. */
  FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( srv.ep.metrics.conn_retry_cnt == 2UL );
  FD_TEST( cli.ep.metrics.conn_retry_cnt == 1UL );
  FD_TEST( cli.ep.metrics.conn_err_retry_fail_cnt == 0UL );

  /* Corrupted first Retry on a fresh client conn MUST return -1 and increment conn_err_retry_fail_cnt */
  fd_slow_conn_t * cc2 = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 55006U, NULL, now );
  FD_TEST( cc2 != NULL );
  slow_test_pkt_t p;
  FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &p ) );
  slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  slow_test_ep_service( &srv.ep, now );
  FD_TEST( slow_test_tx_q_pop( &srv.tx_q, &p ) );
  p.buf[ p.sz - 1UL ] ^= 0x01U; /* corrupt Retry integrity tag */
  slow_test_ep_rx_pkt( &cli.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  slow_test_ep_service( &cli.ep, now );
  FD_TEST( cli.ep.metrics.conn_err_retry_fail_cnt == 1UL );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

FD_UNIT_TEST( rfc9002_loss_suppresses_pto_and_preserves_key_discard ) {
  void * pool_mem = aligned_alloc( fd_slow_inflight_pool_align(), fd_slow_inflight_pool_footprint( 16UL ) );
  FD_TEST( pool_mem != NULL );
  fd_slow_inflight_page_t * pool = fd_slow_inflight_pool_join(
      fd_slow_inflight_pool_new( pool_mem, 16UL ) );
  FD_TEST( pool != NULL );

  fd_slow_conn_t conn;
  fd_memset( &conn, 0, sizeof(conn) );
  long t0 = 1000000000L; /* 1 s */
  fd_slow_conn_init( &conn, 0x3333UL, 0x0a000001U, 1234U, 0x0a000002U, 8000U,
                     &(fd_slow_conn_cfg_t){ 0, 65536UL, 65536UL, 64UL, 0UL, 0L, 3000000000L }, t0 );
  conn.state                 = FD_SLOW_CONN_STATE_ACTIVE;
  conn.hs_confirmed          = 1U;
  conn.peer_max_ack_delay_ns = 0L;

  fd_slow_rtt_update( &conn.rtt, 100000000L, 0L, 0L, 1, t0 );
  long loss_delay = fd_slow_loss_delay( &conn.rtt );
  long pto_app    = fd_slow_pto_ns( &conn.rtt, 0L, 0U );
  FD_TEST( loss_delay > 100000000L );
  FD_TEST( pto_app > 100000000L );

  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    0UL, t0, 1200U, FD_SLOW_INFLIGHT_TYPE_PING ) != NULL );
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    1UL, t0 + 10000000L, 1200U, FD_SLOW_INFLIGHT_TYPE_PING ) != NULL );
  conn.tx_pktnum = 2UL;

  /* ACK PN 1 -> largest_acked_pn = 1, PN 0 has active loss_dl = t0 + loss_delay */
  fd_slow_frame_ack_t ack1 = { .largest_acked = 1UL, .first_range = 0UL };
  FD_TEST( fd_slow_conn_on_ack( &conn, &ack1, pool, t0 + 20000000L ) == 0 );
  FD_TEST( conn.largest_acked_pn == 1UL );
  loss_delay = fd_slow_loss_delay( &conn.rtt );
  pto_app    = fd_slow_pto_ns( &conn.rtt, 0L, 0U );

  /* Force pto_dl strictly earlier than loss_dl */
  long loss_dl = t0 + loss_delay;
  conn.last_ae_tx_ts = loss_dl - pto_app - 50000000L;
  long pto_dl = conn.last_ae_tx_ts + pto_app;
  FD_TEST( pto_dl < loss_dl );

  /* RFC 9002 §6.2.1: next_pto_deadline MUST return loss_dl (suppressing earlier pto_dl) */
  FD_TEST( fd_slow_conn_next_pto_deadline( &conn, NULL, pool ) == loss_dl );

  /* Firing on_pto at pto_dl (< loss_dl) MUST NOT fire PTO or increment pto_cnt */
  FD_TEST( fd_slow_conn_on_pto( &conn, NULL, pool, pto_dl ) == 0UL );
  FD_TEST( conn.send_ping  == 0U );
  FD_TEST( conn.cc.pto_cnt == 0U );

  /* Independent rx_prev_discard_ts earlier than loss_dl MUST still be scheduled and fired */
  conn.has_rx_prev        = 1U;
  conn.rx_prev_discard_ts = pto_dl + 10000000L;
  FD_TEST( conn.rx_prev_discard_ts < loss_dl );
  FD_TEST( fd_slow_conn_next_pto_deadline( &conn, NULL, pool ) == conn.rx_prev_discard_ts );
  FD_TEST( fd_slow_conn_on_pto( &conn, NULL, pool, conn.rx_prev_discard_ts ) == 0UL );
  FD_TEST( conn.has_rx_prev == 0U );
  FD_TEST( conn.send_ping   == 0U );
  FD_TEST( conn.cc.pto_cnt  == 0U );

  /* At loss_dl (even with pto_dl already expired), on_pto pops loss and suppresses PTO */
  FD_TEST( fd_slow_conn_on_pto( &conn, NULL, pool, loss_dl ) == 1UL );
  FD_TEST( conn.inflight_page_cnt == 0U );
  FD_TEST( conn.send_ping         == 0U );
  FD_TEST( conn.cc.pto_cnt        == 0U );

  fd_slow_conn_fini( &conn, pool );
  fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( pool ) );
  free( pool_mem );
}

FD_UNIT_TEST( crypto_ooo_5th_range_skips_ack ) {
  long now = 1000000000L;
  slow_test_cfg_t srv_cfg = { .is_server = 1, .conn_cnt = 4U, .handshake_cnt = 4U };
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_create( &srv, &srv_cfg, 123U, now );

  fd_slow_conn_t conn;
  fd_slow_hs_t   hs;
  fd_memset( &conn, 0, sizeof(conn) );
  fd_memset( &hs,   0, sizeof(hs)   );
  fd_slow_conn_init( &conn, 0x2222UL, 0x0a000001U, 1234U, 0x0a000002U, 8000U,
                     &(fd_slow_conn_cfg_t){ 1, 65536UL, 65536UL, 64UL, 0UL, 0L, 3000000000L }, now );
  uchar odcid[ 8 ] = { 1, 2, 3, 4, 5, 6, 7, 8 };
  fd_slow_hs_init( &hs, 0U, odcid, 8UL, 1, now );
  fd_slow_tp_t tp;
  fd_slow_tp_build( &tp, &conn, &hs, 25000000L );
  FD_TEST( fd_slow_tls_hs_init( &hs.tls, srv.ep.tls, 1, &tp, NULL ) == 0 );

  uchar chunk[ 10 ] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
  uchar frame[ 64 ];
  fd_slow_rx_err_t err = {0};

  /* Feed 4 disjoint out-of-order CRYPTO ranges: all 4 buffered & ACKed */
  for( ulong i=0UL; i<4UL; i++ ) {
    ulong off = (i + 1UL) * 100UL;
    ulong fsz = fd_slow_enc_crypto( frame, sizeof(frame), off, chunk, sizeof(chunk) );
    FD_TEST( fsz > 0UL );
    fd_slow_rx_pkt_t pkt = { .pn = i + 1UL, .payload = frame, .payload_sz = fsz };
    int rc = fd_slow_hs_rx_frames( &conn, &hs, FD_SLOW_ENC_INITIAL, &pkt, srv.ep.inflight_pool, now, &err );
    FD_TEST( rc == FD_SLOW_RX_OK );
    FD_TEST( hs.tls.rx[ 0 ].rcvd.cnt == (uint)(i + 1UL) );
    FD_TEST( hs.ack_rx[ 0 ].largest_rx_pn == i + 1UL );
  }

  /* 5th disjoint OOO range MUST drop without error AND skip ACK (largest_rx_pn stays 4) */
  ulong fsz5 = fd_slow_enc_crypto( frame, sizeof(frame), 500UL, chunk, sizeof(chunk) );
  FD_TEST( fsz5 > 0UL );
  fd_slow_rx_pkt_t pkt5 = { .pn = 5UL, .payload = frame, .payload_sz = fsz5 };
  int rc5 = fd_slow_hs_rx_frames( &conn, &hs, FD_SLOW_ENC_INITIAL, &pkt5, srv.ep.inflight_pool, now, &err );
  FD_TEST( rc5 == FD_SLOW_RX_OK );
  FD_TEST( hs.tls.rx[ 0 ].rcvd.cnt == 4U );
  FD_TEST( hs.ack_rx[ 0 ].largest_rx_pn == 4UL );
  FD_TEST( !fd_slow_ack_is_dup( &hs.ack_rx[ 0 ], 5UL ) );

  /* Overlapping OOO range merges into existing slot and IS ACKed */
  ulong fsz6 = fd_slow_enc_crypto( frame, sizeof(frame), 405UL, chunk, sizeof(chunk) );
  FD_TEST( fsz6 > 0UL );
  fd_slow_rx_pkt_t pkt6 = { .pn = 6UL, .payload = frame, .payload_sz = fsz6 };
  int rc6 = fd_slow_hs_rx_frames( &conn, &hs, FD_SLOW_ENC_INITIAL, &pkt6, srv.ep.inflight_pool, now, &err );
  FD_TEST( rc6 == FD_SLOW_RX_OK );
  FD_TEST( hs.tls.rx[ 0 ].rcvd.cnt == 4U );
  FD_TEST( hs.ack_rx[ 0 ].largest_rx_pn == 6UL );

  fd_slow_hs_fini( &hs, srv.ep.inflight_pool, &conn.cc );
  fd_slow_conn_fini( &conn, srv.ep.inflight_pool );
  slow_test_owned_ep_destroy( &srv );
}

FD_UNIT_TEST( rfc9001_key_update_ack_only_and_deferred_rx_prev_discard ) {
  long now = 12000000000L;
  uint sip = slow_test_ip4( 10, 14, 0, 1 );
  uint cip = slow_test_ip4( 10, 14, 0, 2 );

  slow_test_cfg_t srv_cfg = { .is_server = 1, .conn_cnt = 8U, .handshake_cnt = 4U, .max_dgram_frame_sz = 1200UL };
  slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U, .max_dgram_frame_sz = 1200UL };
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &srv_cfg, 1401U, now );
  slow_test_owned_ep_create( &cli, &cli_cfg, 1402U, now );

  fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 48001U, NULL, now );
  slow_test_pump_pair( &cli, &srv, &now, 20UL );
  fd_slow_conn_t * sc = srv.ep.rec.last_conn;
  FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE && sc->state == FD_SLOW_CONN_STATE_ACTIVE );

  /* Drain any remaining inflight/ctrl state on client */
  now += 40000000L;
  slow_test_ep_service( &srv.ep, now );
  slow_test_ep_service( &cli.ep, now );
  slow_test_pump_pair( &cli, &srv, &now, 10UL );
  FD_TEST( cc->inflight_page_cnt == 0U );
  FD_TEST( cc->ctrl_pn == FD_SLOW_PN_NONE );

  /* Part A (RFC 9001 §6.2): ACK-only packet sent after local key update
     clears key_update_in_flight even with 0 inflight entries (acked_cnt == 0). */
  FD_TEST( fd_slow_conn_initiate_key_update( cc ) == 0 );
  FD_TEST( cc->key_update_in_flight == 1U );
  FD_TEST( cc->has_rx_prev == 1U );
  FD_TEST( cc->rx_prev_discard_ts == LONG_MAX );
  FD_TEST( cc->key_phase_first_rx_pn == FD_SLOW_PN_NONE );

  /* next_pto_deadline MUST return LONG_MAX (not spin) when has_rx_prev==1
     and rx_prev_discard_ts==LONG_MAX with nothing in flight */
  FD_TEST( fd_slow_conn_next_pto_deadline( cc, NULL, cli.ep.inflight_pool ) == LONG_MAX );

  /* ACK of old-phase packet MUST NOT clear key_update_in_flight */
  if( cc->key_phase_first_tx_pn > 0UL ) {
    fd_slow_frame_ack_t old_ack = { .largest_acked = cc->key_phase_first_tx_pn - 1UL, .first_range = 0UL };
    FD_TEST( fd_slow_conn_on_ack( cc, &old_ack, cli.ep.inflight_pool, now ) == 0 );
    FD_TEST( cc->key_update_in_flight == 1U );
  }

  /* ACK of unsent PN MUST NOT clear key_update_in_flight even via direct ack_finish */
  {
    fd_slow_frame_ack_t unsent_ack = { .largest_acked = cc->tx_pktnum, .first_range = 0UL };
    fd_slow_inflight_ack_res_t ares;
    fd_slow_inflight_ack_res_init( &ares );
    fd_slow_conn_ack_finish( cc, &unsent_ack, &ares, now );
    FD_TEST( cc->key_update_in_flight == 1U );
  }

  /* Send an ACK-only 1-RTT packet in the new key phase (not added to inflight) */
  uchar ack_pkt[ FD_SLOW_UDP_PAYLOAD_MAX ];
  fd_slow_tx_pkt_t tx;
  FD_TEST( fd_slow_tx_1rtt_begin( &tx, ack_pkt, sizeof(ack_pkt), cc ) );
  ulong ack_only_pn = tx.pktnum;
  FD_TEST( ack_only_pn == cc->key_phase_first_tx_pn );
  FD_TEST( fd_slow_tx_pkt_ack( &tx, &cc->ack_rx, now, FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT, 4U ) > 0UL );
  ulong ack_pkt_sz = fd_slow_tx_pkt_finish( &tx, 0UL );
  FD_TEST( ack_pkt_sz > 0UL );
  FD_TEST( cc->inflight_page_cnt == 0U );
  FD_TEST( cc->tx_pktnum == ack_only_pn + 1UL );

  /* Peer ACK covering ack_only_pn clears key_update_in_flight with nothing in flight */
  {
    fd_slow_frame_ack_t new_ack = { .largest_acked = ack_only_pn, .first_range = 0UL };
    FD_TEST( fd_slow_conn_on_ack( cc, &new_ack, cli.ep.inflight_pool, now ) == 0 );
    FD_TEST( cc->key_update_in_flight == 0U );
  }

  /* Part B (RFC 9001 §6.5): rx_prev MUST NOT be discarded before the first
     authenticated new-phase packet arrives, even after > 3*PTO elapses. */
  long pto = fd_slow_pto_ns( &cc->rtt, cc->peer_max_ack_delay_ns, 0U );
  now += 5L * pto;
  FD_TEST( fd_slow_conn_on_pto( cc, NULL, cli.ep.inflight_pool, now ) == 0UL );
  FD_TEST( cc->has_rx_prev == 1U );
  FD_TEST( cc->rx_prev_discard_ts == LONG_MAX );

  /* Server (still in old phase 0) sends a packet -> client MUST still decrypt via rx_prev */
  uchar old_msg[ 16 ] = "still-old-phase";
  FD_TEST( slow_test_ep_send_dgram( &srv.ep, sc, old_msg, sizeof(old_msg), NULL, now ) == SLOW_TEST_SEND_OK );
  slow_test_pkt_t p;
  FD_TEST( slow_test_tx_q_pop( &srv.tx_q, &p ) );
  slow_test_ep_rx_pkt( &cli.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  FD_TEST( cli.ep.rec.dgram_rx_cnt == 1UL );
  FD_TEST( cc->has_rx_prev == 1U );
  FD_TEST( cc->rx_prev_discard_ts == LONG_MAX );
  FD_TEST( cc->key_phase_first_rx_pn == FD_SLOW_PN_NONE );

  /* Deliver client's new-phase ACK-only packet to server so server switches to phase 1 */
  slow_test_ep_rx_pkt( &srv.ep, cip, 48001U, sip, 8000U, ack_pkt, ack_pkt_sz, now );
  FD_TEST( sc->key_phase == 1U );

  /* Server sends a new-phase packet -> client authenticates it and NOW arms
     rx_prev_discard_ts = now + 3*PTO. */
  uchar new_msg[ 16 ] = "first-new-phase";
  FD_TEST( slow_test_ep_send_dgram( &srv.ep, sc, new_msg, sizeof(new_msg), NULL, now ) == SLOW_TEST_SEND_OK );
  FD_TEST( slow_test_tx_q_pop( &srv.tx_q, &p ) );
  long rx_new_ts = now;
  slow_test_ep_rx_pkt( &cli.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, rx_new_ts );
  FD_TEST( cli.ep.rec.dgram_rx_cnt == 2UL );
  FD_TEST( cc->key_phase_first_rx_pn != FD_SLOW_PN_NONE );
  FD_TEST( cc->has_rx_prev == 1U );
  FD_TEST( cc->rx_prev_discard_ts != LONG_MAX );
  FD_TEST( cc->rx_prev_discard_ts > rx_new_ts );

  /* Just before rx_prev_discard_ts: still retained */
  FD_TEST( fd_slow_conn_on_pto( cc, NULL, cli.ep.inflight_pool, cc->rx_prev_discard_ts - 1L ) == 0UL );
  FD_TEST( cc->has_rx_prev == 1U );

  /* At rx_prev_discard_ts: discarded & zeroized */
  long disc_ts = cc->rx_prev_discard_ts;
  FD_TEST( fd_slow_conn_on_pto( cc, NULL, cli.ep.inflight_pool, disc_ts ) == 0UL );
  FD_TEST( cc->has_rx_prev == 0U );
  FD_TEST( cc->rx_prev_discard_ts == LONG_MAX );
  uchar zeros[ FD_SLOW_KEY_SZ ] = { 0 };
  FD_TEST( memcmp( cc->rx_prev_pkt, zeros, FD_SLOW_KEY_SZ ) == 0 );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

FD_UNIT_TEST( rfc9002_persistent_congestion_requires_contiguous_loss ) {
  void * pool_mem = aligned_alloc( fd_slow_inflight_pool_align(), fd_slow_inflight_pool_footprint( 16UL ) );
  FD_TEST( pool_mem != NULL );
  fd_slow_inflight_page_t * pool = fd_slow_inflight_pool_join(
      fd_slow_inflight_pool_new( pool_mem, 16UL ) );
  FD_TEST( pool != NULL );

  fd_slow_conn_t conn;
  fd_memset( &conn, 0, sizeof(conn) );
  long t0 = 1000000000L; /* 1 s */
  fd_slow_conn_init( &conn, 0x4444UL, 0x0a000001U, 1234U, 0x0a000002U, 8000U,
                     &(fd_slow_conn_cfg_t){ 0, 65536UL, 65536UL, 64UL, 0UL, 0L, 3000000000L }, t0 );
  conn.state                 = FD_SLOW_CONN_STATE_ACTIVE;
  conn.hs_confirmed          = 1U;
  conn.peer_max_ack_delay_ns = 25000000L; /* 25 ms */

  /* Establish RTT sample at t0 so first_rtt_ts == t0; PC period = 3 * (100ms + 4*50ms + 25ms) = 975ms */
  fd_slow_rtt_update( &conn.rtt, 100000000L, 0L, 25000000L, 1, t0 );
  long pc_period = fd_slow_persistent_congestion_period( &conn.rtt, conn.peer_max_ack_delay_ns );
  FD_TEST( pc_period > 0L );


  /* Part A: Non-contiguous loss (PN 0 lost, PN 1 ACKed, PN 2 lost, span = 2*pc_period > pc_period).
     Regular loss halves cwnd, but MUST NOT collapse cwnd to min_cwnd via persistent congestion! */
  conn.cc.cwnd = 10UL * FD_SLOW_CC_CWND_MIN;
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    0UL, t0 + 1000000L, 1200U, FD_SLOW_INFLIGHT_TYPE_STREAM ) != NULL );
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    1UL, t0 + pc_period, 1200U, FD_SLOW_INFLIGHT_TYPE_STREAM ) != NULL );
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    2UL, t0 + 2L * pc_period + 10000000L, 1200U, FD_SLOW_INFLIGHT_TYPE_STREAM ) != NULL );
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    5UL, t0 + 2L * pc_period + 20000000L, 1200U, FD_SLOW_INFLIGHT_TYPE_STREAM ) != NULL );
  conn.cc.bytes_in_flight = 4UL * 1200UL;
  conn.tx_pktnum          = 6UL;

  /* ACK PN 1 and PN 5 (leaving PN 0 and PN 2 lost, separated by ACKed PN 1) */
  static uchar const ack_ranges_1_5[ 2 ] = { 2U, 0U }; /* gap=2 (skips 4,3,2), len=0 -> [1, 1] */
  fd_slow_frame_ack_t ack_1_5 = {
    .largest_acked = 5UL,
    .first_range   = 0UL,
    .range_cnt     = 1UL,
    .ranges_ptr    = ack_ranges_1_5,
    .ranges_sz     = sizeof(ack_ranges_1_5)
  };
  long t_ack = t0 + 2L * pc_period + 120000000L; /* 100ms RTT after PN 5 */
  FD_TEST( fd_slow_conn_on_ack( &conn, &ack_1_5, pool, t_ack ) == 0 );
  FD_TEST( fd_slow_conn_detect_loss( &conn, pool, t_ack ) == 2UL );
  /* Regular loss halved cwnd (from 10*min_cwnd to 5*min_cwnd), NOT min_cwnd! */
  FD_TEST( conn.cc.cwnd > FD_SLOW_CC_CWND_MIN );

  /* Part B: Contiguous loss (PN 10, PN 11 lost spanning > pc_period) MUST trigger PC -> cwnd == min_cwnd */
  conn.cc.cwnd = 10UL * FD_SLOW_CC_CWND_MIN;
  long t_base  = t_ack + 100000000L;
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    10UL, t_base, 1200U, FD_SLOW_INFLIGHT_TYPE_STREAM ) != NULL );
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    11UL, t_base + 2L * pc_period, 1200U, FD_SLOW_INFLIGHT_TYPE_STREAM ) != NULL );
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    14UL, t_base + 2L * pc_period + 10000000L, 1200U, FD_SLOW_INFLIGHT_TYPE_STREAM ) != NULL );
  conn.cc.bytes_in_flight = 3UL * 1200UL;
  conn.tx_pktnum          = 15UL;

  fd_slow_frame_ack_t ack_14 = { .largest_acked = 14UL, .first_range = 0UL };
  long t_ack2 = t_base + 2L * pc_period + 110000000L; /* 100ms RTT after PN 14 */
  FD_TEST( fd_slow_conn_on_ack( &conn, &ack_14, pool, t_ack2 ) == 0 );
  FD_TEST( fd_slow_conn_detect_loss( &conn, pool, t_ack2 ) == 2UL );
  FD_TEST( conn.cc.cwnd == FD_SLOW_CC_CWND_MIN );

  fd_slow_conn_fini( &conn, pool );
  fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( pool ) );
  free( pool_mem );
}

/* Test: NSS SSLKEYLOGFILE drain **************************************/

static int
test_is_lower_hex_64( char const * s ) {
  for( ulong i=0UL; i<64UL; i++ ) {
    char c = s[ i ];
    if( !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) ) return 0;
  }
  return 1;
}

static int
test_hex64_matches( char const *  hex64,
                    uchar const * raw32 ) {
  static char const lut[] = "0123456789abcdef";
  for( ulong i=0UL; i<32UL; i++ ) {
    if( hex64[ 2UL*i ] != lut[ raw32[ i ] >> 4 ] ||
        hex64[ 2UL*i + 1UL ] != lut[ raw32[ i ] & 0xfU ] ) {
      return 0;
    }
  }
  return 1;
}

FD_UNIT_TEST( keylog_drain ) {
  long now = 10000000000L;
  uint sip = slow_test_ip4( 10, 12, 0, 1 );
  uint cip = slow_test_ip4( 10, 12, 0, 2 );

  slow_test_cfg_t srv_cfg = { .is_server = 1, .conn_cnt = 4U, .handshake_cnt = 4U };
  slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 4U, .handshake_cnt = 4U };
  slow_test_owned_ep_t srv_ep;
  slow_test_owned_ep_t cli_ep;
  slow_test_owned_ep_create( &srv_ep, &srv_cfg, 701U, now );
  slow_test_owned_ep_create( &cli_ep, &cli_cfg, 702U, now );

  FD_TEST( srv_ep.ep.tls->keylog_enabled == 0U );
  FD_TEST( cli_ep.ep.tls->keylog_enabled == 0U );

  /* Enable key logging on both sides to verify identical output */
  srv_ep.ep.tls->keylog_enabled = 1U;
  cli_ep.ep.tls->keylog_enabled = 1U;

  fd_slow_conn_t cli_conn, srv_conn;
  fd_slow_hs_t   cli_hs,   srv_hs;
  fd_memset( &cli_conn, 0, sizeof(cli_conn) );
  fd_memset( &srv_conn, 0, sizeof(srv_conn) );
  fd_memset( &cli_hs,   0, sizeof(cli_hs)   );
  fd_memset( &srv_hs,   0, sizeof(srv_hs)   );

  uchar odcid[ FD_SLOW_CID_SZ ] = { 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18 };
  fd_slow_conn_init( &cli_conn, 0x1111222233334444UL, sip, 9007U, cip, 41000U,
                     &(fd_slow_conn_cfg_t){ 0, 65536UL, 4096UL, 16UL, 0UL, 30000000000L, 3000000000L }, now );
  FD_TEST( fd_slow_hs_client_init( &cli_conn, &cli_hs, cli_ep.ep.tls, odcid, NULL, 25000000L, now ) == 0 );

  uchar expected_cr[ 32 ];
  fd_memcpy( expected_cr, cli_hs.tls.estate.base.client_random, 32UL );
  uchar zeros32[ 32 ];
  fd_memset( zeros32, 0, sizeof(zeros32) );
  FD_TEST( memcmp( expected_cr, zeros32, 32UL ) != 0 );

  char  cli_log[ 2UL*FD_SLOW_KEYLOG_FMT_MAX ];
  char  srv_log[ 2UL*FD_SLOW_KEYLOG_FMT_MAX ];
  ulong cli_log_sz = 0UL;
  ulong srv_log_sz = 0UL;

  int srv_inited = 0;
  uchar tx_buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  uchar work  [ FD_SLOW_UDP_PAYLOAD_MAX ];

  for( uint round=0U; round<16U && !(cli_conn.state == FD_SLOW_CONN_STATE_ACTIVE &&
                                     srv_conn.state == FD_SLOW_CONN_STATE_ACTIVE); round++ ) {
    /* Client -> Server */
    ulong sz;
    while( (sz = fd_slow_hs_tx_pkt( &cli_conn, &cli_hs, tx_buf, sizeof(tx_buf), cli_ep.ep.inflight_pool, 8U, now, NULL )) > 0UL ) {
      ulong credit = sz;
      fd_slow_coalesce_t cit;
      fd_slow_coalesce_init( &cit, tx_buf, sz, FD_SLOW_CID_SZ );
      ulong off = 0UL;
      ulong psz = 0UL;
      uint  pt  = 0U;
      while( fd_slow_coalesce_next( &cit, &off, &psz, &pt ) > 0 ) {
        fd_memcpy( work, tx_buf + off, psz );
        fd_slow_rx_err_t err = {0};
        if( pt == FD_SLOW_PKT_INITIAL ) {
          fd_slow_long_pkt_t ip;
          FD_TEST( fd_slow_parse_initial( &ip, work, psz ) );
          if( !srv_inited ) {
            fd_slow_rx_pkt_t hs_pkt;
            FD_TEST( fd_slow_hs_server_trial_initial( &ip, work, &hs_pkt ) == 1 );
            fd_slow_conn_init( &srv_conn, 0x5555666677778888UL, cip, 41000U, sip, 9007U,
                               &(fd_slow_conn_cfg_t){ 1, 65536UL, 4096UL, 16UL, 0UL, 30000000000L, 3000000000L }, now );
            FD_TEST( fd_slow_hs_server_init( &srv_conn, &srv_hs, srv_ep.ep.tls,
                                             &ip, NULL, sz, 25000000L, now ) == 0 );
            srv_hs.addr_validated = 1U;
            srv_inited = 1;
            FD_TEST( fd_slow_hs_rx_frames( &srv_conn, &srv_hs, FD_SLOW_ENC_INITIAL, &hs_pkt,
                                           srv_ep.ep.inflight_pool, now, &err ) == FD_SLOW_RX_OK );
          } else {
            FD_TEST( fd_slow_hs_rx_initial( &srv_conn, &srv_hs, &ip, work, &credit,
                                            srv_ep.ep.inflight_pool, now, &err ) == FD_SLOW_RX_OK );
          }
          if( srv_hs.keylog_ready ) {
            /* Undersized buffer returns 0 without draining or writing */
            char guard = 0x5a;
            FD_TEST( fd_slow_hs_keylog_drain( &srv_hs, &guard, FD_SLOW_KEYLOG_FMT_MAX - 1UL ) == 0UL );
            FD_TEST( guard == 0x5a );
            FD_TEST( srv_hs.keylog_ready );

            ulong n = fd_slow_hs_keylog_drain( &srv_hs,
                                               srv_log + srv_log_sz, FD_SLOW_KEYLOG_FMT_MAX );
            FD_TEST( n > 0UL );
            srv_log_sz += n;
            /* Staging secrets and ready flags clear on drain */
            FD_TEST( !srv_hs.keylog_ready );
            FD_TEST( memcmp( srv_hs.tls.rx_secret[ FD_SLOW_ENC_HANDSHAKE ], zeros32, FD_SLOW_SECRET_SZ ) == 0 );
            FD_TEST( memcmp( srv_hs.tls.tx_secret[ FD_SLOW_ENC_HANDSHAKE ], zeros32, FD_SLOW_SECRET_SZ ) == 0 );
            FD_TEST( memcmp( srv_hs.tls.rx_secret[ FD_SLOW_ENC_APP ], zeros32, FD_SLOW_SECRET_SZ ) == 0 );
            FD_TEST( memcmp( srv_hs.tls.tx_secret[ FD_SLOW_ENC_APP ], zeros32, FD_SLOW_SECRET_SZ ) == 0 );
            FD_TEST( fd_slow_hs_keylog_drain( &srv_hs, srv_log, FD_SLOW_KEYLOG_FMT_MAX ) == 0UL );
          }
        } else if( pt == FD_SLOW_PKT_HANDSHAKE ) {
          fd_slow_long_pkt_t hp;
          FD_TEST( fd_slow_parse_handshake( &hp, work, psz ) );
          FD_TEST( fd_slow_hs_rx_handshake( &srv_conn, &srv_hs, &hp, work,
                                            srv_ep.ep.inflight_pool, now, &err ) == FD_SLOW_RX_OK );
          if( srv_hs.keylog_ready ) {
            ulong n = fd_slow_hs_keylog_drain( &srv_hs,
                                               srv_log + srv_log_sz, FD_SLOW_KEYLOG_FMT_MAX );
            FD_TEST( n > 0UL );
            srv_log_sz += n;
          }
        }
      }
    }

    /* Server -> Client */
    if( srv_inited ) {
      while( (sz = fd_slow_hs_tx_pkt( &srv_conn, &srv_hs, tx_buf, sizeof(tx_buf), srv_ep.ep.inflight_pool, 8U, now, NULL )) > 0UL ) {
        ulong credit = sz;
        fd_slow_coalesce_t cit;
        fd_slow_coalesce_init( &cit, tx_buf, sz, FD_SLOW_CID_SZ );
        ulong off = 0UL;
        ulong psz = 0UL;
        uint  pt  = 0U;
        while( fd_slow_coalesce_next( &cit, &off, &psz, &pt ) > 0 ) {
          fd_memcpy( work, tx_buf + off, psz );
          fd_slow_rx_err_t err = {0};
          if( pt == FD_SLOW_PKT_INITIAL ) {
            fd_slow_long_pkt_t ip;
            FD_TEST( fd_slow_parse_initial( &ip, work, psz ) );
            FD_TEST( fd_slow_hs_rx_initial( &cli_conn, &cli_hs, &ip, work, &credit,
                                            cli_ep.ep.inflight_pool, now, &err ) == FD_SLOW_RX_OK );
            if( cli_hs.keylog_ready ) {
              ulong n = fd_slow_hs_keylog_drain( &cli_hs,
                                                 cli_log + cli_log_sz, FD_SLOW_KEYLOG_FMT_MAX );
              FD_TEST( n == 324UL ); /* HS secrets only on ServerHello */
              cli_log_sz += n;
              FD_TEST( !(cli_hs.keylog_ready & (1U<<FD_SLOW_ENC_HANDSHAKE)) );
              FD_TEST( memcmp( cli_hs.tls.rx_secret[ FD_SLOW_ENC_HANDSHAKE ], zeros32, FD_SLOW_SECRET_SZ ) == 0 );
              FD_TEST( memcmp( cli_hs.tls.tx_secret[ FD_SLOW_ENC_HANDSHAKE ], zeros32, FD_SLOW_SECRET_SZ ) == 0 );
            }
          } else if( pt == FD_SLOW_PKT_HANDSHAKE ) {
            fd_slow_long_pkt_t hp;
            FD_TEST( fd_slow_parse_handshake( &hp, work, psz ) );
            FD_TEST( fd_slow_hs_rx_handshake( &cli_conn, &cli_hs, &hp, work,
                                              cli_ep.ep.inflight_pool, now, &err ) == FD_SLOW_RX_OK );
            if( cli_hs.keylog_ready ) {
              ulong n = fd_slow_hs_keylog_drain( &cli_hs,
                                                 cli_log + cli_log_sz, FD_SLOW_KEYLOG_FMT_MAX );
              FD_TEST( n == 308UL ); /* App secrets on Server Finished */
              cli_log_sz += n;
              FD_TEST( !(cli_hs.keylog_ready & (1U<<FD_SLOW_ENC_APP)) );
              FD_TEST( memcmp( cli_hs.tls.rx_secret[ FD_SLOW_ENC_APP ], zeros32, FD_SLOW_SECRET_SZ ) == 0 );
              FD_TEST( memcmp( cli_hs.tls.tx_secret[ FD_SLOW_ENC_APP ], zeros32, FD_SLOW_SECRET_SZ ) == 0 );
            }
          }
        }
      }
    }
    now += 1000000L;
  }

  FD_TEST( cli_conn.state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( srv_conn.state == FD_SLOW_CONN_STATE_ACTIVE );

  /* Client and server emit identical SSLKEYLOGFILE output */
  FD_TEST( srv_log_sz == FD_SLOW_KEYLOG_FMT_MAX );
  FD_TEST( cli_log_sz == FD_SLOW_KEYLOG_FMT_MAX );
  FD_TEST( memcmp( srv_log, cli_log, FD_SLOW_KEYLOG_FMT_MAX ) == 0 );

  FD_TEST( fd_slow_hs_keylog_drain( &srv_hs, NULL, FD_SLOW_KEYLOG_FMT_MAX ) == 0UL );

  /* Validate labels, client random, and distinct non-zero hex secrets */
  static char const * const exp_labels[ 4 ] = {
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET ",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET ",
    "CLIENT_TRAFFIC_SECRET_0 ",
    "SERVER_TRAFFIC_SECRET_0 "
  };
  char zeros64[ 64 ];
  fd_memset( zeros64, '0', sizeof(zeros64) );
  char sec_hex[ 4 ][ 64 ];
  char const * line = srv_log;
  for( uint i=0U; i<4U; i++ ) {
    ulong lsz = strlen( exp_labels[ i ] );
    FD_TEST( memcmp( line, exp_labels[ i ], lsz ) == 0 );
    char const * cr_p = line + lsz;
    FD_TEST( test_is_lower_hex_64( cr_p ) );
    FD_TEST( test_hex64_matches( cr_p, expected_cr ) );
    FD_TEST( cr_p[ 64 ] == ' ' );
    char const * sec_p = cr_p + 65UL;
    FD_TEST( test_is_lower_hex_64( sec_p ) );
    FD_TEST( memcmp( sec_p, zeros64, 64UL ) != 0 );
    FD_TEST( sec_p[ 64 ] == '\n' );
    fd_memcpy( sec_hex[ i ], sec_p, 64UL );
    line = sec_p + 65UL;
  }
  FD_TEST( (ulong)(line - srv_log) == FD_SLOW_KEYLOG_FMT_MAX );
  for( uint i=0U; i<4U; i++ ) {
    for( uint j=i+1U; j<4U; j++ ) {
      FD_TEST( memcmp( sec_hex[ i ], sec_hex[ j ], 64UL ) != 0 );
    }
  }

  fd_slow_hs_fini( &cli_hs, cli_ep.ep.inflight_pool, &cli_conn.cc );
  fd_slow_hs_fini( &srv_hs, srv_ep.ep.inflight_pool, &srv_conn.cc );
  fd_slow_conn_fini( &cli_conn, cli_ep.ep.inflight_pool );
  fd_slow_conn_fini( &srv_conn, srv_ep.ep.inflight_pool );

  /* Disabled key logging zeroizes staging secrets immediately */
  srv_ep.ep.tls->keylog_enabled = 0U;
  cli_ep.ep.tls->keylog_enabled = 0U;
  fd_slow_conn_init( &cli_conn, 0x9999000011112222UL, sip, 9007U, cip, 41001U,
                     &(fd_slow_conn_cfg_t){ 0, 65536UL, 4096UL, 16UL, 0UL, 30000000000L, 3000000000L }, now );
  FD_TEST( fd_slow_hs_client_init( &cli_conn, &cli_hs, cli_ep.ep.tls, odcid, NULL, 25000000L, now ) == 0 );
  /* CRYPTO stays pending until an inflight slot is available */
  FD_TEST( !fd_slow_hs_tx_pkt( &cli_conn, &cli_hs, tx_buf, sizeof(tx_buf), cli_ep.ep.inflight_pool, 0U, now, NULL ) );
  FD_TEST( fd_slow_tls_tx_has_pending( &cli_hs.tls, FD_SLOW_ENC_INITIAL ) );
  FD_TEST( cli_hs.tx_pn[ 0 ]==0UL );

  ulong csz = fd_slow_hs_tx_pkt( &cli_conn, &cli_hs, tx_buf, sizeof(tx_buf), cli_ep.ep.inflight_pool, 8U, now, NULL );
  FD_TEST( csz > 0UL );
  fd_memcpy( work, tx_buf, csz );
  fd_slow_long_pkt_t ip;
  FD_TEST( fd_slow_parse_initial( &ip, work, csz ) );
  fd_slow_rx_pkt_t hs_pkt;
  fd_slow_rx_err_t err = {0};
  FD_TEST( fd_slow_hs_server_trial_initial( &ip, work, &hs_pkt ) == 1 );
  fd_slow_conn_init( &srv_conn, 0xaaaabbbbccccddddUL, cip, 41001U, sip, 9007U,
                     &(fd_slow_conn_cfg_t){ 1, 65536UL, 4096UL, 16UL, 0UL, 30000000000L, 3000000000L }, now );
  FD_TEST( fd_slow_hs_server_init( &srv_conn, &srv_hs, srv_ep.ep.tls,
                                   &ip, NULL, csz, 25000000L, now ) == 0 );
  srv_hs.addr_validated = 1U;
  FD_TEST( fd_slow_hs_rx_frames( &srv_conn, &srv_hs, FD_SLOW_ENC_INITIAL, &hs_pkt,
                                 srv_ep.ep.inflight_pool, now, &err ) == FD_SLOW_RX_OK );
  /* Second half of the ClientHello */
  csz = fd_slow_hs_tx_pkt( &cli_conn, &cli_hs, work, sizeof(work), cli_ep.ep.inflight_pool, 8U, now, NULL );
  FD_TEST( fd_slow_parse_initial( &ip, work, csz ) );
  FD_TEST( fd_slow_hs_server_trial_initial( &ip, work, &hs_pkt ) == 1 );
  FD_TEST( fd_slow_hs_rx_frames( &srv_conn, &srv_hs, FD_SLOW_ENC_INITIAL, &hs_pkt,
                                 srv_ep.ep.inflight_pool, now, &err ) == FD_SLOW_RX_OK );
  FD_TEST( (srv_hs.has_keys & (1U<<FD_SLOW_ENC_HANDSHAKE)) && srv_conn.has_app_keys == 1U );
  FD_TEST( !srv_hs.keylog_ready );
  FD_TEST( memcmp( srv_hs.tls.rx_secret[ FD_SLOW_ENC_HANDSHAKE ], zeros32, FD_SLOW_SECRET_SZ ) == 0 );
  FD_TEST( memcmp( srv_hs.tls.tx_secret[ FD_SLOW_ENC_HANDSHAKE ], zeros32, FD_SLOW_SECRET_SZ ) == 0 );
  FD_TEST( memcmp( srv_hs.tls.rx_secret[ FD_SLOW_ENC_APP ], zeros32, FD_SLOW_SECRET_SZ ) == 0 );
  FD_TEST( memcmp( srv_hs.tls.tx_secret[ FD_SLOW_ENC_APP ], zeros32, FD_SLOW_SECRET_SZ ) == 0 );
  FD_TEST( fd_slow_hs_keylog_drain( &srv_hs, srv_log, FD_SLOW_KEYLOG_FMT_MAX ) == 0UL );

  fd_slow_hs_fini( &cli_hs, cli_ep.ep.inflight_pool, &cli_conn.cc );
  fd_slow_hs_fini( &srv_hs, srv_ep.ep.inflight_pool, &srv_conn.cc );
  fd_slow_conn_fini( &cli_conn, cli_ep.ep.inflight_pool );
  fd_slow_conn_fini( &srv_conn, srv_ep.ep.inflight_pool );
  slow_test_owned_ep_destroy( &cli_ep );
  slow_test_owned_ep_destroy( &srv_ep );
}

/* test_long_type returns the long header packet type of buf. */

static inline uint
test_long_type( uchar const * buf ) {
  return ((uint)buf[ 0 ] >> 4) & 3U;
}

FD_UNIT_TEST( rfc9000_server_initial_pad_hs_cwnd_idle_and_scid ) {
  long now = 13000000000L;
  uint sip = slow_test_ip4( 10, 15, 0, 1 );
  uint cip = slow_test_ip4( 10, 15, 0, 2 );

  slow_test_cfg_t srv_cfg = { .is_server = 1, .conn_cnt = 4U, .handshake_cnt = 4U };
  slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 4U, .handshake_cnt = 4U };
  slow_test_owned_ep_t srv_ep;
  slow_test_owned_ep_t cli_ep;
  slow_test_owned_ep_create( &srv_ep, &srv_cfg, 1501U, now );
  slow_test_owned_ep_create( &cli_ep, &cli_cfg, 1502U, now );

  fd_slow_conn_t cli_conn, srv_conn;
  fd_slow_hs_t   cli_hs,   srv_hs;
  fd_memset( &cli_conn, 0, sizeof(cli_conn) );
  fd_memset( &srv_conn, 0, sizeof(srv_conn) );
  fd_memset( &cli_hs,   0, sizeof(cli_hs)   );
  fd_memset( &srv_hs,   0, sizeof(srv_hs)   );

  uchar tx_buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  uchar work  [ FD_SLOW_UDP_PAYLOAD_MAX ];

  /* Client idles after 5 s, server after 2 s */
  uchar odcid[ FD_SLOW_CID_SZ ] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
  fd_slow_conn_init( &cli_conn, 0x1111222233334444UL, sip, 9007U, cip, 41000U,
                     &(fd_slow_conn_cfg_t){ 0, 65536UL, 4096UL, 16UL, 0UL, 5000000000L, 3000000000L }, now );
  FD_TEST( fd_slow_hs_client_init( &cli_conn, &cli_hs, cli_ep.ep.tls, odcid, NULL, 25000000L, now ) == 0 );

  /* RFC 9002 Section 7: exhausted cwnd holds back CRYPTO; bounded PTO
     probe budget allows at most the budgeted probes */
  cli_conn.cc.bytes_in_flight = cli_conn.cc.cwnd;
  FD_TEST( !fd_slow_hs_tx_pkt( &cli_conn, &cli_hs, tx_buf, sizeof(tx_buf), cli_ep.ep.inflight_pool, 8U, now, NULL ) );
  FD_TEST( fd_slow_tls_tx_has_pending( &cli_hs.tls, FD_SLOW_ENC_INITIAL ) );
  FD_TEST( cli_hs.tx_pn[ 0 ] == 0UL );
  cli_conn.pto_probe_budget = 1U;
  ulong csz = fd_slow_hs_tx_pkt( &cli_conn, &cli_hs, tx_buf, sizeof(tx_buf), cli_ep.ep.inflight_pool, 8U, now, NULL );
  FD_TEST( csz == FD_SLOW_MTU_MIN && cli_conn.pto_probe_budget == 0U );
  /* Second packet is blocked once probe budget is consumed */
  FD_TEST( !fd_slow_hs_tx_pkt( &cli_conn, &cli_hs, work, sizeof(work), cli_ep.ep.inflight_pool, 8U, now, NULL ) );
  cli_conn.cc.bytes_in_flight = 0UL;

  /* Server takes both halves of the ClientHello */
  fd_memcpy( work, tx_buf, csz );
  fd_slow_long_pkt_t ip;
  FD_TEST( fd_slow_parse_initial( &ip, work, csz ) );
  fd_slow_rx_pkt_t hs_pkt;
  fd_slow_rx_err_t err = {0};
  FD_TEST( fd_slow_hs_server_trial_initial( &ip, work, &hs_pkt ) == 1 );
  fd_slow_conn_init( &srv_conn, 0x5555666677778888UL, cip, 41000U, sip, 9007U,
                     &(fd_slow_conn_cfg_t){ 1, 65536UL, 4096UL, 16UL, 0UL, 2000000000L, 3000000000L }, now );
  FD_TEST( fd_slow_hs_server_init( &srv_conn, &srv_hs, srv_ep.ep.tls,
                                   &ip, NULL, csz, 25000000L, now ) == 0 );
  srv_hs.addr_validated = 1U;
  FD_TEST( fd_slow_hs_rx_frames( &srv_conn, &srv_hs, FD_SLOW_ENC_INITIAL, &hs_pkt,
                                 srv_ep.ep.inflight_pool, now, &err ) == FD_SLOW_RX_OK );
  csz = fd_slow_hs_tx_pkt( &cli_conn, &cli_hs, work, sizeof(work), cli_ep.ep.inflight_pool, 8U, now, NULL );
  FD_TEST( fd_slow_parse_initial( &ip, work, csz ) );
  FD_TEST( fd_slow_hs_server_trial_initial( &ip, work, &hs_pkt ) == 1 );
  FD_TEST( fd_slow_hs_rx_frames( &srv_conn, &srv_hs, FD_SLOW_ENC_INITIAL, &hs_pkt,
                                 srv_ep.ep.inflight_pool, now, &err ) == FD_SLOW_RX_OK );
  FD_TEST( srv_hs.has_keys & (1U<<FD_SLOW_ENC_HANDSHAKE) );

  /* RFC 9000 §10.1: server keeps its own lower idle timeout */
  FD_TEST( srv_conn.peer_idle_timeout_ns == 5000000000L );
  FD_TEST( srv_conn.idle_timeout_ns      == 2000000000L );
  FD_TEST( srv_conn.expire_deadline      == now + 3000000000L );

  /* ACK-only Initial is exempt from cwnd and from 1200 B padding */
  srv_conn.cc.bytes_in_flight = srv_conn.cc.cwnd;
  ulong ssz = fd_slow_hs_tx_pkt( &srv_conn, &srv_hs, tx_buf, sizeof(tx_buf), srv_ep.ep.inflight_pool, 8U, now, NULL );
  FD_TEST( ssz > 0UL && ssz < FD_SLOW_MTU_MIN );
  FD_TEST( test_long_type( tx_buf ) == 0U );
  FD_TEST( srv_hs.tx_pn[ 0 ] == 1UL );
  FD_TEST( fd_slow_tls_tx_has_pending( &srv_hs.tls, FD_SLOW_ENC_INITIAL ) );
  srv_conn.cc.bytes_in_flight = 0UL;

  /* Budget below 1200 B blocks the ack-eliciting Initial but not Handshake */
  srv_hs.addr_validated = 0U;
  srv_hs.rx_bytes_unval = 200UL;
  srv_hs.tx_bytes_unval = 0UL;
  int   tx_flags = 0;
  uchar hs0[ 600 ];
  ulong hs0_sz = fd_slow_hs_tx_pkt( &srv_conn, &srv_hs, hs0, sizeof(hs0), srv_ep.ep.inflight_pool, 8U, now, &tx_flags );
  FD_TEST( tx_flags == FD_SLOW_HS_TX_AMP_BLOCKED );
  FD_TEST( hs0_sz > 0UL && hs0_sz <= 600UL );
  FD_TEST( test_long_type( hs0 ) == 2U );
  FD_TEST( srv_hs.tx_bytes_unval == hs0_sz );
  FD_TEST( srv_hs.tx_pn[ 0 ] == 1UL );
  FD_TEST( fd_slow_tls_tx_has_pending( &srv_hs.tls, FD_SLOW_ENC_INITIAL ) );
  srv_hs.addr_validated = 1U;

  /* RFC 9000 §14.1: ack-eliciting server Initials are padded to 1200 B */
  ulong init_cnt = 0UL;
  while( fd_slow_tls_tx_has_pending( &srv_hs.tls, FD_SLOW_ENC_INITIAL ) ) {
    ssz = fd_slow_hs_tx_pkt( &srv_conn, &srv_hs, tx_buf, sizeof(tx_buf), srv_ep.ep.inflight_pool, 8U, now, &tx_flags );
    FD_TEST( ssz == FD_SLOW_MTU_MIN && !tx_flags );
    FD_TEST( test_long_type( tx_buf ) == 0U );
    ulong credit = ssz;
    fd_memcpy( work, tx_buf, ssz );
    FD_TEST( fd_slow_parse_initial( &ip, work, ssz ) );
    FD_TEST( fd_slow_hs_rx_initial( &cli_conn, &cli_hs, &ip, work, &credit,
                                    cli_ep.ep.inflight_pool, now, &err ) == FD_SLOW_RX_OK );
    init_cnt++;
  }
  FD_TEST( init_cnt >= 1UL );
  FD_TEST( cli_hs.has_peer_scid == 1U && (cli_hs.has_keys & (1U<<FD_SLOW_ENC_HANDSHAKE)) );

  /* RFC 9000 §7.2: Handshake packet with a changed SCID is discarded */
  fd_slow_long_pkt_t hp;
  fd_memcpy( work, hs0, hs0_sz );
  FD_TEST( fd_slow_parse_handshake( &hp, work, hs0_sz ) );
  FD_TEST( (ulong)hp.scid.len == FD_SLOW_CID_SZ );
  fd_slow_long_pkt_t bad = hp;
  bad.scid.buf[ 0 ] ^= 0x01U;
  FD_TEST( fd_slow_hs_rx_handshake( &cli_conn, &cli_hs, &bad, work,
                                    cli_ep.ep.inflight_pool, now, &err ) == FD_SLOW_RX_DROP_HDR );
  bad = hp;
  bad.scid.len = 0U;
  FD_TEST( fd_slow_hs_rx_handshake( &cli_conn, &cli_hs, &bad, work,
                                    cli_ep.ep.inflight_pool, now, &err ) == FD_SLOW_RX_DROP_HDR );
  FD_TEST( cli_hs.ack_rx[ 1 ].largest_rx_pn == FD_SLOW_PN_NONE );
  FD_TEST( fd_slow_hs_rx_handshake( &cli_conn, &cli_hs, &hp, work,
                                    cli_ep.ep.inflight_pool, now, &err ) == FD_SLOW_RX_OK );

  /* Remaining server Handshake flight */
  while( (ssz = fd_slow_hs_tx_pkt( &srv_conn, &srv_hs, tx_buf, sizeof(tx_buf), srv_ep.ep.inflight_pool, 8U, now, NULL )) > 0UL ) {
    FD_TEST( test_long_type( tx_buf ) == 2U );
    fd_memcpy( work, tx_buf, ssz );
    FD_TEST( fd_slow_parse_handshake( &hp, work, ssz ) );
    FD_TEST( fd_slow_hs_rx_handshake( &cli_conn, &cli_hs, &hp, work,
                                      cli_ep.ep.inflight_pool, now, &err ) == FD_SLOW_RX_OK );
  }

  /* Client keeps its local idle timeout while recording peer's TP for keepalive */
  FD_TEST( cli_conn.peer_idle_timeout_ns == 2000000000L );
  FD_TEST( cli_conn.idle_timeout_ns      == 5000000000L );
  FD_TEST( cli_conn.expire_deadline      == now + 5000000000L );

  fd_slow_hs_fini( &cli_hs, cli_ep.ep.inflight_pool, &cli_conn.cc );
  fd_slow_hs_fini( &srv_hs, srv_ep.ep.inflight_pool, &srv_conn.cc );
  fd_slow_conn_fini( &cli_conn, cli_ep.ep.inflight_pool );
  fd_slow_conn_fini( &srv_conn, srv_ep.ep.inflight_pool );
  slow_test_owned_ep_destroy( &cli_ep );
  slow_test_owned_ep_destroy( &srv_ep );
}

FD_UNIT_TEST( hs_discard_keys_drops_crypto_retx ) {
  static fd_slow_hs_t hs;
  fd_slow_cc_t        cc;
  fd_slow_cc_init( &cc );
  uchar dcid[ 8 ] = { 1 };
  fd_slow_hs_init( &hs, 0U, dcid, sizeof(dcid), 0, 0L );
  fd_slow_hs_derive_init_keys( &hs, dcid, sizeof(dcid), 1 );
  hs.tls.tx[ FD_SLOW_ENC_INITIAL ].len      = 90U;
  hs.tls.tx[ FD_SLOW_ENC_INITIAL ].sent_off = 80U;
  fd_slow_tls_tx_mark_lost( &hs.tls, FD_SLOW_ENC_INITIAL, 0UL, 80UL );
  FD_TEST( fd_slow_tls_tx_has_pending( &hs.tls, FD_SLOW_ENC_INITIAL ) );
  fd_slow_hs_discard_keys( &hs, FD_SLOW_ENC_INITIAL, NULL, &cc );
  FD_TEST( !fd_slow_tls_tx_has_pending( &hs.tls, FD_SLOW_ENC_INITIAL ) );
}

FD_UNIT_TEST( rfc9002_ctrl_cwnd_gate_and_ctrl_bytes ) {
  long now = 14000000000L;
  uint sip = slow_test_ip4( 10, 16, 0, 1 );
  uint cip = slow_test_ip4( 10, 16, 0, 2 );

  slow_test_cfg_t srv_cfg = { .is_server = 1, .conn_cnt = 8U, .handshake_cnt = 4U };
  slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U };
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_create( &srv, &srv_cfg, 1601U, now );
  slow_test_owned_ep_create( &cli, &cli_cfg, 1602U, now );

  fd_slow_conn_t * cc = slow_test_ep_connect( &cli.ep, sip, 8000U, cip, 56001U, NULL, now );
  FD_TEST( cc != NULL );
  slow_test_pump_pair( &cli, &srv, &now, 24UL );
  fd_slow_conn_t * sc = srv.ep.rec.last_conn;
  FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( sc->state == FD_SLOW_CONN_STATE_ACTIVE );

  /* Client ACK of HANDSHAKE_DONE releases its congestion charge */
  now += 30000000L;
  slow_test_ep_service( &cli.ep, now );
  slow_test_pump_pair( &cli, &srv, &now, 8UL );
  FD_TEST( sc->hs_done_acked == 1U && sc->ctrl_pn == FD_SLOW_PN_NONE );
  FD_TEST( sc->ctrl_bytes == 0UL && sc->cc.bytes_in_flight == 0UL );

  uchar tx_buf[ 256 ];
  ulong cwnd = sc->cc.cwnd;

  /* RFC 9002 §7: exhausted cwnd holds back HANDSHAKE_DONE */
  sc->hs_done_acked      = 0U;
  sc->hs_done_queued     = 1U;
  sc->cc.bytes_in_flight = cwnd;
  (void)fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now, NULL );
  FD_TEST( sc->hs_done_queued == 1U && sc->ctrl_pn == FD_SLOW_PN_NONE );
  FD_TEST( sc->ctrl_bytes == 0UL && sc->cc.bytes_in_flight == cwnd );

  /* Bounded PTO probe budget (2) bypasses cwnd and charges ctrl_bytes */
  sc->pto_probe_budget = 2U;
  ulong sz1 = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now, NULL );
  FD_TEST( sz1 > 0UL && sc->hs_done_queued == 0U && sc->ctrl_pn != FD_SLOW_PN_NONE );
  FD_TEST( sc->pto_probe_budget == 1U );
  FD_TEST( sc->ctrl_bytes == sz1 );
  FD_TEST( sc->cc.bytes_in_flight == cwnd + sz1 );
  FD_TEST( sc->inflight_page_cnt == 0U );

  /* Resend consumes second probe and replaces the charge instead of adding to it */
  sc->hs_done_queued = 1U;
  ulong sz2 = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now + 1000000L, NULL );
  FD_TEST( sz2 > 0UL && sc->pto_probe_budget == 0U );
  FD_TEST( sc->ctrl_bytes == sz2 );
  FD_TEST( sc->cc.bytes_in_flight == cwnd + sz2 );

  /* Third send while cwnd is full and probe budget exhausted is blocked */
  sc->hs_done_queued = 1U;
  FD_TEST( !fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now + 1500000L, NULL ) );
  FD_TEST( sc->hs_done_queued == 1U );
  sc->hs_done_queued = 0U;

  /* ACK releases the charge */
  sc->cc.bytes_in_flight = sz2;
  fd_slow_frame_ack_t ack = { .largest_acked = sc->ctrl_pn, .first_range = 0UL };
  FD_TEST( !fd_slow_conn_on_ack( sc, &ack, srv.ep.inflight_pool, now + 2000000L ) );
  FD_TEST( sc->hs_done_acked == 1U && sc->ctrl_pn == FD_SLOW_PN_NONE );
  FD_TEST( sc->ctrl_bytes == 0UL && sc->cc.bytes_in_flight == 0UL );

  /* PING-only probe is held when inflight capacity is exhausted */
  sc->send_ping = 1U;
  FD_TEST( !fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 0U, now + 2500000L, NULL ) );
  FD_TEST( sc->send_ping == 1U );
  ulong ping_sz = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now + 2600000L, NULL );
  FD_TEST( ping_sz > 0UL && sc->send_ping == 0U && sc->cc.bytes_in_flight == ping_sz );
  fd_slow_frame_ack_t ping_ack = { .largest_acked = sc->tx_pktnum - 1UL, .first_range = 0UL };
  fd_slow_conn_on_ack( sc, &ping_ack, srv.ep.inflight_pool, now + 2700000L );
  FD_TEST( sc->cc.bytes_in_flight == 0UL );

  /* A PTO probe goes out and is tracked without inflight capacity */
  sc->send_ping        = 1U;
  sc->pto_probe_budget = 2U;
  ping_sz = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 0U, now + 2800000L, NULL );
  FD_TEST( ping_sz > 0UL && sc->send_ping == 0U && sc->cc.bytes_in_flight == ping_sz );
  ping_ack.largest_acked = sc->tx_pktnum - 1UL;
  fd_slow_conn_on_ack( sc, &ping_ack, srv.ep.inflight_pool, now + 2900000L );
  FD_TEST( sc->cc.bytes_in_flight == 0UL && sc->ctrl_pn == FD_SLOW_PN_NONE );

  /* It must not replace an outstanding HANDSHAKE_DONE */
  sc->hs_done_acked    = 0U;
  sc->hs_done_queued   = 1U;
  sc->pto_probe_budget = 2U;
  ulong done_sz = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 0U, now + 2920000L, NULL );
  ulong done_pn = sc->ctrl_pn;
  sc->send_ping = 1U;
  FD_TEST( done_sz > 0UL && sc->pto_probe_budget == 2U );
  FD_TEST( !fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 0U, now + 2940000L, NULL ) );
  FD_TEST( sc->ctrl_pn == done_pn && sc->cc.bytes_in_flight == done_sz );
  sc->send_ping = 0U;
  ping_ack.largest_acked = done_pn;
  fd_slow_conn_on_ack( sc, &ping_ack, srv.ep.inflight_pool, now + 2960000L );
  FD_TEST( sc->hs_done_acked == 1U && sc->cc.bytes_in_flight == 0UL );

  /* Loss releases the charge and halves cwnd */
  sc->hs_done_acked  = 0U;
  sc->hs_done_queued = 1U;
  ulong sz3 = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now + 3000000L, NULL );
  FD_TEST( sz3 > 0UL );
  FD_TEST( sc->ctrl_bytes == sz3 && sc->cc.bytes_in_flight == sz3 );
  cwnd = sc->cc.cwnd;
  sc->largest_acked_pn = sc->ctrl_pn + FD_SLOW_INFLIGHT_PKT_THRESHOLD;
  FD_TEST( fd_slow_conn_detect_ctrl_loss( sc, now + 4000000L ) == 1UL );
  FD_TEST( sc->hs_done_queued == 1U && sc->ctrl_pn == FD_SLOW_PN_NONE );
  FD_TEST( sc->ctrl_bytes == 0UL && sc->cc.bytes_in_flight == 0UL );
  FD_TEST( sc->cc.cwnd == fd_ulong_max( cwnd >> 1, FD_SLOW_CC_CWND_MIN ) );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

static uint
rx_reset_stream( fd_slow_conn_t * conn,
                 ulong            stream_id,
                 ulong            final_size,
                 long             now ) {
  fd_slow_frame_t f = { .type = FD_SLOW_FRAME_RESET_STREAM };
  f.reset_stream.stream_id  = stream_id;
  f.reset_stream.final_size = final_size;
  int skip_ack;
  return fd_slow_conn_rx_ctrl_frame( conn, &f, now, &skip_ack );
}

/* The ACK and EXPIRE timers of a conn are both overdue on every tick.
   Neither may postpone the other. */

static void
test_timer_overdue( long offset ) {
  long const       tick = FD_WHEEL_BUCKET( 0 );
  fd_wheel_t       wheel[ 1 ];
  fd_wheel_timer_t timers[ FD_SLOW_TIMER_PER_CONN ];
  fd_wheel_init( wheel, timers, 0L );

  fd_slow_conn_t conn[ 1 ] = {{
    .state              = FD_SLOW_CONN_STATE_ACTIVE,
    .ctrl_pn            = FD_SLOW_PN_NONE,
    .ack_rx.ack_needed  = FD_SLOW_ACK_IMMEDIATE,
    .rx_prev_discard_ts = LONG_MAX,
    .keepalive_deadline = 2L*tick,
    .expire_deadline    = 8L*tick,
  }};

  fd_slow_timer_sync( wheel, conn, NULL, NULL );
  int  expired = 0;
  uint ack_cnt = 0U;
  for( long now=offset; now<16L*tick; now+=tick ) {
    fd_wheel_timer_t * t;
    while( (t = fd_wheel_pop_expired( wheel, now )) ) {
      uint kind = fd_slow_timer_fired( wheel, conn, t );
      expired |= kind==FD_SLOW_TIMER_EXPIRE && now>=conn->expire_deadline;
      ack_cnt += kind==FD_SLOW_TIMER_ACK;
      fd_slow_timer_sync( wheel, conn, NULL, NULL );
    }
  }
  FD_TEST( expired );
  FD_TEST( ack_cnt>=14U );
}

FD_UNIT_TEST( timer_overdue ) {
  test_timer_overdue( 0L );
  test_timer_overdue( FD_WHEEL_BUCKET( 0 )/2L );
}

FD_UNIT_TEST( rfc9000_reset_stream_limits ) {
  long now = 15000000000L;

  /* Server: 8 peer uni streams of up to 4096 B each */
  fd_slow_conn_t conn;
  fd_memset( &conn, 0, sizeof(conn) );
  fd_slow_conn_init( &conn, 0x7777UL, 0x0a000001U, 40000U, 0x0a000002U, 8000U,
                     &(fd_slow_conn_cfg_t){ 1, 65536UL, 4096UL, 8UL, 0UL, 0L, 3000000000L }, now );
  conn.state = FD_SLOW_CONN_STATE_ACTIVE;
  FD_TEST( rx_reset_stream( &conn, (7UL << 2) | 2UL, 4096UL, now ) == FD_SLOW_ERR_NO_ERROR );
  FD_TEST( rx_reset_stream( &conn, (8UL << 2) | 2UL,    0UL, now ) == FD_SLOW_ERR_STREAM_LIMIT_ERROR );
  FD_TEST( rx_reset_stream( &conn, (7UL << 2) | 2UL, 4097UL, now ) == FD_SLOW_ERR_FLOW_CONTROL_ERROR );
  FD_TEST( rx_reset_stream( &conn, (0UL << 2) | 3UL,    0UL, now ) == FD_SLOW_ERR_STREAM_STATE_ERROR );
  FD_TEST( rx_reset_stream( &conn, (0UL << 2) | 0UL,    0UL, now ) == FD_SLOW_ERR_STREAM_LIMIT_ERROR );
  FD_TEST( conn.state == FD_SLOW_CONN_STATE_ACTIVE );
  fd_slow_conn_fini( &conn, NULL );

  /* Client: peer uni streams are server-initiated */
  fd_slow_conn_init( &conn, 0x8888UL, 0x0a000002U, 8000U, 0x0a000001U, 40000U,
                     &(fd_slow_conn_cfg_t){ 0, 65536UL, 4096UL, 8UL, 0UL, 0L, 3000000000L }, now );
  conn.state = FD_SLOW_CONN_STATE_ACTIVE;
  FD_TEST( rx_reset_stream( &conn, (7UL << 2) | 3UL, 4096UL, now ) == FD_SLOW_ERR_NO_ERROR );
  FD_TEST( rx_reset_stream( &conn, (8UL << 2) | 3UL,    0UL, now ) == FD_SLOW_ERR_STREAM_LIMIT_ERROR );
  FD_TEST( rx_reset_stream( &conn, (0UL << 2) | 2UL,    0UL, now ) == FD_SLOW_ERR_STREAM_STATE_ERROR );
  fd_slow_conn_fini( &conn, NULL );
}

/* Test: 1-RTT TX key exhaustion with a pending key update ************/

/* keylim_setup returns a server conn with a pending key update and ACK */

static fd_slow_conn_t *
keylim_setup( slow_test_owned_ep_t * cli,
              slow_test_owned_ep_t * srv,
              fd_slow_conn_t **      out_cconn,
              uint                   seed,
              long *                 now ) {
  slow_test_cfg_t srv_cfg = { .is_server = 1, .conn_cnt = 8U, .handshake_cnt = 4U, .max_dgram_frame_sz = 1200UL };
  slow_test_cfg_t cli_cfg = { .is_server = 0, .conn_cnt = 8U, .handshake_cnt = 4U, .max_dgram_frame_sz = 1200UL };
  slow_test_owned_ep_create( srv, &srv_cfg, seed,    *now );
  slow_test_owned_ep_create( cli, &cli_cfg, seed+1U, *now );

  uint srv_ip = slow_test_ip4( 10, 30, 0, 1 );
  uint cli_ip = slow_test_ip4( 10, 30, 0, 2 );
  fd_slow_conn_t * cconn = slow_test_ep_connect( &cli->ep, srv_ip, 8000U, cli_ip, 43000U, NULL, *now );
  slow_test_pump_pair( cli, srv, now, 20UL );
  fd_slow_conn_t * sconn = srv->ep.rec.last_conn;
  FD_TEST( cconn->state == FD_SLOW_CONN_STATE_ACTIVE && sconn->state == FD_SLOW_CONN_STATE_ACTIVE );

  /* Flush delayed ACKs */
  for( ulong i=0UL; i<2UL; i++ ) {
    *now += 40000000L;
    slow_test_ep_service( &srv->ep, *now );
    slow_test_ep_service( &cli->ep, *now );
    slow_test_pump_pair( cli, srv, now, 6UL );
  }
  FD_TEST( sconn->ack_rx.ack_needed == FD_SLOW_ACK_NONE );

  uchar msg[ 16 ] = {0};
  FD_TEST( slow_test_ep_key_update( &cli->ep, cconn ) == 0 );
  FD_TEST( slow_test_ep_send_dgram( &cli->ep, cconn, msg, sizeof(msg), NULL, *now ) == SLOW_TEST_SEND_OK );
  slow_test_pkt_t p;
  FD_TEST( slow_test_tx_q_pop( &cli->tx_q, &p ) );
  slow_test_ep_rx_pkt( &srv->ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, *now );
  FD_TEST( sconn->key_phase == cconn->key_phase );
  FD_TEST( sconn->key_update_in_flight == 1U );
  FD_TEST( sconn->ack_rx.ack_needed == FD_SLOW_ACK_DELAYED );
  FD_TEST( !cli->tx_q.cnt && !srv->tx_q.cnt );
  *out_cconn = cconn;
  return sconn;
}

FD_UNIT_TEST( key_limit_with_pending_update_retires_conn ) {
  long now = 31000000000L;
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  fd_slow_conn_t *     cconn;
  fd_slow_conn_t *     sconn = keylim_setup( &cli, &srv, &cconn, 3101U, &now );

  sconn->tx_key.aead_cnt = FD_SLOW_AEAD_CONF_LIMIT - 1UL;
  FD_TEST( fd_slow_conn_tx_exhausted( sconn ) );
  uchar            buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  fd_slow_tx_pkt_t pkt;
  FD_TEST( !fd_slow_tx_1rtt_begin( &pkt, buf, sizeof(buf), sconn ) );

  now += 30000000L;
  FD_TEST( slow_test_ep_service_timers( &srv.ep, now ) >= 1U );
  FD_TEST( sconn->state          == FD_SLOW_CONN_STATE_CLOSING );
  FD_TEST( sconn->close_err_code == FD_SLOW_ERR_AEAD_LIMIT_REACHED );
  FD_TEST( sconn->tx_key.aead_cnt == FD_SLOW_AEAD_CONF_LIMIT );
  FD_TEST( !fd_slow_conn_tx_exhausted( sconn ) );

  slow_test_pkt_t p;
  FD_TEST( srv.tx_q.cnt == 1UL );
  FD_TEST( slow_test_tx_q_pop( &srv.tx_q, &p ) );
  slow_test_ep_rx_pkt( &cli.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  FD_TEST( cconn->state          == FD_SLOW_CONN_STATE_DRAINING );
  FD_TEST( cconn->close_err_code == FD_SLOW_ERR_AEAD_LIMIT_REACHED );

  /* No timer spin while closing */
  ulong fired = 0UL;
  for( ulong i=0UL; i<4000UL; i++ ) {
    now   += 1000000L;
    fired += slow_test_ep_service_timers( &srv.ep, now );
  }
  FD_TEST( fired == 1UL );
  FD_TEST( sconn->state == FD_SLOW_CONN_STATE_INVALID );
  FD_TEST( fd_wheel_cnt( &srv.ep.wheel ) == 0UL );
  FD_TEST( srv.tx_q.cnt == 0UL );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

FD_UNIT_TEST( key_limit_ping_completes_update ) {
  long now = 32000000000L;
  slow_test_owned_ep_t srv;
  slow_test_owned_ep_t cli;
  fd_slow_conn_t *     cconn;
  fd_slow_conn_t *     sconn = keylim_setup( &cli, &srv, &cconn, 3201U, &now );
  uchar                msg[ 16 ] = {0};

  /* The PING goes out with the ACK, without waiting for other traffic */
  ulong ping_before = cli.ep.metrics.ping_rx_cnt;
  sconn->tx_key.aead_cnt = FD_SLOW_AEAD_CONF_LIMIT/2UL;
  now += 30000000L;
  slow_test_ep_service_timers( &srv.ep, now );
  FD_TEST( srv.tx_q.cnt == 1UL );
  FD_TEST( sconn->send_ping == 0U );
  FD_TEST( sconn->key_update_in_flight == 1U );
  slow_test_pump_pair( &cli, &srv, &now, 6UL );
  FD_TEST( cli.ep.metrics.ping_rx_cnt == ping_before + 1UL );
  for( ulong i=0UL; i<2UL; i++ ) {
    now += 30000000L;
    slow_test_ep_service( &cli.ep, now );
    slow_test_ep_service( &srv.ep, now );
    slow_test_pump_pair( &cli, &srv, &now, 6UL );
  }
  FD_TEST( sconn->key_update_in_flight == 0U );

  /* Can update keys at the limit */
  uint key_phase = sconn->key_phase;
  sconn->tx_key.aead_cnt = FD_SLOW_AEAD_CONF_LIMIT - 1UL;
  FD_TEST( !fd_slow_conn_tx_exhausted( sconn ) );
  FD_TEST( slow_test_ep_send_dgram( &cli.ep, cconn, msg, sizeof(msg), NULL, now ) == SLOW_TEST_SEND_OK );
  slow_test_pump_pair( &cli, &srv, &now, 6UL );
  now += 30000000L;
  slow_test_ep_service_timers( &srv.ep, now );
  FD_TEST( sconn->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( sconn->key_phase != key_phase );
  FD_TEST( sconn->tx_key.aead_cnt < 8UL );
  FD_TEST( sconn->ack_rx.ack_needed == FD_SLOW_ACK_NONE );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_unit_tests( argc, argv );
  fd_halt();
  return 0;
}
