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
  FD_TEST( slow_test_ep_send_stream_frame( &cli.ep, cconn, sid2, 200UL, msg + 200UL, 300UL, 1, &pn2, now ) == SLOW_TEST_SEND_OK );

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
  FD_TEST( fd_wheel_is_empty( &cli.ep.wheel ) );
  FD_TEST( fd_wheel_is_empty( &srv.ep.wheel ) );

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

  FD_TEST( srv.ep.metrics.conn_retry_cnt == 1UL );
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
  FD_TEST( fd_slow_conn_uid_gen( uid ) == srv.ep.rec.last_conn->conn_gen );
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

  /* Drop client's very first Initial packet (index 0) -> PTO recovers */
  cli.tx_q.drop_next_mask = (1UL << 0);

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
  FD_TEST( slow_test_ep_key_update( &cli.ep, cconn, now ) == 0 );
  FD_TEST( cconn->key_phase == 1U );
  FD_TEST( cconn->key_update_in_flight == 1U );
  FD_TEST( slow_test_ep_key_update( &cli.ep, cconn, now ) == -1 );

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
  FD_TEST( srv.ep.qos->metrics.init_drop_cnt == 1000UL - 64UL );
  ulong drained = slow_test_ep_service_lh( &srv.ep, srv.ep.cfg.max_long_hdr_per_tick, now );
  FD_TEST( drained == 4UL );

  slow_test_owned_ep_destroy( &cli );
  slow_test_owned_ep_destroy( &srv );
}

/* Test 6: DoS: Single IPv4 & /24 cannot squat handshake slots ********/

FD_UNIT_TEST( dos_per_ip_and_subnet_handshake_squatting ) {
  long now = 6000000000L;

  slow_test_cfg_t srv_cfg = {
    .is_server               = 1,
    .retry_enabled           = 0,
    .conn_cnt                = 32U,
    .handshake_cnt           = 24U,
    .max_hs_per_ip           = 3U,
    .max_hs_per_slash24      = 6U,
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
  FD_TEST( srv.ep.metrics.hs_err_ip_limit_cnt == 7UL );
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

  for( uint i=0U; i<6U; i++ ) {
    uint bot_ip = slow_test_ip4( 203, 0, 113, (uchar)(20U + i) );
    FD_TEST( slow_test_ep_connect( &attacker.ep, srv_ip, 8000U, bot_ip, (ushort)(31000U + i), NULL, now ) );
  }
  while( slow_test_tx_q_pop( &attacker.tx_q, &p ) ) {
    slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  }
  slow_test_ep_service( &srv.ep, now );
  FD_TEST( fd_slow_ip_guard_slash24_cnt( srv.ep.ip_guard, bad_ip ) == 6U );
  FD_TEST( srv.ep.metrics.hs_err_subnet_limit_cnt == 3UL );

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
  FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &p ) );
  ulong rx_bytes = p.sz;
  FD_TEST( rx_bytes == 1200UL );

  slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  slow_test_ep_service( &srv.ep, now );

  for( uint step=0U; step<16U; step++ ) {
    long wu = slow_test_ep_next_wakeup( &srv.ep );
    if( wu == LONG_MAX ) break;
    now = (wu > now ? wu : now) + 20000000L;
    slow_test_ep_service( &srv.ep, now );
    FD_TEST( srv.tx_q.total_tx_bytes <= 3UL * rx_bytes );
  }
  FD_TEST( srv.tx_q.total_tx_bytes <= 3600UL );
  FD_TEST( srv.ep.metrics.amplification_blocked_cnt >= 1UL );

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

    FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &p ) );
    slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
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

    FD_TEST( slow_test_ep_key_update( &cli.ep, cc, now ) == 0 );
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
    FD_TEST( slow_test_ep_send_stream_frame( &cli.ep, cc, 2UL, 0UL, small, ULONG_MAX - 10UL, 1, NULL, now ) == SLOW_TEST_SEND_ERR_INVAL );
    FD_TEST( slow_test_ep_send_dgram( &cli.ep, cc, small, ULONG_MAX - 10UL, NULL, now ) == SLOW_TEST_SEND_ERR_INVAL );
    FD_TEST( slow_test_ep_send_stream_frame( &cli.ep, cc, 3UL, 0UL, small, 8UL, 1, NULL, now ) == SLOW_TEST_SEND_ERR_INVAL );
    FD_TEST( slow_test_ep_send_stream_frame( &cli.ep, cc, 0UL, 0UL, small, 8UL, 1, NULL, now ) == SLOW_TEST_SEND_ERR_INVAL );
    FD_TEST( slow_test_ep_send_stream_frame( &cli.ep, cc, (cc->tx_max_streams_uni << 2) | 2UL, 0UL, small, 8UL, 1, NULL, now ) == SLOW_TEST_SEND_ERR_FLOW_CTRL );

    for( uint i=0U; i<24U; i++ ) {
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

  /* Stack-only client without qos, ip_guard, retry, wheel, or inflight pool */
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

  fd_slow_conn_t conn;
  fd_slow_hs_t   hs;
  ulong our_cid = 0x123456789abcdef0UL;
  uchar odcid[ 8 ] = { 1,2,3,4,5,6,7,8 };
  fd_slow_conn_init( &conn, 0U, our_cid, sip, 8000U, cip, 51234U, 0,
                     65536UL, 4096UL, 16UL, 1200UL, 30000000000L, now );
  FD_TEST( fd_slow_hs_client_init( &conn, &hs, &tls, 0U, odcid, NULL, 25000000L, now ) == 0 );

  /* Drive handshake directly on stack buffers */
  uchar tx_buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  for( uint round=0U; round<16U && !conn.hs_confirmed; round++ ) {
    ulong sz;
    while( (sz = fd_slow_hs_tx_pkt( &conn, &hs, tx_buf, sizeof(tx_buf), NULL, 0U, now, NULL )) > 0UL ) {
      slow_test_ep_rx_pkt( &srv.ep, cip, 51234U, sip, 8000U, tx_buf, sz, now );
    }
    slow_test_ep_service( &srv.ep, now );
    now += 1000000L;

    slow_test_pkt_t p;
    while( slow_test_tx_q_pop( &srv.tx_q, &p ) ) {
      int cnt_rx = 0;
      fd_slow_coalesce_t cit;
      fd_slow_coalesce_init( &cit, p.buf, p.sz, FD_SLOW_CID_SZ );
      uchar const * cpkt = NULL;
      ulong         psz  = 0UL;
      uint          pt   = 0U;
      while( fd_slow_coalesce_next( &cit, &cpkt, &psz, &pt ) > 0 ) {
        uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
        fd_memcpy( work, cpkt, psz );
        if( pt == FD_SLOW_PKT_ONE_RTT ) {
          ulong pn     = 0UL;
          ulong pay_sz = 0UL;
          uchar const * pay = NULL;
          if( fd_slow_conn_rx_1rtt( &conn, work, psz, now, &pn, &pay, &pay_sz ) >= 0 ) {
            fd_slow_frame_iter_t it;
            fd_slow_frame_iter_init( &it, pay, pay_sz, FD_SLOW_ENC_APP, 0U );
            fd_slow_frame_t f;
            while( fd_slow_frame_iter_next( &it, &f ) > 0 ) {
              int sk = 0;
              FD_TEST( fd_slow_conn_rx_ctrl_frame( &conn, &f, now, &sk ) == FD_SLOW_ERR_NO_ERROR );
            }
          }
          break;
        }
        ulong ec = 0UL;
        ulong ft = 0UL;
        if( pt == FD_SLOW_PKT_RETRY ) {
          FD_TEST( fd_slow_hs_rx_client_retry( &conn, &hs, work, psz, NULL ) == 0 );
        } else if( pt == FD_SLOW_PKT_INITIAL ) {
          fd_slow_initial_pkt_t ip;
          FD_TEST( fd_slow_parse_initial( &ip, work, psz ) );
          FD_TEST( fd_slow_hs_rx_initial( &conn, &hs, &ip, work, psz, p.sz, &cnt_rx, NULL, now, &ec, &ft ) == FD_SLOW_RX_OK );
        } else if( pt == FD_SLOW_PKT_HANDSHAKE ) {
          fd_slow_handshake_pkt_t hp;
          FD_TEST( fd_slow_parse_handshake( &hp, work, psz ) );
          FD_TEST( fd_slow_hs_rx_handshake( &conn, &hs, &hp, work, psz, NULL, now, &ec, &ft ) == FD_SLOW_RX_OK );
        }
      }
    }
  }

  FD_TEST( conn.state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( conn.hs_confirmed == 1U );
  fd_slow_hs_fini( &hs, NULL, &conn.cc );

  /* Send one 1-RTT uni-stream directly into stack tx_buf */
  uchar hello[] = "hello-composable-quic!";
  fd_slow_tx_pkt_t pkt;
  FD_TEST( fd_slow_tx_1rtt_begin( &pkt, tx_buf, sizeof(tx_buf), &conn, now ) );
  FD_TEST( fd_slow_tx_pkt_stream( &pkt, 2UL, 0UL, hello, sizeof(hello), 1, 0 ) > 0UL );
  ulong enc_sz = fd_slow_tx_1rtt_finish( &pkt );
  FD_TEST( enc_sz > 0UL );
  slow_test_ep_rx_pkt( &srv.ep, cip, 51234U, sip, 8000U, tx_buf, enc_sz, now );
  FD_TEST( srv.ep.rec.stream_rx_cnt == 1UL );
  FD_TEST( memcmp( srv.ep.rec.stream_buf, hello, sizeof(hello) ) == 0 );

  fd_slow_conn_fini( &conn, NULL );
  fd_slow_tls_fini( &tls );
  fd_chacha_rng_delete( fd_chacha_rng_leave( rng ) );
  slow_test_owned_ep_destroy( &srv );
}

/* Test 10: Direct-mapped keyed CID table, tag rejection, SipHash fallback */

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
  fd_slow_cid_map_init( &map, tbl, TBL_CNT, rng );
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

    ulong h    = fd_slow_cid_hash( &map, cids[ i ] );
    ulong slot = h & (TBL_CNT - 1UL);
    FD_TEST( tbl[ slot ].idx == i );
    FD_TEST( tbl[ slot ].tag == (uint)( h >> 32 ) );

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

  /* Defense-in-depth our_cid verification in fd_slow_cid_map_query */
  conns[ 0 ].our_cid ^= 1UL;
  FD_TEST( fd_slow_cid_map_query_idx( &map, cids[ 0 ] ) == 0U );
  FD_TEST( fd_slow_cid_map_query( &map, conns, cids[ 0 ] ) == NULL );
  conns[ 0 ].our_cid = cids[ 0 ];

  /* Tag rejection on forged DCIDs: 100k random probes + explicit occupied-bucket probe */
  ulong false_idx_hits    = 0UL;
  ulong occupied_tag_rejs = 0UL;
  for( ulong p=0UL; p<100000UL; p++ ) {
    ulong forged = fd_chacha_rng_ulong( rng );
    ulong h      = fd_slow_cid_hash( &map, forged );
    fd_slow_cid_entry_t e = tbl[ h & (TBL_CNT - 1UL) ];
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
  {
    ulong target_slot = fd_slow_cid_hash( &map, cids[ 0 ] ) & (TBL_CNT - 1UL);
    ulong stale_cid   = 1UL;
    while( (fd_slow_cid_hash( &map, stale_cid ) & (TBL_CNT - 1UL)) != target_slot ||
           stale_cid == cids[ 0 ] ) {
      stale_cid++;
    }
    fd_slow_cid_map_remove( &map, 0U, stale_cid );
    FD_TEST( fd_slow_cid_map_query_idx( &map, cids[ 0 ] ) == 0U );
  }

  /* Remove all active entries and verify table is empty */
  for( uint i=0U; i<N_CONNS; i++ ) {
    fd_slow_cid_map_remove( &map, i, cids[ i ] );
  }
  for( uint s=0U; s<TBL_CNT; s++ ) {
    FD_TEST( tbl[ s ].idx == FD_SLOW_IDX_NULL );
  }

  /* 1-bit avalanche check on fd_slow_cid_hash */
  ulong base_cid  = 0x0123456789abcdefUL;
  ulong base_hash = fd_slow_cid_hash( &map, base_cid );
  ulong flip_sum  = 0UL;
  for( uint b=0U; b<64U; b++ ) {
    ulong h2 = fd_slow_cid_hash( &map, base_cid ^ (1UL << b) );
    flip_sum += (ulong)__builtin_popcountll( base_hash ^ h2 );
  }
  FD_TEST( flip_sum >= 64UL * 24UL );
  FD_TEST( flip_sum <= 64UL * 40UL );

  /* Backend verification & SipHash-1-3 fallback equivalence */
#if FD_HAS_AESNI
  {
    __m128i s = _mm_xor_si128( _mm_cvtsi64_si128( (long)base_cid ),
                               _mm_load_si128( (__m128i const *)map.aes_k[ 0 ] ) );
    for( ulong r=1UL; r<=4UL; r++ ) {
      s = _mm_aesenc_si128( s, _mm_load_si128( (__m128i const *)map.aes_k[ r ] ) );
    }
    FD_TEST( base_hash == (ulong)_mm_cvtsi128_si64( s ) );

    /* Verify SipHash-1-3 fallback table exhibits identical direct-mapped properties */
    ulong sk0 = fd_chacha_rng_ulong( rng );
    ulong sk1 = fd_chacha_rng_ulong( rng );
    fd_slow_cid_entry_t sip_tbl[ 64 ];
    for( uint i=0U; i<64U; i++ ) {
      sip_tbl[ i ].idx = FD_SLOW_IDX_NULL;
      sip_tbl[ i ].tag = 0U;
    }
    ulong sip_cids[ 32 ];
    for( uint i=0U; i<32U; i++ ) {
      int ok = 0;
      for( uint t=0U; t<FD_SLOW_CID_ALLOC_MAX_TRIES; t++ ) {
        ulong c = fd_chacha_rng_ulong( rng );
        if( !c ) continue;
        ulong h = fd_siphash13_hash( (uchar const *)&c, sizeof(ulong), sk0, sk1 );
        if( sip_tbl[ h & 63UL ].idx == FD_SLOW_IDX_NULL ) {
          sip_tbl[ h & 63UL ].idx = i;
          sip_tbl[ h & 63UL ].tag = (uint)( h >> 32 );
          sip_cids[ i ] = c;
          ok = 1;
          break;
        }
      }
      FD_TEST( ok );
    }
    for( uint i=0U; i<32U; i++ ) {
      ulong h = fd_siphash13_hash( (uchar const *)&sip_cids[ i ], sizeof(ulong), sk0, sk1 );
      FD_TEST( sip_tbl[ h & 63UL ].idx == i );
      FD_TEST( sip_tbl[ h & 63UL ].tag == (uint)( h >> 32 ) );
    }
  }
#else
  FD_TEST( base_hash == fd_siphash13_hash( (uchar const *)&base_cid, sizeof(ulong), map.sip_k0, map.sip_k1 ) );
#endif

  /* Full-table safety cap returns -1 cleanly */
  fd_slow_cid_entry_t small_tbl[ 8 ];
  fd_slow_cid_map_t   small_map;
  fd_slow_cid_map_init( &small_map, small_tbl, 8U, rng );
  for( uint i=0U; i<8U; i++ ) {
    ulong c = 0UL;
    FD_TEST( fd_slow_cid_map_alloc( &small_map, rng, i, &c ) == 0 );
  }
  ulong extra_cid = 0UL;
  FD_TEST( fd_slow_cid_map_alloc( &small_map, rng, 8U, &extra_cid ) == -1 );
  fd_slow_cid_map_fini( &small_map );

  /* Key material scrubbing in fd_slow_cid_map_fini */
  fd_slow_cid_map_fini( &map );
  uchar const * raw = (uchar const *)&map;
  for( ulong b=0UL; b<sizeof(map); b++ ) FD_TEST( raw[ b ] == 0U );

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
  slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  slow_test_ep_service( &srv.ep, now );

  FD_TEST( slow_test_tx_q_pop( &srv.tx_q, &p ) );
  fd_slow_retry_pkt_t rp;
  FD_TEST( fd_slow_parse_retry( &rp, p.buf, p.sz ) );
  FD_TEST( rp.scid_len == FD_SLOW_CID_SZ );
  ulong tok_rscid = FD_LOAD( ulong, rp.scid );

  /* 2. Client receives Retry and emits post-Retry Initial #2 (DCID == tok_rscid) */
  slow_test_ep_rx_pkt( &cli.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
  slow_test_ep_service( &cli.ep, now );
  FD_TEST( cc->peer_cid.len == FD_SLOW_CID_SZ );
  FD_TEST( FD_LOAD( ulong, cc->peer_cid.buf ) == tok_rscid );

  FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &p ) );
  fd_slow_initial_pkt_t init2;
  FD_TEST( fd_slow_parse_initial( &init2, p.buf, p.sz ) );
  FD_TEST( init2.dcid_len == FD_SLOW_CID_SZ );
  FD_TEST( FD_LOAD( ulong, init2.dcid ) == tok_rscid );
  FD_TEST( init2.token_len > 0UL );

  /* 3. Server verifies Retry token and freshly rejection-samples our_cid != tok_rscid */
  slow_test_ep_rx_pkt( &srv.ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, now );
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
  FD_TEST( fd_slow_odcid_map_query_idx( &srv.ep.odcid_map, cip, 47000U, rscid_b, FD_SLOW_CID_SZ ) == sc->conn_idx );
  FD_TEST( fd_slow_odcid_map_verify( &srv.ep.odcid_map ) == 0 );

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

/* Test 12: fd_slow_odcid_map (fd_map_slot) and multi-packet ClientHello */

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

FD_UNIT_TEST( odcid_map_slot_and_multipkt_client_hello ) {
  /* 1. Direct fd_slow_odcid_map slot operations: insert, query, remove,
        all-zero CIDs, (ip4, port) isolation, 8B and 20B CIDs, bounded
        probe_max exhaustion, verify, and seed zeroization. */
  {
    ulong const ele_max   = 64UL;
    ulong const probe_max = fd_slow_odcid_map_probe_max_default( ele_max );
    ulong const seed      = 0x0123456789abcdefUL;

    FD_TEST( fd_slow_odcid_map_ele_max_est( 1U )    ==   8UL );
    FD_TEST( fd_slow_odcid_map_ele_max_est( 4U )    ==  16UL );
    FD_TEST( fd_slow_odcid_map_ele_max_est( 1024U ) == 4096UL );
    FD_TEST( probe_max == FD_SLOW_ODCID_MAP_PROBE_MAX );

    void * mem = NULL;
    ulong  fp  = fd_slow_odcid_map_footprint( ele_max );
    FD_TEST( fp == ele_max * sizeof(fd_slow_odcid_ele_t) );
    FD_TEST( posix_memalign( &mem, fd_slow_odcid_map_align(), fp ) == 0 );

    fd_slow_odcid_map_t map;
    FD_TEST( fd_slow_odcid_map_init( &map, mem, ele_max, probe_max, seed ) == &map );
    FD_TEST( fd_slow_odcid_map_verify( &map ) == 0 );

    uint ip_a = slow_test_ip4( 10, 10, 0, 1 );
    uint ip_b = slow_test_ip4( 10, 10, 0, 2 );

    uchar cid_zero[  8 ] = { 0 };
    uchar cid8    [  8 ] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    uchar cid20   [ 20 ] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20 };

    /* All-zero CID, 8B and 20B CIDs, and distinct-peer same-CID isolation */
    fd_slow_odcid_key_t kz  = fd_slow_odcid_key( ip_a, 1000U, cid_zero, 8UL );
    fd_slow_odcid_key_t k8a = fd_slow_odcid_key( ip_a, 1000U, cid8,     8UL );
    fd_slow_odcid_key_t k8b = fd_slow_odcid_key( ip_b, 1000U, cid8,     8UL );
    fd_slow_odcid_key_t k8p = fd_slow_odcid_key( ip_a, 1001U, cid8,     8UL );
    fd_slow_odcid_key_t k20 = fd_slow_odcid_key( ip_a, 1000U, cid20,   20UL );

    fd_slow_odcid_ele_t * e;
    e = fd_slow_odcid_map_insert( &map, &kz );
    FD_TEST( e );
    e->conn_idx = 0U;
    e->occupied = 1U;
    FD_TEST( e->memo == fd_siphash13_hash( &kz, FD_SLOW_ODCID_KEY_SZ, seed, seed ^ 0x9e3779b97f4a7c15UL ) );

    e = fd_slow_odcid_map_insert( &map, &k8a );
    FD_TEST( e );
    e->conn_idx = 1U;
    e->occupied = 1U;

    e = fd_slow_odcid_map_insert( &map, &k8b );
    FD_TEST( e );
    e->conn_idx = 2U;
    e->occupied = 1U;

    e = fd_slow_odcid_map_insert( &map, &k8p );
    FD_TEST( e );
    e->conn_idx = 3U;
    e->occupied = 1U;

    e = fd_slow_odcid_map_insert( &map, &k20 );
    FD_TEST( e );
    e->conn_idx = 4U;
    e->occupied = 1U;

    /* Duplicate key rejected */
    FD_TEST( fd_slow_odcid_map_insert( &map, &k8a ) == NULL );
    FD_TEST( fd_slow_odcid_map_verify( &map ) == 0 );

    FD_TEST( fd_slow_odcid_map_query_idx( &map, ip_a, 1000U, cid_zero, 8UL ) == 0U );
    FD_TEST( fd_slow_odcid_map_query_idx( &map, ip_a, 1000U, cid8,     8UL ) == 1U );
    FD_TEST( fd_slow_odcid_map_query_idx( &map, ip_b, 1000U, cid8,     8UL ) == 2U );
    FD_TEST( fd_slow_odcid_map_query_idx( &map, ip_a, 1001U, cid8,     8UL ) == 3U );
    FD_TEST( fd_slow_odcid_map_query_idx( &map, ip_a, 1000U, cid20,   20UL ) == 4U );
    FD_TEST( fd_slow_odcid_map_query_idx( &map, ip_b, 1001U, cid8,     8UL ) == FD_SLOW_IDX_NULL );
    FD_TEST( fd_slow_odcid_map_query_idx( &map, ip_a, 1000U, cid20,   21UL ) == FD_SLOW_IDX_NULL );

    /* Insert many entries, remove half in mixed order, verify probe repair */
    for( uint i=0U; i<24U; i++ ) {
      uchar c[ 8 ];
      FD_STORE( ulong, c, 0xaaaa000000000000UL | (ulong)i );
      fd_slow_odcid_key_t k = fd_slow_odcid_key( ip_a, (ushort)(2000U + i), c, 8UL );
      e = fd_slow_odcid_map_insert( &map, &k );
      FD_TEST( e );
      e->conn_idx = 100U + i;
      e->occupied = 1U;
    }
    FD_TEST( fd_slow_odcid_map_verify( &map ) == 0 );

    for( uint i=0U; i<24U; i+=2U ) {
      uchar c[ 8 ];
      FD_STORE( ulong, c, 0xaaaa000000000000UL | (ulong)i );
      fd_slow_odcid_key_t k = fd_slow_odcid_key( ip_a, (ushort)(2000U + i), c, 8UL );
      e = fd_slow_odcid_map_update( &map, &k );
      FD_TEST( e );
      FD_TEST( e->conn_idx == 100U + i );
      fd_slow_odcid_map_remove( &map, e );
    }
    FD_TEST( fd_slow_odcid_map_verify( &map ) == 0 );

    for( uint i=0U; i<24U; i++ ) {
      uchar c[ 8 ];
      FD_STORE( ulong, c, 0xaaaa000000000000UL | (ulong)i );
      uint got = fd_slow_odcid_map_query_idx( &map, ip_a, (ushort)(2000U + i), c, 8UL );
      FD_TEST( got == ((i & 1U) ? (100U + i) : FD_SLOW_IDX_NULL) );
    }

    /* Seed zeroized on fini */
    fd_slow_odcid_map_fini( &map );
    uchar const * raw = (uchar const *)&map;
    for( ulong b=0UL; b<sizeof(map); b++ ) FD_TEST( raw[ b ] == 0U );

    /* Bounded probe_max exhaustion returns NULL cleanly without corrupting map */
    ulong const tiny_max   = 8UL;
    ulong const tiny_probe = 2UL;
    fd_slow_odcid_map_t tiny;
    FD_TEST( fd_slow_odcid_map_init( &tiny, mem, tiny_max, tiny_probe, 0xfeedfacecafebeefUL ) == &tiny );
    uint inserted = 0U;
    uint rejected = 0U;
    for( uint i=0U; i<32U; i++ ) {
      uchar c[ 8 ];
      FD_STORE( ulong, c, 0xbbbb000000000000UL | (ulong)i );
      fd_slow_odcid_key_t k = fd_slow_odcid_key( ip_a, (ushort)(3000U + i), c, 8UL );
      e = fd_slow_odcid_map_insert( &tiny, &k );
      if( e ) {
        e->conn_idx = i;
        e->occupied = 1U;
        inserted++;
      } else {
        rejected++;
      }
    }
    FD_TEST( inserted > 0U );
    FD_TEST( inserted <= tiny_max );
    FD_TEST( rejected > 0U );
    FD_TEST( fd_slow_odcid_map_verify( &tiny ) == 0 );
    fd_slow_odcid_map_fini( &tiny );

    free( mem );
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
    FD_TEST( shs->has_hs_keys == 0U );
    FD_TEST( fd_slow_odcid_map_query_idx( &srv.ep.odcid_map, cip, 48001U,
                                          chs->odcid.buf, chs->odcid.len ) == sc->conn_idx );
    FD_TEST( fd_slow_odcid_map_verify( &srv.ep.odcid_map ) == 0 );

    /* Fragment 2 carries client ODCID (not sc->our_cid), correlates via odcid_map,
       and completes ClientHello reassembly without allocating a second conn */
    slow_test_ep_rx_pkt( &srv.ep, cip, 48001U, sip, 8000U, pkt2, sz2, now );
    slow_test_ep_service( &srv.ep, now );
    FD_TEST( srv.ep.metrics.conn_created_cnt == 1UL );
    FD_TEST( shs->has_hs_keys == 1U );

    slow_test_pump_pair( &cli, &srv, &now, 24UL );
    FD_TEST( cli.ep.rec.hs_complete_cnt == 1UL );
    FD_TEST( srv.ep.rec.hs_complete_cnt == 1UL );
    FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( sc->hs_idx == FD_SLOW_IDX_NULL );
    FD_TEST( fd_slow_odcid_map_query_idx( &srv.ep.odcid_map, cip, 48001U,
                                          chs->odcid.buf, chs->odcid.len ) == FD_SLOW_IDX_NULL );
    FD_TEST( fd_slow_odcid_map_verify( &srv.ep.odcid_map ) == 0 );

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
    fd_slow_retry_pkt_t rp;
    FD_TEST( fd_slow_parse_retry( &rp, p.buf, p.sz ) );
    FD_TEST( rp.scid_len == FD_SLOW_CID_SZ );
    ulong tok_rscid = FD_LOAD( ulong, rp.scid );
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
    FD_TEST( shs->has_hs_keys == 0U );
    FD_TEST( shs->has_rscid == 1U );
    FD_TEST( fd_slow_odcid_map_query_idx( &srv.ep.odcid_map, cip, 48002U,
                                          rscid_b, FD_SLOW_CID_SZ ) == sc->conn_idx );
    FD_TEST( fd_slow_odcid_map_verify( &srv.ep.odcid_map ) == 0 );

    /* Fragment 2 hits odcid_map on tok_rscid before Retry Bloom check */
    slow_test_ep_rx_pkt( &srv.ep, cip, 48002U, sip, 8000U, pkt2, sz2, now );
    slow_test_ep_service( &srv.ep, now );
    FD_TEST( srv.ep.metrics.conn_created_cnt == 1UL );
    FD_TEST( srv.ep.metrics.conn_err_retry_replay_cnt == 0UL );
    FD_TEST( shs->has_hs_keys == 1U );

    slow_test_pump_pair( &cli, &srv, &now, 24UL );
    FD_TEST( cli.ep.rec.hs_complete_cnt == 1UL );
    FD_TEST( srv.ep.rec.hs_complete_cnt == 1UL );
    FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( sc->hs_idx == FD_SLOW_IDX_NULL );
    FD_TEST( fd_slow_odcid_map_query_idx( &srv.ep.odcid_map, cip, 48002U,
                                          rscid_b, FD_SLOW_CID_SZ ) == FD_SLOW_IDX_NULL );
    FD_TEST( fd_slow_odcid_map_verify( &srv.ep.odcid_map ) == 0 );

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
    FD_TEST( fd_slow_tx_1rtt_begin( &pkt, buf, sizeof(buf), cc, now ) );
    FD_TEST( pkt.pn_len == 1U );
    FD_TEST( fd_slow_tx_pkt_dgram( &pkt, NULL, 0UL, 0 ) == 1UL );
    FD_TEST( pkt.has_unbounded_frame == 1U );
    ulong enc_sz = fd_slow_tx_1rtt_finish( &pkt );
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
    FD_TEST( fd_slow_tx_1rtt_begin( &pkt, buf, sizeof(buf), cc, now ) );
    FD_TEST( pkt.pn_len == 1U );
    FD_TEST( fd_slow_tx_pkt_dgram( &pkt, &b, 1UL, 0 ) == 2UL );
    ulong enc_sz = fd_slow_tx_1rtt_finish( &pkt );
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
    FD_TEST( fd_slow_tx_1rtt_begin( &pkt, buf, sizeof(buf), cc, now ) );
    FD_TEST( pkt.pn_len == 1U );
    FD_TEST( fd_slow_tx_pkt_stream( &pkt, 2UL, 0UL, NULL, 0UL, 1, 0 ) == 2UL );
    FD_TEST( pkt.has_unbounded_frame == 1U );
    ulong enc_sz = fd_slow_tx_1rtt_finish( &pkt );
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
    FD_TEST( fd_slow_tx_1rtt_begin( &pkt, buf, sizeof(buf), cc, now ) );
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
    FD_TEST( cc->idle_deadline == LONG_MAX );
    FD_TEST( cc->keepalive_deadline == LONG_MAX );
    FD_TEST( sc->idle_deadline == LONG_MAX );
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
    FD_TEST( fd_slow_conn_keepalive_interval_ns( cc ) == 500000000L );
    /* Server never arms client keepalive */
    FD_TEST( fd_slow_conn_keepalive_interval_ns( sc ) == 0L );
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
    FD_TEST( fd_slow_conn_keepalive_interval_ns( cc ) == 200000000L );
    cc->peer_idle_timeout_ns = 1000000L; /* hostile 1 ms peer TP */
    FD_TEST( fd_slow_conn_keepalive_interval_ns( cc ) == FD_SLOW_MIN_KEEPALIVE_NS );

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
  fd_slow_conn_init( &conn, 0U, 0x1111UL, 0x0a000001U, 1234U, 0x0a000002U, 8000U,
                     0, 65536UL, 65536UL, 64UL, 0UL, 0L, t0 );
  conn.state                 = FD_SLOW_CONN_STATE_ACTIVE;
  conn.hs_confirmed          = 1U;
  conn.peer_max_ack_delay_ns = 25000000L; /* 25 ms */

  /* Seed 1 ms RTT so loss_delay = 1.125 ms << PTO (~27 ms) */
  fd_slow_rtt_update( &conn.rtt, 1000000L, 0L, conn.peer_max_ack_delay_ns, 1, t0 );
  long loss_delay = fd_slow_loss_delay( &conn.rtt );
  long pto_app    = fd_slow_pto_ns( &conn.rtt, conn.peer_max_ack_delay_ns, 1, 0U );
  FD_TEST( loss_delay < 2000000L );
  FD_TEST( pto_app   >= 25000000L );

  /* (a) Time-loss gate: no spin when head->pktnum >= largest_acked_pn */
  uchar ae_flags = FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING;
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    0UL, t0, 1200U, FD_SLOW_INFLIGHT_TYPE_PING, ae_flags ) != NULL );
  conn.tx_pktnum     = 1UL;
  conn.last_ae_tx_ts = t0;
  fd_slow_frame_ack_t ack0 = { .largest_acked = 0UL, .first_range = 0UL };
  FD_TEST( fd_slow_conn_on_ack( &conn, &ack0, pool, t0 + 1000000L, NULL ) == 0 );
  FD_TEST( conn.largest_acked_pn == 0UL );

  /* Send PN 1 at t1 = 200 ms; head->pktnum (1) >= largest_acked (0) */
  long t1 = 200000000L;
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    1UL, t1, 1200U, FD_SLOW_INFLIGHT_TYPE_PING, ae_flags ) != NULL );
  conn.tx_pktnum     = 2UL;
  conn.last_ae_tx_ts = t1;
  pto_app = fd_slow_pto_ns( &conn.rtt, conn.peer_max_ack_delay_ns, 1, 0U );

  /* At t1 + 5 ms (past loss_delay = 1.125 ms during honest delayed ACK),
     deadline MUST be t1 + pto_app (NOT t1 + loss_delay <= now). */
  long dl_delayed = fd_slow_conn_next_pto_deadline( &conn, NULL, pool, t1 + 5000000L );
  FD_TEST( dl_delayed == t1 + pto_app );
  FD_TEST( dl_delayed > t1 + 5000000L );

  /* Send PN 2 at t1 + 6 ms and ACK PN 2 ONLY -> now head (1) < largest_acked (2):
     legitimate time-loss deadline t1 + loss_delay (<= now) MUST be returned. */
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    2UL, t1 + 6000000L, 1200U, FD_SLOW_INFLIGHT_TYPE_PING, ae_flags ) != NULL );
  conn.tx_pktnum     = 3UL;
  conn.last_ae_tx_ts = t1 + 6000000L;
  fd_slow_frame_ack_t ack2 = { .largest_acked = 2UL, .first_range = 0UL };
  FD_TEST( fd_slow_conn_on_ack( &conn, &ack2, pool, t1 + 7000000L, NULL ) == 0 );
  FD_TEST( conn.largest_acked_pn == 2UL );
  loss_delay = fd_slow_loss_delay( &conn.rtt );
  long dl_loss = fd_slow_conn_next_pto_deadline( &conn, NULL, pool, t1 + 7000000L );
  FD_TEST( dl_loss == t1 + loss_delay );
  FD_TEST( dl_loss <= t1 + 7000000L );

  /* Drain PN 1 loss */
  FD_TEST( fd_slow_conn_detect_loss( &conn, pool, t1 + 7000000L, NULL ) == 1UL );
  FD_TEST( conn.inflight_page_cnt == 0U );

  /* (b) PTO anchor uses last_ae_tx_ts, not oldest inflight sent_ts */
  long t2 = 500000000L;
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    3UL, t2,            1200U, FD_SLOW_INFLIGHT_TYPE_PING, ae_flags ) != NULL );
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    4UL, t2 + 10000000L, 1200U, FD_SLOW_INFLIGHT_TYPE_PING, ae_flags ) != NULL );
  conn.tx_pktnum     = 5UL;
  conn.last_ae_tx_ts = t2 + 10000000L;
  pto_app = fd_slow_pto_ns( &conn.rtt, conn.peer_max_ack_delay_ns, 1, 0U );
  long dl_anchor = fd_slow_conn_next_pto_deadline( &conn, NULL, pool, t2 + 10000000L );
  FD_TEST( dl_anchor == t2 + 10000000L + pto_app );

  /* Even if PTO fires without aborting at max backoff and without sending a
     new probe packet, re-arm deadline is strictly > now (never spins). */
  conn.cc.pto_cnt = FD_SLOW_PTO_CNT_MAX;
  long far_now = t2 + 100000000000L; /* +100 s */
  FD_TEST( fd_slow_conn_on_pto( &conn, NULL, pool, far_now ) >= 1UL );
  FD_TEST( conn.last_ae_tx_ts == far_now );
  long dl_rearm = fd_slow_conn_next_pto_deadline( &conn, NULL, pool, far_now );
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
  FD_TEST( sc->hs_done_pn != FD_SLOW_PN_NONE );
  FD_TEST( fd_slow_conn_next_pto_deadline( sc, NULL, srv.ep.inflight_pool, now ) != LONG_MAX );

  /* Advance past client 25 ms delayed ACK so client ACKs HANDSHAKE_DONE */
  now += 30000000L;
  slow_test_ep_service( &cli.ep, now );
  slow_test_pump_pair( &cli, &srv, &now, 8UL );

  FD_TEST( sc->hs_done_acked == 1U );
  FD_TEST( sc->hs_done_pn == FD_SLOW_PN_NONE );
  /* Established TPU server conn holds 0 inflight pages and 0 PTO timers */
  FD_TEST( sc->inflight_page_cnt == 0U );
  FD_TEST( fd_slow_conn_next_pto_deadline( sc, NULL, srv.ep.inflight_pool, now ) == LONG_MAX );

  /* Simulate inline HANDSHAKE_DONE send, PTO resend, and ACK with 0 inflight pages */
  sc->hs_done_acked  = 0U;
  sc->hs_done_queued = 1U;
  sc->hs_done_pn     = FD_SLOW_PN_NONE;
  uchar tx_buf[ 256 ];
  ulong sz1 = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now );
  FD_TEST( sz1 > 0UL );
  FD_TEST( sc->hs_done_queued == 0U );
  FD_TEST( sc->hs_done_pn != FD_SLOW_PN_NONE );
  FD_TEST( sc->inflight_page_cnt == 0U ); /* 0 inflight pages allocated */
  ulong first_pn = sc->hs_done_pn;

  long pto_dl = fd_slow_conn_next_pto_deadline( sc, NULL, srv.ep.inflight_pool, now );
  FD_TEST( pto_dl != LONG_MAX );
  FD_TEST( pto_dl > now );

  /* Advance past PTO -> fd_slow_conn_on_pto re-queues HANDSHAKE_DONE */
  now = pto_dl + 1000L;
  FD_TEST( fd_slow_conn_on_pto( sc, NULL, srv.ep.inflight_pool, now ) == 1UL );
  FD_TEST( sc->hs_done_queued == 1U );

  ulong sz2 = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now );
  FD_TEST( sz2 > 0UL );
  FD_TEST( sc->hs_done_pn == first_pn + 1UL );
  FD_TEST( sc->inflight_page_cnt == 0U );

  /* ACK covering hs_done_pn via fd_slow_conn_ack_finish clears hs_done_pn & timers */
  fd_slow_frame_ack_t ack = { .largest_acked = sc->hs_done_pn, .first_range = 0UL };
  fd_slow_inflight_ack_res_t empty_res;
  fd_slow_inflight_ack_res_init( &empty_res );
  fd_slow_conn_ack_finish( sc, &ack, &empty_res, now + 500000L );
  FD_TEST( sc->hs_done_acked == 1U );
  FD_TEST( sc->hs_done_pn == FD_SLOW_PN_NONE );
  FD_TEST( sc->inflight_page_cnt == 0U );
  FD_TEST( fd_slow_conn_next_pto_deadline( sc, NULL, srv.ep.inflight_pool, now + 500000L ) == LONG_MAX );

  /* PATH_RESPONSE MUST NEVER consume an inflight page or arm a PTO timer */
  fd_memset( sc->path_response_data, 0xab, 8UL );
  sc->send_path_response = 1U;
  ulong sz3 = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now + 1000000L );
  FD_TEST( sz3 > 0UL );
  FD_TEST( sc->send_path_response == 0U );
  FD_TEST( sc->inflight_page_cnt == 0U );
  FD_TEST( fd_slow_conn_next_pto_deadline( sc, NULL, srv.ep.inflight_pool, now + 1000000L ) == LONG_MAX );

  /* Bundled HANDSHAKE_DONE + MAX_DATA uses inflight without double-tracking hs_done_pn */
  sc->hs_done_acked  = 0U;
  sc->hs_done_queued = 1U;
  sc->hs_done_pn     = FD_SLOW_PN_NONE;
  sc->send_max_data  = 1U;
  ulong bundle_pn = sc->tx_pktnum;
  ulong sz4 = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), srv.ep.inflight_pool, 8U, now + 2000000L );
  FD_TEST( sz4 > 0UL );
  FD_TEST( sc->hs_done_queued == 0U );
  FD_TEST( sc->send_max_data  == 0U );
  FD_TEST( sc->hs_done_pn     == FD_SLOW_PN_NONE );
  FD_TEST( sc->inflight_page_cnt == 1U );
  fd_slow_frame_ack_t ack_b = { .largest_acked = bundle_pn, .first_range = 0UL };
  fd_slow_inflight_ack_res_t res_b;
  FD_TEST( fd_slow_conn_on_ack( sc, &ack_b, srv.ep.inflight_pool, now + 2500000L, &res_b ) == 0 );
  FD_TEST( sc->hs_done_acked == 1U );
  FD_TEST( res_b.ack_eliciting_cnt == 1UL );
  FD_TEST( sc->inflight_page_cnt == 0U );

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
  fd_slow_conn_init( &conn, 0U, 0x3333UL, 0x0a000001U, 1234U, 0x0a000002U, 8000U,
                     0, 65536UL, 65536UL, 64UL, 0UL, 0L, t0 );
  conn.state                 = FD_SLOW_CONN_STATE_ACTIVE;
  conn.hs_confirmed          = 1U;
  conn.peer_max_ack_delay_ns = 0L;

  fd_slow_rtt_update( &conn.rtt, 100000000L, 0L, 0L, 1, t0 );
  long loss_delay = fd_slow_loss_delay( &conn.rtt );
  long pto_app    = fd_slow_pto_ns( &conn.rtt, 0L, 1, 0U );
  FD_TEST( loss_delay > 100000000L );
  FD_TEST( pto_app > 100000000L );

  uchar ae_flags = FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING;
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    0UL, t0, 1200U, FD_SLOW_INFLIGHT_TYPE_PING, ae_flags ) != NULL );
  FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                    1UL, t0 + 10000000L, 1200U, FD_SLOW_INFLIGHT_TYPE_PING, ae_flags ) != NULL );
  conn.tx_pktnum = 2UL;

  /* ACK PN 1 -> largest_acked_pn = 1, PN 0 has active loss_dl = t0 + loss_delay */
  fd_slow_frame_ack_t ack1 = { .largest_acked = 1UL, .first_range = 0UL };
  FD_TEST( fd_slow_conn_on_ack( &conn, &ack1, pool, t0 + 20000000L, NULL ) == 0 );
  FD_TEST( conn.largest_acked_pn == 1UL );
  loss_delay = fd_slow_loss_delay( &conn.rtt );
  pto_app    = fd_slow_pto_ns( &conn.rtt, 0L, 1, 0U );

  /* Force pto_dl strictly earlier than loss_dl */
  long loss_dl = t0 + loss_delay;
  conn.last_ae_tx_ts = loss_dl - pto_app - 50000000L;
  long pto_dl = conn.last_ae_tx_ts + pto_app;
  FD_TEST( pto_dl < loss_dl );

  /* RFC 9002 §6.2.1: next_pto_deadline MUST return loss_dl (suppressing earlier pto_dl) */
  FD_TEST( fd_slow_conn_next_pto_deadline( &conn, NULL, pool, pto_dl ) == loss_dl );

  /* Firing on_pto at pto_dl (< loss_dl) MUST NOT fire PTO or increment pto_cnt */
  FD_TEST( fd_slow_conn_on_pto( &conn, NULL, pool, pto_dl ) == 0UL );
  FD_TEST( conn.send_ping  == 0U );
  FD_TEST( conn.cc.pto_cnt == 0U );

  /* Independent rx_prev_discard_ts earlier than loss_dl MUST still be scheduled and fired */
  conn.has_rx_prev        = 1U;
  conn.rx_prev_discard_ts = pto_dl + 10000000L;
  FD_TEST( conn.rx_prev_discard_ts < loss_dl );
  FD_TEST( fd_slow_conn_next_pto_deadline( &conn, NULL, pool, pto_dl ) == conn.rx_prev_discard_ts );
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
  fd_slow_conn_init( &conn, 0U, 0x2222UL, 0x0a000001U, 1234U, 0x0a000002U, 8000U,
                     1, 65536UL, 65536UL, 64UL, 0UL, 0L, now );
  uchar odcid[ 8 ] = { 1, 2, 3, 4, 5, 6, 7, 8 };
  fd_slow_hs_init( &hs, 0U, 0U, odcid, 8UL, 1, now );
  fd_slow_tp_t tp;
  fd_slow_tp_build( &tp, &conn, &hs, 25000000L );
  FD_TEST( fd_slow_tls_hs_init( &hs.tls, srv.ep.tls, 1, &tp, NULL ) == 0 );

  uchar chunk[ 10 ] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
  uchar frame[ 64 ];
  ulong err_code   = 0UL;
  ulong frame_type = 0UL;

  /* Feed 4 disjoint out-of-order CRYPTO ranges: all 4 buffered & ACKed */
  for( ulong i=0UL; i<4UL; i++ ) {
    ulong off = (i + 1UL) * 100UL;
    ulong fsz = fd_slow_enc_crypto( frame, sizeof(frame), off, chunk, sizeof(chunk) );
    FD_TEST( fsz > 0UL );
    int rc = fd_slow_hs_rx_frames( &conn, &hs, FD_SLOW_ENC_INITIAL, i + 1UL,
                                   frame, fsz, srv.ep.inflight_pool, now,
                                   &err_code, &frame_type );
    FD_TEST( rc == FD_SLOW_RX_OK );
    FD_TEST( hs.tls.rx[ 0 ].ooo_cnt == (uint)(i + 1UL) );
    FD_TEST( hs.ack_rx[ 0 ].largest_rx_pn == i + 1UL );
  }

  /* 5th disjoint OOO range MUST drop without error AND skip ACK (largest_rx_pn stays 4) */
  ulong fsz5 = fd_slow_enc_crypto( frame, sizeof(frame), 500UL, chunk, sizeof(chunk) );
  FD_TEST( fsz5 > 0UL );
  int rc5 = fd_slow_hs_rx_frames( &conn, &hs, FD_SLOW_ENC_INITIAL, 5UL,
                                  frame, fsz5, srv.ep.inflight_pool, now,
                                  &err_code, &frame_type );
  FD_TEST( rc5 == FD_SLOW_RX_OK );
  FD_TEST( hs.tls.rx[ 0 ].ooo_cnt == 4U );
  FD_TEST( hs.ack_rx[ 0 ].largest_rx_pn == 4UL );
  FD_TEST( !fd_slow_ack_is_dup( &hs.ack_rx[ 0 ], 5UL ) );

  /* Overlapping OOO range merges into existing slot and IS ACKed */
  ulong fsz6 = fd_slow_enc_crypto( frame, sizeof(frame), 405UL, chunk, sizeof(chunk) );
  FD_TEST( fsz6 > 0UL );
  int rc6 = fd_slow_hs_rx_frames( &conn, &hs, FD_SLOW_ENC_INITIAL, 6UL,
                                  frame, fsz6, srv.ep.inflight_pool, now,
                                  &err_code, &frame_type );
  FD_TEST( rc6 == FD_SLOW_RX_OK );
  FD_TEST( hs.tls.rx[ 0 ].ooo_cnt == 4U );
  FD_TEST( hs.ack_rx[ 0 ].largest_rx_pn == 6UL );

  fd_slow_hs_fini( &hs, srv.ep.inflight_pool, &conn.cc );
  fd_slow_conn_fini( &conn, srv.ep.inflight_pool );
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
