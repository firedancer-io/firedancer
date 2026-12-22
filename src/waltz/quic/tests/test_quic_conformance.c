/* test_quic_conformance verifies that fd_quic adheres to various
   assertions made in the QUIC specification (RFC 9000). */

#include "fd_quic_sandbox.h"
#include "../fd_quic_proto.h"
#include "../fd_quic_proto.c"
#include "../fd_quic_private.h"
#include "../fd_quic_retry.h"
#include "../templ/fd_quic_parse_util.h"
#include "../../tls/fd_tls_proto.h"
#include "../../../disco/metrics/generated/fd_metrics_enums.h"
#include "../../../util/tmpl/fd_unit_test.c"

static fd_quic_sandbox_t * sandbox;
static fd_rng_t *          rng;

/* RFC 9000 Section 4.1. Data Flow Control

   > A receiver MUST close the connection with an error of type
   > FLOW_CONTROL_ERROR if the sender violates the advertised connection
   > or stream data limits */

FD_UNIT_TEST( quic_stream_data_limit_enforcement ) {

  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  sandbox->quic->config.initial_rx_max_stream_data = 1UL;
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  conn->srx->rx_sup_stream_id = (2UL<<2) + FD_QUIC_STREAM_TYPE_UNI_CLIENT;

  uchar buf[ 1024 ];
  ulong sz = fd_quic_encode_stream_frame(
    buf, buf+sizeof(buf),
    /* stream_id */ FD_QUIC_STREAM_TYPE_UNI_CLIENT,
    /* offset */ 0, /* length */ 2UL, /* fin */ 1 );
  FD_TEST( sz!=FD_QUIC_ENCODE_FAIL );
  memset( buf+sz, '0', 2 );
  sz += 2;

  fd_quic_sandbox_send_lone_frame( sandbox, conn, buf, sz );
  FD_TEST( conn->state  == FD_QUIC_CONN_STATE_ABORT );
  FD_TEST( conn->reason == FD_QUIC_CONN_REASON_FLOW_CONTROL_ERROR );

  /* Test shm log infra */
  fd_frag_meta_t const * log_rec = fd_quic_log_rx_tail( sandbox->log_rx, 0UL );
  FD_TEST( fd_quic_log_sig_event( log_rec->sig )==FD_QUIC_EVENT_CONN_QUIC_CLOSE );
  FD_TEST( log_rec->sz == sizeof(fd_quic_log_error_t) );
  fd_quic_log_error_t const * error = fd_quic_log_rx_data_const( sandbox->log_rx, log_rec->chunk );
  FD_TEST( error->code[0] == FD_QUIC_CONN_REASON_FLOW_CONTROL_ERROR );
  FD_TEST( 0==memcmp( "fd_quic.c\x00", error->src_file, 10 ) );
  FD_LOG_DEBUG(( "Flow control error emitted by %s(%u)", error->src_file, error->src_line ));

}

/* RFC 9000 Section 4.6. Controlling Concurrency

   > Endpoints MUST NOT exceed the limit set by their peer. An endpoint
   > that receives a frame with a stream ID exceeding the limit it has
   > sent MUST treat this as a connection error of type
   > STREAM_LIMIT_ERROR */

FD_UNIT_TEST( quic_stream_limit_enforcement ) {

  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  conn->srx->rx_sup_stream_id = 0UL + FD_QUIC_STREAM_TYPE_UNI_CLIENT;

  uchar buf[ 1024 ];
  ulong sz = fd_quic_encode_stream_frame(
    buf, buf+sizeof(buf),
    /* stream_id */ FD_QUIC_STREAM_TYPE_UNI_CLIENT,
    /* offset */ 0, /* length */ 0UL, /* fin */ 1 );
  FD_TEST( sz!=FD_QUIC_ENCODE_FAIL );

  fd_quic_sandbox_send_lone_frame( sandbox, conn, buf, sz );
  FD_TEST( conn->state  == FD_QUIC_CONN_STATE_ABORT );
  FD_TEST( conn->reason == FD_QUIC_CONN_REASON_STREAM_LIMIT_ERROR );

  /* Test shm log infra */
  fd_frag_meta_t const * log_rec = fd_quic_log_rx_tail( sandbox->log_rx, 0UL );
  FD_TEST( fd_quic_log_sig_event( log_rec->sig )==FD_QUIC_EVENT_CONN_QUIC_CLOSE );
  fd_quic_log_error_t const * error = fd_quic_log_rx_data_const( sandbox->log_rx, log_rec->chunk );
  FD_TEST( error->code[0] == FD_QUIC_CONN_REASON_STREAM_LIMIT_ERROR );
  FD_TEST( 0==memcmp( "fd_quic.c\x00", error->src_file, 10 ) );
  FD_LOG_DEBUG(( "Stream limit error emitted by %s(%u)", error->src_file, error->src_line ));
}

/* Ensure that worst-case stream pool allocations are bounded.

   This is a custom protocol restriction that goes beyond QUIC's limits. */

FD_UNIT_TEST( quic_stream_concurrency ) {

  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  conn->srx->rx_sup_stream_id = (1024UL<<2) + FD_QUIC_STREAM_TYPE_UNI_CLIENT;

  // ulong const max_streams = 32UL;

  /* Each frame initiates a new stream without closing it */
  for( ulong j=0UL; j<512UL; j++ ) {
    uchar buf[ 1024 ];
    ulong sz = fd_quic_encode_stream_frame(
      buf, buf+sizeof(buf),
      /* stream_id */ FD_QUIC_STREAM_TYPE_UNI_CLIENT,
      /* offset */ 0, /* length */ 1UL, /* fin */ 0 );
    FD_TEST( sz!=FD_QUIC_ENCODE_FAIL );
    buf[ sz++ ] = '0';
    fd_quic_sandbox_send_lone_frame( sandbox, conn, buf, sz );
    FD_TEST( conn->state == FD_QUIC_CONN_STATE_ACTIVE );
  }

}

/* RFC 9000 Section 19.2. PING Frames */

FD_UNIT_TEST( quic_initial_rtt_probe ) {
  for( int role=FD_QUIC_ROLE_CLIENT; role<=FD_QUIC_ROLE_SERVER; role++ ) {
    fd_quic_sandbox_init( sandbox, role );
    fd_quic_state_t * state = fd_quic_get_state( sandbox->quic );
    long start = (long)1e12;
    sandbox->wallclock = state->now = start;
    fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
    FD_TEST( conn );

    fd_quic_conn_service( sandbox->quic, conn, start );
    FD_TEST( !(conn->flags & (FD_QUIC_CONN_FLAGS_PING | FD_QUIC_CONN_FLAGS_PING_SENT)) );
    FD_TEST( !fd_quic_sandbox_next_packet( sandbox ) );

    long probe_time = start+(long)conn->rtt_period_ns;
    sandbox->wallclock = state->now = probe_time;
    fd_quic_conn_service( sandbox->quic, conn, probe_time );
    FD_TEST( !(conn->flags & (FD_QUIC_CONN_FLAGS_PING | FD_QUIC_CONN_FLAGS_PING_SENT)) );

    sandbox->wallclock = state->now = probe_time+1L;
    fd_quic_conn_service( sandbox->quic, conn, probe_time+1L );
    FD_TEST( conn->flags & FD_QUIC_CONN_FLAGS_PING_SENT );
    FD_TEST( fd_quic_sandbox_next_packet( sandbox ) );
    fd_quic_fini( sandbox->quic );
  }
}

FD_UNIT_TEST( quic_ping_frame ) {
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  conn->ack_gen->is_elicited = 0;
  FD_TEST( conn->svc_meta.private.prq_idx != FD_QUIC_SVC_PRQ_IDX_INVAL );

  uchar buf[1] = {0x01};
  fd_quic_sandbox_send_lone_frame( sandbox, conn, buf, sizeof(buf) );
  FD_TEST( conn->state == FD_QUIC_CONN_STATE_ACTIVE );
  FD_TEST( conn->ack_gen->is_elicited == 1 );
}

/* RFC 9000 Section 19.7. NEW_TOKEN Frames

   > A server MUST treat receipt of a NEW_TOKEN frame as a connection
   > error of type PROTOCOL_VIOLATION. */

FD_UNIT_TEST( quic_new_token_frame ) {
  uchar const buf[] = { 0x07, 0x01, 0x42 };

  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  fd_quic_sandbox_send_lone_frame( sandbox, conn, buf, sizeof(buf) );
  FD_TEST( conn->state  == FD_QUIC_CONN_STATE_ABORT );
  FD_TEST( conn->reason == FD_QUIC_CONN_REASON_PROTOCOL_VIOLATION );

  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_CLIENT );
  conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  fd_quic_sandbox_send_lone_frame( sandbox, conn, buf, sizeof(buf) );
  FD_TEST( conn->state == FD_QUIC_CONN_STATE_ACTIVE );
}

static __attribute__((noinline)) void
test_quic_sticky_peer_ip4_( int role ) {
  fd_quic_sandbox_init( sandbox, role );
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  FD_TEST( conn->server==(role==FD_QUIC_ROLE_SERVER) );
  FD_TEST( conn->peer[0].ip_addr==FD_QUIC_SANDBOX_PEER_IP4 );

  uchar pkt_buf[ FD_QUIC_SHORTEST_PKT ];
  memset( pkt_buf, 0, sizeof(pkt_buf) );
  pkt_buf[0] = 0x40; /* short header */
  FD_STORE( ulong, pkt_buf+1, conn->our_conn_id );

  fd_quic_pkt_t pkt = {
    .ip4 = {{
      .saddr = FD_IP4_ADDR( 30, 0, 0, 99 ),
      .daddr = FD_QUIC_SANDBOX_SELF_IP4,
    }},
    .udp = {{
      .net_sport = FD_QUIC_SANDBOX_PEER_PORT,
      .net_dport = FD_QUIC_SANDBOX_SELF_PORT,
    }},
  };

  ulong before_wrong_src_ip = sandbox->quic->metrics.pkt_wrong_src_cnt;
  ulong before_no_conn     = sandbox->quic->metrics.pkt_no_conn_cnt[ fd_quic_enc_level_appdata_id ];
  ulong before_ack         = sandbox->quic->metrics.ack_tx[ FD_QUIC_ACK_TX_NEW ];
  ulong rc                 = fd_quic_process_quic_packet_v1( sandbox->quic, &pkt, pkt_buf, sizeof(pkt_buf) );

  FD_TEST( rc==FD_QUIC_PARSE_FAIL );
  FD_TEST( sandbox->quic->metrics.pkt_wrong_src_cnt==before_wrong_src_ip+1UL );
  FD_TEST( sandbox->quic->metrics.pkt_no_conn_cnt[ fd_quic_enc_level_appdata_id ]==before_no_conn );
  FD_TEST( sandbox->quic->metrics.ack_tx[ FD_QUIC_ACK_TX_NEW ]==before_ack );
}

FD_UNIT_TEST( quic_sticky_peer_ip4_server ) {
  test_quic_sticky_peer_ip4_( FD_QUIC_ROLE_SERVER );
}

FD_UNIT_TEST( quic_sticky_peer_ip4_client ) {
  test_quic_sticky_peer_ip4_( FD_QUIC_ROLE_CLIENT );
}

/* Inject a protected packet at the given encryption level. */

static ulong
test_quic_send_protected_pkt_ex( fd_quic_conn_t * conn,
                              uint             enc_level,
                              uchar const *    payload,
                              ulong            payload_sz,
                              uchar            header_xor,
                              int              corrupt_tag ) {
  ulong pn_space = enc_level==fd_quic_enc_level_initial_id   ? 0UL :
                   enc_level==fd_quic_enc_level_handshake_id ? 1UL : 2UL;
  ulong pkt_num  = conn->exp_pkt_number[ pn_space ];

  uchar hdr[ 64 ];
  ulong hdr_sz = 0UL;
  if( enc_level==fd_quic_enc_level_appdata_id ) {
    hdr[ hdr_sz++ ] = (uchar)( 0x43 | ( conn->key_phase<<2 ) ); /* short header, 4 byte pkt num */
    FD_STORE( ulong, hdr+hdr_sz, conn->our_conn_id ); hdr_sz += 8UL;
  } else {
    uint long_type = enc_level==fd_quic_enc_level_initial_id ? FD_QUIC_PKT_TYPE_INITIAL : FD_QUIC_PKT_TYPE_HANDSHAKE;
    hdr[ hdr_sz++ ] = (uchar)( 0xc3 | ( long_type<<4 ) ); /* long header, 4 byte pkt num */
    hdr[ hdr_sz++ ] = 0x00; hdr[ hdr_sz++ ] = 0x00; hdr[ hdr_sz++ ] = 0x00; hdr[ hdr_sz++ ] = 0x01;
    hdr[ hdr_sz++ ] = 8;
    FD_STORE( ulong, hdr+hdr_sz, conn->our_conn_id ); hdr_sz += 8UL;
    hdr[ hdr_sz++ ] = (uchar)conn->peer_cids[0].sz;
    fd_memcpy( hdr+hdr_sz, conn->peer_cids[0].conn_id, conn->peer_cids[0].sz ); hdr_sz += conn->peer_cids[0].sz;
    if( enc_level==fd_quic_enc_level_initial_id ) hdr[ hdr_sz++ ] = 0x00; /* token length */
    ulong len = 4UL + payload_sz + FD_QUIC_CRYPTO_TAG_SZ;
    hdr[ hdr_sz++ ] = (uchar)( 0x40 | ( len>>8 ) );
    hdr[ hdr_sz++ ] = (uchar)len;
  }
  hdr[ hdr_sz++ ] = (uchar)( pkt_num>>24 );
  hdr[ hdr_sz++ ] = (uchar)( pkt_num>>16 );
  hdr[ hdr_sz++ ] = (uchar)( pkt_num>> 8 );
  hdr[ hdr_sz++ ] = (uchar)( pkt_num     );

  hdr[0] ^= header_xor;

  uchar pkt_buf[ 256 ];
  ulong pkt_sz = sizeof(pkt_buf);
  fd_quic_crypto_keys_t const * keys = &conn->keys[ enc_level ][ 0 ];
  FD_TEST( fd_quic_crypto_encrypt( pkt_buf, &pkt_sz, hdr, hdr_sz, payload, payload_sz, keys, keys, pkt_num )==FD_QUIC_SUCCESS );

  if( corrupt_tag ) pkt_buf[pkt_sz-1UL] ^= 1;

  fd_quic_pkt_t pkt = {
    .ip4 = {{
      .saddr = FD_QUIC_SANDBOX_PEER_IP4,
      .daddr = FD_QUIC_SANDBOX_SELF_IP4,
    }},
    .udp = {{
      .net_sport = FD_QUIC_SANDBOX_PEER_PORT,
      .net_dport = FD_QUIC_SANDBOX_SELF_PORT,
    }},
    .rcv_time    = sandbox->wallclock,
    /* Model a coalesced Initial in a minimum-sized UDP datagram. */
    .datagram_sz = enc_level==fd_quic_enc_level_initial_id ? FD_QUIC_INITIAL_PAYLOAD_SZ_MIN : (uint)pkt_sz,
  };
  return fd_quic_process_quic_packet_v1( sandbox->quic, &pkt, pkt_buf, pkt_sz );
}

static ulong
test_quic_send_protected_pkt( fd_quic_conn_t * conn,
                              uint             enc_level,
                              uchar const *    payload,
                              ulong            payload_sz ) {
  return test_quic_send_protected_pkt_ex( conn, enc_level, payload, payload_sz, 0, 0 );
}

static fd_quic_conn_t *
test_quic_frameless_conn( uint enc_level ) {
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  conn->keys_avail |= 1U<<enc_level;
  if( enc_level==fd_quic_enc_level_handshake_id ) {
    fd_quic_state_t *          state = fd_quic_get_state( sandbox->quic );
    fd_quic_transport_params_t tp[1] = {0};
    conn->tls_hs = fd_quic_tls_hs_new(
        fd_quic_tls_hs_pool_ele_acquire( state->hs_pool ),
        state->tls, (void *)conn, 1 /*is_server*/, tp, state->now );
    FD_TEST( conn->tls_hs );
    fd_quic_tls_hs_cache_ele_push_tail( &state->hs_cache, conn->tls_hs, state->hs_pool );
  }
  return conn;
}

static ulong
test_quic_ack_tx_cnt( void ) {
  ulong cnt = 0UL;
  for( ulong j=0UL; j<FD_QUIC_ACK_TX_CNT; j++ ) cnt += sandbox->quic->metrics.ack_tx[ j ];
  return cnt;
}

static __attribute__((noinline)) void
test_quic_frameless_pkt_( uint enc_level ) {
  static uchar const ping[1] = { 0x01 };

  /* A packet with a frame is accepted */
  fd_quic_conn_t * conn = test_quic_frameless_conn( enc_level );
  ulong before_ack = test_quic_ack_tx_cnt();
  FD_TEST( test_quic_send_protected_pkt( conn, enc_level, ping, sizeof(ping) )!=FD_QUIC_PARSE_FAIL );
  FD_TEST( conn->state==FD_QUIC_CONN_STATE_ACTIVE );
  FD_TEST( test_quic_ack_tx_cnt()==before_ack+1UL );

  /* No frames: PROTOCOL_VIOLATION (RFC 9000 §12.4). */
  conn = test_quic_frameless_conn( enc_level );
  before_ack = test_quic_ack_tx_cnt();
  sandbox->wallclock += (long)1e6;
  fd_quic_get_state( sandbox->quic )->now = sandbox->wallclock;
  long last_activity = conn->last_activity;
  FD_TEST( test_quic_send_protected_pkt( conn, enc_level, NULL, 0UL )==FD_QUIC_PARSE_FAIL );
  FD_TEST( conn->state ==FD_QUIC_CONN_STATE_ABORT );
  FD_TEST( conn->reason==FD_QUIC_CONN_REASON_PROTOCOL_VIOLATION );
  FD_TEST( conn->last_activity==last_activity );
  FD_TEST( test_quic_ack_tx_cnt()==before_ack );
}

FD_UNIT_TEST( quic_frameless_pkt_initial ) {
  test_quic_frameless_pkt_( fd_quic_enc_level_initial_id );
}

FD_UNIT_TEST( quic_frameless_pkt_handshake ) {
  test_quic_frameless_pkt_( fd_quic_enc_level_handshake_id );
}

FD_UNIT_TEST( quic_frameless_pkt_one_rtt ) {
  test_quic_frameless_pkt_( fd_quic_enc_level_appdata_id );
}

FD_UNIT_TEST( quic_authenticated_header_bits ) {
  static uchar const ping[1] = { 0x01 };
  uint const levels[] = { fd_quic_enc_level_initial_id, fd_quic_enc_level_handshake_id, fd_quic_enc_level_appdata_id };
  for( ulong i=0UL; i<3UL; i++ ) {
    uint level = levels[i];
    uchar bit = level==fd_quic_enc_level_appdata_id ? 0x08 : 0x04;
    for( uint bits=1U; bits<=3U; bits++ ) {
      for( int corrupt=0; corrupt<=1; corrupt++ ) {
        fd_quic_conn_t * conn = test_quic_frameless_conn( level );
        ulong ack_before = test_quic_ack_tx_cnt();
        long activity_before = conn->last_activity;
        ulong decrypt_before = sandbox->quic->metrics.pkt_decrypt_fail_cnt[level];
        FD_TEST( test_quic_send_protected_pkt_ex( conn, level, ping, sizeof(ping), (uchar)(bits*bit), corrupt )==FD_QUIC_PARSE_FAIL );
        FD_TEST( conn->state==(corrupt ? FD_QUIC_CONN_STATE_ACTIVE : FD_QUIC_CONN_STATE_ABORT) );
        if( !corrupt ) FD_TEST( conn->reason==FD_QUIC_CONN_REASON_PROTOCOL_VIOLATION );
        FD_TEST( conn->last_activity==activity_before );
        FD_TEST( test_quic_ack_tx_cnt()==ack_before );
        FD_TEST( conn->exp_pkt_number[i]==0UL );
        FD_TEST( sandbox->quic->metrics.pkt_decrypt_fail_cnt[level]==decrypt_before+(ulong)corrupt );
      }
    }
    fd_quic_conn_t * conn = test_quic_frameless_conn( level );
    ulong ack_before = test_quic_ack_tx_cnt();
    FD_TEST( test_quic_send_protected_pkt_ex( conn, level, ping, sizeof(ping), 0x40, 0 )==FD_QUIC_PARSE_FAIL );
    FD_TEST( conn->state==FD_QUIC_CONN_STATE_ACTIVE );
    FD_TEST( conn->exp_pkt_number[i]==0UL );
    FD_TEST( test_quic_ack_tx_cnt()==ack_before );
    fd_quic_fini( sandbox->quic );
  }
}

/* RFC 9001 Section 5.7. Receiving Out-of-Order Protected Packets

   > [...] a server MUST NOT process incoming 1-RTT protected packets
   > before the TLS handshake is complete. */

FD_UNIT_TEST( quic_one_rtt_before_handshake_complete ) {
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );

  /* Server has 1-RTT keys, but has not yet received client Finished */
  conn->state              = FD_QUIC_CONN_STATE_HANDSHAKE;
  conn->established        = 0;
  conn->handshake_complete = 0;

  uchar pkt_buf[ FD_QUIC_SHORTEST_PKT ];
  memset( pkt_buf, 0, sizeof(pkt_buf) );
  pkt_buf[0] = 0x40; /* short header */
  FD_STORE( ulong, pkt_buf+1, conn->our_conn_id );

  fd_quic_pkt_t pkt = {
    .ip4 = {{
      .saddr = FD_QUIC_SANDBOX_PEER_IP4,
      .daddr = FD_QUIC_SANDBOX_SELF_IP4,
    }},
    .udp = {{
      .net_sport = FD_QUIC_SANDBOX_PEER_PORT,
      .net_dport = FD_QUIC_SANDBOX_SELF_PORT,
    }},
  };

  fd_quic_metrics_t * metrics = &sandbox->quic->metrics;
  ulong before_no_key      = metrics->pkt_no_key_cnt      [ fd_quic_enc_level_appdata_id ];
  ulong before_decrypt     = metrics->pkt_decrypt_fail_cnt[ fd_quic_enc_level_appdata_id ];
  ulong before_ack         = metrics->ack_tx[ FD_QUIC_ACK_TX_NEW ];
  ulong rc                 = fd_quic_process_quic_packet_v1( sandbox->quic, &pkt, pkt_buf, sizeof(pkt_buf) );

  FD_TEST( rc==FD_QUIC_PARSE_FAIL );
  FD_TEST( metrics->pkt_no_key_cnt      [ fd_quic_enc_level_appdata_id ]==before_no_key+1UL );
  FD_TEST( metrics->pkt_decrypt_fail_cnt[ fd_quic_enc_level_appdata_id ]==before_decrypt   );
  FD_TEST( metrics->ack_tx[ FD_QUIC_ACK_TX_NEW ]==before_ack );
  FD_TEST( conn->state==FD_QUIC_CONN_STATE_HANDSHAKE );

  /* Once the handshake is complete, the packet reaches decryption */

  conn->handshake_complete = 1;
  rc = fd_quic_process_quic_packet_v1( sandbox->quic, &pkt, pkt_buf, sizeof(pkt_buf) );
  FD_TEST( rc==FD_QUIC_PARSE_FAIL );
  FD_TEST( metrics->pkt_no_key_cnt      [ fd_quic_enc_level_appdata_id ]==before_no_key+1UL  );
  FD_TEST( metrics->pkt_decrypt_fail_cnt[ fd_quic_enc_level_appdata_id ]==before_decrypt+1UL );
}

/* Test an ALPN failure when acting as a server */

FD_UNIT_TEST( quic_client_hello_session_id ) {
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_t * quic = sandbox->quic;
  fd_quic_state_t * state = fd_quic_get_state( quic );
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  conn->state = FD_QUIC_CONN_STATE_HANDSHAKE;
  conn->handshake_complete = 0;
  fd_quic_transport_params_t tp[1] = {0};
  conn->tls_hs = fd_quic_tls_hs_new( fd_quic_tls_hs_pool_ele_acquire( state->hs_pool ),
      state->tls, conn, 1, tp, state->now );
  fd_quic_tls_hs_cache_ele_push_tail( &state->hs_cache, conn->tls_hs, state->hs_pool );
  uchar sid[1] = {1};
  fd_tls_client_hello_t ch = {
    .signature_algorithms={ .ed25519=1 },
    .session_id={ .buf=sid, .bufsz=1UL },
    .quic_tp={ .buf=sid, .bufsz=0UL }
  };
  uchar wire[1024];
  long sz = fd_tls_encode_client_hello( &ch, wire+4, sizeof(wire)-4UL );
  FD_TEST( sz>0L );
  fd_tls_msg_hdr_t hdr = { .type=FD_TLS_MSG_CLIENT_HELLO, .sz=fd_uint_to_tls_u24( (uint)sz ) };
  FD_TEST( fd_tls_encode_msg_hdr( &hdr, wire, 4UL )==4L );
  uchar frame[1100];
  fd_quic_crypto_frame_t crypto = { .length=(ulong)sz+4UL };
  ulong off = fd_quic_encode_crypto_frame( frame, sizeof(frame), &crypto );
  FD_TEST( off!=FD_QUIC_ENCODE_FAIL );
  memcpy( frame+off, wire, (ulong)sz+4UL );
  fd_quic_pkt_t pkt = { .enc_level=fd_quic_enc_level_initial_id };
  fd_quic_sandbox_send_frame( sandbox, conn, &pkt, frame, off+(ulong)sz+4UL );
  FD_TEST( conn->state==FD_QUIC_CONN_STATE_ABORT );
  FD_TEST( conn->reason==FD_QUIC_CONN_REASON_PROTOCOL_VIOLATION );
  FD_TEST( conn->tls_hs->hs.base.reason==FD_TLS_REASON_CH_SESSION_ID );
  fd_quic_fini( quic );
}

static void
test_post_hs_crypto( fd_quic_conn_t * conn, uchar off, uchar const * data, uchar len ) {
  uchar frame[64] = { 6, off, len };
  FD_TEST( off<64U && len<sizeof(frame)-3UL );
  memcpy( frame+3, data, len );
  fd_quic_sandbox_send_lone_frame( sandbox, conn, frame, 3UL+len );
}

FD_UNIT_TEST( quic_tls_post_handshake_messages ) {
  for( int server=0; server<2; server++ ) for( int live_hs=0; live_hs<2; live_hs++ ) {
    fd_quic_sandbox_init( sandbox, server ? FD_QUIC_ROLE_SERVER : FD_QUIC_ROLE_CLIENT );
    fd_quic_t * quic = sandbox->quic;
    fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
    if( live_hs ) {
      fd_quic_state_t * state = fd_quic_get_state( quic );
      fd_quic_transport_params_t tp[1] = {0};
      conn->tls_hs = fd_quic_tls_hs_new( fd_quic_tls_hs_pool_ele_acquire( state->hs_pool ),
          state->tls, conn, server, tp, state->now );
      conn->tls_hs->hs.base.state = FD_TLS_HS_CONNECTED;
      fd_quic_tls_hs_cache_ele_push_tail( &state->hs_cache, conn->tls_hs, state->hs_pool );
    }
    uchar const ticket[] = {4,0,0,3,24,0,0}; /* type 24 inside the ticket body */
    if( !server ) {
      /* A gap is not consumed or acknowledged. */
      test_post_hs_crypto( conn, 1, ticket+1, 1 );
      FD_TEST( conn->post_hs_rx_off==0UL );
      /* Split every header byte, then overlap a retransmitted prefix. */
      for( uchar i=0; i<4; i++ ) test_post_hs_crypto( conn, i, ticket+i, 1 );
      test_post_hs_crypto( conn, 0, ticket, sizeof(ticket) );
      FD_TEST( conn->state==FD_QUIC_CONN_STATE_ACTIVE );
      FD_TEST( conn->post_hs_rx_off==sizeof(ticket) );
      test_post_hs_crypto( conn, 0, ticket, sizeof(ticket) );
      FD_TEST( conn->post_hs_rx_off==sizeof(ticket) );
      uchar const next[] = {4,0,0,0,24,0,0,1,0}; /* empty ticket then KeyUpdate */
      test_post_hs_crypto( conn, sizeof(ticket), next, sizeof(next) );
    } else {
      uchar const key_update[] = {24,0,0,1,0};
      test_post_hs_crypto( conn, 0, key_update, sizeof(key_update) );
    }
    FD_TEST( conn->state==FD_QUIC_CONN_STATE_ABORT );
    FD_TEST( conn->reason==FD_QUIC_CONN_REASON_CRYPTO_BASE+FD_TLS_ALERT_UNEXPECTED_MESSAGE );
    fd_quic_fini( quic );
  }
}

FD_UNIT_TEST( quic_server_alpn_fail ) {
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );

  /* The first CRYPTO frame extracted from an Initial Packet crafted by
     golang.org/x/net/quic v0.30.0 */

  static uchar const crypto_frame[] = {
    0x06, 0x00, 0x40, 0xe0, 0x01, 0x00, 0x00, 0xdc, 0x03, 0x03, 0x4b, 0xf2, 0x76, 0x2e, 0xb7, 0x28,
    0x13, 0x93, 0x43, 0xc0, 0x2a, 0x63, 0x65, 0xa1, 0xe1, 0x19, 0xcf, 0xd6, 0x6d, 0x40, 0xd3, 0x1c,
    0x1f, 0x5a, 0xcf, 0x68, 0x15, 0x29, 0xd1, 0x25, 0xe6, 0xc9, 0x00, 0x00, 0x06, 0x13, 0x01, 0x13,
    0x02, 0x13, 0x03, 0x01, 0x00, 0x00, 0xad, 0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19, 0x00, 0x0b,
    0x00, 0x02, 0x01, 0x00, 0x00, 0x0d, 0x00, 0x1a, 0x00, 0x18, 0x08, 0x04, 0x04, 0x03, 0x08, 0x07,
    0x08, 0x05, 0x08, 0x06, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x05, 0x03, 0x06, 0x03, 0x02, 0x01,
    0x02, 0x03, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00, 0x00,
    0x2b, 0x00, 0x03, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20,
    0x41, 0xd0, 0x5a, 0xdd, 0x74, 0x7b, 0x0e, 0x05, 0xeb, 0x25, 0xe3, 0x6a, 0x52, 0x30, 0x69, 0x70,
    0x08, 0x93, 0x61, 0x90, 0x81, 0x2c, 0x29, 0x72, 0x6c, 0x8e, 0x52, 0x1e, 0xaa, 0x74, 0x66, 0x7b,
    0x00, 0x39, 0x00, 0x30, 0x03, 0x02, 0x45, 0xc0, 0x04, 0x04, 0x80, 0x10, 0x00, 0x00, 0x05, 0x04,
    0x80, 0x10, 0x00, 0x00, 0x06, 0x04, 0x80, 0x10, 0x00, 0x00, 0x07, 0x04, 0x80, 0x10, 0x00, 0x00,
    0x08, 0x02, 0x40, 0x64, 0x09, 0x02, 0x40, 0x64, 0x0c, 0x00, 0x0f, 0x08, 0x3d, 0xf3, 0x9a, 0xc8,
    0xd7, 0xbd, 0xbd, 0xd4
  };

  /* Bootstrap a connection object, as fd_quic_process_packet would
     construct it upon seeing the Initial Packet header. */

  fd_quic_t *       quic  = sandbox->quic;
  fd_quic_state_t * state = fd_quic_get_state( quic );

  ulong             our_conn_id_u64  = fd_rng_ulong( rng );
  ulong             peer_conn_id_u64 = fd_rng_ulong( rng );
  fd_quic_conn_id_t peer_conn_id     = fd_quic_conn_id_new( &peer_conn_id_u64, 8UL );

  fd_quic_conn_t * conn = fd_quic_conn_create(
      /* quic         */ quic,
      /* our_conn_id  */ our_conn_id_u64,
      /* peer_conn_id */ &peer_conn_id,
      /* dst_ip_addr  */ FD_QUIC_SANDBOX_PEER_IP4,
      /* dst_udp_addr */ FD_QUIC_SANDBOX_PEER_PORT,
      /* src_ip_addr  */ FD_QUIC_SANDBOX_SELF_IP4,
      /* src_udp_addr */ FD_QUIC_SANDBOX_SELF_PORT,
      /* server       */ quic->config.role == FD_QUIC_ROLE_SERVER );
  FD_TEST( conn );

  fd_quic_transport_params_t tp[1] = {0};
  fd_quic_tls_hs_t * tls_hs = fd_quic_tls_hs_new(
      fd_quic_tls_hs_pool_ele_acquire( state->hs_pool ),
      state->tls,
      (void*)conn,
      1 /*is_server*/,
      tp,
      state->now );
  conn->tls_hs = tls_hs;

  /* Send the TLS handshake message */

  fd_quic_pkt_t pkt = { .enc_level = fd_quic_enc_level_initial_id };
  fd_quic_sandbox_send_frame( sandbox, conn, &pkt, crypto_frame, sizeof(crypto_frame) );

  /* Verify that fd_quic derived the correct error code */

  FD_TEST( conn->state == FD_QUIC_CONN_STATE_ABORT );
  FD_TEST( conn->reason == FD_QUIC_CONN_REASON_CRYPTO_BASE + FD_TLS_ALERT_NO_APPLICATION_PROTOCOL );

  /* Verify that the response looks correct */

  fd_quic_service( quic, sandbox->wallclock );
  fd_frag_meta_t const * frag = fd_quic_sandbox_next_packet( sandbox );
  FD_TEST( frag );

  uchar *       resp_ptr = fd_chunk_to_laddr( sandbox, frag->chunk );
  uchar const * resp_end = resp_ptr + frag->sz;
  resp_ptr += sizeof(fd_ip4_hdr_t) + sizeof(fd_udp_hdr_t);
  FD_TEST( resp_ptr<resp_end );

  fd_quic_initial_t initial[1];
  ulong hdr_sz = fd_quic_decode_initial( initial, resp_ptr, (ulong)( resp_end-resp_ptr ) );
  FD_TEST( hdr_sz!=FD_QUIC_PARSE_FAIL );
  ulong initial_sz = initial->pkt_num_pnoff + initial->len;
  FD_TEST( resp_ptr+initial_sz <= resp_end );

  FD_TEST( fd_quic_crypto_decrypt_hdr( resp_ptr, initial_sz, initial->pkt_num_pnoff, &conn->keys[0][1] )==FD_QUIC_SUCCESS );
  uint  pkt_number_sz = fd_quic_h0_pkt_num_len( resp_ptr[0] ) + 1u;
  ulong pkt_number    = fd_quic_pktnum_decode( resp_ptr+initial->pkt_num_pnoff, pkt_number_sz );
  FD_TEST( fd_quic_crypto_decrypt( resp_ptr, initial_sz, initial->pkt_num_pnoff, pkt_number, &conn->keys[0][1] )==FD_QUIC_SUCCESS );
  resp_ptr += hdr_sz;

  while( resp_ptr<resp_end && resp_ptr[0]==0x00 ) resp_ptr++;
  FD_TEST( resp_ptr<resp_end );
  FD_TEST( resp_ptr[0]==0x1c ); /* conn_close_0 */
  fd_quic_conn_close_0_frame_t close[1];
  FD_TEST( fd_quic_decode_conn_close_0_frame( close, resp_ptr, (ulong)( resp_end-resp_ptr ) )!=FD_QUIC_PARSE_FAIL );
  FD_TEST( close->error_code == FD_QUIC_CONN_REASON_CRYPTO_BASE + FD_TLS_ALERT_NO_APPLICATION_PROTOCOL );
  FD_TEST( close->frame_type == 0x00 );
  FD_TEST( close->reason_phrase_length == 0x00 );

}

/* RFC 9000 Section 10.2.3: application closes in Initial or Handshake
   packets use the transport APPLICATION_ERROR code. */

FD_UNIT_TEST( quic_application_close_enc_level ) {
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  conn->handshake_complete = 0;
  conn->keys_avail = 1U<<fd_quic_enc_level_initial_id;
  fd_quic_crypto_keys_t keys;
  fd_quic_gen_keys( &keys, conn->secrets.secret[fd_quic_enc_level_initial_id][1] );
  conn->keys[fd_quic_enc_level_initial_id][1] = keys;
  fd_quic_conn_close( conn, 42U );
  fd_quic_service( sandbox->quic, sandbox->wallclock );
  fd_frag_meta_t const * frag = fd_quic_sandbox_next_packet( sandbox );
  FD_TEST( frag );
  uchar * packet = fd_chunk_to_laddr( sandbox, frag->chunk );
  packet += sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t);
  ulong packet_sz = frag->sz-sizeof(fd_ip4_hdr_t)-sizeof(fd_udp_hdr_t);
  fd_quic_initial_t hdr;
  FD_TEST( fd_quic_decode_initial( &hdr, packet, packet_sz )!=FD_QUIC_PARSE_FAIL );
  packet_sz = hdr.pkt_num_pnoff+hdr.len;
  FD_TEST( fd_quic_crypto_decrypt_hdr( packet, packet_sz, hdr.pkt_num_pnoff, &keys )==FD_QUIC_SUCCESS );
  uint pn_sz = fd_quic_h0_pkt_num_len( packet[0] )+1U;
  ulong pn = fd_quic_pktnum_decode( packet+hdr.pkt_num_pnoff, pn_sz );
  FD_TEST( fd_quic_crypto_decrypt( packet, packet_sz, hdr.pkt_num_pnoff, pn, &keys )==FD_QUIC_SUCCESS );
  uchar * frame = packet+hdr.pkt_num_pnoff+pn_sz;
  FD_TEST( frame[0]==0x1c );
  fd_quic_conn_close_0_frame_t close;
  FD_TEST( fd_quic_decode_conn_close_0_frame( &close, frame, packet_sz-hdr.pkt_num_pnoff-pn_sz-FD_QUIC_CRYPTO_TAG_SZ )!=FD_QUIC_PARSE_FAIL );
  FD_TEST( close.error_code==FD_QUIC_CONN_REASON_APPLICATION_ERROR );
  fd_quic_fini( sandbox->quic );
}

/* A single TLS message can span many CRYPTO frames.  Loop the emitted
   bytes back into the receive path, acknowledging each packet so the
   sandbox's small metadata pool is sufficient even for large flights. */

static void
test_crypto_fragmentation( int drop_second ) {
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_t *       quic  = sandbox->quic;
  fd_quic_state_t * state = fd_quic_get_state( quic );
  fd_quic_conn_t *  conn  = fd_quic_sandbox_new_conn_established( sandbox, rng );
  conn->state = FD_QUIC_CONN_STATE_HANDSHAKE;
  conn->handshake_complete = 0;
  fd_quic_transport_params_t tp[1] = {0};
  conn->tls_hs = fd_quic_tls_hs_new( fd_quic_tls_hs_pool_ele_acquire( state->hs_pool ),
                                      state->tls, conn, 1, tp, state->now );
  FD_TEST( conn->tls_hs );
  fd_quic_tls_hs_cache_ele_push_tail( &state->hs_cache, conn->tls_hs, state->hs_pool );

  /* Advertise a longer body so TLS waits for more bytes throughout. */
  uchar msg[ FD_QUIC_TLS_HS_DATA_SZ ];
  for( ulong i=0UL; i<sizeof(msg); i++ ) msg[i] = (uchar)i;
  msg[0] = FD_TLS_MSG_CLIENT_HELLO;
  msg[1] = 0;
  msg[2] = msg[3] = 0xff;

  uint const level = fd_quic_enc_level_initial_id;
  uint const space = 0U; /* Initial packet number space */
  FD_TEST( state->tls->tls.sendmsg_fn( conn->tls_hs, msg, sizeof(msg), level, 0 ) );
  uchar frame[1100];
  fd_quic_pkt_meta_t meta = { .enc_level=level };
  fd_quic_pkt_t      pkt  = { .enc_level=level, .rcv_time=sandbox->wallclock };
  FD_TEST( fd_quic_gen_frames( conn, frame, frame+9, &meta, state->now )==frame );
  FD_TEST( !conn->hs_sent_bytes[level] );

  ulong const retx_before = quic->metrics.pkt_retransmissions_cnt[level];
  ulong off = 0UL;
  while( off<sizeof(msg) ) {
    ulong num = conn->pkt_number[space]++;
    FD_QUIC_PKT_META_SET_PKT_NUM( &meta, num );
    uchar * end = fd_quic_gen_frames( conn, frame, frame+sizeof(frame), &meta, state->now );
    ulong   len = fd_ulong_min( sizeof(frame)-9UL, sizeof(msg)-off );
    FD_TEST( end==frame+9UL+len );
    FD_TEST( frame[0]==0x06 );
    FD_TEST( !memcmp( frame+9, msg+off, len ) );
    if( drop_second && off==sizeof(frame)-9UL ) {
      /* Drop the second CRYPTO frame after the first was ACKed.  Force
         loss for this packet, then regenerate it under a new number. */
      uchar lost[ sizeof(frame) ];
      fd_memcpy( lost, frame, 9UL+len );
      FD_TEST( conn->hs_ackd_bytes[level]==off );
      FD_TEST( conn->hs_sent_bytes[level]==off+len );
      fd_quic_pkt_meta_retry( quic, conn, num+1UL, level );
      FD_TEST( conn->hs_sent_bytes[level]==off );
      FD_TEST( !conn->used_pkt_meta );

      num = conn->pkt_number[space]++;
      FD_QUIC_PKT_META_SET_PKT_NUM( &meta, num );
      end = fd_quic_gen_frames( conn, frame, frame+sizeof(frame), &meta, state->now );
      FD_TEST( end==frame+9UL+len );
      FD_TEST( !memcmp( frame, lost, 9UL+len ) );
    }
    off += len;
    FD_TEST( conn->hs_sent_bytes[level]==off );

    fd_quic_sandbox_send_frame( sandbox, conn, &pkt, frame, (ulong)(end-frame) );
    FD_TEST( conn->state==FD_QUIC_CONN_STATE_HANDSHAKE );
    FD_TEST( conn->tls_hs->rx_sz==off );

    fd_quic_ack_frame_t ack = { .type=0x02, .largest_ack=num };
    ulong sz = fd_quic_encode_ack_frame( frame, sizeof(frame), &ack );
    FD_TEST( sz!=FD_QUIC_ENCODE_FAIL );
    fd_quic_sandbox_send_frame( sandbox, conn, &pkt, frame, sz );
    FD_TEST( conn->hs_ackd_bytes[level]==off );
  }
  FD_TEST( quic->metrics.pkt_retransmissions_cnt[level]==retx_before+(ulong)drop_second );
  FD_TEST( !conn->used_pkt_meta );
  FD_TEST( off==FD_QUIC_TLS_RX_DATA_SZ );
  FD_TEST( !memcmp( conn->tls_hs->rx_hs_buf, msg, off ) );
  FD_TEST( !fd_quic_tls_get_hs_data( conn->tls_hs, level ) );

  fd_quic_crypto_frame_t more = { .type=0x06, .offset=off, .length=1UL };
  ulong hdr_sz = fd_quic_encode_crypto_frame( frame, sizeof(frame), &more );
  FD_TEST( hdr_sz<sizeof(frame) );
  frame[hdr_sz] = 0;
  fd_quic_sandbox_send_frame( sandbox, conn, &pkt, frame, hdr_sz+1UL );
  FD_TEST( conn->state==FD_QUIC_CONN_STATE_ABORT );
  FD_TEST( conn->reason==FD_QUIC_CONN_REASON_CRYPTO_BUFFER_EXCEEDED );
  fd_quic_fini( quic );
}

FD_UNIT_TEST( quic_crypto_fragmentation ) {
  test_crypto_fragmentation( 0 );
  test_crypto_fragmentation( 1 );
}

/* RFC 9000 Sections 7.2 and 14.1.  Send the entire client flight
   before processing a server response.  All its datagrams must be
   padded and reach the same handshake without Retry. */
FD_UNIT_TEST( quic_initial_fragments ) {
  FD_TEST( fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_CLIENT ) );
  fd_quic_t *       quic  = sandbox->quic;
  fd_quic_state_t * state = fd_quic_get_state( quic );
  fd_quic_conn_t *  conn  = fd_quic_sandbox_new_conn_established( sandbox, rng );
  FD_TEST( conn );
  uint const level = fd_quic_enc_level_initial_id;
  conn->state              = FD_QUIC_CONN_STATE_HANDSHAKE;
  conn->handshake_complete = 0;
  conn->keys_avail         = 1U<<level;
  fd_quic_gen_initial_secrets( &conn->secrets, conn->peer_cids[0].conn_id, conn->peer_cids[0].sz, 0 );
  fd_quic_gen_keys( &conn->keys[level][1], conn->secrets.secret[level][1] );

  /* Start with an empty send queue instead of an automatic ClientHello.
     The synthetic message declares a longer body so TLS waits for data. */
  fd_quic_transport_params_t tp[1] = {0};
  conn->tls_hs = fd_quic_tls_hs_new( fd_quic_tls_hs_pool_ele_acquire( state->hs_pool ),
                                      state->tls, conn, 1, tp, state->now );
  FD_TEST( conn->tls_hs );
  fd_quic_tls_hs_cache_ele_push_tail( &state->hs_cache, conn->tls_hs, state->hs_pool );
  uchar msg[ FD_QUIC_TLS_HS_DATA_SZ ] = { FD_TLS_MSG_CLIENT_HELLO, 0, 0xff, 0xff };
  for( ulong i=4UL; i<sizeof(msg); i++ ) msg[i] = (uchar)i;
  FD_TEST( state->tls->tls.sendmsg_fn( conn->tls_hs, msg, sizeof(msg), level, 0 ) );

  /* Allow enough metadata for the whole flight without ACKs. */
  state->max_inflight_frame_cnt_conn = quic->limits.inflight_frame_cnt;
  fd_quic_conn_service( quic, conn, sandbox->wallclock );
  FD_TEST( conn->hs_sent_bytes[level]==sizeof(msg) );
  uchar packets[ 1UL+sizeof(msg)/1024UL ][ 1500 ];
  ulong sizes[ 1UL+sizeof(msg)/1024UL ];
  ulong cnt = 0UL;
  fd_frag_meta_t const * frag;
  while( (frag=fd_quic_sandbox_next_packet( sandbox )) ) {
    FD_TEST( cnt<sizeof(packets)/sizeof(packets[0]) );
    FD_TEST( frag->sz>=sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t)+FD_QUIC_INITIAL_PAYLOAD_SZ_MIN );
    FD_TEST( frag->sz<=sizeof(packets[0]) );
    sizes[cnt] = frag->sz;
    fd_memcpy( packets[cnt++], fd_quic_sandbox_packet_data( sandbox, frag ), frag->sz );
  }
  FD_TEST( cnt>1UL );
  fd_quic_fini( quic );

  FD_TEST( fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER ) );
  quic->config.retry = 0;
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_quic_process_packet( quic, packets[i], sizes[i], sandbox->wallclock );
    FD_TEST( quic->metrics.conn_alloc_cnt==1UL );
  }
  fd_quic_tls_hs_t * hs = fd_quic_tls_hs_cache_ele_peek_head( &state->hs_cache, state->hs_pool );
  FD_TEST( hs && hs->rx_sz==sizeof(msg) );
  FD_TEST( !memcmp( hs->rx_hs_buf, msg, sizeof(msg) ) );
  fd_quic_initial_key_t key = hs->initial_key;
  FD_TEST( fd_quic_initial_map_ele_query( state->initial_map, &key, NULL, state->hs_pool )==hs );

  /* RFC 9000 section 14.1 applies to subsequent Initials too.  Send
     the same PING on the original route with and without enough padding.
     Keep the backing buffer the same size for both UDP payloads. */
  fd_quic_conn_t * server = hs->context;
  fd_quic_initial_t initial = {
    .h0              = fd_quic_initial_h0(3),
    .version         = 1,
    .dst_conn_id_len = key.dcid.sz,
    .src_conn_id_len = server->peer_cids[0].sz,
    .pkt_num         = cnt,
    .len             = FD_QUIC_INITIAL_PAYLOAD_SZ_MIN
  };
  fd_memcpy( initial.dst_conn_id, key.dcid.conn_id, initial.dst_conn_id_len );
  fd_memcpy( initial.src_conn_id, server->peer_cids[0].conn_id, initial.src_conn_id_len );
  ulong const before = quic->metrics.frame_rx_cnt[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_PING_IDX ];
  for( ulong sz=1199UL; sz<=1200UL; sz++ ) {
    uchar packet[ 1500 ] = {0};
    ulong const off = sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t);
    fd_memcpy( packet, packets[0], off );
    fd_udp_hdr_t * udp = (fd_udp_hdr_t *)(packet+sizeof(fd_ip4_hdr_t));
    udp->net_len = fd_ushort_bswap( (ushort)(sizeof(fd_udp_hdr_t)+sz) );
    uchar * buf = packet+off;
    ulong hdr_sz = fd_quic_encode_initial( buf, sz, &initial );
    FD_TEST( hdr_sz!=FD_QUIC_ENCODE_FAIL );
    initial.len = sz-(hdr_sz-4UL);
    FD_TEST( fd_quic_encode_initial( buf, sz, &initial )==hdr_sz );
    uchar ping[ 1200 ] = { 0x01 };
    ulong pkt_sz = sz;
    fd_quic_crypto_keys_t * keys = &server->keys[level][0];
    FD_TEST( fd_quic_crypto_encrypt( buf, &pkt_sz, buf, hdr_sz, ping, sz-hdr_sz-FD_QUIC_CRYPTO_TAG_SZ,
                                     keys, keys, cnt )==FD_QUIC_SUCCESS );
    FD_TEST( pkt_sz==sz );
    fd_quic_process_packet( quic, packet, sizes[0], sandbox->wallclock );
    FD_TEST( quic->metrics.frame_rx_cnt[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_PING_IDX ]==before+(ulong)(sz==1200UL) );
  }
  fd_quic_conn_free( quic, hs->context );
  FD_TEST( !fd_quic_initial_map_ele_query( state->initial_map, &key, NULL, state->hs_pool ) );
  fd_quic_fini( quic );
}

/* RFC 9000 Section 19.6. CRYPTO Frames

   > The CRYPTO frame offers the cryptographic protocol an in-order stream
   > of bytes.

   This test injects a retransmitted overlapping CRYPTO frame and verifies
   that the contiguous receive watermark does not move backward. */

FD_UNIT_TEST( quic_crypto_rx_watermark_monotonic ) {

  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );

  fd_quic_t *       quic  = sandbox->quic;
  fd_quic_state_t * state = fd_quic_get_state( quic );

  ulong             our_conn_id_u64  = fd_rng_ulong( rng );
  ulong             peer_conn_id_u64 = fd_rng_ulong( rng );
  fd_quic_conn_id_t peer_conn_id     = fd_quic_conn_id_new( &peer_conn_id_u64, 8UL );

  fd_quic_conn_t * conn = fd_quic_conn_create(
      quic,
      our_conn_id_u64,
      &peer_conn_id,
      FD_QUIC_SANDBOX_PEER_IP4,
      FD_QUIC_SANDBOX_PEER_PORT,
      FD_QUIC_SANDBOX_SELF_IP4,
      FD_QUIC_SANDBOX_SELF_PORT,
      1 /* server */ );
  FD_TEST( conn );

  fd_quic_transport_params_t tp[1] = {0};
  fd_quic_tls_hs_t * tls_hs = fd_quic_tls_hs_new(
      fd_quic_tls_hs_pool_ele_acquire( state->hs_pool ),
      state->tls,
      (void *)conn,
      1 /* is_server */,
      tp,
      state->now );
  FD_TEST( tls_hs );
  conn->tls_hs = tls_hs;

  ushort const rx_off_before = 100U;
  ushort const rx_sz_before  = 300U;
  ulong  const overlap_sz    = 150UL;

  tls_hs->rx_enc_level = (uchar)fd_quic_enc_level_initial_id;
  tls_hs->rx_off       = rx_off_before;
  tls_hs->rx_sz        = rx_sz_before;
  memset( tls_hs->rx_hs_buf, 0xaa, rx_sz_before );

  uchar frame_buf[ 16 + overlap_sz ];
  fd_quic_crypto_frame_t crypto = {
    .type   = 0x06,
    .offset = 0UL,
    .length = overlap_sz,
  };
  ulong hdr_sz = fd_quic_encode_crypto_frame( frame_buf, sizeof(frame_buf), &crypto );
  FD_TEST( hdr_sz!=FD_QUIC_ENCODE_FAIL );
  FD_TEST( hdr_sz + overlap_sz <= sizeof(frame_buf) );
  memset( frame_buf + hdr_sz, 0xaa, overlap_sz );

  fd_quic_pkt_t pkt = {
    .pkt_number = 0UL,
    .rcv_time   = sandbox->wallclock,
    .enc_level  = fd_quic_enc_level_initial_id,
  };
  fd_quic_sandbox_send_frame( sandbox, conn, &pkt, frame_buf, hdr_sz + overlap_sz );

  FD_TEST( tls_hs->rx_off == rx_off_before );
  FD_TEST( tls_hs->rx_sz  == rx_sz_before  );
  FD_TEST( tls_hs->rx_hs_buf[ rx_off_before       ] == 0xaa );
  FD_TEST( tls_hs->rx_hs_buf[ overlap_sz - 1UL    ] == 0xaa );
  FD_TEST( tls_hs->rx_hs_buf[ rx_sz_before - 1UL  ] == 0xaa );
  FD_TEST( conn->state  == FD_QUIC_CONN_STATE_HANDSHAKE );
  FD_TEST( conn->reason == 0U );
}

/* Ensure that outgoing ACKs and metrics are done correctly if incoming
   packets skip packet numbers aggressively. */

FD_UNIT_TEST( quic_pktnum_skip ) {

  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_conn_t *    conn    = fd_quic_sandbox_new_conn_established( sandbox, rng );
  fd_quic_ack_gen_t * ack_gen = conn->ack_gen;
  fd_quic_metrics_t * metrics = &conn->quic->metrics;
  FD_TEST( ack_gen->tail==0 && ack_gen->head==0 );

  /* Fill the ACK TX buffer with pending ACK frames */
  ulong pktnum = 60UL;
  for( ulong j=0UL; j<FD_QUIC_ACK_QUEUE_CNT; j++ ) {
    fd_quic_sandbox_send_ping_pkt( sandbox, conn, pktnum );
    pktnum += 2UL;
  }
  FD_TEST( metrics->pkt_decrypt_fail_cnt[ fd_quic_enc_level_appdata_id ]==0 );
  FD_TEST( ack_gen->head - ack_gen->tail == FD_QUIC_ACK_QUEUE_CNT );
  FD_TEST( metrics->ack_tx[ FD_QUIC_ACK_TX_NOOP   ] == 0                     );
  FD_TEST( metrics->ack_tx[ FD_QUIC_ACK_TX_NEW    ] == FD_QUIC_ACK_QUEUE_CNT );
  FD_TEST( metrics->ack_tx[ FD_QUIC_ACK_TX_MERGED ] == 0                     );
  FD_TEST( metrics->ack_tx[ FD_QUIC_ACK_TX_ENOSPC ] == 0                     );
  FD_TEST( metrics->ack_tx[ FD_QUIC_ACK_TX_CANCEL ] == 0                     );

  /* Overflow the ACK queue */
  fd_quic_sandbox_send_ping_pkt( sandbox, conn, pktnum );
  pktnum += 2UL;
  FD_TEST( metrics->ack_tx[ FD_QUIC_ACK_TX_ENOSPC ] == 1 );

}

/* send_ping_pkt_next_phase sends a 1-RTT PING packet with a flipped
   key phase bit, protected with the next generation of packet keys. */

static void
send_ping_pkt_next_phase( fd_quic_sandbox_t * sandbox,
                          fd_quic_conn_t *    conn,
                          ulong               pktnum ) {
  uchar pkt_buf[ 256 ];
  pkt_buf[0] = fd_quic_one_rtt_h0( 0, !conn->key_phase, 3 );
  memcpy( pkt_buf+1, &conn->our_conn_id, FD_QUIC_CONN_ID_SZ );
  uint pktnum_comp = fd_uint_bswap( (uint)( pktnum & UINT_MAX ) );
  memcpy( pkt_buf+9, &pktnum_comp, 4 );
  pkt_buf[13] = 0x01;  /* PING frame */
  memset( pkt_buf+14, 0, 18UL );

  fd_quic_crypto_keys_t * hp_keys  = &conn->keys[fd_quic_enc_level_appdata_id][0];
  fd_quic_crypto_keys_t * pkt_keys = &conn->new_keys[0];
  ulong out_sz = 48UL;
  FD_TEST( fd_quic_crypto_encrypt( pkt_buf, &out_sz, pkt_buf, 13UL, pkt_buf+13, 19UL, pkt_keys, hp_keys, pktnum )==FD_QUIC_SUCCESS );

  fd_quic_pkt_t pkt = {
    .ip4 = {{
      .saddr        = FD_QUIC_SANDBOX_PEER_IP4,
      .daddr        = FD_QUIC_SANDBOX_SELF_IP4,
    }},
    .udp = {{
      .net_sport = FD_QUIC_SANDBOX_PEER_PORT,
      .net_dport = FD_QUIC_SANDBOX_SELF_PORT,
    }},
    .rcv_time   = sandbox->wallclock,
  };
  fd_quic_process_quic_packet_v1( sandbox->quic, &pkt, pkt_buf, out_sz );
}

FD_UNIT_TEST( quic_key_update_consecutive ) {
  for( int express=0; express<2; express++ ) {
    fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
    fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
    fd_quic_key_update_derive( &conn->secrets, conn->new_keys );

    /* The first update needs no prior 1-RTT ACK. */
    send_ping_pkt_next_phase( sandbox, conn, 0UL );
    FD_TEST( conn->key_phase==1 );
    FD_TEST( conn->state==FD_QUIC_CONN_STATE_ACTIVE );
    FD_TEST( !conn->key_phase_ack_sent );

    if( express ) {
      uchar pkt[128];
      conn->tx_max_datagram_frame_sz = 64UL;
      FD_TEST( !fd_quic_conn_tx_dgram( conn, pkt, 1UL, NULL, 0UL, NULL ) );
      FD_TEST( !conn->key_phase_ack_sent );
      FD_TEST( fd_quic_conn_tx_dgram( conn, pkt, sizeof(pkt), NULL, 0UL, NULL ) );
    } else {
      fd_quic_conn_service( sandbox->quic, conn, sandbox->wallclock );
      FD_TEST( fd_quic_sandbox_next_packet( sandbox ) );
    }
    FD_TEST( conn->key_phase_ack_sent );
    send_ping_pkt_next_phase( sandbox, conn, 1UL );
    FD_TEST( conn->key_phase==0 );
    FD_TEST( conn->state==FD_QUIC_CONN_STATE_ACTIVE );
    FD_TEST( !conn->key_phase_ack_sent );

    /* A further update without an ACK in between is rejected. */
    send_ping_pkt_next_phase( sandbox, conn, 2UL );
    FD_TEST( conn->key_phase==0 );
    FD_TEST( conn->state==FD_QUIC_CONN_STATE_ABORT );
    FD_TEST( conn->reason==FD_QUIC_CONN_REASON_KEY_UPDATE_ERROR );
  }
}

FD_UNIT_TEST( quic_conn_initial_limits ) {
  (void)rng;

  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_transport_params_t * params = &fd_quic_get_state( sandbox->quic )->transport_params;
  params->initial_max_data        = 987654321UL;
  params->initial_max_streams_uni =      8192UL;

  /* Create a connection that's not yet established */
  ulong             our_conn_id  = 1234UL;
  fd_quic_conn_id_t peer_conn_id = fd_quic_conn_id_new( &our_conn_id, 8UL );
  uint              dst_ip_addr  = FD_IP4_ADDR( 192, 168, 1, 1 );
  ushort            dst_udp_port = 8080;
  fd_quic_conn_t * conn = fd_quic_conn_create(
      sandbox->quic, our_conn_id, &peer_conn_id,
      dst_ip_addr, dst_udp_port,
      FD_QUIC_SANDBOX_SELF_IP4, FD_QUIC_SANDBOX_SELF_PORT,
      1 );
  FD_TEST( conn );
  FD_TEST( conn->state == FD_QUIC_CONN_STATE_HANDSHAKE );

  /* Ensure stream frames are accepted
     (Rationale: The application encryption level becomes available before
     the handshake is confirmed; Quota would have been granted already via
     QUIC transport params) */
  uchar buf[ 1024 ];
  ulong sz = fd_quic_encode_stream_frame(
    buf, buf+sizeof(buf),
    /* stream_id */ FD_QUIC_STREAM_TYPE_UNI_CLIENT,
    /* offset */ 0, /* length */ 1UL, /* fin */ 0 );
  FD_TEST( sz!=FD_QUIC_ENCODE_FAIL );
  buf[ sz++ ] = '0';
  fd_quic_sandbox_send_lone_frame( sandbox, conn, buf, sz );
  FD_TEST( conn->state == FD_QUIC_CONN_STATE_HANDSHAKE ); /* conn not killed */

  /* Double check RX limits */
  FD_TEST( conn->srx->rx_sup_stream_id ==     32770UL ); /* (8192<<2)+2 */
  FD_TEST( conn->srx->rx_max_data      == 987654321UL );
}

FD_UNIT_TEST( quic_rx_max_data_frame ) {
  uchar buf[128];
  ulong sz;
  fd_quic_max_data_frame_t frame = {0};

  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  sandbox->quic->config.initial_rx_max_stream_data = 1UL;
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );

  frame.max_data = 0x30;
  sz = fd_quic_encode_max_data_frame( buf, sizeof(buf), &frame );
  FD_TEST( sz!=FD_QUIC_ENCODE_FAIL );
  fd_quic_sandbox_send_lone_frame( sandbox, conn, buf, sz );
  FD_TEST( conn->state == FD_QUIC_CONN_STATE_ACTIVE );
  FD_TEST( conn->ack_gen->is_elicited == 1 );
  FD_TEST( conn->tx_max_data == 0x30 );

  conn->ack_gen->is_elicited = 0;
  frame.max_data = 0x10;
  sz = fd_quic_encode_max_data_frame( buf, sizeof(buf), &frame );
  FD_TEST( sz!=FD_QUIC_ENCODE_FAIL );
  fd_quic_sandbox_send_lone_frame( sandbox, conn, buf, sz );
  FD_TEST( conn->state == FD_QUIC_CONN_STATE_ACTIVE );
  FD_TEST( conn->ack_gen->is_elicited == 1 );
  FD_TEST( conn->tx_max_data == 0x30 );
}

FD_UNIT_TEST( quic_rx_max_streams_frame ) {
  uchar buf[128];
  ulong sz;
  fd_quic_max_streams_frame_t frame = {0};

  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_CLIENT );
  sandbox->quic->config.initial_rx_max_stream_data = 1UL;
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );

  frame.type        = 0x13; /* unidirectional */
  frame.max_streams = 0x30;
  sz = fd_quic_encode_max_streams_frame( buf, sizeof(buf), &frame );
  FD_TEST( sz!=FD_QUIC_ENCODE_FAIL );
  FD_TEST( sz>=2UL );
  FD_TEST( buf[0]==0x13 );
  fd_quic_sandbox_send_lone_frame( sandbox, conn, buf, sz );
  FD_TEST( conn->state == FD_QUIC_CONN_STATE_ACTIVE );
  FD_TEST( conn->ack_gen->is_elicited == 1 );
  FD_TEST( conn->tx_sup_stream_id == 0xc2 );

  conn->ack_gen->is_elicited = 0;
  frame.max_streams = 0x10; /* decrease limit */
  sz = fd_quic_encode_max_streams_frame( buf, sizeof(buf), &frame );
  FD_TEST( sz!=FD_QUIC_ENCODE_FAIL );
  fd_quic_sandbox_send_lone_frame( sandbox, conn, buf, sz );
  FD_TEST( conn->state == FD_QUIC_CONN_STATE_ACTIVE );
  FD_TEST( conn->ack_gen->is_elicited == 1 );
  FD_TEST( conn->tx_sup_stream_id == 0xc2 ); /* ignored */

  frame.type        = 0x12; /* bidirectional */
  frame.max_streams = 0x60;
  sz = fd_quic_encode_max_streams_frame( buf, sizeof(buf), &frame );
  FD_TEST( sz!=FD_QUIC_ENCODE_FAIL );
  FD_TEST( sz>=2UL );
  FD_TEST( buf[0]==0x12 );
  fd_quic_sandbox_send_lone_frame( sandbox, conn, buf, sz );
  FD_TEST( conn->state == FD_QUIC_CONN_STATE_ACTIVE );
  FD_TEST( conn->ack_gen->is_elicited == 1 );
  FD_TEST( conn->tx_sup_stream_id == 0xc2 ); /* ignored */
}

FD_UNIT_TEST( quic_small_pkt_ping ) {

  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_CLIENT );
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  conn->state = FD_QUIC_CONN_STATE_ACTIVE;

  conn->flags |= FD_QUIC_CONN_FLAGS_PING;
  fd_quic_conn_service( sandbox->quic, conn, 0 );

  /* grab sent packet */
  fd_frag_meta_t const * frag = fd_quic_sandbox_next_packet( sandbox );
  FD_TEST( frag );
  uchar* data = fd_chunk_to_laddr( sandbox, frag->chunk );
  FD_LOG_HEXDUMP_DEBUG(( "sent packet", data, frag->sz ));
  FD_LOG_HEXDUMP_DEBUG(( "pkt_key", &conn->keys[3][1].pkt_key, FD_AES_128_KEY_SZ ));
  FD_LOG_HEXDUMP_DEBUG(( "iv", &conn->keys[3][1].iv, FD_AES_GCM_IV_SZ ));
  FD_LOG_HEXDUMP_DEBUG(( "hp_key", &conn->keys[3][1].hp_key, FD_AES_128_KEY_SZ ));
  fd_ip4_hdr_t * ip4 = fd_type_pun( data );
  ip4->saddr = conn->peer[0].ip_addr;

  /* internal connection_map setup to process packet */
  do {
    fd_quic_conn_map_t * insert_entry = fd_quic_conn_map_insert( fd_quic_get_state( sandbox->quic )->conn_map,
      FD_LOAD( ulong, conn->peer_cids[0].conn_id ) ); /* insert peer_cid.conn_id */
    FD_TEST( insert_entry );
    insert_entry->conn = conn;
  } while(0);

  ulong before = sandbox->quic->metrics.ack_tx[ FD_QUIC_ACK_TX_NEW ];
  fd_quic_process_packet( sandbox->quic, data, frag->sz, sandbox->wallclock );
  ulong after = sandbox->quic->metrics.ack_tx[ FD_QUIC_ACK_TX_NEW ]; /* correctly parsed small ping packet */
  FD_TEST( after == before + 1 );
}

FD_UNIT_TEST( quic_parse_path_challenge ) {
  fd_quic_path_challenge_frame_t path_challenge[1];
  fd_quic_path_response_frame_t  path_response[1];

  do {
    uchar data[10] = {0x1a};
    FD_TEST( fd_quic_decode_path_challenge_frame( path_challenge, data,  1UL )==FD_QUIC_PARSE_FAIL );
    FD_TEST( fd_quic_decode_path_challenge_frame( path_challenge, data,  8UL )==FD_QUIC_PARSE_FAIL );
    FD_TEST( fd_quic_decode_path_challenge_frame( path_challenge, data,  9UL )==9UL );
    FD_TEST( fd_quic_decode_path_challenge_frame( path_challenge, data, 10UL )==9UL );

    data[0] = 0x1b;
    FD_TEST( fd_quic_decode_path_response_frame( path_response, data,  1UL )==FD_QUIC_PARSE_FAIL );
    FD_TEST( fd_quic_decode_path_response_frame( path_response, data,  8UL )==FD_QUIC_PARSE_FAIL );
    FD_TEST( fd_quic_decode_path_response_frame( path_response, data,  9UL )==9UL );
    FD_TEST( fd_quic_decode_path_response_frame( path_response, data, 10UL )==9UL );
  } while(0);
}

FD_UNIT_TEST( quic_inflight_pkt_limit ) {

  /* min_inflight reserved AND max enforced */
  fd_quic_t * quic = sandbox->quic;
  do {
    fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
    FD_TEST( conn );
    FD_TEST( conn->state == FD_QUIC_CONN_STATE_ACTIVE );
    FD_TEST( conn->used_pkt_meta == 0UL );

    for( int i=0; i<12; i++ ) {
      /* one PING packet (one pkt_meta) per service */
      conn->flags          = ( conn->flags & ~FD_QUIC_CONN_FLAGS_PING_SENT ) | FD_QUIC_CONN_FLAGS_PING;
      conn->upd_pkt_number = FD_QUIC_PKT_NUM_PENDING;

      ulong conn_max_fails_before = quic->metrics.frame_tx_alloc_cnt[2];
      fd_quic_conn_service( quic, conn, 0 );
      ulong metrics_after = quic->metrics.frame_tx_alloc_cnt[2];
      if( i==11 ) {
        /* 12th packet should fail */
        FD_TEST( metrics_after == conn_max_fails_before + 1 );
      } else {
        /* 11th packet should succeed */
        FD_TEST( metrics_after == conn_max_fails_before );
      }
    }

  } while(0);


  /* test conn_cnt*min_inflight_frame_cnt_conn <= inflight_frame_cnt */
  do {
    fd_quic_limits_t quic_limits = {
      .conn_cnt           =   2UL,
      .inflight_frame_cnt =   8UL,
      .handshake_cnt      =   1UL,
      .conn_id_cnt        =   4UL,
    };

    quic_limits.min_inflight_frame_cnt_conn = 5UL;
    FD_TEST( !fd_quic_footprint( &quic_limits ) );
  } while(0);

}

FD_UNIT_TEST( quic_conn_free ) {
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_t *       quic     = sandbox->quic;
  fd_quic_state_t * state    = fd_quic_get_state( quic );
  ulong             conn_max = quic->limits.conn_cnt;

  /* If no CIDs are cached, our_conn_id must be initialized to zero
     (zero acts as the conn_map key sentinel) */
  for( ulong j=0UL; j<conn_max; j++ ) {
    FD_TEST( fd_quic_conn_at_idx( state, j )->our_conn_id == 0UL );
  }
  fd_quic_state_validate( quic );

  /* Create a bunch of conns */
  for( ulong j=0UL; j<conn_max; j++ ) {
    FD_TEST( fd_quic_sandbox_new_conn_established( sandbox, rng ) );
  }
  fd_quic_state_validate( quic );

  /* Ensure conn in conn_id_map if and only if it's not INACTIVE */
  for( ulong j=0UL; j<conn_max; j++ ) {
    fd_quic_conn_t * conn = fd_quic_conn_at_idx( state, j );
    ulong const cid = conn->our_conn_id;
    FD_TEST( fd_quic_conn_query( state->conn_map, cid )==conn );

    /* Free conn */
    fd_quic_conn_free( quic, conn );
    FD_TEST( conn->state == FD_QUIC_CONN_STATE_INVALID );
    FD_TEST( fd_quic_conn_query( state->conn_map, cid )==NULL ); /* CID is evicted */
  }
  fd_quic_state_validate( quic );

  /* Now, allocate new conns one by one */
  for( ulong i=0UL; i<conn_max; i++ ) {
    /* LIFO allocation policy */
    ulong j = conn_max - 1UL - i;

    fd_quic_conn_t * conn = fd_quic_conn_at_idx( state, j );
    FD_TEST( fd_quic_sandbox_new_conn_established( sandbox, rng )==conn );
    ulong const new_cid = conn->our_conn_id;
    FD_TEST( fd_quic_conn_query( state->conn_map, new_cid )==conn );
  }
  fd_quic_state_validate( quic );
}

/* Ensure that packet numbers aren't skipped when pkt-meta runs out */

FD_UNIT_TEST( quic_pktmeta_pktnum_skip ) {

  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_t *                  quic    = sandbox->quic;
  fd_quic_state_t *            state   = fd_quic_get_state( quic );
  fd_quic_conn_t *             conn    = fd_quic_sandbox_new_conn_established( sandbox, rng );
  fd_quic_metrics_t *          metrics = &conn->quic->metrics;
  fd_quic_pkt_meta_tracker_t * tracker = &conn->pkt_meta_tracker;
  fd_quic_pkt_meta_t         * pool    = tracker->pool;

  ulong next_pkt_number = conn->pkt_number[2];

  /* trigger a few pings */
  for( uint j = 0; j < 5; ++j ) {
    conn->flags          = ( conn->flags & ~FD_QUIC_CONN_FLAGS_PING_SENT ) | FD_QUIC_CONN_FLAGS_PING;
    conn->upd_pkt_number = FD_QUIC_PKT_NUM_PENDING;
    sandbox->wallclock += (long)10e6;
    conn->svc_meta.next_timeout = sandbox->wallclock;
    fd_quic_svc_timers_schedule( state->svc_timers, conn, sandbox->wallclock );
    fd_quic_service( quic, sandbox->wallclock );
    FD_TEST( conn->pkt_number[2] == next_pkt_number + 1UL );
    next_pkt_number++;
  }

  fd_quic_pkt_meta_t sentinel[1]   = {0};
  fd_quic_pkt_meta_t *cur_pkt_meta = sentinel;

  /* allocate all the pkt-meta */
  while( fd_quic_pkt_meta_pool_free( pool ) ) {
    fd_quic_pkt_meta_t * pkt_meta = fd_quic_pkt_meta_pool_ele_acquire( pool );

    cur_pkt_meta->next = (ulong)pkt_meta;
    cur_pkt_meta       = pkt_meta;
    pkt_meta->next     = 0UL;
  }

  ulong * metrics_alloc_fail_cnt =
      &metrics->frame_tx_alloc_cnt[FD_METRICS_ENUM_PKT_META_ACQUIRE_RESULT_V_POOL_EMPTY_IDX];
  FD_TEST(( *metrics_alloc_fail_cnt == 0UL ));

  /* trigger a few pings
     with no pkt_meta available, no packets should be sent, and the test
     is to ensure the packet number does NOT increase */
  ulong alloc_fail_cnt = 0UL;
  for( uint j = 0; j < 15; ++j ) {
    conn->flags          = ( conn->flags & ~FD_QUIC_CONN_FLAGS_PING_SENT ) | FD_QUIC_CONN_FLAGS_PING;
    conn->upd_pkt_number = FD_QUIC_PKT_NUM_PENDING;
    sandbox->wallclock += (long)10e6;
    conn->svc_meta.next_timeout = sandbox->wallclock;
    fd_quic_svc_timers_schedule( state->svc_timers, conn, sandbox->wallclock );
    fd_quic_service( quic, sandbox->wallclock );
    FD_TEST( conn->pkt_number[2] == next_pkt_number );
    FD_TEST( *metrics_alloc_fail_cnt > alloc_fail_cnt );
    alloc_fail_cnt = *metrics_alloc_fail_cnt;
  }

  /* acks should still be possible
     send pings from peer, and we should send acks, incrementing pktnum */
  ulong pktnum = 42;

  for( uint j = 0; j < 5; ++j ) {
    fd_quic_sandbox_send_ping_pkt( sandbox, conn, pktnum++ );

    /* wait for the ack delay timeout */
    sandbox->wallclock += (long)100e6;
    fd_quic_service( quic, sandbox->wallclock );

    /* verify packet sent */
    FD_TEST( conn->pkt_number[2] == next_pkt_number + 1UL );
    next_pkt_number++;
  }

  /* return a few pkt_meta */
  for( uint j = 0; j < 5; ++j ) {
    fd_quic_pkt_meta_t * pkt_meta = (fd_quic_pkt_meta_t*)sentinel->next;
    FD_TEST( pkt_meta );

    /* move up linked list head */
    sentinel->next = (ulong)pkt_meta->next;

    fd_quic_pkt_meta_pool_ele_release( pool, pkt_meta );
  }

  /* trigger a few pings */
  for( uint j = 0; j < 5; ++j ) {
    conn->flags          = ( conn->flags & ~FD_QUIC_CONN_FLAGS_PING_SENT ) | FD_QUIC_CONN_FLAGS_PING;
    conn->upd_pkt_number = FD_QUIC_PKT_NUM_PENDING;
    sandbox->wallclock += (long)10e6;
    conn->svc_meta.next_timeout = sandbox->wallclock;
    fd_quic_svc_timers_schedule( state->svc_timers, conn, sandbox->wallclock );
    fd_quic_service( quic, sandbox->wallclock );
    FD_TEST( conn->pkt_number[2] == next_pkt_number + 1UL );
    next_pkt_number++;
  }

  FD_TEST( *metrics_alloc_fail_cnt == alloc_fail_cnt );
}

/* Regression test for integer underflow in ACK handler */

FD_UNIT_TEST( quic_ack_largest_ack_zero ) {

  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_t *       quic  = sandbox->quic;
  fd_quic_state_t * state = fd_quic_get_state( quic );
  fd_quic_conn_t *  conn  = fd_quic_sandbox_new_conn_established( sandbox, rng );

  for( uint j = 0; j < 5; j++ ) {
    conn->flags          = ( conn->flags & ~FD_QUIC_CONN_FLAGS_PING_SENT ) | FD_QUIC_CONN_FLAGS_PING;
    conn->upd_pkt_number = FD_QUIC_PKT_NUM_PENDING;
    sandbox->wallclock  += (long)10e6;
    conn->svc_meta.next_timeout = sandbox->wallclock;
    fd_quic_svc_timers_schedule( state->svc_timers, conn, sandbox->wallclock );
    fd_quic_service( quic, sandbox->wallclock );
  }
  FD_TEST( conn->pkt_number[2] == 5UL );

  ulong retx_before = quic->metrics.pkt_retransmissions_cnt[ fd_quic_enc_level_appdata_id ];
  uchar ack_frame[] = { 0x02, 0x00, 0x00, 0x00, 0x00 };
  fd_quic_sandbox_send_lone_frame( sandbox, conn, ack_frame, sizeof(ack_frame) );
  FD_TEST( conn->state == FD_QUIC_CONN_STATE_ACTIVE );
  /* No retransmissions triggered (regression test) */
  ulong retx_after = quic->metrics.pkt_retransmissions_cnt[ fd_quic_enc_level_appdata_id ];
  FD_TEST( retx_after == retx_before );
}

FD_UNIT_TEST( quic_rtt_sample ) {
  fd_quic_t quic = {0};
  fd_quic_conn_t conn = {
    .quic = &quic
  };

  fd_quic_transport_params_t peer_tp = {
    .ack_delay_exponent_present = 1,
    .ack_delay_exponent         = 2, /* 4us */
    .max_ack_delay_present      = 1,
    .max_ack_delay              = 100 /* 100ms */
  };
  fd_quic_apply_peer_params( &conn, &peer_tp );
  FD_TEST( conn.peer_ack_delay_scale  ==  4e3f );
  FD_TEST( conn.peer_max_ack_delay_ns == 100e6f );

  #define SAMPLE( rtt_sample, ack_delay ) do { \
      fd_quic_sample_rtt( &conn, (rtt_sample), (ack_delay) ); \
      FD_LOG_DEBUG(( "min_rtt %f latest_rtt %f smoothed_rtt %f var_rtt %f", \
          (double)conn.rtt->min_rtt, (double)conn.rtt->latest_rtt, (double)conn.rtt->smoothed_rtt, (double)conn.rtt->var_rtt )); \
    } while(0)

  SAMPLE( (long)9000e3, (long)250 );
  FD_TEST( conn.rtt->min_rtt      == 9000000.0f );
  FD_TEST( conn.rtt->latest_rtt   == 9000000.0f );
  FD_TEST( conn.rtt->smoothed_rtt == 9000000.0f );
  FD_TEST( conn.rtt->var_rtt      == 4500000.0f );
  /* ack_delay: 250*(2 us^2) = 1e6 ns */

  SAMPLE( (long)5000e3, 0L );
  FD_TEST( conn.rtt->min_rtt      == 5000000.0f );
  FD_TEST( conn.rtt->latest_rtt   == 5000000.0f );
  FD_TEST( conn.rtt->smoothed_rtt == 8500000.0f );
  FD_TEST( conn.rtt->var_rtt      == 4250000.0f );

  fd_rtt_estimate_t est2 = conn.rtt[0];
  SAMPLE( (long)8000e3, (long)0 );
  FD_TEST( conn.rtt->min_rtt      == 5000000.0f );
  FD_TEST( conn.rtt->latest_rtt   == 8000000.0f );
  FD_TEST( conn.rtt->smoothed_rtt == 8437500.0f );
  FD_TEST( conn.rtt->var_rtt      == 3296875.0f );

  conn.rtt[0] = est2;
  SAMPLE( (long)8000e3, (long)250 );
  /* 250 ack_delay = 250 * 4us = 1000us */
  FD_TEST( conn.rtt->min_rtt      == 5000000.0f );
  FD_TEST( conn.rtt->latest_rtt   == 8000000.0f );
  FD_TEST( conn.rtt->smoothed_rtt == 8312500.0f );
  FD_TEST( conn.rtt->var_rtt      == 3515625.0f );

  SAMPLE( (long)2500e3, 0L );
  FD_TEST( conn.rtt->min_rtt      == 2500000.0f   );
  FD_TEST( conn.rtt->latest_rtt   == 2500000.0f   );
  FD_TEST( conn.rtt->smoothed_rtt == 7585937.5f   );
  FD_TEST( conn.rtt->var_rtt      == 3908203.125f );

#undef SAMPLE
}

FD_UNIT_TEST( quic_pto_staggered_packets ) {
  for( int loss=0; loss<2; loss++ ) {
    fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_CLIENT );
    fd_quic_t * quic = sandbox->quic;
    fd_quic_state_t * state = fd_quic_get_state( quic );
    fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
    conn->rtt->smoothed_rtt = 80e6f;
    conn->rtt->latest_rtt   = 80e6f;
    conn->rtt->var_rtt      = 0.f;
    conn->peer_max_ack_delay_ns = 19e6f;
    conn->tx_max_datagram_frame_sz = 64UL;
    long const start = state->now;
    uchar pkt[128];
    FD_TEST( fd_quic_conn_tx_dgram( conn, pkt, sizeof(pkt), NULL, 0UL, NULL ) );
    state->now += 20000000L;
    FD_TEST( fd_quic_conn_tx_dgram( conn, pkt, sizeof(pkt), NULL, 0UL, NULL ) );
    FD_TEST( conn->used_pkt_meta==2UL );

    state->now = start+100000000L;
    fd_quic_pkt_meta_retry( quic, conn, 0UL, ~0U );
    FD_TEST( conn->pto_count==1U );
    FD_TEST( conn->used_pkt_meta==1UL );
    FD_TEST( conn->pto_expiry==start+300000000L );

    /* The second packet's old PTO must not advance the backoff.
       A loss deadline remains independent of the PTO. */
    if( loss ) conn->highest_acked[2] = conn->pkt_number[2];
    state->now = start+120000000L;
    fd_quic_pkt_meta_retry( quic, conn, 0UL, ~0U );
    FD_TEST( conn->pto_count==1U );
    FD_TEST( conn->used_pkt_meta==(ulong)!loss );
    if( !loss ) {
      state->now = conn->pto_expiry-1L;
      fd_quic_pkt_meta_retry( quic, conn, 0UL, ~0U );
      FD_TEST( conn->used_pkt_meta==1UL );
      state->now++;
      fd_quic_pkt_meta_retry( quic, conn, 0UL, ~0U );
      FD_TEST( conn->pto_count==2U );
      FD_TEST( !conn->used_pkt_meta );
    }
  }
}

FD_UNIT_TEST( quic_pto_duplicate_ack ) {
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_CLIENT );
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  fd_quic_state_t * state = fd_quic_get_state( sandbox->quic );
  conn->tx_max_datagram_frame_sz = 64UL;
  uchar pkt[128];
  FD_TEST( fd_quic_conn_tx_dgram( conn, pkt, sizeof(pkt), NULL, 0UL, NULL ) );
  uchar ack[] = {0x02,0x00,0x00,0x00,0x00};
  fd_quic_sandbox_send_lone_frame( sandbox, conn, ack, sizeof(ack) );
  FD_TEST( !conn->used_pkt_meta );
  FD_TEST( fd_quic_conn_tx_dgram( conn, pkt, sizeof(pkt), NULL, 0UL, NULL ) );
  conn->pto_count = 3U;
  conn->pto_expiry = state->now+8000000000L;
  fd_quic_sandbox_send_lone_frame( sandbox, conn, ack, sizeof(ack) );
  FD_TEST( conn->pto_count==3U );
  FD_TEST( conn->pto_expiry==state->now+8000000000L );
  FD_TEST( conn->used_pkt_meta==1UL );

  /* New progress in a lower ACK range must still reset backoff. */
  FD_TEST( fd_quic_conn_tx_dgram( conn, pkt, sizeof(pkt), NULL, 0UL, NULL ) );
  FD_TEST( fd_quic_conn_tx_dgram( conn, pkt, sizeof(pkt), NULL, 0UL, NULL ) );
  ack[1] = 3;
  fd_quic_sandbox_send_lone_frame( sandbox, conn, ack, sizeof(ack) );
  conn->pto_count = 3U;
  conn->pto_expiry = state->now+8000000000L;
  uchar ranges[] = {0x02,0x03,0x00,0x01,0x00,0x00,0x00};
  fd_quic_sandbox_send_lone_frame( sandbox, conn, ranges, sizeof(ranges) );
  FD_TEST( conn->pto_count==0U );
  FD_TEST( conn->pto_expiry==0L );
  FD_TEST( conn->used_pkt_meta==1UL );
}

FD_UNIT_TEST( quic_ack_unsent_future_pktnum ) {

  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_CLIENT );
  fd_quic_t *       quic  = sandbox->quic;
  fd_quic_state_t * state = fd_quic_get_state( quic );
  fd_quic_conn_t *  conn  = fd_quic_sandbox_new_conn_established( sandbox, rng );
  conn->tx_max_data                    = 1UL<<20;
  conn->tx_initial_max_stream_data_uni = 1UL<<15;
  conn->idle_timeout_ns                = (long)60e9;

  for( uint j = 0; j < 5; j++ ) {
    conn->flags          = ( conn->flags & ~FD_QUIC_CONN_FLAGS_PING_SENT ) | FD_QUIC_CONN_FLAGS_PING;
    conn->upd_pkt_number = FD_QUIC_PKT_NUM_PENDING;
    sandbox->wallclock  += (long)10e6;
    conn->svc_meta.next_timeout = sandbox->wallclock;
    fd_quic_svc_timers_schedule( state->svc_timers, conn, sandbox->wallclock );
    fd_quic_service( quic, sandbox->wallclock );
  }
  FD_TEST( conn->pkt_number[2] == 5UL );

  fd_quic_ack_frame_t ack_frame = {
    .type            = 0x02,
    .largest_ack     = 100UL,
    .ack_delay       = 0UL,
    .ack_range_count = 0UL,
    .first_ack_range = 0UL,
  };
  uchar buf[ 64 ];
  ulong sz = fd_quic_encode_ack_frame( buf, sizeof(buf), &ack_frame );
  FD_TEST( sz!=FD_QUIC_ENCODE_FAIL );
  fd_quic_sandbox_send_lone_frame( sandbox, conn, buf, sz );

  FD_TEST( conn->state  == FD_QUIC_CONN_STATE_ABORT );
  FD_TEST( conn->reason == FD_QUIC_CONN_REASON_PROTOCOL_VIOLATION );
  FD_TEST( conn->highest_acked[ 2 ] == 0UL );
}

static ulong test_ack_range_cnt;
static ulong test_ack_range_lo[ 16 ];
static ulong test_ack_range_hi[ 16 ];

static void
test_cb_ack_range( fd_quic_conn_t * conn FD_PARAM_UNUSED,
                   ulong            pkt_num_lo,
                   ulong            pkt_num_hi,
                   void *           quic_ctx FD_PARAM_UNUSED ) {
  if( test_ack_range_cnt < 16UL ) {
    test_ack_range_lo[ test_ack_range_cnt ] = pkt_num_lo;
    test_ack_range_hi[ test_ack_range_cnt ] = pkt_num_hi;
  }
  test_ack_range_cnt++;
}

FD_UNIT_TEST( quic_ack_ranges_callback ) {
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_CLIENT );
  fd_quic_t *       quic  = sandbox->quic;
  fd_quic_state_t * state = fd_quic_get_state( quic );
  quic->cb.ack_range      = test_cb_ack_range;

  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  conn->tx_max_data                    = 1UL<<20;
  conn->tx_initial_max_stream_data_uni = 1UL<<15;
  conn->idle_timeout_ns                = (long)60e9;

  for( uint j = 0; j < 10; j++ ) {
    conn->flags          = ( conn->flags & ~FD_QUIC_CONN_FLAGS_PING_SENT ) | FD_QUIC_CONN_FLAGS_PING;
    conn->upd_pkt_number = FD_QUIC_PKT_NUM_PENDING;
    sandbox->wallclock  += (long)10e6;
    conn->svc_meta.next_timeout = sandbox->wallclock;
    fd_quic_svc_timers_schedule( state->svc_timers, conn, sandbox->wallclock );
    fd_quic_service( quic, sandbox->wallclock );
  }
  FD_TEST( conn->pkt_number[2] == 10UL );

  /* ACK [7,9], [3,4], [0,1] */
  test_ack_range_cnt = 0UL;
  uchar ack_buf[ 64 ];
  uchar * p = ack_buf;
  *p++ = 0x02; /* ACK */
  *p++ = 0x09; /* largest acked */
  *p++ = 0x00; /* ack delay */
  *p++ = 0x02; /* range count */
  *p++ = 0x02; /* [7,9] */
  *p++ = 0x01;
  *p++ = 0x01; /* [3,4] */
  *p++ = 0x00;
  *p++ = 0x01; /* [0,1] */
  ulong ack_buf_sz = (ulong)( p - ack_buf );

  fd_quic_sandbox_send_lone_frame( sandbox, conn, ack_buf, ack_buf_sz );

  FD_TEST( test_ack_range_cnt == 3UL );
  FD_TEST( test_ack_range_lo[ 0 ] == 7UL && test_ack_range_hi[ 0 ] == 9UL );
  FD_TEST( test_ack_range_lo[ 1 ] == 3UL && test_ack_range_hi[ 1 ] == 4UL );
  FD_TEST( test_ack_range_lo[ 2 ] == 0UL && test_ack_range_hi[ 2 ] == 1UL );
}

FD_UNIT_TEST( quic_dgram_rtt_sample ) {
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_CLIENT );
  fd_quic_t *       quic  = sandbox->quic;
  fd_quic_state_t * state = fd_quic_get_state( quic );

  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  conn->idle_timeout_ns          = (long)60e9;
  conn->tx_max_datagram_sz       = 1232U;
  conn->tx_max_datagram_frame_sz = 1200UL;
  fd_quic_service( quic, sandbox->wallclock );
  long  tx_time = state->now;
  ulong used    = conn->used_pkt_meta;

  uchar pkt_buf[ 1500 ];
  uchar dgram[ 8 ] = {0};
  ulong pkt_num = ULONG_MAX;

  /* a DATAGRAM-only packet is tracked, and an ACK whose largest is that
     packet samples RTT from it and frees it (RFC 9002 Section 5.1) */

  FD_TEST( fd_quic_conn_tx_dgram( conn, pkt_buf, sizeof(pkt_buf), dgram, sizeof(dgram), &pkt_num ) );
  FD_TEST( conn->used_pkt_meta==used+1UL );
  fd_quic_pkt_t       pkt = { .rtt_pkt_number = 0UL, .rtt_ack_time = 0L };
  fd_quic_frame_ctx_t ctx = { .quic = quic, .conn = conn, .pkt = &pkt };
  fd_quic_process_ack_range( conn, &ctx, fd_quic_enc_level_appdata_id, pkt_num, 0UL, 1, tx_time+(long)30e6, 0UL );
  FD_TEST( pkt.rtt_pkt_number==pkt_num );
  FD_TEST( pkt.rtt_ack_time  ==(long)30e6 );
  FD_TEST( conn->used_pkt_meta==used );

  /* a repeated ACK is not newly acked */

  pkt = (fd_quic_pkt_t){ .rtt_pkt_number = 0UL, .rtt_ack_time = 0L };
  fd_quic_process_ack_range( conn, &ctx, fd_quic_enc_level_appdata_id, pkt_num, 0UL, 1, tx_time+(long)60e6, 0UL );
  FD_TEST( pkt.rtt_ack_time==0L );

  /* acked in a lower range, then named largest: not newly acked */

  FD_TEST( fd_quic_conn_tx_dgram( conn, pkt_buf, sizeof(pkt_buf), dgram, sizeof(dgram), &pkt_num ) );
  pkt = (fd_quic_pkt_t){ .rtt_pkt_number = 0UL, .rtt_ack_time = 0L };
  fd_quic_process_ack_range( conn, &ctx, fd_quic_enc_level_appdata_id, pkt_num, 0UL, 0, tx_time+(long)60e6, 0UL );
  FD_TEST( pkt.rtt_ack_time==0L );
  pkt = (fd_quic_pkt_t){ .rtt_pkt_number = 0UL, .rtt_ack_time = 0L };
  fd_quic_process_ack_range( conn, &ctx, fd_quic_enc_level_appdata_id, pkt_num, 0UL, 1, tx_time+(long)70e6, 0UL );
  FD_TEST( pkt.rtt_ack_time==0L );
  FD_TEST( conn->used_pkt_meta==used );

  /* a lost DATAGRAM packet is freed without scheduling any retransmit */

  FD_TEST( fd_quic_conn_tx_dgram( conn, pkt_buf, sizeof(pkt_buf), dgram, sizeof(dgram), &pkt_num ) );
  FD_TEST( conn->used_pkt_meta==used+1UL );
  uint  flags = conn->flags;
  ulong retx  = quic->metrics.pkt_retransmissions_cnt[ fd_quic_enc_level_appdata_id ];
  fd_quic_pkt_meta_retry( quic, conn, pkt_num+1UL, fd_quic_enc_level_appdata_id );
  FD_TEST( conn->used_pkt_meta==used );
  FD_TEST( conn->flags==flags );
  FD_TEST( quic->metrics.pkt_retransmissions_cnt[ fd_quic_enc_level_appdata_id ]==retx );
}

FD_UNIT_TEST( quic_ack_ranges_callback_handshake ) {
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_CLIENT );
  fd_quic_t *       quic  = sandbox->quic;
  fd_quic_state_t * state = fd_quic_get_state( quic );
  quic->cb.ack_range      = test_cb_ack_range;

  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  conn->idle_timeout_ns = (long)60e9;

  for( uint j = 0; j < 10; j++ ) {
    conn->flags          = ( conn->flags & ~FD_QUIC_CONN_FLAGS_PING_SENT ) | FD_QUIC_CONN_FLAGS_PING;
    conn->upd_pkt_number = FD_QUIC_PKT_NUM_PENDING;
    sandbox->wallclock  += (long)10e6;
    conn->svc_meta.next_timeout = sandbox->wallclock;
    fd_quic_svc_timers_schedule( state->svc_timers, conn, sandbox->wallclock );
    fd_quic_service( quic, sandbox->wallclock );
  }
  FD_TEST( conn->pkt_number[2] == 10UL );

  /* Handshake ACKs are not reported */
  conn->pkt_number[1] = fd_ulong_max( conn->pkt_number[1], 1UL );
  test_ack_range_cnt = 0UL;
  fd_quic_pkt_t hs_pkt = {
    .enc_level = fd_quic_enc_level_handshake_id,
    .rcv_time  = sandbox->wallclock,
  };
  uchar const hs_ack[] = { 0x02, 0x00, 0x00, 0x00, 0x00 };
  fd_quic_sandbox_send_frame( sandbox, conn, &hs_pkt, hs_ack, sizeof(hs_ack) );
  FD_TEST( conn->state == FD_QUIC_CONN_STATE_ACTIVE );
  FD_TEST( test_ack_range_cnt == 0UL );
}

static ulong datagram_rx_cnt;
static uchar datagram_rx_buf[ 64 ];
static ulong datagram_rx_sz;

static void
test_datagram_rx( fd_quic_conn_t * conn FD_PARAM_UNUSED,
                  uchar const *    data,
                  ulong            data_sz,
                  void *           quic_ctx FD_PARAM_UNUSED ) {
  datagram_rx_cnt++;
  datagram_rx_sz = data_sz;
  FD_TEST( data_sz<=sizeof(datagram_rx_buf) );
  fd_memcpy( datagram_rx_buf, data, data_sz );
}

FD_UNIT_TEST( quic_datagram_frames ) {
  fd_quic_t * quic = sandbox->quic;
  quic->config.max_datagram_frame_size = 64UL;
  quic->cb.datagram_rx = test_datagram_rx;
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );

  datagram_rx_cnt = 0UL;
  uchar with_len[] = { 0x31, 0x03, 'a', 'b', 'c', 0x01 };
  fd_quic_sandbox_send_lone_frame( sandbox, conn, with_len, sizeof(with_len) );
  FD_TEST( datagram_rx_cnt==1UL );
  FD_TEST( datagram_rx_sz==3UL );
  FD_TEST( !memcmp( datagram_rx_buf, "abc", 3UL ) );

  uchar no_len[] = { 0x30, 'x', 'y' };
  fd_quic_sandbox_send_lone_frame( sandbox, conn, no_len, sizeof(no_len) );
  FD_TEST( datagram_rx_cnt==2UL );
  FD_TEST( datagram_rx_sz==2UL );
  FD_TEST( !memcmp( datagram_rx_buf, "xy", 2UL ) );

  uchar oversized[ 65 ] = { 0x31, 0x40, 0x3e };
  fd_quic_sandbox_send_lone_frame( sandbox, conn, oversized, sizeof(oversized) );
  FD_TEST( conn->reason==FD_QUIC_CONN_REASON_PROTOCOL_VIOLATION );
  FD_TEST( datagram_rx_cnt==2UL );
}

static ulong test_conn_new_cnt;
static int test_conn_new_close;

static void
test_conn_new_before_datagram( fd_quic_conn_t * conn, void * ctx FD_PARAM_UNUSED ) {
  FD_TEST( conn->state==FD_QUIC_CONN_STATE_ACTIVE );
  test_conn_new_cnt++;
  if( test_conn_new_close ) fd_quic_conn_close( conn, 0U );
}

static void
test_datagram_after_conn_new( fd_quic_conn_t * conn, uchar const * data, ulong data_sz, void * ctx ) {
  FD_TEST( test_conn_new_cnt==1UL );
  FD_TEST( conn->state==FD_QUIC_CONN_STATE_ACTIVE );
  test_datagram_rx( conn, data, data_sz, ctx );
}

FD_UNIT_TEST( quic_notify_before_first_datagram ) {
  for( int close=0; close<2; close++ ) {
    fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
    fd_quic_t * quic = sandbox->quic;
    quic->config.max_datagram_frame_size = 64UL;
    quic->cb.conn_new = test_conn_new_before_datagram;
    quic->cb.datagram_rx = test_datagram_after_conn_new;
    fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
    conn->state = FD_QUIC_CONN_STATE_HANDSHAKE_COMPLETE;
    conn->called_conn_new = 0;
    test_conn_new_cnt = datagram_rx_cnt = 0UL;
    test_conn_new_close = close;
    uchar const frame[] = {0x31,3,'a','b','c'};
    test_quic_send_protected_pkt( conn, fd_quic_enc_level_appdata_id, frame, sizeof(frame) );
    FD_TEST( test_conn_new_cnt==1UL );
    FD_TEST( datagram_rx_cnt==(ulong)!close );
    FD_TEST( conn->state==(close ? FD_QUIC_CONN_STATE_CLOSE_PENDING : FD_QUIC_CONN_STATE_ACTIVE) );
    if( !close ) {
      fd_quic_conn_service( quic, conn, sandbox->wallclock );
      FD_TEST( test_conn_new_cnt==1UL );
    }
    quic->cb.conn_new = NULL;
    quic->cb.datagram_rx = NULL;
    fd_quic_fini( quic );
  }
}

FD_UNIT_TEST( quic_datagram_tx ) {
  fd_quic_t * quic = sandbox->quic;
  quic->config.max_datagram_frame_size = 64UL;
  quic->cb.datagram_rx = test_datagram_rx;
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );

  /* Loop the packet back into this connection.  In a real connection,
     peer_cids[0] is the remote endpoint's connection ID. */
  conn->peer_cids[0] = fd_quic_conn_id_new( &conn->our_conn_id, FD_QUIC_CONN_ID_SZ );
  conn->tx_max_datagram_sz       = 1200U;
  conn->tx_max_datagram_frame_sz = 64UL;

  uchar pkt[ 128 ];
  uchar const msg[] = { 'd', 'g', 'r', 'a', 'm' };
  ulong const pkt_num = conn->pkt_number[ 2 ]; /* application packet number space */

  FD_TEST( !fd_quic_conn_tx_dgram( conn, pkt, 1UL, msg, sizeof(msg), NULL ) );
  FD_TEST( conn->pkt_number[2]==pkt_num );

  ulong tx_pkt_num = ULONG_MAX;
  ulong pkt_sz = fd_quic_conn_tx_dgram( conn, pkt, sizeof(pkt), msg, sizeof(msg), &tx_pkt_num );
  FD_TEST( pkt_sz>=FD_QUIC_SHORTEST_PKT );
  FD_TEST( tx_pkt_num==pkt_num );
  FD_TEST( conn->pkt_number[2]==pkt_num+1UL );

  datagram_rx_cnt = 0UL;
  /* Simulate scratch values left by an earlier packet in a coalesced datagram. */
  fd_quic_pkt_t pkt_meta = {
    .ip4 = {{
      .saddr = FD_QUIC_SANDBOX_PEER_IP4,
      .daddr = FD_QUIC_SANDBOX_SELF_IP4,
    }},
    .udp = {{
      .net_sport = FD_QUIC_SANDBOX_PEER_PORT,
      .net_dport = FD_QUIC_SANDBOX_SELF_PORT,
    }},
    .rcv_time   = sandbox->wallclock,
    .enc_level  = fd_quic_enc_level_appdata_id,
    .datagram_sz= (uint)pkt_sz,
    .ack_flag       = ACK_FLAG_CANCEL,
    .rtt_pkt_number = ULONG_MAX,
    .rtt_ack_time   = 1L,
    .rtt_ack_delay  = ULONG_MAX,
  };
  uchar pkt_copy[ 128 ]; fd_memcpy( pkt_copy, pkt, pkt_sz ); /* header protection is removed in place */
  FD_TEST( fd_quic_process_quic_packet_v1( quic, &pkt_meta, pkt, pkt_sz )==pkt_sz );
  FD_TEST( pkt_meta.ack_flag      ==ACK_FLAG_RQD );
  FD_TEST( pkt_meta.rtt_pkt_number==0UL          );
  FD_TEST( pkt_meta.rtt_ack_time  ==0L           );
  FD_TEST( pkt_meta.rtt_ack_delay ==0UL          );
  FD_TEST( datagram_rx_cnt==1UL );
  FD_TEST( datagram_rx_sz==sizeof(msg) );
  FD_TEST( !memcmp( datagram_rx_buf, msg, sizeof(msg) ) );

  /* A duplicate packet number is dropped (RFC 9000 s12.3), a reordered
     older one is not */
  ulong dup_cnt = quic->metrics.pkt_dup_cnt;
  fd_memcpy( pkt, pkt_copy, pkt_sz );
  FD_TEST( fd_quic_process_quic_packet_v1( quic, &pkt_meta, pkt, pkt_sz )==FD_QUIC_PARSE_FAIL );
  FD_TEST( datagram_rx_cnt==1UL );
  FD_TEST( quic->metrics.pkt_dup_cnt==dup_cnt+1UL );

  uchar pkt1[ 128 ]; ulong pkt1_sz = fd_quic_conn_tx_dgram( conn, pkt1, sizeof(pkt1), msg, sizeof(msg), NULL );
  uchar pkt2[ 128 ]; ulong pkt2_sz = fd_quic_conn_tx_dgram( conn, pkt2, sizeof(pkt2), msg, sizeof(msg), NULL );
  fd_memcpy( pkt_copy, pkt1, pkt1_sz );
  FD_TEST( fd_quic_process_quic_packet_v1( quic, &pkt_meta, pkt2, pkt2_sz )==pkt2_sz );
  FD_TEST( fd_quic_process_quic_packet_v1( quic, &pkt_meta, pkt1, pkt1_sz )==pkt1_sz );
  FD_TEST( fd_quic_process_quic_packet_v1( quic, &pkt_meta, pkt_copy, pkt1_sz )==FD_QUIC_PARSE_FAIL );
  FD_TEST( datagram_rx_cnt==3UL );
  FD_TEST( quic->metrics.pkt_dup_cnt==dup_cnt+2UL );
  FD_TEST( conn->state==FD_QUIC_CONN_STATE_ACTIVE );

  conn->tx_max_datagram_frame_sz = 1UL+1UL+sizeof(msg)-1UL;
  FD_TEST( !fd_quic_conn_tx_dgram( conn, pkt, sizeof(pkt), msg, sizeof(msg), NULL ) );
  FD_TEST( conn->pkt_number[2]==pkt_num+3UL );
}

static ulong stream_rx_cnt;
static ulong stream_rx_id;
static ulong stream_rx_off;
static ulong stream_rx_sz;
static int   stream_rx_fin;
static uchar stream_rx_buf[ 1200 ];

static int
test_stream_rx( fd_quic_conn_t * conn FD_PARAM_UNUSED,
                ulong            stream_id,
                ulong            offset,
                uchar const *    data,
                ulong            data_sz,
                int              fin ) {
  FD_TEST( data_sz<=sizeof(stream_rx_buf) );
  fd_memcpy( stream_rx_buf, data, data_sz );
  stream_rx_cnt++;
  stream_rx_id  = stream_id;
  stream_rx_off = offset;
  stream_rx_sz  = data_sz;
  stream_rx_fin = fin;
  return FD_QUIC_SUCCESS;
}

FD_UNIT_TEST( quic_stream_tx ) {
  fd_quic_t * quic = sandbox->quic;
  quic->cb.stream_rx = test_stream_rx;
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_CLIENT );
  quic->config.initial_rx_max_stream_data = 1UL<<15;
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );

  /* Loop the packet back into this connection.  It sends as a client,
     and conn->server is flipped while it receives (see STREAM_RX), so
     that it accepts the client-initiated streams it sent. */
# define STREAM_RX( pkt_sz ) do {                                              \
    pkt_meta.datagram_sz = (uint)(pkt_sz);                                     \
    conn->server = 1;                                                          \
    FD_TEST( fd_quic_process_quic_packet_v1( quic, &pkt_meta, pkt, (pkt_sz) )==(pkt_sz) ); \
    conn->server = 0;                                                          \
  } while(0)
# define TX( stream_id, data, data_sz, opt_pkt_num ) fd_quic_conn_tx_stream( conn, pkt, sizeof(pkt), &used, (stream_id), (data), (data_sz), (opt_pkt_num) )
# define SEAL( opt_pkt_num ) TX( ULONG_MAX, NULL, 0UL, (opt_pkt_num) )
  ulong const big_id = 2UL + (1UL<<40); /* stream ID with an 8 byte encoding */
  conn->peer_cids[0]          = fd_quic_conn_id_new( &conn->our_conn_id, FD_QUIC_CONN_ID_SZ );
  conn->tx_max_datagram_sz    = 1200U;
  conn->srx->rx_sup_stream_id = big_id + 4UL;

  uchar pkt[ 1500 ];
  ulong used = 0UL;
  uchar const msg[] = { 's', 't', 'r', 'e', 'a', 'm' };
  ulong const pkt_num = conn->pkt_number[ 2 ]; /* application packet number space */

  /* Peer limits */
  conn->tx_sup_stream_id               = 2UL + (2UL<<2); /* streams 2 and 6 */
  conn->tx_initial_max_stream_data_uni = sizeof(msg)-1UL;
  FD_TEST( TX(  2UL, msg, sizeof(msg), NULL )==ULONG_MAX ); /* stream data limit */
  conn->tx_initial_max_stream_data_uni = sizeof(msg);
  FD_TEST( TX(  3UL, msg, sizeof(msg), NULL )==ULONG_MAX ); /* server-initiated */
  FD_TEST( TX(  0UL, msg, sizeof(msg), NULL )==ULONG_MAX ); /* bidirectional */
  FD_TEST( TX( 10UL, msg, sizeof(msg), NULL )==ULONG_MAX ); /* stream limit */
  FD_TEST( fd_quic_conn_tx_stream( conn, pkt, 1UL, &used, 2UL, msg, sizeof(msg), NULL )==ULONG_MAX ); /* pkt too small */
  FD_TEST( !used );
  FD_TEST( !SEAL( NULL ) );
  FD_TEST( conn->pkt_number[2]==pkt_num );
  FD_TEST( conn->used_pkt_meta==0UL );

  fd_quic_pkt_t pkt_meta = {
    .ip4 = {{
      .saddr = FD_QUIC_SANDBOX_PEER_IP4,
      .daddr = FD_QUIC_SANDBOX_SELF_IP4,
    }},
    .udp = {{
      .net_sport = FD_QUIC_SANDBOX_PEER_PORT,
      .net_dport = FD_QUIC_SANDBOX_SELF_PORT,
    }},
    .rcv_time  = sandbox->wallclock,
    .enc_level = fd_quic_enc_level_appdata_id,
  };

  /* Two streams, one empty, coalesced into one packet */
  FD_TEST( !TX( 6UL, msg,  sizeof(msg), NULL ) );
  FD_TEST( !TX( 2UL, NULL, 0UL,         NULL ) );
  FD_TEST( used );
  FD_TEST( conn->pkt_number[2]==pkt_num );

  ulong tx_pkt_num = ULONG_MAX;
  ulong pkt_sz = SEAL( &tx_pkt_num );
  FD_TEST( pkt_sz>=FD_QUIC_SHORTEST_PKT && pkt_sz!=ULONG_MAX );
  FD_TEST( !used );
  FD_TEST( tx_pkt_num==pkt_num );
  FD_TEST( conn->pkt_number[2]==pkt_num+1UL );
  FD_TEST( conn->used_pkt_meta==1UL );

  stream_rx_cnt = 0UL;
  STREAM_RX( pkt_sz );
  FD_TEST( stream_rx_cnt==2UL );
  FD_TEST( stream_rx_id ==2UL ); /* last stream in the packet */
  FD_TEST( stream_rx_off==0UL );
  FD_TEST( stream_rx_sz ==0UL );
  FD_TEST( stream_rx_fin );

  /* A stream that does not fit seals the packet, and is added by the
     next call */
  conn->tx_sup_stream_id               = big_id + 4UL;
  conn->tx_initial_max_stream_data_uni = 1UL<<15;
  uchar big[ 400 ]; memset( big, 0x5a, sizeof(big) );
  FD_TEST( !TX( 10UL, big, sizeof(big), NULL ) );
  FD_TEST( !TX( 14UL, big, sizeof(big), NULL ) );
  pkt_sz = TX( 18UL, big, sizeof(big), &tx_pkt_num );
  FD_TEST( pkt_sz && pkt_sz<=1200UL );
  FD_TEST( !used );
  FD_TEST( tx_pkt_num==pkt_num+1UL );
  stream_rx_cnt = 0UL;
  STREAM_RX( pkt_sz );
  FD_TEST( stream_rx_cnt==2UL );
  FD_TEST( stream_rx_id ==14UL );
  FD_TEST( stream_rx_sz ==sizeof(big) );
  FD_TEST( !memcmp( stream_rx_buf, big, sizeof(big) ) );

  FD_TEST( !TX( 18UL, big, sizeof(big), NULL ) );
  pkt_sz = SEAL( &tx_pkt_num );
  FD_TEST( pkt_sz && pkt_sz<=1200UL );
  FD_TEST( tx_pkt_num==pkt_num+2UL );
  stream_rx_cnt = 0UL;
  STREAM_RX( pkt_sz );
  FD_TEST( stream_rx_cnt==1UL );
  FD_TEST( stream_rx_id ==18UL );

  /* Largest stream */
  uchar max[ FD_QUIC_STREAM_TX_MAX+1UL ]; memset( max, 0xa5, sizeof(max) );
  FD_TEST( TX( big_id, max, FD_QUIC_STREAM_TX_MAX+1UL, NULL )==ULONG_MAX );
  FD_TEST( !TX( big_id, max, FD_QUIC_STREAM_TX_MAX, NULL ) );
  pkt_sz = SEAL( NULL );
  FD_TEST( pkt_sz && pkt_sz<=1200UL );
  stream_rx_cnt = 0UL;
  STREAM_RX( pkt_sz );
  FD_TEST( stream_rx_cnt==1UL );
  FD_TEST( stream_rx_id ==big_id );
  FD_TEST( stream_rx_sz ==FD_QUIC_STREAM_TX_MAX );

  FD_TEST( conn->state==FD_QUIC_CONN_STATE_ACTIVE );
  quic->cb.stream_rx = NULL;
# undef SEAL
# undef TX
# undef STREAM_RX
}

/* fd_quic_rng_ulong periodically rekeys the CSPRNG.  Verify that it only
   does so at/after the deadline, and that the deadline advances. */

FD_UNIT_TEST( quic_rng_reseed ) {
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
  fd_quic_state_t * state = fd_quic_get_state( sandbox->quic );

  long const t0 = 1000000000L;
  state->now           = t0;
  state->rng_reseed_at = t0 + FD_QUIC_RNG_RESEED_INTERVAL;

  uchar key0[ FD_CHACHA_KEY_SZ ];
  memcpy( key0, state->_rng->key, sizeof(key0) );

  /* No reseed strictly before the deadline */

  for( ulong i=0UL; i<1024UL; i++ ) fd_quic_rng_ulong( state );
  FD_TEST( state->rng_reseed_at==t0+FD_QUIC_RNG_RESEED_INTERVAL );
  FD_TEST( !memcmp( state->_rng->key, key0, sizeof(key0) ) );

  state->now = state->rng_reseed_at - 1L;
  fd_quic_rng_ulong( state );
  FD_TEST( state->rng_reseed_at==t0+FD_QUIC_RNG_RESEED_INTERVAL );
  FD_TEST( !memcmp( state->_rng->key, key0, sizeof(key0) ) );

  /* Reseed exactly at the deadline */

  state->now = state->rng_reseed_at;
  long const t1 = state->now;
  fd_quic_rng_ulong( state );
  FD_TEST( state->rng_reseed_at==t1+FD_QUIC_RNG_RESEED_INTERVAL );
  FD_TEST( memcmp( state->_rng->key, key0, sizeof(key0) )!=0 );

  /* ... and not again until the new deadline */

  memcpy( key0, state->_rng->key, sizeof(key0) );
  state->now = state->rng_reseed_at - 1L;
  for( ulong i=0UL; i<1024UL; i++ ) fd_quic_rng_ulong( state );
  FD_TEST( state->rng_reseed_at==t1+FD_QUIC_RNG_RESEED_INTERVAL );
  FD_TEST( !memcmp( state->_rng->key, key0, sizeof(key0) ) );

  /* A clock jump well past the deadline reseeds once */

  state->now = state->rng_reseed_at + 3L*FD_QUIC_RNG_RESEED_INTERVAL;
  long const t2 = state->now;
  fd_quic_rng_ulong( state );
  FD_TEST( state->rng_reseed_at==t2+FD_QUIC_RNG_RESEED_INTERVAL );
  FD_TEST( memcmp( state->_rng->key, key0, sizeof(key0) )!=0 );
}

FD_UNIT_TEST( quic_one_retry_per_datagram ) {
  FD_TEST( fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER ) );
  fd_quic_t * quic = sandbox->quic;
  quic->config.retry = 1;
  ulong cid = 0x4141414141414141UL;
  fd_quic_crypto_secrets_t secrets;
  fd_quic_gen_initial_secrets( &secrets, (uchar const *)&cid, sizeof(cid), 1 );
  fd_quic_crypto_keys_t keys;
  fd_quic_gen_keys( &keys, secrets.secret[fd_quic_enc_level_initial_id][0] );
  uchar dgram[1228];
  ulong off = 28UL;
  for( uint j=0U; j<4U; j++ ) {
    uchar payload[254] = { 0x01 };
    fd_quic_initial_t initial = {
      .h0=fd_quic_initial_h0(3), .version=1,
      .dst_conn_id_len=8, .src_conn_id_len=8,
      .len=4UL+sizeof(payload)+FD_QUIC_CRYPTO_TAG_SZ, .pkt_num=j
    };
    memcpy( initial.dst_conn_id, &cid, 8UL );
    memcpy( initial.src_conn_id, &cid, 8UL );
    uchar hdr[64];
    ulong hdr_sz = fd_quic_encode_initial( hdr, sizeof(hdr), &initial );
    FD_TEST( hdr_sz!=FD_QUIC_ENCODE_FAIL );
    ulong sz = sizeof(dgram)-off;
    FD_TEST( fd_quic_crypto_encrypt( dgram+off, &sz, hdr, hdr_sz, payload, sizeof(payload), &keys, &keys, j )==FD_QUIC_SUCCESS );
    FD_TEST( sz==300UL );
    off += sz;
  }
  FD_TEST( off==sizeof(dgram) );
  fd_ip4_hdr_t ip4 = { .verihl=FD_IP4_VERIHL(4,5), .net_tot_len=(ushort)off,
    .protocol=FD_IP4_HDR_PROTOCOL_UDP, .saddr=FD_QUIC_SANDBOX_PEER_IP4, .daddr=FD_QUIC_SANDBOX_SELF_IP4 };
  fd_udp_hdr_t udp = { .net_sport=FD_QUIC_SANDBOX_PEER_PORT, .net_dport=FD_QUIC_SANDBOX_SELF_PORT, .net_len=(ushort)(off-20UL) };
  FD_TEST( fd_quic_encode_ip4( dgram, 20UL, &ip4 )==20UL );
  FD_TEST( fd_quic_encode_udp( dgram+20UL, 8UL, &udp )==8UL );
  ulong before = quic->metrics.retry_tx_cnt;
  for( ulong j=1UL; j<=2UL; j++ ) {
    fd_quic_process_packet( quic, dgram, off, sandbox->wallclock );
    FD_TEST( quic->metrics.retry_tx_cnt==before+j );
    FD_TEST( !quic->metrics.conn_alloc_cnt );
    fd_frag_meta_t const * frag = fd_quic_sandbox_next_packet( sandbox );
    FD_TEST( frag && frag->sz>28UL );
    uchar const * data = fd_quic_sandbox_packet_data( sandbox, frag );
    FD_TEST( fd_quic_h0_long_packet_type(data[28])==FD_QUIC_PKT_TYPE_RETRY );
    FD_TEST( !fd_quic_sandbox_next_packet( sandbox ) );
  }
  fd_quic_fini( quic );
}

/* RFC 9000 Section 17.2.5.2. Retry Packet

   > A client MUST accept and process at most one Retry packet for each
   > connection attempt.  After the client has received and processed
   > an Initial or Retry packet from the server, it MUST discard any
   > subsequent Retry packets that it receives.

   > A client MUST discard a Retry packet that contains a SCID field
   > that is identical to the DCID field of its Initial packet.

   An on-path attacker that observed the client's Initial can forge a
   Retry with a valid integrity tag at any time.  Verify that such a
   Retry is ignored once the connection has progressed. */

static ulong
test_quic_client_retry_build( uchar                    retry[ FD_QUIC_RETRY_LOCAL_SZ ],
                              fd_quic_pkt_t *          pkt,
                              fd_quic_conn_t const *   conn,
                              ulong                    retry_scid ) {
  memset( pkt, 0, sizeof(fd_quic_pkt_t) );
  pkt->ip4->saddr     = FD_QUIC_SANDBOX_PEER_IP4;
  pkt->ip4->daddr     = FD_QUIC_SANDBOX_SELF_IP4;
  pkt->udp->net_sport = FD_QUIC_SANDBOX_PEER_PORT;
  pkt->udp->net_dport = FD_QUIC_SANDBOX_SELF_PORT;

  /* The Retry's DCID is the client's SCID, the ODCID is the DCID the
     client used in its Initial (conn->peer_cids[0]).  The retry token
     is opaque to the client, so any secret/IV works here. */
  fd_quic_conn_id_t client_scid = fd_quic_conn_id_new( &conn->our_conn_id, FD_QUIC_CONN_ID_SZ );
  uchar secret[ FD_QUIC_RETRY_SECRET_SZ ] = {0};
  uchar iv    [ FD_QUIC_RETRY_IV_SZ     ] = {0};
  return fd_quic_retry_create( retry, pkt, 1UL, 2UL, secret, iv,
                               &conn->peer_cids[0], &client_scid,
                               retry_scid, LONG_MAX/2 );
}

FD_UNIT_TEST( quic_client_retry_after_initial ) {
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_CLIENT );
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  FD_TEST( !conn->server );
  FD_TEST( conn->established );
  FD_TEST( conn->retry_src_conn_id.sz==0 );

  fd_quic_conn_id_t const orig_peer_cid = conn->peer_cids[0];
  ulong             const forged_scid   = 0x4141414141414141UL;
  fd_quic_pkt_t     pkt[1];
  uchar             retry[ FD_QUIC_RETRY_LOCAL_SZ ];
  ulong             retry_sz = test_quic_client_retry_build( retry, pkt, conn, forged_scid );
  FD_TEST( retry_sz>0UL && retry_sz<=FD_QUIC_RETRY_LOCAL_SZ );
  FD_TEST( fd_quic_h0_long_packet_type( retry[0] )==FD_QUIC_PKT_TYPE_RETRY );

  /* Connection already processed a server Initial: the Retry must be
     discarded without touching connection state. */
  ulong before_fail = sandbox->quic->metrics.conn_err_retry_fail_cnt;
  FD_TEST( fd_quic_process_quic_packet_v1( sandbox->quic, pkt, retry, retry_sz )==FD_QUIC_PARSE_FAIL );
  FD_TEST( sandbox->quic->metrics.conn_err_retry_fail_cnt==before_fail+1UL );
  FD_TEST( conn->state==FD_QUIC_CONN_STATE_ACTIVE );
  FD_TEST( conn->retry_src_conn_id.sz==0 );
  FD_TEST( conn->token_len==0UL );
  FD_TEST( conn->peer_cids[0].sz==orig_peer_cid.sz );
  FD_TEST( 0==memcmp( conn->peer_cids[0].conn_id, orig_peer_cid.conn_id, orig_peer_cid.sz ) );
  FD_TEST( conn->keys_avail==(1U<<fd_quic_enc_level_appdata_id) );

  /* Positive control: the same Retry is accepted by a connection that
     has not yet heard from the server.  This proves the forged packet
     is well-formed and that the gate above is what rejected it. */
  conn->established = 0;
  FD_TEST( fd_quic_process_quic_packet_v1( sandbox->quic, pkt, retry, retry_sz )==retry_sz );
  FD_TEST( sandbox->quic->metrics.conn_err_retry_fail_cnt==before_fail+1UL );
  FD_TEST( conn->retry_src_conn_id.sz==FD_QUIC_CONN_ID_SZ );
  FD_TEST( FD_LOAD( ulong, conn->retry_src_conn_id.conn_id )==forged_scid );
  FD_TEST( conn->peer_cids[0].sz==FD_QUIC_CONN_ID_SZ );
  FD_TEST( FD_LOAD( ulong, conn->peer_cids[0].conn_id )==forged_scid );
  FD_TEST( conn->token_len==sizeof(fd_quic_retry_token_t) );

  /* At most one Retry per connection attempt: a second Retry (even
     one that is valid for the updated DCID) must be discarded. */
  fd_quic_conn_id_t const retry_peer_cid = conn->peer_cids[0];
  ulong             const second_scid    = 0x4242424242424242UL;
  retry_sz = test_quic_client_retry_build( retry, pkt, conn, second_scid );
  FD_TEST( fd_quic_process_quic_packet_v1( sandbox->quic, pkt, retry, retry_sz )==FD_QUIC_PARSE_FAIL );
  FD_TEST( sandbox->quic->metrics.conn_err_retry_fail_cnt==before_fail+2UL );
  FD_TEST( FD_LOAD( ulong, conn->retry_src_conn_id.conn_id )==forged_scid );
  FD_TEST( conn->peer_cids[0].sz==retry_peer_cid.sz );
  FD_TEST( 0==memcmp( conn->peer_cids[0].conn_id, retry_peer_cid.conn_id, retry_peer_cid.sz ) );
}

FD_UNIT_TEST( quic_client_retry_scid_eq_dcid ) {
  fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_CLIENT );
  fd_quic_conn_t * conn = fd_quic_sandbox_new_conn_established( sandbox, rng );
  conn->established = 0; /* pretend no server Initial seen yet */
  FD_TEST( conn->peer_cids[0].sz==FD_QUIC_CONN_ID_SZ );

  /* Retry SCID identical to the DCID of the client's Initial */
  fd_quic_conn_id_t const orig_peer_cid = conn->peer_cids[0];
  ulong             const same_scid     = FD_LOAD( ulong, orig_peer_cid.conn_id );
  fd_quic_pkt_t     pkt[1];
  uchar             retry[ FD_QUIC_RETRY_LOCAL_SZ ];
  ulong             retry_sz = test_quic_client_retry_build( retry, pkt, conn, same_scid );

  ulong before_fail = sandbox->quic->metrics.conn_err_retry_fail_cnt;
  FD_TEST( fd_quic_process_quic_packet_v1( sandbox->quic, pkt, retry, retry_sz )==FD_QUIC_PARSE_FAIL );
  FD_TEST( sandbox->quic->metrics.conn_err_retry_fail_cnt==before_fail+1UL );
  FD_TEST( conn->retry_src_conn_id.sz==0 );
  FD_TEST( conn->token_len==0UL );
  FD_TEST( 0==memcmp( conn->peer_cids[0].conn_id, orig_peer_cid.conn_id, orig_peer_cid.sz ) );

  /* A subsequent Retry with a distinct SCID is still accepted */
  retry_sz = test_quic_client_retry_build( retry, pkt, conn, same_scid ^ 1UL );
  FD_TEST( fd_quic_process_quic_packet_v1( sandbox->quic, pkt, retry, retry_sz )==retry_sz );
  FD_TEST( conn->retry_src_conn_id.sz==FD_QUIC_CONN_ID_SZ );
  FD_TEST( FD_LOAD( ulong, conn->peer_cids[0].conn_id )==(same_scid ^ 1UL) );
}

/* RFC 9000 Section 7.2: discard subsequent Initials with a different SCID. */

static void
test_quic_initial_scid( int role ) {
  uchar const scid_sizes[] = { 0, FD_QUIC_CONN_ID_SZ, FD_QUIC_MAX_CONN_ID_SZ };
  for( ulong i=0UL; i<sizeof(scid_sizes); i++ ) {
    FD_TEST( fd_quic_sandbox_init( sandbox, role ) );
    fd_quic_t *       quic  = sandbox->quic;
    fd_quic_state_t * state = fd_quic_get_state( quic );
    int server = role==FD_QUIC_ROLE_SERVER;

    ulong our_conn_id = fd_rng_ulong( rng );
    uchar scid_bytes[ FD_QUIC_MAX_CONN_ID_SZ ];
    memset( scid_bytes, 0x42, sizeof(scid_bytes) );
    fd_quic_conn_id_t scid = fd_quic_conn_id_new( scid_bytes, scid_sizes[i] );
    fd_quic_conn_id_t dcid = fd_quic_conn_id_new( &our_conn_id, FD_QUIC_CONN_ID_SZ );
    fd_quic_conn_t * conn = fd_quic_conn_create(
        quic, our_conn_id, server ? &scid : &dcid,
        FD_QUIC_SANDBOX_PEER_IP4, FD_QUIC_SANDBOX_PEER_PORT,
        FD_QUIC_SANDBOX_SELF_IP4, FD_QUIC_SANDBOX_SELF_PORT, server );
    FD_TEST( conn );
    fd_quic_gen_initial_secrets( &conn->secrets, dcid.conn_id, dcid.sz, server );
    fd_quic_crypto_keys_t * keys = &conn->keys[ fd_quic_enc_level_initial_id ][0];
    fd_quic_gen_keys( keys, conn->secrets.secret[ fd_quic_enc_level_initial_id ][0] );

    for( ulong pktnum=0UL; pktnum<6UL; pktnum++ ) {
      if( pktnum==3UL && !scid.sz ) continue;
      uchar payload[ FD_QUIC_INITIAL_PAYLOAD_SZ_MIN ] = { 0x01 }; /* PING + padding */
      fd_quic_initial_t initial = {
        .h0              = fd_quic_initial_h0( 3 ),
        .version         = 1,
        .dst_conn_id_len = dcid.sz,
        .src_conn_id_len = scid.sz,
        .len             = 4UL + sizeof(payload) + FD_QUIC_CRYPTO_TAG_SZ,
        .pkt_num         = pktnum
      };
      memcpy( initial.dst_conn_id, dcid.conn_id, dcid.sz );
      memcpy( initial.src_conn_id, scid.conn_id, scid.sz );
      if( pktnum==3UL ) initial.src_conn_id[ scid.sz-1U ] ^= 1U;
      if( pktnum==4UL ) initial.src_conn_id_len = (uchar)( scid.sz==FD_QUIC_MAX_CONN_ID_SZ ? scid.sz-1 : scid.sz+1 );

      uchar buf[1500];
      ulong hdr_sz = fd_quic_encode_initial( buf, sizeof(buf), &initial );
      FD_TEST( hdr_sz!=FD_QUIC_ENCODE_FAIL );
      ulong pkt_sz = sizeof(buf);
      FD_TEST( fd_quic_crypto_encrypt( buf, &pkt_sz, buf, hdr_sz, payload, sizeof(payload),
                                      keys, keys, pktnum )==FD_QUIC_SUCCESS );
      if( pktnum==0UL ) buf[ pkt_sz-1UL ] ^= 1U; /* invalid authentication tag */

      fd_quic_pkt_t pkt = {
        .ip4 = {{ .saddr = FD_QUIC_SANDBOX_PEER_IP4, .daddr = FD_QUIC_SANDBOX_SELF_IP4 }},
        .udp = {{ .net_sport = FD_QUIC_SANDBOX_PEER_PORT, .net_dport = FD_QUIC_SANDBOX_SELF_PORT }},
        .datagram_sz = (uint)pkt_sz
      };
      ulong before_pktnum = conn->exp_pkt_number[0];
      long  before_active = conn->last_activity;
      ulong before_ping   = quic->metrics.frame_rx_cnt[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_PING_IDX ];
      state->now++;
      int accept = pktnum==1UL || pktnum==2UL || pktnum==5UL;
      ulong rc = fd_quic_process_quic_packet_v1( quic, &pkt, buf, pkt_sz );
      FD_TEST( rc==(accept ? pkt_sz : FD_QUIC_PARSE_FAIL) );
      FD_TEST( conn->state==FD_QUIC_CONN_STATE_HANDSHAKE );
      FD_TEST( conn->exp_pkt_number[0]==(accept ? pktnum+1UL : before_pktnum) );
      FD_TEST( conn->last_activity==(accept ? state->now : before_active) );
      FD_TEST( quic->metrics.frame_rx_cnt[ FD_METRICS_ENUM_QUIC_FRAME_TYPE_V_PING_IDX ]==before_ping+(ulong)accept );
      fd_quic_conn_id_t const * expected_scid = !server && pktnum==0UL ? &dcid : &scid;
      FD_TEST( conn->peer_cids[0].sz==expected_scid->sz );
      FD_TEST( !memcmp( conn->peer_cids[0].conn_id, expected_scid->conn_id, expected_scid->sz ) );
      FD_TEST( conn->established==(uint)( !server && pktnum>0UL ) );
    }
    fd_quic_fini( quic );
  }
}

FD_UNIT_TEST( quic_initial_scid_client ) {
  test_quic_initial_scid( FD_QUIC_ROLE_CLIENT );
}

FD_UNIT_TEST( quic_initial_scid_server ) {
  test_quic_initial_scid( FD_QUIC_ROLE_SERVER );
}

/* RFC 9000 Section 12.2: ignore coalesced packets with a different DCID. */

FD_UNIT_TEST( quic_coalesced_dcid_mismatch ) {
  FD_TEST( fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_CLIENT ) );
  fd_quic_t * quic = sandbox->quic;

  uchar dgram[ 1500 ];
  ulong off = 28UL;
  fd_quic_conn_t * conns[2];
  for( ulong j=0UL; j<2UL; j++ ) {
    ulong our_conn_id = fd_rng_ulong( rng );
    fd_quic_conn_id_t dcid = fd_quic_conn_id_new( &our_conn_id, FD_QUIC_CONN_ID_SZ );
    fd_quic_conn_t * conn = fd_quic_conn_create(
        quic, our_conn_id, &dcid,
        FD_QUIC_SANDBOX_PEER_IP4, FD_QUIC_SANDBOX_PEER_PORT,
        FD_QUIC_SANDBOX_SELF_IP4, FD_QUIC_SANDBOX_SELF_PORT, 0 );
    FD_TEST( conn );
    conns[j] = conn;
    fd_quic_svc_timers_schedule( fd_quic_get_state( quic )->svc_timers, conn, sandbox->wallclock );
    fd_quic_gen_initial_secrets( &conn->secrets, dcid.conn_id, dcid.sz, 0 );
    fd_quic_crypto_keys_t * keys = &conn->keys[ fd_quic_enc_level_initial_id ][0];
    fd_quic_gen_keys( keys, conn->secrets.secret[ fd_quic_enc_level_initial_id ][0] );

    uchar payload[ 64 ] = { 0x01 }; /* PING + padding */
    fd_quic_initial_t initial = {
      .h0              = fd_quic_initial_h0( 3 ),
      .version         = 1,
      .dst_conn_id_len = FD_QUIC_CONN_ID_SZ,
      .src_conn_id_len = FD_QUIC_CONN_ID_SZ,
      .len             = 4UL + sizeof(payload) + FD_QUIC_CRYPTO_TAG_SZ
    };
    memcpy( initial.dst_conn_id, dcid.conn_id, dcid.sz );
    memcpy( initial.src_conn_id, dcid.conn_id, dcid.sz );
    ulong hdr_sz = fd_quic_encode_initial( dgram+off, sizeof(dgram)-off, &initial );
    FD_TEST( hdr_sz!=FD_QUIC_ENCODE_FAIL );
    ulong pkt_sz = sizeof(dgram)-off;
    FD_TEST( fd_quic_crypto_encrypt( dgram+off, &pkt_sz, dgram+off, hdr_sz, payload, sizeof(payload),
                                     keys, keys, 0UL )==FD_QUIC_SUCCESS );
    off += pkt_sz;
  }

  fd_ip4_hdr_t ip4 = {
    .verihl      = FD_IP4_VERIHL(4,5),
    .net_tot_len = (ushort)off,
    .protocol    = FD_IP4_HDR_PROTOCOL_UDP,
    .saddr       = FD_QUIC_SANDBOX_PEER_IP4,
    .daddr       = FD_QUIC_SANDBOX_SELF_IP4
  };
  fd_udp_hdr_t udp = {
    .net_sport = FD_QUIC_SANDBOX_PEER_PORT,
    .net_dport = FD_QUIC_SANDBOX_SELF_PORT,
    .net_len   = (ushort)( off-20UL )
  };
  FD_TEST( fd_quic_encode_ip4( dgram,     20UL, &ip4 )==20UL );
  FD_TEST( fd_quic_encode_udp( dgram+20UL, 8UL, &udp )==8UL  );

  fd_quic_process_packet( quic, dgram, off, sandbox->wallclock );
  FD_TEST( conns[0]->exp_pkt_number[0]==1UL );
  FD_TEST( conns[1]->exp_pkt_number[0]==0UL );
  fd_quic_fini( quic );
}

FD_UNIT_TEST( quic_initial_full_handshake_pool ) {
  for( int expired=0; expired<2; expired++ ) {
    fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_SERVER );
    fd_quic_t * quic = sandbox->quic;
    quic->config.retry = 0;
    fd_quic_state_t * state = fd_quic_get_state( quic );
    fd_quic_conn_t * held = fd_quic_sandbox_new_conn_established( sandbox, rng );
    fd_quic_transport_params_t tp[1] = {0};
    held->tls_hs = fd_quic_tls_hs_new( fd_quic_tls_hs_pool_ele_acquire( state->hs_pool ),
        state->tls, held, 1, tp, state->now );
    fd_quic_tls_hs_cache_ele_push_tail( &state->hs_cache, held->tls_hs, state->hs_pool );
    FD_TEST( !fd_quic_tls_hs_pool_free( state->hs_pool ) );
    if( expired ) state->now += quic->config.tls_hs_ttl;
    fd_quic_initial_t initial = {
      .h0=fd_quic_initial_h0(3), .version=1,
      .dst_conn_id_len=8, .src_conn_id_len=8, .len=1200UL
    };
    uchar packet[1200] = {0};
    ulong hdr_sz = fd_quic_encode_initial( packet, sizeof(packet), &initial );
    FD_TEST( hdr_sz!=FD_QUIC_ENCODE_FAIL );
    initial.len = 1200UL-(hdr_sz-4UL);
    FD_TEST( fd_quic_encode_initial( packet, sizeof(packet), &initial )==hdr_sz );
    fd_quic_pkt_t pkt = { .datagram_sz=1200U };
    pkt.ip4->saddr = FD_QUIC_SANDBOX_PEER_IP4;
    pkt.udp->net_sport = FD_QUIC_SANDBOX_PEER_PORT;
    ulong before = quic->metrics.pkt_decrypt_fail_cnt[0];
    fd_quic_process_quic_packet_v1( quic, &pkt, packet, sizeof(packet) );
    FD_TEST( quic->metrics.hs_err_alloc_fail_cnt==(ulong)!expired );
    FD_TEST( quic->metrics.pkt_decrypt_fail_cnt[0]==before+(ulong)expired );
    FD_TEST( !quic->metrics.hs_evicted_cnt );
    fd_quic_fini( quic );
  }
}

static int
test_quic_backpressure( void *                    ctx,
                        fd_aio_pkt_info_t const * batch,
                        ulong                     batch_cnt,
                        ulong *                   opt_batch_idx,
                        int                       flush ) {
  (void)ctx; (void)batch; (void)batch_cnt; (void)flush;
  if( opt_batch_idx ) *opt_batch_idx = 0UL;
  return FD_AIO_ERR_AGAIN;
}

FD_UNIT_TEST( quic_retry_peer_close_buffered ) {
  FD_TEST( fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_CLIENT ) );
  fd_quic_t * quic = sandbox->quic;
  fd_quic_conn_t * conn = fd_quic_connect(
      quic, FD_QUIC_SANDBOX_PEER_IP4, FD_QUIC_SANDBOX_PEER_PORT,
      FD_QUIC_SANDBOX_SELF_IP4, FD_QUIC_SANDBOX_SELF_PORT, sandbox->wallclock );
  FD_TEST( conn );
  conn->token_len = 46U;
  fd_memset( conn->token, 0x41, conn->token_len );

  /* Leave the token Initial queued, then let the peer close before
     the network becomes writable again. */
  fd_aio_t saved = quic->aio_tx;
  quic->aio_tx.send_func = test_quic_backpressure;
  fd_quic_conn_service( quic, conn, sandbox->wallclock );
  FD_TEST( conn->tx_ptr!=conn->tx_buf_conn );
  quic->aio_tx = saved;
  conn->state = FD_QUIC_CONN_STATE_PEER_CLOSE;
  fd_quic_conn_service( quic, conn, sandbox->wallclock );
  FD_TEST( conn->state==FD_QUIC_CONN_STATE_DEAD );
  FD_TEST( conn->tx_ptr==conn->tx_buf_conn );
  FD_TEST( !fd_quic_sandbox_next_packet( sandbox ) );
  fd_quic_fini( quic );
}

FD_UNIT_TEST( quic_initial_datagram_size ) {
  uint const token_lengths[] = { 0U, 46U };
  for( ulong i=0UL; i<sizeof(token_lengths)/sizeof(token_lengths[0]); i++ ) {
    FD_TEST( fd_quic_sandbox_init( sandbox, FD_QUIC_ROLE_CLIENT ) );
    fd_quic_conn_t * conn = fd_quic_connect(
        sandbox->quic,
        FD_QUIC_SANDBOX_PEER_IP4, FD_QUIC_SANDBOX_PEER_PORT,
        FD_QUIC_SANDBOX_SELF_IP4, FD_QUIC_SANDBOX_SELF_PORT,
        sandbox->wallclock );
    FD_TEST( conn );
    uint token_len = token_lengths[i];
    FD_TEST( token_len<=sizeof(conn->token) );
    fd_memset( conn->token, 0x41, token_len );
    conn->token_len = token_len;

    fd_quic_service( sandbox->quic, sandbox->wallclock );
    fd_frag_meta_t const * frag = fd_quic_sandbox_next_packet( sandbox );
    FD_TEST( frag );
    FD_TEST( frag->sz>=sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t) );
    uchar const * packet = fd_quic_sandbox_packet_data( sandbox, frag );
    fd_ip4_hdr_t const * ip4 = (fd_ip4_hdr_t const *)packet;
    ulong ip4_sz = FD_IP4_GET_LEN( *ip4 );
    FD_TEST( frag->sz>=ip4_sz+sizeof(fd_udp_hdr_t) );
    ulong udp_payload_sz = frag->sz-ip4_sz-sizeof(fd_udp_hdr_t);
    FD_TEST( udp_payload_sz<=conn->tx_max_datagram_sz );
    FD_TEST( udp_payload_sz==FD_QUIC_INITIAL_PAYLOAD_SZ_MIN );
    FD_TEST( !fd_quic_sandbox_next_packet( sandbox ) );
    fd_quic_fini( sandbox->quic );
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  fd_rng_t _rng[1]; rng = fd_rng_join( fd_rng_new( _rng, 0U, 0UL ) );

  ulong cpu_idx = fd_tile_cpu_id( fd_tile_idx() );
  if( cpu_idx>=fd_shmem_cpu_cnt() ) cpu_idx = 0UL;

  char const * _page_sz = fd_env_strip_cmdline_cstr  ( &argc, &argv, "--page-sz",  NULL, "gigantic"                 );
  ulong        page_cnt = fd_env_strip_cmdline_ulong ( &argc, &argv, "--page-cnt", NULL, 1UL                        );
  ulong        numa_idx = fd_env_strip_cmdline_ulong ( &argc, &argv, "--numa-idx", NULL, fd_shmem_numa_idx(cpu_idx) );

  ulong page_sz = fd_cstr_to_shmem_page_sz( _page_sz );
  if( FD_UNLIKELY( !page_sz ) ) FD_LOG_ERR(( "unsupported --page-sz" ));

  fd_quic_limits_t quic_limits = {
    .conn_cnt                    =  4UL,
    .handshake_cnt               =  1UL,
    .conn_id_cnt                 =  4UL,
    .inflight_frame_cnt          =  8UL * 4,
    .min_inflight_frame_cnt_conn =  7UL, /* for test_quic_inflight_pkt_limit */
  };

  ulong const pkt_cnt = 128UL;
  ulong const pkt_mtu = 1500UL;

  FD_LOG_NOTICE(( "Creating anonymous workspace with --page-cnt %lu --page-sz %s pages on --numa-idx %lu", page_cnt, _page_sz, numa_idx ));
  fd_wksp_t * wksp = fd_wksp_new_anonymous( page_sz, page_cnt, fd_shmem_cpu_idx( numa_idx ), "wksp", 0UL );
  FD_TEST( wksp );

  /* Allocate a sandbox object */

  void * sandbox_mem = fd_wksp_alloc_laddr(
      /* wksp  */ wksp,
      /* align */ fd_quic_sandbox_align(),
      /* size  */ fd_quic_sandbox_footprint( &quic_limits, pkt_cnt, pkt_mtu ),
      /* tag   */ 1UL );

  sandbox = fd_quic_sandbox_new( sandbox_mem, &quic_limits, pkt_cnt, pkt_mtu );
  FD_TEST( sandbox );

  fd_unit_tests( argc, argv );

  /* Wind down */

  fd_wksp_free_laddr( fd_quic_sandbox_delete( sandbox ) );
  fd_wksp_delete_anonymous( wksp );
  fd_rng_delete( fd_rng_leave( rng ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
