#include "test_bundle_common.c"
#include "fd_bundle_tile.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/pb/fd_pb_encode.h"
#include "../../util/tmpl/fd_unit_test.c"

#include <sys/socket.h>

FD_IMPORT_BINARY( test_bundle_response, "src/disco/bundle/test_bundle_response.binpb" );

static long g_clock = 1L;

__attribute__((weak)) long
fd_bundle_now( fd_bundle_tile_t const * ctx ) {
  (void)ctx;
  return g_clock;
}

static fd_wksp_t * wksp;

/* Test that packets and bundles get forwarded correctly to Firedancer
   components. */

/* fd_bundle_client_step flushes frame_tx to the socket in the same
   step; read the transmitted bytes back from the mock peer. */

static fd_h2_rbuf_t *
wire_rx( test_bundle_env_t * env ) {
  static uchar        wire_buf[ 65536 ];
  static fd_h2_rbuf_t wire[1];
  fd_h2_rbuf_init( wire, wire_buf, sizeof(wire_buf) );
  uchar tmp[ 4096 ];
  for(;;) {
    long n = recv( env->server_sock, tmp, sizeof(tmp), MSG_DONTWAIT );
    if( n<=0L ) break;
    fd_h2_rbuf_push( wire, tmp, (ulong)n );
  }
  return wire;
}

FD_UNIT_TEST( backoff_does_not_sleep ) {
  test_bundle_env_t env[1]; test_bundle_env_create( env, wksp );
  fd_bundle_tile_t * state = env->state;
  state->jito->grpc.sock.fd            = -1;
  state->jito->grpc.sock.connected     = 0;
  state->jito->grpc.sock.backoff_until = g_clock + (long)1e9;

  int  charge_busy = 0;
  long t0          = fd_log_wallclock();
  fd_bundle_client_step( state->jito, &charge_busy );
  long elapsed     = fd_log_wallclock() - t0;

  FD_TEST( !charge_busy );
  FD_TEST( elapsed < (long)100e6 );
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )==state->jito->grpc.sock.backoff_until );

  test_bundle_env_destroy( env );
}

FD_UNIT_TEST( maintenance_deadlines_require_ready_request ) {
  test_bundle_env_t env[1]; test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn_empty( env );
  fd_bundle_tile_t * state = env->state;
  test_bundle_env_mock_h2_hs( state );
  state->jito->grpc.keepalive->ts_next_tx = g_clock-1L;
  state->jito->builder.avail = 1;
  state->jito->builder.valid_until = g_clock-1L;
  state->jito->grpc.sock.conn_deadline = g_clock+1000L;

  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )<g_clock );
  state->jito->grpc.grpc_client->h2_hs_done = 0;
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )==state->jito->grpc.sock.conn_deadline );
  state->jito->grpc.grpc_client->h2_hs_done = 1;

  uchar byte = 0;
  fd_h2_rbuf_push( state->jito->grpc.grpc_client->frame_tx, &byte, 1UL );
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )>g_clock );
  fd_h2_rbuf_skip( state->jito->grpc.grpc_client->frame_tx, 1UL );

  state->jito->auther.needs_poll = 1;
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )>g_clock );
  state->jito->auther.needs_poll = 0;
  state->jito->auther.has_token = 0;
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )>g_clock );
  state->jito->auther.has_token = 1;
  state->jito->auther.access_expires_at = g_clock;
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )>g_clock );
  state->jito->auther.access_expires_at = LONG_MAX;
  state->jito->auther.state = FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE;
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )<g_clock );
  state->jito->auther.state = FD_BUNDLE_AUTH_STATE_DONE_WAIT;

  state->jito->grpc.sock.backoff_until = g_clock+500L;
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )==state->jito->grpc.sock.backoff_until );
  state->jito->grpc.keepalive->inflight = 1;
  state->jito->grpc.keepalive->ts_deadline = g_clock+100L;
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )==state->jito->grpc.keepalive->ts_deadline );
  state->jito->grpc.keepalive->inflight = 0;
  state->jito->grpc.sock.backoff_until = 0L;

  state->jito->builder.valid_until = LONG_MAX;
  fd_grpc_client_h2_conn( state->jito->grpc.grpc_client )->flags = FD_H2_CONN_FLAGS_WAIT_SETTINGS_ACK_0;
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )>g_clock );
  fd_grpc_client_h2_conn( state->jito->grpc.grpc_client )->flags = 0U;
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )==state->jito->grpc.keepalive->ts_next_tx );

  state->jito->grpc.keepalive->ts_next_tx = LONG_MAX;
  state->jito->auther.refresh_at     = g_clock-1L;
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )==state->jito->auther.refresh_at );
  fd_h2_rbuf_push( state->jito->grpc.grpc_client->frame_tx, &byte, 1UL );
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )>g_clock );
  fd_h2_rbuf_skip( state->jito->grpc.grpc_client->frame_tx, 1UL );
  state->jito->auther.state = FD_BUNDLE_AUTH_STATE_WAIT_REFRESH;
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )>g_clock );
  state->jito->auther.reauth_at = g_clock+50L;
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )==state->jito->auther.reauth_at );
  test_bundle_env_destroy( env );
}

FD_UNIT_TEST( bundle_rx ) {
  test_bundle_env_t env[1]; test_bundle_env_create( env, wksp );
  fd_bundle_tile_t * state = env->state;

  /* A SubscribePacketsResponse message with 2 packets included. The
     first packet is 1 byte { 0x48 }, the second packet is 2 bytes
     {0x48, 0x48}.

     message SubscribePacketsResponse {
      shared.Header header = 1;
      packet.PacketBatch batch = 2;
    }
  */
  static uchar subscribe_packets_msg[] = {
    0x12, 0x13, 0x0a, 0x07, 0x0a, 0x01, 0x48, 0x12,
    0x02, 0x08, 0x01, 0x0a, 0x08, 0x0a, 0x02, 0x48,
    0x48, 0x12, 0x02, 0x08, 0x02
  };
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito,
      subscribe_packets_msg, sizeof(subscribe_packets_msg),
      FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets
  );

  FD_TEST( published_txn_cnt( env )==2UL );

  state->jito->builder.avail = 1;

  fd_bundle_client_grpc_callbacks.rx_msg( state->jito,
      test_bundle_response, test_bundle_response_sz,
      FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles
  );

  FD_TEST( published_txn_cnt( env )>2UL );

  test_bundle_env_destroy( env );
}

FD_UNIT_TEST( bundle_rx_too_many_txns ) {
  test_bundle_env_t env[1]; test_bundle_env_create( env, wksp );
  fd_bundle_tile_t * state = env->state;

  /*
  Contains a single bundle with 6 transactions
  {
    "bundles": [
      {
        "bundle": {
          "header": null,
          "packets": [
            {
              "data": [
                72
              ],
              "meta": {
                "size": 1,
                "addr": "",
                "port": 0,
                "flags": null,
                "sender_stake": 0
              }
            },
            ...x5
          ]
        },
        "uuid": [0, 0, 0]
      }
    ]
  }
  */
  static uchar subscribe_bundles_msg_x5[] = {
    0x0a, 0x52, 0x0a, 0x4b, 0x1a, 0x0d, 0x0a, 0x01, 0x48, 0x12, 0x08,
    0x08, 0x01, 0x12, 0x00, 0x18, 0x00, 0x28, 0x00, 0x1a, 0x0d, 0x0a,
    0x01, 0x48, 0x12, 0x08, 0x08, 0x01, 0x12, 0x00, 0x18, 0x00, 0x28,
    0x00, 0x1a, 0x0d, 0x0a, 0x01, 0x48, 0x12, 0x08, 0x08, 0x01, 0x12,
    0x00, 0x18, 0x00, 0x28, 0x00, 0x1a, 0x0d, 0x0a, 0x01, 0x48, 0x12,
    0x08, 0x08, 0x01, 0x12, 0x00, 0x18, 0x00, 0x28, 0x00, 0x1a, 0x0d,
    0x0a, 0x01, 0x48, 0x12, 0x08, 0x08, 0x01, 0x12, 0x00, 0x18, 0x00,
    0x28, 0x00, 0x12, 0x03, 0x00, 0x00, 0x00
  };

  state->jito->builder.avail = 1;
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito,
      subscribe_bundles_msg_x5, sizeof(subscribe_bundles_msg_x5),
      FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles
  );

  FD_TEST( published_txn_cnt( env )==5UL );
  test_bundle_env_destroy( env );

  test_bundle_env_create( env, wksp );
  state = env->state;

  /* Same as above, now with 6 transactions. Should be a NOP */
  static uchar subscribe_bundles_msg_x6[] = {
    0x0a, 0x61, 0x0a, 0x5a, 0x1a, 0x0d, 0x0a, 0x01, 0x48, 0x12, 0x08,
    0x08, 0x01, 0x12, 0x00, 0x18, 0x00, 0x28, 0x00, 0x1a, 0x0d, 0x0a,
    0x01, 0x48, 0x12, 0x08, 0x08, 0x01, 0x12, 0x00, 0x18, 0x00, 0x28,
    0x00, 0x1a, 0x0d, 0x0a, 0x01, 0x48, 0x12, 0x08, 0x08, 0x01, 0x12,
    0x00, 0x18, 0x00, 0x28, 0x00, 0x1a, 0x0d, 0x0a, 0x01, 0x48, 0x12,
    0x08, 0x08, 0x01, 0x12, 0x00, 0x18, 0x00, 0x28, 0x00, 0x1a, 0x0d,
    0x0a, 0x01, 0x48, 0x12, 0x08, 0x08, 0x01, 0x12, 0x00, 0x18, 0x00,
    0x28, 0x00, 0x1a, 0x0d, 0x0a, 0x01, 0x48, 0x12, 0x08, 0x08, 0x01,
    0x12, 0x00, 0x18, 0x00, 0x28, 0x00, 0x12, 0x03, 0x00, 0x00, 0x00
  };

  state->jito->builder.avail = 1;
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito,
      subscribe_bundles_msg_x6, sizeof(subscribe_bundles_msg_x6),
      FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles
  );

  FD_TEST( state->metrics.bundle_received_cnt==0UL );
  FD_TEST( published_txn_cnt( env )==0UL );
  test_bundle_env_destroy( env );
}

/* Ensure forwarding of bundles stops when builder fee info is missing. */

FD_UNIT_TEST( bundle_no_builder_fee_info ) {
  test_bundle_env_t env[1]; test_bundle_env_create( env, wksp );
  fd_bundle_tile_t * state = env->state;
  state->jito->builder.avail = 0;

  /* Regular packets are always forwarded */
  static uchar subscribe_packets_msg[] = {
    0x12, 0x09, 0x0a, 0x07, 0x0a, 0x01, 0x48, 0x12,
    0x02, 0x08, 0x01
  };
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito,
      subscribe_packets_msg, sizeof(subscribe_packets_msg),
      FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets
  );
  FD_TEST( published_txn_cnt( env )==1UL );
  FD_TEST( state->metrics.packet_received_cnt          ==1UL );
  FD_TEST( state->metrics.missing_builder_info_fail_cnt==0UL );

  /* Bundles are no longer forwarded */

  fd_bundle_client_grpc_callbacks.rx_msg( state->jito,
      test_bundle_response, test_bundle_response_sz,
      FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles
  );
  FD_TEST( published_txn_cnt( env )==1UL );
  FD_TEST( state->metrics.bundle_received_cnt          ==0UL );
  FD_TEST( state->metrics.missing_builder_info_fail_cnt==1UL );

  test_bundle_env_destroy( env );
}

/* Ensure that the client reconnects (with a new TCP socket) if the
   server ends the stream */

FD_UNIT_TEST( bundle_stream_ended ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );

  fd_bundle_tile_t * state = env->state;
  fd_h2_rbuf_t * rbuf_tx = fd_grpc_client_rbuf_tx( state->jito->grpc.grpc_client );
  FD_TEST( rbuf_tx->hi_off==0UL );
  fd_grpc_resp_hdrs_t hdrs = {
    .h2_status   = 200,
    .grpc_status = FD_GRPC_STATUS_OK
  };
  FD_TEST( state->jito->grpc.defer_reset==0 );
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles, &hdrs );
  FD_TEST( state->jito->grpc.defer_reset==1 );

  test_bundle_env_destroy( env );
}

/* Same as above, but with hard stream resets */

FD_UNIT_TEST( bundle_stream_reset ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );

  fd_bundle_tile_t * state   = env->state;
  fd_grpc_client_t * client  = state->jito->grpc.grpc_client;
  fd_h2_conn_t *     h2_conn = fd_grpc_client_h2_conn( client );

  fd_grpc_h2_stream_t * stream = fd_grpc_client_stream_acquire( client, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles );
  FD_TEST( stream );
  stream->hdrs.h2_status     = 200;
  stream->hdrs.is_grpc_proto = 1;

  FD_TEST( state->jito->grpc.defer_reset==0 );
  fd_grpc_client_h2_callbacks.rst_stream( h2_conn, &stream->s, 0U, 1 );
  FD_TEST( state->jito->grpc.defer_reset==1 );

  test_bundle_env_destroy( env );
}

/* Test response header timeout */

FD_UNIT_TEST( bundle_header_timeout ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );

  fd_bundle_tile_t * state  = env->state;
  fd_grpc_client_t * client = state->jito->grpc.grpc_client;

  fd_grpc_h2_stream_t * stream = fd_grpc_client_stream_acquire( client, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles );
  FD_TEST( stream );
  stream->hdrs.h2_status        = 200;
  stream->hdrs.is_grpc_proto    = 1;
  stream->has_header_deadline   = 1;
  stream->header_deadline_nanos = 99L;

  /* FIXME ensure that receiving a header disarms the timeout */

  fd_grpc_client_service_streams( client, 100L );
  FD_TEST( state->jito->grpc.defer_reset==1 );

  test_bundle_env_destroy( env );
}

/* Test response timeout */

FD_UNIT_TEST( bundle_rx_end_timeout ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );

  fd_bundle_tile_t * state  = env->state;
  fd_grpc_client_t * client = state->jito->grpc.grpc_client;

  fd_grpc_h2_stream_t * stream = fd_grpc_client_stream_acquire( client, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles );
  FD_TEST( stream );
  stream->hdrs.h2_status        = 200;
  stream->hdrs.is_grpc_proto    = 1;
  stream->has_rx_end_deadline   = 1;
  stream->rx_end_deadline_nanos = 99L;

  fd_grpc_client_service_streams( client, 100L );
  FD_TEST( state->jito->grpc.defer_reset==1 );

  test_bundle_env_destroy( env );
}

/* Test ping timeout */

FD_UNIT_TEST( bundle_ping ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );

  fd_bundle_tile_t * state       = env->state;
  fd_grpc_client_t * grpc_client = state->jito->grpc.grpc_client;
  long const ts_ping_tx = g_clock;
  fd_keepalive_tx( state->jito->grpc.keepalive, state->rng, ts_ping_tx );
  state->jito->grpc.grpc_client->conn->ping_tx = 1;
  FD_TEST( state->jito->grpc.keepalive->inflight==1 );
  FD_TEST( !!state->jito->grpc.keepalive->ts_deadline );
  FD_TEST( state->jito->grpc.keepalive->ts_next_tx >= ts_ping_tx + (state->jito->grpc.keepalive->interval>>1) );
  FD_TEST( state->jito->grpc.keepalive->ts_last_tx==ts_ping_tx );
  FD_TEST( fd_keepalive_is_timeout( state->jito->grpc.keepalive, ts_ping_tx )==0 );
  FD_TEST( fd_keepalive_should_tx ( state->jito->grpc.keepalive, ts_ping_tx )==0 );

  /* PING ACK should update timer */
  g_clock += (long)10e6; /* 10ms passed */
  long const ts_ping_rx = g_clock;
  grpc_client->conn->ping_tx = 1;
  fd_h2_frame_hdr_t ping_ack_hdr = {
    .typlen = fd_h2_frame_typlen( FD_H2_FRAME_TYPE_PING, 8UL ),
    .flags  = FD_H2_FLAG_ACK
  };
  fd_h2_rbuf_push( grpc_client->frame_rx, &ping_ack_hdr, sizeof(fd_h2_frame_hdr_t) );
  ulong const ping_seq = 0UL;
  fd_h2_rbuf_push( grpc_client->frame_rx, &ping_seq, sizeof(ulong) );
  int charge_busy = 0;
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( fd_h2_rbuf_used_sz( grpc_client->frame_rx )==0UL );
  FD_TEST( grpc_client->conn->ping_tx == 0 );
  FD_TEST( state->jito->grpc.defer_reset==0 );
  FD_TEST( state->jito->grpc.keepalive->ts_last_tx==ts_ping_tx );
  FD_TEST( state->jito->grpc.keepalive->ts_last_rx==ts_ping_rx );
  FD_TEST( !state->jito->grpc.keepalive->inflight );
  FD_TEST( state->metrics.ping_ack_cnt==1UL );
  FD_TEST( state->jito->grpc.rtt->latest_rtt==10e6f );
  FD_TEST( fd_keepalive_is_timeout( state->jito->grpc.keepalive, ts_ping_rx )==0 );
  FD_TEST( fd_keepalive_should_tx ( state->jito->grpc.keepalive, ts_ping_rx )==0 );

  /* Test PING TX */
  g_clock = state->jito->grpc.keepalive->ts_next_tx;
  long const ts_ping_tx2 = g_clock;
  FD_TEST( fd_keepalive_is_timeout( state->jito->grpc.keepalive, ts_ping_tx2 )==0 );
  FD_TEST( fd_keepalive_should_tx ( state->jito->grpc.keepalive, ts_ping_tx2 )==1 );
  FD_TEST( state->jito->grpc.keepalive->inflight==0 );
  charge_busy = 0;
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->grpc.defer_reset==0 );
  FD_TEST( fd_keepalive_is_timeout( state->jito->grpc.keepalive, ts_ping_tx2 )==0 );
  FD_TEST( fd_keepalive_should_tx ( state->jito->grpc.keepalive, ts_ping_tx2 )==0 );
  FD_TEST( state->jito->grpc.keepalive->inflight==1 );
  FD_TEST( charge_busy==1 );
  FD_TEST( fd_h2_rbuf_used_sz( grpc_client->frame_tx )==0 ); /* flushed in-step */
  fd_h2_rbuf_t * wire = wire_rx( env );
  FD_TEST( fd_h2_rbuf_used_sz( wire )==sizeof(fd_h2_ping_t) );
  fd_h2_ping_t ping;
  fd_h2_rbuf_pop_copy( wire, &ping, sizeof(fd_h2_ping_t) );
  FD_TEST( ping.hdr.typlen==fd_h2_frame_typlen( FD_H2_FRAME_TYPE_PING, 8UL ) );
  FD_TEST( ping.hdr.flags==0 );
  FD_TEST( state->jito->grpc.keepalive->inflight==1 );
  charge_busy = 0;
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( charge_busy==0 );
  FD_TEST( fd_h2_rbuf_used_sz( grpc_client->frame_tx )==0 );

  /* Test timeout */
  g_clock = state->jito->grpc.keepalive->ts_deadline + 1L;
  long const ts_ping_timeout = g_clock;
  FD_TEST( fd_keepalive_is_timeout( state->jito->grpc.keepalive, ts_ping_timeout )==1 );

  /* Stepping should cause a reset due to timeout */
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->grpc.defer_reset==1 );

  test_bundle_env_destroy( env );
}

/* Check the client's behavior if an oversized message is received */

FD_UNIT_TEST( bundle_msg_oversized ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );

  fd_bundle_tile_t * state  = env->state;
  fd_grpc_client_t * client = state->jito->grpc.grpc_client;

  fd_grpc_h2_stream_t * stream = fd_grpc_client_stream_acquire( client, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles );
  FD_TEST( stream );
  stream->hdrs.h2_status     = 200;
  stream->hdrs.is_grpc_proto = 1;

  fd_h2_conn_t * h2_conn = fd_grpc_client_h2_conn( state->jito->grpc.grpc_client );
  fd_grpc_hdr_t hdr = {
    .compressed = 0,
    .msg_sz     = fd_uint_bswap( USHORT_MAX )
  };

  FD_TEST( state->jito->bundle_subscription_live );
  fd_grpc_client_h2_callbacks.data( h2_conn, &stream->s, &hdr, sizeof(fd_grpc_hdr_t), 0UL );
  FD_TEST( !state->jito->bundle_subscription_live );
  FD_TEST( state->jito->grpc.defer_reset );

  test_bundle_env_destroy( env );
}

/* Verify that the bundle client status is reported correctly */

FD_UNIT_TEST( bundle_client_status ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );
  fd_bundle_tile_t * state = env->state;
  fd_bundle_client_t jito_backup   = *state->jito;
  fd_grpc_client_t   client_backup = *state->jito->grpc.grpc_client;

  FD_TEST( fd_bundle_client_status( state->jito )==2 );
  state->jito->grpc.sock.connected = 0;
  FD_TEST( fd_bundle_client_status( state->jito )==0 );
  *state->jito = jito_backup;

  ushort const conn_dead_flags[] = {
    FD_H2_CONN_FLAGS_DEAD,
    FD_H2_CONN_FLAGS_SEND_GOAWAY
  };
  for( ulong i=0; i<sizeof(conn_dead_flags)/sizeof(ushort); i++ ) {
    FD_TEST( fd_bundle_client_status( state->jito )==2 );
    state->jito->grpc.grpc_client->conn->flags |= conn_dead_flags[ i ];
    FD_TEST( fd_bundle_client_status( state->jito )==0 );
    *state->jito->grpc.grpc_client = client_backup;
  }

  ushort const conn_prog_flags[] = {
    FD_H2_CONN_FLAGS_CLIENT_INITIAL,
    FD_H2_CONN_FLAGS_WAIT_SETTINGS_ACK_0,
    FD_H2_CONN_FLAGS_WAIT_SETTINGS_0,
    FD_H2_CONN_FLAGS_SERVER_INITIAL
  };
  for( ulong i=0; i<sizeof(conn_prog_flags)/sizeof(ushort); i++ ) {
    FD_TEST( fd_bundle_client_status( state->jito )==2 );
    state->jito->grpc.grpc_client->conn->flags |= conn_prog_flags[ i ];
    FD_TEST( fd_bundle_client_status( state->jito )==1 );
    *state->jito->grpc.grpc_client = client_backup;
  }

  for( int auth_state=0; auth_state<=FD_BUNDLE_AUTH_STATE_WAIT_REFRESH; auth_state++ ) {
    state->jito->auther.state     = auth_state;
    state->jito->auther.has_token = 0;
    FD_TEST( fd_bundle_client_status( state->jito )==1 );
    state->jito->auther.has_token         = 1;
    state->jito->auther.access_expires_at = g_clock;
    FD_TEST( fd_bundle_client_status( state->jito )==1 );
    state->jito->auther.access_expires_at = LONG_MAX;
    FD_TEST( fd_bundle_client_status( state->jito )==2 ); /* refreshing or re-authenticating without downtime */
  }
  state->jito->auther.state = FD_BUNDLE_AUTH_STATE_DONE_WAIT;

  FD_TEST( fd_bundle_client_status( state->jito )==2 );
  state->jito->builder.wait = 1;
  FD_TEST( fd_bundle_client_status( state->jito )==2 ); /* rotate builder info without downtime */
  state->jito->auther.state = FD_BUNDLE_AUTH_STATE_DONE_WAIT;

  FD_TEST( fd_bundle_client_status( state->jito )==2 );
  state->jito->builder.avail = 0;
  FD_TEST( fd_bundle_client_status( state->jito )==1 );
  *state->jito = jito_backup;

  FD_TEST( fd_bundle_client_status( state->jito )==2 );
  state->jito->packet_subscription_live = 0;
  FD_TEST( fd_bundle_client_status( state->jito )==1 );
  *state->jito = jito_backup;

  FD_TEST( fd_bundle_client_status( state->jito )==2 );
  state->jito->bundle_subscription_live = 0;
  FD_TEST( fd_bundle_client_status( state->jito )==1 );
  *state->jito = jito_backup;

  FD_TEST( fd_bundle_client_status( state->jito )==2 );
  state->jito->grpc.keepalive->inflight     = 1;
  state->jito->grpc.keepalive->ts_deadline -= g_clock-1L;
  FD_TEST( fd_bundle_client_status( state->jito )==0 );
  *state->jito = jito_backup;

  FD_TEST( fd_bundle_client_status( state->jito )==2 );
  state->jito->grpc.grpc_client->h2_hs_done = 0;
  FD_TEST( fd_bundle_client_status( state->jito )==1 );
  *state->jito->grpc.grpc_client = client_backup;

  test_bundle_env_destroy( env );
}

/* Verify that reset clears everything */

FD_UNIT_TEST( bundle_client_reset ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );
  fd_bundle_tile_t * state = env->state;

  FD_TEST( state->jito->grpc.sock.fd!=-1 );
  FD_TEST( state->jito->grpc.sock.connected==1 );
  FD_TEST( state->jito->grpc.defer_reset==0 );
  FD_TEST( state->jito->builder.avail==1 );
  FD_TEST( state->jito->builder.wait==0 );
  FD_TEST( state->jito->packet_subscription_live==1 );
  FD_TEST( state->jito->packet_subscription_wait==0 );
  FD_TEST( state->jito->bundle_subscription_live==1 );
  FD_TEST( state->jito->bundle_subscription_wait==0 );
  FD_TEST( state->jito->grpc.rtt->is_rtt_valid==0 );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_DONE_WAIT );
  FD_TEST( state->jito->auther.needs_poll==0 );
  FD_TEST( state->jito->auther.has_token==1 );
  FD_TEST( state->jito->grpc.grpc_client->h2_hs_done==1 );
  FD_TEST( state->jito->grpc.grpc_client->stream_cnt==2 );

  fd_memset( state->jito->grpc.tls_conn, 0xa5, sizeof(*state->jito->grpc.tls_conn) );
  fd_memset( state->jito->grpc.tls->kex_private_key, 0xa5, 32UL );
  fd_bundle_client_reset( state->jito );
  static uchar const zero_conn[ sizeof(fd_tlsrec_conn_t) ] = {0};
  static uchar const zero_key[ 32 ] = {0};
  FD_TEST( 0==memcmp( state->jito->grpc.tls_conn, zero_conn, sizeof(zero_conn) ) );
  FD_TEST( 0==memcmp( state->jito->grpc.tls->kex_private_key, zero_key, sizeof(zero_key) ) );

  FD_TEST( state->jito->grpc.sock.fd==-1 );
  FD_TEST( state->jito->grpc.sock.connected==0 );
  FD_TEST( state->jito->grpc.defer_reset==0 );
  FD_TEST( state->jito->builder.avail==0 );
  FD_TEST( state->jito->builder.wait==0 );
  FD_TEST( state->jito->packet_subscription_live==0 );
  FD_TEST( state->jito->packet_subscription_wait==0 );
  FD_TEST( state->jito->bundle_subscription_live==0 );
  FD_TEST( state->jito->bundle_subscription_wait==0 );
  FD_TEST( state->jito->grpc.rtt->is_rtt_valid==0 );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
  FD_TEST( state->jito->auther.needs_poll==1 );
  FD_TEST( state->jito->auther.has_token==0 );
  FD_TEST( state->jito->auther.inflight_req_ctx==0UL );
  FD_TEST( state->jito->auther.has_pending==0 );
  FD_TEST( state->jito->grpc.grpc_client->h2_hs_done==0 );
  FD_TEST( state->jito->grpc.grpc_client->stream_cnt==0 );

  test_bundle_env_destroy( env );
}

/* Utility to parse a request header */

static void
expect_h2_hdr( fd_h2_rbuf_t *       rbuf,
               ulong                stream_id,
               char const * const * pstr ) {
  fd_h2_frame_hdr_t frame_hdr;
  FD_TEST( fd_h2_rbuf_used_sz( rbuf )>=sizeof(fd_h2_frame_hdr_t) );
  fd_h2_rbuf_pop_copy( rbuf, &frame_hdr, sizeof(fd_h2_frame_hdr_t) );
  FD_TEST( fd_h2_frame_type( frame_hdr.typlen )==FD_H2_FRAME_TYPE_HEADERS );
  FD_TEST( fd_uint_bswap( frame_hdr.r_stream_id )==stream_id );
  FD_TEST( frame_hdr.flags==FD_H2_FLAG_END_HEADERS );

  uchar frame_body[ 512 ];
  ulong frame_sz = fd_h2_frame_length( frame_hdr.typlen );
  FD_TEST( fd_h2_rbuf_used_sz( rbuf )>=frame_sz );
  FD_TEST( fd_h2_rbuf_used_sz( rbuf )<=sizeof(frame_body) );
  fd_h2_rbuf_pop_copy( rbuf, frame_body, frame_sz );

  fd_hpack_rd_t hpack_rd[1];
  FD_TEST( fd_hpack_rd_init( hpack_rd, frame_body, frame_sz ) );

  while( *pstr ) {
    char const * exp_name = *(pstr++);
    char const * exp_val  = *(pstr++);
    fd_h2_hdr_t hdr;
    uchar scratch[ 128 ];
    uchar * pscratch = scratch;
    FD_TEST( !fd_hpack_rd_done( hpack_rd ) );
    FD_TEST( fd_hpack_rd_next( hpack_rd, &hdr, &pscratch, scratch+sizeof(scratch) )==FD_H2_SUCCESS );

    FD_LOG_DEBUG(( "Header: %.*s: %.*s",
                   (int)hdr.name_len,  hdr.name,
                   (int)hdr.value_len, hdr.value ));
    FD_TEST( hdr.name_len ==strlen( exp_name ) && 0==memcmp( hdr.name, exp_name, hdr.name_len  ) );
    FD_TEST( hdr.value_len==strlen( exp_val  ) && 0==memcmp( hdr.value, exp_val, hdr.value_len ) );
  }
  FD_TEST( fd_hpack_rd_done( hpack_rd ) );
}

/* Verify that the client requests builder fee info */

FD_UNIT_TEST( bundle_client_request_builder_fee_info ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );
  fd_bundle_tile_t * const state       = env->state;
  fd_grpc_client_t * const grpc_client = state->jito->grpc.grpc_client;

  /* Client should request new builder info */
  state->jito->builder.avail = 0;
  FD_TEST( state->jito->builder.wait==0 );

  /* But it's blocked on stream count ... */
  FD_TEST( fd_grpc_client_request_is_blocked( state->jito->grpc.grpc_client )==0 );
  FD_TEST( state->jito->grpc.grpc_client->stream_cnt==2 );
  state->jito->grpc.grpc_client->conn->peer_settings.max_concurrent_streams = 2;
  FD_TEST( fd_grpc_client_request_is_blocked( state->jito->grpc.grpc_client )==1 );
  int charge_busy = 0;
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->builder.wait==0 );

  /* Unblock it ... */
  state->jito->grpc.grpc_client->conn->peer_settings.max_concurrent_streams = 3;
  FD_TEST( fd_grpc_client_request_is_blocked( state->jito->grpc.grpc_client )==0 );
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->builder.wait==1 );

  /* Get newly created stream */
  FD_TEST( !grpc_client->request_stream ); /* request instantly flushed */
  ulong const stream_id = state->jito->grpc.grpc_client->stream_ids[ 2 ];
  fd_grpc_h2_stream_t * stream = &state->jito->grpc.grpc_client->stream_pool[ 2 ];
  FD_TEST( stream->s.stream_id==stream_id );
  FD_TEST( stream->request_ctx==FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo );

  /* Request header */
  char const * const hdrs[] = {
    ":method",      "POST",
    ":scheme",      "https",
    ":path",        "/block_engine.BlockEngineValidator/GetBlockBuilderFeeInfo",
    "te",           "trailers",
    "content-type", "application/grpc+proto",
    "user-agent",   "grpc-firedancer/0.0.0",
    NULL
  };
  fd_h2_rbuf_t * wire = wire_rx( env );
  expect_h2_hdr( wire, stream_id, hdrs );

  /* Request body */
  fd_h2_frame_hdr_t frame_hdr;
  FD_TEST( fd_h2_rbuf_used_sz( wire )>=sizeof(fd_h2_frame_hdr_t) );
  fd_h2_rbuf_pop_copy( wire, &frame_hdr, sizeof(fd_h2_frame_hdr_t) );
  FD_TEST( fd_h2_frame_type( frame_hdr.typlen )==FD_H2_FRAME_TYPE_DATA );
  FD_TEST( fd_h2_frame_length( frame_hdr.typlen )==5UL );
  FD_TEST( fd_uint_bswap( frame_hdr.r_stream_id )==stream_id );
  FD_TEST( frame_hdr.flags==FD_H2_FLAG_END_STREAM );
  fd_grpc_hdr_t grpc_hdr;
  FD_TEST( fd_h2_rbuf_used_sz( wire )>=sizeof(fd_grpc_hdr_t) );
  fd_h2_rbuf_pop_copy( wire, &grpc_hdr, sizeof(fd_grpc_hdr_t) );
  FD_TEST( grpc_hdr.compressed==0 );
  FD_TEST( grpc_hdr.msg_sz==0 );

  /* Inject a response */
  fd_bundle_client_grpc_callbacks.rx_start( state->jito, FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo );

  uchar prev_builder_pubkey[ 32 ];
  for( ulong i=0UL; i<sizeof(prev_builder_pubkey); i++ ) prev_builder_pubkey[ i ] = (uchar)( i + 1U );
  fd_memcpy( state->jito->builder.pubkey, prev_builder_pubkey, sizeof(prev_builder_pubkey) );
  uchar prev_builder_commission = 11U;
  state->jito->builder.commission = prev_builder_commission;
  long prev_builder_valid_until = 123456789L;
  state->jito->builder.valid_until = prev_builder_valid_until;

  /* Protobuf encoder util */
  uchar pb_buf[ 128 ];
  ulong pb_sz = 0UL;
  struct {
    char  pubkey[ FD_BASE58_ENCODED_32_SZ ];
    ulong commission;
  } resp = {0};
#define ENCODE_MSG() do { \
    fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, pb_buf, sizeof(pb_buf) ); \
    FD_TEST( fd_pb_push_cstr  ( enc, 1U, resp.pubkey     ) ); \
    FD_TEST( fd_pb_push_uint64( enc, 2U, resp.commission ) ); \
    pb_sz = fd_pb_encoder_out_sz( enc ); \
  } while(0)

  /* Invalid Base58 and decoded zero keys leave metadata unavailable. */
  char const * invalid_pubkeys[] = { "hello", "11111111111111111111111111111111" };
  resp.commission = 2;
  for( ulong i=0UL; i<2UL; i++ ) {
    strcpy( resp.pubkey, invalid_pubkeys[i] );
    ENCODE_MSG();
    fd_bundle_client_grpc_callbacks.rx_msg( state->jito, pb_buf, pb_sz, FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo );
    FD_TEST( state->jito->builder.avail==0 && state->jito->builder.wait==1 );
    FD_TEST( state->jito->builder.commission==prev_builder_commission );
    FD_TEST( fd_memeq( state->jito->builder.pubkey, prev_builder_pubkey, sizeof(prev_builder_pubkey) ) );
    FD_TEST( state->jito->builder.valid_until==prev_builder_valid_until );
  }

  /* Invalid commission */
  uchar const pubkey[32] = { 1,2,3,4,5 };
  fd_base58_encode_32( pubkey, NULL, resp.pubkey );
  resp.commission = 101;
  ENCODE_MSG();
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito, pb_buf, pb_sz, FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo );
  FD_TEST( state->jito->builder.avail==0 );
  FD_TEST( state->jito->builder.wait==1 ); /* retry ... */
  FD_TEST( state->jito->builder.commission==prev_builder_commission );
  FD_TEST( 0==memcmp( state->jito->builder.pubkey, prev_builder_pubkey, sizeof(prev_builder_pubkey) ) );
  FD_TEST( state->jito->builder.valid_until==prev_builder_valid_until );

  /* Valid response */
  resp.commission = 2;
  ENCODE_MSG();
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito, pb_buf, pb_sz, FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo );
  FD_TEST( state->jito->builder.avail==1 );
  FD_TEST( state->jito->builder.wait==1 );
  FD_TEST( state->jito->builder.commission==2U );
  uchar decoded_builder_pubkey[ 32 ];
  FD_TEST( fd_base58_decode_32( resp.pubkey, decoded_builder_pubkey ) );
  FD_TEST( 0==memcmp( state->jito->builder.pubkey, decoded_builder_pubkey, sizeof(decoded_builder_pubkey) ) );
  FD_TEST( state->jito->builder.valid_until!=prev_builder_valid_until );

  /* Preserve the last valid metadata when a later response has a zero
     key, just as for an invalid Base58 response. */
  long valid_until = state->jito->builder.valid_until;
  strcpy( resp.pubkey, "11111111111111111111111111111111" );
  resp.commission = 3;
  ENCODE_MSG();
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito, pb_buf, pb_sz, FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo );
  FD_TEST( state->jito->builder.avail==1 && state->jito->builder.wait==1 );
  FD_TEST( state->jito->builder.commission==2U );
  FD_TEST( fd_memeq( state->jito->builder.pubkey, decoded_builder_pubkey, sizeof(decoded_builder_pubkey) ) );
  FD_TEST( state->jito->builder.valid_until==valid_until );
  fd_base58_encode_32( prev_builder_pubkey, NULL, resp.pubkey );
  ENCODE_MSG();
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito, pb_buf, pb_sz, FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo );
  FD_TEST( state->jito->builder.avail==1 && state->jito->builder.commission==3U );
  FD_TEST( fd_memeq( state->jito->builder.pubkey, prev_builder_pubkey, sizeof(prev_builder_pubkey) ) );

  /* End stream */
  fd_grpc_resp_hdrs_t grpc_resp_hdrs = {
    .h2_status   = 200,
    .grpc_status = FD_GRPC_STATUS_OK
  };
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo, &grpc_resp_hdrs );
  FD_TEST( state->jito->builder.wait==0 );

#undef ENCODE_MSG

  test_bundle_env_destroy( env );
}

/* Verify that the client subscribes to packets */

FD_UNIT_TEST( bundle_client_subscribe_packets ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );
  fd_bundle_tile_t * const state       = env->state;
  fd_grpc_client_t * const grpc_client = state->jito->grpc.grpc_client;

  state->jito->packet_subscription_live = 0;
  FD_TEST( state->jito->packet_subscription_wait==0 );

  /* But it's blocked on stream count ... */
  FD_TEST( fd_grpc_client_request_is_blocked( state->jito->grpc.grpc_client )==0 );
  FD_TEST( state->jito->grpc.grpc_client->stream_cnt==2 );
  state->jito->grpc.grpc_client->conn->peer_settings.max_concurrent_streams = 2;
  FD_TEST( fd_grpc_client_request_is_blocked( state->jito->grpc.grpc_client )==1 );
  int charge_busy = 0;
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->packet_subscription_wait==0 );

  /* Unblock it ... */
  state->jito->grpc.grpc_client->conn->peer_settings.max_concurrent_streams = 3;
  FD_TEST( fd_grpc_client_request_is_blocked( state->jito->grpc.grpc_client )==0 );
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->packet_subscription_wait==1 );

  /* Get newly created stream */
  FD_TEST( !grpc_client->request_stream ); /* request instantly flushed */
  ulong const stream_id = state->jito->grpc.grpc_client->stream_ids[ 2 ];
  fd_grpc_h2_stream_t * stream = &state->jito->grpc.grpc_client->stream_pool[ 2 ];
  FD_TEST( stream->s.stream_id==stream_id );
  FD_TEST( stream->request_ctx==FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets );

  /* Request header */
  char const * const hdrs[] = {
    ":method",      "POST",
    ":scheme",      "https",
    ":path",        "/block_engine.BlockEngineValidator/SubscribePackets",
    "te",           "trailers",
    "content-type", "application/grpc+proto",
    "user-agent",   "grpc-firedancer/0.0.0",
    NULL
  };
  fd_h2_rbuf_t * wire = wire_rx( env );
  expect_h2_hdr( wire, stream_id, hdrs );

  /* Request body */
  fd_h2_frame_hdr_t frame_hdr;
  FD_TEST( fd_h2_rbuf_used_sz( wire )>=sizeof(fd_h2_frame_hdr_t) );
  fd_h2_rbuf_pop_copy( wire, &frame_hdr, sizeof(fd_h2_frame_hdr_t) );
  FD_TEST( fd_h2_frame_type( frame_hdr.typlen )==FD_H2_FRAME_TYPE_DATA );
  FD_TEST( fd_h2_frame_length( frame_hdr.typlen )==5UL );
  FD_TEST( fd_uint_bswap( frame_hdr.r_stream_id )==stream_id );
  FD_TEST( frame_hdr.flags==FD_H2_FLAG_END_STREAM );
  fd_grpc_hdr_t grpc_hdr;
  FD_TEST( fd_h2_rbuf_used_sz( wire )>=sizeof(fd_grpc_hdr_t) );
  fd_h2_rbuf_pop_copy( wire, &grpc_hdr, sizeof(fd_grpc_hdr_t) );
  FD_TEST( grpc_hdr.compressed==0 );
  FD_TEST( grpc_hdr.msg_sz==0 );

  /* Inject a response */
  FD_TEST( state->jito->packet_subscription_wait==1 );
  fd_bundle_client_grpc_callbacks.rx_start( state->jito, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets );
  FD_TEST( state->jito->packet_subscription_wait==0 );

  test_bundle_env_destroy( env );
}

/* Verify that the client subscribes to bundles */

FD_UNIT_TEST( bundle_client_subscribe_bundles ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );
  fd_bundle_tile_t * const state       = env->state;
  fd_grpc_client_t * const grpc_client = state->jito->grpc.grpc_client;

  state->jito->bundle_subscription_live = 0;
  FD_TEST( state->jito->bundle_subscription_wait==0 );

  /* But it's blocked on stream count ... */
  FD_TEST( fd_grpc_client_request_is_blocked( state->jito->grpc.grpc_client )==0 );
  FD_TEST( state->jito->grpc.grpc_client->stream_cnt==2 );
  state->jito->grpc.grpc_client->conn->peer_settings.max_concurrent_streams = 2;
  FD_TEST( fd_grpc_client_request_is_blocked( state->jito->grpc.grpc_client )==1 );
  int charge_busy = 0;
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->bundle_subscription_wait==0 );

  /* Unblock it ... */
  state->jito->grpc.grpc_client->conn->peer_settings.max_concurrent_streams = 3;
  FD_TEST( fd_grpc_client_request_is_blocked( state->jito->grpc.grpc_client )==0 );
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->bundle_subscription_wait==1 );

  /* Get newly created stream */
  FD_TEST( !grpc_client->request_stream ); /* request instantly flushed */
  ulong const stream_id = state->jito->grpc.grpc_client->stream_ids[ 2 ];
  fd_grpc_h2_stream_t * stream = &state->jito->grpc.grpc_client->stream_pool[ 2 ];
  FD_TEST( stream->s.stream_id==stream_id );
  FD_TEST( stream->request_ctx==FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles );

  /* Request header */
  char const * const hdrs[] = {
    ":method",      "POST",
    ":scheme",      "https",
    ":path",        "/block_engine.BlockEngineValidator/SubscribeBundles",
    "te",           "trailers",
    "content-type", "application/grpc+proto",
    "user-agent",   "grpc-firedancer/0.0.0",
    NULL
  };
  fd_h2_rbuf_t * wire = wire_rx( env );
  expect_h2_hdr( wire, stream_id, hdrs );

  /* Request body */
  fd_h2_frame_hdr_t frame_hdr;
  FD_TEST( fd_h2_rbuf_used_sz( wire )>=sizeof(fd_h2_frame_hdr_t) );
  fd_h2_rbuf_pop_copy( wire, &frame_hdr, sizeof(fd_h2_frame_hdr_t) );
  FD_TEST( fd_h2_frame_type( frame_hdr.typlen )==FD_H2_FRAME_TYPE_DATA );
  FD_TEST( fd_h2_frame_length( frame_hdr.typlen )==5UL );
  FD_TEST( fd_uint_bswap( frame_hdr.r_stream_id )==stream_id );
  FD_TEST( frame_hdr.flags==FD_H2_FLAG_END_STREAM );
  fd_grpc_hdr_t grpc_hdr;
  FD_TEST( fd_h2_rbuf_used_sz( wire )>=sizeof(fd_grpc_hdr_t) );
  fd_h2_rbuf_pop_copy( wire, &grpc_hdr, sizeof(fd_grpc_hdr_t) );
  FD_TEST( grpc_hdr.compressed==0 );
  FD_TEST( grpc_hdr.msg_sz==0 );

  /* Inject a response */
  FD_TEST( state->jito->bundle_subscription_wait==1 );
  fd_bundle_client_grpc_callbacks.rx_start( state->jito, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles );
  FD_TEST( state->jito->bundle_subscription_wait==0 );

  test_bundle_env_destroy( env );
}

/* Encodes an auth.Token submessage */

static void
encode_auth_token( fd_pb_encoder_t * enc,
                   uint              field_id,
                   char const *      val,
                   long              expires_at ) {
  FD_TEST( fd_pb_submsg_open( enc, field_id ) );
  FD_TEST( fd_pb_push_cstr( enc, 1U, val ) ); /* value */
  FD_TEST( fd_pb_submsg_open( enc, 2U ) ); /* expires_at_utc */
  FD_TEST( fd_pb_push_int64( enc, 1U, expires_at/(long)1e9 ) ); /* seconds */
  FD_TEST( fd_pb_submsg_close( enc ) );
  FD_TEST( fd_pb_submsg_close( enc ) );
}

/* Encodes a GenerateAuthTokensResponse with tokens "AT1" and "RT1" */

static ulong
encode_auth_tokens_response( uchar * payload_buf,
                             ulong   payload_buf_sz,
                             long    access_expires_at,
                             long    refresh_expires_at ) {
  fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, payload_buf, payload_buf_sz );
  encode_auth_token( enc, 1U, "AT1", access_expires_at  ); /* access_token */
  encode_auth_token( enc, 2U, "RT1", refresh_expires_at ); /* refresh_token */
  return fd_pb_encoder_out_sz( enc );
}

/* Helper to install tokens via a GenerateAuthTokens rx_msg + OK rx_end */

static void
complete_auth_tokens( fd_bundle_tile_t * state,
                      uchar const *      pb_buf,
                      ulong              pb_sz ) {
  ulong req_ctx = fd_bundle_client_req_ctx( FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens, ++state->jito->auther.req_seq );
  state->jito->auther.state            = FD_BUNDLE_AUTH_STATE_WAIT_TOKENS;
  state->jito->auther.inflight_req_ctx = req_ctx;
  state->jito->auther.has_pending      = 0;
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito, pb_buf, pb_sz, req_ctx );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_WAIT_TOKENS );
  FD_TEST( state->jito->auther.has_pending==1 );
  fd_grpc_resp_hdrs_t ok_hdrs = {
    .h2_status   = 200,
    .grpc_status = FD_GRPC_STATUS_OK
  };
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, req_ctx, &ok_hdrs );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_DONE_WAIT );
  FD_TEST( state->jito->auther.has_token==1 );
  FD_TEST( state->jito->auther.has_pending==0 );
  FD_TEST( state->jito->auther.inflight_req_ctx==0UL );
}

/* Verify that the client refreshes the access token */

FD_UNIT_TEST( bundle_client_refresh_token ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );
  fd_bundle_tile_t * const state       = env->state;
  fd_grpc_client_t * const grpc_client = state->jito->grpc.grpc_client;
  state->jito->builder.valid_until = LONG_MAX;
  state->jito->grpc.keepalive->ts_next_tx    = LONG_MAX;
  int charge_busy = 0;

  /* Access token expires in 1h, refresh token in 24h */
  long const t0 = (long)1000e9;
  g_clock = t0;
  uchar pb_buf[ 256 ];
  ulong pb_sz = encode_auth_tokens_response( pb_buf, sizeof(pb_buf), t0+(long)3600e9, t0+(long)86400e9 );
  complete_auth_tokens( state, pb_buf, pb_sz );

  /* Refresh halfway to expiry */
  FD_TEST( fd_bundle_client_next_deadline( state->jito, t0 )==t0+(long)1800e9 );
  g_clock = t0+(long)1800e9;
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_WAIT_REFRESH );

  /* The passed refresh_at must not keep the tile awake */
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )>g_clock );

  /* Get newly created stream */
  FD_TEST( grpc_client->stream_cnt==3 );
  fd_grpc_h2_stream_t * stream = &grpc_client->stream_pool[ 2 ];
  FD_TEST( stream->s.stream_id==grpc_client->stream_ids[ 2 ] );
  FD_TEST( fd_bundle_client_req_kind( stream->request_ctx )==FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken );
  FD_TEST( stream->request_ctx==state->jito->auther.inflight_req_ctx );
  ulong const refresh_req_ctx = stream->request_ctx;

  /* Request header */
  char const * const hdrs[] = {
    ":method",      "POST",
    ":scheme",      "https",
    ":path",        "/auth.AuthService/RefreshAccessToken",
    "te",           "trailers",
    "content-type", "application/grpc+proto",
    "user-agent",   "grpc-firedancer/0.0.0",
    NULL
  };
  fd_h2_rbuf_t * wire = wire_rx( env );
  expect_h2_hdr( wire, stream->s.stream_id, hdrs );

  /* Other requests go out while the refresh is in flight, and no
     second refresh does */
  state->jito->builder.valid_until = g_clock-1L;
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->builder.wait==1 );
  FD_TEST( grpc_client->stream_cnt==4 );
  fd_grpc_client_stream_release( grpc_client, grpc_client->streams[ 3 ] );

  /* Inject a response message; token must stay staged until OK rx_end */
  long const t1 = g_clock;
  fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, pb_buf, sizeof(pb_buf) );
  encode_auth_token( enc, 1U, "AT2", t1+(long)3600e9 ); /* access_token */
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito, pb_buf, fd_pb_encoder_out_sz( enc ), refresh_req_ctx );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_WAIT_REFRESH );
  FD_TEST( state->jito->auther.access_token_sz==3 && fd_memeq( state->jito->auther.access_token, "AT1", 3UL ) );

  /* Complete with OK trailers: AT2 is installed */
  fd_grpc_resp_hdrs_t ok_hdrs = {
    .h2_status   = 200,
    .grpc_status = FD_GRPC_STATUS_OK
  };
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, refresh_req_ctx, &ok_hdrs );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_DONE_WAIT );
  FD_TEST( state->jito->auther.access_token_sz==3 && fd_memeq( state->jito->auther.access_token, "AT2", 3UL ) );

  /* The next refresh waits for half the new token's lifetime */
  g_clock = t1+(long)1800e9-1L;
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_DONE_WAIT );

  test_bundle_env_destroy( env );
}

/* Verify that the client re-authenticates before the refresh token
   expires, keeping connected status and maintenance active until the
   old access token expires or is rejected. */

FD_UNIT_TEST( bundle_client_reauth ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );
  fd_bundle_tile_t * const state       = env->state;
  fd_grpc_client_t * const grpc_client = state->jito->grpc.grpc_client;
  state->jito->builder.valid_until = LONG_MAX;
  state->jito->grpc.keepalive->ts_next_tx    = LONG_MAX;
  int charge_busy = 0;

  /* Refresh token expires in 30m, before the access token needs a
     refresh */
  long const t0 = (long)1000e9;
  g_clock = t0;
  uchar pb_buf[ 256 ];
  ulong pb_sz = encode_auth_tokens_response( pb_buf, sizeof(pb_buf), t0+(long)3600e9, t0+(long)1800e9 );
  complete_auth_tokens( state, pb_buf, pb_sz );

  /* Re-authenticate halfway to the refresh token's expiry */
  FD_TEST( fd_bundle_client_next_deadline( state->jito, t0 )==t0+(long)900e9 );
  g_clock = t0+(long)900e9-1L;
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_DONE_WAIT );
  g_clock = t0+(long)900e9;
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
  FD_TEST( fd_bundle_client_status( state->jito )==FD_BUNDLE_STATE_CONNECTED );
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE );
  FD_TEST( fd_bundle_client_status( state->jito )==FD_BUNDLE_STATE_CONNECTED );
  FD_TEST( grpc_client->stream_cnt==3 );
  FD_TEST( grpc_client->stream_pool[ 2 ].s.stream_id==grpc_client->stream_ids[ 2 ] );
  FD_TEST( fd_bundle_client_req_kind( grpc_client->stream_pool[ 2 ].request_ctx )==FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge );
  ulong const chal_req_ctx = grpc_client->stream_pool[ 2 ].request_ctx;

  /* The current access token stays in use and maintenance continues
     while re-authentication is in flight */
  FD_TEST( state->jito->auther.access_token_sz==3 && fd_memeq( state->jito->auther.access_token, "AT1", 3UL ) );
  state->jito->builder.valid_until = g_clock-1L;
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )==state->jito->builder.valid_until );
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->builder.wait==1 );
  FD_TEST( grpc_client->stream_cnt==4 );
  fd_grpc_client_stream_release( grpc_client, grpc_client->streams[ 3 ] );

  state->jito->grpc.keepalive->ts_next_tx = g_clock-1L;
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )==state->jito->grpc.keepalive->ts_next_tx );
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->grpc.keepalive->inflight==1 );
  state->jito->grpc.keepalive->inflight   = 0;
  state->jito->grpc.keepalive->ts_next_tx = LONG_MAX;

  /* Challenge retry preserves connected status while old token is valid */
  fd_grpc_resp_hdrs_t unavail_hdrs = {
    .h2_status   = 200,
    .grpc_status = FD_GRPC_STATUS_UNAVAILABLE
  };
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, chal_req_ctx, &unavail_hdrs );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
  FD_TEST( state->jito->auther.needs_poll==1 );
  FD_TEST( fd_bundle_client_status( state->jito )==FD_BUNDLE_STATE_CONNECTED );

  /* Once the old access token expires, status drops to CONNECTING and
     maintenance pauses until re-authentication completes */
  g_clock = t0+(long)3600e9;
  state->jito->auther.state      = FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE;
  state->jito->auther.needs_poll = 0;
  state->jito->grpc.sock.backoff_until     = 0L;
  state->jito->builder.wait = 0;
  FD_TEST( fd_bundle_client_status( state->jito )==FD_BUNDLE_STATE_CONNECTING );
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )>g_clock );
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->builder.wait==0 );

  /* If an app RPC gets UNAUTHENTICATED while reauth is in flight,
     the old token is invalidated immediately without clobbering the
     in-flight challenge */
  g_clock = t0+(long)1000e9;
  ulong const chal2_req_ctx = fd_bundle_client_req_ctx( FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge, ++state->jito->auther.req_seq );
  state->jito->auther.inflight_req_ctx = chal2_req_ctx;
  FD_TEST( fd_bundle_client_status( state->jito )==FD_BUNDLE_STATE_CONNECTED );
  fd_grpc_resp_hdrs_t unauth_hdrs = {
    .h2_status   = 200,
    .grpc_status = FD_GRPC_STATUS_UNAUTHENTICATED
  };
  ulong const token_gen = state->jito->auther.token_gen;
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, fd_bundle_client_req_ctx( FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo, token_gen-1UL ), &unauth_hdrs );
  FD_TEST( state->jito->auther.has_token==1 ); /* rejected token was already replaced */
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, fd_bundle_client_req_ctx( FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo, token_gen ), &unauth_hdrs );
  FD_TEST( state->jito->auther.has_token==0 );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE );
  FD_TEST( state->jito->auther.inflight_req_ctx==chal2_req_ctx );
  FD_TEST( fd_bundle_client_status( state->jito )==FD_BUNDLE_STATE_CONNECTING );

  test_bundle_env_destroy( env );
}

/* Verify that reauth_at remains active during WAIT_REFRESH and preempts
   an in-flight refresh before the access token expires. */

FD_UNIT_TEST( bundle_client_reauth_during_refresh ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );
  fd_bundle_tile_t * const state       = env->state;
  fd_grpc_client_t * const grpc_client = state->jito->grpc.grpc_client;
  state->jito->builder.valid_until = LONG_MAX;
  state->jito->grpc.keepalive->ts_next_tx    = LONG_MAX;
  int charge_busy = 0;

  /* 4s access token (refresh at +2s), 6s refresh token (reauth at +3s) */
  long const t0 = (long)1000e9;
  g_clock = t0;
  uchar pb_buf[ 256 ];
  ulong pb_sz = encode_auth_tokens_response( pb_buf, sizeof(pb_buf), t0+(long)4e9, t0+(long)6e9 );
  complete_auth_tokens( state, pb_buf, pb_sz );
  FD_TEST( fd_bundle_client_next_deadline( state->jito, t0 )==t0+(long)2e9 );

  /* Start refresh at +2s */
  g_clock = t0+(long)2e9;
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_WAIT_REFRESH );
  ulong const refresh_req_ctx = state->jito->auther.inflight_req_ctx;

  /* Elapsed refresh_at is suppressed, but reauth_at at +3s stays active */
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )==t0+(long)3e9 );

  /* At +3s, re-authentication replaces the refresh, even if there is no
     stream quota left */
  grpc_client->conn->peer_settings.max_concurrent_streams = 3U;
  FD_TEST( fd_grpc_client_request_is_blocked( grpc_client ) );
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )==t0+(long)3e9 );
  g_clock = t0+(long)3e9;
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
  FD_TEST( fd_bundle_client_status( state->jito )==FD_BUNDLE_STATE_CONNECTED );
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE );
  FD_TEST( grpc_client->stream_cnt==3 );
  FD_TEST( state->jito->packet_subscription_live==1 );
  ulong const chal_req_ctx = state->jito->auther.inflight_req_ctx;
  FD_TEST( fd_bundle_client_req_kind( chal_req_ctx )==FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge );

  /* Late callbacks from the superseded refresh are ignored */
  fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, pb_buf, sizeof(pb_buf) );
  encode_auth_token( enc, 1U, "AT_STALE", t0+(long)10e9 );
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito, pb_buf, fd_pb_encoder_out_sz( enc ), refresh_req_ctx );
  fd_grpc_resp_hdrs_t ok_hdrs = {
    .h2_status   = 200,
    .grpc_status = FD_GRPC_STATUS_OK
  };
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, refresh_req_ctx, &ok_hdrs );
  fd_grpc_resp_hdrs_t http_err_hdrs = { .h2_status = 503 };
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, refresh_req_ctx, &http_err_hdrs );
  fd_bundle_client_grpc_callbacks.rx_timeout( state->jito, refresh_req_ctx, FD_GRPC_DEADLINE_RX_END );
  FD_TEST( state->jito->grpc.defer_reset==0 );
  FD_TEST( state->jito->auther.has_token==1 );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE );
  FD_TEST( state->jito->auther.inflight_req_ctx==chal_req_ctx );
  FD_TEST( state->jito->auther.access_token_sz==3 && fd_memeq( state->jito->auther.access_token, "AT1", 3UL ) );

  test_bundle_env_destroy( env );
}

/* Verify that a server stream limit that only fits the subscriptions
   does not prevent token renewal */

FD_UNIT_TEST( bundle_client_refresh_stream_quota ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );
  fd_bundle_tile_t * const state       = env->state;
  fd_grpc_client_t * const grpc_client = state->jito->grpc.grpc_client;
  state->jito->builder.valid_until = LONG_MAX;
  state->jito->grpc.keepalive->ts_next_tx    = LONG_MAX;
  int charge_busy = 0;

  long const t0 = (long)1000e9;
  g_clock = t0;
  uchar pb_buf[ 256 ];
  ulong pb_sz = encode_auth_tokens_response( pb_buf, sizeof(pb_buf), t0+(long)3600e9, t0+(long)86400e9 );
  complete_auth_tokens( state, pb_buf, pb_sz );
  grpc_client->conn->peer_settings.max_concurrent_streams = 2U;
  FD_TEST( fd_grpc_client_request_is_blocked( grpc_client ) );
  FD_TEST( fd_bundle_client_next_deadline( state->jito, t0 )==t0+(long)1800e9 );

  /* A pending builder info request is about to free a stream */
  g_clock = t0+(long)1800e9;
  state->jito->builder.wait = 1;
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )>g_clock );
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->packet_subscription_live==1 );
  state->jito->builder.wait = 0;

  /* The packet subscription makes room for the refresh */
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )==g_clock );
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->packet_subscription_live==0 );
  FD_TEST( state->jito->bundle_subscription_live==1 );
  FD_TEST( grpc_client->stream_cnt==1 );
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_WAIT_REFRESH );
  FD_TEST( grpc_client->stream_cnt==2 );

  /* Packets are resubscribed once the refresh stream is gone */
  FD_TEST( fd_grpc_client_request_cancel( grpc_client, state->jito->auther.inflight_req_ctx )==1 );
  fd_bundle_client_step( state->jito, &charge_busy );
  fd_bundle_client_step( state->jito, &charge_busy );
  FD_TEST( state->jito->packet_subscription_wait==1 );
  FD_TEST( grpc_client->stream_cnt==2 );

  test_bundle_env_destroy( env );
}

/* Verify that a refresh that times out or fails with an HTTP error does
   not reset the connection while the access token is usable */

FD_UNIT_TEST( bundle_client_refresh_unanswered ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );
  fd_bundle_tile_t * const state = env->state;
  fd_grpc_resp_hdrs_t http_err_hdrs = { .h2_status = 503 };

  for( int timeout=0; timeout<2; timeout++ ) {
    for( int has_token=1; has_token>=0; has_token-- ) {
      ulong req_ctx = fd_bundle_client_req_ctx( FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken, ++state->jito->auther.req_seq );
      state->jito->auther.state             = FD_BUNDLE_AUTH_STATE_WAIT_REFRESH;
      state->jito->auther.inflight_req_ctx  = req_ctx;
      state->jito->auther.has_token         = (uint)has_token & 1U;
      state->jito->auther.access_expires_at = LONG_MAX;
      state->jito->grpc.defer_reset              = 0;
      state->jito->grpc.sock.backoff_until            = 0L;
      if( timeout ) fd_bundle_client_grpc_callbacks.rx_timeout( state->jito, req_ctx, FD_GRPC_DEADLINE_RX_END );
      else          fd_bundle_client_grpc_callbacks.rx_end( state->jito, req_ctx, &http_err_hdrs );
      FD_TEST( state->jito->grpc.defer_reset==!has_token );
      if( has_token ) {
        FD_TEST( state->jito->auther.has_token==1 );
        FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
        FD_TEST( state->jito->grpc.sock.backoff_until!=0L );
      }
    }
  }

  test_bundle_env_destroy( env );
}

/* Verify that unusable token responses are rejected without touching the
   current access token */

FD_UNIT_TEST( bundle_client_tokens_rejected ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );
  fd_bundle_tile_t * const state = env->state;

  long const t0 = (long)1000e9;
  g_clock = t0;
  uchar pb_buf[ 2048 ];
  ulong pb_sz = encode_auth_tokens_response( pb_buf, sizeof(pb_buf), t0+(long)3600e9, t0+(long)86400e9 );
  complete_auth_tokens( state, pb_buf, pb_sz );

  char oversz[ sizeof(state->jito->auther.refresh_token)+2UL ];
  fd_memset( oversz, 'R', sizeof(oversz)-1UL );
  oversz[ sizeof(oversz)-1UL ] = '\0';

  struct {
    char const * refresh_token;
    long         access_expires_at;
    long         refresh_expires_at;
  } const cases[] = {
    { NULL,   t0+(long)3600e9, 0L               }, /* missing */
    { "",     t0+(long)3600e9, t0+(long)86400e9 }, /* empty */
    { oversz, t0+(long)3600e9, t0+(long)86400e9 },
    { "RT2",  t0,              t0+(long)86400e9 }, /* expired access token */
    { "RT2",  t0+(long)3600e9, t0-(long)1e9     }, /* expired refresh token */
  };
  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, pb_buf, sizeof(pb_buf) );
    encode_auth_token( enc, 1U, "AT2", cases[ i ].access_expires_at );
    if( cases[ i ].refresh_token ) encode_auth_token( enc, 2U, cases[ i ].refresh_token, cases[ i ].refresh_expires_at );

    ulong req_ctx = fd_bundle_client_req_ctx( FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens, ++state->jito->auther.req_seq );
    ulong decode_fail_cnt = state->metrics.decode_fail_cnt;
    state->jito->auther.state            = FD_BUNDLE_AUTH_STATE_WAIT_TOKENS;
    state->jito->auther.inflight_req_ctx = req_ctx;
    fd_bundle_client_grpc_callbacks.rx_msg( state->jito, pb_buf, fd_pb_encoder_out_sz( enc ), req_ctx );
    FD_TEST( state->metrics.decode_fail_cnt==decode_fail_cnt+1UL );
    FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
    FD_TEST( state->jito->auther.has_pending==0 );
    FD_TEST( fd_bundle_auther_has_token( &state->jito->auther, t0 ) );
    FD_TEST( state->jito->auther.access_token_sz==3 && fd_memeq( state->jito->auther.access_token, "AT1", 3UL ) );
  }

  test_bundle_env_destroy( env );
}

/* Verify that a refresh rejected by the server, ending with UNAVAILABLE
   after delivering a message, or ending without a response
   re-authenticates, and that stale refresh completions do not clobber a
   newer request. */

FD_UNIT_TEST( bundle_client_refresh_failed ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );

  fd_bundle_tile_t * state = env->state;
  state->jito->builder.valid_until = LONG_MAX;
  state->jito->grpc.keepalive->ts_next_tx    = LONG_MAX;
  long const t0 = (long)1000e9;
  g_clock = t0;
  uchar pb_buf[ 256 ];
  ulong pb_sz = encode_auth_tokens_response( pb_buf, sizeof(pb_buf), t0+(long)3600e9, t0+(long)86400e9 );
  complete_auth_tokens( state, pb_buf, pb_sz );

  fd_grpc_resp_hdrs_t hdrs = {
    .h2_status   = 200,
    .grpc_status = FD_GRPC_STATUS_UNAVAILABLE
  };
  ulong const req1 = fd_bundle_client_req_ctx( FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken, ++state->jito->auther.req_seq );
  state->jito->auther.state            = FD_BUNDLE_AUTH_STATE_WAIT_REFRESH;
  state->jito->auther.inflight_req_ctx = req1;
  state->jito->auther.has_pending      = 0;
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, req1, &hdrs );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
  FD_TEST( state->jito->auther.needs_poll==1 );
  FD_TEST( state->jito->auther.has_token==1 );
  FD_TEST( state->jito->grpc.defer_reset==0 );

  /* Message followed by UNAVAILABLE trailers must discard the new token
     and leave the previous active token intact */
  ulong const req2 = fd_bundle_client_req_ctx( FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken, ++state->jito->auther.req_seq );
  state->jito->auther.state            = FD_BUNDLE_AUTH_STATE_WAIT_REFRESH;
  state->jito->auther.needs_poll       = 0;
  state->jito->auther.inflight_req_ctx = req2;
  state->jito->auther.has_pending      = 0;
  fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, pb_buf, sizeof(pb_buf) );
  encode_auth_token( enc, 1U, "AT_BAD", t0+(long)7200e9 );
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito, pb_buf, fd_pb_encoder_out_sz( enc ), req2 );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_WAIT_REFRESH );
  FD_TEST( state->jito->auther.has_pending==1 );
  FD_TEST( state->jito->auther.access_token_sz==3 && fd_memeq( state->jito->auther.access_token, "AT1", 3UL ) );
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, req2, &hdrs );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
  FD_TEST( state->jito->auther.needs_poll==1 );
  FD_TEST( state->jito->auther.has_pending==0 );
  FD_TEST( state->jito->auther.access_token_sz==3 && fd_memeq( state->jito->auther.access_token, "AT1", 3UL ) );

  /* Empty OK response must not leave the auther stuck in WAIT_REFRESH */
  fd_grpc_resp_hdrs_t ok_hdrs = {
    .h2_status   = 200,
    .grpc_status = FD_GRPC_STATUS_OK
  };
  ulong const req3 = fd_bundle_client_req_ctx( FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken, ++state->jito->auther.req_seq );
  state->jito->auther.state            = FD_BUNDLE_AUTH_STATE_WAIT_REFRESH;
  state->jito->auther.needs_poll       = 0;
  state->jito->auther.inflight_req_ctx = req3;
  state->jito->auther.has_pending      = 0;
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, req3, &ok_hdrs );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
  FD_TEST( state->jito->auther.needs_poll==1 );

  /* Late OK trailers from an earlier refresh must not reset a newer
     in-flight refresh */
  ulong const req4 = fd_bundle_client_req_ctx( FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken, ++state->jito->auther.req_seq );
  state->jito->auther.state            = FD_BUNDLE_AUTH_STATE_WAIT_REFRESH;
  state->jito->auther.needs_poll       = 0;
  state->jito->auther.inflight_req_ctx = req4;
  state->jito->auther.has_pending      = 0;
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, req3, &ok_hdrs );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_WAIT_REFRESH );
  FD_TEST( state->jito->auther.inflight_req_ctx==req4 );
  FD_TEST( state->jito->auther.needs_poll==0 );

  /* Stale refresh error (including UNAUTHENTICATED) must not clobber
     an in-flight challenge or invalidate the active token */
  ulong const chal_req = fd_bundle_client_req_ctx( FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge, ++state->jito->auther.req_seq );
  state->jito->auther.state            = FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE;
  state->jito->auther.inflight_req_ctx = chal_req;
  state->jito->auther.needs_poll       = 0;
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, req4, &hdrs );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE );
  FD_TEST( state->jito->auther.inflight_req_ctx==chal_req );
  FD_TEST( state->jito->auther.needs_poll==0 );
  FD_TEST( state->jito->auther.has_token==1 );

  fd_grpc_resp_hdrs_t unauth_hdrs = {
    .h2_status   = 200,
    .grpc_status = FD_GRPC_STATUS_UNAUTHENTICATED
  };
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, req4, &unauth_hdrs );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE );
  FD_TEST( state->jito->auther.inflight_req_ctx==chal_req );
  FD_TEST( state->jito->auther.needs_poll==0 );
  FD_TEST( state->jito->auther.has_token==1 );

  test_bundle_env_destroy( env );
}

typedef struct {
  uchar const * payload;
  ulong         payload_sz;
} test_packet_desc_t;

typedef struct {
  test_packet_desc_t const * packets;
  ulong                      packet_cnt;
  uchar                      uuid[ 16 ];
  ulong                      uuid_sz;
} test_bundle_desc_t;

static void
encode_test_packet_list( fd_pb_encoder_t *          enc,
                         uint                       field_id,
                         test_packet_desc_t const * packets,
                         ulong                      packet_cnt ) {
  for( ulong i=0UL; i<packet_cnt; i++ ) {
    test_packet_desc_t const * desc = &packets[ i ];
    FD_TEST( fd_pb_submsg_open( enc, field_id ) ); /* packet.Packet */
    FD_TEST( fd_pb_push_bytes( enc, 1U, desc->payload, desc->payload_sz ) ); /* data */
    FD_TEST( fd_pb_submsg_close( enc ) );
  }
}

static ulong
encode_subscribe_packets_response( uchar *                payload_buf,
                                   ulong                  payload_buf_sz,
                                   test_packet_desc_t *   packets,
                                   ulong                  packet_cnt ) {
  fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, payload_buf, payload_buf_sz );
  FD_TEST( fd_pb_submsg_open( enc, 2U ) ); /* batch */
  encode_test_packet_list( enc, 1U, packets, packet_cnt );
  FD_TEST( fd_pb_submsg_close( enc ) );
  return fd_pb_encoder_out_sz( enc );
}

static ulong
encode_subscribe_bundles_response( uchar *                payload_buf,
                                   ulong                  payload_buf_sz,
                                   test_bundle_desc_t *   bundles,
                                   ulong                  bundle_cnt ) {
  fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, payload_buf, payload_buf_sz );
  for( ulong i=0UL; i<bundle_cnt; i++ ) {
    test_bundle_desc_t const * desc = &bundles[ i ];
    FD_TEST( fd_pb_submsg_open( enc, 1U ) ); /* bundles (bundle.BundleUuid) */
    FD_TEST( fd_pb_submsg_open( enc, 1U ) ); /* bundle */
    encode_test_packet_list( enc, 3U, desc->packets, desc->packet_cnt );
    FD_TEST( fd_pb_submsg_close( enc ) );
    if( desc->uuid_sz ) FD_TEST( fd_pb_push_bytes( enc, 2U, desc->uuid, desc->uuid_sz ) ); /* uuid */
    FD_TEST( fd_pb_submsg_close( enc ) );
  }
  return fd_pb_encoder_out_sz( enc );
}

static void
expect_published_txn( test_bundle_env_t const * env,
                      ulong                     seq,
                      ulong                     sig,
                      uchar const *             payload,
                      ulong                     payload_sz,
                      ulong                     bundle_id,
                      ulong                     bundle_txn_cnt,
                      uchar                     commission,
                      uchar const *             commission_pubkey ) {
  fd_frag_meta_t const * meta = NULL;
  fd_txn_m_t const * txnm = published_txn( env, seq, &meta );

  FD_TEST( meta->sig==sig );
  FD_TEST( txnm->payload_sz==payload_sz );
  FD_TEST( txnm->txn_t_sz==0U );
  FD_TEST( txnm->source_tpu==FD_TXN_M_TPU_SOURCE_BUNDLE );
  FD_TEST( txnm->block_engine.bundle_id==bundle_id );
  FD_TEST( txnm->block_engine.bundle_txn_cnt==bundle_txn_cnt );
  FD_TEST( txnm->block_engine.commission==commission );
  FD_TEST( 0==memcmp( txnm->block_engine.commission_pubkey, commission_pubkey, 32UL ) );
  FD_TEST( 0==memcmp( fd_txn_m_payload_const( txnm ), payload, payload_sz ) );
}

FD_UNIT_TEST( packet_publish ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  fd_bundle_tile_t * state = env->state;

  uchar const payload0[] = { 0x48 };
  uchar const payload1[] = { 0xAA, 0xBB };
  test_packet_desc_t packets[] = {
    { .payload=payload0, .payload_sz=sizeof(payload0) },
    { .payload=payload1, .payload_sz=sizeof(payload1) },
  };
  uchar pb_buf[ 256 ];
  ulong pb_sz = encode_subscribe_packets_response( pb_buf, sizeof(pb_buf), packets, 2UL );

  fd_bundle_client_grpc_callbacks.rx_msg( state->jito,
      pb_buf, pb_sz,
      FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets
  );

  uchar const zero_pubkey[ 32 ] = {0};
  FD_TEST( published_txn_cnt( env )==2UL );
  expect_published_txn( env, 0UL, 0UL, payload0, sizeof(payload0), 0UL, 1UL, 0U, zero_pubkey );
  expect_published_txn( env, 1UL, 0UL, payload1, sizeof(payload1), 0UL, 1UL, 0U, zero_pubkey );

  test_bundle_env_destroy( env );
}

FD_UNIT_TEST( bundle_publish ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  fd_bundle_tile_t * state = env->state;
  state->jito->builder.avail  = 1;
  state->jito->builder.commission  = 7U;
  uchar builder_pubkey[ 32 ];
  for( ulong i=0UL; i<32UL; i++ ) builder_pubkey[ i ] = (uchar)( i + 1U );
  fd_memcpy( state->jito->builder.pubkey, builder_pubkey, sizeof(builder_pubkey) );

  uchar const bundle_a0[] = { 0xA0 };
  uchar const bundle_a1[] = { 0xA1 };
  uchar const bundle_a2[] = { 0xA2 };
  uchar const bundle_b0[] = { 0xB0 };
  uchar const bundle_b1[] = { 0xB1 };
  test_packet_desc_t bundle_a[] = {
    { .payload=bundle_a0, .payload_sz=sizeof(bundle_a0) },
    { .payload=bundle_a1, .payload_sz=sizeof(bundle_a1) },
    { .payload=bundle_a2, .payload_sz=sizeof(bundle_a2) },
  };
  test_packet_desc_t bundle_b[] = {
    { .payload=bundle_b0, .payload_sz=sizeof(bundle_b0) },
    { .payload=bundle_b1, .payload_sz=sizeof(bundle_b1) },
  };
  test_bundle_desc_t bundles[] = {
    { .packets=bundle_a, .packet_cnt=3UL, .uuid={1,2,3}, .uuid_sz=3UL },
    { .packets=bundle_b, .packet_cnt=2UL, .uuid={4,5,6}, .uuid_sz=3UL },
  };
  uchar pb_buf[ 512 ];
  ulong pb_sz = encode_subscribe_bundles_response( pb_buf, sizeof(pb_buf), bundles, 2UL );

  fd_bundle_client_grpc_callbacks.rx_msg( state->jito,
      pb_buf, pb_sz,
      FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles
  );

  FD_TEST( published_txn_cnt( env )==5UL );
  expect_published_txn( env, 0UL, 1UL, bundle_a0, sizeof(bundle_a0), 1UL, 3UL, 7U, builder_pubkey );
  expect_published_txn( env, 1UL, 1UL, bundle_a1, sizeof(bundle_a1), 1UL, 3UL, 7U, builder_pubkey );
  expect_published_txn( env, 2UL, 1UL, bundle_a2, sizeof(bundle_a2), 1UL, 3UL, 7U, builder_pubkey );
  expect_published_txn( env, 3UL, 1UL, bundle_b0, sizeof(bundle_b0), 2UL, 2UL, 7U, builder_pubkey );
  expect_published_txn( env, 4UL, 1UL, bundle_b1, sizeof(bundle_b1), 2UL, 2UL, 7U, builder_pubkey );

  test_bundle_env_destroy( env );
}

FD_UNIT_TEST( bundle_publish_max_txn ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  fd_bundle_tile_t * state = env->state;
  state->jito->builder.avail = 1;

  uchar const b0[] = { 0x10 };
  uchar const b1[] = { 0x11 };
  uchar const b2[] = { 0x12 };
  uchar const b3[] = { 0x13 };
  uchar const b4[] = { 0x14 };
  uchar const pkt[] = { 0x99 };
  test_packet_desc_t bundle_packets[] = {
    { .payload=b0, .payload_sz=sizeof(b0) },
    { .payload=b1, .payload_sz=sizeof(b1) },
    { .payload=b2, .payload_sz=sizeof(b2) },
    { .payload=b3, .payload_sz=sizeof(b3) },
    { .payload=b4, .payload_sz=sizeof(b4) },
  };
  test_bundle_desc_t bundles[] = {
    { .packets=bundle_packets, .packet_cnt=5UL, .uuid={7,7,7}, .uuid_sz=3UL },
  };
  test_packet_desc_t trailing_packet[] = {
    { .payload=pkt, .payload_sz=sizeof(pkt) },
  };
  uchar bundle_buf[ 512 ];
  uchar packet_buf[ 128 ];
  ulong bundle_sz = encode_subscribe_bundles_response( bundle_buf, sizeof(bundle_buf), bundles, 1UL );
  ulong packet_sz = encode_subscribe_packets_response( packet_buf, sizeof(packet_buf), trailing_packet, 1UL );

  fd_bundle_client_grpc_callbacks.rx_msg( state->jito,
      bundle_buf, bundle_sz,
      FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles
  );
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito,
      packet_buf, packet_sz,
      FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets
  );

  FD_TEST( published_txn_cnt( env )==6UL );

  uchar const zero_pubkey[ 32 ] = {0};
  expect_published_txn( env, 0UL, 1UL, b0, sizeof(b0), 1UL, 5UL, 0U, zero_pubkey );
  expect_published_txn( env, 1UL, 1UL, b1, sizeof(b1), 1UL, 5UL, 0U, zero_pubkey );
  expect_published_txn( env, 2UL, 1UL, b2, sizeof(b2), 1UL, 5UL, 0U, zero_pubkey );
  expect_published_txn( env, 3UL, 1UL, b3, sizeof(b3), 1UL, 5UL, 0U, zero_pubkey );
  expect_published_txn( env, 4UL, 1UL, b4, sizeof(b4), 1UL, 5UL, 0U, zero_pubkey );
  expect_published_txn( env, 5UL, 0UL, pkt, sizeof(pkt), 0UL, 1UL, 0U, zero_pubkey );

  test_bundle_env_destroy( env );
}

FD_UNIT_TEST( mixed_publish_order ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  fd_bundle_tile_t * state = env->state;
  state->jito->builder.avail = 1;

  uchar const p0[] = { 0x20 };
  uchar const p1[] = { 0x21 };
  uchar const p2[] = { 0x22 };
  uchar const p3[] = { 0x23 };
  uchar const b0[] = { 0x30 };
  uchar const b1[] = { 0x31 };
  uchar const p4[] = { 0x24 };
  uchar const p5[] = { 0x25 };
  test_packet_desc_t leading_packets[] = {
    { .payload=p0, .payload_sz=sizeof(p0) },
    { .payload=p1, .payload_sz=sizeof(p1) },
    { .payload=p2, .payload_sz=sizeof(p2) },
    { .payload=p3, .payload_sz=sizeof(p3) },
  };
  test_packet_desc_t bundle_packets[] = {
    { .payload=b0, .payload_sz=sizeof(b0) },
    { .payload=b1, .payload_sz=sizeof(b1) },
  };
  test_bundle_desc_t bundles[] = {
    { .packets=bundle_packets, .packet_cnt=2UL, .uuid={9,9,9}, .uuid_sz=3UL },
  };
  test_packet_desc_t trailing_packets[] = {
    { .payload=p4, .payload_sz=sizeof(p4) },
    { .payload=p5, .payload_sz=sizeof(p5) },
  };
  uchar packet_buf0[ 256 ];
  uchar bundle_buf [ 256 ];
  uchar packet_buf1[ 256 ];
  ulong packet_sz0 = encode_subscribe_packets_response( packet_buf0, sizeof(packet_buf0), leading_packets, 4UL );
  ulong bundle_sz  = encode_subscribe_bundles_response( bundle_buf, sizeof(bundle_buf), bundles, 1UL );
  ulong packet_sz1 = encode_subscribe_packets_response( packet_buf1, sizeof(packet_buf1), trailing_packets, 2UL );

  fd_bundle_client_grpc_callbacks.rx_msg( state->jito, packet_buf0, packet_sz0, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets );
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito, bundle_buf,  bundle_sz,  FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles );
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito, packet_buf1, packet_sz1, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets );

  uchar const zero_pubkey[ 32 ] = {0};
  FD_TEST( published_txn_cnt( env )==8UL );
  expect_published_txn( env, 0UL, 0UL, p0, sizeof(p0), 0UL, 1UL, 0U, zero_pubkey );
  expect_published_txn( env, 1UL, 0UL, p1, sizeof(p1), 0UL, 1UL, 0U, zero_pubkey );
  expect_published_txn( env, 2UL, 0UL, p2, sizeof(p2), 0UL, 1UL, 0U, zero_pubkey );
  expect_published_txn( env, 3UL, 0UL, p3, sizeof(p3), 0UL, 1UL, 0U, zero_pubkey );
  expect_published_txn( env, 4UL, 1UL, b0, sizeof(b0), 1UL, 2UL, 0U, zero_pubkey );
  expect_published_txn( env, 5UL, 1UL, b1, sizeof(b1), 1UL, 2UL, 0U, zero_pubkey );
  expect_published_txn( env, 6UL, 0UL, p4, sizeof(p4), 0UL, 1UL, 0U, zero_pubkey );
  expect_published_txn( env, 7UL, 0UL, p5, sizeof(p5), 0UL, 1UL, 0U, zero_pubkey );

  test_bundle_env_destroy( env );
}

/* Packets and bundles are dropped (and counted) when the verify link
   has no credits.  A bundle needs a credit per txn. */

FD_UNIT_TEST( backpressure_drop ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  fd_bundle_tile_t * state = env->state;
  state->jito->builder.avail = 1;

  static uchar single_packet_msg[] = {
    0x12, 0x09, 0x0a, 0x07, 0x0a, 0x01, 0x48, 0x12,
    0x02, 0x08, 0x01
  };
  env->stem_cr_avail[ 0 ] = 0UL;
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito, single_packet_msg, sizeof(single_packet_msg), FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets );
  FD_TEST( published_txn_cnt( env )==0UL );
  FD_TEST( state->metrics.backpressure_drop_cnt==1UL );

  uchar const b0[] = { 0x10 };
  uchar const b1[] = { 0x11 };
  test_packet_desc_t bundle_packets[] = {
    { .payload=b0, .payload_sz=sizeof(b0) },
    { .payload=b1, .payload_sz=sizeof(b1) },
  };
  test_bundle_desc_t bundles[] = {
    { .packets=bundle_packets, .packet_cnt=2UL, .uuid={1,1,1}, .uuid_sz=3UL },
  };
  uchar bundle_buf[ 256 ];
  ulong bundle_sz = encode_subscribe_bundles_response( bundle_buf, sizeof(bundle_buf), bundles, 1UL );

  env->stem_cr_avail[ 0 ] = 1UL;
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito, bundle_buf, bundle_sz, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles );
  FD_TEST( published_txn_cnt( env )==0UL );
  FD_TEST( state->metrics.backpressure_drop_cnt==3UL );
  FD_TEST( state->metrics.bundle_received_cnt==0UL );

  env->stem_cr_avail[ 0 ] = 2UL;
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito, bundle_buf, bundle_sz, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles );
  FD_TEST( published_txn_cnt( env )==2UL );
  FD_TEST( env->stem_cr_avail[ 0 ]==0UL );
  FD_TEST( state->metrics.backpressure_drop_cnt==3UL );
  FD_TEST( state->metrics.bundle_received_cnt==1UL );

  /* Two bundles in one message with credits for one and a half: the
     first publishes whole, the second is dropped whole. */
  test_bundle_desc_t two_bundles[] = {
    { .packets=bundle_packets, .packet_cnt=2UL, .uuid={2,2,2}, .uuid_sz=3UL },
    { .packets=bundle_packets, .packet_cnt=2UL, .uuid={3,3,3}, .uuid_sz=3UL },
  };
  ulong two_sz = encode_subscribe_bundles_response( bundle_buf, sizeof(bundle_buf), two_bundles, 2UL );
  env->stem_cr_avail[ 0 ] = 3UL;
  fd_bundle_client_grpc_callbacks.rx_msg( state->jito, bundle_buf, two_sz, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles );
  FD_TEST( published_txn_cnt( env )==4UL );
  FD_TEST( env->stem_cr_avail[ 0 ]==1UL );
  FD_TEST( state->metrics.backpressure_drop_cnt==5UL );
  FD_TEST( state->metrics.bundle_received_cnt==2UL );
  uchar const zero_pubkey[ 32 ] = {0};
  expect_published_txn( env, 2UL, 1UL, b0, sizeof(b0), 2UL, 2UL, 0U, zero_pubkey );
  expect_published_txn( env, 3UL, 1UL, b1, sizeof(b1), 2UL, 2UL, 0U, zero_pubkey );

  test_bundle_env_destroy( env );
}

/* Verify that an HTTP error on each request type clears the
   corresponding wait flag, restarts authentication, and resets the
   connection. */

FD_UNIT_TEST( request_failed_clears_wait ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_mock_conn( env );
  fd_bundle_tile_t * state = env->state;

  fd_grpc_resp_hdrs_t hdrs = {
    .h2_status   = 503,
    .grpc_status = FD_GRPC_STATUS_OK
  };

  /* GetBlockBuilderFeeInfo: builder_info_wait should be cleared */
  state->jito->builder.wait = 1;
  state->jito->auther.state      = FD_BUNDLE_AUTH_STATE_DONE_WAIT;
  state->jito->auther.has_token  = 1;
  state->jito->grpc.defer_reset       = 0;
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo, &hdrs );
  FD_TEST( state->jito->builder.wait==0 );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
  FD_TEST( state->jito->auther.has_token==0 );
  FD_TEST( state->jito->grpc.defer_reset==1 );

  /* SubscribePackets: packet_subscription_wait should be cleared */
  state->jito->packet_subscription_wait = 1;
  state->jito->packet_subscription_live = 1;
  state->jito->auther.state             = FD_BUNDLE_AUTH_STATE_DONE_WAIT;
  state->jito->auther.has_token         = 1;
  state->jito->grpc.defer_reset              = 0;
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets, &hdrs );
  FD_TEST( state->jito->packet_subscription_wait==0 );
  FD_TEST( state->jito->packet_subscription_live==0 );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
  FD_TEST( state->jito->auther.has_token==0 );
  FD_TEST( state->jito->grpc.defer_reset==1 );

  /* SubscribeBundles: bundle_subscription_wait should be cleared */
  state->jito->bundle_subscription_wait = 1;
  state->jito->bundle_subscription_live = 1;
  state->jito->auther.state             = FD_BUNDLE_AUTH_STATE_DONE_WAIT;
  state->jito->auther.has_token         = 1;
  state->jito->grpc.defer_reset              = 0;
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles, &hdrs );
  FD_TEST( state->jito->bundle_subscription_wait==0 );
  FD_TEST( state->jito->bundle_subscription_live==0 );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
  FD_TEST( state->jito->auther.has_token==0 );
  FD_TEST( state->jito->grpc.defer_reset==1 );

  test_bundle_env_destroy( env );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  ulong cpu_idx = fd_tile_cpu_id( fd_tile_idx() );
  if( cpu_idx>fd_shmem_cpu_cnt() ) cpu_idx = 0UL;

  char const * _page_sz = fd_env_strip_cmdline_cstr ( &argc, &argv, "--page-sz",     NULL, "normal"                     );
  ulong        page_cnt = fd_env_strip_cmdline_ulong( &argc, &argv, "--page-cnt",    NULL, 512UL                        );
  ulong        numa_idx = fd_env_strip_cmdline_ulong( &argc, &argv, "--numa-idx",    NULL, fd_shmem_numa_idx( cpu_idx ) );

  wksp = fd_wksp_new_anonymous( fd_cstr_to_shmem_page_sz( _page_sz ), page_cnt, fd_shmem_cpu_idx( numa_idx ), "wksp", 16UL );
  FD_TEST( wksp );

  fd_unit_tests( argc, argv );

  /* Check for memory leaks */
  fd_wksp_usage_t wksp_usage;
  FD_TEST( fd_wksp_usage( wksp, NULL, 0UL, &wksp_usage ) );
  FD_TEST( wksp_usage.free_cnt==wksp_usage.total_cnt );

  fd_wksp_delete_anonymous( wksp );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
