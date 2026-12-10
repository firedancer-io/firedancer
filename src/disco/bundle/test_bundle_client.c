#include "test_bundle_common.c"
#include "fd_gravity_wire.h"
#include "../pack/fd_pack.h"
#include "../../flamenco/runtime/fd_runtime_err.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/pb/fd_pb_encode.h"
#include "../../util/tmpl/fd_unit_test.c"

#include <errno.h>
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
  state->jito->auther.state = FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE;
  FD_TEST( fd_bundle_client_next_deadline( state->jito, g_clock )>g_clock );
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

  for( int auth_state=0; auth_state<FD_BUNDLE_AUTH_STATE_DONE_WAIT; auth_state++ ) {
    FD_TEST( fd_bundle_client_status( state->jito )==2 );
    state->jito->auther.state = auth_state;
    FD_TEST( fd_bundle_client_status( state->jito )==1 );
    state->jito->auther.state = FD_BUNDLE_AUTH_STATE_DONE_WAIT;
  }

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

  /* The last occurrence of each fee field wins, even if an earlier
     occurrence had the wrong wire type. */
  {
    fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, pb_buf, sizeof(pb_buf) );
    FD_TEST( fd_pb_push_uint64( enc, 1U, 7UL         ) );
    FD_TEST( fd_pb_push_cstr  ( enc, 2U, "old"       ) );
    FD_TEST( fd_pb_push_cstr  ( enc, 1U, resp.pubkey ) );
    FD_TEST( fd_pb_push_uint64( enc, 2U, 2UL         ) );
    pb_sz = fd_pb_encoder_out_sz( enc );
  }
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
  state->jito->grpc.defer_reset       = 0;
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo, &hdrs );
  FD_TEST( state->jito->builder.wait==0 );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
  FD_TEST( state->jito->grpc.defer_reset==1 );

  /* SubscribePackets: packet_subscription_wait should be cleared */
  state->jito->packet_subscription_wait = 1;
  state->jito->packet_subscription_live = 1;
  state->jito->auther.state             = FD_BUNDLE_AUTH_STATE_DONE_WAIT;
  state->jito->grpc.defer_reset              = 0;
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets, &hdrs );
  FD_TEST( state->jito->packet_subscription_wait==0 );
  FD_TEST( state->jito->packet_subscription_live==0 );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
  FD_TEST( state->jito->grpc.defer_reset==1 );

  /* SubscribeBundles: bundle_subscription_wait should be cleared */
  state->jito->bundle_subscription_wait = 1;
  state->jito->bundle_subscription_live = 1;
  state->jito->auther.state             = FD_BUNDLE_AUTH_STATE_DONE_WAIT;
  state->jito->grpc.defer_reset              = 0;
  fd_bundle_client_grpc_callbacks.rx_end( state->jito, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles, &hdrs );
  FD_TEST( state->jito->bundle_subscription_wait==0 );
  FD_TEST( state->jito->bundle_subscription_live==0 );
  FD_TEST( state->jito->auther.state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
  FD_TEST( state->jito->grpc.defer_reset==1 );

  test_bundle_env_destroy( env );
}

static void
test_mock_grpc_init( fd_bundle_tile_t *           ctx,
                     fd_bundle_grpc_t *           grpc,
                     fd_grpc_client_callbacks_t * cbs,
                     void *                       app_ctx,
                     int *                        server_sock ) {
  grpc->ctx             = ctx;
  grpc->grpc_client_mem = fd_wksp_alloc_laddr( wksp, fd_grpc_client_align(), fd_grpc_client_footprint( ctx->grpc_buf_max ), 1UL );
  FD_TEST( grpc->grpc_client_mem );
  grpc->grpc_client     = fd_grpc_client_new( grpc->grpc_client_mem, cbs, grpc->grpc_metrics, app_ctx, ctx->grpc_buf_max, 1UL );
  fd_h2_conn_t * h2_conn = fd_grpc_client_h2_conn( grpc->grpc_client );
  h2_conn->flags = 0;
  h2_conn->self_settings.max_frame_size = (uint)( ctx->grpc_buf_max - sizeof(fd_h2_frame_hdr_t) );
  grpc->grpc_client->h2_hs_done = 1;
  FD_TEST( fd_keepalive_init( grpc->keepalive, ctx->rng, (long)1e9, (long)1e9, fd_bundle_now( ctx ) ) );
  grpc->sock.connected = 1;
  int sp[2] = { -1, -1 };
  FD_TEST( 0==socketpair( AF_UNIX, SOCK_STREAM, 0, sp ) );
  *server_sock = sp[0];
  grpc->sock.fd = sp[1];
}

FD_UNIT_TEST( parse_host_port ) {
  ushort port = 0U;
  FD_TEST( fd_bundle_parse_host_port( "a:b:00000001", 12UL, &port )==3UL && port==1U );
  FD_TEST( fd_bundle_parse_host_port( "host:65535tail", 10UL, &port )==4UL && port==USHORT_MAX );

  char const * invalid[] = { "", "host", ":1", "host:", "host:0", "host:65536", "host:-1", "host: 1", "host:1x" };
  for( ulong i=0UL; i<sizeof(invalid)/sizeof(invalid[0]); i++ ) {
    FD_TEST( !fd_bundle_parse_host_port( invalid[i], strlen( invalid[i] ), &port ) );
  }
}

FD_UNIT_TEST( harmonic_client_session ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  fd_bundle_tile_t * state = env->state;

  fd_harmonic_client_t harmonic[1];
  fd_memset( harmonic, 0, sizeof(harmonic) );
  int srv_sock = -1;
  test_mock_grpc_init( state, &harmonic->grpc, &fd_harmonic_client_grpc_callbacks, harmonic, &srv_sock );
  harmonic->auther.state = FD_BUNDLE_AUTH_STATE_DONE_WAIT;
  harmonic->strategy     = FD_BUNDLE_STRATEGY_MREV;
  state->harmonic        = harmonic;
  state->shred_out.mem   = (fd_wksp_t *)1UL; /* enable GetBlockEngineEndpoints */

  int charge_busy = 0;
  /* 1. Builder fee info request */
  fd_harmonic_client_step( harmonic, &charge_busy );
  FD_TEST( harmonic->builder.wait );
  harmonic->builder.avail       = 1;
  harmonic->builder.wait        = 0;
  harmonic->builder.valid_until = LONG_MAX;

  /* 2. GetBlockEngineEndpoints: reject 0.0.0.0, retry on RPC failure, then accept valid IP */
  fd_harmonic_client_step( harmonic, &charge_busy );
  FD_TEST( harmonic->endpoints_sent );
  uchar ep_msg[ 128 ];
  fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, ep_msg, sizeof(ep_msg) );
  FD_TEST( fd_pb_submsg_open( enc, 1U ) );
  FD_TEST( fd_pb_push_cstr( enc, 2U, "0.0.0.0:20000" ) );
  FD_TEST( fd_pb_submsg_close( enc ) );
  fd_harmonic_client_grpc_callbacks.rx_msg( harmonic, ep_msg, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockEngineEndpoints );
  FD_TEST( harmonic->shreds.cnt==0UL );
  fd_grpc_resp_hdrs_t ep_fail = { .h2_status = 200U, .grpc_status = FD_GRPC_STATUS_UNAVAILABLE };
  fd_harmonic_client_grpc_callbacks.rx_end( harmonic, FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockEngineEndpoints, &ep_fail );
  FD_TEST( !harmonic->endpoints_sent );
  harmonic->grpc.sock.backoff_until = 0L;

  fd_harmonic_client_step( harmonic, &charge_busy );
  FD_TEST( harmonic->endpoints_sent );
  fd_pb_encoder_init( enc, ep_msg, sizeof(ep_msg) );
  FD_TEST( fd_pb_submsg_open( enc, 1U ) );
  FD_TEST( fd_pb_push_cstr( enc, 2U, "127.0.0.1:20000" ) );
  FD_TEST( fd_pb_submsg_close( enc ) );
  fd_harmonic_client_grpc_callbacks.rx_msg( harmonic, ep_msg, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockEngineEndpoints );
  FD_TEST( harmonic->shreds.cnt==1UL && harmonic->shreds.port[ 0 ]==20000U );

  /* 3. SetStrategy before subscriptions */
  fd_harmonic_client_step( harmonic, &charge_busy );
  FD_TEST( harmonic->strategy_wait && !harmonic->packets_wait );
  fd_grpc_resp_hdrs_t ok = { .h2_status = 200U, .grpc_status = FD_GRPC_STATUS_OK };
  fd_harmonic_client_grpc_callbacks.rx_end( harmonic, FD_BUNDLE_CLIENT_REQ_Bundle_SetStrategy, &ok );
  FD_TEST( harmonic->strategy_set && !harmonic->strategy_wait );

  /* 4. Subscribe packets, bundles2, blocks2 */
  FD_TEST( fd_bundle_tile_cr_reserve( state )==0UL );
  fd_harmonic_client_step( harmonic, &charge_busy ); FD_TEST( harmonic->packets_wait );
  fd_harmonic_client_grpc_callbacks.rx_start( harmonic, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets );
  fd_harmonic_client_step( harmonic, &charge_busy ); FD_TEST( harmonic->bundles_wait );
  fd_harmonic_client_grpc_callbacks.rx_start( harmonic, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles );
  fd_harmonic_client_step( harmonic, &charge_busy ); FD_TEST( harmonic->blocks_wait );
  fd_harmonic_client_grpc_callbacks.rx_start( harmonic, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBlocks );
  FD_TEST( fd_harmonic_client_status( harmonic )==FD_BUNDLE_STATE_CONNECTED );
  FD_TEST( fd_bundle_tile_cr_reserve( state )==state->stem->depths[ state->verify_out.idx ]/2UL );

  /* 5. Leader window update + block publish (standalone + 2-txn bundle) */
  *state->leader_state = (fd_pack_leader_state_t){ .slot = 500UL, .slot_start_ns = g_clock, .slot_end_ns = g_clock + (long)4e8 };
  harmonic->leader_pending = 1;
  fd_harmonic_client_step( harmonic, &charge_busy );
  FD_TEST( !harmonic->leader_pending );

  uchar blk[ 256 ];
  fd_pb_encoder_init( enc, blk, sizeof(blk) );
  FD_TEST( fd_pb_push_uint64( enc, 1U, 500UL ) );
  /* An oversized group is dropped without affecting the next transaction. */
  for( ulong i=0UL; i<=FD_BUNDLE_CLIENT_MAX_TXN_PER_BUNDLE; i++ ) {
    FD_TEST( fd_pb_submsg_open( enc, 15U ) );
    FD_TEST( fd_pb_push_bytes( enc, 1U, "drop", 4UL ) );
    FD_TEST( fd_pb_push_uint64( enc, 3U, 6UL ) );
    FD_TEST( fd_pb_submsg_close( enc ) );
  }
  /* standalone txn (bundle_id == 0) */
  FD_TEST( fd_pb_submsg_open( enc, 15U ) );
  FD_TEST( fd_pb_push_bytes( enc, 1U, "txn0", 4UL ) );
  FD_TEST( fd_pb_submsg_close( enc ) );
  /* 2-txn bundle (bundle_id == 7) */
  FD_TEST( fd_pb_submsg_open( enc, 15U ) );
  FD_TEST( fd_pb_push_bytes( enc, 1U, "txn1", 4UL ) );
  FD_TEST( fd_pb_push_uint64( enc, 3U, 7UL ) );
  FD_TEST( fd_pb_submsg_close( enc ) );
  FD_TEST( fd_pb_submsg_open( enc, 15U ) );
  FD_TEST( fd_pb_push_bytes( enc, 1U, "txn2", 4UL ) );
  FD_TEST( fd_pb_push_uint64( enc, 3U, 7UL ) );
  FD_TEST( fd_pb_submsg_close( enc ) );
  /* Blocks arriving before builder fee info is available are dropped. */
  harmonic->builder.avail = 0;
  fd_harmonic_client_grpc_callbacks.rx_msg( harmonic, blk, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBlocks );
  FD_TEST( published_txn_cnt( env )==0UL && state->metrics.missing_builder_info_fail_cnt==1UL );
  harmonic->builder.avail = 1;

  fd_harmonic_client_grpc_callbacks.rx_msg( harmonic, blk, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBlocks );
  FD_TEST( published_txn_cnt( env )==3UL );
  fd_txn_m_t const * m0 = published_txn( env, 0UL, NULL );
  fd_txn_m_t const * m1 = published_txn( env, 1UL, NULL );
  fd_txn_m_t const * m2 = published_txn( env, 2UL, NULL );
  FD_TEST( m0->block_engine.min_slot==500UL && m0->block_engine.max_slot==500UL && !m0->block_engine.atomic && m0->block_engine.bundle_txn_cnt==1UL );
  FD_TEST( m1->block_engine.min_slot==500UL && m1->block_engine.max_slot==500UL &&  m1->block_engine.atomic && m1->block_engine.bundle_txn_cnt==2UL );
  FD_TEST( m2->block_engine.bundle_id==m1->block_engine.bundle_id );

  /* 6. SubscribeBlocks rx_end mid-slot marks block_lost and clears
        leader_pending before clearing blocks_live, and keeps block_lost
        through the deferred reset */
  harmonic->leader_pending = 1;
  fd_grpc_resp_hdrs_t resp = { .h2_status = 200U, .grpc_status = FD_GRPC_STATUS_UNAVAILABLE };
  fd_harmonic_client_grpc_callbacks.rx_end( harmonic, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBlocks, &resp );
  FD_TEST( harmonic->block_lost && !harmonic->leader_pending && !harmonic->blocks_live && harmonic->grpc.defer_reset );
  fd_harmonic_client_step( harmonic, &charge_busy );
  FD_TEST( harmonic->block_lost && !harmonic->grpc.defer_reset );
  FD_TEST( fd_bundle_tile_cr_reserve( state )==0UL );
  FD_TEST( 0==close( srv_sock ) );
  fd_wksp_free_laddr( harmonic->grpc.grpc_client_mem );
  state->harmonic = NULL;
  test_bundle_env_destroy( env );
}

FD_UNIT_TEST( relayer_client_session ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  fd_bundle_tile_t * state = env->state;

  fd_relayer_client_t relayer[1];
  fd_memset( relayer, 0, sizeof(relayer) );
  int srv_sock = -1;
  test_mock_grpc_init( state, &relayer->grpc, &fd_relayer_client_grpc_callbacks, relayer, &srv_sock );
  relayer->auther.state = FD_BUNDLE_AUTH_STATE_DONE_WAIT;
  state->relayer        = relayer;

  int charge_busy = 0;
  fd_relayer_client_step( relayer, &charge_busy );
  FD_TEST( relayer->tpu_wait );
  uchar cfg[ 128 ];
  fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, cfg, sizeof(cfg) );
  FD_TEST( fd_pb_submsg_open( enc, 1U ) ); FD_TEST( fd_pb_push_cstr( enc, 1U, "10.0.0.1" ) ); FD_TEST( fd_pb_push_uint64( enc, 2U, 8003UL ) ); FD_TEST( fd_pb_submsg_close( enc ) );
  FD_TEST( fd_pb_submsg_open( enc, 2U ) ); FD_TEST( fd_pb_push_cstr( enc, 1U, "10.0.0.2" ) ); FD_TEST( fd_pb_push_uint64( enc, 2U, 8004UL ) ); FD_TEST( fd_pb_submsg_close( enc ) );
  fd_relayer_client_grpc_callbacks.rx_msg( relayer, cfg, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Relayer_GetTpuConfigs );
  FD_TEST( relayer->tpu_avail && relayer->tpu.port==8003U && relayer->tpu.fwd_port==8004U );
  relayer->tpu_wait = 0;

  fd_relayer_client_step( relayer, &charge_busy );
  FD_TEST( relayer->packets_wait );
  fd_relayer_client_grpc_callbacks.rx_start( relayer, FD_BUNDLE_CLIENT_REQ_Relayer_SubscribePackets );
  FD_TEST( fd_relayer_client_status( relayer )==FD_BUNDLE_STATE_CONNECTED );

  fd_relayer_client_reset( relayer );
  FD_TEST( 0==close( srv_sock ) );
  fd_wksp_free_laddr( relayer->grpc.grpc_client_mem );
  state->relayer = NULL;
  test_bundle_env_destroy( env );
}

FD_UNIT_TEST( bam_client_session ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_init_results( env, wksp );
  fd_bundle_tile_t * state = env->state;

  fd_bam_client_t bam[1];
  fd_memset( bam, 0, sizeof(bam) );
  int srv_sock = -1;
  test_mock_grpc_init( state, &bam->grpc, &fd_bam_client_grpc_callbacks, bam, &srv_sock );
  state->bam = bam;

  /* 1. Login cutoff blocks reconnect when within 40 slots of leader */
  int saved_fd = bam->grpc.sock.fd;
  bam->grpc.sock.fd = -1;
  bam->grpc.sock.connected = 0;
  state->reset_slot       = 100UL;
  state->next_leader_slot = 120UL;
  FD_TEST( fd_bam_client_next_deadline( bam, g_clock )==g_clock+(long)4e8 );
  bam->grpc.sock.fd = saved_fd;
  bam->grpc.sock.connected = 1;
  state->next_leader_slot = ULONG_MAX;

  /* 2. GetAuthChallenge -> reject 8B challenge (32B total collides with shred), then accept valid challenge */
  int charge_busy = 0;
  fd_bam_client_step( bam, &charge_busy );
  FD_TEST( bam->challenge_wait );
  uchar msg[ 256 ];
  fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, msg, sizeof(msg) );
  FD_TEST( fd_pb_push_cstr( enc, 1U, "12345678" ) );
  fd_bam_client_grpc_callbacks.rx_msg( bam, msg, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Bam_GetAuthChallenge );
  FD_TEST( !bam->challenge[ 0 ] );
  bam->grpc.sock.backoff_until = 0L;

  fd_pb_encoder_init( enc, msg, sizeof(msg) );
  FD_TEST( fd_pb_push_cstr( enc, 1U, "test-challenge-123" ) );
  fd_bam_client_grpc_callbacks.rx_msg( bam, msg, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Bam_GetAuthChallenge );
  FD_TEST( !strcmp( bam->challenge, "test-challenge-123" ) );
  bam->challenge_wait = 0;

  /* Fake stream open directly (avoids needing a live sign tile in unit test) */
  bam->stream = fd_grpc_client_stream_acquire( bam->grpc.grpc_client, FD_BUNDLE_CLIENT_REQ_Bam_InitSchedulerStream );
  FD_TEST( bam->stream );
  bam->heartbeat_rx   = g_clock;
  bam->heartbeat_next = g_clock + (long)5e9;

  /* 3. Receive BuilderHeartBeat + Ping; sending pong/heartbeat on the
        open stream must still work even when peer max_concurrent_streams==1 */
  fd_pb_encoder_init( enc, msg, sizeof(msg) );
  FD_TEST( fd_pb_submsg_open( enc, 1U ) );
  FD_TEST( fd_pb_submsg_open( enc, 1U ) ); FD_TEST( fd_pb_submsg_close( enc ) ); /* heart_beat */
  FD_TEST( fd_pb_submsg_open( enc, 3U ) ); FD_TEST( fd_pb_push_uint32( enc, 1U, 42U ) ); FD_TEST( fd_pb_submsg_close( enc ) ); /* ping */
  FD_TEST( fd_pb_submsg_close( enc ) );
  fd_bam_client_grpc_callbacks.rx_msg( bam, msg, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Bam_InitSchedulerStream );
  FD_TEST( bam->stream_accepted && bam->heartbeat_seen && bam->pong_pending && bam->pong_id==42U );
  FD_TEST( fd_bundle_tile_cr_reserve( state )==0UL );

  bam->grpc.grpc_client->conn->peer_settings.max_concurrent_streams = 1U;
  bam->heartbeat_next = g_clock + (long)2e8;
  FD_TEST( fd_grpc_client_request_is_blocked( bam->grpc.grpc_client ) );
  FD_TEST( fd_bam_client_next_deadline( bam, g_clock )==bam->heartbeat_next );
  fd_bam_client_step( bam, &charge_busy );
  FD_TEST( !bam->pong_pending );
  g_clock = bam->heartbeat_next;
  bam->heartbeat_rx = g_clock;
  fd_bam_client_step( bam, &charge_busy );
  FD_TEST( bam->heartbeat_next>g_clock );
  bam->grpc.grpc_client->conn->peer_settings.max_concurrent_streams = 100U;

  /* 3b. Empty ConfigResponse must wait for the 1s retry timer */
  bam->grpc.keepalive->interval = 0L;
  fd_bam_client_step( bam, &charge_busy );
  FD_TEST( bam->builder.wait && bam->builder.valid_until==g_clock+(long)1e9 );
  fd_bam_client_grpc_callbacks.rx_msg( bam, "", 0UL, FD_BUNDLE_CLIENT_REQ_Bam_GetBuilderConfig );
  fd_grpc_resp_hdrs_t ok_resp = { .h2_status = 200U, .grpc_status = FD_GRPC_STATUS_OK };
  fd_bam_client_grpc_callbacks.rx_end( bam, FD_BUNDLE_CLIENT_REQ_Bam_GetBuilderConfig, &ok_resp );
  FD_TEST( !bam->builder.avail && !bam->builder.wait );
  fd_bam_client_step( bam, &charge_busy );
  FD_TEST( !bam->builder.wait );
  FD_TEST( fd_bam_client_next_deadline( bam, g_clock )==bam->builder.valid_until );
  g_clock = bam->builder.valid_until;
  bam->heartbeat_rx = g_clock;
  fd_bam_client_step( bam, &charge_busy );
  FD_TEST( bam->builder.wait );

  /* 4. ConfigResponse sets builder + TPU + shred_socks -> CONNECTED */
  fd_pb_encoder_init( enc, msg, sizeof(msg) );
  FD_TEST( fd_pb_submsg_open( enc, 1U ) );
  FD_TEST( fd_pb_push_cstr( enc, 1U, "11111111111111111111111111111112" ) );
  FD_TEST( fd_pb_push_uint64( enc, 2U, 5UL ) );
  FD_TEST( fd_pb_submsg_close( enc ) );
  FD_TEST( fd_pb_submsg_open( enc, 2U ) );
  FD_TEST( fd_pb_push_uint32( enc, 3U, 1U ) ); /* superseded by the TPU socket below */
  FD_TEST( fd_pb_submsg_open( enc, 3U ) ); FD_TEST( fd_pb_push_cstr( enc, 1U, "10.1.2.3" ) ); FD_TEST( fd_pb_push_uint64( enc, 2U, 9000UL ) ); FD_TEST( fd_pb_submsg_close( enc ) );
  FD_TEST( fd_pb_submsg_open( enc, 4U ) ); FD_TEST( fd_pb_push_cstr( enc, 1U, "10.1.2.4" ) ); FD_TEST( fd_pb_push_uint64( enc, 2U, 9001UL ) ); FD_TEST( fd_pb_submsg_close( enc ) );
  FD_TEST( fd_pb_submsg_open( enc, 5U ) ); FD_TEST( fd_pb_push_cstr( enc, 1U, "10.1.2.5" ) ); FD_TEST( fd_pb_push_uint64( enc, 2U, 9002UL ) ); FD_TEST( fd_pb_submsg_close( enc ) );
  FD_TEST( fd_pb_submsg_close( enc ) );
  fd_bam_client_grpc_callbacks.rx_msg( bam, msg, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Bam_GetBuilderConfig );
  FD_TEST( bam->builder.avail && bam->builder.commission==5U );
  FD_TEST( bam->tpu.port==9000U && bam->tpu.fwd_port==9001U && bam->shreds.cnt==1UL && bam->shreds.port[ 0 ]==9002U );
  FD_TEST( fd_bam_client_status( bam )==FD_BUNDLE_STATE_CONNECTED );
  FD_TEST( fd_bundle_tile_cr_reserve( state )==state->stem->depths[ state->verify_out.idx ]/2UL );

  /* 4b. Partial ConfigResponse without bam_config updates builder info
         while preserving existing TPU and shred destinations. */
  fd_pb_encoder_init( enc, msg, sizeof(msg) );
  FD_TEST( fd_pb_submsg_open( enc, 1U ) );
  FD_TEST( fd_pb_push_cstr( enc, 1U, "11111111111111111111111111111112" ) );
  FD_TEST( fd_pb_push_uint64( enc, 2U, 7UL ) );
  FD_TEST( fd_pb_submsg_close( enc ) );
  fd_bam_client_grpc_callbacks.rx_msg( bam, msg, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Bam_GetBuilderConfig );
  FD_TEST( bam->builder.avail && bam->builder.commission==7U );
  FD_TEST( bam->tpu.port==9000U && bam->tpu.fwd_port==9001U && bam->shreds.cnt==1UL && bam->shreds.port[ 0 ]==9002U );

  /* A wrong wire type on the last TPU/forward socket or any shred socket
     rejects the config without replacing the advertised destinations. */
  for( uint field=3U; field<=5U; field++ ) {
    ulong decode_fail_cnt = state->metrics.decode_fail_cnt;
    fd_pb_encoder_init( enc, msg, sizeof(msg) );
    FD_TEST( fd_pb_submsg_open( enc, 2U ) );
    FD_TEST( fd_pb_submsg_open( enc, field ) ); FD_TEST( fd_pb_submsg_close( enc ) );
    FD_TEST( fd_pb_push_uint32( enc, field, 1U ) );
    if( field==5U ) { FD_TEST( fd_pb_submsg_open( enc, field ) ); FD_TEST( fd_pb_submsg_close( enc ) ); }
    FD_TEST( fd_pb_submsg_close( enc ) );
    fd_bam_client_grpc_callbacks.rx_msg( bam, msg, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Bam_GetBuilderConfig );
    FD_TEST( state->metrics.decode_fail_cnt==decode_fail_cnt+1UL );
    FD_TEST( bam->tpu.port==9000U && bam->tpu.fwd_port==9001U && bam->shreds.cnt==1UL && bam->shreds.port[ 0 ]==9002U );
  }

  /* A present config with only a new TPU socket clears the shred list
     but does not partially replace the TPU/forward pair. */
  fd_pb_encoder_init( enc, msg, sizeof(msg) );
  FD_TEST( fd_pb_submsg_open( enc, 2U ) );
  FD_TEST( fd_pb_submsg_open( enc, 3U ) ); FD_TEST( fd_pb_push_cstr( enc, 1U, "10.1.2.6" ) ); FD_TEST( fd_pb_push_uint64( enc, 2U, 9003UL ) ); FD_TEST( fd_pb_submsg_close( enc ) );
  FD_TEST( fd_pb_submsg_close( enc ) );
  fd_bam_client_grpc_callbacks.rx_msg( bam, msg, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Bam_GetBuilderConfig );
  FD_TEST( bam->tpu.port==9000U && bam->tpu.fwd_port==9001U && !bam->shreds.cnt );

  /* 5. Receive 2-txn atomic batch + report execution results */
  uchar tx0[ 16 ] = { 1, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
  uchar tx1[ 16 ] = { 1, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 };
  fd_pb_encoder_init( enc, msg, sizeof(msg) );
  FD_TEST( fd_pb_submsg_open( enc, 1U ) ); /* v0 */
  FD_TEST( fd_pb_submsg_open( enc, 2U ) ); /* multiple_atomic_txn_batch */
  FD_TEST( fd_pb_submsg_open( enc, 3U ) ); /* batches */
  FD_TEST( fd_pb_push_uint32( enc, 1U, 77U ) ); /* seq_id */
  FD_TEST( fd_pb_push_uint64( enc, 2U, 600UL ) ); /* max_schedule_slot */
  for( int k=0; k<2; k++ ) {
    FD_TEST( fd_pb_submsg_open( enc, 3U ) ); /* packets */
    FD_TEST( fd_pb_push_bytes( enc, 1U, k ? tx1 : tx0, 16UL ) );
    FD_TEST( fd_pb_submsg_open( enc, 2U ) ); /* meta */
    FD_TEST( fd_pb_submsg_open( enc, 2U ) ); /* flags */
    FD_TEST( fd_pb_push_bool( enc, 2U, 1 ) ); /* revert_on_error */
    FD_TEST( fd_pb_submsg_close( enc ) );
    FD_TEST( fd_pb_submsg_close( enc ) );
    FD_TEST( fd_pb_submsg_close( enc ) );
  }
  FD_TEST( fd_pb_submsg_close( enc ) );
  FD_TEST( fd_pb_submsg_close( enc ) );
  FD_TEST( fd_pb_submsg_close( enc ) );
  fd_bam_client_grpc_callbacks.rx_msg( bam, msg, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Bam_InitSchedulerStream );
  FD_TEST( published_txn_cnt( env )==2UL );
  FD_TEST( published_txn( env, 0UL, NULL )->block_engine.min_slot==0UL );
  FD_TEST( published_txn( env, 0UL, NULL )->block_engine.max_slot==600UL );
  FD_TEST( published_txn( env, 0UL, NULL )->block_engine.atomic==1U );

  ulong id = published_txn( env, 0UL, NULL )->block_engine.bundle_id;
  FD_TEST( id && id==published_txn( env, 1UL, NULL )->block_engine.bundle_id );
  fd_bundle_result_t * result = &state->results[ id & (FD_BUNDLE_RESULT_MAX-1UL) ];
  FD_TEST( result->bundle_id==id && result->seq==77UL );
  fd_bundle_tile_txn_executed( state, id, 0U, FD_TXN_P_FLAGS_BUNDLE|FD_TXN_P_FLAGS_EXECUTE_SUCCESS, 100U );
  FD_TEST( result->executed==1U && !bam->report_cnt );
  fd_bundle_tile_txn_executed( state, id, 1U, FD_TXN_P_FLAGS_BUNDLE|FD_TXN_P_FLAGS_EXECUTE_SUCCESS, 200U );
  FD_TEST( !result->bundle_id && bam->report_cnt==1UL );

  /* 6. Heartbeat timeout sets defer_reset, next step resets */
  g_clock += (long)6e9;
  fd_bam_client_step( bam, &charge_busy );
  FD_TEST( bam->grpc.defer_reset==1 );
  fd_bam_client_step( bam, &charge_busy );
  FD_TEST( bam->grpc.defer_reset==0 && bam->grpc.sock.fd==-1 );

  FD_TEST( 0==close( srv_sock ) );
  fd_wksp_free_laddr( bam->grpc.grpc_client_mem );
  state->bam = NULL;
  test_bundle_env_destroy( env );
}

static void
test_bam_expect_report( fd_h2_rbuf_t * wire,
                        uint           stream_id,
                        ulong          seq,
                        int            failed ) {
  fd_h2_frame_hdr_t frame;
  fd_grpc_hdr_t     hdr;
  FD_TEST( fd_h2_rbuf_used_sz( wire )>=sizeof(frame)+sizeof(hdr) );
  fd_h2_rbuf_pop_copy( wire, &frame, sizeof(frame) );
  fd_h2_rbuf_pop_copy( wire, &hdr,   sizeof(hdr)   );
  ulong msg_sz = fd_uint_bswap( hdr.msg_sz );
  FD_TEST( frame.typlen==fd_h2_frame_typlen( FD_H2_FRAME_TYPE_DATA, sizeof(hdr)+msg_sz ) );
  FD_TEST( fd_uint_bswap( frame.r_stream_id )==stream_id && !frame.flags && !hdr.compressed );
  uchar msg[ 256 ];
  FD_TEST( msg_sz<=sizeof(msg) && msg_sz<=fd_h2_rbuf_used_sz( wire ) );
  fd_h2_rbuf_pop_copy( wire, msg, msg_sz );

  fd_pb_inbuf_t in; fd_pb_inbuf_init( &in, msg, msg_sz );
  ulong val;
  FD_TEST( fd_bundle_pb_submsg( in, 1U, &in )==1 ); /* v0 */
  FD_TEST( fd_bundle_pb_submsg( in, 3U, &in )==1 ); /* multiple_atomic_txn_batch_result */
  FD_TEST( fd_bundle_pb_submsg( in, 1U, &in )==1 ); /* results */
  FD_TEST( fd_bundle_pb_varint( in, 1U, &val )==1 && val==seq );
  if( failed ) {
    FD_TEST( fd_bundle_pb_submsg( in, 3U, &in  )==1 ); /* not_committed */
    FD_TEST( fd_bundle_pb_submsg( in, 1U, &in  )==1 ); /* transaction_error */
    FD_TEST( fd_bundle_pb_varint( in, 1U, &val )==1 && val==1UL ); /* index */
    FD_TEST( fd_bundle_pb_varint( in, 2U, &val )==1 && val==2UL ); /* ACCOUNT_NOT_FOUND */
  } else {
    FD_TEST( fd_bundle_pb_submsg( in, 2U, &in  )==1 ); /* committed */
    FD_TEST( fd_bundle_pb_submsg( in, 1U, &in  )==1 ); /* transaction_results */
    FD_TEST( fd_bundle_pb_varint( in, 1U, &val )==1 && val==seq+7UL ); /* cus_consumed */
    FD_TEST( fd_bundle_pb_varint( in, 4U, &val )==1 && val==1UL    ); /* execution_success */
  }
}

FD_UNIT_TEST( bam_result_backpressure ) {
  test_bundle_env_t env[1]; test_bundle_env_create( env, wksp );
  test_bundle_env_init_results( env, wksp );
  fd_bundle_tile_t * state = env->state;
  fd_bam_client_t bam[1] = {0};
  state->bam = bam;
  test_mock_grpc_init( state, &bam->grpc, &fd_bam_client_grpc_callbacks, bam, &env->server_sock );
  fd_grpc_client_t * grpc = bam->grpc.grpc_client;
  bam->stream = fd_grpc_client_stream_acquire( grpc, FD_BUNDLE_CLIENT_REQ_Bam_InitSchedulerStream );
  bam->heartbeat_rx   = g_clock;
  bam->heartbeat_next = LONG_MAX;
  bam->grpc.keepalive->interval = 0L;

  /* A competing request can reject the send even though the TX path is ready. */
  fd_grpc_h2_stream_t * other = fd_grpc_client_stream_acquire( grpc, FD_BUNDLE_CLIENT_REQ_Bam_GetBuilderConfig );
  FD_TEST( !fd_grpc_client_stream_send_is_blocked( grpc ) );
  fd_bundle_result_t res = { .seq=100UL, .txn_cnt=1U, .landed=1U, .cus={107U} };
  state->next_step_deadline = LONG_MAX;
  fd_bam_client_report( bam, &res );
  FD_TEST( !state->next_step_deadline );
  bam->pong_pending   = 1;
  bam->pong_id        = 9U;
  bam->leader_pending = 1;
  *state->leader_state = (fd_pack_leader_state_t){ .slot = 600UL, .slot_start_ns = g_clock, .slot_end_ns = g_clock + (long)4e8, .tick = 1UL, .cus_remaining = 1000UL };
  int busy = 0;
  fd_bam_client_step( bam, &busy );
  FD_TEST( !busy && bam->pong_pending && bam->leader_pending && bam->report_cnt==1UL && fd_h2_rbuf_is_empty( wire_rx( env ) ) );
  FD_TEST( fd_grpc_client_stream_send_msg( grpc, other, (uchar const *)"", 0UL ) );
  FD_TEST( !fd_bundle_grpc_flush( &bam->grpc ) );
  FD_TEST( !fd_h2_rbuf_is_empty( wire_rx( env ) ) );
  fd_bam_client_step( bam, &busy );
  FD_TEST( busy && !bam->pong_pending && bam->leader_pending && !fd_h2_rbuf_is_empty( wire_rx( env ) ) );
  fd_bam_client_step( bam, &busy );
  FD_TEST( busy && !bam->leader_pending && !fd_h2_rbuf_is_empty( wire_rx( env ) ) );

  /* gRPC takes ownership of the first report but cannot write it yet. */
  bam->stream->s.tx_wnd = 0U;
  grpc->conn->peer_settings.max_concurrent_streams = 1U;
  FD_TEST( fd_grpc_client_request_is_blocked( grpc ) );
  fd_bam_client_step( bam, &busy );
  FD_TEST( !bam->report_cnt && fd_grpc_client_stream_send_is_blocked( grpc ) );
  FD_TEST( fd_h2_rbuf_is_empty( wire_rx( env ) ) );
  /* Blocked TX still observes the receive deadline of an outstanding request. */
  other->has_rx_end_deadline   = 1;
  other->rx_end_deadline_nanos = g_clock+1L;
  FD_TEST( fd_bam_client_next_deadline( bam, g_clock )==other->rx_end_deadline_nanos );
  other->has_rx_end_deadline = 0;

  /* Reuse the source record, fill the queue across its wrap, and drop only the excess. */
  for( ulong j=0UL; j<=FD_BUNDLE_BAM_REPORT_MAX; j++ ) {
    res = (fd_bundle_result_t){ .seq=101UL+j, .txn_cnt=1U, .landed=1U, .cus={(uint)(108UL+j)} };
    if( !j ) {
      res.txn_cnt      = 2U;
      res.landed       = 0U;
      res.txn_err[ 0 ] = FD_RUNTIME_TXN_ERR_BUNDLE_PEER;
      res.txn_err[ 1 ] = FD_RUNTIME_TXN_ERR_ACCOUNT_NOT_FOUND;
    }
    fd_bam_client_report( bam, &res );
  }
  fd_bam_client_step( bam, &busy );
  FD_TEST( bam->report_cnt==FD_BUNDLE_BAM_REPORT_MAX && fd_h2_rbuf_is_empty( wire_rx( env ) ) );
  FD_TEST( state->metrics.result_dropped[ FD_METRICS_ENUM_BUNDLE_RESULT_DROP_REASON_V_QUEUE_FULL_IDX ]==1UL );

  /* Peer credit permits exactly one copy of every retained result, in order. */
  uint stream_id = bam->stream->s.stream_id;
  fd_h2_window_update_t update = {
    .hdr       = { .typlen=fd_h2_frame_typlen( FD_H2_FRAME_TYPE_WINDOW_UPDATE, 4UL ), .r_stream_id=fd_uint_bswap( stream_id ) },
    .increment = fd_uint_bswap( 65535U )
  };
  FD_TEST( (long)sizeof(update)==send( env->server_sock, &update, sizeof(update), 0 ) );
  fd_bam_client_step( bam, &busy );
  fd_h2_rbuf_t * wire = wire_rx( env );
  test_bam_expect_report( wire, stream_id, 100UL, 0 );
  test_bam_expect_report( wire, stream_id, 101UL, 1 );
  FD_TEST( fd_h2_rbuf_is_empty( wire ) );
  for( ulong j=1UL; j<FD_BUNDLE_BAM_REPORT_MAX; j++ ) {
    fd_bam_client_step( bam, &busy );
    wire = wire_rx( env );
    test_bam_expect_report( wire, stream_id, 101UL+j, 0 );
    FD_TEST( fd_h2_rbuf_is_empty( wire ) );
  }
  fd_bam_client_step( bam, &busy );
  FD_TEST( !bam->report_cnt && fd_h2_rbuf_is_empty( wire_rx( env ) ) );

  /* Reset counts ready and in-flight reports once and invalidates both. */
  for( ulong j=0UL; j<FD_BUNDLE_BAM_REPORT_MAX; j++ ) {
    res.seq = 400UL+j;
    fd_bam_client_report( bam, &res );
  }
  fd_bundle_result_alloc( state, 41UL, 1UL )->seq = 901UL;
  bam->grpc.defer_reset = 1;
  fd_bam_client_report( bam, &res ); /* completed while the old stream was closing */
  fd_bam_client_step( bam, &busy );
  FD_TEST( !bam->report_cnt && !bam->stream );
  FD_TEST( state->metrics.result_dropped[ FD_METRICS_ENUM_BUNDLE_RESULT_DROP_REASON_V_SESSION_RESET_IDX ]==FD_BUNDLE_BAM_REPORT_MAX+2UL );
  fd_bam_client_reset( bam );
  FD_TEST( state->metrics.result_dropped[ FD_METRICS_ENUM_BUNDLE_RESULT_DROP_REASON_V_SESSION_RESET_IDX ]==FD_BUNDLE_BAM_REPORT_MAX+2UL );

  FD_TEST( 0==close( env->server_sock ) );
  fd_wksp_free_laddr( bam->grpc.grpc_client_mem );
  test_mock_grpc_init( state, &bam->grpc, &fd_bam_client_grpc_callbacks, bam, &env->server_sock );
  bam->stream = fd_grpc_client_stream_acquire( bam->grpc.grpc_client, FD_BUNDLE_CLIENT_REQ_Bam_InitSchedulerStream );
  bam->heartbeat_rx   = g_clock;
  bam->heartbeat_next = LONG_MAX;
  bam->grpc.keepalive->interval = 0L;
  /* The next session can reuse the provider sequence, but not the old submission ID. */
  fd_bundle_result_alloc( state, 42UL, 1UL )->seq = 901UL;
  fd_bundle_tile_txn_executed( state, 41UL, 0U, FD_TXN_P_FLAGS_EXECUTE_SUCCESS,  10U );
  fd_bundle_tile_txn_executed( state, 42UL, 0U, FD_TXN_P_FLAGS_EXECUTE_SUCCESS, 908U );
  FD_TEST( bam->report_cnt==1UL );
  fd_bam_client_step( bam, &busy );
  wire = wire_rx( env );
  test_bam_expect_report( wire, bam->stream->s.stream_id, 901UL, 0 );
  FD_TEST( !bam->report_cnt && fd_h2_rbuf_is_empty( wire ) );

  fd_bam_client_reset( bam );
  fd_wksp_free_laddr( bam->grpc.grpc_client_mem );
  test_bundle_env_destroy( env );
}

static void
test_gravity_send_frame( int           fd,
                         uchar const * payload,
                         ulong         payload_sz ) {
  uchar hdr[ FD_GRAVITY_WIRE_FRAME_HDR_SZ ];
  FD_STORE( uint,  hdr,     (uint)payload_sz );
  FD_STORE( ulong, hdr+4UL, 12345UL          );
  FD_TEST( (long)sizeof(hdr)==send( fd, hdr, sizeof(hdr), 0 ) );
  FD_TEST( (long)payload_sz ==send( fd, payload, payload_sz, 0 ) );
}

static ulong
test_gravity_recv_frame( int     fd,
                         uchar * out,
                         ulong   out_max ) {
  uchar hdr[ FD_GRAVITY_WIRE_FRAME_HDR_SZ ];
  FD_TEST( (long)sizeof(hdr)==recv( fd, hdr, sizeof(hdr), MSG_WAITALL ) );
  ulong sz = (ulong)FD_LOAD( uint, hdr );
  FD_TEST( sz<=out_max );
  FD_TEST( (long)sz==recv( fd, out, sz, MSG_WAITALL ) );
  return sz;
}

FD_UNIT_TEST( gravity_client_session ) {
  test_bundle_env_t env[1];
  test_bundle_env_create( env, wksp );
  test_bundle_env_init_results( env, wksp );
  fd_bundle_tile_t * state = env->state;

  /* Jito supplies builder fee info */
  state->jito->builder.avail      = 1;
  state->jito->builder.commission = 5U;
  fd_memset( state->jito->builder.pubkey, 0x33, 32UL );
  fd_memset( state->identity_pubkey,      0x44, 32UL );

  fd_gravity_client_t gravity[1];
  fd_memset( gravity, 0, sizeof(gravity) );
  gravity->ctx        = state;
  gravity->ready_slot = ULONG_MAX;
  gravity->raw_mem    = fd_wksp_alloc_laddr( wksp, 64UL, FD_BUNDLE_GRAVITY_RX_BUF_SZ + FD_BUNDLE_GRAVITY_TX_BUF_SZ, 1UL );
  FD_TEST( gravity->raw_mem );

  int sp[2] = { -1, -1 };
  FD_TEST( 0==socketpair( AF_UNIX, SOCK_STREAM, 0, sp ) );
  gravity->sock.fd        = sp[ 1 ];
  gravity->sock.connected = 1;
  state->gravity          = gravity;

  /* 1. ClientHello sent immediately on connect */
  int charge_busy = 0;
  fd_gravity_client_step( gravity, &charge_busy );
  FD_TEST( gravity->state==FD_BUNDLE_GRAVITY_STATE_AWAIT_HELLO );
  uchar frame[ 512 ];
  ulong fsz = test_gravity_recv_frame( sp[ 0 ], frame, sizeof(frame) );
  FD_TEST( fsz==44UL && fd_memeq( frame, FD_GRAVITY_WIRE_MAGIC, 8UL ) &&
           FD_LOAD( uint, frame+8UL )==FD_GRAVITY_WIRE_BOOT_CLIENT_HELLO &&
           fd_memeq( frame+12UL, state->identity_pubkey, 32UL ) );

  /* 2. Bootstrap accepted -> Handshake + Progress -> READY */
  gravity->state          = FD_BUNDLE_GRAVITY_STATE_AWAIT_ACCEPT;
  gravity->leader_pending = 1; /* one initial Progress even with a pending leader update */
  uchar accepted[ 12 ];
  fd_memcpy( accepted, FD_GRAVITY_WIRE_MAGIC, 8UL );
  FD_STORE( uint, accepted+8UL, FD_GRAVITY_WIRE_BOOT_ACCEPTED );
  FD_TEST( fd_bundle_tile_cr_reserve( state )==0UL );
  test_gravity_send_frame( sp[ 0 ], accepted, sizeof(accepted) );
  fd_gravity_client_step( gravity, &charge_busy );
  FD_TEST( gravity->state==FD_BUNDLE_GRAVITY_STATE_READY );
  FD_TEST( fd_gravity_client_status( gravity )==FD_BUNDLE_STATE_CONNECTED );
  FD_TEST( fd_bundle_tile_cr_reserve( state )==state->stem->depths[ state->verify_out.idx ]/2UL );
  fsz = test_gravity_recv_frame( sp[ 0 ], frame, sizeof(frame) ); FD_TEST( FD_LOAD( uint, frame )==FD_GRAVITY_WIRE_C2R_HANDSHAKE );
  fsz = test_gravity_recv_frame( sp[ 0 ], frame, sizeof(frame) ); FD_TEST( FD_LOAD( uint, frame )==FD_GRAVITY_WIRE_C2R_PROGRESS  );
  FD_TEST( -1==recv( sp[ 0 ], frame, sizeof(frame), MSG_DONTWAIT ) && errno==EAGAIN );

  /* 2b. While Gravity is connected, Jito drops packets/bundles on
         already-open subscriptions but still updates builder fee info. */
  {
    uchar pkt[ 64 ];
    fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, pkt, sizeof(pkt) );
    FD_TEST( fd_pb_submsg_open( enc, 2U ) ); /* batch */
    FD_TEST( fd_pb_submsg_open( enc, 1U ) ); /* packets */
    FD_TEST( fd_pb_push_bytes( enc, 1U, "pkt0", 4UL ) );
    FD_TEST( fd_pb_submsg_close( enc ) );
    FD_TEST( fd_pb_submsg_close( enc ) );
    fd_bundle_client_grpc_callbacks.rx_msg( state->jito, pkt, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets );
    FD_TEST( published_txn_cnt( env )==0UL );

    fd_pb_encoder_init( enc, pkt, sizeof(pkt) );
    FD_TEST( fd_pb_submsg_open( enc, 1U ) ); /* bundles */
    FD_TEST( fd_pb_submsg_open( enc, 2U ) ); /* bundle */
    FD_TEST( fd_pb_submsg_open( enc, 2U ) ); /* packets */
    FD_TEST( fd_pb_push_bytes( enc, 1U, "bnd0", 4UL ) );
    FD_TEST( fd_pb_submsg_close( enc ) );
    FD_TEST( fd_pb_submsg_close( enc ) );
    FD_TEST( fd_pb_submsg_close( enc ) );
    fd_bundle_client_grpc_callbacks.rx_msg( state->jito, pkt, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles );
    FD_TEST( published_txn_cnt( env )==0UL );

    fd_pb_encoder_init( enc, pkt, sizeof(pkt) );
    FD_TEST( fd_pb_push_cstr( enc, 1U, "11111111111111111111111111111112" ) );
    FD_TEST( fd_pb_push_uint64( enc, 2U, 7UL ) );
    fd_bundle_client_grpc_callbacks.rx_msg( state->jito, pkt, fd_pb_encoder_out_sz( enc ), FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo );
    FD_TEST( state->jito->builder.avail && state->jito->builder.commission==7U );
    state->jito->builder.commission = 5U;
  }

  /* 3. Ping -> Pong */
  uchar ping[ 12 ]; FD_STORE( uint, ping, FD_GRAVITY_WIRE_R2C_PING ); FD_STORE( ulong, ping+4UL, 999UL );
  test_gravity_send_frame( sp[ 0 ], ping, sizeof(ping) );
  fd_gravity_client_step( gravity, &charge_busy );
  fsz = test_gravity_recv_frame( sp[ 0 ], frame, sizeof(frame) );
  FD_TEST( fsz==12UL && FD_LOAD( uint, frame )==FD_GRAVITY_WIRE_C2R_PONG && FD_LOAD( ulong, frame+4UL )==999UL );

  /* 4. TPU address (port - 6) & ShredReceivers */
  uchar tpu_msg[ 16 ];
  FD_STORE( uint, tpu_msg, FD_GRAVITY_WIRE_R2C_TPU_ADDRESS );
  tpu_msg[ 4 ] = 1U; FD_STORE( uint, tpu_msg+5UL, 0U ); /* Some(V4) */
  tpu_msg[ 9 ] = 10; tpu_msg[ 10 ] = 2; tpu_msg[ 11 ] = 3; tpu_msg[ 12 ] = 4;
  FD_STORE( ushort, tpu_msg+13UL, 8009U );
  test_gravity_send_frame( sp[ 0 ], tpu_msg, 15UL );
  uchar sh_msg[ 32 ];
  FD_STORE( uint,  sh_msg,      FD_GRAVITY_WIRE_R2C_SHRED_RECV );
  FD_STORE( ulong, sh_msg+4UL,  1UL );
  FD_STORE( uint,  sh_msg+12UL, 0U ); /* V4 */
  sh_msg[ 16 ] = 10; sh_msg[ 17 ] = 9; sh_msg[ 18 ] = 8; sh_msg[ 19 ] = 7;
  FD_STORE( ushort, sh_msg+20UL, 20001U );
  test_gravity_send_frame( sp[ 0 ], sh_msg, 22UL );
  fd_gravity_client_step( gravity, &charge_busy );
  FD_TEST( gravity->tpu.port==8003U && gravity->shreds.cnt==1UL && gravity->shreds.port[ 0 ]==20001U );

  /* Port <= 6 cannot subtract 6 to form a valid UDP port and must be ignored. */
  FD_STORE( ushort, tpu_msg+13UL, 6U );
  test_gravity_send_frame( sp[ 0 ], tpu_msg, 15UL );
  fd_gravity_client_step( gravity, &charge_busy );
  FD_TEST( gravity->tpu.port==8003U );

  /* 5. Graph with 1 loose txn + 1 2-txn bundle -> published in order with Jito builder info */
  *state->leader_state = (fd_pack_leader_state_t){ .slot = 500UL, .slot_start_ns = g_clock, .slot_end_ns = g_clock + (long)4e8 };
  uchar uuid[ 16 ] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
  uchar bid [ 32 ]; fd_memset( bid, 0xAB, 32UL );
  uchar tx_loose[ 80 ] = { 1 }; fd_memset( tx_loose+1UL, 0x11, 64UL );
  uchar tx_b0   [ 80 ] = { 1 }; fd_memset( tx_b0   +1UL, 0x22, 64UL );
  uchar tx_b1   [ 80 ] = { 1 }; fd_memset( tx_b1   +1UL, 0x33, 64UL );

  uchar gbuf[ 1024 ]; uchar * p = gbuf;
  FD_STORE( uint,  p, FD_GRAVITY_WIRE_R2C_GRAPH ); p += 4UL;
  FD_STORE( ulong, p, 500UL );                     p += 8UL; /* slot */
  FD_STORE( uint,  p, 0U );                        p += 4UL; /* index_in_slot */
  fd_memcpy( p, uuid, 16UL );                      p += 16UL;
  FD_STORE( ulong, p, 3UL );                       p += 8UL; /* row_offsets len */
  FD_STORE( uint,  p, 0U ); FD_STORE( uint, p+4UL, 0U ); FD_STORE( uint, p+8UL, 0U ); p += 12UL;
  FD_STORE( ulong, p, 0UL );                       p += 8UL; /* edge_cnt */
  FD_STORE( ulong, p, 2UL );                       p += 8UL; /* node_cnt */
  FD_STORE( uint,  p, 0U ); p += 4UL; fd_memcpy( p, tx_loose+1UL, 16UL ); p += 16UL; FD_STORE( uint, p, 0U ); p += 4UL;
  FD_STORE( uint,  p, 1U ); p += 4UL; fd_memcpy( p, bid,          32UL ); p += 32UL; FD_STORE( uint, p, 1U ); p += 4UL;
  FD_STORE( ulong, p, 1UL ); p += 8UL; /* 1 loose tx */
  FD_STORE( ulong, p, sizeof(tx_loose) ); p += 8UL; fd_memcpy( p, tx_loose, sizeof(tx_loose) ); p += sizeof(tx_loose);
  FD_STORE( ulong, p, 1UL ); p += 8UL; /* 1 bundle */
  fd_memcpy( p, bid, 32UL ); p += 32UL;
  FD_STORE( ulong, p, 2UL ); p += 8UL;
  FD_STORE( ulong, p, sizeof(tx_b0) ); p += 8UL; fd_memcpy( p, tx_b0, sizeof(tx_b0) ); p += sizeof(tx_b0);
  FD_STORE( ulong, p, sizeof(tx_b1) ); p += 8UL; fd_memcpy( p, tx_b1, sizeof(tx_b1) ); p += sizeof(tx_b1);
  test_gravity_send_frame( sp[ 0 ], gbuf, (ulong)(p - gbuf) );
  fd_gravity_client_step( gravity, &charge_busy );

  FD_TEST( published_txn_cnt( env )==3UL );
  fd_txn_m_t const * m0 = published_txn( env, 0UL, NULL );
  fd_txn_m_t const * m1 = published_txn( env, 1UL, NULL );
  fd_txn_m_t const * m2 = published_txn( env, 2UL, NULL );
  FD_TEST( m0->block_engine.min_slot==500UL && m0->block_engine.max_slot==500UL && !m0->block_engine.atomic && m0->block_engine.commission==5U );
  FD_TEST( fd_memeq( m0->block_engine.commission_pubkey, state->jito->builder.pubkey, 32UL ) );
  FD_TEST( m1->block_engine.min_slot==500UL && m1->block_engine.max_slot==500UL &&  m1->block_engine.atomic && m1->block_engine.bundle_txn_cnt==2UL );
  FD_TEST( m2->block_engine.bundle_id==m1->block_engine.bundle_id );

  /* Retry the same signed transactions in a new graph before the old
     graph receives any execution feedback. */
  uchar retry_uuid[ 16 ] = { 2 };
  fd_memcpy( gbuf+16UL, retry_uuid, sizeof(retry_uuid) );
  test_gravity_send_frame( sp[ 0 ], gbuf, (ulong)(p-gbuf) );
  fd_gravity_client_step( gravity, &charge_busy );
  FD_TEST( published_txn_cnt( env )==6UL );
  ulong retry_txn    = published_txn( env, 3UL, NULL )->block_engine.bundle_id;
  ulong retry_bundle = published_txn( env, 4UL, NULL )->block_engine.bundle_id;
  FD_TEST( retry_txn && retry_txn!=m0->block_engine.bundle_id );
  FD_TEST( retry_bundle && retry_bundle!=m1->block_engine.bundle_id );
  FD_TEST( retry_bundle==published_txn( env, 5UL, NULL )->block_engine.bundle_id );

  /* Only the retry's graph UUID may appear on the wire. Complete the
     bundle in reverse order, including a duplicate and an invalid index. */
  fd_bundle_tile_txn_executed( state, retry_txn,    0U, FD_TXN_P_FLAGS_EXECUTE_SUCCESS, 12345U );
  fd_bundle_tile_txn_executed( state, retry_bundle, 1U, (uint)(-FD_RUNTIME_TXN_ERR_BUNDLE_PEER)<<24, 0U );
  fd_bundle_tile_txn_executed( state, retry_bundle, 1U, FD_TXN_P_FLAGS_EXECUTE_SUCCESS, 777U );
  fd_bundle_tile_txn_executed( state, retry_bundle, UINT_MAX, FD_TXN_P_FLAGS_EXECUTE_SUCCESS, 888U );
  fd_bundle_result_t * res = &state->results[ retry_bundle & (FD_BUNDLE_RESULT_MAX-1UL) ];
  FD_TEST( res->executed==2U && !res->landed && res->txn_err[ 1 ]==FD_RUNTIME_TXN_ERR_BUNDLE_PEER );
  fd_bundle_tile_txn_executed( state, retry_bundle, 0U, (uint)(-FD_RUNTIME_TXN_ERR_ACCOUNT_NOT_FOUND)<<24, 0U );
  fd_gravity_client_step( gravity, &charge_busy );

  fsz = test_gravity_recv_frame( sp[ 0 ], frame, sizeof(frame) );
  FD_TEST( FD_LOAD( uint, frame )==FD_GRAVITY_WIRE_C2R_RESULT && FD_LOAD( ulong, frame+4UL )==500UL && fd_memeq( frame+12UL, retry_uuid, 16UL ) && FD_LOAD( uint, frame+28UL )==0U );
  fsz = test_gravity_recv_frame( sp[ 0 ], frame, sizeof(frame) );
  FD_TEST( FD_LOAD( uint, frame )==FD_GRAVITY_WIRE_C2R_RESULT && FD_LOAD( ulong, frame+4UL )==500UL && fd_memeq( frame+12UL, retry_uuid, 16UL ) && FD_LOAD( uint, frame+28UL )==1U );
  FD_TEST( !state->results[ m0->block_engine.bundle_id & (FD_BUNDLE_RESULT_MAX-1UL) ].executed );
  FD_TEST( !state->results[ m1->block_engine.bundle_id & (FD_BUNDLE_RESULT_MAX-1UL) ].executed );

  /* 6. Graph iterator bounds & kind checks, plus result_dropped metrics. */
  {
    uchar bad_node[ 24 ] = {0};
    FD_STORE( uint, bad_node, 2U ); /* invalid kind > 1 */
    fd_gravity_wire_graph_t g = {
      .nodes      = bad_node, .nodes_sz   = sizeof(bad_node),
      .txs        = bad_node, .txs_sz     = 8UL,
      .bundles    = bad_node, .bundles_sz = 40UL,
    };
    ulong         off = 0UL;
    int           is_bundle = 0;
    uchar const * ptr = NULL;
    ulong         sz  = 0UL;
    uchar const * txns[ FD_GRAVITY_WIRE_BUNDLE_TXN_MAX ];
    ulong         szs [ FD_GRAVITY_WIRE_BUNDLE_TXN_MAX ];
    FD_TEST( fd_gravity_wire_graph_node( &g, &off, &is_bundle, &ptr )==-1 );
    off = g.nodes_sz + 1UL;
    FD_TEST( fd_gravity_wire_graph_node( &g, &off, &is_bundle, &ptr )==-1 );
    off = g.txs_sz + 1UL;
    FD_TEST( fd_gravity_wire_graph_tx( &g, &off, &ptr, &sz )==-1 );
    off = g.bundles_sz + 1UL;
    FD_TEST( fd_gravity_wire_graph_bundle( &g, &off, &ptr, &sz, txns, szs )==-1 );

    fd_bundle_result_t dummy = { .txn_cnt = 1U, .landed = 1U, .cus = { 10U }, .gravity = { .slot = 500UL } };
    gravity->defer_reset = 1;
    fd_gravity_client_report( gravity, &dummy );
    FD_TEST( state->metrics.result_dropped[ FD_METRICS_ENUM_BUNDLE_RESULT_DROP_REASON_V_SESSION_RESET_IDX ]==1UL );
    gravity->defer_reset = 0;

    gravity->tx_off  = 0UL;
    gravity->tx_used = FD_BUNDLE_GRAVITY_TX_BUF_SZ;
    fd_gravity_client_report( gravity, &dummy );
    FD_TEST( state->metrics.result_dropped[ FD_METRICS_ENUM_BUNDLE_RESULT_DROP_REASON_V_QUEUE_FULL_IDX ]==1UL );
    FD_TEST( gravity->defer_reset==1 );
    gravity->defer_reset = 0;
    gravity->tx_used     = 0UL;
  }

  /* 7. 3s silence resets immediately */
  g_clock += (long)3e9;
  fd_gravity_client_step( gravity, &charge_busy );
  FD_TEST( gravity->sock.fd==-1 && gravity->state==FD_BUNDLE_GRAVITY_STATE_INIT );
  FD_TEST( fd_bundle_tile_cr_reserve( state )==0UL );

  FD_TEST( 0==close( sp[ 0 ] ) );
  fd_wksp_free_laddr( gravity->raw_mem );
  state->gravity = NULL;
  test_bundle_env_destroy( env );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  ulong cpu_idx = fd_tile_cpu_id( fd_tile_idx() );
  if( cpu_idx>fd_shmem_cpu_cnt() ) cpu_idx = 0UL;

  char const * _page_sz = fd_env_strip_cmdline_cstr ( &argc, &argv, "--page-sz",     NULL, "normal"                     );
  ulong        page_cnt = fd_env_strip_cmdline_ulong( &argc, &argv, "--page-cnt",    NULL, 4096UL                       );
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
