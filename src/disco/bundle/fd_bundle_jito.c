/* fd_bundle_jito.c implements the single-connection Jito block engine
   client (fd_bundle_client_t). */

#include "fd_bundle_tile_private.h"
#include "../../ballet/pb/fd_pb_tokenize.h"

#define BLOCK_ENGINE "/block_engine.BlockEngineValidator/"

/* Single-connection Jito client (fd_bundle_client_t) *****************/

FD_STATIC_ASSERT( offsetof( fd_bundle_client_t, grpc )==0UL, grpc_at_offset_0 );

void
fd_bundle_client_reset( fd_bundle_client_t * client ) {
  fd_bundle_grpc_reset( &client->grpc );
  fd_bundle_auther_reset( &client->auther );
  client->builder                  = (fd_bundle_builder_t){0};
  client->packet_subscription_live = 0;
  client->packet_subscription_wait = 0;
  client->bundle_subscription_live = 0;
  client->bundle_subscription_wait = 0;
}

static inline int
fd_bundle_client_subs_paused( fd_bundle_client_t const * client ) {
  fd_bundle_tile_t const * ctx = client->grpc.ctx;
  return ctx->gravity && fd_gravity_client_status( ctx->gravity )==FD_BUNDLE_STATE_CONNECTED;
}

static int
fd_bundle_client_step_session( fd_bundle_client_t * client,
                               long                 now ) {
  if( FD_UNLIKELY( !fd_bundle_grpc_may_request( &client->grpc, now ) ) ) return 0;

  /* Drive auth */
  if( FD_UNLIKELY( client->auther.needs_poll ) ) {
    fd_bundle_auther_poll( &client->auther, client->grpc.grpc_client, client->grpc.ctx->keyguard_client, client->grpc.ctx->identity_pubkey );
    return 1;
  }
  if( FD_UNLIKELY( client->auther.state!=FD_BUNDLE_AUTH_STATE_DONE_WAIT ) ) return 0;

  /* Request block builder fee info */
  if( FD_UNLIKELY( !client->builder.wait && (!client->builder.avail || now>=client->builder.valid_until) ) ) {
    client->builder.wait = !!fd_bundle_grpc_start_req(
        &client->grpc, FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo,
        BLOCK_ENGINE "GetBlockBuilderFeeInfo", "", 0UL,
        client->auther.access_token, client->auther.access_token_sz,
        0, FD_GRPC_DEADLINE_RX_END );
    return !!client->builder.wait;
  }

  if( !fd_bundle_client_subs_paused( client ) ) {
    /* Subscribe to packets */
    if( FD_UNLIKELY( !client->packet_subscription_live && !client->packet_subscription_wait ) ) {
      client->packet_subscription_wait = !!fd_bundle_grpc_start_req(
          &client->grpc, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets,
          BLOCK_ENGINE "SubscribePackets", "", 0UL,
          client->auther.access_token, client->auther.access_token_sz,
          0, FD_GRPC_DEADLINE_HEADER );
      return !!client->packet_subscription_wait;
    }

    /* Subscribe to bundles */
    if( FD_UNLIKELY( !client->bundle_subscription_live && !client->bundle_subscription_wait ) ) {
      client->bundle_subscription_wait = !!fd_bundle_grpc_start_req(
          &client->grpc, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles,
          BLOCK_ENGINE "SubscribeBundles", "", 0UL,
          client->auther.access_token, client->auther.access_token_sz,
          0, FD_GRPC_DEADLINE_HEADER );
      return !!client->bundle_subscription_wait;
    }
  }

  /* Send a PING */
  if( FD_UNLIKELY( fd_keepalive_should_tx( client->grpc.keepalive, now ) ) ) {
    fd_bundle_grpc_send_ping( &client->grpc );
    return 1;
  }

  return 0;
}

void
fd_bundle_client_step( fd_bundle_client_t * client,
                       int *                charge_busy ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;

  int rc = fd_bundle_grpc_io( &client->grpc, charge_busy );
  if( FD_LIKELY( rc>0 ) ) {
    *charge_busy |= fd_bundle_client_step_session( client, fd_bundle_now( ctx ) );
    rc = fd_bundle_grpc_flush( &client->grpc );
  }
  if( FD_UNLIKELY( rc<0 ) ) {
    fd_bundle_client_reset( client );
    ctx->metrics.transport_fail_cnt++;
    *charge_busy = 1;
  }
}

long
fd_bundle_client_next_deadline( fd_bundle_client_t const * client,
                                long                       now ) {
  long refresh = (client->builder.avail && !client->builder.wait) ? client->builder.valid_until : LONG_MAX;
  return fd_bundle_grpc_next_deadline_session( &client->grpc, &client->auther, refresh, now );
}

int
fd_bundle_client_status( fd_bundle_client_t const * client ) {
  int status = fd_bundle_grpc_status( &client->grpc );
  if( FD_UNLIKELY( status!=FD_BUNDLE_STATE_CONNECTED ) ) return status;

  if( FD_UNLIKELY( client->auther.state!=FD_BUNDLE_AUTH_STATE_DONE_WAIT ) ) {
    return FD_BUNDLE_STATE_CONNECTING;
  }
  if( FD_UNLIKELY( !client->builder.avail ) ) return FD_BUNDLE_STATE_CONNECTING;
  if( !fd_bundle_client_subs_paused( client ) &&
      FD_UNLIKELY( ( !client->packet_subscription_live ) |
                   ( !client->bundle_subscription_live ) ) ) {
    return FD_BUNDLE_STATE_CONNECTING;
  }
  return FD_BUNDLE_STATE_CONNECTED;
}

static void
fd_bundle_client_grpc_conn_established( void * app_ctx ) {
  (void)app_ctx;
  FD_LOG_INFO(( "Bundle gRPC connection established" ));
}

static void
fd_bundle_client_grpc_rx_start( void * app_ctx,
                                ulong  request_ctx ) {
  fd_bundle_client_t * client = app_ctx;
  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets:
    client->packet_subscription_live = 1;
    client->packet_subscription_wait = 0;
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles:
    client->bundle_subscription_live = 1;
    client->bundle_subscription_wait = 0;
    break;
  }
}

static void
fd_bundle_client_grpc_rx_msg( void *       app_ctx,
                              void const * protobuf,
                              ulong        protobuf_sz,
                              ulong        request_ctx ) {
  fd_bundle_client_t * client = app_ctx;
  fd_bundle_tile_t *   ctx    = client->grpc.ctx;
  ctx->metrics.proto_received_bytes += protobuf_sz;
  fd_pb_inbuf_t in[1]; fd_pb_inbuf_init( in, protobuf, protobuf_sz );
  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge:
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens:
    fd_bundle_grpc_on_auth_msg( &client->grpc, &client->auther, protobuf, protobuf_sz, request_ctx );
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles:
    if( FD_LIKELY( !fd_bundle_client_subs_paused( client ) ) ) {
      fd_bundle_handle_bundle_batch( ctx, &client->builder, client->grpc.sock.server_ip4_addr, *in );
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets:
    if( FD_LIKELY( !fd_bundle_client_subs_paused( client ) ) ) {
      fd_bundle_handle_packet_batch( ctx, *in, 2U );
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo:
    fd_bundle_handle_builder_fee_info( ctx, &client->builder, *in );
    break;
  default:
    FD_LOG_ERR(( "Received unexpected gRPC message (request_ctx=%lu)", request_ctx ));
  }
}

static void
fd_bundle_client_clear_request( fd_bundle_client_t * client,
                                ulong                request_ctx ) {
  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo:
    client->builder.wait = 0;
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets:
    client->packet_subscription_live = 0;
    client->packet_subscription_wait = 0;
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles:
    client->bundle_subscription_live = 0;
    client->bundle_subscription_wait = 0;
    break;
  }
}

static void
fd_bundle_client_grpc_rx_end( void *                app_ctx,
                              ulong                 request_ctx,
                              fd_grpc_resp_hdrs_t * resp ) {
  fd_bundle_client_t * client = app_ctx;
  fd_bundle_client_clear_request( client, request_ctx );
  int is_stream = (request_ctx==FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets ||
                   request_ctx==FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles);
  fd_bundle_grpc_on_rx_end( &client->grpc, &client->auther, request_ctx, is_stream, resp );
}

fd_grpc_client_callbacks_t fd_bundle_client_grpc_callbacks = {
  .conn_established = fd_bundle_client_grpc_conn_established,
  .conn_dead        = fd_bundle_grpc_on_conn_dead,
  .tx_complete      = fd_bundle_grpc_on_tx_complete,
  .rx_start         = fd_bundle_client_grpc_rx_start,
  .rx_msg           = fd_bundle_client_grpc_rx_msg,
  .rx_end           = fd_bundle_client_grpc_rx_end,
  .rx_timeout       = fd_bundle_grpc_on_rx_timeout,
  .ping_ack         = fd_bundle_grpc_on_ping_ack,
};
