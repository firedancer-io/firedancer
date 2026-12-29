/* fd_bundle_jito.c implements the single-connection Jito block engine
   client (fd_bundle_client_t). */

#include "fd_bundle_tile_private.h"
#include "../../waltz/http/fd_url.h" /* fd_url_unescape */
#include "../../ballet/pb/fd_pb_tokenize.h"

#define BLOCK_ENGINE "/block_engine.BlockEngineValidator/"

/* Single-connection Jito client (fd_bundle_client_t) *****************/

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

/* fd_bundle_client_can_free_stream returns 1 if the packet subscription
   can be cancelled to make room for an auth request.  Assumes that new
   requests are blocked. */

static int
fd_bundle_client_can_free_stream( fd_bundle_client_t const * client ) {
  return client->packet_subscription_live &&
         !client->builder.wait && /* about to free a stream */
         !fd_grpc_client_stream_send_is_blocked( client->grpc.grpc_client );
}

static void
fd_bundle_client_reauth( fd_bundle_client_t * client ) {
  FD_LOG_INFO(( "Re-authenticating with bundle server" ));
  if( client->auther.state==FD_BUNDLE_AUTH_STATE_WAIT_REFRESH ) {
    fd_grpc_client_request_cancel( client->grpc.grpc_client, client->auther.inflight_req_ctx );
  }
  fd_bundle_auther_reauth( &client->auther );
}

/* fd_bundle_client_step_blocked drives auth while new requests are
   blocked.  Returns 1 if progress was made, 0 otherwise. */

static int
fd_bundle_client_step_blocked( fd_bundle_client_t * client,
                               long                 now ) {
  fd_bundle_auther_t const * auther = &client->auther;
  if( FD_UNLIKELY( auther->state>=FD_BUNDLE_AUTH_STATE_DONE_WAIT && now>=auther->reauth_at ) ) {
    fd_bundle_client_reauth( client );
    return 1;
  }

  int auth_due = auther->needs_poll ||
                 ( auther->state==FD_BUNDLE_AUTH_STATE_DONE_WAIT && now>=auther->refresh_at );
  if( FD_LIKELY( !auth_due || !fd_bundle_client_can_free_stream( client ) ) ) return 0;

  FD_LOG_INFO(( "Bundle server stream limit reached, restarting packet subscription to renew auth" ));
  fd_grpc_client_request_cancel( client->grpc.grpc_client, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets );
  client->packet_subscription_live = 0;
  return 1;
}

static int
fd_bundle_client_step_session( fd_bundle_client_t * client,
                               long                 now ) {
  if( FD_UNLIKELY( fd_bundle_sock_should_stall( &client->grpc.sock, now ) ) ) return 0;
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( client->grpc.grpc_client ) ) ) {
    return fd_bundle_client_step_blocked( client, now );
  }

  /* Drive auth */
  if( FD_UNLIKELY( client->auther.needs_poll ) ) {
    fd_bundle_auther_poll( &client->auther, client->grpc.grpc_client, client->grpc.ctx->keyguard_client, client->grpc.ctx->identity_pubkey );
    return 1;
  }
  if( client->auther.state>=FD_BUNDLE_AUTH_STATE_DONE_WAIT ) {
    if( FD_UNLIKELY( now>=client->auther.reauth_at ) ) {
      fd_bundle_client_reauth( client );
      return 1;
    }
    if( FD_UNLIKELY( client->auther.state==FD_BUNDLE_AUTH_STATE_DONE_WAIT &&
                     now>=client->auther.refresh_at ) ) {
      fd_bundle_auther_refresh( &client->auther, client->grpc.grpc_client );
      return 1;
    }
  }
  if( FD_UNLIKELY( !fd_bundle_auther_has_token( &client->auther, now ) ) ) return 0;

  /* Request block builder fee info */
  if( FD_UNLIKELY( !client->builder.wait && (!client->builder.avail || now>=client->builder.valid_until) ) ) {
    client->builder.wait = !!fd_bundle_grpc_start_req(
        &client->grpc, fd_bundle_client_req_ctx( FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo, client->auther.token_gen ),
        BLOCK_ENGINE "GetBlockBuilderFeeInfo", "", 0UL,
        client->auther.access_token, client->auther.access_token_sz,
        0, FD_GRPC_DEADLINE_RX_END );
    return !!client->builder.wait;
  }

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
  long deadline = fd_bundle_grpc_next_deadline( &client->grpc, now );
  if( client->grpc.sock.connected &&
      client->grpc.grpc_client &&
      !fd_bundle_sock_should_stall( &client->grpc.sock, now ) &&
      !client->auther.needs_poll ) {
    int blocked = fd_grpc_client_request_is_blocked( client->grpc.grpc_client );
    if( FD_LIKELY( !blocked && fd_bundle_auther_has_token( &client->auther, now ) ) ) {
      deadline = fd_long_min( deadline, fd_bundle_grpc_ping_deadline( &client->grpc ) );
      if( client->builder.avail && !client->builder.wait ) {
        deadline = fd_long_min( deadline, client->builder.valid_until );
      }
    }
    if( FD_LIKELY( client->auther.state>=FD_BUNDLE_AUTH_STATE_DONE_WAIT ) ) {
      deadline = fd_long_min( deadline, client->auther.reauth_at );
      if( client->auther.state==FD_BUNDLE_AUTH_STATE_DONE_WAIT &&
          ( !blocked || fd_bundle_client_can_free_stream( client ) ) ) {
        deadline = fd_long_min( deadline, client->auther.refresh_at );
      }
    }
  }
  return deadline;
}

int
fd_bundle_client_status( fd_bundle_client_t const * client ) {
  int status = fd_bundle_grpc_status( &client->grpc );
  if( FD_UNLIKELY( status!=FD_BUNDLE_STATE_CONNECTED ) ) return status;

  if( FD_UNLIKELY( !fd_bundle_auther_has_token( &client->auther, fd_bundle_now( client->grpc.ctx ) ) ) ) {
    return FD_BUNDLE_STATE_CONNECTING;
  }
  if( FD_UNLIKELY( ( !client->builder.avail            ) |
                   ( !client->packet_subscription_live ) |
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
fd_bundle_client_grpc_conn_dead( void * app_ctx,
                                 uint   h2_err,
                                 int    closed_by ) {
  fd_bundle_client_t * client = app_ctx;
  FD_LOG_INFO(( "Bundle gRPC connection closed %s (%u-%s)",
                closed_by ? "by peer" : "due to error",
                h2_err, fd_h2_strerror( h2_err ) ));
  client->grpc.defer_reset = 1;
}

static void
fd_bundle_client_grpc_tx_complete( void * app_ctx,
                                   ulong  request_ctx ) {
  (void)app_ctx; (void)request_ctx;
}

static void
fd_bundle_client_grpc_rx_start( void * app_ctx,
                                ulong  request_ctx ) {
  fd_bundle_client_t * client = app_ctx;
  switch( fd_bundle_client_req_kind( request_ctx ) ) {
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
  switch( fd_bundle_client_req_kind( request_ctx ) ) {
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge:
    if( FD_UNLIKELY( !fd_bundle_auther_handle_challenge_resp( &client->auther, request_ctx, protobuf, protobuf_sz ) ) ) {
      ctx->metrics.decode_fail_cnt++;
      fd_bundle_sock_backoff( &client->grpc.sock, ctx );
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens:
    if( FD_UNLIKELY( !fd_bundle_auther_handle_tokens_resp( &client->auther, request_ctx, protobuf, protobuf_sz, fd_bundle_now( ctx ) ) ) ) {
      ctx->metrics.decode_fail_cnt++;
      fd_bundle_sock_backoff( &client->grpc.sock, ctx );
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken:
    if( FD_UNLIKELY( !fd_bundle_auther_handle_refresh_resp( &client->auther, request_ctx, protobuf, protobuf_sz, fd_bundle_now( ctx ) ) ) ) {
      ctx->metrics.decode_fail_cnt++;
      fd_bundle_sock_backoff( &client->grpc.sock, ctx );
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles:
    fd_bundle_handle_bundle_batch( ctx, &client->builder, client->grpc.sock.server_ip4_addr, *in );
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets:
    fd_bundle_handle_packet_batch( ctx, *in );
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
  switch( fd_bundle_client_req_kind( request_ctx ) ) {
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
  fd_bundle_tile_t *   ctx    = client->grpc.ctx;
  int is_auth = fd_bundle_client_req_is_auth( request_ctx );
  if( FD_UNLIKELY( is_auth && !fd_bundle_auther_is_inflight( &client->auther, request_ctx ) ) ) return;
  fd_bundle_client_clear_request( client, request_ctx );

  if( FD_UNLIKELY( resp->h2_status!=200 ) ) {
    FD_LOG_WARNING(( "gRPC request failed (HTTP status %u)", resp->h2_status ));
    fd_bundle_sock_backoff( &client->grpc.sock, ctx );
    if( is_auth && fd_bundle_auther_has_token( &client->auther, fd_bundle_now( ctx ) ) ) {
      fd_bundle_auther_handle_request_fail( &client->auther, request_ctx );
      return;
    }
    fd_bundle_auther_reset( &client->auther );
    client->grpc.defer_reset = 1;
    return;
  }

  resp->grpc_msg_len = (uint)fd_url_unescape( resp->grpc_msg, resp->grpc_msg_len );
  if( !resp->grpc_msg_len ) {
    fd_memcpy( resp->grpc_msg, "unknown error", 13 );
    resp->grpc_msg_len = 13;
  }

  if( request_ctx==FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets ||
      request_ctx==FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles ) {
    fd_bundle_sock_backoff( &client->grpc.sock, ctx );
    client->grpc.defer_reset = 1;
    FD_LOG_INFO(( "%s stream failed (gRPC status %u-%s). Reconnecting ...",
                  fd_bundle_request_ctx_cstr( request_ctx ),
                  resp->grpc_status, fd_grpc_status_cstr( resp->grpc_status ) ));
    return;
  }

  if( FD_UNLIKELY( resp->grpc_status!=FD_GRPC_STATUS_OK ) ) {
    FD_LOG_INFO(( "gRPC request failed (gRPC status %u-%s): %.*s",
                  resp->grpc_status, fd_grpc_status_cstr( resp->grpc_status ),
                  (int)resp->grpc_msg_len, resp->grpc_msg ));
    fd_bundle_sock_backoff( &client->grpc.sock, ctx );
    if( is_auth ) {
      fd_bundle_auther_handle_request_fail( &client->auther, request_ctx );
    } else if( resp->grpc_status==FD_GRPC_STATUS_UNAUTHENTICATED ||
               resp->grpc_status==FD_GRPC_STATUS_PERMISSION_DENIED ) {
      fd_bundle_auther_invalidate_token( &client->auther, fd_bundle_client_req_seq( request_ctx ) );
    }
    return;
  }

  if( FD_UNLIKELY( !fd_bundle_auther_handle_request_ok( &client->auther, request_ctx ) ) ) {
    FD_LOG_WARNING(( "%s ended without response", fd_bundle_request_ctx_cstr( request_ctx ) ));
    fd_bundle_sock_backoff( &client->grpc.sock, ctx );
  }
}

static void
fd_bundle_client_grpc_rx_timeout( void * app_ctx,
                                  ulong  request_ctx,
                                  int    deadline_kind ) {
  (void)deadline_kind;
  fd_bundle_client_t * client = app_ctx;
  fd_bundle_tile_t *   ctx    = client->grpc.ctx;
  int is_auth = fd_bundle_client_req_is_auth( request_ctx );
  if( FD_UNLIKELY( is_auth && !fd_bundle_auther_is_inflight( &client->auther, request_ctx ) ) ) return;

  FD_LOG_WARNING(( "Request timed out: %s", fd_bundle_request_ctx_cstr( request_ctx ) ));
  if( is_auth && fd_bundle_auther_has_token( &client->auther, fd_bundle_now( ctx ) ) ) {
    fd_bundle_auther_handle_request_fail( &client->auther, request_ctx );
    fd_bundle_sock_backoff( &client->grpc.sock, ctx );
    return;
  }
  client->grpc.defer_reset = 1;
}

static void
fd_bundle_client_grpc_ping_ack( void * app_ctx ) {
  fd_bundle_client_t * client = app_ctx;
  fd_bundle_tile_t *   ctx    = client->grpc.ctx;
  long rtt_sample = fd_keepalive_rx( client->grpc.keepalive, fd_bundle_now( ctx ) );
  if( FD_LIKELY( rtt_sample ) ) {
    fd_rtt_sample( client->grpc.rtt, (float)rtt_sample, 0 );
    FD_LOG_DEBUG(( "Keepalive ACK" ));
  }
  ctx->metrics.ping_ack_cnt++;
}

fd_grpc_client_callbacks_t fd_bundle_client_grpc_callbacks = {
  .conn_established = fd_bundle_client_grpc_conn_established,
  .conn_dead        = fd_bundle_client_grpc_conn_dead,
  .tx_complete      = fd_bundle_client_grpc_tx_complete,
  .rx_start         = fd_bundle_client_grpc_rx_start,
  .rx_msg           = fd_bundle_client_grpc_rx_msg,
  .rx_end           = fd_bundle_client_grpc_rx_end,
  .rx_timeout       = fd_bundle_client_grpc_rx_timeout,
  .ping_ack         = fd_bundle_client_grpc_ping_ack,
};
