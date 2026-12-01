/* fd_bundle_harmonic.c implements the standalone Harmonic block builder
   client (fd_harmonic_client_t) and Harmonic relayer client
   (fd_relayer_client_t). */

#include "fd_bundle_tile_private.h"
#include "../../waltz/http/fd_url.h" /* fd_url_unescape */
#include "../../ballet/pb/fd_pb_encode.h"
#include "../../util/fd_version.h"

#define BLOCK_ENGINE "/block_engine.BlockEngineValidator/"

/* Harmonic block builder client (fd_harmonic_client_t) ***************/

/* A reset or stream end while our block is streaming can lose part of
   it, and a new stream does not say where it resumes, so the rest is
   dropped. */

static void
fd_harmonic_mark_block_lost( fd_harmonic_client_t * client ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;
  if( FD_UNLIKELY( client->blocks_live &&
                   ctx->leader_state->slot!=ULONG_MAX &&
                   fd_bundle_now( ctx )<ctx->leader_state->slot_end_ns ) ) {
    FD_LOG_WARNING(( "Block engine connection reset during leader slot %lu, dropping the rest of its block", ctx->leader_state->slot ));
    client->block_lost = 1;
  }
}

void
fd_harmonic_client_reset( fd_harmonic_client_t * client ) {
  fd_harmonic_mark_block_lost( client );

  fd_bundle_grpc_reset( &client->grpc );
  fd_bundle_auther_reset( &client->auther );
  client->builder        = (fd_bundle_builder_t){0};
  client->packets_live   = 0;
  client->packets_wait   = 0;
  client->bundles_live   = 0;
  client->bundles_wait   = 0;
  client->blocks_live    = 0;
  client->blocks_wait    = 0;
  client->strategy_set   = 0;
  client->strategy_wait  = 0;
  client->endpoints_sent = 0;
}

static void
fd_harmonic_push_timestamp( fd_pb_encoder_t * enc,
                            uint              field_id,
                            long              ns ) {
  FD_TEST( fd_pb_submsg_open( enc, field_id ) );
  FD_TEST( fd_pb_push_int64( enc, 1U, ns/(long)1e9 ) );          /* seconds */
  FD_TEST( fd_pb_push_int32( enc, 2U, (int)( ns%(long)1e9 ) ) ); /* nanos */
  FD_TEST( fd_pb_submsg_close( enc ) );
}

static int
fd_harmonic_submit_leader_window_info( fd_harmonic_client_t * client ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;
  uchar           req[ 128 ];
  fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, req, sizeof(req) );
  fd_harmonic_push_timestamp( enc, 1U, ctx->leader_state->slot_start_ns ); /* start_timestamp */
  FD_TEST( fd_pb_push_uint64( enc, 2U, ctx->leader_state->slot ) );        /* slot */
  fd_harmonic_push_timestamp( enc, 3U, ctx->leader_state->slot_end_ns );   /* end_timestamp */

  if( FD_UNLIKELY( !fd_bundle_grpc_start_req(
      &client->grpc, FD_BUNDLE_CLIENT_REQ_Bundle_SubmitLeaderWindowInfo,
      BLOCK_ENGINE "SubmitLeaderWindowInfo",
      req, fd_pb_encoder_out_sz( enc ),
      client->auther.access_token, client->auther.access_token_sz,
      0, FD_GRPC_DEADLINE_RX_END ) ) ) return 0;

  client->leader_pending = 0;
  FD_LOG_INFO(( "Submitted leader window info for slot %lu", ctx->leader_state->slot ));
  return 1;
}

int
fd_harmonic_client_leader_update( fd_harmonic_client_t * client,
                                  int                    new_slot ) {
  if( !new_slot ) return 0;
  if( FD_UNLIKELY( client->leader_pending ) ) {
    FD_LOG_WARNING(( "Leader window info was never sent (superseded by slot %lu)", client->grpc.ctx->leader_state->slot ));
  }
  client->block_lost     = 0;
  client->leader_pending = 1;
  return 1;
}

static int
fd_harmonic_step_session( fd_harmonic_client_t * client,
                          long                   now ) {
  if( FD_UNLIKELY( !fd_bundle_grpc_may_request( &client->grpc, now ) ) ) return 0;
  fd_bundle_tile_t * ctx = client->grpc.ctx;

  /* Drive auth */
  if( FD_UNLIKELY( client->auther.needs_poll ) ) {
    fd_bundle_auther_poll( &client->auther, client->grpc.grpc_client, ctx->keyguard_client );
    return 1;
  }
  if( FD_UNLIKELY( client->auther.state!=FD_BUNDLE_AUTH_STATE_DONE_WAIT ) ) return 0;

  /* The leader window notice is time critical, and is only useful while
     the block stream is live and the slot has not ended */
  if( FD_UNLIKELY( client->leader_pending ) ) {
    if( FD_UNLIKELY( now>=ctx->leader_state->slot_end_ns ) ) {
      FD_LOG_WARNING(( "Leader window info for slot %lu was never sent (slot ended)", ctx->leader_state->slot ));
      client->leader_pending = 0;
    } else if( client->blocks_live && fd_harmonic_submit_leader_window_info( client ) ) {
      return 1;
    }
  }

  /* Request block builder fee info */
  if( FD_UNLIKELY( !client->builder.wait && (!client->builder.avail || now>=client->builder.next) ) ) {
    client->builder.wait = !!fd_bundle_grpc_start_req(
        &client->grpc, FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo,
        BLOCK_ENGINE "GetBlockBuilderFeeInfo", "", 0UL,
        client->auther.access_token, client->auther.access_token_sz,
        0, FD_GRPC_DEADLINE_RX_END );
    return 1;
  }

  /* Request the shred receiver to forward shreds to */
  if( FD_UNLIKELY( ctx->shred_out.mem && !client->endpoints_sent ) ) {
    if( fd_bundle_grpc_start_req(
        &client->grpc, FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockEngineEndpoints,
        BLOCK_ENGINE "GetBlockEngineEndpoints", "", 0UL,
        client->auther.access_token, client->auther.access_token_sz,
        0, FD_GRPC_DEADLINE_RX_END ) ) {
      client->endpoints_sent = 1;
    }
    return 1;
  }

  /* Set scheduling strategy before subscribing */
  if( FD_UNLIKELY( !client->strategy_set ) ) {
    if( !client->strategy_wait ) {
      uchar           req[ 32 ];
      fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, req, sizeof(req) );
      FD_TEST( fd_pb_push_int32( enc, 1U, client->strategy ) ); /* strategy */
      if( FD_LIKELY( fd_bundle_grpc_start_req(
          &client->grpc, FD_BUNDLE_CLIENT_REQ_Bundle_SetStrategy,
          BLOCK_ENGINE "SetStrategy", req, fd_pb_encoder_out_sz( enc ),
          client->auther.access_token, client->auther.access_token_sz,
          0, FD_GRPC_DEADLINE_RX_END ) ) ) {
        client->strategy_wait = 1;
      }
      return 1;
    }
  } else {
    if( FD_UNLIKELY( !client->packets_live && !client->packets_wait ) ) {
      if( FD_LIKELY( fd_bundle_grpc_start_req(
          &client->grpc, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets,
          BLOCK_ENGINE "SubscribePackets", "", 0UL,
          client->auther.access_token, client->auther.access_token_sz,
          0, FD_GRPC_DEADLINE_HEADER ) ) ) {
        client->packets_wait = 1;
      }
      return 1;
    }
    if( FD_UNLIKELY( !client->bundles_live && !client->bundles_wait ) ) {
      /* Harmonic serves bundles on SubscribeBundles2 only */
      if( FD_LIKELY( fd_bundle_grpc_start_req(
          &client->grpc, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles,
          BLOCK_ENGINE "SubscribeBundles2", "", 0UL,
          client->auther.access_token, client->auther.access_token_sz,
          0, FD_GRPC_DEADLINE_HEADER ) ) ) {
        client->bundles_wait = 1;
      }
      return 1;
    }
    if( FD_UNLIKELY( !client->blocks_live && !client->blocks_wait ) ) {
      uchar           req[ 128 ];
      fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, req, sizeof(req) );
      FD_TEST( fd_pb_push_cstr( enc, 1U, fd_version_cstr    ) ); /* version */
      FD_TEST( fd_pb_push_cstr( enc, 2U, fd_commit_ref_cstr ) ); /* commit_hash */
      if( FD_LIKELY( fd_bundle_grpc_start_req(
          &client->grpc, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBlocks,
          BLOCK_ENGINE "SubscribeBlocks2", req, fd_pb_encoder_out_sz( enc ),
          client->auther.access_token, client->auther.access_token_sz,
          0, FD_GRPC_DEADLINE_HEADER ) ) ) {
        client->blocks_wait = 1;
      }
      return 1;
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
fd_harmonic_client_step( fd_harmonic_client_t * client,
                         int *                  charge_busy ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;

  int rc = fd_bundle_grpc_io( &client->grpc, charge_busy );
  if( FD_UNLIKELY( rc<0 ) ) {
    fd_harmonic_client_reset( client );
    ctx->metrics.transport_fail_cnt++;
    *charge_busy = 1;
    return;
  }

  if( FD_LIKELY( rc>0 ) ) {
    *charge_busy |= fd_harmonic_step_session( client, fd_bundle_now( ctx ) );
  }

  if( FD_UNLIKELY( -1==fd_bundle_grpc_flush( &client->grpc ) ) ) {
    fd_harmonic_client_reset( client );
    ctx->metrics.transport_fail_cnt++;
    *charge_busy = 1;
  }
}

long
fd_harmonic_client_next_deadline( fd_harmonic_client_t const * client,
                                  long                         now ) {
  long session_deadline = LONG_MAX;
  if( fd_bundle_grpc_may_request( &client->grpc, now ) &&
      !client->auther.needs_poll &&
      client->auther.state==FD_BUNDLE_AUTH_STATE_DONE_WAIT ) {
    session_deadline = fd_bundle_grpc_ping_deadline( &client->grpc );
    if( client->builder.avail & !client->builder.wait ) {
      session_deadline = fd_long_min( session_deadline, client->builder.next );
    }
  }
  return fd_bundle_grpc_next_deadline( &client->grpc, now, session_deadline );
}

int
fd_harmonic_client_status( fd_harmonic_client_t const * client ) {
  int status = fd_bundle_grpc_status( &client->grpc );
  if( FD_UNLIKELY( status!=FD_BUNDLE_STATE_CONNECTED ) ) return status;

  if( FD_UNLIKELY( client->auther.state!=FD_BUNDLE_AUTH_STATE_DONE_WAIT ) ) return FD_BUNDLE_STATE_CONNECTING;
  if( FD_UNLIKELY( !client->builder.avail ||
                   !client->packets_live  ||
                   !client->bundles_live  ||
                   !client->blocks_live ) ) return FD_BUNDLE_STATE_CONNECTING;
  return FD_BUNDLE_STATE_CONNECTED;
}

/* Harmonic protobuf decoders */

static int
fd_harmonic_handle_block_txn( fd_harmonic_client_t * client,
                              fd_bundle_batch_t *    batch,
                              fd_pb_inbuf_t          in,
                              ulong *                cur_bundle_id ) {
  fd_bundle_tile_t * ctx  = client->grpc.ctx;
  uchar const * data      = NULL;
  ulong         data_sz   = 0UL;
  ulong         bundle_id = 0UL;
  while( fd_pb_inbuf_sz( &in ) ) {
    fd_pb_tlv_t tlv[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( &in, tlv ) ) ) return 0;
    switch( tlv->field_id ) {
    case 1: /* transaction */
      data = fd_pb_tlv_bytes( &in, tlv );
      if( FD_UNLIKELY( !data ) ) return 0;
      data_sz = tlv->len;
      break;
    case 3: /* bundle_id */
      if( FD_UNLIKELY( tlv->wire_type!=FD_PB_WIRE_TYPE_VARINT ) ) return 0;
      bundle_id = tlv->varint;
      break;
    default:
      break;
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( &in, tlv ) ) ) return 0;
  }

  if( !bundle_id || bundle_id!=*cur_bundle_id ) {
    fd_bundle_batch_publish( ctx, &client->builder, batch, ctx->leader_state->slot, 0UL );
    *batch = (fd_bundle_batch_t){ .atomic = (uchar)!!bundle_id };
    *cur_bundle_id = bundle_id;
  }
  fd_bundle_batch_push( batch, data, data_sz, client->grpc.sock.server_ip4_addr );
  return 1;
}

static void
fd_harmonic_handle_block( fd_harmonic_client_t * client,
                          fd_pb_inbuf_t          in ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;

  ulong slot = 0UL;
  if( FD_UNLIKELY( fd_bundle_pb_varint( in, 1U, &slot )<0 ) ) goto decode_fail; /* slot */
  if( FD_UNLIKELY( slot!=ctx->leader_state->slot ) ) {
    FD_LOG_INFO(( "Dropping block for slot %lu while leader for slot %lu", slot, ctx->leader_state->slot ));
    return;
  }
  if( FD_UNLIKELY( client->block_lost ) ) {
    FD_LOG_DEBUG(( "Dropping block for slot %lu, cut off by a reset", slot ));
    return;
  }

  ulong             bundle_id = 0UL;
  fd_bundle_batch_t batch     = {0};
  while( fd_pb_inbuf_sz( &in ) ) {
    fd_pb_tlv_t tlv[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( &in, tlv ) ) ) goto decode_fail;
    if( tlv->field_id==15U ) { /* transactions */
      fd_pb_inbuf_t txn[1];
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( &in, tlv, txn ) ) ) goto decode_fail;
      if( FD_UNLIKELY( !fd_harmonic_handle_block_txn( client, &batch, *txn, &bundle_id ) ) ) goto decode_fail;
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( &in, tlv ) ) ) goto decode_fail;
  }
  fd_bundle_batch_publish( ctx, &client->builder, &batch, slot, 0UL );
  return;

decode_fail:
  ctx->metrics.decode_fail_cnt++;
  FD_LOG_WARNING(( "Protobuf decode of (block.Block) failed" ));
}

static void
fd_harmonic_handle_endpoints( fd_harmonic_client_t * client,
                              fd_pb_inbuf_t          in ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;
  fd_pb_inbuf_t endpoint[1] = {{0}};
  char          addr[ 256 ] = {0};
  if( FD_UNLIKELY( fd_bundle_pb_submsg( in,        1U, endpoint           )<0 ||   /* global_endpoint */
                   fd_bundle_pb_cstr  ( *endpoint, 2U, addr, sizeof(addr) )<0 ) ) { /* shredstream_receiver_address */
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "Protobuf decode of (block_engine.GetBlockEngineEndpointResponse) failed" ));
    return;
  }
  char * colon = strrchr( addr, ':' );
  ulong  port  = colon ? fd_cstr_to_ulong( colon+1 ) : 0UL;
  if( FD_UNLIKELY( !port || port>USHORT_MAX ) ) {
    FD_LOG_WARNING(( "Invalid shred receiver `%s`", addr ));
    return;
  }
  *colon = '\0';

  uint ip4 = 0U;
  if( FD_UNLIKELY( !fd_bundle_sock_resolve_ip4( addr, &ip4 ) ) ) return;
  client->shreds = (fd_bundle_shred_dests_t){
    .cnt  = 1UL,
    .ip4  = { ip4 },
    .port = { (ushort)port },
  };
}

/* Harmonic gRPC callbacks */

static void fd_harmonic_grpc_conn_established( void * app_ctx ) { (void)app_ctx; FD_LOG_INFO(( "Harmonic gRPC connection established" )); }
static void fd_harmonic_grpc_tx_complete( void * app_ctx, ulong request_ctx ) { (void)app_ctx; (void)request_ctx; }

static void
fd_harmonic_grpc_conn_dead( void * app_ctx, uint h2_err, int closed_by ) {
  fd_harmonic_client_t * client = app_ctx;
  fd_bundle_grpc_on_conn_dead( &client->grpc, h2_err, closed_by );
}

static void
fd_harmonic_grpc_ping_ack( void * app_ctx ) {
  fd_harmonic_client_t * client = app_ctx;
  fd_bundle_grpc_on_ping_ack( &client->grpc );
}

static void
fd_harmonic_grpc_rx_timeout( void * app_ctx, ulong request_ctx, int deadline_kind ) {
  (void)deadline_kind;
  FD_LOG_WARNING(( "Request timed out: %s", fd_bundle_request_ctx_cstr( request_ctx ) ));
  fd_harmonic_client_t * client = app_ctx;
  client->grpc.defer_reset = 1;
}

static void
fd_harmonic_grpc_rx_start( void * app_ctx, ulong request_ctx ) {
  fd_harmonic_client_t * client = app_ctx;
  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets: client->packets_live = 1; client->packets_wait = 0; break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles: client->bundles_live = 1; client->bundles_wait = 0; break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBlocks:  client->blocks_live  = 1; client->blocks_wait  = 0; break;
  }
}

static void
fd_harmonic_grpc_rx_msg( void *       app_ctx,
                         void const * protobuf,
                         ulong        protobuf_sz,
                         ulong        request_ctx ) {
  fd_harmonic_client_t * client = app_ctx;
  fd_bundle_tile_t *     ctx    = client->grpc.ctx;
  ctx->metrics.proto_received_bytes += protobuf_sz;
  fd_pb_inbuf_t in[1]; fd_pb_inbuf_init( in, protobuf, protobuf_sz );
  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge:
    if( FD_UNLIKELY( !fd_bundle_auther_handle_challenge_resp( &client->auther, protobuf, protobuf_sz ) ) ) {
      ctx->metrics.decode_fail_cnt++;
      fd_bundle_sock_backoff( &client->grpc.sock, ctx, fd_bundle_now( ctx ) );
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens:
    if( FD_UNLIKELY( !fd_bundle_auther_handle_tokens_resp( &client->auther, protobuf, protobuf_sz ) ) ) {
      ctx->metrics.decode_fail_cnt++;
      fd_bundle_sock_backoff( &client->grpc.sock, ctx, fd_bundle_now( ctx ) );
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles:
    fd_bundle_handle_bundle_batch( ctx, &client->builder, client->grpc.sock.server_ip4_addr, *in, 0UL );
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets:
    fd_bundle_handle_packet_batch( ctx, *in, 2U, 0UL );
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo:
    fd_bundle_handle_builder_fee_info( ctx, &client->builder, *in );
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockEngineEndpoints:
    fd_harmonic_handle_endpoints( client, *in );
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBlocks:
    fd_harmonic_handle_block( client, *in );
    break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SetStrategy:
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubmitLeaderWindowInfo:
    break;
  default:
    FD_LOG_ERR(( "Received unexpected Harmonic gRPC message (request_ctx=%lu)", request_ctx ));
  }
}

static void
fd_harmonic_grpc_rx_end( void *                app_ctx,
                         ulong                 request_ctx,
                         fd_grpc_resp_hdrs_t * resp ) {
  fd_harmonic_client_t * client = app_ctx;
  fd_bundle_tile_t *     ctx    = client->grpc.ctx;

  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets:        client->packets_live  = 0; client->packets_wait  = 0; break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles:        client->bundles_live  = 0; client->bundles_wait  = 0; break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBlocks:         fd_harmonic_mark_block_lost( client ); client->blocks_live = 0; client->blocks_wait = 0; break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo:  client->builder.wait  = 0; break;
  case FD_BUNDLE_CLIENT_REQ_Bundle_SetStrategy:             client->strategy_wait = 0; break;
  }

  if( FD_UNLIKELY( resp->h2_status!=200 ) ) {
    FD_LOG_WARNING(( "gRPC request failed (HTTP status %u)", resp->h2_status ));
    fd_bundle_sock_backoff( &client->grpc.sock, ctx, fd_bundle_now( ctx ) );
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
      request_ctx==FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles ||
      request_ctx==FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBlocks ) {
    fd_bundle_sock_backoff( &client->grpc.sock, ctx, fd_bundle_now( ctx ) );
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
    fd_bundle_sock_backoff( &client->grpc.sock, ctx, fd_bundle_now( ctx ) );
    if( request_ctx==FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge ||
        request_ctx==FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens ) {
      fd_bundle_auther_handle_request_fail( &client->auther );
    }
    if( resp->grpc_status==FD_GRPC_STATUS_UNAUTHENTICATED ||
        resp->grpc_status==FD_GRPC_STATUS_PERMISSION_DENIED ) {
      fd_bundle_auther_reset( &client->auther );
    }
    return;
  }

  if( request_ctx==FD_BUNDLE_CLIENT_REQ_Bundle_SetStrategy ) client->strategy_set = 1;
}

fd_grpc_client_callbacks_t fd_harmonic_client_grpc_callbacks = {
  .conn_established = fd_harmonic_grpc_conn_established,
  .conn_dead        = fd_harmonic_grpc_conn_dead,
  .tx_complete      = fd_harmonic_grpc_tx_complete,
  .rx_start         = fd_harmonic_grpc_rx_start,
  .rx_msg           = fd_harmonic_grpc_rx_msg,
  .rx_end           = fd_harmonic_grpc_rx_end,
  .rx_timeout       = fd_harmonic_grpc_rx_timeout,
  .ping_ack         = fd_harmonic_grpc_ping_ack,
};

/* Harmonic relayer client (fd_relayer_client_t) **********************/

void
fd_relayer_client_reset( fd_relayer_client_t * client ) {
  fd_bundle_grpc_reset( &client->grpc );
  fd_bundle_auther_reset( &client->auther );
  client->packets_live = 0;
  client->packets_wait = 0;
  client->tpu_avail    = 0;
  client->tpu_wait     = 0;
  client->tpu_next     = 0L;
}

static int
fd_relayer_step_session( fd_relayer_client_t * client,
                         long                  now ) {
  if( FD_UNLIKELY( !fd_bundle_grpc_may_request( &client->grpc, now ) ) ) return 0;

  if( FD_UNLIKELY( client->auther.needs_poll ) ) {
    fd_bundle_auther_poll( &client->auther, client->grpc.grpc_client, client->grpc.ctx->keyguard_client );
    return 1;
  }
  if( FD_UNLIKELY( client->auther.state!=FD_BUNDLE_AUTH_STATE_DONE_WAIT ) ) return 0;

  if( FD_UNLIKELY( !client->tpu_wait && (!client->tpu_avail || now>=client->tpu_next) ) ) {
    client->tpu_wait = !!fd_bundle_grpc_start_req(
        &client->grpc, FD_BUNDLE_CLIENT_REQ_Relayer_GetTpuConfigs,
        "/relayer.Relayer/GetTpuConfigs", "", 0UL,
        client->auther.access_token, client->auther.access_token_sz,
        0, FD_GRPC_DEADLINE_RX_END );
    return 1;
  }

  if( FD_UNLIKELY( !client->packets_live && !client->packets_wait ) ) {
    if( FD_LIKELY( fd_bundle_grpc_start_req(
        &client->grpc, FD_BUNDLE_CLIENT_REQ_Relayer_SubscribePackets,
        "/relayer.Relayer/SubscribePackets", "", 0UL,
        client->auther.access_token, client->auther.access_token_sz,
        0, FD_GRPC_DEADLINE_HEADER ) ) ) {
      client->packets_wait = 1;
    }
    return 1;
  }

  if( FD_UNLIKELY( fd_keepalive_should_tx( client->grpc.keepalive, now ) ) ) {
    fd_bundle_grpc_send_ping( &client->grpc );
    return 1;
  }

  return 0;
}

void
fd_relayer_client_step( fd_relayer_client_t * client,
                        int *                 charge_busy ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;

  int rc = fd_bundle_grpc_io( &client->grpc, charge_busy );
  if( FD_UNLIKELY( rc<0 ) ) {
    fd_relayer_client_reset( client );
    ctx->metrics.transport_fail_cnt++;
    *charge_busy = 1;
    return;
  }

  if( FD_LIKELY( rc>0 ) ) {
    *charge_busy |= fd_relayer_step_session( client, fd_bundle_now( ctx ) );
  }

  if( FD_UNLIKELY( -1==fd_bundle_grpc_flush( &client->grpc ) ) ) {
    fd_relayer_client_reset( client );
    ctx->metrics.transport_fail_cnt++;
    *charge_busy = 1;
  }
}

long
fd_relayer_client_next_deadline( fd_relayer_client_t const * client,
                                 long                        now ) {
  long session_deadline = LONG_MAX;
  if( fd_bundle_grpc_may_request( &client->grpc, now ) &&
      !client->auther.needs_poll &&
      client->auther.state==FD_BUNDLE_AUTH_STATE_DONE_WAIT ) {
    session_deadline = fd_bundle_grpc_ping_deadline( &client->grpc );
    if( client->tpu_avail & !client->tpu_wait ) {
      session_deadline = fd_long_min( session_deadline, client->tpu_next );
    }
  }
  return fd_bundle_grpc_next_deadline( &client->grpc, now, session_deadline );
}

int
fd_relayer_client_status( fd_relayer_client_t const * client ) {
  int status = fd_bundle_grpc_status( &client->grpc );
  if( FD_UNLIKELY( status!=FD_BUNDLE_STATE_CONNECTED ) ) return status;

  if( FD_UNLIKELY( client->auther.state!=FD_BUNDLE_AUTH_STATE_DONE_WAIT ) ) return FD_BUNDLE_STATE_CONNECTING;
  if( FD_UNLIKELY( !client->tpu_avail || !client->packets_live ) ) return FD_BUNDLE_STATE_CONNECTING;
  return FD_BUNDLE_STATE_CONNECTED;
}

static void
fd_relayer_handle_tpu_configs( fd_relayer_client_t * client,
                               fd_pb_inbuf_t         in ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;
  fd_pb_inbuf_t tpu_sock[1] = {{0}};
  fd_pb_inbuf_t fwd_sock[1] = {{0}};
  if( FD_UNLIKELY( fd_bundle_pb_submsg( in, 1U, tpu_sock )<0 ||   /* tpu */
                   fd_bundle_pb_submsg( in, 2U, fwd_sock )<0 ) ) { /* tpu_forward */
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "Protobuf decode of (relayer.GetTpuConfigsResponse) failed" ));
    return;
  }
  fd_bundle_tpu_t tpu = {0};
  if( FD_UNLIKELY( !fd_bundle_decode_socket( *tpu_sock, &tpu.ip4,     &tpu.port     ) ||
                   !fd_bundle_decode_socket( *fwd_sock, &tpu.fwd_ip4, &tpu.fwd_port ) ) ) {
    FD_LOG_WARNING(( "Invalid relayer TPU" ));
    return;
  }
  client->tpu       = tpu;
  client->tpu_avail = 1;
  client->tpu_next  = fd_bundle_now( ctx ) + (long)60e9;
}

static void fd_relayer_grpc_conn_established( void * app_ctx ) { (void)app_ctx; FD_LOG_INFO(( "Relayer gRPC connection established" )); }
static void fd_relayer_grpc_tx_complete( void * app_ctx, ulong request_ctx ) { (void)app_ctx; (void)request_ctx; }

static void
fd_relayer_grpc_conn_dead( void * app_ctx, uint h2_err, int closed_by ) {
  fd_relayer_client_t * client = app_ctx;
  fd_bundle_grpc_on_conn_dead( &client->grpc, h2_err, closed_by );
}

static void
fd_relayer_grpc_ping_ack( void * app_ctx ) {
  fd_relayer_client_t * client = app_ctx;
  fd_bundle_grpc_on_ping_ack( &client->grpc );
}

static void
fd_relayer_grpc_rx_timeout( void * app_ctx, ulong request_ctx, int deadline_kind ) {
  (void)deadline_kind;
  FD_LOG_WARNING(( "Request timed out: %s", fd_bundle_request_ctx_cstr( request_ctx ) ));
  fd_relayer_client_t * client = app_ctx;
  client->grpc.defer_reset = 1;
}

static void
fd_relayer_grpc_rx_start( void * app_ctx, ulong request_ctx ) {
  fd_relayer_client_t * client = app_ctx;
  if( request_ctx==FD_BUNDLE_CLIENT_REQ_Relayer_SubscribePackets ) {
    client->packets_live = 1;
    client->packets_wait = 0;
  }
}

static void
fd_relayer_grpc_rx_msg( void *       app_ctx,
                        void const * protobuf,
                        ulong        protobuf_sz,
                        ulong        request_ctx ) {
  fd_relayer_client_t * client = app_ctx;
  fd_bundle_tile_t *    ctx    = client->grpc.ctx;
  ctx->metrics.proto_received_bytes += protobuf_sz;
  fd_pb_inbuf_t in[1]; fd_pb_inbuf_init( in, protobuf, protobuf_sz );
  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge:
    if( FD_UNLIKELY( !fd_bundle_auther_handle_challenge_resp( &client->auther, protobuf, protobuf_sz ) ) ) {
      ctx->metrics.decode_fail_cnt++;
      fd_bundle_sock_backoff( &client->grpc.sock, ctx, fd_bundle_now( ctx ) );
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens:
    if( FD_UNLIKELY( !fd_bundle_auther_handle_tokens_resp( &client->auther, protobuf, protobuf_sz ) ) ) {
      ctx->metrics.decode_fail_cnt++;
      fd_bundle_sock_backoff( &client->grpc.sock, ctx, fd_bundle_now( ctx ) );
    }
    break;
  case FD_BUNDLE_CLIENT_REQ_Relayer_SubscribePackets:
    fd_bundle_handle_packet_batch( ctx, *in, 3U, fd_bundle_tile_cr_reserve( ctx ) );
    break;
  case FD_BUNDLE_CLIENT_REQ_Relayer_GetTpuConfigs:
    fd_relayer_handle_tpu_configs( client, *in );
    break;
  default:
    FD_LOG_ERR(( "Received unexpected relayer gRPC message (request_ctx=%lu)", request_ctx ));
  }
}

static void
fd_relayer_grpc_rx_end( void *                app_ctx,
                        ulong                 request_ctx,
                        fd_grpc_resp_hdrs_t * resp ) {
  fd_relayer_client_t * client = app_ctx;
  fd_bundle_tile_t *    ctx    = client->grpc.ctx;

  if( request_ctx==FD_BUNDLE_CLIENT_REQ_Relayer_SubscribePackets ) { client->packets_live = 0; client->packets_wait = 0; }
  if( request_ctx==FD_BUNDLE_CLIENT_REQ_Relayer_GetTpuConfigs    )   client->tpu_wait     = 0;

  if( FD_UNLIKELY( resp->h2_status!=200 ) ) {
    FD_LOG_WARNING(( "gRPC request failed (HTTP status %u)", resp->h2_status ));
    fd_bundle_sock_backoff( &client->grpc.sock, ctx, fd_bundle_now( ctx ) );
    fd_bundle_auther_reset( &client->auther );
    client->grpc.defer_reset = 1;
    return;
  }

  resp->grpc_msg_len = (uint)fd_url_unescape( resp->grpc_msg, resp->grpc_msg_len );
  if( !resp->grpc_msg_len ) {
    fd_memcpy( resp->grpc_msg, "unknown error", 13 );
    resp->grpc_msg_len = 13;
  }

  if( request_ctx==FD_BUNDLE_CLIENT_REQ_Relayer_SubscribePackets ) {
    fd_bundle_sock_backoff( &client->grpc.sock, ctx, fd_bundle_now( ctx ) );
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
    fd_bundle_sock_backoff( &client->grpc.sock, ctx, fd_bundle_now( ctx ) );
    if( request_ctx==FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge ||
        request_ctx==FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens ) {
      fd_bundle_auther_handle_request_fail( &client->auther );
    }
    if( resp->grpc_status==FD_GRPC_STATUS_UNAUTHENTICATED ||
        resp->grpc_status==FD_GRPC_STATUS_PERMISSION_DENIED ) {
      fd_bundle_auther_reset( &client->auther );
    }
  }
}

fd_grpc_client_callbacks_t fd_relayer_client_grpc_callbacks = {
  .conn_established = fd_relayer_grpc_conn_established,
  .conn_dead        = fd_relayer_grpc_conn_dead,
  .tx_complete      = fd_relayer_grpc_tx_complete,
  .rx_start         = fd_relayer_grpc_rx_start,
  .rx_msg           = fd_relayer_grpc_rx_msg,
  .rx_end           = fd_relayer_grpc_rx_end,
  .rx_timeout       = fd_relayer_grpc_rx_timeout,
  .ping_ack         = fd_relayer_grpc_ping_ack,
};
