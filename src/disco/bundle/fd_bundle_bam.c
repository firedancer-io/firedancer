/* fd_bundle_bam.c implements the standalone Jito BAM block builder
   client (fd_bam_client_t). */

#include "fd_bundle_tile_private.h"
#include "fd_bam_registry.h"
#include "../keyguard/fd_keyguard.h"
#include "../pack/fd_pack.h"
#include "../../flamenco/runtime/fd_runtime_err.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/pb/fd_pb_encode.h"
#include "../../util/net/fd_ip4.h"

FD_STATIC_ASSERT( offsetof( fd_bam_client_t, grpc )==0UL, grpc_at_offset_0 );
FD_STATIC_ASSERT( sizeof(((fd_bam_client_t *)0)->challenge)==FD_KEYGUARD_BAM_CHALLENGE_MAX+1UL, bam_challenge_sz );
FD_STATIC_ASSERT( !(FD_BUNDLE_BAM_RESULT_MAX & (FD_BUNDLE_BAM_RESULT_MAX-1UL)), bam_result_ring_pow2 );

#define FD_BUNDLE_BAM_HEARTBEAT_INTERVAL ((long)5e9)
#define FD_BUNDLE_BAM_HEARTBEAT_TIMEOUT  ((long)6e9)  /* without a BuilderHeartBeat */
#define FD_BUNDLE_BAM_CONFIG_INTERVAL    ((long)1e9)  /* until a builder is known */
#define FD_BUNDLE_BAM_CONFIG_REFRESH     ((long)60e9) /* once a builder is known */
#define FD_BUNDLE_BAM_LOGIN_CUTOFF_SLOTS (40UL)       /* the node refuses logins this close to our leader slot */
#define FD_BUNDLE_BAM_LOGIN_RECHECK      ((long)4e8)  /* about a slot */
#define FD_BUNDLE_BAM_MSG_MAX            (512UL)      /* largest outgoing SchedulerMessage */

/* SchedulerMessageV0 oneof field IDs */
#define FD_BAM_MSG_HEARTBEAT             (1U)
#define FD_BAM_MSG_LEADER_STATE          (2U)
#define FD_BAM_MSG_BATCH_RESULT          (3U)
#define FD_BAM_MSG_AUTH_PROOF            (4U)
#define FD_BAM_MSG_PONG                  (5U)

ulong
fd_bam_client_align( void ) {
  return fd_ulong_max( alignof(fd_bam_client_t), fd_bam_registry_align() );
}

ulong
fd_bam_client_footprint( void ) {
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_bam_client_t), sizeof(fd_bam_client_t) );
  l = FD_LAYOUT_APPEND( l, fd_bam_registry_align(),  fd_bam_registry_footprint() );
  return FD_LAYOUT_FINI( l, fd_bam_client_align() );
}

void
fd_bam_client_init( fd_bam_client_t * client,
                    char const *      url ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;
  FD_SCRATCH_ALLOC_INIT( l, client );
  FD_TEST( FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_bam_client_t), sizeof(fd_bam_client_t) )==client );
  void * reg_mem = FD_SCRATCH_ALLOC_APPEND( l, fd_bam_registry_align(), fd_bam_registry_footprint() );
  FD_SCRATCH_ALLOC_FINI( l, fd_bam_client_align() );
  client->registry = fd_bam_registry_join( reg_mem, ctx, ctx->map_seed );
  char err[ 256 ];
  if( FD_UNLIKELY( fd_bam_registry_take_url( ctx, url, err, sizeof(err) )<0 ) ) {
    FD_LOG_ERR(( "%s", err ));
  }
}

static void
fd_bam_reset_session( fd_bam_client_t * client ) {
  for( ulong i=0UL; i<FD_BUNDLE_BAM_RESULT_MAX; i++ ) client->results[ i ].bundle_id = 0UL;
  client->report_head = 0UL;
  client->report_cnt  = 0UL;

  fd_bundle_grpc_reset( &client->grpc );
  client->builder         = (fd_bundle_builder_t){0};
  client->stream          = NULL;
  client->challenge_wait  = 0;
  client->stream_accepted = 0;
  client->pong_pending    = 0;
  client->heartbeat_seen  = 0;
  client->leader_pending  = 0;
  client->pong_id         = 0U;
  client->heartbeat_next  = 0L;
  client->heartbeat_rx    = 0L;
  client->challenge[ 0 ]  = '\0';
}

void
fd_bam_client_reset( fd_bam_client_t * client ) {
  fd_bam_reset_session( client );
  fd_bam_registry_pause( client->registry );
}

void
fd_bam_client_on_dns( fd_bam_client_t *        client,
                      fd_adns_result_t const * res ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;
  if( res->req_id==client->grpc.sock.dns_req_id ) {
    fd_bundle_sock_on_dns( &client->grpc.sock, ctx, res );
  } else {
    fd_bam_registry_on_dns( ctx, res );
  }
}

static int
fd_bam_login_refused( fd_bam_client_t const * client ) {
  fd_bundle_tile_t const * ctx = client->grpc.ctx;
  if( ctx->next_leader_slot==ULONG_MAX || ctx->reset_slot==ULONG_MAX ) return 0;
  return fd_ulong_sat_sub( ctx->next_leader_slot, ctx->reset_slot )<=FD_BUNDLE_BAM_LOGIN_CUTOFF_SLOTS;
}

static void
fd_bam_msg_open( fd_pb_encoder_t * enc,
                 uchar *           buf,
                 ulong             buf_sz,
                 uint              field_id ) {
  fd_pb_encoder_init( enc, buf, buf_sz );
  FD_TEST( fd_pb_submsg_open( enc, 1U       ) ); /* v0 */
  FD_TEST( fd_pb_submsg_open( enc, field_id ) ); /* msg */
}

static void
fd_bam_msg_close( fd_pb_encoder_t * enc ) {
  FD_TEST( fd_pb_submsg_close( enc ) );
  FD_TEST( fd_pb_submsg_close( enc ) );
}

static int
fd_bam_open_stream( fd_bam_client_t * client,
                    long              now ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;
  ulong const challenge_sz = strlen( client->challenge );
  uchar       payload[ FD_KEYGUARD_BAM_AUTH_MTU ];
  uchar       signature[ 64 ];
  fd_memcpy( payload, FD_KEYGUARD_BAM_AUTH_LABEL, FD_KEYGUARD_BAM_AUTH_LABEL_SZ );
  fd_memcpy( payload+FD_KEYGUARD_BAM_AUTH_LABEL_SZ, client->challenge, challenge_sz );
  fd_keyguard_client_sign( ctx->keyguard_client, signature, payload, FD_KEYGUARD_BAM_AUTH_LABEL_SZ+challenge_sz, FD_KEYGUARD_SIGN_TYPE_ED25519 );

  char pubkey_b58   [ FD_BASE58_ENCODED_32_SZ ];
  char signature_b58[ FD_BASE58_ENCODED_64_SZ ];
  fd_base58_encode_32( ctx->identity_pubkey, NULL, pubkey_b58    );
  fd_base58_encode_64( signature,            NULL, signature_b58 );

  uchar           msg[ FD_BUNDLE_BAM_MSG_MAX ];
  fd_pb_encoder_t enc[1];
  fd_bam_msg_open( enc, msg, sizeof(msg), FD_BAM_MSG_AUTH_PROOF );
  FD_TEST( fd_pb_push_cstr( enc, 1U, client->challenge ) ); /* challenge_to_sign */
  FD_TEST( fd_pb_push_cstr( enc, 2U, pubkey_b58        ) ); /* validator_pubkey */
  FD_TEST( fd_pb_push_cstr( enc, 3U, signature_b58     ) ); /* signature */
  fd_bam_msg_close( enc );

  fd_grpc_h2_stream_t * stream = fd_bundle_grpc_start_req(
      &client->grpc, FD_BUNDLE_CLIENT_REQ_Bam_InitSchedulerStream,
      "/bam_api.BamNodeApi/InitSchedulerStream",
      msg, fd_pb_encoder_out_sz( enc ), NULL, 0UL, 1, FD_GRPC_DEADLINE_HEADER );
  if( FD_UNLIKELY( !stream ) ) return 0;

  client->stream         = stream;
  client->challenge[ 0 ] = '\0';
  client->heartbeat_next = now;
  client->heartbeat_rx   = now; /* timeout runs from here until the first heartbeat */
  return 1;
}

static int
fd_bam_send( fd_bam_client_t * client,
             fd_pb_encoder_t * enc ) {
  fd_bam_msg_close( enc );
  return fd_grpc_client_stream_send_msg( client->grpc.grpc_client, client->stream, fd_pb_encoder_out( enc ), fd_pb_encoder_out_sz( enc ) );
}

static uint
fd_bam_txn_err( int err ) {
  if( FD_LIKELY( err>=FD_RUNTIME_TXN_ERR_UNBALANCED_TRANSACTION && err<=FD_RUNTIME_TXN_ERR_ACCOUNT_LOADED_TWICE ) ) return (uint)( -1-err );
  if( err>=FD_RUNTIME_TXN_ERR_BLOCKHASH_FAIL_WRONG_NONCE && err<=FD_RUNTIME_TXN_ERR_BLOCKHASH_NONCE_ALREADY_ADVANCED ) return 7U; /* BLOCKHASH_NOT_FOUND */
  return 38U; /* COMMIT_CANCELLED */
}

static int
fd_bam_send_result( fd_bam_client_t *       client,
                    fd_bam_result_t const * res ) {
  uchar           msg[ FD_BUNDLE_BAM_MSG_MAX ];
  fd_pb_encoder_t enc[1];
  fd_bam_msg_open( enc, msg, sizeof(msg), FD_BAM_MSG_BATCH_RESULT );
  FD_TEST( fd_pb_submsg_open( enc, 1U ) );                         /* results */
  FD_TEST( fd_pb_push_uint32( enc, 1U, (uint)res->seq ) );         /* seq_id */
  if( res->landed ) {
    FD_TEST( fd_pb_submsg_open( enc, 2U ) );                       /* committed */
    for( ulong j=0UL; j<res->txn_cnt; j++ ) {
      FD_TEST( fd_pb_submsg_open( enc, 1U ) );                     /* transaction_results */
      FD_TEST( fd_pb_push_uint32( enc, 1U, res->cus[ j ] ) );      /* cus_consumed */
      FD_TEST( fd_pb_push_bool  ( enc, 4U, !res->txn_err[ j ] ) ); /* execution_success */
      FD_TEST( fd_pb_submsg_close( enc ) );
    }
  } else {
    ulong failed = 0UL;
    for( ulong j=0UL; j<res->txn_cnt; j++ ) {
      if( res->txn_err[ j ] && res->txn_err[ j ]!=FD_RUNTIME_TXN_ERR_BUNDLE_PEER ) { failed = j; break; }
    }
    FD_TEST( fd_pb_submsg_open( enc, 3U ) );                       /* not_committed */
    FD_TEST( fd_pb_submsg_open( enc, 1U ) );                       /* transaction_error */
    FD_TEST( fd_pb_push_uint32( enc, 1U, (uint)failed ) );         /* index */
    FD_TEST( fd_pb_push_uint32( enc, 2U, fd_bam_txn_err( res->txn_err[ failed ] ) ) ); /* reason */
    FD_TEST( fd_pb_submsg_close( enc ) );
  }
  FD_TEST( fd_pb_submsg_close( enc ) );
  FD_TEST( fd_pb_submsg_close( enc ) );
  return fd_bam_send( client, enc );
}

void
fd_bam_client_on_txn_executed( fd_bam_client_t * client,
                               ulong             bundle_id,
                               uint              txn_idx,
                               uint              flags,
                               uint              cus ) {
  if( !bundle_id ) return;
  fd_bam_result_t * res = &client->results[ bundle_id & (FD_BUNDLE_BAM_RESULT_MAX-1UL) ];
  if( res->bundle_id!=bundle_id || txn_idx!=res->executed_cnt ) return;

  res->txn_err[ txn_idx ] = -(int)(flags>>24);
  res->cus    [ txn_idx ] = cus;
  if( ++res->executed_cnt < res->txn_cnt ) return;

  res->landed    = !!(flags & FD_TXN_P_FLAGS_EXECUTE_SUCCESS);
  res->bundle_id = 0UL;
  if( FD_UNLIKELY( !client->stream || client->grpc.defer_reset || client->report_cnt==FD_BUNDLE_BAM_REPORT_MAX ) ) return;

  client->reports[ (client->report_head+client->report_cnt) % FD_BUNDLE_BAM_REPORT_MAX ] = *res;
  if( !client->report_cnt ) client->grpc.ctx->next_step_deadline = 0L;
  client->report_cnt++;
}

static int
fd_bam_step_session( fd_bam_client_t * client,
                     long              now ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;

  /* Reconnect if BAM stops sending heartbeats. */
  if( FD_UNLIKELY( client->stream && now-client->heartbeat_rx>=FD_BUNDLE_BAM_HEARTBEAT_TIMEOUT ) ) {
    FD_LOG_WARNING(( "BAM node sent no heartbeat for %.2f seconds. Reconnecting ...",
                     (double)( now-client->heartbeat_rx )/1e9 ));
    client->grpc.defer_reset = 1;
    return 1;
  }

  /* Wait if the gRPC stream send buffer is blocked. */
  if( FD_UNLIKELY( fd_grpc_client_stream_send_is_blocked( client->grpc.grpc_client ) ) ) return 0;

  /* New connection: fetch auth challenge and then sign it. */
  if( FD_UNLIKELY( !client->stream ) ) {
    if( FD_LIKELY( fd_bundle_grpc_may_request( &client->grpc, now ) ) ) {
      if( client->challenge[ 0 ] ) {
        return fd_bam_open_stream( client, now );
      }
      if( !client->challenge_wait ) {
        client->challenge_wait = !!fd_bundle_grpc_start_req(
            &client->grpc, FD_BUNDLE_CLIENT_REQ_Bam_GetAuthChallenge,
            "/bam_api.BamNodeApi/GetAuthChallenge", "", 0UL, NULL, 0UL, 0, FD_GRPC_DEADLINE_RX_END );
        return !!client->challenge_wait;
      }
    }
    if( FD_UNLIKELY( fd_keepalive_should_tx( client->grpc.keepalive, now ) ) ) {
      fd_bundle_grpc_send_ping( &client->grpc );
      return 1;
    }
    return 0;
  }

  /* Reply to server ping with pong if needed. */
  if( FD_UNLIKELY( client->pong_pending ) ) {
    uchar           msg[ FD_BUNDLE_BAM_MSG_MAX ];
    fd_pb_encoder_t enc[1];
    fd_bam_msg_open( enc, msg, sizeof(msg), FD_BAM_MSG_PONG );
    FD_TEST( fd_pb_push_uint32( enc, 1U, client->pong_id ) ); /* id */
    if( FD_UNLIKELY( !fd_bam_send( client, enc ) ) ) return 0;
    client->pong_pending = 0;
    return 1;
  }

  /* Send periodic validator heartbeat. */
  if( FD_UNLIKELY( now>=client->heartbeat_next ) ) {
    uchar           msg[ FD_BUNDLE_BAM_MSG_MAX ];
    fd_pb_encoder_t enc[1];
    fd_bam_msg_open( enc, msg, sizeof(msg), FD_BAM_MSG_HEARTBEAT );
    FD_TEST( fd_pb_push_uint64( enc, 1U, (ulong)now/1000UL ) ); /* time_sent_microseconds */
    if( FD_UNLIKELY( !fd_bam_send( client, enc ) ) ) return 0;
    client->heartbeat_next = now + FD_BUNDLE_BAM_HEARTBEAT_INTERVAL;
    return 1;
  }

  /* Send HTTP/2 keepalive ping. */
  if( FD_UNLIKELY( fd_keepalive_should_tx( client->grpc.keepalive, now ) ) ) {
    fd_bundle_grpc_send_ping( &client->grpc );
    return 1;
  }

  /* Send fresh leader slot/tick/CU update from pack.  leader_pending
     gets armed every 5ms. */
  if( FD_UNLIKELY( client->leader_pending ) ) {
    fd_pack_leader_state_t const * state = ctx->leader_state;
    if( FD_UNLIKELY( now>=state->slot_end_ns ) ) {
      client->leader_pending = 0;
    } else {
      uchar           msg[ FD_BUNDLE_BAM_MSG_MAX ];
      fd_pb_encoder_t enc[1];
      fd_bam_msg_open( enc, msg, sizeof(msg), FD_BAM_MSG_LEADER_STATE );
      FD_TEST( fd_pb_push_uint64( enc, 1U, state->slot ) );                                          /* slot */
      FD_TEST( fd_pb_push_uint32( enc, 2U, (uint)state->tick ) );                                    /* tick */
      FD_TEST( fd_pb_push_uint32( enc, 3U, (uint)fd_ulong_min( state->cus_remaining, UINT_MAX ) ) ); /* slot_cu_budget_remaining */
      if( FD_UNLIKELY( !fd_bam_send( client, enc ) ) ) return 0;
      client->leader_pending = 0;
      return 1;
    }
  }

  /* Fetch or refresh builder fee, TPU, and shred destinations. */
  if( FD_UNLIKELY( client->stream_accepted && !client->builder.wait && now>=client->builder.valid_until &&
                   fd_bundle_grpc_may_request( &client->grpc, now ) ) ) {
    client->builder.wait = !!fd_bundle_grpc_start_req(
        &client->grpc, FD_BUNDLE_CLIENT_REQ_Bam_GetBuilderConfig,
        "/bam_api.BamNodeApi/GetBuilderConfig", "", 0UL, NULL, 0UL, 0, FD_GRPC_DEADLINE_RX_END );
    if( client->builder.wait ) client->builder.valid_until = now + FD_BUNDLE_BAM_CONFIG_INTERVAL;
    return !!client->builder.wait;
  }

  /* Drain queued batch execution results (lowest priority). */
  if( client->report_cnt ) {
    fd_bam_result_t const * res = &client->reports[ client->report_head % FD_BUNDLE_BAM_REPORT_MAX ];
    if( FD_UNLIKELY( !fd_bam_send_result( client, res ) ) ) return 0;
    client->report_head++;
    client->report_cnt--;
    return 1;
  }

  return 0;
}

static void
fd_bam_set_node( fd_bam_client_t *              client,
                 fd_bam_registry_node_t const * node ) {
  fd_bundle_tile_t * ctx  = client->grpc.ctx;
  fd_bundle_grpc_t * grpc = &client->grpc;

  char  host[ 16 ];
  ulong host_len = 0UL;
  fd_cstr_printf( host, sizeof(host), &host_len, FD_IP4_ADDR_FMT, FD_IP4_ADDR_FMT_ARGS( node->ip4 ) );
  fd_cstr_ncpy( grpc->sock.server_fqdn, host, sizeof(grpc->sock.server_fqdn) );
  grpc->sock.server_fqdn_len = host_len;
  fd_cstr_ncpy( grpc->server_sni, host, sizeof(grpc->server_sni) );
  grpc->server_sni_len       = host_len;
  grpc->sock.server_tcp_port = node->grpc_port;
  grpc->is_ssl               = 1;
  fd_memcpy( grpc->tls->server_name, host, host_len+1UL );
  grpc->tls->server_name_len = (ushort)host_len;
  grpc->tls->ca_store        = ctx->ca_store;
  if( grpc->grpc_client ) {
    fd_grpc_client_set_authority( grpc->grpc_client, host, host_len, node->grpc_port );
    fd_grpc_client_set_https( grpc->grpc_client, 1 );
  }
  fd_bam_reset_session( client );
  grpc->sock.backoff_until = 0L;
  grpc->sock.backoff_iter  = 0U;
  ctx->next_step_deadline  = 0L;
}

void
fd_bam_client_step( fd_bam_client_t * client,
                    int *             charge_busy ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;

  if( client->registry ) {
    /* If the registry gives us a BAM node, we should use it and
       overwrite the client grpc connection. */
    int                    reg_busy = 0;
    fd_bam_registry_node_t node[1];
    if( fd_bam_registry_step( ctx, &reg_busy, node ) ) {
      fd_bam_set_node( client, node );
      reg_busy = 1;
    }
    *charge_busy |= reg_busy;
  }

  /* Wait for the registry to pick a BAM node before dialing. */
  if( FD_UNLIKELY( fd_bam_registry_waiting( client->registry ) ) ) return;

  /* Don't dial a BAM node too close to our leader slot. */
  if( FD_UNLIKELY( client->grpc.sock.fd<0 && fd_bam_login_refused( client ) ) ) return;

  /* Connect to the selected BAM node and handle its I/O. */
  int rc = fd_bundle_grpc_io( &client->grpc, charge_busy );
  if( FD_LIKELY( rc>0 ) ) {
    *charge_busy |= fd_bam_step_session( client, fd_bundle_now( ctx ) );
    rc = fd_bundle_grpc_flush( &client->grpc );
  }
  if( FD_UNLIKELY( rc<0 ) ) {
    fd_bam_reset_session( client );
    ctx->metrics.transport_fail_cnt++;
    *charge_busy = 1;
  }
}

long
fd_bam_client_next_deadline( fd_bam_client_t const * client,
                             long                    now ) {
  long reg_dl = fd_bam_registry_next_deadline( client->registry );
  if( FD_UNLIKELY( fd_bam_registry_waiting( client->registry ) ) ) return reg_dl;
  if( FD_UNLIKELY( client->grpc.sock.fd<0 && fd_bam_login_refused( client ) ) ) {
    return fd_long_min( now + FD_BUNDLE_BAM_LOGIN_RECHECK, reg_dl );
  }
  long deadline = fd_bundle_grpc_next_deadline( &client->grpc, now );
  if( FD_UNLIKELY( !client->grpc.sock.connected || !client->grpc.grpc_client ) ) return fd_long_min( deadline, reg_dl );
  if( client->stream ) {
    deadline = fd_long_min( deadline, client->heartbeat_rx + FD_BUNDLE_BAM_HEARTBEAT_TIMEOUT );
  }
  if( !fd_grpc_client_stream_send_is_blocked( client->grpc.grpc_client ) ) {
    deadline = fd_long_min( deadline, fd_bundle_grpc_ping_deadline( &client->grpc ) );
    if( client->stream )
      deadline = fd_long_min( deadline, client->heartbeat_next );
    if( client->stream_accepted && !client->builder.wait && fd_bundle_grpc_may_request( &client->grpc, now ) )
      deadline = fd_long_min( deadline, client->builder.valid_until );
  }
  return fd_long_min( deadline, reg_dl );
}

int
fd_bam_client_status( fd_bam_client_t const * client ) {
  int status = fd_bundle_grpc_status( &client->grpc );
  if( FD_UNLIKELY( status!=FD_BUNDLE_STATE_CONNECTED ) ) return status;

  if( FD_UNLIKELY( !client->stream || !client->heartbeat_seen || !client->builder.avail ) ) {
    return FD_BUNDLE_STATE_CONNECTING;
  }
  return FD_BUNDLE_STATE_CONNECTED;
}

/* BAM protobuf decoders */

static void
fd_bam_handle_challenge( fd_bam_client_t * client,
                         fd_pb_inbuf_t     in ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;
  if( FD_UNLIKELY( fd_bundle_pb_cstr( in, 1U, client->challenge, sizeof(client->challenge) )<=0 ||
                   !client->challenge[ 0 ] ||
                   FD_KEYGUARD_BAM_AUTH_LABEL_SZ+strlen( client->challenge )==32UL ) ) {
    client->challenge[ 0 ] = '\0';
    ctx->metrics.decode_fail_cnt++;
    FD_LOG_WARNING(( "Invalid BAM auth challenge" ));
    fd_bundle_sock_backoff( &client->grpc.sock, ctx );
  }
}

static int
fd_bam_handle_packet( fd_bam_client_t *   client,
                      fd_bundle_batch_t * batch,
                      fd_pb_inbuf_t       in ) {
  uchar const * data    = NULL;
  ulong         data_sz = 0UL;
  ulong         revert  = 0UL;
  while( fd_pb_inbuf_sz( &in ) ) {
    fd_pb_tlv_t tlv[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( &in, tlv ) ) ) return 0;
    switch( tlv->field_id ) {
    case 1: /* data */
      data = fd_pb_tlv_bytes( &in, tlv );
      if( FD_UNLIKELY( !data ) ) return 0;
      data_sz = tlv->len;
      break;
    case 2: { /* meta */
      fd_pb_inbuf_t meta [1];
      fd_pb_inbuf_t flags[1] = {{0}};
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( &in, tlv, meta ) ||
                       fd_bundle_pb_submsg( *meta,  2U, flags   )<0 ||            /* flags */
                       fd_bundle_pb_varint( *flags, 2U, &revert )<0 ) ) return 0; /* revert_on_error */
      break;
    }
    default:
      break;
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( &in, tlv ) ) ) return 0;
  }

  batch->atomic &= !!revert;
  fd_bundle_batch_push( batch, data, data_sz, client->grpc.sock.server_ip4_addr );
  return 1;
}

static int
fd_bam_handle_batch( fd_bam_client_t * client,
                     fd_pb_inbuf_t     in ) {
  fd_bundle_batch_t batch  = { .atomic=1 };
  ulong             seq_id = 0UL;
  ulong             slot   = 0UL;
  while( fd_pb_inbuf_sz( &in ) ) {
    fd_pb_tlv_t tlv[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( &in, tlv ) ) ) return 0;
    switch( tlv->field_id ) {
    case 1: /* seq_id */
      if( FD_UNLIKELY( tlv->wire_type!=FD_PB_WIRE_TYPE_VARINT ) ) return 0;
      seq_id = (uint)tlv->varint;
      break;
    case 2: /* max_schedule_slot */
      if( FD_UNLIKELY( tlv->wire_type!=FD_PB_WIRE_TYPE_VARINT ) ) return 0;
      slot = tlv->varint;
      break;
    case 3: { /* packets */
      fd_pb_inbuf_t packet[1];
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( &in, tlv, packet ) ) ) return 0;
      if( FD_UNLIKELY( !fd_bam_handle_packet( client, &batch, *packet ) ) ) return 0;
      break;
    }
    default:
      break;
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( &in, tlv ) ) ) return 0;
  }

  /* TODO: Report NotCommitted with OUTSIDE_LEADER_SLOT for batches that
     arrive too late here or expire before reaching pack. */
  ulong bundle_id = fd_bundle_batch_publish( client->grpc.ctx, &client->builder, &batch, 1, 0UL, slot, FD_TXN_M_TPU_SOURCE_BAM );
  if( FD_LIKELY( bundle_id ) ) {
    client->results[ bundle_id & (FD_BUNDLE_BAM_RESULT_MAX-1UL) ] = (fd_bam_result_t){
      .bundle_id = bundle_id,
      .seq       = seq_id,
      .txn_cnt   = (uchar)batch.txn_cnt,
    };
  }
  return 1;
}

static int
fd_bam_handle_batches( fd_bam_client_t * client,
                       fd_pb_inbuf_t     in ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;
  if( FD_UNLIKELY( !client->builder.avail ) ) {
    ctx->metrics.missing_builder_info_fail_cnt++;
    return 1;
  }
  while( fd_pb_inbuf_sz( &in ) ) {
    fd_pb_tlv_t tlv[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( &in, tlv ) ) ) return 0;
    if( tlv->field_id==3U ) { /* batches */
      fd_pb_inbuf_t batch[1];
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( &in, tlv, batch ) ) ) return 0;
      if( FD_UNLIKELY( !fd_bam_handle_batch( client, *batch ) ) ) return 0;
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( &in, tlv ) ) ) return 0;
  }
  return 1;
}

static void
fd_bam_handle_response( fd_bam_client_t * client,
                        fd_pb_inbuf_t     in ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;
  fd_pb_inbuf_t v0[1];
  if( FD_UNLIKELY( fd_bundle_pb_submsg( in, 1U, v0 )<=0 ) ) goto fail;

  int   ping      = 0;
  ulong ping_id   = 0UL;
  int   heartbeat = 0;
  while( fd_pb_inbuf_sz( v0 ) ) {
    fd_pb_tlv_t   tlv[1];
    fd_pb_inbuf_t sub[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( v0, tlv ) ) ) goto fail;
    switch( tlv->field_id ) {
    case 1: /* heart_beat */
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( v0, tlv, sub ) ) ) goto fail;
      heartbeat = 1;
      break;
    case 2: /* multiple_atomic_txn_batch */
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( v0, tlv, sub ) ) ) goto fail;
      if( FD_UNLIKELY( !fd_bam_handle_batches( client, *sub ) ) ) goto fail;
      break;
    case 3: /* ping */
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( v0, tlv, sub ) ) ) goto fail;
      if( FD_UNLIKELY( fd_bundle_pb_varint( *sub, 1U, &ping_id )<0 ) ) goto fail;
      ping = 1;
      break;
    default:
      break;
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( v0, tlv ) ) ) goto fail;
  }

  client->stream_accepted = 1;
  if( ping ) {
    client->pong_pending = 1;
    client->pong_id      = (uint)ping_id;
  }
  if( heartbeat ) {
    client->heartbeat_seen = 1;
    client->heartbeat_rx   = fd_bundle_now( ctx );
  }
  return;

fail:
  ctx->metrics.decode_fail_cnt++;
  FD_LOG_WARNING(( "Invalid BAM scheduler response. Reconnecting ..." ));
  client->grpc.defer_reset = 1;
}

static void
fd_bam_handle_config( fd_bam_client_t * client,
                      fd_pb_inbuf_t     in ) {
  fd_bundle_tile_t * ctx = client->grpc.ctx;
  fd_pb_inbuf_t builder_cfg[1] = {{0}};
  fd_pb_inbuf_t bam_cfg    [1] = {{0}};
  fd_pb_inbuf_t tpu_sock   [1] = {{0}};
  fd_pb_inbuf_t fwd_sock   [1] = {{0}};
  char          pubkey[ FD_BASE58_ENCODED_32_SZ ] = {0};
  ulong         commission                        = 0UL;
  int const has_builder = fd_bundle_pb_submsg( in, 1U, builder_cfg );
  int const has_bam_cfg = fd_bundle_pb_submsg( in, 2U, bam_cfg     );
  if( FD_UNLIKELY( has_builder<0 || has_bam_cfg<0 ||
                   fd_bundle_pb_cstr  ( *builder_cfg, 1U, pubkey, sizeof(pubkey) )<0 ||
                   fd_bundle_pb_varint( *builder_cfg, 2U, &commission            )<0 ) ) goto decode_fail;

  fd_bundle_shred_dests_t shreds  = {0};
  int                     has_tpu = 0;
  int                     has_fwd = 0;
  if( has_bam_cfg ) {
    while( fd_pb_inbuf_sz( bam_cfg ) ) {
      fd_pb_tlv_t tlv[1];
      if( FD_UNLIKELY( !fd_pb_tlv_read( bam_cfg, tlv ) ) ) goto decode_fail;
      /* For singular sockets, check the last occurrence's wire type. */
      switch( tlv->field_id ) {
      case 3: /* tpu_sock */
        has_tpu = fd_pb_tlv_submsg( bam_cfg, tlv, tpu_sock ) ? 1 : -1;
        break;
      case 4: /* fwd_sock */
        has_fwd = fd_pb_tlv_submsg( bam_cfg, tlv, fwd_sock ) ? 1 : -1;
        break;
      case 5: { /* shred_socks */
        fd_pb_inbuf_t sub[1];
        if( FD_UNLIKELY( !fd_pb_tlv_submsg( bam_cfg, tlv, sub ) ) ) goto decode_fail;
        uint ip4 = 0U; ushort port = 0;
        if( shreds.cnt<FD_TOPO_ADTL_DESTS_MAX && fd_bundle_decode_socket( *sub, &ip4, &port ) ) {
          shreds.ip4 [ shreds.cnt ] = ip4;
          shreds.port[ shreds.cnt ] = port;
          shreds.cnt++;
        }
        break;
      }
      default:
        break;
      }
      if( FD_UNLIKELY( !fd_pb_tlv_skip( bam_cfg, tlv ) ) ) goto decode_fail;
    }
    if( FD_UNLIKELY( has_tpu<0 || has_fwd<0 ) ) goto decode_fail;
  }

  if( has_builder && fd_bundle_client_set_builder( ctx, &client->builder, pubkey, commission ) ) {
    client->builder.valid_until = fd_bundle_now( ctx ) + FD_BUNDLE_BAM_CONFIG_REFRESH;
  }

  if( has_bam_cfg && has_tpu && has_fwd ) {
    fd_bundle_decode_tpu( *tpu_sock, *fwd_sock, &client->tpu );
  }
  client->shreds = shreds;
  return;

decode_fail:
  ctx->metrics.decode_fail_cnt++;
  FD_LOG_WARNING(( "Protobuf decode of (bam_api.ConfigResponse) failed" ));
}

/* BAM gRPC callbacks */

static void fd_bam_grpc_conn_established( void * app_ctx ) { (void)app_ctx; FD_LOG_INFO(( "BAM gRPC connection established" )); }
static void fd_bam_grpc_rx_start( void * app_ctx, ulong request_ctx ) { (void)app_ctx; (void)request_ctx; }

static void
fd_bam_grpc_rx_msg( void *       app_ctx,
                    void const * protobuf,
                    ulong        protobuf_sz,
                    ulong        request_ctx ) {
  fd_bam_client_t *  client = app_ctx;
  fd_bundle_tile_t * ctx    = client->grpc.ctx;
  ctx->metrics.proto_received_bytes += protobuf_sz;
  fd_pb_inbuf_t in[1]; fd_pb_inbuf_init( in, protobuf, protobuf_sz );
  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Bam_GetAuthChallenge:    fd_bam_handle_challenge( client, *in ); break;
  case FD_BUNDLE_CLIENT_REQ_Bam_InitSchedulerStream: fd_bam_handle_response ( client, *in ); break;
  case FD_BUNDLE_CLIENT_REQ_Bam_GetBuilderConfig:    fd_bam_handle_config   ( client, *in ); break;
  default:
    FD_LOG_ERR(( "Received unexpected BAM gRPC message (request_ctx=%lu)", request_ctx ));
  }
}

static void
fd_bam_grpc_rx_end( void *                app_ctx,
                    ulong                 request_ctx,
                    fd_grpc_resp_hdrs_t * resp ) {
  fd_bam_client_t * client = app_ctx;

  switch( request_ctx ) {
  case FD_BUNDLE_CLIENT_REQ_Bam_GetAuthChallenge:    client->challenge_wait = 0;    break;
  case FD_BUNDLE_CLIENT_REQ_Bam_InitSchedulerStream: client->stream         = NULL; break;
  case FD_BUNDLE_CLIENT_REQ_Bam_GetBuilderConfig:    client->builder.wait   = 0;    break;
  }

  /* TODO: Don't reset a live BAM connection if a GetBuilderConfig
     refresh fails or times out; just retry later. */
  int is_stream = (request_ctx==FD_BUNDLE_CLIENT_REQ_Bam_InitSchedulerStream);
  fd_bundle_grpc_on_rx_end( &client->grpc, NULL, request_ctx, is_stream, resp );
}

fd_grpc_client_callbacks_t fd_bam_client_grpc_callbacks = {
  .conn_established = fd_bam_grpc_conn_established,
  .conn_dead        = fd_bundle_grpc_on_conn_dead,
  .tx_complete      = fd_bundle_grpc_on_tx_complete,
  .rx_start         = fd_bam_grpc_rx_start,
  .rx_msg           = fd_bam_grpc_rx_msg,
  .rx_end           = fd_bam_grpc_rx_end,
  .rx_timeout       = fd_bundle_grpc_on_rx_timeout,
  .ping_ack         = fd_bundle_grpc_on_ping_ack,
};
