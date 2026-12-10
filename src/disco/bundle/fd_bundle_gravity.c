/* fd_bundle_gravity.c implements the standalone Gattaca/GBX (Gravity)
   raw TCP block builder client (fd_gravity_client_t). */

#include "fd_bundle_tile_private.h"
#include "fd_gravity_wire.h"
#include "../keyguard/fd_keyguard.h"

#include <errno.h>
#include <sys/socket.h>

#define FD_BUNDLE_GRAVITY_LOGIN_TIMEOUT     ((long)10e9)
#define FD_BUNDLE_GRAVITY_IDLE_SILENCE      ((long)3e9)  /* without any frame from the relay */
#define FD_BUNDLE_GRAVITY_PROGRESS_INTERVAL ((long)1e9)
#define FD_BUNDLE_GRAVITY_CONNECTOR_VERSION "0.5.0"

FD_STATIC_ASSERT( FD_GRAVITY_WIRE_BUNDLE_TXN_MAX==FD_BUNDLE_CLIENT_MAX_TXN_PER_BUNDLE, gravity_bundle_txn_max );

static inline uchar * fd_gravity_rx_buf( fd_gravity_client_t * client ) { return (uchar *)client->raw_mem; }
static inline uchar * fd_gravity_tx_buf( fd_gravity_client_t * client ) { return (uchar *)client->raw_mem + FD_BUNDLE_GRAVITY_RX_BUF_SZ; }

void
fd_gravity_client_reset( fd_gravity_client_t * client ) {
  fd_bundle_sock_reset( &client->sock, client->ctx );
  fd_bundle_results_reset( client->ctx );
  client->defer_reset    = 0;
  client->leader_pending = 0;
  client->state          = FD_BUNDLE_GRAVITY_STATE_INIT;
  client->rx_used        = 0UL;
  client->tx_off         = 0UL;
  client->tx_used        = 0UL;
  client->last_rx        = 0L;
  client->progress_next  = 0L;
  client->ready_slot     = ULONG_MAX;
}

static int
fd_gravity_enqueue( fd_gravity_client_t * client,
                    uchar const *         payload,
                    ulong                 payload_sz,
                    long                  now ) {
  if( FD_UNLIKELY( !payload_sz ) ) return 0;
  uchar * tx_buf = fd_gravity_tx_buf( client );
  ulong   need   = FD_GRAVITY_WIRE_FRAME_HDR_SZ + payload_sz;
  if( FD_UNLIKELY( client->tx_used+need>FD_BUNDLE_GRAVITY_TX_BUF_SZ ) ) {
    ulong rem = client->tx_used - client->tx_off;
    if( rem ) memmove( tx_buf, tx_buf+client->tx_off, rem );
    client->tx_off  = 0UL;
    client->tx_used = rem;
    if( FD_UNLIKELY( rem+need>FD_BUNDLE_GRAVITY_TX_BUF_SZ ) ) {
      FD_LOG_WARNING(( "Gravity TX buffer full, resetting connection" ));
      client->defer_reset = 1;
      return 0;
    }
  }
  uchar * dst = tx_buf + client->tx_used;
  FD_STORE( uint,  dst,     (uint)payload_sz );
  FD_STORE( ulong, dst+4UL, (ulong)now       );
  fd_memcpy( dst+FD_GRAVITY_WIRE_FRAME_HDR_SZ, payload, payload_sz );
  client->tx_used += need;
  return 1;
}

static int
fd_gravity_flush( fd_gravity_client_t * client ) {
  uchar const * tx_buf = fd_gravity_tx_buf( client );
  while( client->tx_off<client->tx_used ) {
    long n = send( client->sock.fd, tx_buf+client->tx_off, client->tx_used-client->tx_off, MSG_NOSIGNAL|MSG_DONTWAIT );
    if( FD_LIKELY( n>0L ) ) {
      client->tx_off += (ulong)n;
      continue;
    }
    if( n<0L && (errno==EAGAIN || errno==EWOULDBLOCK) ) return 0;
    if( n<0L && errno==EINTR ) continue;
    FD_LOG_WARNING(( "Gravity relay send failed (%i-%s). Reconnecting ...", errno, fd_io_strerror( errno ) ));
    return -1;
  }
  client->tx_off  = 0UL;
  client->tx_used = 0UL;
  return 0;
}

static void
fd_gravity_send_progress( fd_gravity_client_t * client,
                          long                  now ) {
  fd_bundle_tile_t const * ctx = client->ctx;
  fd_gravity_wire_progress_t prog = {
    .observed_at       = (ulong)now,
    .next_leader_start = ctx->next_leader_slot,
    .next_leader_end   = ctx->next_leader_slot!=ULONG_MAX ? (ctx->next_leader_slot | 3UL) : 0UL,
  };
  if( ctx->leader_state->slot!=ULONG_MAX && now<ctx->leader_state->slot_end_ns ) {
    long dur = fd_long_max( ctx->leader_state->slot_end_ns - ctx->leader_state->slot_start_ns, 1L );
    long el  = fd_long_max( now - ctx->leader_state->slot_start_ns, 0L );
    prog.slot             = ctx->leader_state->slot;
    prog.slot_progress    = (uint)fd_ulong_min( (ulong)el*100UL/(ulong)dur, 100UL );
    prog.slot_duration_ms = (ulong)( dur/1000000L );
  } else {
    prog.slot = ctx->reset_slot!=ULONG_MAX ? ctx->reset_slot : 0UL;
  }
  uchar buf[ 128 ];
  ulong sz = fd_gravity_wire_progress( buf, sizeof(buf), &prog );
  fd_gravity_enqueue( client, buf, sz, now );
  client->progress_next = now + FD_BUNDLE_GRAVITY_PROGRESS_INTERVAL;
}

/* Reuse the Jito client's builder fee info for tip cranking when
   configured alongside Gravity. */

static fd_bundle_builder_t const *
fd_gravity_builder( fd_gravity_client_t const * client ) {
  static fd_bundle_builder_t const empty = {0};
  fd_bundle_tile_t const * ctx = client->ctx;
  if( ctx->jito && ctx->jito->builder.avail ) return &ctx->jito->builder;
  return &empty;
}

static int
fd_gravity_find_tx( fd_gravity_wire_graph_t const * g,
                    uchar const *                   key,
                    ulong *                         hint,
                    uchar const **                  out_txn,
                    ulong *                         out_sz ) {
  for( int pass=0; pass<2; pass++ ) {
    ulong off = pass ? 0UL : *hint;
    ulong end = pass ? *hint : g->txs_sz;
    while( off<end ) {
      uchar const * txn = NULL;
      ulong         sz  = 0UL;
      if( FD_UNLIKELY( fd_gravity_wire_graph_tx( g, &off, &txn, &sz )<0 ) ) return 0;
      uchar const * sig = fd_gravity_wire_sig_prefix( txn, sz );
      if( sig && fd_memeq( sig, key, 16UL ) ) {
        *hint    = off;
        *out_txn = txn;
        *out_sz  = sz;
        return 1;
      }
    }
  }
  return 0;
}

static int
fd_gravity_find_bundle( fd_gravity_wire_graph_t const * g,
                        uchar const *                   key,
                        ulong *                         hint,
                        ulong *                         out_cnt,
                        uchar const **                  out_txns,
                        ulong *                         out_szs ) {
  for( int pass=0; pass<2; pass++ ) {
    ulong off = pass ? 0UL : *hint;
    ulong end = pass ? *hint : g->bundles_sz;
    while( off<end ) {
      uchar const * id  = NULL;
      ulong         cnt = 0UL;
      if( FD_UNLIKELY( fd_gravity_wire_graph_bundle( g, &off, &id, &cnt, out_txns, out_szs )<0 ) ) return 0;
      if( fd_memeq( id, key, 32UL ) ) {
        *hint    = off;
        *out_cnt = cnt;
        return 1;
      }
    }
  }
  return 0;
}

static void
fd_gravity_handle_graph( fd_gravity_client_t *           client,
                         fd_gravity_wire_graph_t const * g,
                         long                            now ) {
  fd_bundle_tile_t * ctx = client->ctx;
  if( FD_UNLIKELY( g->slot!=ctx->leader_state->slot ) ) {
    FD_LOG_DEBUG(( "Dropping Gravity graph for slot %lu while leader for slot %lu", g->slot, ctx->leader_state->slot ));
    return;
  }

  fd_bundle_builder_t const * builder = fd_gravity_builder( client );

  ulong node_off    = 0UL;
  ulong tx_hint     = 0UL;
  ulong bundle_hint = 0UL;
  for( ulong i=0UL; i<g->node_cnt; i++ ) {
    int           is_bundle = 0;
    uchar const * key       = NULL;
    if( FD_UNLIKELY( fd_gravity_wire_graph_node( g, &node_off, &is_bundle, &key )<0 ) ) {
      ctx->metrics.decode_fail_cnt++;
      return;
    }

    uchar const * txns[ FD_GRAVITY_WIRE_BUNDLE_TXN_MAX ];
    ulong         szs [ FD_GRAVITY_WIRE_BUNDLE_TXN_MAX ];
    ulong         cnt = 1UL;
    int           ok  = is_bundle ? fd_gravity_find_bundle( g, key, &bundle_hint, &cnt, txns, szs )
                                  : fd_gravity_find_tx    ( g, key, &tx_hint,     &txns[ 0 ], &szs[ 0 ] );
    if( FD_UNLIKELY( !ok ) ) continue;

    fd_bundle_batch_t batch = { .atomic = (uchar)is_bundle };
    for( ulong k=0UL; k<cnt; k++ ) fd_bundle_batch_push( &batch, txns[ k ], szs[ k ], client->sock.server_ip4_addr );
    ulong bundle_id = fd_bundle_batch_publish( ctx, builder, &batch, g->slot, g->slot );
    if( FD_LIKELY( bundle_id ) ) {
      fd_bundle_result_t * res = fd_bundle_result_alloc( ctx, bundle_id, batch.txn_cnt );
      res->gravity.slot        = g->slot;
      res->gravity.graph_rx_at = (ulong)now;
      res->gravity.is_bundle   = batch.atomic;
      fd_memcpy( res->gravity.graph_uuid, g->uuid, 16UL );
      fd_memcpy( res->gravity.key,        key,     batch.atomic ? 32UL : 16UL );
    }
  }
}

static void
fd_gravity_on_frame( fd_gravity_client_t * client,
                     uchar const *         payload,
                     ulong                 sz,
                     long                  now ) {
  fd_bundle_tile_t * ctx = client->ctx;
  client->last_rx = now;
  ctx->metrics.proto_received_bytes += sz;

  if( FD_UNLIKELY( client->state!=FD_BUNDLE_GRAVITY_STATE_READY ) ) {
    uchar const * challenge = NULL;
    uint tag = fd_gravity_wire_boot_decode( payload, sz, &challenge );
    if( client->state==FD_BUNDLE_GRAVITY_STATE_AWAIT_HELLO && tag==FD_GRAVITY_WIRE_BOOT_SERVER_HELLO ) {
      uchar login_msg[ FD_GRAVITY_WIRE_LOGIN_MSG_SZ ];
      uchar sig[ 64 ];
      fd_gravity_wire_login_msg( login_msg, ctx->identity_pubkey, challenge );
      fd_keyguard_client_sign( ctx->keyguard_client, sig, login_msg, sizeof(login_msg), FD_KEYGUARD_SIGN_TYPE_ED25519 );
      uchar buf[ 128 ];
      ulong out_sz = fd_gravity_wire_auth_proof( buf, sizeof(buf), sig );
      if( fd_gravity_enqueue( client, buf, out_sz, now ) ) client->state = FD_BUNDLE_GRAVITY_STATE_AWAIT_ACCEPT;
      return;
    }
    if( client->state==FD_BUNDLE_GRAVITY_STATE_AWAIT_ACCEPT && tag==FD_GRAVITY_WIRE_BOOT_ACCEPTED ) {
      uchar buf[ 256 ];
      ulong out_sz = fd_gravity_wire_handshake( buf, sizeof(buf), ctx->identity_pubkey,
                                                FD_BUNDLE_GRAVITY_CONNECTOR_VERSION, 1U, 10000U );
      if( fd_gravity_enqueue( client, buf, out_sz, now ) ) client->state = FD_BUNDLE_GRAVITY_STATE_READY;
      return;
    }
    FD_LOG_WARNING(( "Gravity bootstrap rejected or unexpected frame (state=%u tag=%u)", client->state, tag ));
    client->defer_reset = 1;
    return;
  }

  fd_gravity_wire_msg_t msg[1];
  int err = fd_gravity_wire_msg_decode( payload, sz, msg );
  if( FD_UNLIKELY( err<0 ) ) {
    ctx->metrics.decode_fail_cnt++;
    if( sz<4UL ) FD_LOG_WARNING(( "Truncated Gravity relay message (sz=%lu). Reconnecting ...", sz ));
    else         FD_LOG_WARNING(( "Invalid Gravity relay message (tag=%u). Reconnecting ...", msg->tag ));
    client->defer_reset = 1;
    return;
  }
  if( err>0 ) return; /* ignored message type */

  switch( msg->tag ) {
  case FD_GRAVITY_WIRE_R2C_GRAPH:
    fd_gravity_handle_graph( client, msg->graph, now );
    break;
  case FD_GRAVITY_WIRE_R2C_PING: {
    uchar buf[ 32 ];
    ulong out_sz = fd_gravity_wire_pong( buf, sizeof(buf), msg->ping );
    fd_gravity_enqueue( client, buf, out_sz, now );
    break;
  }
  case FD_GRAVITY_WIRE_R2C_TPU_ADDRESS:
    if( !msg->tpu.ip4 ) {
      client->tpu = (fd_bundle_tpu_t){0};
    } else if( msg->tpu.port>6U ) {
      /* Gravity sends the QUIC TPU port directly; gossip adds +6 to UDP */
      ushort udp_port = (ushort)( msg->tpu.port - 6U );
      client->tpu = (fd_bundle_tpu_t){ .ip4 = msg->tpu.ip4, .port = udp_port, .fwd_ip4 = msg->tpu.ip4, .fwd_port = udp_port };
    } else {
      FD_LOG_WARNING(( "Ignoring Gravity TPU with invalid port %u", msg->tpu.port ));
    }
    break;
  case FD_GRAVITY_WIRE_R2C_SHRED_RECV:
    client->shreds = msg->shred_dests;
    break;
  case FD_GRAVITY_WIRE_R2C_BE_CHALLENGE: {
    uchar sig[ 64 ];
    fd_keyguard_client_sign( ctx->keyguard_client, sig, msg->be_challenge, FD_GRAVITY_WIRE_BE_CHALLENGE_SZ,
                             FD_KEYGUARD_SIGN_TYPE_PUBKEY_CONCAT_ED25519 );
    uchar buf[ 128 ];
    ulong out_sz = fd_gravity_wire_be_challenge_sig( buf, sizeof(buf), msg->be_challenge, sig );
    fd_gravity_enqueue( client, buf, out_sz, now );
    break;
  }
  default:
    break;
  }
}

static int
fd_gravity_rx( fd_gravity_client_t * client,
               long                  now,
               int *                 charge_busy ) {
  uchar * rx_buf = fd_gravity_rx_buf( client );
  for(;;) {
    ulong avail = FD_BUNDLE_GRAVITY_RX_BUF_SZ - client->rx_used;
    if( FD_UNLIKELY( !avail ) ) {
      FD_LOG_WARNING(( "Gravity RX buffer full. Reconnecting ..." ));
      return -1;
    }
    long n = recv( client->sock.fd, rx_buf+client->rx_used, avail, MSG_NOSIGNAL|MSG_DONTWAIT );
    if( n>0L ) {
      client->rx_used += (ulong)n;
      *charge_busy = 1;
      break;
    }
    if( n==0L ) {
      FD_LOG_INFO(( "Gravity relay closed connection. Reconnecting ..." ));
      return -1;
    }
    if( errno==EAGAIN || errno==EWOULDBLOCK ) break;
    if( errno==EINTR ) continue;
    FD_LOG_WARNING(( "Gravity relay recv failed (%i-%s). Reconnecting ...", errno, fd_io_strerror( errno ) ));
    return -1;
  }

  ulong off = 0UL;
  while( client->rx_used - off >= FD_GRAVITY_WIRE_FRAME_HDR_SZ ) {
    ulong payload_sz = (ulong)FD_LOAD( uint, rx_buf+off );
    if( FD_UNLIKELY( payload_sz > FD_BUNDLE_GRAVITY_RX_BUF_SZ - FD_GRAVITY_WIRE_FRAME_HDR_SZ ) ) {
      FD_LOG_WARNING(( "Gravity relay sent oversized frame (%lu bytes). Reconnecting ...", payload_sz ));
      return -1;
    }
    ulong frame_sz = FD_GRAVITY_WIRE_FRAME_HDR_SZ + payload_sz;
    if( client->rx_used - off < frame_sz ) break;
    fd_gravity_on_frame( client, rx_buf+off+FD_GRAVITY_WIRE_FRAME_HDR_SZ, payload_sz, now );
    off += frame_sz;
    *charge_busy = 1;
    if( FD_UNLIKELY( client->defer_reset ) ) return 0;
  }
  if( off ) {
    ulong rem = client->rx_used - off;
    if( rem ) memmove( rx_buf, rx_buf+off, rem );
    client->rx_used = rem;
  }
  return 0;
}

static int
fd_gravity_step_session( fd_gravity_client_t * client,
                         long                  now ) {
  fd_bundle_tile_t * ctx = client->ctx;
  if( FD_UNLIKELY( client->state==FD_BUNDLE_GRAVITY_STATE_INIT ) ) {
    uchar buf[ 64 ];
    ulong sz = fd_gravity_wire_client_hello( buf, sizeof(buf), ctx->identity_pubkey );
    if( fd_gravity_enqueue( client, buf, sz, now ) ) {
      client->state   = FD_BUNDLE_GRAVITY_STATE_AWAIT_HELLO;
      client->last_rx = now;
      return 1;
    }
    return 0;
  }

  long timeout = client->state==FD_BUNDLE_GRAVITY_STATE_READY ? FD_BUNDLE_GRAVITY_IDLE_SILENCE : FD_BUNDLE_GRAVITY_LOGIN_TIMEOUT;
  if( FD_UNLIKELY( now - client->last_rx >= timeout ) ) {
    FD_LOG_WARNING(( "Gravity relay timed out (state=%u, silent %.2fs). Reconnecting ...",
                     client->state, (double)( now - client->last_rx )/1e9 ));
    client->defer_reset = 1;
    return 1;
  }

  if( FD_UNLIKELY( client->state!=FD_BUNDLE_GRAVITY_STATE_READY ) ) return 0;

  if( FD_UNLIKELY( client->leader_pending ) ) {
    client->leader_pending = 0;
    if( ctx->leader_state->slot!=ULONG_MAX && ctx->leader_state->slot!=client->ready_slot ) {
      uchar buf[ 32 ];
      ulong sz = fd_gravity_wire_ready_for_tips( buf, sizeof(buf), ctx->leader_state->slot );
      fd_gravity_enqueue( client, buf, sz, now );
      client->ready_slot = ctx->leader_state->slot;
    }
    fd_gravity_send_progress( client, now );
    return 1;
  }

  if( FD_UNLIKELY( now>=client->progress_next ) ) {
    fd_gravity_send_progress( client, now );
    return 1;
  }

  return 0;
}

void
fd_gravity_client_step( fd_gravity_client_t * client,
                        int *                 charge_busy ) {
  fd_bundle_tile_t * ctx = client->ctx;

  int conn_rc = fd_bundle_sock_step_connect( &client->sock, ctx, "tcp",
                                             client->sock.server_fqdn,
                                             charge_busy );
  if( FD_UNLIKELY( conn_rc<0  ) ) goto reset;
  if( FD_UNLIKELY( conn_rc==0 ) ) return;

  if( FD_UNLIKELY( client->defer_reset ) ) goto reset;
  if( FD_UNLIKELY( -1==fd_gravity_rx( client, fd_bundle_now( ctx ), charge_busy ) || client->defer_reset ) ) goto reset;

  *charge_busy |= fd_gravity_step_session( client, fd_bundle_now( ctx ) );
  if( FD_UNLIKELY( client->defer_reset ) ) goto reset;

  if( FD_UNLIKELY( client->tx_off<client->tx_used ) ) {
    if( FD_UNLIKELY( -1==fd_gravity_flush( client ) ) ) goto reset;
  }

  fd_bundle_sock_epoll_out( &client->sock, ctx, client->tx_off<client->tx_used );
  return;

reset:
  fd_gravity_client_reset( client );
  ctx->metrics.transport_fail_cnt++;
  *charge_busy = 1;
}

int
fd_gravity_client_status( fd_gravity_client_t const * client ) {
  if( FD_UNLIKELY( !client->sock.connected ) ) return FD_BUNDLE_STATE_DISCONNECTED;
  return client->state==FD_BUNDLE_GRAVITY_STATE_READY ? FD_BUNDLE_STATE_CONNECTED : FD_BUNDLE_STATE_CONNECTING;
}

long
fd_gravity_client_next_deadline( fd_gravity_client_t const * client,
                                 long                        now ) {
  if( FD_UNLIKELY( !client->sock.connected ) ) return fd_bundle_sock_connect_deadline( &client->sock, now );
  if( FD_UNLIKELY( client->state==FD_BUNDLE_GRAVITY_STATE_INIT ) ) return now;

  long timeout  = client->state==FD_BUNDLE_GRAVITY_STATE_READY ? FD_BUNDLE_GRAVITY_IDLE_SILENCE : FD_BUNDLE_GRAVITY_LOGIN_TIMEOUT;
  long deadline = client->last_rx + timeout;
  if( client->state==FD_BUNDLE_GRAVITY_STATE_READY ) deadline = fd_long_min( deadline, client->progress_next );
  return deadline;
}

void
fd_gravity_client_report( fd_gravity_client_t *      client,
                          fd_bundle_result_t const * res ) {
  fd_bundle_tile_t * ctx = client->ctx;
  if( FD_UNLIKELY( client->state!=FD_BUNDLE_GRAVITY_STATE_READY || client->defer_reset ) ) {
    ctx->metrics.result_dropped[ FD_METRICS_ENUM_BUNDLE_RESULT_DROP_REASON_V_SESSION_RESET_IDX ]++;
    return;
  }
  long now = fd_bundle_now( ctx );
  fd_gravity_wire_result_t wres = {
    .slot        = res->gravity.slot,
    .graph_uuid  = res->gravity.graph_uuid,
    .is_bundle   = res->gravity.is_bundle,
    .key         = res->gravity.key,
    .txn_cnt     = res->txn_cnt,
    .graph_rx_at = res->gravity.graph_rx_at,
    .run_at      = (ulong)now,
    .done_at     = (ulong)now,
    .worker      = 0,
  };
  for( ulong j=0UL; j<res->txn_cnt; j++ ) {
    if( res->landed & (1U<<j) ) {
      wres.ni [ j ] = 0U;
      wres.cus[ j ] = res->cus[ j ];
    } else {
      wres.ni [ j ] = fd_gravity_wire_ni_from_txn_err( res->txn_err[ j ] );
      wres.cus[ j ] = 0UL;
    }
  }
  uchar buf[ 256 ];
  ulong sz = fd_gravity_wire_result( buf, sizeof(buf), &wres );
  if( FD_UNLIKELY( !fd_gravity_enqueue( client, buf, sz, now ) ) ) {
    ctx->metrics.result_dropped[ FD_METRICS_ENUM_BUNDLE_RESULT_DROP_REASON_V_QUEUE_FULL_IDX ]++;
  }
  ctx->next_step_deadline = 0L;
}
