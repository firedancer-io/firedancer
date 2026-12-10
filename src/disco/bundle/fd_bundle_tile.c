#define _GNU_SOURCE
#include "fd_bundle_tile_private.h"
#include "../fd_txn_m.h"
#include "../pack/fd_pack.h"
#include "../metrics/fd_metrics.h"
#include "../topo/fd_topo.h"
#include "../keyguard/fd_keyload.h"
#include "../waker/fd_waker.h"
#include "../../waltz/http/fd_url.h"
#include "../../ballet/hex/fd_hex.h"
#include "../../util/pod/fd_pod_format.h"
#include <errno.h>

#include <dirent.h> /* opendir */
#include <stdio.h> /* snprintf */
#include <fcntl.h> /* F_SETFL */
#include <unistd.h> /* close */
#include <sys/mman.h> /* PROT_READ (seccomp) */
#include <sys/uio.h> /* writev */
#include <netinet/in.h> /* AF_INET */
#include <netinet/tcp.h> /* TCP_FASTOPEN_CONNECT (seccomp) */
#include "../../waltz/resolv/fd_netdb.h"
#include "../../discof/replay/fd_replay_tile.h"

#include <linux/futex.h>
#include "generated/fd_bundle_tile_seccomp.h"

#define IN_KIND_REPLAY_OUT  (1)
#define IN_KIND_PACK_LEADER (2)
#define IN_KIND_EXECLE_POH  (3)

#define STEM_BURST (5UL)

/* Raw state values exported by the metrics (states= enums) */
FD_STATIC_ASSERT( FD_BUNDLE_STATE_DISCONNECTED==FD_METRICS_ENUM_BUNDLE_CONN_STATE_V_DISCONNECTED_IDX, metrics_state );
FD_STATIC_ASSERT( FD_BUNDLE_STATE_CONNECTING==FD_METRICS_ENUM_BUNDLE_CONN_STATE_V_CONNECTING_IDX, metrics_state );
FD_STATIC_ASSERT( FD_BUNDLE_STATE_CONNECTED==FD_METRICS_ENUM_BUNDLE_CONN_STATE_V_CONNECTED_IDX, metrics_state );
FD_STATIC_ASSERT( FD_BUNDLE_STATE_SLEEPING==FD_METRICS_ENUM_BUNDLE_CONN_STATE_V_SLEEPING_IDX, metrics_state );

/* hysteresis thresholds to avoid bouncing (e.g. during forks) */
#define FD_BUNDLE_SLEEP_THRESHOLD_SLOTS   (450UL)
#define FD_BUNDLE_WAKE_THRESHOLD_SLOTS    (400UL)
#define FD_BUNDLE_SLEEP_CHECK_INTERVAL_NS ((long)5e9)

FD_FN_CONST static ulong
scratch_align( void ) {
  ulong align = 64UL;
  align = fd_ulong_max( align, alignof(fd_bundle_tile_t) );
  align = fd_ulong_max( align, fd_adns_align() );
  align = fd_ulong_max( align, fd_grpc_client_align() );
  align = fd_ulong_max( align, alignof(fd_bundle_client_t) );
  align = fd_ulong_max( align, alignof(fd_harmonic_client_t) );
  align = fd_ulong_max( align, alignof(fd_bam_client_t) );
  align = fd_ulong_max( align, alignof(fd_gravity_client_t) );
  align = fd_ulong_max( align, alignof(fd_relayer_client_t) );
  align = fd_ulong_max( align, alignof(fd_bundle_result_t) );
  return align;
}

FD_FN_PURE static ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_bundle_tile_t), sizeof(fd_bundle_tile_t) );
  l = FD_LAYOUT_APPEND( l, fd_adns_align(),           fd_adns_footprint( FD_BUNDLE_DNS_REQ_MAX ) );
  if( tile->bundle.bundle_url_len ) {
    l = FD_LAYOUT_APPEND( l, alignof(fd_bundle_client_t), sizeof(fd_bundle_client_t) );
    l = FD_LAYOUT_APPEND( l, fd_grpc_client_align(),      fd_grpc_client_footprint( tile->bundle.buf_sz ) );
  }
  if( tile->bundle.block_engine_url_len && tile->bundle.block_engine_protocol==FD_BUNDLE_PROTOCOL_HARMONIC ) {
    l = FD_LAYOUT_APPEND( l, alignof(fd_harmonic_client_t), sizeof(fd_harmonic_client_t) );
    l = FD_LAYOUT_APPEND( l, fd_grpc_client_align(),        fd_grpc_client_footprint( tile->bundle.buf_sz ) );
  }
  if( tile->bundle.block_engine_url_len && tile->bundle.block_engine_protocol==FD_BUNDLE_PROTOCOL_BAM ) {
    l = FD_LAYOUT_APPEND( l, alignof(fd_bam_client_t), sizeof(fd_bam_client_t) );
    l = FD_LAYOUT_APPEND( l, fd_grpc_client_align(),   fd_grpc_client_footprint( tile->bundle.buf_sz ) );
  }
  if( tile->bundle.block_engine_url_len && tile->bundle.block_engine_protocol==FD_BUNDLE_PROTOCOL_GRAVITY ) {
    l = FD_LAYOUT_APPEND( l, alignof(fd_gravity_client_t), sizeof(fd_gravity_client_t) );
    l = FD_LAYOUT_APPEND( l, 64UL,                         FD_BUNDLE_GRAVITY_RX_BUF_SZ + FD_BUNDLE_GRAVITY_TX_BUF_SZ );
  }
  if( tile->bundle.relayer_url_len ) {
    l = FD_LAYOUT_APPEND( l, alignof(fd_relayer_client_t),  sizeof(fd_relayer_client_t) );
    l = FD_LAYOUT_APPEND( l, fd_grpc_client_align(),        fd_grpc_client_footprint( tile->bundle.buf_sz ) );
  }
  if( tile->bundle.block_engine_url_len && fd_bundle_protocol_reports_results( tile->bundle.block_engine_protocol ) ) {
    l = FD_LAYOUT_APPEND( l, alignof(fd_bundle_result_t), FD_BUNDLE_RESULT_MAX*sizeof(fd_bundle_result_t) );
  }
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static void
fd_bundle_tile_maybe_sleep( fd_bundle_tile_t * ctx, long now_ns ) {
  if( FD_UNLIKELY( !ctx->has_replay_in ) ) return;
  if( FD_LIKELY( now_ns < ctx->sleep_check_ns ) ) return;
  ctx->sleep_check_ns = now_ns + FD_BUNDLE_SLEEP_CHECK_INTERVAL_NS;

  ulong next_leader_slot = ctx->next_leader_slot;
  ulong reset_slot       = ctx->reset_slot;

  /* Either don't know the leader schedule yet or have no upcoming
     leader slots.  Sleep. */
  if( FD_UNLIKELY( next_leader_slot==ULONG_MAX || reset_slot==ULONG_MAX ) ) {
    if( !ctx->sleep_mode ) {
      ctx->sleep_mode = 1;
      FD_LOG_INFO(( "Bundle tile entering sleep mode: no upcoming leader slots" ));
    }
    return;
  }

  ulong slots_until_leader = fd_ulong_sat_sub( next_leader_slot, reset_slot );

  if( ctx->sleep_mode ) {
    if( slots_until_leader <= FD_BUNDLE_WAKE_THRESHOLD_SLOTS ) {
      ctx->sleep_mode = 0;
      ctx->next_step_deadline = 0L;
      ctx->last_bundle_status_log_nanos = now_ns;
      FD_LOG_INFO(( "Bundle tile waking up: next leader slot %lu (~%lu slots away)", next_leader_slot, slots_until_leader ));
    }
  } else {
    /* reset_slot stays at/near next_leader_slot throughout a leader
       rotation and only jumps to the next rotation after leadership
       ends, so this cannot trigger mid-rotation. */
    if( slots_until_leader > FD_BUNDLE_SLEEP_THRESHOLD_SLOTS ) {
      ctx->sleep_mode = 1;
      FD_LOG_INFO(( "Bundle tile entering sleep mode: next leader slot %lu (~%lu slots away)", next_leader_slot, slots_until_leader ));
    }
  }
}

static int
fd_bundle_tile_status( fd_bundle_tile_t const * ctx ) {
  int any    = 0;
  int status = FD_BUNDLE_STATE_CONNECTED;
  if( ctx->jito     ) { any = 1; status = fd_int_min( status, fd_bundle_client_status  ( ctx->jito     ) ); }
  if( ctx->harmonic ) { any = 1; status = fd_int_min( status, fd_harmonic_client_status( ctx->harmonic ) ); }
  if( ctx->bam      ) { any = 1; status = fd_int_min( status, fd_bam_client_status     ( ctx->bam      ) ); }
  if( ctx->gravity  ) { any = 1; status = fd_int_min( status, fd_gravity_client_status ( ctx->gravity  ) ); }
  if( ctx->relayer  ) { any = 1; status = fd_int_min( status, fd_relayer_client_status ( ctx->relayer  ) ); }
  return any ? status : FD_BUNDLE_STATE_DISCONNECTED;
}

static long
fd_bundle_tile_next_deadline( fd_bundle_tile_t const * ctx,
                              long                     now ) {
  long deadline = LONG_MAX;
  if( ctx->jito     ) deadline = fd_long_min( deadline, fd_bundle_client_next_deadline  ( ctx->jito,     now ) );
  if( ctx->harmonic ) deadline = fd_long_min( deadline, fd_harmonic_client_next_deadline( ctx->harmonic, now ) );
  if( ctx->bam      ) deadline = fd_long_min( deadline, fd_bam_client_next_deadline     ( ctx->bam,      now ) );
  if( ctx->gravity  ) deadline = fd_long_min( deadline, fd_gravity_client_next_deadline ( ctx->gravity,  now ) );
  if( ctx->relayer  ) deadline = fd_long_min( deadline, fd_relayer_client_next_deadline ( ctx->relayer,  now ) );
  deadline = fd_long_min( deadline, fd_adns_next_deadline( ctx->adns ) );
  return deadline;
}

static void
fd_bundle_tile_poll_dns( fd_bundle_tile_t * ctx,
                         int *              charge_busy ) {
  long now = fd_bundle_now( ctx );
  fd_adns_result_t res[1];
  while( fd_adns_advance( ctx->adns, now, res ) ) {
    ctx->dns_inflight--;
    *charge_busy = 1;
    if( ctx->jito && res->req_id==ctx->jito->grpc.sock.dns_req_id ) {
      fd_bundle_sock_on_dns( &ctx->jito->grpc.sock, ctx, res );
    } else if( ctx->harmonic && res->req_id==ctx->harmonic->grpc.sock.dns_req_id ) {
      fd_bundle_sock_on_dns( &ctx->harmonic->grpc.sock, ctx, res );
    } else if( ctx->harmonic && res->req_id==ctx->harmonic->shred_dns_req_id ) {
      fd_harmonic_on_shred_dns( ctx->harmonic, res );
    } else if( ctx->relayer && res->req_id==ctx->relayer->grpc.sock.dns_req_id ) {
      fd_bundle_sock_on_dns( &ctx->relayer->grpc.sock, ctx, res );
    } else if( ctx->bam && res->req_id==ctx->bam->grpc.sock.dns_req_id ) {
      fd_bundle_sock_on_dns( &ctx->bam->grpc.sock, ctx, res );
    } else if( ctx->gravity && res->req_id==ctx->gravity->sock.dns_req_id ) {
      fd_bundle_sock_on_dns( &ctx->gravity->sock, ctx, res );
    }
  }
}

static void
fd_bundle_tile_log_status( fd_bundle_tile_t * ctx ) {
  int status = fd_bundle_tile_status( ctx );

  int const connected_now    = ( status==FD_BUNDLE_STATE_CONNECTED );
  int const connected_before = ( ctx->bundle_status_logged==FD_BUNDLE_STATE_CONNECTED );

  if( FD_UNLIKELY( connected_now!=connected_before ) ) {
    long ts = fd_log_wallclock();
    if( FD_LIKELY( ts-(ctx->last_bundle_status_log_nanos) >= (long)1e6 ) ) {
      if( connected_now ) FD_LOG_INFO(( "Connected to bundle server" ));
      else                FD_LOG_INFO(( "Disconnected from bundle server" ));
      ctx->last_bundle_status_log_nanos = ts;
      ctx->bundle_status_logged = (uchar)status;
    }
  }
}

static void
fd_bundle_tile_step( fd_bundle_tile_t * ctx,
                     int *              charge_busy ) {
  if( FD_UNLIKELY( ctx->dns_inflight ) ) {
    fd_bundle_tile_poll_dns( ctx, charge_busy );
  }
  /* Step the block builder first for priority on verify_out credits */
  if( ctx->harmonic ) fd_harmonic_client_step( ctx->harmonic, charge_busy );
  if( ctx->bam      ) fd_bam_client_step     ( ctx->bam,      charge_busy );
  if( ctx->gravity  ) fd_gravity_client_step ( ctx->gravity,  charge_busy );
  if( ctx->jito     ) fd_bundle_client_step  ( ctx->jito,     charge_busy );
  if( ctx->relayer  ) fd_relayer_client_step ( ctx->relayer,  charge_busy );
  fd_bundle_tile_log_status( ctx );
}

static inline void
metrics_write( fd_bundle_tile_t * ctx ) {
  FD_MCNT_SET  ( BUNDLE, TXN_RX,                    ctx->metrics.txn_received_cnt              );
  FD_MCNT_SET  ( BUNDLE, BUNDLE_RX,                 ctx->metrics.bundle_received_cnt           );
  FD_MCNT_SET  ( BUNDLE, STANDALONE_TXN_RX,         ctx->metrics.packet_received_cnt           );
  FD_MCNT_SET  ( BUNDLE, PROTOBUF_RX_BYTES,         ctx->metrics.proto_received_bytes          );
  FD_MCNT_SET  ( BUNDLE, PING_ACKED,                ctx->metrics.ping_ack_cnt                  );
  FD_MCNT_SET  ( BUNDLE, CLIENT_FAILED_DECODE,      ctx->metrics.decode_fail_cnt               );
  FD_MCNT_SET  ( BUNDLE, CLIENT_FAILED_TRANSPORT,   ctx->metrics.transport_fail_cnt            );
  FD_MCNT_SET  ( BUNDLE, CLIENT_FAILED_NO_FEE_INFO, ctx->metrics.missing_builder_info_fail_cnt );
  FD_MCNT_SET  ( BUNDLE, TXN_BUFFER_FULL_DROPPED,   ctx->metrics.backpressure_drop_cnt         );

  FD_MCNT_ENUM_COPY( BUNDLE, RESULT_DROPPED, ctx->metrics.result_dropped );

  fd_rtt_estimate_t const * rtt = ctx->harmonic ? ctx->harmonic->grpc.rtt
                                : ctx->bam      ? ctx->bam->grpc.rtt
                                : ctx->jito     ? ctx->jito->grpc.rtt
                                :                 NULL;
  if( rtt ) {
    FD_MGAUGE_SET( BUNDLE, LAST_RTT_NANOS,      (ulong)rtt->latest_rtt   );
    FD_MGAUGE_SET( BUNDLE, RTT_SMOOTHED_NANOS,  (ulong)rtt->smoothed_rtt );
    FD_MGAUGE_SET( BUNDLE, RTT_DEVIATION_NANOS, (ulong)rtt->var_rtt      );
  }

  FD_MHIST_COPY( BUNDLE, MESSAGE_RX_DELAY_NANOS, ctx->metrics.msg_rx_delay );

  fd_wksp_t * wksp = fd_wksp_containing( ctx );
  fd_wksp_usage_t usage[1];
  ulong const free_tag = 0UL;
  if( FD_UNLIKELY( !fd_wksp_usage( wksp, &free_tag, 1UL, usage ) ) ) {
    FD_LOG_ERR(( "fd_wksp_usage failed" )); /* unreachable */
  }
  FD_MGAUGE_SET( BUNDLE, HEAP_CAPACITY_BYTES, usage->total_sz );
  FD_MGAUGE_SET( BUNDLE, HEAP_FREE_BYTES,     usage->free_sz  );

  int status = fd_bundle_tile_status( ctx );
  ulong state = (ulong)status;
  if( FD_UNLIKELY( ctx->sleep_mode ) ) state = FD_BUNDLE_STATE_SLEEPING;

  FD_MGAUGE_SET( BUNDLE, CONN_STATE, state );
}

static inline int
fd_bundle_sock_is_active( fd_bundle_sock_t const * sock ) {
  return sock->fd>=0 || sock->dns_req_id || sock->resolved;
}

static inline void
fd_bundle_sock_clear_backoff( fd_bundle_sock_t * sock ) {
  sock->backoff_until = 0;
  sock->backoff_iter  = 0;
}

static void
fd_bundle_grpc_unhalt( fd_bundle_grpc_t * grpc ) {
  if( grpc->sock.fd>=0 ) grpc->defer_reset = 1;
  fd_bundle_sock_clear_backoff( &grpc->sock );
}

static int
fd_bundle_shred_dests_eq( fd_bundle_shred_dests_t const * a,
                          fd_bundle_shred_dests_t const * b ) {
  if( a->cnt!=b->cnt ) return 0;
  for( ulong i=0UL; i<a->cnt; i++ ) {
    if( a->ip4[ i ]!=b->ip4[ i ] || a->port[ i ]!=b->port[ i ] ) return 0;
  }
  return 1;
}

static void
fd_bundle_tile_housekeeping( fd_bundle_tile_t * ctx ) {
  long log_interval_ns = (long)30e9;
  int  status          = fd_bundle_tile_status( ctx );
  long log_next_ns     = ctx->last_bundle_status_log_nanos + log_interval_ns;
  long now_ns          = fd_log_wallclock();

  if( FD_UNLIKELY( !ctx->sleep_mode && status!=FD_BUNDLE_STATE_CONNECTED && now_ns>log_next_ns ) ) {
    FD_LOG_WARNING(( "No bundle server connection in the last %ld seconds", log_interval_ns/(long)1e9 ) );
    ctx->last_bundle_status_log_nanos = now_ns;
  }

  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) {
    ctx->halt_signing = 1;
    if( ctx->jito     ) fd_bundle_client_reset  ( ctx->jito     );
    if( ctx->harmonic ) fd_harmonic_client_reset( ctx->harmonic );
    if( ctx->bam      ) fd_bam_client_reset     ( ctx->bam      );
    if( ctx->gravity  ) fd_gravity_client_reset ( ctx->gravity  );
    if( ctx->relayer  ) fd_relayer_client_reset ( ctx->relayer  );
    fd_memcpy( ctx->identity_pubkey, ctx->keyswitch->bytes, 32UL );
    fd_keyswitch_state( ctx->keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
  }

  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->keyswitch )==FD_KEYSWITCH_STATE_UNHALT_PENDING ) ) {
    if( ctx->jito     ) fd_bundle_grpc_unhalt( &ctx->jito->grpc     );
    if( ctx->harmonic ) fd_bundle_grpc_unhalt( &ctx->harmonic->grpc );
    if( ctx->bam      ) fd_bundle_grpc_unhalt( &ctx->bam->grpc      );
    if( ctx->gravity ) {
      if( ctx->gravity->sock.fd>=0 ) ctx->gravity->defer_reset = 1;
      fd_bundle_sock_clear_backoff( &ctx->gravity->sock );
    }
    if( ctx->relayer  ) fd_bundle_grpc_unhalt( &ctx->relayer->grpc  );
    ctx->sleep_check_ns     = 0;
    ctx->halt_signing       = 0;
    ctx->next_step_deadline = 0L; /* the socket was closed outside a step: step now */
    fd_keyswitch_state( ctx->keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
  }

  fd_bundle_tile_maybe_sleep( ctx, now_ns );
  ctx->bundle_status_check = 1;

  int const active = fd_bundle_tile_builder_active( ctx );
  if( ctx->active_fseq && FD_UNLIKELY( fd_fseq_query( ctx->active_fseq )!=(ulong)active ) ) fd_fseq_update( ctx->active_fseq, (ulong)active );

  fd_bundle_tpu_t         tpu    = {0};
  fd_bundle_shred_dests_t shreds = {0};
  /* Only one block engine protocol is configured.  The relayer is independent. */
  if( active ) {
    if( ctx->bam ) {
      tpu    = ctx->bam->tpu;
      shreds = ctx->bam->shreds;
    } else if( ctx->gravity ) {
      tpu    = ctx->gravity->tpu;
      shreds = ctx->gravity->shreds;
    } else if( ctx->harmonic ) {
      shreds = ctx->harmonic->shreds;
    }
  }
  if( ctx->relayer && fd_relayer_client_status( ctx->relayer )==FD_BUNDLE_STATE_CONNECTED && !tpu.ip4 ) tpu = ctx->relayer->tpu;
  if( ctx->tpu_out.mem && FD_UNLIKELY( tpu.ip4!=ctx->tpu_advertised.ip4 || tpu.port!=ctx->tpu_advertised.port ||
                                       tpu.fwd_ip4!=ctx->tpu_advertised.fwd_ip4 || tpu.fwd_port!=ctx->tpu_advertised.fwd_port ) ) {
    ctx->tpu_advertised = tpu;
    ctx->tpu_dirty      = 1;
  }
  if( ctx->shred_out.mem && FD_UNLIKELY( !fd_bundle_shred_dests_eq( &shreds, &ctx->shreds_forwarded ) ) ) {
    ctx->shreds_forwarded = shreds;
    ctx->shred_dirty      = 1;
  }
}

static int
fd_bundle_tile_publish_block_engine_update( fd_bundle_tile_t *  ctx,
                                            fd_stem_context_t * stem ) {
  fd_bundle_sock_t const * sock;
  char const *             name;
  char const *             scheme;
  int                      status;
  if( ctx->gravity ) {
    sock   = &ctx->gravity->sock;
    name   = "gravity";
    scheme = "tcp";
    status = fd_gravity_client_status( ctx->gravity );
  } else {
    fd_bundle_grpc_t const * grpc;
    if(      ctx->harmonic ) { grpc = &ctx->harmonic->grpc; name = "harmonic"; status = fd_harmonic_client_status( ctx->harmonic ); }
    else if( ctx->bam      ) { grpc = &ctx->bam->grpc;      name = "bam";      status = fd_bam_client_status     ( ctx->bam      ); }
    else if( ctx->jito     ) { grpc = &ctx->jito->grpc;     name = "jito";     status = fd_bundle_client_status  ( ctx->jito     ); }
    else return 0;
    sock   = &grpc->sock;
    scheme = grpc->is_ssl ? "https" : "http";
  }
  if( ctx->sleep_mode ) status = FD_BUNDLE_STATE_SLEEPING;
  if( FD_LIKELY( status==ctx->bundle_status_plugin ) ) return 0;

  fd_bundle_block_engine_update_t * update = fd_chunk_to_laddr( ctx->plugin_out.mem, ctx->plugin_out.chunk );
  memset( update, 0, sizeof(fd_bundle_block_engine_update_t) );
  fd_cstr_ncpy( update->name, name, sizeof(update->name) );

  FD_TEST( fd_cstr_printf_check( update->url, sizeof(update->url), NULL,
                                "%s://%.*s:%u",
                                scheme,
                                (int)sock->server_fqdn_len,
                                sock->server_fqdn,
                                sock->server_tcp_port ) );

  /* Format IPv4 string */
  snprintf( update->ip_cstr, sizeof(update->ip_cstr),
            FD_IP4_ADDR_FMT,
            FD_IP4_ADDR_FMT_ARGS( sock->server_ip4_addr ) );

  ulong tspub = (ulong)fd_frag_meta_ts_comp( fd_bundle_now( ctx ) );
  fd_stem_publish(
      stem,
      ctx->plugin_out.idx,
      (ulong)status,
      ctx->plugin_out.chunk,
      sizeof(fd_bundle_block_engine_update_t),
      0UL, /* ctl */
      0UL, /* seq */
      tspub
  );
  ctx->plugin_out.chunk = fd_dcache_compact_next( ctx->plugin_out.chunk, sizeof(fd_bundle_block_engine_update_t), ctx->plugin_out.chunk0, ctx->plugin_out.wmark );
  ctx->bundle_status_plugin = (uchar)status;
  return 1;
}

static void
during_frag( fd_bundle_tile_t * ctx,
             ulong              in_idx,
             ulong              seq    FD_PARAM_UNUSED,
             ulong              sig,
             ulong              chunk,
             ulong              sz     FD_PARAM_UNUSED,
             ulong              ctl    FD_PARAM_UNUSED ) {

  int kind = ctx->in[ in_idx ].kind;
  if( FD_UNLIKELY( !kind ) ) return;
  if( FD_UNLIKELY( kind==IN_KIND_REPLAY_OUT && sig!=REPLAY_SIG_BECAME_LEADER && sig!=REPLAY_SIG_NEXT_LEADER ) ) return;
  if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark ) )
    FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));
  void const * src = fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk );
  if( FD_UNLIKELY( kind==IN_KIND_EXECLE_POH ) ) {
    ctx->execle_txn_staged.bundle_id = 0UL;
    /* Execle emits one transaction per fragment for builder submissions.
       Only read fixed offsets: this unreliable input can be overwritten. */
    if( FD_UNLIKELY( sz!=sizeof(fd_txn_p_t)+sizeof(fd_microblock_trailer_t) ) ) return;
    fd_txn_p_t const *              txn     = src;
    fd_microblock_trailer_t const * trailer = (fd_microblock_trailer_t const *)(txn+1);
    ctx->execle_txn_staged.bundle_id = trailer->bundle_id;
    if( FD_LIKELY( !ctx->execle_txn_staged.bundle_id ) ) return;
    ctx->execle_txn_staged.txn_idx = trailer->bundle_txn_idx;
    ctx->execle_txn_staged.flags   = txn->flags;
    ctx->execle_txn_staged.cus     = txn->execle_cu.actual_consumed_cus;
  } else if( FD_UNLIKELY( kind==IN_KIND_PACK_LEADER ) ) {
    if( FD_UNLIKELY( sz!=sizeof(fd_pack_leader_state_t) ) )
      FD_LOG_ERR(( "chunk %lu %lu corrupt, expected %lu", chunk, sz, sizeof(fd_pack_leader_state_t) ));
    *ctx->leader_state_staged = *(fd_pack_leader_state_t const *)src;
  } else if( FD_UNLIKELY( kind==IN_KIND_REPLAY_OUT ) ) {
    ulong want_sz = sig==REPLAY_SIG_BECAME_LEADER ? sizeof(fd_became_leader_t) : sizeof(fd_replay_next_leader_t);
    if( FD_UNLIKELY( sz!=want_sz ) )
      FD_LOG_ERR(( "chunk %lu %lu corrupt, expected %lu", chunk, sz, want_sz ));
    if( sig==REPLAY_SIG_BECAME_LEADER ) {
      /* Becoming leader resets to the parent of the leader slot. */
      fd_became_leader_t const * became_leader = src;
      ctx->next_leader_slot_staged = became_leader->slot;
      ctx->reset_slot_staged       = became_leader->parent_slot;
    } else {
      fd_replay_next_leader_t const * next_leader = src;
      ctx->next_leader_slot_staged = next_leader->next_leader_slot;
      ctx->reset_slot_staged       = next_leader->slot;
    }
  }
}

static void
after_frag( fd_bundle_tile_t *  ctx,
            ulong               in_idx,
            ulong               seq    FD_PARAM_UNUSED,
            ulong               sig,
            ulong               sz     FD_PARAM_UNUSED,
            ulong               tsorig FD_PARAM_UNUSED,
            ulong               tspub  FD_PARAM_UNUSED,
            fd_stem_context_t * stem   FD_PARAM_UNUSED ) {

  int kind = ctx->in[ in_idx ].kind;
  if( FD_UNLIKELY( kind==IN_KIND_EXECLE_POH ) ) {
    if( ctx->execle_txn_staged.bundle_id ) {
      fd_bundle_tile_txn_executed( ctx, ctx->execle_txn_staged.bundle_id, ctx->execle_txn_staged.txn_idx,
                                   ctx->execle_txn_staged.flags, ctx->execle_txn_staged.cus );
    }
    return;
  }
  if( FD_UNLIKELY( kind==IN_KIND_PACK_LEADER ) ) {
    int const new_slot = ctx->leader_state_staged->slot!=ctx->leader_state->slot;
    *ctx->leader_state = *ctx->leader_state_staged;
    if( ctx->harmonic && new_slot ) {
      if( FD_UNLIKELY( ctx->harmonic->leader_pending ) ) {
        FD_LOG_WARNING(( "Leader window info was never sent (superseded by slot %lu)", ctx->leader_state->slot ));
      }
      ctx->harmonic->block_lost     = 0;
      ctx->harmonic->leader_pending = 1;
      ctx->next_step_deadline       = 0L;
    }
    if( ctx->bam ) {
      ctx->bam->leader_pending = 1;
      ctx->next_step_deadline  = 0L;
    }
    if( ctx->gravity ) {
      ctx->gravity->leader_pending = 1;
      ctx->next_step_deadline      = 0L;
    }
    return;
  }
  if( FD_UNLIKELY( kind==IN_KIND_REPLAY_OUT ) ) {
    if( FD_LIKELY( sig!=REPLAY_SIG_BECAME_LEADER && sig!=REPLAY_SIG_NEXT_LEADER ) ) return;
    ctx->next_leader_slot = ctx->next_leader_slot_staged;
    ctx->reset_slot       = ctx->reset_slot_staged;
  }
}

static long
next_deadline( fd_bundle_tile_t * ctx ) {
  if( FD_UNLIKELY( ctx->halt_signing || ctx->sleep_mode || ctx->next_step_deadline==LONG_MAX ) ) return LONG_MAX;
  return fd_clock_tile_wallclock_to_tickcount( ctx->clock, ctx->next_step_deadline );
}

static void
before_credit( fd_bundle_tile_t *  ctx,
               fd_stem_context_t * stem,
               int *               charge_busy ) {
  if( FD_UNLIKELY( !ctx->stem ) ) {
    ctx->stem = stem;
  }

  if( FD_UNLIKELY( ctx->halt_signing || ctx->sleep_mode ) ) {
    if( ctx->sleep_mode ) {
      if( ctx->jito     && fd_bundle_sock_is_active( &ctx->jito->grpc.sock     ) ) { fd_bundle_client_reset  ( ctx->jito     ); fd_bundle_sock_clear_backoff( &ctx->jito->grpc.sock     ); }
      if( ctx->harmonic && fd_bundle_sock_is_active( &ctx->harmonic->grpc.sock ) ) { fd_harmonic_client_reset( ctx->harmonic ); fd_bundle_sock_clear_backoff( &ctx->harmonic->grpc.sock ); }
      if( ctx->bam      && fd_bundle_sock_is_active( &ctx->bam->grpc.sock      ) ) { fd_bam_client_reset     ( ctx->bam      ); fd_bundle_sock_clear_backoff( &ctx->bam->grpc.sock      ); }
      if( ctx->gravity  && fd_bundle_sock_is_active( &ctx->gravity->sock       ) ) { fd_gravity_client_reset ( ctx->gravity  ); fd_bundle_sock_clear_backoff( &ctx->gravity->sock       ); }
      if( ctx->relayer  && fd_bundle_sock_is_active( &ctx->relayer->grpc.sock  ) ) { fd_relayer_client_reset ( ctx->relayer  ); fd_bundle_sock_clear_backoff( &ctx->relayer->grpc.sock  ); }
    }
    /* The socket is closed so any wake (even one that raced the close)
       is stale: drain it (including any late DNS replies on the shared
       level-triggered UDP socket) or the stem never parks, and rearm
       so the next connection can wake us. */
    if( FD_UNLIKELY( fd_fseq_query( ctx->waker_fseq )==1UL ) ) {
      fd_adns_result_t res[1];
      while( fd_adns_advance( ctx->adns, fd_bundle_now( ctx ), res ) ) {
        ctx->dns_inflight--;
      }
      fd_fseq_update( ctx->waker_fseq, 0UL );
      fd_waker_client_rearm( ctx->waker_client_idx );
    }
    return;
  }

  int  fired = fd_fseq_query( ctx->waker_fseq )==1UL;
  long now   = fd_bundle_now( ctx );
  if( FD_UNLIKELY( fired || now>=ctx->next_step_deadline ) ) {
    if( FD_LIKELY( fired ) ) fd_fseq_update( ctx->waker_fseq, 0UL );
    int busy = 0;
    fd_bundle_tile_step( ctx, &busy );
    /* Drain any late duplicate DNS reply on the shared level-triggered
       UDP socket if an epoll wake produced no client work. */
    if( FD_UNLIKELY( fired && !busy && !ctx->dns_inflight ) ) fd_bundle_tile_poll_dns( ctx, &busy );
    if( FD_LIKELY( fired ) ) fd_waker_client_rearm( ctx->waker_client_idx );
    *charge_busy = busy;
    /* A step that made progress may have more buffered work: re-step
       immediately. */
    ctx->next_step_deadline = busy ? 0L : fd_bundle_tile_next_deadline( ctx, fd_bundle_now( ctx ) );
  }
}

static void
after_credit( fd_bundle_tile_t *  ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in FD_PARAM_UNUSED,
              int *               charge_busy ) {
  if( FD_UNLIKELY( fd_clock_tile_recal_due( ctx->clock ) ) ) fd_clock_tile_recal( ctx->clock );

  if( FD_UNLIKELY( ctx->plugin_out.mem && ctx->bundle_status_check ) ) {
    ctx->bundle_status_check = 0;
    if( fd_bundle_tile_publish_block_engine_update( ctx, stem ) ) *charge_busy = 1;
  }

  if( FD_UNLIKELY( ctx->tpu_dirty ) && ctx->tpu_out.mem ) {
    *(fd_bundle_tpu_t *)fd_chunk_to_laddr( ctx->tpu_out.mem, ctx->tpu_out.chunk ) = ctx->tpu_advertised;
    fd_stem_publish( stem, ctx->tpu_out.idx, 0UL, ctx->tpu_out.chunk, sizeof(fd_bundle_tpu_t), 0UL, 0UL, 0UL );
    ctx->tpu_out.chunk = fd_dcache_compact_next( ctx->tpu_out.chunk, sizeof(fd_bundle_tpu_t), ctx->tpu_out.chunk0, ctx->tpu_out.wmark );
    ctx->tpu_dirty = 0;
    *charge_busy = 1;
  }

  if( FD_UNLIKELY( ctx->shred_dirty ) && ctx->shred_out.mem ) {
    *(fd_bundle_shred_dests_t *)fd_chunk_to_laddr( ctx->shred_out.mem, ctx->shred_out.chunk ) = ctx->shreds_forwarded;
    fd_stem_publish( stem, ctx->shred_out.idx, 0UL, ctx->shred_out.chunk, sizeof(fd_bundle_shred_dests_t), 0UL, 0UL, 0UL );
    ctx->shred_out.chunk = fd_dcache_compact_next( ctx->shred_out.chunk, sizeof(fd_bundle_shred_dests_t), ctx->shred_out.chunk0, ctx->shred_out.wmark );
    ctx->shred_dirty = 0;
    *charge_busy = 1;
  }
}

static void
fd_bundle_tls_keylog_line( fd_bundle_tile_t * ctx,
                           char const *       label,
                           uchar const        client_random[ static 32 ],
                           uchar const *      secret,
                           ulong              secret_sz ) {
  char line[ 256 ];
  char * p = fd_cstr_init( line );
  p = fd_cstr_append_cstr( p, label );
  p = fd_hex_encode( p, client_random, 32UL );
  p = fd_cstr_append_char( p, ' ' );
  p = fd_hex_encode( p, secret, secret_sz );
  ulong line_sz = (ulong)(p-line);
  fd_cstr_fini( p );

  struct iovec iovs[2] = {
    { .iov_base=line,         .iov_len=line_sz },
    { .iov_base=(void *)"\n", .iov_len=1UL     },
  };
  if( FD_UNLIKELY( writev( ctx->keylog_fd, iovs, 2 )!=(long)(line_sz+1UL) ) ) {
    FD_LOG_WARNING(( "write(keylog) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
}

static void
fd_bundle_tls_keylog( void const * handshake,
                      void const * recv_secret,
                      void const * send_secret,
                      uint         encryption_level ) {
  fd_tlsrec_conn_t const * tls_conn = (fd_tlsrec_conn_t const *)(
      (ulong)handshake - offsetof(fd_tlsrec_conn_t, hs) );
  fd_bundle_grpc_t const * grpc = (fd_bundle_grpc_t const *)(
      (ulong)tls_conn - offsetof(fd_bundle_grpc_t, tls_conn) );
  fd_bundle_tile_t * ctx = grpc->ctx;
  fd_tls_estate_t const * hs = handshake;

  char const * client_label;
  char const * server_label;
  switch( encryption_level ) {
  case FD_TLS_LEVEL_HANDSHAKE:
    client_label = "CLIENT_HANDSHAKE_TRAFFIC_SECRET ";
    server_label = "SERVER_HANDSHAKE_TRAFFIC_SECRET ";
    break;
  case FD_TLS_LEVEL_APPLICATION:
    client_label = "CLIENT_TRAFFIC_SECRET_0 ";
    server_label = "SERVER_TRAFFIC_SECRET_0 ";
    break;
  default:
    return;
  }

  uchar const * client_secret = hs->base.server ? recv_secret : send_secret;
  uchar const * server_secret = hs->base.server ? send_secret : recv_secret;
  fd_bundle_tls_keylog_line( ctx, client_label, hs->base.client_random,
                             client_secret, 32UL );
  fd_bundle_tls_keylog_line( ctx, server_label, hs->base.client_random,
                             server_secret, 32UL );
}

#ifndef FD_TILE_TEST
static void
fd_bundle_tile_init_grpc_endpoint( fd_bundle_tile_t * ctx,
                                   fd_bundle_grpc_t * grpc,
                                   void *             grpc_mem,
                                   char const *       url_cstr,
                                   ulong              url_len,
                                   char const *       sni_cstr,
                                   ulong              sni_len,
                                   char const *       name ) {
  grpc->ctx             = ctx;
  grpc->grpc_client_mem = grpc_mem;
  grpc->sock.fd         = -1;

  fd_url_t url[1];
  _Bool is_ssl = 0;
  if( FD_UNLIKELY( fd_url_parse_endpoint( url, url_cstr, url_len, &grpc->sock.server_tcp_port, &is_ssl, name ) ) ) {
    FD_LOG_ERR(( "Could not parse %s", name ));
  }
  if( FD_UNLIKELY( url->host_len>=FD_FQDN_BUF_MAX ) ) {
    FD_LOG_CRIT(( "Invalid url->host_len" )); /* unreachable */
  }
  fd_cstr_fini( fd_cstr_append_text( fd_cstr_init( grpc->sock.server_fqdn ), url->host, url->host_len ) );
  grpc->sock.server_fqdn_len = url->host_len;

  if( FD_UNLIKELY( sni_len ) ) {
    fd_cstr_fini( fd_cstr_append_text( fd_cstr_init( grpc->server_sni ), sni_cstr, sni_len ) );
    grpc->server_sni_len = sni_len;
  } else {
    fd_cstr_fini( fd_cstr_append_text( fd_cstr_init( grpc->server_sni ), url->host, url->host_len ) );
    grpc->server_sni_len = url->host_len;
  }

  if( FD_UNLIKELY( grpc->server_sni_len>=sizeof(grpc->tls->server_name) ) ) {
    FD_LOG_ERR(( "Server name is %lu bytes, longer than the %lu byte maximum: "
                 "check %s and [tiles.bundle.tls_domain_name]",
                 grpc->server_sni_len, sizeof(grpc->tls->server_name)-1UL, name ));
  }

  grpc->is_ssl = !!is_ssl;
}

static void
fd_bundle_tile_init_grpc_tls( fd_bundle_tile_t * ctx,
                              fd_bundle_grpc_t * grpc,
                              int                tls_cert_verify ) {
  if( FD_UNLIKELY( !grpc->is_ssl ) ) return;
  static uchar const alpn[] = { 2, 'h', '2' };
  fd_tls_t * tls = fd_tls_join( fd_tls_new( grpc->tls ) );
  tls->rng = ctx->tls_rng;
  if( FD_LIKELY( ctx->keylog_fd>=0 ) ) tls->secrets_fn = fd_bundle_tls_keylog;
  fd_memcpy( tls->alpn, alpn, sizeof(alpn) );
  tls->alpn_sz = sizeof(alpn);
  fd_memcpy( tls->server_name, grpc->server_sni, grpc->server_sni_len );
  tls->server_name[ grpc->server_sni_len ] = '\0';
  tls->server_name_len = (ushort)grpc->server_sni_len;
  if( FD_LIKELY( tls_cert_verify ) ) tls->ca_store = ctx->ca_store;
}

static void
fd_bundle_tile_init_tls( fd_bundle_tile_t *     ctx,
                         fd_topo_tile_t const * tile ) {
  uchar rng_key[ FD_CHACHA_KEY_SZ ];
  if( FD_UNLIKELY( !fd_rng_secure( rng_key, sizeof(rng_key) ) ) ) FD_LOG_CRIT(( "fd_rng_secure failed" ));
  fd_chacha_rng_init( ctx->tls_rng, rng_key, FD_CHACHA_RNG_ALGO_CHACHA8 );
  fd_memzero_explicit( rng_key, sizeof(rng_key) );

  int is_ssl = ( ctx->jito     && ctx->jito->grpc.is_ssl     ) ||
               ( ctx->harmonic && ctx->harmonic->grpc.is_ssl ) ||
               ( ctx->bam      && ctx->bam->grpc.is_ssl      ) ||
               ( ctx->relayer  && ctx->relayer->grpc.is_ssl  );
  if( FD_LIKELY( is_ssl ) ) {
    if( FD_UNLIKELY( !tile->bundle.tls_cert_verify ) ) {
      FD_LOG_WARNING(( "[tiles.bundle.tls_cert_verify] is disabled.  The block engine "
                       "certificate will not be verified.  This is insecure." ));
    } else if( FD_UNLIKELY( fd_x509_ca_store_load_system( ctx->ca_store )<0L ) ) {
      FD_LOG_ERR(( "No CA certificate bundle found, cannot verify the block engine "
                   "certificate.  Install the system CA certificates, or set "
                   "`[tiles.bundle] tls_cert_verify = false` to disable verification "
                   "(insecure)." ));
    }
  }

  if( ctx->jito     ) fd_bundle_tile_init_grpc_tls( ctx, &ctx->jito->grpc,     !!tile->bundle.tls_cert_verify );
  if( ctx->harmonic ) fd_bundle_tile_init_grpc_tls( ctx, &ctx->harmonic->grpc, !!tile->bundle.tls_cert_verify );
  if( ctx->bam      ) fd_bundle_tile_init_grpc_tls( ctx, &ctx->bam->grpc,      !!tile->bundle.tls_cert_verify );
  if( ctx->relayer  ) fd_bundle_tile_init_grpc_tls( ctx, &ctx->relayer->grpc,  !!tile->bundle.tls_cert_verify );
}

static void
fd_bundle_tile_init_raw_endpoint( fd_bundle_sock_t * sock,
                                  char const *       url_cstr,
                                  ulong              url_len,
                                  char const *       name ) {
  sock->fd = -1;
  char const * s = url_cstr;
  ulong        n = url_len;
  if( n>=6UL && fd_memeq( s, "tcp://", 6UL ) ) { s += 6UL; n -= 6UL; }
  char const * colon = memchr( s, ':', n );
  if( FD_UNLIKELY( !colon || colon==s ) ) FD_LOG_ERR(( "Could not parse %s (expected [tcp://]host:port)", name ));
  ulong host_len = (ulong)(colon - s);
  if( FD_UNLIKELY( host_len>=FD_FQDN_BUF_MAX ) ) FD_LOG_ERR(( "Hostname too long in %s", name ));
  if( FD_UNLIKELY( n-host_len-1UL>5UL || fd_bundle_parse_host_port( s, n, &sock->server_tcp_port )!=host_len ) ) {
    FD_LOG_ERR(( "Invalid port in %s", name ));
  }
  fd_cstr_fini( fd_cstr_append_text( fd_cstr_init( sock->server_fqdn ), s, host_len ) );
  sock->server_fqdn_len = host_len;
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  int const has_jito     = !!tile->bundle.bundle_url_len;
  int const has_harmonic = tile->bundle.block_engine_url_len && tile->bundle.block_engine_protocol==FD_BUNDLE_PROTOCOL_HARMONIC;
  int const has_bam      = tile->bundle.block_engine_url_len && tile->bundle.block_engine_protocol==FD_BUNDLE_PROTOCOL_BAM;
  int const has_gravity  = tile->bundle.block_engine_url_len && tile->bundle.block_engine_protocol==FD_BUNDLE_PROTOCOL_GRAVITY;
  int const has_relayer  = !!tile->bundle.relayer_url_len;
  int const has_results  = tile->bundle.block_engine_url_len && fd_bundle_protocol_reports_results( tile->bundle.block_engine_protocol );
  if( FD_UNLIKELY( tile->bundle.block_engine_url_len && !has_harmonic && !has_bam && !has_gravity ) ) {
    FD_LOG_ERR(( "[tiles.bundle.block_engine.url] unsupported protocol %d", tile->bundle.block_engine_protocol ));
  }
  if( FD_UNLIKELY( !has_jito && !has_harmonic && !has_bam && !has_gravity ) ) {
    FD_LOG_ERR(( "No bundle or block engine configured: set [tiles.bundle.bundle_url] or [tiles.bundle.block_engine.url]" ));
  }

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_bundle_tile_t *     ctx          = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_bundle_tile_t), sizeof(fd_bundle_tile_t) );
  void *                 adns_mem     = FD_SCRATCH_ALLOC_APPEND( l, fd_adns_align(),           fd_adns_footprint( FD_BUNDLE_DNS_REQ_MAX ) );
  fd_bundle_client_t *   jito         = has_jito     ? FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_bundle_client_t),   sizeof(fd_bundle_client_t) ) : NULL;
  void *                 jito_mem     = has_jito     ? FD_SCRATCH_ALLOC_APPEND( l, fd_grpc_client_align(),        fd_grpc_client_footprint( tile->bundle.buf_sz ) ) : NULL;
  fd_harmonic_client_t * harmonic     = has_harmonic ? FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_harmonic_client_t), sizeof(fd_harmonic_client_t) ) : NULL;
  void *                 harmonic_mem = has_harmonic ? FD_SCRATCH_ALLOC_APPEND( l, fd_grpc_client_align(),        fd_grpc_client_footprint( tile->bundle.buf_sz ) ) : NULL;
  fd_bam_client_t *      bam          = has_bam      ? FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_bam_client_t),      sizeof(fd_bam_client_t) ) : NULL;
  void *                 bam_mem      = has_bam      ? FD_SCRATCH_ALLOC_APPEND( l, fd_grpc_client_align(),        fd_grpc_client_footprint( tile->bundle.buf_sz ) ) : NULL;
  fd_gravity_client_t *  gravity      = has_gravity  ? FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_gravity_client_t),  sizeof(fd_gravity_client_t) ) : NULL;
  void *                 gravity_mem  = has_gravity  ? FD_SCRATCH_ALLOC_APPEND( l, 64UL,                          FD_BUNDLE_GRAVITY_RX_BUF_SZ + FD_BUNDLE_GRAVITY_TX_BUF_SZ ) : NULL;
  fd_relayer_client_t *  relayer      = has_relayer  ? FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_relayer_client_t),  sizeof(fd_relayer_client_t) ) : NULL;
  void *                 relayer_mem  = has_relayer  ? FD_SCRATCH_ALLOC_APPEND( l, fd_grpc_client_align(),        fd_grpc_client_footprint( tile->bundle.buf_sz ) ) : NULL;
  fd_bundle_result_t *   results      = has_results  ? FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_bundle_result_t),   FD_BUNDLE_RESULT_MAX*sizeof(fd_bundle_result_t) ) : NULL;

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));

  memset( ctx, 0, sizeof(fd_bundle_tile_t) );
  if( jito     ) memset( jito,     0, sizeof(fd_bundle_client_t)   );
  if( harmonic ) memset( harmonic, 0, sizeof(fd_harmonic_client_t) );
  if( bam      ) memset( bam,      0, sizeof(fd_bam_client_t)      );
  if( gravity  ) memset( gravity,  0, sizeof(fd_gravity_client_t)  );
  if( relayer  ) memset( relayer,  0, sizeof(fd_relayer_client_t)  );
  if( results  ) memset( results,  0, FD_BUNDLE_RESULT_MAX*sizeof(fd_bundle_result_t) );
  ctx->adns_mem         = adns_mem;
  ctx->grpc_buf_max     = tile->bundle.buf_sz;
  ctx->waker_client_idx = tile->waker_client_idx;
  ctx->jito             = jito;
  ctx->harmonic         = harmonic;
  ctx->bam              = bam;
  ctx->gravity          = gravity;
  ctx->relayer          = relayer;
  ctx->results          = results;

  uchar const * public_key = fd_keyload_load( tile->bundle.identity_key_path, 1 /* public key only */ );
  fd_memcpy( ctx->identity_pubkey, public_key, 32UL );

  ctx->keylog_fd = -1;

  if( FD_UNLIKELY( tile->bundle.key_log_path[0] ) ) {
    ctx->keylog_fd = open( tile->bundle.key_log_path, O_WRONLY|O_APPEND|O_CREAT, 0600 );
    if( FD_UNLIKELY( ctx->keylog_fd < 0 ) ) {
      FD_LOG_ERR(( "open(%s) failed (%i-%s)", tile->bundle.key_log_path, errno, fd_io_strerror( errno ) ));
    }
  }

  if( has_jito ) {
    fd_bundle_auther_init( &jito->auther );
    fd_bundle_tile_init_grpc_endpoint( ctx, &jito->grpc, jito_mem,
                                       tile->bundle.bundle_url, tile->bundle.bundle_url_len,
                                       tile->bundle.sni, tile->bundle.sni_len,
                                       "[tiles.bundle.bundle_url]" );
  }
  if( has_harmonic ) {
    harmonic->strategy = tile->bundle.strategy;
    fd_bundle_auther_init( &harmonic->auther );
    fd_bundle_tile_init_grpc_endpoint( ctx, &harmonic->grpc, harmonic_mem,
                                       tile->bundle.block_engine_url, tile->bundle.block_engine_url_len,
                                       "", 0UL, "[tiles.bundle.block_engine.url]" );
  }
  if( has_bam ) {
    fd_bundle_tile_init_grpc_endpoint( ctx, &bam->grpc, bam_mem,
                                       tile->bundle.block_engine_url, tile->bundle.block_engine_url_len,
                                       "", 0UL, "[tiles.bundle.block_engine.url]" );
  }
  if( has_gravity ) {
    gravity->ctx        = ctx;
    gravity->raw_mem    = gravity_mem;
    gravity->ready_slot = ULONG_MAX;
    fd_bundle_tile_init_raw_endpoint( &gravity->sock,
                                      tile->bundle.block_engine_url, tile->bundle.block_engine_url_len,
                                      "[tiles.bundle.block_engine.url]" );
  }
  if( has_relayer ) {
    fd_bundle_auther_init( &relayer->auther );
    fd_bundle_tile_init_grpc_endpoint( ctx, &relayer->grpc, relayer_mem,
                                       tile->bundle.relayer_url, tile->bundle.relayer_url_len,
                                       "", 0UL, "[tiles.bundle.block_engine.harmonic.relayer_url]" );
  }

  /* Initialize native TLS before seccomp (reads CA certs from disk) */
  fd_bundle_tile_init_tls( ctx, tile );

  /* Init resolver */
  if( FD_UNLIKELY( !fd_netdb_open_fds( ctx->netdb_fds ) ) ) {
    FD_LOG_ERR(( "fd_netdb_open_fds failed" ));
  }

  /* Random seed for header hashmap */
  if( FD_UNLIKELY( !fd_rng_secure( &ctx->map_seed, sizeof(ulong) ) ) ) {
    FD_LOG_CRIT(( "fd_rng_secure failed" ));
  }

  /* Random seed for timing RNG */
  uint rng_seed;
  if( FD_UNLIKELY( !fd_rng_secure( &rng_seed, sizeof(uint) ) ) ) {
    FD_LOG_CRIT(( "fd_rng_secure failed" ));
  }
  if( FD_UNLIKELY( !fd_rng_join( fd_rng_new( &ctx->rng, rng_seed, 0UL ) ) ) ) {
    FD_LOG_CRIT(( "fd_rng_join failed" )); /* unreachable */
  }
}

static fd_bundle_out_ctx_t
bundle_out_link( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile,
                 char const *           name ) {
  fd_bundle_out_ctx_t out = { .idx=fd_topo_find_tile_out_link( topo, tile, name, tile->kind_id ) };
  if( out.idx==ULONG_MAX ) return out;
  fd_topo_link_t const * link = &topo->links[ tile->out_link_id[ out.idx ] ];
  out.mem    = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
  out.chunk0 = fd_dcache_compact_chunk0( out.mem, link->dcache );
  out.wmark  = fd_dcache_compact_wmark ( out.mem, link->dcache, link->mtu );
  out.chunk  = out.chunk0;
  return out;
}

static void
fd_bundle_tile_init_grpc_client( fd_bundle_tile_t *                 ctx,
                                 fd_bundle_grpc_t *                 grpc,
                                 fd_grpc_client_callbacks_t const * callbacks,
                                 void *                             app_ctx ) {
  grpc->grpc_client = fd_grpc_client_new( grpc->grpc_client_mem, callbacks,
                                          grpc->grpc_metrics, app_ctx, ctx->grpc_buf_max, ctx->map_seed );
  FD_TEST( grpc->grpc_client );
  fd_grpc_client_set_version( grpc->grpc_client, fd_version_cstr, strlen( fd_version_cstr ) );
  fd_grpc_client_set_authority( grpc->grpc_client, grpc->server_sni, grpc->server_sni_len, grpc->sock.server_tcp_port );
  fd_grpc_client_set_https( grpc->grpc_client, grpc->is_ssl );
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  fd_bundle_tile_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  if( FD_UNLIKELY( tile->kind_id!=0 ) ) {
    FD_LOG_ERR(( "There can only be one bundle tile" ));
  }

  fd_clock_tile_init( ctx->clock );

  ulong sign_in_idx = fd_topo_find_tile_in_link( topo, tile, "sign_bundle", tile->kind_id );
  if( FD_UNLIKELY( sign_in_idx==ULONG_MAX ) ) FD_LOG_ERR(( "Missing sign_bundle link" ));
  fd_topo_link_t const * sign_in  = &topo->links[ tile->in_link_id[ sign_in_idx ] ];

  ulong sign_out_idx = fd_topo_find_tile_out_link( topo, tile, "bundle_sign", tile->kind_id );
  if( FD_UNLIKELY( sign_out_idx==ULONG_MAX ) ) FD_LOG_ERR(( "Missing bundle_sign link" ));
  fd_topo_link_t const * sign_out = &topo->links[ tile->out_link_id[ sign_out_idx ] ];

  fd_sleep_t * sleep = NULL;
  if( FD_UNLIKELY( topo->sleep_obj_id!=ULONG_MAX ) ) {
    sleep = fd_sleep_join( fd_topo_obj_laddr( topo, topo->sleep_obj_id ) );
    FD_TEST( sleep );
  }

  if( FD_UNLIKELY( !fd_keyguard_client_join( fd_keyguard_client_new(
      ctx->keyguard_client,
      sign_out->mcache,
      sign_out->dcache,
      sign_in->mcache,
      sign_in->dcache,
      sign_out->mtu,
      sign_in->mtu,
      sleep,
      sign_out->id,
      fd_topo_find_link_consumer( topo, sign_out )
  ) ) ) ) {
    FD_LOG_ERR(( "fd_keyguard_client_join failed" )); /* unreachable */
  }

  ctx->keyswitch = fd_keyswitch_join( fd_topo_obj_laddr( topo, tile->id_keyswitch_obj_id ) );
  FD_TEST( ctx->keyswitch );

  FD_TEST( ctx->waker_client_idx!=ULONG_MAX );
  ctx->waker_fseq = fd_fseq_join( fd_topo_obj_laddr( topo, tile->waker_fseq_obj_id ) );
  FD_TEST( ctx->waker_fseq );

  ctx->adns = fd_adns_join( fd_adns_new( ctx->adns_mem, FD_BUNDLE_DNS_REQ_MAX, FD_WAKER_INNER_FD( ctx->waker_client_idx ) ) );
  FD_TEST( ctx->adns );

  ctx->verify_out = bundle_out_link( topo, tile, "bundle_verif"  );
  ctx->plugin_out = bundle_out_link( topo, tile, "bundle_status" );
  ctx->tpu_out    = bundle_out_link( topo, tile, "bundle_gossip" );
  ctx->shred_out  = bundle_out_link( topo, tile, "bundle_shred"  );
  if( FD_UNLIKELY( ctx->verify_out.idx==ULONG_MAX ) ) FD_LOG_ERR(( "Missing bundle_verif link" ));

  ulong active_obj_id = fd_pod_query_ulong( topo->props, "bundle_active", ULONG_MAX );
  if( active_obj_id!=ULONG_MAX ) {
    ctx->active_fseq = fd_fseq_join( fd_topo_obj_laddr( topo, active_obj_id ) );
    FD_TEST( ctx->active_fseq );
    fd_fseq_update( ctx->active_fseq, 0UL );
  }

  /* Set socket receive buffer size */
  ulong so_rcvbuf = tile->bundle.buf_sz;
  if( FD_UNLIKELY( so_rcvbuf < 2048UL  ) ) FD_LOG_ERR(( "Invalid [development.bundle.buffer_size_kib]: too small" ));
  if( FD_UNLIKELY( so_rcvbuf > INT_MAX ) ) FD_LOG_ERR(( "Invalid [development.bundle.buffer_size_kib]: too large" ));
  ctx->so_rcvbuf = (int)so_rcvbuf;

  /* Set idle ping timer */
  ctx->keepalive_interval = (long)tile->bundle.keepalive_interval_nanos;

  ctx->bundle_status_plugin = UCHAR_MAX;
  ctx->bundle_status_check  = 1;
  ctx->last_bundle_status_log_nanos = fd_log_wallclock();

  FD_TEST( tile->in_cnt<=sizeof(ctx->in)/sizeof(ctx->in[0]) );
  ulong polled_in_idx = 0UL;
  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    if( FD_UNLIKELY( !tile->in_link_poll[ i ] ) ) continue;

    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    int kind = 0;
    if(      !strcmp( link->name, "replay_slot" ) ) { kind = IN_KIND_REPLAY_OUT; ctx->has_replay_in = 1; }
    else if( !strcmp( link->name, "pack_bundle" ) )   kind = IN_KIND_PACK_LEADER;
    else if( !strcmp( link->name, "execle_poh"  ) )   kind = IN_KIND_EXECLE_POH;
    if( kind ) {
      fd_wksp_t * mem = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
      ctx->in[ polled_in_idx ].kind   = kind;
      ctx->in[ polled_in_idx ].mem    = mem;
      ctx->in[ polled_in_idx ].chunk0 = fd_dcache_compact_chunk0( mem, link->dcache );
      ctx->in[ polled_in_idx ].wmark  = fd_dcache_compact_wmark ( mem, link->dcache, link->mtu );
    }
    polled_in_idx++;
  }

  ctx->next_leader_slot   = ULONG_MAX;
  ctx->reset_slot         = ULONG_MAX;
  ctx->leader_state->slot = ULONG_MAX;
  ctx->sleep_mode         = ctx->has_replay_in; /* start asleep until we learn leader schedule */
  ctx->sleep_check_ns     = 0;
  ctx->halt_signing       = 0;

  if( ctx->jito     ) fd_bundle_tile_init_grpc_client( ctx, &ctx->jito->grpc,     &fd_bundle_client_grpc_callbacks,   ctx->jito     );
  if( ctx->harmonic ) fd_bundle_tile_init_grpc_client( ctx, &ctx->harmonic->grpc, &fd_harmonic_client_grpc_callbacks, ctx->harmonic );
  if( ctx->bam      ) fd_bundle_tile_init_grpc_client( ctx, &ctx->bam->grpc,      &fd_bam_client_grpc_callbacks,      ctx->bam      );
  if( ctx->relayer  ) fd_bundle_tile_init_grpc_client( ctx, &ctx->relayer->grpc,  &fd_relayer_client_grpc_callbacks,  ctx->relayer  );

  fd_histf_new( ctx->metrics.msg_rx_delay,
      FD_MHIST_MIN( BUNDLE, MESSAGE_RX_DELAY_NANOS ),
      FD_MHIST_MAX( BUNDLE, MESSAGE_RX_DELAY_NANOS ) );
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  fd_bundle_tile_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  uint epoll_inner_fd = (uint)FD_WAKER_INNER_FD( tile->waker_client_idx );
  uint epoll_outer_fd = (uint)FD_WAKER_OUTER_FD;

  populate_sock_filter_policy_fd_bundle_tile(
      out_cnt, out,
      (uint)fd_log_private_logfile_fd(),
      (uint)ctx->keylog_fd,
      (uint)ctx->netdb_fds->etc_hosts,
      (uint)ctx->netdb_fds->etc_resolv_conf,
      epoll_inner_fd,
      epoll_outer_fd
  );
  return sock_filter_policy_fd_bundle_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  fd_bundle_tile_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  if( FD_UNLIKELY( out_fds_cnt<7UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  if( FD_LIKELY( ctx->netdb_fds->etc_hosts >= 0 ) )
    out_fds[ out_cnt++ ] = ctx->netdb_fds->etc_hosts;
  out_fds[ out_cnt++ ] = ctx->netdb_fds->etc_resolv_conf;
  if( FD_UNLIKELY( ctx->keylog_fd>=0 ) )
    out_fds[ out_cnt++ ] = ctx->keylog_fd;
  out_fds[ out_cnt++ ] = FD_WAKER_OUTER_FD;
  out_fds[ out_cnt++ ] = FD_WAKER_INNER_FD( tile->waker_client_idx );
  return out_cnt;
}

#define STEM_LAZY ((long)10e6)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_bundle_tile_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_bundle_tile_t)

#define STEM_CALLBACK_DURING_HOUSEKEEPING fd_bundle_tile_housekeeping
#define STEM_CALLBACK_NEXT_DEADLINE       next_deadline
#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_DURING_FRAG         during_frag
#define STEM_CALLBACK_AFTER_FRAG          after_frag
#define STEM_CALLBACK_BEFORE_CREDIT       before_credit
#define STEM_CALLBACK_AFTER_CREDIT        after_credit

#include "../stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_bundle = {
  .name                     = "bundle",
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
  .rlimit_file_cnt          = 64,
  .keep_host_networking     = 1,
  .allow_connect            = 1
};
#endif
