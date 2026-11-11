#include "fd_gossip_tile.h"
#include "../../disco/metrics/fd_metrics.h"
#include <linux/futex.h>
#include "generated/fd_gossip_tile_seccomp.h"

#include "../../flamenco/gossip/fd_gossip_out.h"
#include "../../flamenco/gossip/fd_active_set.h"
#include "../../flamenco/features/fd_features.h"
#include "../../disco/keyguard/fd_keyload.h"
#include "../../disco/shred/fd_stake_ci.h"
#include "../../flamenco/stakes/fd_stake_weight_sort.h"
#include "../../disco/topo/fd_dns_resolve.h"
#include "../../disco/fd_txn_m.h"
#include "../../disco/tiles.h"
#include "../restore/utils/fd_ssmsg.h"
#include "../restore/utils/fd_wfs.h"
#include "../restore/utils/fd_ssarchive.h"
#include "../backup/fd_snapmk_tile.h"

#define IN_KIND_GOSSVF        (0)
#define IN_KIND_SHRED_VERSION (1)
#define IN_KIND_SIGN          (2)
#define IN_KIND_EPOCH         (4)
#define IN_KIND_SNAPIN_MANIF  (6)
#define IN_KIND_SNAPMK        (7)
#define IN_KIND_BUNDLE_GOSSIP (8)

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return 128UL;
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_gossip_tile_ctx_t), sizeof(fd_gossip_tile_ctx_t)                                                  );
  l = FD_LAYOUT_APPEND( l, fd_gossip_align(),             fd_gossip_footprint( tile->gossip.max_entries, tile->gossip.entrypoints_cnt ) );
  l = FD_LAYOUT_APPEND( l, fd_gui_gossip_bw_align(),      fd_gui_gossip_bw_footprint()                                                  );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static void
gui_bw_flush( fd_gossip_tile_ctx_t * ctx,
              fd_stem_context_t *    stem ) {
  fd_gui_gossip_bw_rec_t * dst = fd_chunk_to_laddr( ctx->gui_out->mem, ctx->gui_out->chunk );
  ulong cnt = fd_gui_gossip_bw_flush( ctx->gui_bw, dst );
  ulong sz  = cnt*sizeof(fd_gui_gossip_bw_rec_t);
  fd_stem_publish( stem, ctx->gui_out->idx, cnt, ctx->gui_out->chunk, sz, 0UL, 0UL, 0UL );
  ctx->gui_out->chunk = fd_dcache_compact_next( ctx->gui_out->chunk, sz, ctx->gui_out->chunk0, ctx->gui_out->wmark );
}

static void
gossip_send_fn( void *                ctx,
                fd_stem_context_t *   stem,
                uchar const *         payload,
                ulong                 payload_sz,
                fd_ip4_port_t const * peer_address,
                ulong                 tsorig ) {
  fd_gossip_tile_ctx_t * gossip_ctx = (fd_gossip_tile_ctx_t *)ctx;

  uchar * packet          = (uchar *)fd_chunk_to_laddr( gossip_ctx->net_out->mem, gossip_ctx->net_out->chunk );
  fd_ip4_udp_hdrs_t * hdr = (fd_ip4_udp_hdrs_t *)packet;
  *hdr = *gossip_ctx->net_out_hdr;

  fd_ip4_hdr_t * ip4 = hdr->ip4;
  fd_udp_hdr_t * udp = hdr->udp;

  ip4->net_tot_len = fd_ushort_bswap( (ushort)(payload_sz + sizeof(fd_udp_hdr_t) + sizeof(fd_ip4_hdr_t)) );
  udp->net_len     = fd_ushort_bswap( (ushort)(payload_sz + sizeof(fd_udp_hdr_t)) );
  ip4->daddr       = peer_address->addr;
  udp->net_dport   = peer_address->port;
  ip4->net_id      = fd_ushort_bswap( gossip_ctx->net_id++ );
  ip4->check       = fd_ip4_hdr_check_fast( ip4 );
  udp->check       = 0;

  fd_memcpy( packet+sizeof(fd_ip4_udp_hdrs_t), payload, payload_sz );

  ulong tspub     = fd_frag_meta_ts_comp( fd_tickcount() );
  ulong sig       = fd_disco_netmux_sig( peer_address->addr, peer_address->port, peer_address->addr, DST_PROTO_OUTGOING, sizeof(fd_ip4_udp_hdrs_t) );
  ulong packet_sz = payload_sz + sizeof(fd_ip4_udp_hdrs_t);

  fd_stem_publish( stem, gossip_ctx->net_out->idx, sig, gossip_ctx->net_out->chunk, packet_sz, 0UL, tsorig, tspub );
  gossip_ctx->net_out->chunk = fd_dcache_compact_next( gossip_ctx->net_out->chunk, packet_sz, gossip_ctx->net_out->chunk0, gossip_ctx->net_out->wmark );

  if( FD_LIKELY( gossip_ctx->has_gui ) ) {
    if( FD_UNLIKELY( fd_gui_gossip_bw_add( gossip_ctx->gui_bw, peer_address->addr, peer_address->port, payload, payload_sz, stem->now ) ) ) gui_bw_flush( gossip_ctx, stem );
  }
}

static void
gossip_sign_fn( void *        ctx,
                uchar const * data,
                ulong         data_sz,
                int           sign_type ) {
  fd_gossip_tile_ctx_t * gossip_ctx = (fd_gossip_tile_ctx_t *)ctx;
  FD_TEST( data_sz<=gossip_ctx->sign_out_mtu );
  fd_memcpy( fd_chunk_to_laddr( gossip_ctx->sign_out->mem, gossip_ctx->sign_out->chunk ), data, data_sz );
  fd_stem_publish( gossip_ctx->stem, gossip_ctx->sign_out->idx, (ulong)(uint)sign_type, gossip_ctx->sign_out->chunk, data_sz, 0UL, 0UL, 0UL );
  gossip_ctx->sign_out->chunk = fd_dcache_compact_next( gossip_ctx->sign_out->chunk, data_sz, gossip_ctx->sign_out->chunk0, gossip_ctx->sign_out->wmark );
}

static void
gossip_ping_tracker_change_fn( void *        _ctx,
                               uchar const * peer_pubkey,
                               fd_ip4_port_t peer_address,
                               long          now,
                               int           change_type ) {
  (void)now;

  fd_gossip_tile_ctx_t * ctx = (fd_gossip_tile_ctx_t *)_ctx;

  fd_gossip_ping_update_t * ping_update = (fd_gossip_ping_update_t *)fd_chunk_to_laddr( ctx->gossvf_out->mem, ctx->gossvf_out->chunk );
  fd_memcpy( ping_update->pubkey.uc, peer_pubkey, 32UL );
  ping_update->gossip_addr.l = peer_address.l;
  ping_update->remove = change_type!=FD_PING_TRACKER_CHANGE_TYPE_ACTIVE;

  fd_stem_publish( ctx->stem, ctx->gossvf_out->idx, 0UL, ctx->gossvf_out->chunk, sizeof(fd_gossip_ping_update_t), 0UL, 0UL, 0UL );
  ctx->gossvf_out->chunk = fd_dcache_compact_next( ctx->gossvf_out->chunk, sizeof(fd_gossip_ping_update_t), ctx->gossvf_out->chunk0, ctx->gossvf_out->wmark );
}

static void
gossip_activity_update_fn( void *                           _ctx,
                           fd_pubkey_t const *              identity,
                           fd_gossip_contact_info_t const * ci,
                           int                              change_type ) {
  fd_gossip_tile_ctx_t * ctx = (fd_gossip_tile_ctx_t *)_ctx;

  /* We won't start tracking updates until after the manifest is loaded.
     This is okay since this callback is triggered by all contact info
     updates, including refreshes, so any updates we missed at boot will
     show up shortly after. */
  if( FD_LIKELY( !ctx->my_contact_info->shred_version || ctx->wfs_state!=FD_GOSSIP_WFS_STATE_WAIT ) ) return;

  /* gossvf should filter out messages with mismatching shred version */
  FD_TEST( ci->shred_version==ctx->my_contact_info->shred_version );

  /* To match Agave's tvu_peers() filter, require a valid TVU UDP
     socket for the ACTIVE path. */
  if( FD_LIKELY( change_type==FD_GOSSIP_ACTIVITY_CHANGE_TYPE_ACTIVE ) ) {
    fd_ip4_port_t tvu_addr;
    tvu_addr.addr = ci->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TVU ].is_ipv6 ? 0U : ci->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TVU ].ip4;
    tvu_addr.port = ci->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TVU ].port;
    if( FD_UNLIKELY( !tvu_addr.l ) ) return;
  }

  /* If identity is not found in ctx->wfs_stakes the peer is likely
     unstaked and can be ignored. */
  ulong stake_idx = fd_stake_weight_key_sort_split( ctx->wfs_stakes, ctx->wfs_stakes_cnt, (fd_stake_weight_t){ .key = *identity } );
  if( FD_UNLIKELY( stake_idx>=ctx->wfs_stakes_cnt || memcmp( identity->uc, ctx->wfs_stakes[ stake_idx ].key.uc, sizeof(fd_pubkey_t) ) ) ) return;

  if( FD_LIKELY( change_type==FD_GOSSIP_ACTIVITY_CHANGE_TYPE_ACTIVE ) ) {
    if( FD_UNLIKELY( !ctx->wfs_active[ stake_idx ] ) ) {
      ctx->wfs_stake.online += ctx->wfs_stakes[ stake_idx ].stake;
      ctx->wfs_peers.online++;
    }
    ctx->wfs_active[ stake_idx ] = 1;
  }
  if( FD_LIKELY( change_type==FD_GOSSIP_ACTIVITY_CHANGE_TYPE_INACTIVE ) ) {
    if( FD_UNLIKELY( ctx->wfs_active[ stake_idx ] ) ) {
      ctx->wfs_stake.online -= ctx->wfs_stakes[ stake_idx ].stake;
      ctx->wfs_peers.online--;
    }
    ctx->wfs_active[ stake_idx ] = 0;
  }

  if( FD_UNLIKELY( ctx->wfs_stake.total>0UL && (ulong)( ((double)ctx->wfs_stake.online / (double)ctx->wfs_stake.total) * 100.0 ) >= 80UL ) ) {
    ctx->wfs_state = FD_GOSSIP_WFS_STATE_PUBLISH;
  }
}

static inline void
during_housekeeping( fd_gossip_tile_ctx_t * ctx ) {
  if( FD_UNLIKELY( fd_clock_tile_recal_due( ctx->clock ) ) ) {
    fd_clock_tile_recal( ctx->clock );
  }

  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->keyswitch )==FD_KEYSWITCH_STATE_UNHALT_PENDING ) ) {
    FD_LOG_DEBUG(( "keyswitch: unhalting" ));
    FD_CHECK_CRIT( ctx->is_halting_signing, "state machine corruption" );
    /* Defer the actual set_identity call to after_credit, because it
       may incur a stem frag publish. */
    ctx->is_pending_set_identity = 1;
  }

  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) {
    ctx->is_halting_signing = 1;
    if( FD_LIKELY( !fd_gossip_sign_pend_cnt( ctx->gossip ) ) ) fd_keyswitch_state( ctx->keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
  }
}

static inline long
next_deadline( fd_gossip_tile_ctx_t const * ctx ) {
  long deadline = fd_gui_gossip_bw_next_deadline( ctx->gui_bw );
  if( FD_UNLIKELY( !ctx->my_contact_info->shred_version || ctx->is_halting_signing ) ) return deadline; /* advance not run */
  return fd_long_min( deadline, fd_clock_tile_wallclock_to_tickcount( ctx->clock, fd_gossip_next_deadline( ctx->gossip ) ) );
}

static inline void
before_credit( fd_gossip_tile_ctx_t * ctx,
               fd_stem_context_t *    stem,
               int *                  charge_busy ) {
  if( FD_UNLIKELY( fd_gui_gossip_bw_due( ctx->gui_bw, stem->now ) ) ) {
    gui_bw_flush( ctx, stem );
    *charge_busy = 1;
  }
}

static inline void
metrics_write( fd_gossip_tile_ctx_t * ctx ) {
  fd_ping_tracker_metrics_t const * ping_tracker_metrics = fd_gossip_ping_tracker_metrics( ctx->gossip );

  FD_MGAUGE_SET( GOSSIP, PING_PEER_COUNT_UNPINGED,      ping_tracker_metrics->unpinged_cnt   );
  FD_MGAUGE_SET( GOSSIP, PING_PEER_COUNT_AWAITING_PONG, ping_tracker_metrics->invalid_cnt    );
  FD_MGAUGE_SET( GOSSIP, PING_PEER_COUNT_VALID,         ping_tracker_metrics->valid_cnt      );
  FD_MGAUGE_SET( GOSSIP, PING_PEER_COUNT_REFRESHING,    ping_tracker_metrics->refreshing_cnt );

  FD_MCNT_ENUM_COPY( GOSSIP, PONG_PROCESSED,    ping_tracker_metrics->pong_result );
  FD_MCNT_ENUM_COPY( GOSSIP, PING_PEER_REMOVED, ping_tracker_metrics->removed     );

  FD_MGAUGE_SET( GOSSIP, CONTACT_INFO_CLIENT_ID, ctx->my_contact_info->version.client );

  FD_MCNT_SET( GOSSIP, PING_PEER_ADDED,           ping_tracker_metrics->tracked_cnt         );
  FD_MCNT_SET( GOSSIP, PING_PEER_ADDRESS_CHANGED, ping_tracker_metrics->address_changed_cnt );

  fd_gossip_purged_metrics_t const * purged_metrics = fd_gossip_purged_metrics2( ctx->gossip );

  FD_MGAUGE_SET( GOSSIP, CRDS_PURGED_USED,     purged_metrics->purged_cnt );
  FD_MCNT_SET(   GOSSIP, CRDS_PURGED_EVICTED,  purged_metrics->purged_evicted_cnt );
  FD_MCNT_SET(   GOSSIP, CRDS_PURGED_EXPIRED,  purged_metrics->purged_expired_cnt );

  fd_crds_metrics_t const * crds_metrics = fd_gossip_crds_metrics( ctx->gossip );

  FD_MGAUGE_ENUM_COPY( GOSSIP, CRDS_USED,    crds_metrics->count );
  FD_MCNT_SET(         GOSSIP, CRDS_EXPIRED, crds_metrics->expired_cnt );
  FD_MCNT_SET(         GOSSIP, CRDS_EVICTED, crds_metrics->evicted_cnt );
  FD_MCNT_SET(         GOSSIP, CRDS_RELAY_COALESCED, crds_metrics->relay_coalesced_cnt );

  FD_MGAUGE_SET( GOSSIP, CRDS_PEER_COUNT_STAKED,   crds_metrics->peer_staked_cnt    );
  FD_MGAUGE_SET( GOSSIP, CRDS_PEER_COUNT_UNSTAKED, crds_metrics->peer_unstaked_cnt  );
  FD_MGAUGE_SET( GOSSIP, CRDS_PEER_STAKE_LAMPORTS, crds_metrics->peer_visible_stake );
  FD_MCNT_SET(   GOSSIP, CRDS_PEER_EVICTED,     crds_metrics->peer_evicted_cnt );

  fd_gossip_metrics_t const * metrics = fd_gossip_metrics( ctx->gossip );
  fd_active_set_metrics_t const * active_set_metrics = fd_gossip_active_set_metrics2( ctx->gossip );

  ulong total_message_tx[ FD_METRICS_ENUM_GOSSIP_MESSAGE_TYPE_CNT ] = {0};
  ulong total_message_tx_bytes[ FD_METRICS_ENUM_GOSSIP_MESSAGE_TYPE_CNT ] = {0};
  for( ulong i=0UL; i<FD_METRICS_ENUM_GOSSIP_MESSAGE_TYPE_CNT; i++ ) {
    total_message_tx[ i ] = metrics->message_tx[ i ] + active_set_metrics->message_tx[ i ];
    total_message_tx_bytes[ i ] = metrics->message_tx_bytes[ i ] + active_set_metrics->message_tx_bytes[ i ];
  }
  FD_MCNT_ENUM_COPY( GOSSIP, MESSAGE_TX,              total_message_tx );
  FD_MCNT_ENUM_COPY( GOSSIP, MESSAGE_TX_BYTES,        total_message_tx_bytes );
  FD_MCNT_ENUM_COPY( GOSSIP, CRDS_PUSH_TX,            active_set_metrics->crds_tx_push );
  FD_MCNT_ENUM_COPY( GOSSIP, CRDS_PUSH_TX_BYTES,      active_set_metrics->crds_tx_push_bytes );
  FD_MCNT_ENUM_COPY( GOSSIP, CRDS_PULL_RESPONSE_TX,       metrics->crds_tx_pull_response );
  FD_MCNT_ENUM_COPY( GOSSIP, CRDS_PULL_RESPONSE_TX_BYTES, metrics->crds_tx_pull_response_bytes );

  FD_MCNT_ENUM_COPY( GOSSIP, CRDS_UPSERTED,                 metrics->crds_rx_count );

  FD_MCNT_SET( GOSSIP, SIGN_QUEUE_FULL_DROPPED,               metrics->sign_pend_full_cnt );

  FD_MGAUGE_SET( GOSSIP, WAIT_FOR_SUPERMAJORITY_STAKED_PEER_ONLINE,    ctx->wfs_peers.online );
  FD_MGAUGE_SET( GOSSIP, WAIT_FOR_SUPERMAJORITY_STAKE_ONLINE_LAMPORTS, ctx->wfs_stake.online );
  FD_MGAUGE_SET( GOSSIP, WAIT_FOR_SUPERMAJORITY_STATE, (ulong)ctx->wfs_state );
}

/* Minimum quiet period (no new peers discovered) before we declare
   the gossip peer table saturated.  Pull requests fire every ~1.6ms,
   so 500ms of silence means ~300 pulls returned no new contact
   infos — a strong convergence signal. */
#define FD_GOSSIP_PEER_SAT_QUIET_NS (500L*1000L*1000L)

/* Peers keep the value with the newest wallclock, which is in
   milliseconds.  Two pushes in the same millisecond would tie, so
   each push is dated at least one millisecond after the last. */

static void
publish_snap( fd_gossip_tile_ctx_t * ctx,
              long                   now ) {
  now = fd_long_max( now, ctx->snap_publish_nanos+1000000L /* 1 ms */ );
  if( FD_UNLIKELY( fd_gossip_push_snapshot_hashes( ctx->gossip, ctx->snap, now ) ) ) return;
  ctx->snap_publish_nanos = now;
  ctx->snap_publish       = 0;
}

static void
after_credit( fd_gossip_tile_ctx_t * ctx,
              fd_stem_context_t *    stem,
              int *                  opt_poll_in,
              int *                  charge_busy ) {
  ctx->stem = stem;

  if( FD_UNLIKELY( ctx->is_pending_set_identity ) ) {
    /* the identity key is swapped after the sign tile has been swapped
       because the below function directly sends a sign request. */
    FD_BASE58_ENCODE_32_BYTES( ctx->keyswitch->bytes, _new_id_b58 );
    fd_gossip_set_identity( ctx->gossip,
                            ctx->keyswitch->bytes,
                            fd_clock_tile_now( ctx->clock ),
                            (ulong)FD_NANOSEC_TO_MICRO( ctx->keyswitch->param ) );
    ctx->is_halting_signing        = 0;
    ctx->is_pending_set_identity   = 0;
    ctx->snap_publish              = !!ctx->snap->full_slot;
    fd_keyswitch_state( ctx->keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
    *charge_busy = 1;
    return;
  }

  if( FD_UNLIKELY( !ctx->my_contact_info->shred_version ) ) return;

  if( FD_UNLIKELY( ctx->wfs_state==FD_GOSSIP_WFS_STATE_PUBLISH ) ) {
    fd_gossip_out_ctx_t const * out = ctx->update_out + fd_gossip_update_link( FD_GOSSIP_UPDATE_TAG_WFS_DONE );
    fd_stem_publish( ctx->stem, out->idx, FD_GOSSIP_UPDATE_TAG_WFS_DONE, out->chunk, 0UL, 0UL, 0UL, 0UL );
    ctx->wfs_state = FD_GOSSIP_WFS_STATE_DONE;
    *opt_poll_in = 0;
    *charge_busy = 1;
    return;
  }

  /* Prevent attempts to sign with our old identity while switching to
     the new one. */
  if( FD_UNLIKELY( ctx->is_halting_signing ) ) return;

  /* The stem's tick, at most one loop iteration stale, saves an rdtsc
     per iteration. */
  long now = fd_clock_tile_tickcount_to_wallclock( ctx->clock, stem->now );
  if( FD_UNLIKELY( ctx->snap_publish ) ) publish_snap( ctx, now );

  fd_gossip_advance( ctx->gossip, now, stem, charge_busy );

  /* Peer table saturation detection.  After fd_gossip_advance updates
     the CRDS, check if the peer count has grown.  If it hasn't grown
     for FD_GOSSIP_PEER_SAT_QUIET_NS and there is at least one other
     peer, publish a one-shot PEER_SATURATED notification. */
  if( FD_LIKELY( !ctx->peer_sat_published ) ) {
    fd_crds_metrics_t const * crds_metrics = fd_gossip_crds_metrics( ctx->gossip );
    ulong peer_cnt = crds_metrics->peer_staked_cnt + crds_metrics->peer_unstaked_cnt;
    if( FD_UNLIKELY( peer_cnt>ctx->peer_sat_hwm ) ) {
      ctx->peer_sat_hwm       = peer_cnt;
      ctx->peer_sat_hwm_nanos = now;
    } else if( FD_UNLIKELY( peer_cnt>1UL && ctx->peer_sat_hwm_nanos!=0L &&
                            (now-ctx->peer_sat_hwm_nanos)>FD_GOSSIP_PEER_SAT_QUIET_NS ) ) {
      FD_LOG_INFO(( "gossip peer table saturated (%lu peers, quiet for %ld ms)",
                    peer_cnt, (now-ctx->peer_sat_hwm_nanos)/(1000L*1000L) ));
      fd_gossip_out_ctx_t const * out = ctx->update_out + fd_gossip_update_link( FD_GOSSIP_UPDATE_TAG_PEER_SATURATED );
      fd_stem_publish( ctx->stem, out->idx, FD_GOSSIP_UPDATE_TAG_PEER_SATURATED, out->chunk, 0UL, 0UL, 0UL, 0UL );
      ctx->peer_sat_published = 1;
      *opt_poll_in = 0;
      *charge_busy = 1;
    }
  }
}

static void
handle_shred_version( fd_gossip_tile_ctx_t * ctx,
                       ulong                 sig ) {
  ctx->my_contact_info->shred_version = (ushort)sig;
  fd_gossip_set_shred_version( ctx->gossip, (ushort)sig );
}

/* Advertise the bundle tile's TPU, or ours (kept in my_contact_info) if
   it is zero.  As in Agave, the QUIC ports are the UDP ports plus 6. */
static void
handle_bundle_tpu( fd_gossip_tile_ctx_t *  ctx,
                   fd_bundle_tpu_t const * tpu ) {
  fd_gossip_socket_t sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_CNT ];
  fd_memcpy( sockets, ctx->my_contact_info->sockets, sizeof(sockets) );
  if( tpu->ip4 && tpu->port && tpu->port<=USHORT_MAX-6U ) {
    sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TPU      ] = (fd_gossip_socket_t){ .ip4 = tpu->ip4, .port = fd_ushort_bswap( tpu->port              ) };
    sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TPU_QUIC ] = (fd_gossip_socket_t){ .ip4 = tpu->ip4, .port = fd_ushort_bswap( (ushort)(tpu->port+6U) ) };
    if( tpu->fwd_ip4 && tpu->fwd_port && tpu->fwd_port<=USHORT_MAX-6U ) {
      sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TPU_FORWARDS      ] = (fd_gossip_socket_t){ .ip4 = tpu->fwd_ip4, .port = fd_ushort_bswap( tpu->fwd_port              ) };
      sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TPU_FORWARDS_QUIC ] = (fd_gossip_socket_t){ .ip4 = tpu->fwd_ip4, .port = fd_ushort_bswap( (ushort)(tpu->fwd_port+6U) ) };
    } else {
      sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TPU_FORWARDS      ] = (fd_gossip_socket_t){0};
      sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TPU_FORWARDS_QUIC ] = (fd_gossip_socket_t){0};
    }
  }
  fd_gossip_set_sockets( ctx->gossip, sockets );
  FD_LOG_NOTICE(( "Advertising TPU " FD_IP4_ADDR_FMT ":%hu", FD_IP4_ADDR_FMT_ARGS( sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TPU ].ip4 ),
                  fd_ushort_bswap( sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TPU ].port ) ));
}

static void
handle_epoch( fd_gossip_tile_ctx_t *      ctx,
              fd_epoch_info_msg_t const * msg ) {
  if( FD_UNLIKELY( msg->staked_vote_cnt>MAX_STAKE_WEIGHTS ) )
    FD_LOG_ERR(( "epoch stakes exceed MAX_STAKE_WEIGHTS=%lu", MAX_STAKE_WEIGHTS ));
  if( FD_UNLIKELY( msg->staked_id_cnt>MAX_STAKE_WEIGHTS ) )
    FD_LOG_ERR(( "epoch id weights exceed MAX_STAKE_WEIGHTS=%lu", MAX_STAKE_WEIGHTS ));

  fd_stake_weight_t const * weights = fd_epoch_info_msg_id_weights( msg );
  fd_gossip_stakes_update( ctx->gossip, weights, msg->staked_id_cnt );

  /* Wait for supermajority uses the stakes of the epoch being
     resumed, which is the first epoch message replay sends at boot.
     The list is filled once; the manifest handler owns wfs_state. */
  if( FD_LIKELY( ctx->wfs_state==FD_GOSSIP_WFS_STATE_DONE || ctx->wfs_stakes_cnt ) ) return;

  fd_memcpy( ctx->wfs_stakes, weights, msg->staked_id_cnt*sizeof(fd_stake_weight_t) );
  ctx->wfs_stakes_cnt = msg->staked_id_cnt;
  for( ulong i=0UL; i<ctx->wfs_stakes_cnt; i++ ) {
    ctx->wfs_stake.total += ctx->wfs_stakes[ i ].stake;
  }

  /* sort for quick lookup */
  fd_stake_weight_key_sort_inplace( ctx->wfs_stakes, ctx->wfs_stakes_cnt );

  ctx->wfs_peers.total = ctx->wfs_stakes_cnt;
  FD_MGAUGE_SET( GOSSIP, WAIT_FOR_SUPERMAJORITY_STAKED_PEER_COUNT,      ctx->wfs_peers.total );
  FD_MGAUGE_SET( GOSSIP, WAIT_FOR_SUPERMAJORITY_STAKE_TRACKED_LAMPORTS, ctx->wfs_stake.total );

  FD_LOG_NOTICE(( "wait for supermajority: tracking epoch %lu, %lu staked peers, %lu total stake",
                  msg->epoch, ctx->wfs_peers.total, ctx->wfs_stake.total ));
}

static void
handle_packet( fd_gossip_tile_ctx_t * ctx,
               ulong                  sig,
               uchar const *          payload,
               ulong                  payload_sz,
               fd_stem_context_t *    stem ) {
  long now = fd_clock_tile_now( ctx->clock );

  fd_ip4_port_t peer = (fd_ip4_port_t){
    .addr = fd_gossvf_sig_addr( sig ),
    .port = fd_gossvf_sig_port( sig )
  };

  switch( fd_gossvf_sig_kind( sig ) ) {
    case 0: {
      fd_gossip_rx( ctx->gossip, peer, payload, payload_sz, now, stem );
      fd_gossip_advance( ctx->gossip, now, stem, NULL );
      break;
    }
    case 1: {
      fd_gossip_pingreq_t * pingreq = (fd_gossip_pingreq_t *)payload;
      fd_gossip_ping_tracker_track( ctx->gossip, pingreq->pubkey.uc, peer, now );
    }
  }
}

/* snapmk reports every snapshot on disk at startup, fulls before
   incrementals.  Advertise the newest full snapshot and the newest
   incremental built on it. */

static void
handle_snapmk( fd_gossip_tile_ctx_t *  ctx,
               ulong                   sig,
               fd_snapmk_msg_t const * msg ) {
  char const * name;
  if(      sig==FD_SNAPMK_MSG_FOUND   ) name = msg->found.name;
  else if( sig==FD_SNAPMK_MSG_CREATED ) name = msg->created.name;
  else if( sig==FD_SNAPMK_MSG_DELETED ) name = msg->deleted.name;
  else                                  return;

  /* The file name holds the slots and the hash, for example
       snapshot-100-<hash>.tar.zst
       incremental-snapshot-100-110-<hash>.tar.zst */
  ulong full_slot; /* slot of the full snapshot, or the base of an incremental */
  ulong incr_slot; /* slot of the incremental, ULONG_MAX for a full snapshot */
  uchar hash[ 32 ];
  int   is_zstd;
  if( FD_UNLIKELY( fd_ssarchive_parse_filename( name, &full_slot, &incr_slot, hash, &is_zstd ) ) ) {
    FD_LOG_WARNING(( "ignoring snapshot with unexpected name %s", name ));
    return;
  }

  /* Peers only ask for zstd snapshots. */
  if( FD_UNLIKELY( !is_zstd ) ) return;

  fd_gossip_snapshot_hashes_t * snap    = ctx->snap;
  int                           is_full = incr_slot==ULONG_MAX;

  if( sig==FD_SNAPMK_MSG_DELETED ) {
    if( is_full ) {
      if( !snap->full_slot || full_slot!=snap->full_slot || memcmp( hash, snap->full_hash, 32UL ) ) return;
      fd_memset( snap, 0, sizeof(*snap) );
      ctx->snap_publish = 0;
      return;
    }

    /* The incremental we advertise is being deleted.  Advertise the
       full snapshot alone. */
    if( !snap->incremental_len                            ) return;
    if( full_slot!=snap->full_slot                        ) return;
    if( incr_slot!=snap->incremental[ 0 ].slot            ) return;
    if( memcmp( hash, snap->incremental[ 0 ].hash, 32UL ) ) return;
    snap->incremental_len = 0UL;
    ctx->snap_publish     = 1;
    return;
  }

  if( is_full ) {
    /* A newer full snapshot replaces ours.  Nothing is built on it
       yet. */
    if( full_slot<=snap->full_slot ) return;
    fd_memcpy( snap->full_hash, hash, 32UL );
    snap->full_slot       = full_slot;
    snap->incremental_len = 0UL;
    ctx->snap_publish     = 1;
  } else {
    /* A newer incremental on our full replaces the one we have. */
    if( !snap->full_slot || full_slot!=snap->full_slot ) return;
    if( snap->incremental_len && incr_slot<=snap->incremental[ 0 ].slot ) return;
    fd_memcpy( snap->incremental[ 0 ].hash, hash, 32UL );
    snap->incremental[ 0 ].slot = incr_slot;
    snap->incremental_len       = 1UL;
    ctx->snap_publish           = 1;
  }
}

static inline int
before_frag( fd_gossip_tile_ctx_t * ctx,
             ulong                  in_idx,
             ulong                  seq FD_PARAM_UNUSED,
             ulong                  sig FD_PARAM_UNUSED ) {
  if( FD_UNLIKELY( ctx->in[ in_idx ].kind==IN_KIND_SIGN || ctx->in[ in_idx ].kind==IN_KIND_SNAPMK ) ) return 0;

  /* Defer frag processing while switching identity or learning shred
     version */
  if( FD_UNLIKELY( ctx->is_halting_signing || ( !ctx->my_contact_info->shred_version && ctx->in[ in_idx ].kind!=IN_KIND_SHRED_VERSION ) ) ) return -1;

  return 0;
}

static inline void
during_frag( fd_gossip_tile_ctx_t * ctx,
             ulong                  in_idx,
             ulong                  seq FD_PARAM_UNUSED,
             ulong                  sig FD_PARAM_UNUSED,
             ulong                  chunk,
             ulong                  sz,
             ulong                  ctl FD_PARAM_UNUSED ) {
  switch( ctx->in[ in_idx ].kind ) {
    case IN_KIND_GOSSVF: {
      if( FD_UNLIKELY( sz!=0UL && (chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz>ctx->in[ in_idx ].mtu ) ) )
        FD_LOG_ERR(( "chunk %lu %lu from in %d corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].kind, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));

      fd_memcpy( ctx->gossvf_staged, fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk ), sz );
      break;
    }
    case IN_KIND_SIGN: {
      if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz!=64UL ) )
        FD_LOG_ERR(( "chunk %lu %lu from in %d corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].kind, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));

      fd_memcpy( ctx->sign_staged, fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk ), 64UL );
      break;
    }
  }
}

static inline void
after_frag( fd_gossip_tile_ctx_t * ctx,
            ulong                  in_idx,
            ulong                  seq    FD_PARAM_UNUSED,
            ulong                  sig,
            ulong                  sz,
            ulong                  tsorig FD_PARAM_UNUSED,
            ulong                  tspub  FD_PARAM_UNUSED,
            fd_stem_context_t *    stem ) {
  ctx->stem = stem;

  switch( ctx->in[ in_idx ].kind ) {
    case IN_KIND_GOSSVF: {

      FD_TEST( sz<=sizeof(ctx->gossvf_staged) );

      handle_packet( ctx, sig, ctx->gossvf_staged, sz, stem );
      break;
    }
    case IN_KIND_SIGN: {
      fd_gossip_sign_response( ctx->gossip, ctx->sign_staged, stem, fd_clock_tile_now( ctx->clock ) );
      if( FD_UNLIKELY( ctx->is_halting_signing && !fd_gossip_sign_pend_cnt( ctx->gossip ) &&
                       fd_keyswitch_state_query( ctx->keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) {
        fd_keyswitch_state( ctx->keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
      }
      break;
    }
  }
}

static inline int
returnable_frag( fd_gossip_tile_ctx_t * ctx,
                 ulong                  in_idx,
                 ulong                  seq FD_PARAM_UNUSED,
                 ulong                  sig,
                 ulong                  chunk,
                 ulong                  sz,
                 ulong                  ctl FD_PARAM_UNUSED,
                 ulong                  tsorig FD_PARAM_UNUSED,
                 ulong                  tspub FD_PARAM_UNUSED,
                 fd_stem_context_t *    stem ) {

  /* Return early for unreliable links. */
  if( FD_UNLIKELY( ctx->in[ in_idx ].kind==IN_KIND_GOSSVF || ctx->in[ in_idx ].kind==IN_KIND_SIGN ) ) return 0;

  ctx->stem = stem;

  if( FD_UNLIKELY( sz!=0UL && (chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz>ctx->in[ in_idx ].mtu ) ) )
    FD_LOG_ERR(( "chunk %lu %lu from in %d corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].kind, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));

  switch( ctx->in[ in_idx ].kind ) {
    case IN_KIND_SHRED_VERSION: handle_shred_version( ctx, sig ); break;
    case IN_KIND_EPOCH:         handle_epoch( ctx, fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk ) ); break;
    case IN_KIND_SNAPMK:        handle_snapmk( ctx, sig, fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk ) ); break;
    case IN_KIND_BUNDLE_GOSSIP: handle_bundle_tpu( ctx, fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk ) ); break;
    case IN_KIND_SNAPIN_MANIF: {
      if( FD_LIKELY( ctx->wfs_state==FD_GOSSIP_WFS_STATE_DONE ) ) break;

      if( FD_UNLIKELY( fd_ssmsg_sig_message( sig )==FD_SSMSG_DONE ) ) {
        /* Classify boot against WFS (see fd_wfs.h):
             MODE_ERROR      -> keep state, never signal WFS_DONE
             MODE_UNRESOLVED -> error condition
             MODE_MATCH      -> STATE_WAIT
             MODE_DISABLED   -> STATE_DONE
             MODE_NOOP       -> STATE_DONE

           ERROR is fatal, but replay owns that decision. */
        int wfs_mode = fd_wfs_mode( ctx->wfs_slot, ctx->wfs_hash_is_zero, (ulong)ctx->wfs_shred_version, ctx->wfs_boot_slot );
        if( FD_UNLIKELY( wfs_mode==FD_WFS_MODE_ERROR ) ) {
          FD_LOG_WARNING(( "boot slot %lu is behind [consensus.wait_for_supermajority_at_slot] %lu; "
                           "the supermajority wait will not complete",
                           ctx->wfs_boot_slot, ctx->wfs_slot ));
          break;
        }
        if( FD_UNLIKELY( wfs_mode==FD_WFS_MODE_UNRESOLVED ) ) {
          FD_LOG_CRIT(( "snapshot DONE received before any manifest" ));
        }
        ctx->wfs_state = fd_int_if( wfs_mode==FD_WFS_MODE_MATCH,
                                    FD_GOSSIP_WFS_STATE_WAIT, FD_GOSSIP_WFS_STATE_DONE );
        break;
      }

      fd_snapshot_manifest_t const * manifest = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );

      /* Latest manifest, not a running max (see fd_wfs.h): a stale max
         would classify NOOP here against replay's MATCH, and deadlock. */
      ctx->wfs_boot_slot = manifest->slot;
      break;
    }
    default: FD_LOG_ERR(( "unreachable" ));
  }

  return 0;
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_gossip_tile_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_gossip_tile_ctx_t), sizeof(fd_gossip_tile_ctx_t) );
  fd_memset( ctx, 0, sizeof(fd_gossip_tile_ctx_t) );

  if( FD_UNLIKELY( !strcmp( tile->gossip.identity_key_path, "" ) ) )
    FD_LOG_ERR(( "identity_key_path not set" ));

  ctx->identity_key[ 0 ] = *(fd_pubkey_t const *)fd_type_pun_const( fd_keyload_load( tile->gossip.identity_key_path, /* pubkey only: */ 1 ) );
  FD_TEST( fd_rng_secure( &ctx->rng_seed, 4UL ) );
  FD_TEST( fd_rng_secure( &ctx->rng_idx,  8UL ) );
  FD_TEST( fd_rng_secure( ctx->ping_seed, 32UL ) );
  FD_TEST( fd_rng_secure( &ctx->gui_bw_seed, 8UL ) );

  FD_TEST( tile->gossip.entrypoints_cnt<=FD_TOPO_GOSSIP_ENTRYPOINTS_MAX );
  ctx->entrypoints_cnt = tile->gossip.entrypoints_cnt;
  fd_dns_resolve_peers( tile->gossip.entrypoints[ 0 ], sizeof(tile->gossip.entrypoints[ 0 ]), tile->gossip.entrypoints_cnt, "gossip.entrypoints", ctx->entrypoints );

  if( FD_LIKELY( tile->gossip.gossip_host[ 0 ]!='\0' ) ) {
    if( FD_UNLIKELY( !fd_dns_resolve_address( tile->gossip.gossip_host, &ctx->gossip_ip_addr ) ) ) FD_LOG_ERR(( "failed to resolve gossip host `%s`", tile->gossip.gossip_host ));
  } else {
    ctx->gossip_ip_addr = tile->gossip.net_ip_addr;
  }
}

static inline fd_gossip_out_ctx_t
out1( fd_topo_t const *      topo,
      fd_topo_tile_t const * tile,
      char const *           name ) {
  ulong idx = ULONG_MAX;

  for( ulong i=0UL; i<tile->out_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->out_link_id[ i ] ];
    if( !strcmp( link->name, name ) ) {
      if( FD_UNLIKELY( idx!=ULONG_MAX ) ) FD_LOG_ERR(( "tile %s:%lu had multiple output links named %s but expected one", tile->name, tile->kind_id, name ));
      idx = i;
    }
  }

  if( FD_UNLIKELY( idx==ULONG_MAX ) ) FD_LOG_ERR(( "tile %s:%lu had no output link named %s", tile->name, tile->kind_id, name ));

  ulong mtu = topo->links[ tile->out_link_id[ idx ] ].mtu;
  if( FD_UNLIKELY( mtu==0UL ) ) return (fd_gossip_out_ctx_t){ .idx = idx, .mem = NULL, .chunk0 = ULONG_MAX, .wmark = ULONG_MAX, .chunk = ULONG_MAX };

  void * mem   = topo->workspaces[ topo->objs[ topo->links[ tile->out_link_id[ idx ] ].dcache_obj_id ].wksp_id ].wksp;
  ulong chunk0 = fd_dcache_compact_chunk0( mem, topo->links[ tile->out_link_id[ idx ] ].dcache );
  ulong wmark  = fd_dcache_compact_wmark ( mem, topo->links[ tile->out_link_id[ idx ] ].dcache, topo->links[ tile->out_link_id[ idx ] ].mtu );

  return (fd_gossip_out_ctx_t){ .idx = idx, .mem = mem, .chunk0 = chunk0, .wmark = wmark, .chunk = chunk0 };
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_gossip_tile_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_gossip_tile_ctx_t), sizeof(fd_gossip_tile_ctx_t) );
  void * _gossip             = FD_SCRATCH_ALLOC_APPEND( l, fd_gossip_align(),             fd_gossip_footprint( tile->gossip.max_entries, tile->gossip.entrypoints_cnt ) );
  void * _gui_bw             = FD_SCRATCH_ALLOC_APPEND( l, fd_gui_gossip_bw_align(),      fd_gui_gossip_bw_footprint()                                                  );

  FD_TEST( fd_rng_join( fd_rng_new( ctx->rng, ctx->rng_seed, ctx->rng_idx ) ) );

  /* If WFS is enabled (see fd_wfs.h), start in INIT and let the
     manifest slot resolve the mode; otherwise immediately DONE. */
  ctx->wfs_slot          = tile->gossip.wait_for_supermajority_at_slot;
  ctx->wfs_shred_version = tile->gossip.expected_shred_version;
  ctx->wfs_boot_slot     = ULONG_MAX;
  ctx->wfs_hash_is_zero  = tile->gossip.wait_for_supermajority_hash_is_zero;
  ctx->wfs_state = fd_int_if( fd_wfs_configured( ctx->wfs_slot, ctx->wfs_hash_is_zero, (ulong)ctx->wfs_shred_version ),
                              FD_GOSSIP_WFS_STATE_INIT, FD_GOSSIP_WFS_STATE_DONE );

  FD_TEST( tile->in_cnt<=sizeof(ctx->in)/sizeof(ctx->in[0]) );
  ulong sign_in_tile_idx = ULONG_MAX;
  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    fd_topo_wksp_t const * link_wksp = &topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ];

    ctx->in[ i ].mem = link_wksp->wksp;
    if( FD_LIKELY( link->mtu ) ) {
      ctx->in[ i ].chunk0 = fd_dcache_compact_chunk0( ctx->in[ i ].mem, link->dcache );
      ctx->in[ i ].wmark  = fd_dcache_compact_wmark ( ctx->in[ i ].mem, link->dcache, link->mtu );
    }
    ctx->in[ i ].mtu = link->mtu;

    if( FD_UNLIKELY( !strcmp( link->name, "ipecho_out" ) ) ) {
      ctx->in[ i ].kind = IN_KIND_SHRED_VERSION;
    } else if( FD_UNLIKELY( !strcmp( link->name, "gossvf_gossip" ) ) ) {
      ctx->in[ i ].kind = IN_KIND_GOSSVF;
      FD_TEST( link->mtu<=sizeof(ctx->gossvf_staged) );
    } else if( FD_UNLIKELY( !strcmp( link->name, "sign_gossip" ) ) ) {
      ctx->in[ i ].kind = IN_KIND_SIGN;
      sign_in_tile_idx = i;
    } else if( FD_UNLIKELY( !strcmp( link->name, "replay_epoch" ) ) ) {
      ctx->in[ i ].kind = IN_KIND_EPOCH;
    } else if( FD_UNLIKELY( !strcmp( link->name, "snapin_manif" ) ) ) {
      ctx->in[ i ].kind = IN_KIND_SNAPIN_MANIF;
    } else if( FD_UNLIKELY( !strcmp( link->name, "snapmk_out" ) ) ) {
      ctx->in[ i ].kind = IN_KIND_SNAPMK;
    } else if( FD_UNLIKELY( !strcmp( link->name, "bundle_gossip" ) ) ) {
      ctx->in[ i ].kind = IN_KIND_BUNDLE_GOSSIP;
    } else {
      FD_LOG_ERR(( "unexpected input link name %s", link->name ));
    }
  }

  if( FD_UNLIKELY( sign_in_tile_idx==ULONG_MAX ) )
    FD_LOG_ERR(( "tile %s:%lu had no input link named sign_gossip", tile->name, tile->kind_id ));

  *ctx->net_out    = out1( topo, tile, "gossip_net"    );
  *ctx->sign_out   = out1( topo, tile, "gossip_sign"   );
  ctx->update_out[ FD_GOSSIP_UPDATE_LINK_CI_ADDR ] = out1( topo, tile, "gossip_ciaddr" );
  ctx->update_out[ FD_GOSSIP_UPDATE_LINK_CI_SEEN ] = fd_topo_find_tile_out_link( topo, tile, "gossip_ciseen", 0UL )!=ULONG_MAX
                                                   ? out1( topo, tile, "gossip_ciseen" )
                                                   : (fd_gossip_out_ctx_t){ .idx = ULONG_MAX }; /* no gui */
  ctx->update_out[ FD_GOSSIP_UPDATE_LINK_MISC    ] = out1( topo, tile, "gossip_misc"   );
  *ctx->gossvf_out = out1( topo, tile, "gossip_gossvf" );

  ctx->has_gui = fd_topo_find_tile_out_link( topo, tile, "gossip_gui", 0UL )!=ULONG_MAX;
  if( FD_LIKELY( ctx->has_gui ) ) *ctx->gui_out = out1( topo, tile, "gossip_gui" );
  ctx->gui_bw = fd_gui_gossip_bw_join( fd_gui_gossip_bw_new( _gui_bw, ctx->gui_bw_seed ) );
  FD_TEST( ctx->gui_bw );

  fd_topo_link_t const * sign_in  = &topo->links[ tile->in_link_id [ sign_in_tile_idx  ] ];
  fd_topo_link_t const * sign_out = &topo->links[ tile->out_link_id[ ctx->sign_out->idx ] ];
  FD_TEST( sign_in->mtu==64UL );
  FD_TEST( sign_in->depth>=FD_GOSSIP_SIGN_PEND_MAX && sign_out->depth>=FD_GOSSIP_SIGN_PEND_MAX );
  ctx->sign_out_mtu = sign_out->mtu;

  ctx->keyswitch = fd_keyswitch_join( fd_topo_obj_laddr( topo, tile->id_keyswitch_obj_id ) );
  FD_TEST( ctx->keyswitch );

  fd_clock_tile_init( ctx->clock );

  ctx->my_contact_info->shred_version = tile->gossip.expected_shred_version;

  ctx->my_contact_info->outset = (ulong)FD_NANOSEC_TO_MICRO( tile->gossip.boot_timestamp_nanos );

  ctx->my_contact_info->version.client      = FD_GOSSIP_CONTACT_INFO_CLIENT_FIREDANCER;
  ctx->my_contact_info->version.major       = (ushort)fd_major_version;
  ctx->my_contact_info->version.minor       = (ushort)fd_minor_version;
  ctx->my_contact_info->version.patch       = (ushort)fd_patch_version;
  ctx->my_contact_info->version.commit      = fd_commit_ref_u32;
  ctx->my_contact_info->version.feature_set = FD_FEATURE_SET_ID;

  ctx->my_contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_GOSSIP ]            = (fd_gossip_socket_t){ .is_ipv6 = 0, .ip4 = tile->gossip.ports.gossip   ? ctx->gossip_ip_addr : 0, .port = fd_ushort_bswap( tile->gossip.ports.gossip )   };
  ctx->my_contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TVU ]               = (fd_gossip_socket_t){ .is_ipv6 = 0, .ip4 = tile->gossip.ports.tvu      ? ctx->gossip_ip_addr : 0, .port = fd_ushort_bswap( tile->gossip.ports.tvu )      };
  ctx->my_contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TPU ]               = (fd_gossip_socket_t){ .is_ipv6 = 0, .ip4 = tile->gossip.ports.tpu      ? ctx->gossip_ip_addr : 0, .port = fd_ushort_bswap( tile->gossip.ports.tpu )      };
  ctx->my_contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TPU_FORWARDS ]      = (fd_gossip_socket_t){ .is_ipv6 = 0, .ip4 = tile->gossip.ports.tpu      ? ctx->gossip_ip_addr : 0, .port = fd_ushort_bswap( tile->gossip.ports.tpu )      };
  ctx->my_contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TPU_QUIC ]          = (fd_gossip_socket_t){ .is_ipv6 = 0, .ip4 = tile->gossip.ports.tpu_quic ? ctx->gossip_ip_addr : 0, .port = fd_ushort_bswap( tile->gossip.ports.tpu_quic ) };
  ctx->my_contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TPU_VOTE_QUIC ]     = (fd_gossip_socket_t){ .is_ipv6 = 0, .ip4 = tile->gossip.ports.tpu_quic ? ctx->gossip_ip_addr : 0, .port = fd_ushort_bswap( tile->gossip.ports.tpu_quic ) };
  ctx->my_contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TPU_FORWARDS_QUIC ] = (fd_gossip_socket_t){ .is_ipv6 = 0, .ip4 = tile->gossip.ports.tpu_quic ? ctx->gossip_ip_addr : 0, .port = fd_ushort_bswap( tile->gossip.ports.tpu_quic ) };
  ctx->my_contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TPU_VOTE ]          = (fd_gossip_socket_t){ .is_ipv6 = 0, .ip4 = tile->gossip.ports.tpu      ? ctx->gossip_ip_addr : 0, .port = fd_ushort_bswap( tile->gossip.ports.tpu )      };
  ctx->my_contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_SERVE_REPAIR ]      = (fd_gossip_socket_t){ .is_ipv6 = 0, .ip4 = tile->gossip.ports.rserve   ? ctx->gossip_ip_addr : 0, .port = fd_ushort_bswap( tile->gossip.ports.rserve )   };
  ctx->my_contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_SERVE_REPAIR_QUIC ] = (fd_gossip_socket_t){ .is_ipv6 = 0, .ip4 = tile->gossip.ports.rserve   ? ctx->gossip_ip_addr : 0, .port = fd_ushort_bswap( tile->gossip.ports.rserve )   };
  ctx->my_contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_ALPENGLOW ]         = (fd_gossip_socket_t){ .is_ipv6 = 0, .ip4 = tile->gossip.ports.votor    ? ctx->gossip_ip_addr : 0, .port = fd_ushort_bswap( tile->gossip.ports.votor )    };
  ctx->my_contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_RPC ]               = (fd_gossip_socket_t){ .is_ipv6 = 0, .ip4 = tile->gossip.ports.rpc      ? ctx->gossip_ip_addr : 0, .port = fd_ushort_bswap( tile->gossip.ports.rpc )      };

  ctx->my_contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_TVU_QUIC ]          = (fd_gossip_socket_t){ .is_ipv6 = 0, .ip4 = 0, .port = 0 };
  ctx->my_contact_info->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_RPC_PUBSUB ]        = (fd_gossip_socket_t){ .is_ipv6 = 0, .ip4 = 0, .port = 0 };

  ctx->gossip = fd_gossip_join( fd_gossip_new( _gossip,
                                               ctx->rng,
                                               ctx->ping_seed,
                                               tile->gossip.max_entries,
                                               ctx->entrypoints_cnt,
                                               ctx->entrypoints,
                                               ctx->identity_key->uc,
                                               ctx->my_contact_info,
                                               fd_clock_tile_now( ctx->clock ),
                                               gossip_send_fn,
                                               ctx,
                                               gossip_sign_fn,
                                               ctx,
                                               gossip_ping_tracker_change_fn,
                                               ctx,
                                               gossip_activity_update_fn,
                                               ctx,
                                               ctx->update_out,
                                               ctx->net_out ) );
  FD_TEST( ctx->gossip );

  FD_MGAUGE_SET( GOSSIP, CRDS_CAPACITY,        tile->gossip.max_entries     );
  FD_MGAUGE_SET( GOSSIP, CRDS_PEER_CAPACITY,   FD_CONTACT_INFO_TABLE_SIZE   );
  FD_MGAUGE_SET( GOSSIP, CRDS_PURGED_CAPACITY, tile->gossip.max_entries     );

  fd_ip4_udp_hdr_init( ctx->net_out_hdr, FD_GOSSIP_MTU, tile->gossip.bind_ip_addr, tile->gossip.ports.gossip );

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  (void)topo;
  (void)tile;

  populate_sock_filter_policy_fd_gossip_tile( out_cnt, out, (uint)fd_log_private_logfile_fd() );
  return sock_filter_policy_fd_gossip_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  (void)topo;
  (void)tile;

  if( FD_UNLIKELY( out_fds_cnt<2UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  return out_cnt;
}

/* STEM_BURST must bound the maximum number of fd_stem_publish
   calls on any single output link between two consecutive
   credit checks in the stem run loop.  One iteration consists
   of after_credit (which calls fd_gossip_advance) followed by
   processing one input fragment (returnable_frag).  A gossip packet
   handler calls fd_gossip_advance again after fd_gossip_rx.

   The reliable output links and their per-iteration worst cases:

   gossvf_out (via gossip_ping_tracker_change_fn):
     tx_ping evictions + expiries            FD_PING_TRACKER_MAX
     fd_ping_tracker_track from rx_values    2*FD_GOSSIP_MESSAGE_MAX_CRDS
     Total: FD_PING_TRACKER_MAX + 2*FD_GOSSIP_MESSAGE_MAX_CRDS

   gossip_ciaddr and gossip_ciseen (via fd_gossip_tx_publish_chunk),
   each at most one frag per contact info event:
     fd_crds_advance expire (ContactInfos)   FD_CONTACT_INFO_TABLE_SIZE
     fd_crds_insert publish + evictions      2*FD_GOSSIP_MESSAGE_MAX_CRDS
     Total: FD_CONTACT_INFO_TABLE_SIZE + 2*FD_GOSSIP_MESSAGE_MAX_CRDS

   gossip_misc carries a subset of the fd_crds_insert publishes
   (at most FD_GOSSIP_MESSAGE_MAX_CRDS, plus local pushes), so the
   contact info links bound it.

   Among the reliable output links, gossvf_out dominates.  Every
   reliable out link must be at least STEM_BURST deep. */
FD_STATIC_ASSERT( FD_PING_TRACKER_MAX+2UL*FD_GOSSIP_MESSAGE_MAX_CRDS>=FD_CONTACT_INFO_TABLE_SIZE+2UL*FD_GOSSIP_MESSAGE_MAX_CRDS, "STEM_BURST does not account for worst case output link" );

/* Raw state values exported by the metrics (states= enums) */
FD_STATIC_ASSERT( FD_GOSSIP_WFS_STATE_INIT==FD_METRICS_ENUM_WAIT_FOR_SUPERMAJORITY_STATE_V_LOADING_STAKES_IDX, metrics_state );
FD_STATIC_ASSERT( FD_GOSSIP_WFS_STATE_WAIT==FD_METRICS_ENUM_WAIT_FOR_SUPERMAJORITY_STATE_V_WAITING_FOR_STAKE_IDX, metrics_state );
FD_STATIC_ASSERT( FD_GOSSIP_WFS_STATE_PUBLISH==FD_METRICS_ENUM_WAIT_FOR_SUPERMAJORITY_STATE_V_PUBLISHING_IDX, metrics_state );
FD_STATIC_ASSERT( FD_GOSSIP_WFS_STATE_DONE==FD_METRICS_ENUM_WAIT_FOR_SUPERMAJORITY_STATE_V_DONE_OR_DISABLED_IDX, metrics_state );
#define STEM_BURST (FD_PING_TRACKER_MAX+2UL*FD_GOSSIP_MESSAGE_MAX_CRDS)

#define STEM_LAZY  (128L*3000L)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_gossip_tile_ctx_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_gossip_tile_ctx_t)

#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping
#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_NEXT_DEADLINE       next_deadline
#define STEM_CALLBACK_BEFORE_CREDIT       before_credit
#define STEM_CALLBACK_AFTER_CREDIT        after_credit
#define STEM_CALLBACK_BEFORE_FRAG         before_frag
#define STEM_CALLBACK_DURING_FRAG         during_frag
#define STEM_CALLBACK_AFTER_FRAG          after_frag
#define STEM_CALLBACK_RETURNABLE_FRAG     returnable_frag

#include "../../disco/stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_gossip = {
  .name                     = "gossip",
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
