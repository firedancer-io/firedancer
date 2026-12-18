/* fd_repair_tile.c -- repair tile wiring and main stem loop.

   The repair tile sits between the network and consensus pipelines,
   taking shreds and repair replies from Shred, certificates from Votor,
   peer updates from Gossip, and root and epoch updates from Replay, and
   publishing signed repair requests through Sign to Net while emitting
   parent-ordered completed FEC sets to Replay and Rserve.

   State is split across three support modules: fd_repair maintains the
   fork graph, block verification, and delivery queue; fd_repair_strat
   manages the peer table, latency-bucketed selection, bans, and ping
   rate limiting; and fd_repair_sched drives prioritized discovery,
   request retries, in-flight settlement, signing credits, and packet
   framing.  This file wires those modules into the tile stem loop,
   clocking, boot-root setup, metrics, and telemetry events.

   Repaired blocks follow one of two paths.  Positional blocks arrive
   from Turbine via Shred, request missing shreds or ancestors by slot
   and index, and deliver to Replay and Rserve once their parent chain
   is complete.  Certified blocks enter from Votor (or verified parent
   links), fetch block metadata and FEC roots over the repair metadata
   link before requesting shreds by block ID, and deliver through the
   same parent-ordered queue. */

#define _GNU_SOURCE
#include <limits.h>
#include <string.h>

#include "fd_repair_tile.h"
#include "fd_repair.h"
#include "fd_repair_strat.h"
#include "fd_repair_sched.h"
#include "fd_repair_serde.h"

#include "../fd_clock_tile.h"
#include "../fd_disco_base.h"
#include "../events/generated/fd_event_gen.h"
#include "../keyguard/fd_keyguard.h"
#include "../keyguard/fd_keyload.h"
#include "../keyguard/fd_keyswitch.h"
#include "../metrics/fd_metrics.h"
#include "../shred/fd_rnonce_ss.h"
#include "../shred/fd_shred_tile.h"
#include "../topo/fd_topo.h"

#include "../../choreo/votor/fd_cert.h"
#include "../../discof/genesis/fd_genesi_tile.h"
#include "../../discof/genesis/genesis_hash.h"
#include "../../discof/replay/fd_replay_tile.h"
#include "../../discof/restore/utils/fd_ssmsg.h"
#include "../../discof/votor/fd_votor_tile.h"
#include "../../flamenco/gossip/fd_gossip_message.h"
#include "../../flamenco/leaders/fd_multi_epoch_leaders.h"
#include "../../flamenco/stakes/fd_vote_stakes.h"
#include "../../util/pod/fd_pod_format.h"
#include "../../util/rng/fd_rng.h"

#include <linux/futex.h>
#include "generated/fd_repair_tile_seccomp.h"

#define IN_KIND_SHRED_OUT     (0U)
#define IN_KIND_SHRED_REPAIR  (1U)
#define IN_KIND_VOTOR         (2U)
#define IN_KIND_REPLAY_SLOT   (3U)
#define IN_KIND_REPLAY_REPAIR (4U)
#define IN_KIND_REPLAY_EPOCH  (5U)
#define IN_KIND_GOSSIP        (6U)
#define IN_KIND_GENESI        (7U)
#define IN_KIND_SNAPIN        (8U)
#define IN_KIND_SIGN          (9U)

#define MAX_IN_LINKS                  FD_TOPO_MAX_TILE_IN_LINKS
#define FD_REPAIR_FEC_SET_P90         (38UL)
#define FD_REPAIR_EXPIRE_PER_TICK     (64UL)
#define FD_REPAIR_DISCOVER_PER_TICK   (16UL)
#define FD_REPAIR_FIRE_PER_TICK       ( 8UL)
#define FD_REPAIR_DELIVER_STREAK_MAX  (16UL)
#define FD_REPAIR_DEADLINE_CLAMP_NS      (10000000000L) /* 10s safe bound for tick conversion */
#define FD_REPAIR_PARK_BACKOFF_NS        (    1000000L) /* 1ms sleep cap when sign-saturated */
#define REPAIR_VOTOR_EPOCH_CNT           (3UL)          /* prev / curr / next epochs, matching Votor */

/* Silent-window rotation probing: when Votor announces ParentReady(W),
   slot W+k completes near T0 + (k+1)*ns_per_slot and Votor's skip timer
   fires at T0 + (k+1)*ns_per_slot + FD_VOTOR_DELTA_TIMEOUT_NS (400ms).
   Probing at +160ms and retrying once at +280ms sends 0 packets under
   healthy Turbine while leaving >=240ms (120ms on retry) for repair,
   replay, and NotarVote under 100% Turbine blackout. */
#define FD_REPAIR_SILENT_PROBE_MAX_SLOTS (32UL)
#define FD_REPAIR_SILENT_PROBE_MAX_TRIES ( 2U)
#define FD_REPAIR_SILENT_PROBE_DELAY_NS  ((FD_VOTOR_DELTA_TIMEOUT_NS * 2L) / 5L)  /* 160ms after slot end */
#define FD_REPAIR_SILENT_PROBE_RETRY_NS  ((FD_VOTOR_DELTA_TIMEOUT_NS * 3L) / 10L) /* +120ms retry spacing */
#define FD_REPAIR_NS_PER_SLOT_DEFAULT    ( 400000000L)
#define FD_REPAIR_NS_PER_SLOT_MIN        (  50000000L)
#define FD_REPAIR_NS_PER_SLOT_MAX        (2000000000L)

FD_STATIC_ASSERT( FD_VOTOR_VAT_MAX <= FD_BLS_SET_MAX, repair_votor_vat_max );

typedef struct {
  ulong       epoch;
  ulong       start_slot;
  ulong       end_slot; /* exclusive: [start_slot, end_slot) */
  long        ns_per_slot;
  uint        cnt;      /* ranked validators in [0, FD_VOTOR_VAT_MAX] */
  uchar       valid;
  fd_pubkey_t id_keys[ FD_VOTOR_VAT_MAX ];
} repair_votor_epoch_t;

typedef struct {
  ulong slot;
  long  due_ns;
  long  expire_ns;
  uchar tries;
  uchar active;
} repair_silent_probe_t;

typedef struct {
  fd_wksp_t * mem;
  ulong       chunk0;
  ulong       wmark;
  ulong       mtu;
  ulong       sign_idx;
} repair_in_ctx_t;

typedef struct {
  ulong       idx;
  fd_wksp_t * mem;
  ulong       chunk0;
  ulong       wmark;
  ulong       chunk;
  ulong       mtu;
} repair_out_ctx_t;

struct fd_repair_tile {
  uint             in_kind [ MAX_IN_LINKS ];
  repair_in_ctx_t  in_links[ MAX_IN_LINKS ];
  ulong            chunk;
  int              frag_invalid;

  repair_out_ctx_t repair_out;
  repair_out_ctx_t repair_rserve; /* idx == ULONG_MAX when rserve disabled */
  repair_out_ctx_t repair_net;
  repair_out_ctx_t sign_out[ FD_REPAIR_SIGN_TILE_MAX ];
  ulong            sign_out_cnt;

  ulong            timer_per_role;

  fd_repair_t *               repair;
  fd_repair_strat_t *         strat;
  fd_repair_sched_t *         sched;
  fd_multi_epoch_leaders_t *  mleaders;
  fd_event_block_received_t * event_blk_buf;
  fd_repair_report_t *        report_buf;

  repair_votor_epoch_t        votor_epochs[ REPAIR_VOTOR_EPOCH_CNT ];

  fd_clock_tile_t  clock[ 1 ];
  fd_rng_t         rng  [ 1 ];
  fd_sha512_t      sha512[ 1 ];
  fd_rnonce_ss_t   rnonce_ss[ 1 ];
  fd_keyswitch_t * keyswitch;

  ulong            seed;
  uint             rng_seq;
  ulong            rng_idx;

  fd_pubkey_t      identity_pubkey;
  int              allow_private_address;
  int              report_repair_requests;

  /* Boot & snapshot tracking */
  int              has_snapin_link;
  int              has_snapin_done;
  int              has_genesis;
  int              has_manifest;
  int              is_bootstrap;
  int              caught_up;
  int              snapshot_has_block_id;
  ulong            snapshot_slot;
  fd_mr32_t        snapshot_blk_mr;
  fd_hash_t        genesis_hash;
  ulong            hard_fork_cnt;
  fd_hard_fork_t   hard_forks[ FD_HARD_FORKS_MAX ];

  /* Slot progress gauges */
  ulong            highest_delivered_slot;
  ulong            highest_received_slot;
  ulong            first_turbine_slot;
  ulong            first_cert_slot;
  ulong            catchup_slot;
  ulong            deliver_streak;
  int              more_pings_pending;
  long             ns_per_slot;
  ulong            silent_probe_cnt;
  repair_silent_probe_t silent_probes[ FD_REPAIR_SILENT_PROBE_MAX_SLOTS ];

  /* Unreliable input staging buffers (copied in during_frag) */
  uchar               net_rx_buf[ FD_REPAIR_NET_FRAME_MAX ] __attribute__((aligned(8)));
  fd_replay_message_t replay_buf;
  uchar               sign_rx_buf[ FD_ED25519_SIG_SZ ]      __attribute__((aligned(8)));

  struct {
    ulong fec_delivered;
    ulong shred_old_ignored;
    ulong replay_root_advanced_rx;
    ulong replay_missing_fec_rx;
    ulong ping_rejected[ FD_METRICS_ENUM_PING_REJECT_REASON_CNT ];
  } metrics;
};
typedef struct fd_repair_tile fd_repair_tile_t;

static inline ulong
repair_slot_max( fd_topo_tile_t const * tile ) {
  return fd_ulong_max( tile->repair.slot_max, 32UL );
}

static inline ulong
repair_fec_max( fd_topo_tile_t const * tile ) {
  return fd_ulong_max( tile->repair.fec_max, 1024UL );
}

static inline ulong
repair_fec_blk_max( fd_topo_tile_t const * tile ) {
  ulong n = tile->repair.max_shreds_per_block / FD_FEC_SHRED_CNT;
  return n ? n : FD_FEC_BLK_MAX;
}

static inline ulong
repair_sign_cnt( fd_topo_tile_t const * tile ) {
  ulong cnt = fd_ulong_max( tile->repair.repair_sign_cnt, 1UL );
  return fd_ulong_min( cnt, FD_REPAIR_SIGN_TILE_MAX );
}

static inline ulong
repair_sign_depth( fd_topo_tile_t const * tile ) {
  ulong cnt   = repair_sign_cnt( tile );
  ulong depth = tile->repair.repair_sign_depth ? tile->repair.repair_sign_depth : 256UL;
  return fd_ulong_min( depth, FD_REPAIR_SIGN_MAX_CAP / cnt );
}

static inline ulong
repair_timer_per_role( fd_topo_tile_t const * tile ) {
  ulong slot_max = repair_slot_max( tile );
  return fd_ulong_max( slot_max * (FD_REPAIR_FEC_SET_P90 + 1UL), FD_REPAIR_SCHED_TIMER_PER_ROLE_DEFAULT );
}

static inline ulong
repair_pend_max( fd_topo_tile_t const * tile ) {
  ulong cnt = repair_sign_cnt( tile );
  return fd_ulong_max( cnt * FD_REPAIR_SCHED_PEND_MAX_DEFAULT, FD_REPAIR_SCHED_PEND_MAX_DEFAULT );
}

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return 128UL;
}

typedef struct {
  ulong slot_max;
  ulong fec_max;
  ulong fec_blk_max;
  ulong peer_max;
  ulong sign_cnt;
  ulong sign_depth;
  ulong timer_per_role;
  ulong pend_max;
} repair_tile_cfg_t;

typedef struct {
  fd_repair_tile_t *          ctx;
  void *                      repair_mem;
  void *                      strat_mem;
  void *                      sched_mem;
  void *                      mleaders_mem;
  fd_event_block_received_t * event_blk_buf;
  fd_repair_report_t *        report_buf;
} repair_tile_ptrs_t;

FD_FN_PURE static inline repair_tile_cfg_t
repair_tile_cfg( fd_topo_tile_t const * tile ) {
  return (repair_tile_cfg_t){
    .slot_max       = repair_slot_max      ( tile ),
    .fec_max        = repair_fec_max       ( tile ),
    .fec_blk_max    = repair_fec_blk_max   ( tile ),
    .peer_max       = FD_REPAIR_STRAT_PEER_MAX,
    .sign_cnt       = repair_sign_cnt      ( tile ),
    .sign_depth     = repair_sign_depth    ( tile ),
    .timer_per_role = repair_timer_per_role( tile ),
    .pend_max       = repair_pend_max      ( tile ),
  };
}

static inline ulong
repair_tile_layout( void *                    base,
                    repair_tile_cfg_t const * cfg,
                    repair_tile_ptrs_t *      opt_ptrs ) {
  FD_SCRATCH_ALLOC_INIT( l, base );
  fd_repair_tile_t *          ctx           = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_repair_tile_t),          sizeof(fd_repair_tile_t) );
  void *                      repair_mem    = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_align(),                  fd_repair_footprint( cfg->slot_max, cfg->fec_max, cfg->fec_blk_max ) );
  void *                      strat_mem     = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_strat_align(),            fd_repair_strat_footprint( cfg->peer_max ) );
  void *                      sched_mem     = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_sched_align(),            fd_repair_sched_footprint( cfg->timer_per_role, cfg->pend_max, cfg->sign_cnt, cfg->sign_depth ) );
  void *                      mleaders_mem  = FD_SCRATCH_ALLOC_APPEND( l, fd_multi_epoch_leaders_align(),     fd_multi_epoch_leaders_footprint() );
  fd_event_block_received_t * event_blk_buf = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_event_block_received_t), sizeof(fd_event_block_received_t) );
  fd_repair_report_t *        report_buf    = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_repair_report_t),        sizeof(fd_repair_report_t) );
  ulong                       end           = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( opt_ptrs ) {
    *opt_ptrs = (repair_tile_ptrs_t){
      .ctx           = ctx,
      .repair_mem    = repair_mem,
      .strat_mem     = strat_mem,
      .sched_mem     = sched_mem,
      .mleaders_mem  = mleaders_mem,
      .event_blk_buf = event_blk_buf,
      .report_buf    = report_buf,
    };
  }
  return end - (ulong)base;
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  repair_tile_cfg_t cfg = repair_tile_cfg( tile );
  return repair_tile_layout( NULL, &cfg, NULL );
}

FD_FN_CONST static inline ulong
max_event_sz( fd_topo_tile_t const * tile FD_PARAM_UNUSED ) {
  return fd_ulong_max( sizeof(fd_event_block_received_t), sizeof(fd_event_repair_request_t) );
}

static inline long
decomp_rx_ts( fd_clock_tile_t const * clock,
              ulong                   tscomp ) {
  long rx_tick = fd_frag_meta_ts_decomp( tscomp, fd_tickcount() );
  return fd_clock_tile_tickcount_to_wallclock( clock, rx_tick );
}

static inline int
compute_caught_up( fd_repair_tile_t * ctx ) {
  if( ctx->is_bootstrap ) return 1;
  if( FD_UNLIKELY( ctx->repair->root == ULONG_MAX ) ) return 0;

  ulong tip = fd_ulong_max( ctx->highest_received_slot, ctx->catchup_slot );
  tip       = fd_ulong_max( tip, ctx->repair->highest_fec_complete_slot );

  if( !ctx->caught_up ) {
    if( tip > ctx->repair->root &&
        (ctx->highest_delivered_slot >= tip ||
         (tip - ctx->highest_delivered_slot) <= FD_VOTOR_SLOTS_PER_WINDOW) ) {
      ctx->caught_up = 1;
    }
    return ctx->caught_up;
  }

  if( !tip ) return 1;
  return (ctx->highest_delivered_slot >= tip) ||
         ((tip - ctx->highest_delivered_slot) <= FD_VOTOR_SLOTS_PER_WINDOW);
}

static inline int
is_own_leader_slot( fd_repair_tile_t const * ctx,
                    ulong                    slot ) {
  fd_pubkey_t const * leader = fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, slot );
  return leader != NULL && fd_pubkey_eq( leader, &ctx->identity_pubkey );
}

FD_FN_PURE static inline ulong
repair_win_end( fd_repair_t const * r ) {
  return (r->root <= ULONG_MAX - r->slot_max) ? (r->root + r->slot_max) : ULONG_MAX;
}

static inline void
note_first_cert_slot( fd_repair_tile_t * ctx,
                      ulong              slot ) {
  if( FD_UNLIKELY( !ctx->first_cert_slot ) ) {
    ctx->first_cert_slot = slot;
    fd_repair_slot_catchup( ctx->repair, slot );
  }
}

static inline void
maybe_update_shred_version( fd_repair_tile_t * ctx ) {
  if( FD_UNLIKELY( !ctx->has_genesis ) ) return;
  if( ctx->has_snapin_link && !ctx->has_manifest && !ctx->has_snapin_done && !ctx->is_bootstrap ) return;

  ushort sv = compute_shred_version( ctx->genesis_hash.uc,
                                     ctx->hard_fork_cnt ? ctx->hard_forks : NULL,
                                     ctx->hard_fork_cnt );
  fd_repair_strat_set_shred_version( ctx->strat, sv );
}

/* Telemetry Event Reporting ******************************************/

static void
emit_block_received( fd_repair_tile_t *         ctx,
                     fd_repair_report_t const * rep ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;

  fd_event_block_received_t * ev = ctx->event_blk_buf;
  fd_memset( ev, 0, FD_EVENT_BLOCK_RECEIVED_PREFIX_SZ );

  ev->slot = rep->slot;
  if( rep->has_dmr ) fd_memcpy( ev->block_id, rep->dmr.uc, sizeof(fd_mr32_t) );

  ev->parent_slot = rep->parent_slot;
  if( rep->parent_slot != ULONG_MAX ) {
    fd_memcpy( ev->parent_block_id, rep->parent_dmr.uc, sizeof(fd_mr32_t) );
  }

  int is_cancelled     = (rep->telemetry.cancelled_reason != 0U);
  int is_leader        = (int)rep->is_leader;
  ev->cancelled        = is_cancelled;
  ev->cancelled_reason = is_cancelled ? (int)rep->telemetry.cancelled_reason
                                      : FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_NOT_CANCELLED;
  ev->cancelled_time   = is_cancelled ? (ulong)fd_long_max( rep->telemetry.cancelled_ts, 0L ) : 0UL;
  ev->is_leader        = is_leader;
  ev->notarized        = is_leader ? 0 : (int)rep->is_notarized;
  ev->caught_up        = compute_caught_up( ctx );
  ev->fec_set_count    = (ulong)rep->cmpl_fec_cnt;
  ev->slot_complete    = (rep->cmpl_fec_cnt != 0U) ? 1 : 0;

  ev->equivocation_detected_shred  = (int)rep->telemetry.eqvoc_shred;
  ev->last_completed_fec_set_index = rep->telemetry.last_cmpl_fec_idx;
  ev->first_shred_received_time    = (ulong)fd_long_max( rep->telemetry.first_shred_ts, 0L );
  ev->last_shred_received_time     = (ulong)fd_long_max( rep->telemetry.last_shred_ts, 0L );
  ev->first_meta_received_time     = (ulong)fd_long_max( rep->telemetry.first_meta_res_ts, 0L );

  ev->turbine_shred_received              = rep->telemetry.turbine_shred_cnt;
  ev->parity_shred_received               = rep->telemetry.parity_shred_cnt;
  ev->repair_shred_received               = is_leader ? 0U : rep->telemetry.repair_shred_cnt;
  ev->recovered_shred_count               = is_leader ? 0U : rep->telemetry.recovered_shred_cnt;
  ev->parent_fec_count_responses_received = rep->telemetry.parent_res_cnt;
  ev->fec_root_responses_received         = rep->telemetry.fec_root_res_cnt;

  if( FD_LIKELY( !is_leader ) ) {
    ev->repair_request_window_count             = rep->telemetry.req_window_cnt;
    ev->repair_request_highest_window_count     = rep->telemetry.req_highest_cnt;
    ev->repair_request_orphan_count             = rep->telemetry.req_orphan_cnt;
    ev->repair_request_shred_for_block_id_count = rep->telemetry.req_shred_bid_cnt;
    ev->repair_request_parent_fec_count         = rep->telemetry.req_parent_cnt;
    ev->repair_request_fec_root_count           = rep->telemetry.req_fec_root_cnt;
    ev->first_repair_request_time               = (ulong)fd_long_max( rep->telemetry.first_req_ts, 0L );
    ev->repair_shred_responses_received         = rep->telemetry.shred_res_cnt;
    ev->last_repair_received_time               = (ulong)fd_long_max( rep->telemetry.last_shred_res_ts, 0L );
  }

  ulong out_cnt = fd_ulong_min( rep->fec_cnt, FD_EVENT_BLOCK_RECEIVED_FEC_SETS_MAX );
  for( ulong k=0UL; k<out_cnt; k++ ) {
    fd_repair_report_fec_t const *       src_f = &rep->fecs[ k ];
    fd_event_block_received_fec_sets_t * out_f = &ev->fec_sets[ k ];
    fd_memset( out_f, 0, sizeof(*out_f) );
    if( src_f->fec_complete ) {
      fd_memcpy( out_f->merkle_root, src_f->mr.uc, sizeof(fd_mr32_t) );
    }
    out_f->index                       = src_f->fec_set_idx;
    out_f->data_shreds_received_mask   = src_f->fec_complete ? src_f->data_rcvd : 0U;
    out_f->parity_shreds_received_mask = src_f->parity_rcvd;
    out_f->repair_shreds_received_mask = src_f->repair_rcvd;
    out_f->duplicate_shred_count       = (uint)src_f->dup_shred_cnt;
    out_f->first_shred_received_time   = (ulong)fd_long_max( src_f->first_ts, 0L );
    out_f->completed_time              = (ulong)fd_long_max( src_f->cmpl_ts, 0L );
    out_f->final_shred_source          = (int)src_f->final_shred_src;
  }
  ev->fec_sets_cnt = out_cnt;
  fd_event_report_block_received( ev );
}

static inline void
drain_repair_reports( fd_repair_tile_t * ctx ) {
  while( fd_repair_report_pop( ctx->repair, ctx->report_buf ) ) {
    emit_block_received( ctx, ctx->report_buf );
  }
}

/* Votor Cert-Epoch Rank Table & Hint Extraction **********************/

static void
votor_epoch_update( fd_repair_tile_t *          ctx,
                    fd_epoch_info_msg_t const * msg ) {
  ulong target = ULONG_MAX;
  for( ulong i=0UL; i<REPAIR_VOTOR_EPOCH_CNT; i++ ) {
    if( ctx->votor_epochs[ i ].valid && ctx->votor_epochs[ i ].epoch == msg->epoch ) {
      target = i;
      break;
    }
  }
  if( target == ULONG_MAX ) {
    for( ulong i=0UL; i<REPAIR_VOTOR_EPOCH_CNT; i++ ) {
      if( !ctx->votor_epochs[ i ].valid ) {
        target = i;
        break;
      }
    }
  }
  if( target == ULONG_MAX ) {
    target = 0UL;
    for( ulong i=1UL; i<REPAIR_VOTOR_EPOCH_CNT; i++ ) {
      if( ctx->votor_epochs[ i ].start_slot < ctx->votor_epochs[ target ].start_slot ) {
        target = i;
      }
    }
  }

  repair_votor_epoch_t * ep = &ctx->votor_epochs[ target ];
  ep->epoch       = msg->epoch;
  ep->start_slot  = msg->start_slot;
  ep->end_slot    = fd_ulong_sat_add( msg->start_slot, msg->slot_cnt );
  ep->ns_per_slot = (msg->ns_per_slot > 0UL && msg->ns_per_slot <= (ulong)LONG_MAX) ? (long)msg->ns_per_slot : 0L;
  ep->cnt         = 0U;
  ep->valid       = 1U;
  if( ep->ns_per_slot > 0L ) ctx->ns_per_slot = ep->ns_per_slot;

  fd_vote_stake_weight_t const * vw       = fd_epoch_info_msg_stake_weights( msg );
  ulong                          vote_cnt = msg->staked_vote_cnt;

  fd_bls_set_t seen[ fd_bls_set_word_cnt ];
  fd_bls_set_null( seen );

  ulong seen_cnt  = 0UL;
  ulong max_rank  = 0UL;
  int   malformed = 0;

  for( ulong i=0UL; i<vote_cnt; i++ ) {
    ushort rank = vw[ i ].rank;
    if( rank == FD_VOTE_STAKES_ALPENGLOW_RANK_NULL ) continue;
    if( FD_UNLIKELY( !vw[ i ].stake ||
                     (ulong)rank >= FD_VOTOR_VAT_MAX ||
                     fd_bls_set_test( seen, (ulong)rank ) ) ) {
      malformed = 1;
      break;
    }
    fd_bls_set_insert( seen, (ulong)rank );
    ep->id_keys[ rank ] = vw[ i ].id_key;
    if( (ulong)rank > max_rank ) max_rank = (ulong)rank;
    seen_cnt++;
  }

  if( FD_LIKELY( !malformed && seen_cnt > 0UL && seen_cnt == max_rank + 1UL ) ) {
    ep->cnt = (uint)seen_cnt;
  }
}

static repair_votor_epoch_t const *
votor_epoch_find( fd_repair_tile_t const * ctx,
                  ulong                    slot ) {
  for( ulong i=0UL; i<REPAIR_VOTOR_EPOCH_CNT; i++ ) {
    repair_votor_epoch_t const * ep = &ctx->votor_epochs[ i ];
    if( ep->valid && ep->cnt > 0U && slot >= ep->start_slot && slot < ep->end_slot ) {
      return ep;
    }
  }
  return NULL;
}

static inline long
tile_add_ns( long a,
             long b ) {
  if( b > 0L && a > LONG_MAX - b ) return LONG_MAX;
  if( b < 0L && a < LONG_MIN - b ) return LONG_MIN;
  return a + b;
}

static inline long
slot_duration_ns( fd_repair_tile_t const * ctx,
                  ulong                    slot ) {
  long ns = 0L;
  for( ulong i=0UL; i<REPAIR_VOTOR_EPOCH_CNT; i++ ) {
    repair_votor_epoch_t const * ep = &ctx->votor_epochs[ i ];
    if( ep->valid && ep->ns_per_slot > 0L && slot >= ep->start_slot && slot < ep->end_slot ) {
      ns = ep->ns_per_slot;
      break;
    }
  }
  if( ns <= 0L ) ns = (ctx->ns_per_slot > 0L) ? ctx->ns_per_slot : FD_REPAIR_NS_PER_SLOT_DEFAULT;
  return fd_long_min( fd_long_max( ns, FD_REPAIR_NS_PER_SLOT_MIN ), FD_REPAIR_NS_PER_SLOT_MAX );
}

static inline int
slot_needs_silent_probe( fd_repair_tile_t const * ctx,
                         ulong                    slot ) {
  fd_repair_t const * r = ctx->repair;
  if( FD_UNLIKELY( r->root == ULONG_MAX ) ) return 0;
  if( slot <= r->root || slot >= repair_win_end( r ) ) return 0;
  if( is_own_leader_slot( ctx, slot ) ) return 0;

  uint                          null_blk = (uint)fd_repair_blk_pool_idx_null( r->blk_pool );
  fd_repair_slot_meta_t const * meta     = fd_repair_slot_meta_query( r, slot );
  if( meta ) {
    if( meta->skipped || meta->invalidated || meta->leader || meta->final_blk_idx != null_blk ) {
      return 0;
    }
    if( meta->eager_blk_idx != null_blk ) {
      fd_repair_blk_t const * eager = fd_repair_blk_pool_ele_const( r->blk_pool, meta->eager_blk_idx );
      if( eager->rcvd_fec_cnt > 0U || eager->cmpl_fec_cnt > 0U ||
          eager->is_catchup || eager->is_leader || eager->has_dmr ) {
        return 0;
      }
    }
  }

  for( fd_repair_blk_t const * b = fd_repair_blk_map_ele_query_const( r->blk_map, &slot, NULL, r->blk_pool );
       b;
       b = fd_repair_blk_map_ele_next_const( b, NULL, r->blk_pool ) ) {
    if( b->is_by_id || b->rcvd_fec_cnt > 0U || b->cmpl_fec_cnt > 0U ) return 0;
  }
  return 1;
}

static inline void
silent_probe_remove_idx( fd_repair_tile_t * ctx,
                         ulong              idx ) {
  if( FD_LIKELY( ctx->silent_probes[ idx ].active ) ) {
    ctx->silent_probes[ idx ].active = 0U;
    if( FD_LIKELY( ctx->silent_probe_cnt > 0UL ) ) ctx->silent_probe_cnt--;
  }
}

static inline void
silent_probe_cancel( fd_repair_tile_t * ctx,
                     ulong              slot ) {
  if( FD_LIKELY( !ctx->silent_probe_cnt ) ) return;
  for( ulong i=0UL; i<FD_REPAIR_SILENT_PROBE_MAX_SLOTS; i++ ) {
    if( ctx->silent_probes[ i ].active && ctx->silent_probes[ i ].slot == slot ) {
      silent_probe_remove_idx( ctx, i );
    }
  }
}

static void
silent_probe_schedule_window( fd_repair_tile_t * ctx,
                              ulong              window_start,
                              long               now_ns ) {
  fd_repair_t const * r = ctx->repair;
  if( FD_UNLIKELY( r->root == ULONG_MAX ) ) return;
  ulong win_end = repair_win_end( r );
  if( FD_UNLIKELY( window_start <= r->root || window_start >= win_end ) ) return;

  /* Prune stale or already-satisfied entries first. */
  if( ctx->silent_probe_cnt ) {
    for( ulong i=0UL; i<FD_REPAIR_SILENT_PROBE_MAX_SLOTS; i++ ) {
      repair_silent_probe_t const * p = &ctx->silent_probes[ i ];
      if( p->active && (!slot_needs_silent_probe( ctx, p->slot ) || now_ns >= p->expire_ns) ) {
        silent_probe_remove_idx( ctx, i );
      }
    }
  }

  long ns_per_slot = slot_duration_ns( ctx, window_start );
  for( ulong k=0UL; k<FD_VOTOR_SLOTS_PER_WINDOW; k++ ) {
    ulong slot = fd_ulong_sat_add( window_start, k );
    if( !slot_needs_silent_probe( ctx, slot ) ) continue;

    ulong free_idx   = ULONG_MAX;
    ulong oldest_idx = ULONG_MAX;
    int   exists     = 0;
    for( ulong i=0UL; i<FD_REPAIR_SILENT_PROBE_MAX_SLOTS; i++ ) {
      repair_silent_probe_t const * p = &ctx->silent_probes[ i ];
      if( !p->active ) {
        if( free_idx == ULONG_MAX ) free_idx = i;
        continue;
      }
      if( p->slot == slot ) {
        exists = 1;
        break;
      }
      if( oldest_idx == ULONG_MAX || p->slot < ctx->silent_probes[ oldest_idx ].slot ) {
        oldest_idx = i;
      }
    }
    if( exists ) continue;

    ulong idx = free_idx;
    if( idx == ULONG_MAX ) {
      if( oldest_idx == ULONG_MAX || ctx->silent_probes[ oldest_idx ].slot >= slot ) continue;
      silent_probe_remove_idx( ctx, oldest_idx );
      idx = oldest_idx;
    }

    long slot_end_ns = tile_add_ns( now_ns, (long)(k + 1UL) * ns_per_slot );
    ctx->silent_probes[ idx ] = (repair_silent_probe_t){
      .slot      = slot,
      .due_ns    = tile_add_ns( slot_end_ns, FD_REPAIR_SILENT_PROBE_DELAY_NS ),
      .expire_ns = tile_add_ns( slot_end_ns, FD_VOTOR_DELTA_TIMEOUT_NS ),
      .tries     = 0U,
      .active    = 1U,
    };
    ctx->silent_probe_cnt++;
  }
}

static ulong
drain_silent_probes( fd_repair_tile_t * ctx,
                     long               now_ns ) {
  if( FD_LIKELY( !ctx->silent_probe_cnt ) ) return 0UL;

  ulong sent = 0UL;
  for( ulong i=0UL; i<FD_REPAIR_SILENT_PROBE_MAX_SLOTS; i++ ) {
    repair_silent_probe_t * p = &ctx->silent_probes[ i ];
    if( !p->active ) continue;

    if( !slot_needs_silent_probe( ctx, p->slot ) || now_ns >= p->expire_ns ) {
      silent_probe_remove_idx( ctx, i );
      continue;
    }
    if( now_ns < p->due_ns ) continue;
    if( FD_UNLIKELY( !fd_repair_sched_has_sign_reserve( ctx->sched ) ) ) break;

    if( fd_repair_sched_send_silent_probe( ctx->sched, ctx->strat, ctx->mleaders,
                                           ctx->rnonce_ss, p->slot, p->tries, now_ns ) ) {
      sent++;
      p->tries++;
      long next_due = tile_add_ns( now_ns, FD_REPAIR_SILENT_PROBE_RETRY_NS );
      if( p->tries >= FD_REPAIR_SILENT_PROBE_MAX_TRIES || next_due >= p->expire_ns ) {
        silent_probe_remove_idx( ctx, i );
      } else {
        p->due_ns = next_due;
      }
    } else {
      long defer_ns = tile_add_ns( now_ns, FD_REPAIR_SCHED_NO_PEER_DELAY_NS );
      if( defer_ns >= p->expire_ns ) silent_probe_remove_idx( ctx, i );
      else                           p->due_ns = defer_ns;
    }
  }
  return sent;
}

static long
silent_probe_next_deadline( fd_repair_tile_t * ctx,
                            long               now_ns,
                            long               no_peer_until ) {
  if( FD_LIKELY( !ctx->silent_probe_cnt ) ) return LONG_MAX;

  long due = LONG_MAX;
  for( ulong i=0UL; i<FD_REPAIR_SILENT_PROBE_MAX_SLOTS; i++ ) {
    repair_silent_probe_t const * p = &ctx->silent_probes[ i ];
    if( !p->active ) continue;
    if( !slot_needs_silent_probe( ctx, p->slot ) || now_ns >= p->expire_ns ) {
      silent_probe_remove_idx( ctx, i );
      continue;
    }
    long p_due = p->due_ns;
    if( no_peer_until > 0L && no_peer_until > p_due ) p_due = no_peer_until;
    if( p_due < due ) due = p_due;
  }
  return due;
}

static void
attach_cert_hints( fd_repair_tile_t *        ctx,
                   fd_repair_blk_t *         blk,
                   fd_votor_certed_t const * certed ) {
  if( FD_UNLIKELY( !blk || !blk->is_by_id || blk->delivered_all || blk->dead || blk->hard_dead ) ) {
    return;
  }

  fd_bls_set_t const * set = NULL;
  switch( certed->kind ) {
  case FD_CERT_KIND_NOTAR:
  case FD_CERT_KIND_FAST_FINAL:
  case FD_CERT_KIND_NOTAR_FALLBACK:
    /* Ordinary notarization votes only; for NOTAR_FALLBACK, agg2 holds
       fallback voters who need not hold the block and must never be used. */
    set = certed->agg.set;
    break;
  case FD_CERT_KIND_FINAL:
    /* For FINAL certs, agg holds final votes and agg2 holds the paired
       ordinary notarization votes. */
    set = certed->agg2.set;
    break;
  default:
    return;
  }

  repair_votor_epoch_t const * ep = votor_epoch_find( ctx, certed->slot );
  if( FD_UNLIKELY( !ep ) ) return;

  ushort ranks[ FD_VOTOR_VAT_MAX ];
  ulong  rcnt = 0UL;
  for( ulong rank = fd_bls_set_const_iter_init( set );
       !fd_bls_set_const_iter_done( rank );
       rank = fd_bls_set_const_iter_next( set, rank ) ) {
    if( FD_LIKELY( rank < (ulong)ep->cnt ) ) {
      ranks[ rcnt++ ] = (ushort)rank;
    }
  }
  if( FD_UNLIKELY( !rcnt ) ) return;

  uint  peers[ FD_REPAIR_HINT_MAX ];
  ulong peer_cnt = 0UL;
  while( rcnt > 0UL && peer_cnt < FD_REPAIR_HINT_MAX ) {
    ulong  pick   = fd_rng_ulong_roll( ctx->rng, rcnt );
    ushort rank   = ranks[ pick ];
    ranks[ pick ] = ranks[ --rcnt ];
    uint   pslot  = fd_repair_strat_find_peer( ctx->strat, &ep->id_keys[ rank ] );
    if( pslot != UINT_MAX ) {
      peers[ peer_cnt++ ] = pslot;
    }
  }

  if( FD_LIKELY( peer_cnt > 0UL ) ) {
    fd_repair_blk_set_hints( blk, (ulong)fd_repair_strat_epoch_gen( ctx->strat ), peers, peer_cnt );
  }
}

static inline void
drain_sched_events( fd_repair_tile_t * ctx ) {
  fd_event_repair_request_t ev[ 1 ];
  while( fd_repair_sched_pop_event( ctx->sched, ev ) ) {
    if( ctx->report_repair_requests && fd_event_tl ) {
      fd_event_report_repair_request( ev );
    }
  }
}

/* Outbound Link Publishers *******************************************/

static inline void
publish_sign_dispatch( fd_repair_tile_t *                ctx,
                       fd_stem_context_t *               stem,
                       fd_repair_sign_dispatch_t const * disp ) {
  if( FD_UNLIKELY( disp->sign_tile_idx >= ctx->sign_out_cnt ) ) return;
  repair_out_ctx_t * out = &ctx->sign_out[ disp->sign_tile_idx ];
  if( FD_UNLIKELY( disp->preimage_sz > out->mtu ) ) return;

  uchar * dst = fd_chunk_to_laddr( out->mem, out->chunk );
  fd_memcpy( dst, disp->preimage, disp->preimage_sz );
  ulong ts = fd_frag_meta_ts_comp( fd_tickcount() );
  fd_stem_publish( stem, out->idx, disp->frag_sig, out->chunk, disp->preimage_sz, 0UL, ts, ts );
  out->chunk = fd_dcache_compact_next( out->chunk, disp->preimage_sz, out->chunk0, out->wmark );
}

static inline ulong
drain_sign_dispatches( fd_repair_tile_t *  ctx,
                       fd_stem_context_t * stem ) {
  ulong                     cnt = 0UL;
  fd_repair_sign_dispatch_t disp[ 1 ];
  while( fd_repair_sched_pop_sign( ctx->sched, disp ) ) {
    publish_sign_dispatch( ctx, stem, disp );
    cnt++;
  }
  return cnt;
}

static inline void
publish_repair_net( fd_repair_tile_t *          ctx,
                    fd_stem_context_t *         stem,
                    uchar const *               pkt,
                    fd_repair_sign_tx_t const * tx ) {
  repair_out_ctx_t * out = &ctx->repair_net;
  if( FD_UNLIKELY( tx->pkt_sz > out->mtu ) ) return;

  uchar * dst = fd_chunk_to_laddr( out->mem, out->chunk );
  fd_memcpy( dst, pkt, tx->pkt_sz );
  ulong ts = fd_frag_meta_ts_comp( fd_tickcount() );
  fd_stem_publish( stem, out->idx, tx->netmux_sig, out->chunk, tx->pkt_sz, 0UL, ts, ts );
  out->chunk = fd_dcache_compact_next( out->chunk, tx->pkt_sz, out->chunk0, out->wmark );
}

static inline void
publish_rserve_blk( fd_repair_tile_t *      ctx,
                    fd_stem_context_t *     stem,
                    fd_repair_blk_t const * blk ) {
  if( FD_UNLIKELY( ctx->repair_rserve.idx == ULONG_MAX ) ) return;
  repair_out_ctx_t *    out = &ctx->repair_rserve;
  fd_repair_out_blk_t * dst = (fd_repair_out_blk_t *)fd_chunk_to_laddr( out->mem, out->chunk );
  ulong                 sz  = fd_repair_fill_rserve_blk( ctx->repair, blk, dst );
  if( FD_UNLIKELY( !sz || sz > out->mtu ) ) return;

  ulong ts = fd_frag_meta_ts_comp( fd_tickcount() );
  fd_stem_publish( stem, out->idx, REPAIR_SIG_BLK, out->chunk, sz, 0UL, ts, ts );
  out->chunk = fd_dcache_compact_next( out->chunk, sz, out->chunk0, out->wmark );
}

static inline int
drain_delivery_one( fd_repair_tile_t *  ctx,
                    fd_stem_context_t * stem ) {
  repair_out_ctx_t *    out         = &ctx->repair_out;
  fd_repair_out_fec_t * dst         = (fd_repair_out_fec_t *)fd_chunk_to_laddr( out->mem, out->chunk );
  fd_repair_blk_t *     blk         = NULL;
  int                   need_rserve = 0;

  if( !fd_repair_deliver_pop( ctx->repair, dst, &blk, &need_rserve ) ) return 0;

  ulong ts = fd_frag_meta_ts_comp( fd_tickcount() );
  fd_stem_publish( stem, out->idx, REPAIR_SIG_FEC, out->chunk, sizeof(fd_repair_out_fec_t), 0UL, ts, ts );
  out->chunk = fd_dcache_compact_next( out->chunk, sizeof(fd_repair_out_fec_t), out->chunk0, out->wmark );

  ctx->metrics.fec_delivered++;
  if( dst->slot_complete && dst->slot > ctx->highest_delivered_slot ) {
    ctx->highest_delivered_slot = dst->slot;
  }
  (void)compute_caught_up( ctx );

  if( FD_UNLIKELY( need_rserve && blk ) ) {
    publish_rserve_blk( ctx, stem, blk );
  }
  return 1;
}

/* Inbound Link Handlers **********************************************/

static void
handle_shred_out( fd_repair_tile_t * ctx,
                  ulong              sig,
                  uchar const *      buf,
                  ulong              sz,
                  long               rx_ts,
                  long               now_ns ) {
  uint src_tag = fd_shred_sig_src( sig );

  if( FD_UNLIKELY( src_tag == SHRED_SIG_FUTURE ) ) {
    ulong future_slot = fd_shred_sig_future_slot( sig );
    if( !fd_repair_strat_self_staked( ctx->strat ) &&
        future_slot > ctx->repair->root &&
        future_slot > ctx->catchup_slot ) {
      ctx->catchup_slot = future_slot;
      ulong win_end = repair_win_end( ctx->repair );
      ulong target  = fd_ulong_min( fd_ulong_sat_add( future_slot, 1UL ), win_end );
      fd_repair_slot_catchup( ctx->repair, target );
    }
    return;
  }

  if( FD_UNLIKELY( src_tag == SHRED_SIG_FEC_EVICTED ) ) {
    if( FD_UNLIKELY( sz < sizeof(fd_fec_evicted_t) ) ) return;
    fd_fec_evicted_t const * evicted = (fd_fec_evicted_t const *)fd_type_pun_const( buf );
    fd_mr_t key;
    fd_memcpy( key.mr32.uc, evicted->merkle_root.uc, sizeof(fd_mr32_t) );
    fd_repair_fec_evicted( ctx->repair, evicted->slot, evicted->fec_set_idx, &key );
    return;
  }

  if( src_tag == SHRED_SIG_FEC_COMPLETE        ||
      src_tag == SHRED_SIG_FEC_COMPLETE_LEADER ||
      src_tag == SHRED_SIG_FEC_COMPLETE_AGAIN ) {
    if( FD_UNLIKELY( sz < sizeof(fd_fec_complete_t) ) ) return;
    fd_fec_complete_t const * complete = (fd_fec_complete_t const *)fd_type_pun_const( buf );
    fd_shred_t const *        shred    = &complete->last_shred_hdr;
    ulong                     slot     = shred->slot;

    if( FD_UNLIKELY( slot <= ctx->repair->root ) ) return;
    int is_leader = (src_tag == SHRED_SIG_FEC_COMPLETE_LEADER) || is_own_leader_slot( ctx, slot );
    int is_again  = (src_tag == SHRED_SIG_FEC_COMPLETE_AGAIN);
    if( !is_leader && slot > ctx->highest_received_slot ) ctx->highest_received_slot = slot;
    if( FD_UNLIKELY( slot >= repair_win_end( ctx->repair ) ) ) return;
    silent_probe_cancel( ctx, slot );
    if( FD_UNLIKELY( (ulong)shred->idx >= ctx->repair->fec_blk_max * FD_FEC_SHRED_CNT ) ) return;

    fd_mr_t key;
    fd_memcpy( key.mr32.uc, complete->merkle_root.uc, sizeof(fd_mr32_t) );
    uint                    fec_set_idx = (shred->idx / (uint)FD_FEC_SHRED_CNT) * (uint)FD_FEC_SHRED_CNT;
    fd_repair_fec_t const * pre_fec     = fd_repair_fec_query( ctx->repair, slot, fec_set_idx, &key );
    long                    first_ts    = (pre_fec && !pre_fec->fec_complete) ? pre_fec->first_ts : 0L;

    fd_repair_fec_t const * fec = fd_repair_fec_complete( ctx->repair, complete, is_leader, is_again, rx_ts );

    if( src_tag == SHRED_SIG_FEC_COMPLETE && !is_leader && fec && first_ts > 0L && complete->repair_shred_cnt == 0UL ) {
      long                dt_ns  = fd_repair_strat_dt_ns( rx_ts, first_ts );
      fd_pubkey_t const * leader = fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, slot );
      fd_repair_strat_turbine_done( ctx->strat, leader, dt_ns );
    }
    return;
  }

  if( FD_LIKELY( src_tag <= SHRED_SIG_SRC_BAD_REPAIR ) ) {
    if( FD_UNLIKELY( sz < sizeof(fd_shred_base_t) ) ) return;
    fd_shred_base_t const * msg   = (fd_shred_base_t const *)fd_type_pun_const( buf );
    fd_shred_t const *      shred = &msg->shred;
    ulong                   slot  = shred->slot;

    if( FD_UNLIKELY( slot <= ctx->repair->root ) ) {
      if( src_tag != SHRED_SIG_SRC_LEADER ) ctx->metrics.shred_old_ignored++;
      return;
    }

    int in_window  = (slot < repair_win_end( ctx->repair ));
    int res        = fd_shred_sig_res( sig );
    int is_reply   = (src_tag == SHRED_SIG_SRC_REPAIR || src_tag == SHRED_SIG_SRC_BAD_REPAIR);
    int own_leader = (src_tag == SHRED_SIG_SRC_LEADER) || is_own_leader_slot( ctx, slot );

    if( FD_UNLIKELY( own_leader ) ) {
      silent_probe_cancel( ctx, slot );
      if( is_reply && in_window && res != SHRED_SIG_RESULT_EQVOC &&
          fd_shred_is_data( fd_shred_type( shred->variant ) ) &&
          (ulong)shred->idx < ctx->repair->fec_blk_max * FD_FEC_SHRED_CNT ) {
        (void)fd_repair_sched_on_shred_res( ctx->sched, ctx->repair, ctx->strat, ctx->rnonce_ss,
                                            slot, shred->idx, msg->rnonce, msg->merkle_root.uc, rx_ts );
        drain_sched_events( ctx );
      }
      return;
    }

    if( slot > ctx->highest_received_slot ) ctx->highest_received_slot = slot;

    if( FD_UNLIKELY( in_window && src_tag == SHRED_SIG_SRC_TURBINE && !ctx->first_turbine_slot ) ) {
      ctx->first_turbine_slot = slot;
      if( !fd_repair_strat_self_staked( ctx->strat ) ) {
        fd_repair_slot_catchup( ctx->repair, slot );
      }
    }
    if( FD_UNLIKELY( !in_window ) ) return;

    if( FD_UNLIKELY( res == SHRED_SIG_RESULT_EQVOC ) ) {
      silent_probe_cancel( ctx, slot );
      if( is_reply ) fd_repair_sched_record_eqvoc_shred( ctx->sched );
      fd_repair_slot_invalidated( ctx->repair, slot, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, now_ns );
      return;
    }

    if( FD_UNLIKELY( !fd_shred_is_data( fd_shred_type( shred->variant ) ) ) ) return;
    if( FD_UNLIKELY( (ulong)shred->idx >= ctx->repair->fec_blk_max * FD_FEC_SHRED_CNT ) ) return;

    silent_probe_cancel( ctx, slot );

    if( is_reply ) {
      (void)fd_repair_sched_on_shred_res( ctx->sched, ctx->repair, ctx->strat, ctx->rnonce_ss,
                                          slot, shred->idx, msg->rnonce, msg->merkle_root.uc, rx_ts );
      drain_sched_events( ctx );
    }

    int is_dup = (res == SHRED_SIG_RESULT_DUPLICATE);
    fd_repair_shred_insert( ctx->repair, shred, (fd_mr32_t const *)fd_type_pun_const( &msg->merkle_root ),
                            is_dup, is_reply, rx_ts );
  }
}

static void
handle_shred_repair( fd_repair_tile_t *  ctx,
                     fd_stem_context_t * stem,
                     uchar const *       frame,
                     ulong               frame_sz,
                     long                rx_ts,
                     long                now_ns ) {
  fd_repair_rx_msg_t rx[ 1 ];
  int rc = fd_repair_rx_parse( frame, frame_sz, rx );
  if( FD_UNLIKELY( rc != FD_REPAIR_RX_OK ) ) {
    if( rc == FD_REPAIR_RX_ERR_MALFORMED_PING ) {
      ctx->metrics.ping_rejected[ FD_METRICS_ENUM_PING_REJECT_REASON_V_MALFORMED_IDX ]++;
    } else if( rc == FD_REPAIR_RX_ERR_MALFORMED_META ) {
      fd_repair_sched_record_malformed_meta( ctx->sched );
    }
    return;
  }

  switch( rx->kind ) {
  case FD_REPAIR_RX_KIND_PING:
  case FD_REPAIR_RX_KIND_BLOCK_ID_PING: {
    uchar const * aligned_frame = frame;
    uchar         stack_copy[ FD_REPAIR_NET_FRAME_MAX ] __attribute__((aligned(8)));
    if( FD_UNLIKELY( (ulong)frame & 1UL ) ) {
      fd_memcpy( stack_copy, frame, frame_sz );
      aligned_frame = stack_copy;
    }

    uchar * payload    = NULL;
    ulong   payload_sz = 0UL;
    if( FD_UNLIKELY( !fd_ip4_udp_hdr_strip( aligned_frame, frame_sz, &payload, &payload_sz, NULL, NULL, NULL ) ) ) {
      ctx->metrics.ping_rejected[ FD_METRICS_ENUM_PING_REJECT_REASON_V_MALFORMED_IDX ]++;
      return;
    }

    int       sign_avail = !fd_repair_sched_is_halted( ctx->sched ) && (fd_repair_sched_sign_free( ctx->sched ) >= 1UL);
    fd_hash_t token;
    int       vrc = fd_repair_strat_validate_ping( ctx->strat, payload, payload_sz,
                                                   rx->src_ip4, rx->src_port_net,
                                                   now_ns, sign_avail, ctx->sha512, &token );
    if( FD_UNLIKELY( vrc != FD_REPAIR_STRAT_PING_OK ) ) {
      if( vrc >= 0 && (ulong)vrc < FD_METRICS_ENUM_PING_REJECT_REASON_CNT ) {
        ctx->metrics.ping_rejected[ vrc ]++;
      }
      return;
    }

    int src = fd_repair_sched_submit_pong( ctx->sched, &token,
                                           rx->dst_ip4, rx->src_ip4, rx->src_port_net,
                                           now_ns, NULL );
    if( FD_UNLIKELY( src != FD_REPAIR_SIGN_OK ) ) {
      ctx->metrics.ping_rejected[ FD_METRICS_ENUM_PING_REJECT_REASON_V_SIGN_UNAVAILABLE_IDX ]++;
      return;
    }
    (void)drain_sign_dispatches( ctx, stem );
    break;
  }

  case FD_REPAIR_RX_KIND_PARENT_FEC_SET_COUNT:
    (void)fd_repair_sched_on_parent_fec_res( ctx->sched, ctx->repair, ctx->strat,
                                             rx, rx_ts, now_ns );
    drain_sched_events( ctx );
    break;

  case FD_REPAIR_RX_KIND_FEC_SET_ROOT:
    (void)fd_repair_sched_on_fec_root_res( ctx->sched, ctx->repair, ctx->strat,
                                           rx, rx_ts, now_ns );
    drain_sched_events( ctx );
    break;

  default:
    fd_repair_sched_record_malformed_meta( ctx->sched );
    break;
  }
}

static void
handle_votor( fd_repair_tile_t *     ctx,
              ulong                  sig,
              fd_votor_msg_t const * msg,
              ulong                  sz,
              long                   now_ns ) {
  ulong root    = ctx->repair->root;
  ulong win_end = repair_win_end( ctx->repair );

  switch( sig ) {
  case FD_VOTOR_SIG_CERTED: {
    if( FD_UNLIKELY( sz < sizeof(fd_votor_certed_t) ) ) return;
    ulong slot = msg->certed.slot;
    if( FD_UNLIKELY( slot <= root || slot >= win_end ) ) return;
    silent_probe_cancel( ctx, slot );

    fd_mr32_t const * blk_mr = (fd_mr32_t const *)fd_type_pun_const( &msg->certed.block_id );
    switch( msg->certed.kind ) {
    case FD_CERT_KIND_FINAL:
    case FD_CERT_KIND_FAST_FINAL: {
      note_first_cert_slot( ctx, slot );
      fd_repair_blk_t * blk = fd_repair_blk_finalized( ctx->repair, slot, blk_mr, now_ns );
      if( !blk ) blk = fd_repair_blk_query( ctx->repair, slot, blk_mr );
      attach_cert_hints( ctx, blk, &msg->certed );
      break;
    }
    case FD_CERT_KIND_NOTAR:
    case FD_CERT_KIND_NOTAR_FALLBACK: {
      note_first_cert_slot( ctx, slot );
      fd_repair_blk_t * blk = fd_repair_blk_notarized( ctx->repair, slot, blk_mr );
      if( !blk ) blk = fd_repair_blk_query( ctx->repair, slot, blk_mr );
      attach_cert_hints( ctx, blk, &msg->certed );
      break;
    }
    case FD_CERT_KIND_SKIP:
      note_first_cert_slot( ctx, slot );
      break;
    default:
      break;
    }
    break;
  }

  case FD_VOTOR_SIG_REPAIR: {
    if( FD_UNLIKELY( sz < sizeof(fd_votor_repair_t) ) ) return;
    ulong slot = msg->repair.slot;
    if( FD_UNLIKELY( slot <= root ) ) return;

    if( fd_hash_check_zero( &msg->repair.block_id ) || slot >= win_end ) {
      if( slot > ctx->catchup_slot ) {
        ctx->catchup_slot = slot;
        ulong target = fd_ulong_min( fd_ulong_sat_add( slot, 1UL ), win_end );
        fd_repair_slot_catchup( ctx->repair, target );
      }
      return;
    }

    note_first_cert_slot( ctx, slot );
    (void)fd_repair_blk_notarized( ctx->repair, slot, (fd_mr32_t const *)fd_type_pun_const( &msg->repair.block_id ) );
    break;
  }

  case FD_VOTOR_SIG_QUORUM: {
    if( FD_UNLIKELY( sz < sizeof(fd_votor_quorum_t) ) ) return;
    ulong slot = msg->quorum.slot;
    if( FD_UNLIKELY( slot <= root || slot >= win_end ) ) return;
    silent_probe_cancel( ctx, slot );

    fd_mr32_t const * blk_mr = (fd_mr32_t const *)fd_type_pun_const( &msg->quorum.block_id );
    switch( msg->quorum.kind ) {
    case FD_VOTOR_QUORUM_KIND_SAFE_TO_NOTAR:
      note_first_cert_slot( ctx, slot );
      (void)fd_repair_blk_notarized( ctx->repair, slot, blk_mr );
      break;
    case FD_VOTOR_QUORUM_KIND_IMPLICITLY_FINALIZED:
      note_first_cert_slot( ctx, slot );
      (void)fd_repair_blk_finalized( ctx->repair, slot, blk_mr, now_ns );
      break;
    case FD_VOTOR_QUORUM_KIND_IMPLICITLY_SKIPPED:
      fd_repair_slot_skipped( ctx->repair, slot );
      break;
    default:
      break;
    }
    break;
  }

  case FD_VOTOR_SIG_PARENT_READY:
    if( FD_UNLIKELY( sz < sizeof(fd_votor_parent_ready_t) ) ) return;
    silent_probe_schedule_window( ctx, msg->parent_ready.slot, now_ns );
    break;

  default:
    break;
  }
}

static void
handle_replay_slot( fd_repair_tile_t *          ctx,
                    ulong                       sig,
                    fd_replay_message_t const * msg,
                    ulong                       sz ) {
  switch( sig ) {
  case REPLAY_SIG_ROOT_ADVANCED: {
    if( FD_UNLIKELY( sz < sizeof(fd_replay_root_advanced_t) ) ) return;
    ctx->metrics.replay_root_advanced_rx++;
    ulong             slot   = msg->root_advanced.slot;
    fd_mr32_t const * blk_mr = (fd_mr32_t const *)fd_type_pun_const( &msg->root_advanced.block_id );

    if( ctx->repair->root == ULONG_MAX &&
        ctx->has_manifest &&
        slot == ctx->snapshot_slot &&
        !ctx->snapshot_has_block_id ) {
      fd_repair_init( ctx->repair, slot, blk_mr, 0 );
    } else {
      fd_repair_root_advanced( ctx->repair, slot, blk_mr );
    }

    if( ctx->repair->root != ULONG_MAX && ctx->catchup_slot > ctx->repair->root ) {
      ulong win_end = repair_win_end( ctx->repair );
      fd_repair_slot_catchup( ctx->repair, fd_ulong_min( fd_ulong_sat_add( ctx->catchup_slot, 1UL ), win_end ) );
    }
    break;
  }

  case REPLAY_SIG_SLOT_DEAD: {
    if( FD_UNLIKELY( sz < sizeof(fd_replay_slot_dead_t) ) ) return;
    if( FD_UNLIKELY( ctx->repair->root == ULONG_MAX ) ) return;
    fd_repair_blk_dead( ctx->repair,
                        msg->slot_dead.slot,
                        (fd_mr32_t const *)fd_type_pun_const( &msg->slot_dead.block_id ),
                        msg->slot_dead.latest_fec_idx );
    break;
  }

  default:
    break;
  }
}

static void
handle_replay_epoch( fd_repair_tile_t *          ctx,
                     fd_epoch_info_msg_t const * msg ) {
  if( FD_UNLIKELY( msg->staked_vote_cnt > MAX_STAKE_WEIGHTS ||
                   msg->staked_id_cnt   > MAX_STAKE_WEIGHTS ) ) return;

  fd_multi_epoch_leaders_epoch_msg_init( ctx->mleaders, msg );
  fd_multi_epoch_leaders_epoch_msg_fini( ctx->mleaders );

  votor_epoch_update( ctx, msg );

  fd_repair_strat_epoch_advanced( ctx->strat, fd_epoch_info_msg_id_weights( msg ), msg->staked_id_cnt );
  fd_repair_sched_on_epoch_advanced( ctx->sched, ctx->strat );
}

static void
handle_genesi( fd_repair_tile_t *        ctx,
               fd_genesis_meta_t const * meta ) {
  ctx->genesis_hash = meta->genesis_hash;
  ctx->has_genesis  = 1;

  fd_mr32_t zero_mr = {{0}};
  if( meta->bootstrap ) {
    ctx->is_bootstrap = 1;
    ctx->caught_up    = 1;
    if( ctx->repair->root == ULONG_MAX ) {
      fd_repair_init( ctx->repair, 0UL, &zero_mr, 1 );
    }
  } else if( !ctx->has_snapin_link && ctx->repair->root == ULONG_MAX ) {
    fd_repair_init( ctx->repair, 0UL, &zero_mr, 1 );
  }

  maybe_update_shred_version( ctx );
}

static void
handle_snapin( fd_repair_tile_t *             ctx,
               ulong                          sig,
               fd_snapshot_manifest_t const * manif ) {
  ulong msg_type = fd_ssmsg_sig_message( sig );

  if( msg_type == FD_SSMSG_MANIFEST_FULL || msg_type == FD_SSMSG_MANIFEST_INCREMENTAL ) {
    if( FD_UNLIKELY( !manif ) ) return;
    ctx->has_manifest          = 1;
    ctx->snapshot_slot         = manif->slot;
    ctx->snapshot_has_block_id = manif->has_block_id ? 1 : 0;
    if( manif->has_block_id ) {
      fd_memcpy( ctx->snapshot_blk_mr.uc, manif->block_id, sizeof(fd_mr32_t) );
    } else {
      fd_memset( ctx->snapshot_blk_mr.uc, 0, sizeof(fd_mr32_t) );
    }

    ctx->hard_fork_cnt = fd_ulong_min( manif->hard_fork_cnt, FD_HARD_FORKS_MAX );
    if( ctx->hard_fork_cnt ) {
      fd_memcpy( ctx->hard_forks, manif->hard_forks, ctx->hard_fork_cnt * sizeof(fd_hard_fork_t) );
    }

    if( ctx->repair->root == manif->slot && !ctx->snapshot_has_block_id ) {
      ctx->repair->snap_slot         = manif->slot;
      ctx->repair->snap_has_block_id = 0;
    }
    maybe_update_shred_version( ctx );
    return;
  }

  if( msg_type == FD_SSMSG_DONE ) {
    ctx->has_snapin_done = 1;
    if( ctx->has_manifest ) {
      if( ctx->repair->root == ULONG_MAX ) {
        fd_repair_init( ctx->repair, ctx->snapshot_slot, &ctx->snapshot_blk_mr,
                        ctx->snapshot_has_block_id );
      } else if( ctx->repair->root == ctx->snapshot_slot && !ctx->snapshot_has_block_id ) {
        ctx->repair->snap_slot         = ctx->snapshot_slot;
        ctx->repair->snap_has_block_id = 0;
      }
    }
    maybe_update_shred_version( ctx );
  }
}

static void
handle_sign( fd_repair_tile_t *  ctx,
             fd_stem_context_t * stem,
             ulong               in_idx,
             ulong               sig,
             ulong               sz ) {
  uchar               pkt[ FD_REPAIR_SIGN_TX_PKT_MAX ];
  fd_repair_sign_tx_t tx [ 1 ];
  int rc = fd_repair_sched_complete_sign( ctx->sched,
                                          ctx->in_links[ in_idx ].sign_idx,
                                          sig,
                                          ctx->sign_rx_buf,
                                          sz,
                                          pkt,
                                          sizeof(pkt),
                                          tx );
  if( FD_UNLIKELY( rc != FD_REPAIR_SIGN_OK ) ) return;
  publish_repair_net( ctx, stem, pkt, tx );
}

/* Stem Callbacks *****************************************************/

/* Draining outstanding signatures during an identity switch can deadlock
   if repair becomes backpressured by unconsumed FECs, preventing the
   identity switch from proceeding in admin. */
static inline int
is_draining_signatures( fd_repair_tile_t const * ctx ) {
  return fd_repair_sched_is_halted( ctx->sched ) &&
         fd_repair_sched_sign_used( ctx->sched ) > 0UL;
}

static inline int
before_frag( fd_repair_tile_t * ctx,
             ulong              in_idx,
             ulong              seq FD_PARAM_UNUSED,
             ulong              sig ) {
  if( FD_UNLIKELY( is_draining_signatures( ctx ) ) ) {
    return ctx->in_kind[ in_idx ] == IN_KIND_SIGN ? 0 : -1;
  }
  switch( ctx->in_kind[ in_idx ] ) {
  case IN_KIND_SHRED_OUT:
    /* Backpressure reliable shred_out until boot root is initialized. */
    if( FD_UNLIKELY( ctx->repair->root == ULONG_MAX ) ) return -1;
    return 0;

  case IN_KIND_VOTOR:
    if( sig != FD_VOTOR_SIG_CERTED &&
        sig != FD_VOTOR_SIG_REPAIR &&
        sig != FD_VOTOR_SIG_QUORUM &&
        sig != FD_VOTOR_SIG_PARENT_READY ) return 1;
    if( FD_UNLIKELY( ctx->repair->root == ULONG_MAX ) ) return -1;
    return 0;

  case IN_KIND_SHRED_REPAIR:
    return fd_disco_netmux_sig_proto( sig ) != DST_PROTO_REPAIR;

  case IN_KIND_REPLAY_SLOT:
    return sig != REPLAY_SIG_ROOT_ADVANCED &&
           sig != REPLAY_SIG_SLOT_DEAD;

  case IN_KIND_REPLAY_REPAIR:
    return sig != REPLAY_SIG_MISSING_FEC;

  case IN_KIND_GOSSIP:
    return sig != FD_GOSSIP_UPDATE_TAG_CONTACT_INFO &&
           sig != FD_GOSSIP_UPDATE_TAG_CONTACT_INFO_REMOVE;

  case IN_KIND_SNAPIN: {
    ulong msg = fd_ssmsg_sig_message( sig );
    return msg != FD_SSMSG_MANIFEST_FULL        &&
           msg != FD_SSMSG_MANIFEST_INCREMENTAL &&
           msg != FD_SSMSG_DONE;
  }

  case IN_KIND_REPLAY_EPOCH:
  case IN_KIND_GENESI:
  case IN_KIND_SIGN:
    return 0;

  default:
    FD_LOG_ERR(( "unexpected in_kind %u", ctx->in_kind[ in_idx ] ));
  }

  drain_repair_reports( ctx );
}

static inline void
during_frag( fd_repair_tile_t * ctx,
             ulong              in_idx,
             ulong              seq FD_PARAM_UNUSED,
             ulong              sig,
             ulong              chunk,
             ulong              sz,
             ulong              ctl FD_PARAM_UNUSED ) {
  repair_in_ctx_t const * in_ctx = &ctx->in_links[ in_idx ];
  ctx->frag_invalid = 0;

  switch( ctx->in_kind[ in_idx ] ) {
  case IN_KIND_SHRED_REPAIR:
    if( FD_UNLIKELY( !sz || sz > FD_REPAIR_NET_FRAME_MAX || sz > in_ctx->mtu ||
                     chunk < in_ctx->chunk0 || chunk > in_ctx->wmark ) ) {
      ctx->frag_invalid = 1;
      return;
    }
    fd_memcpy( ctx->net_rx_buf, fd_chunk_to_laddr_const( in_ctx->mem, chunk ), sz );
    break;

  case IN_KIND_REPLAY_SLOT:
    if( FD_UNLIKELY( !sz || sz > sizeof(ctx->replay_buf) || sz > in_ctx->mtu ||
                     chunk < in_ctx->chunk0 || chunk > in_ctx->wmark ) ) {
      ctx->frag_invalid = 1;
      return;
    }
    fd_memcpy( &ctx->replay_buf, fd_chunk_to_laddr_const( in_ctx->mem, chunk ), sz );
    break;

  case IN_KIND_SIGN:
    if( FD_UNLIKELY( sz != FD_ED25519_SIG_SZ || sz > in_ctx->mtu ||
                     chunk < in_ctx->chunk0 || chunk > in_ctx->wmark ) ) {
      ctx->frag_invalid = 1;
      return;
    }
    fd_memcpy( ctx->sign_rx_buf, fd_chunk_to_laddr_const( in_ctx->mem, chunk ), FD_ED25519_SIG_SZ );
    break;

  case IN_KIND_REPLAY_REPAIR:
    /* REPLAY_SIG_MISSING_FEC has no payload. */
    ctx->chunk = chunk;
    break;

  case IN_KIND_GENESI:
    if( FD_UNLIKELY( sig < sizeof(fd_genesis_meta_t) ||
                     chunk < in_ctx->chunk0 || chunk > in_ctx->wmark ) ) {
      ctx->frag_invalid = 1;
      return;
    }
    ctx->chunk = chunk;
    break;

  case IN_KIND_REPLAY_EPOCH:
    if( FD_UNLIKELY( chunk < in_ctx->chunk0 || chunk > in_ctx->wmark ) ) {
      ctx->frag_invalid = 1;
      return;
    }
    ctx->chunk = chunk;
    break;

  case IN_KIND_SNAPIN:
    /* sizeof(fd_snapshot_manifest_t) exceeds USHORT_MAX, so snapin_tile
       publishes manifest fragments with sz == 0. */
    if( fd_ssmsg_sig_message( sig ) != FD_SSMSG_DONE ) {
      if( FD_UNLIKELY( in_ctx->mtu < sizeof(fd_snapshot_manifest_t) ||
                       chunk < in_ctx->chunk0 || chunk > in_ctx->wmark ) ) {
        ctx->frag_invalid = 1;
        return;
      }
    }
    ctx->chunk = chunk;
    break;

  case IN_KIND_SHRED_OUT:
    if( fd_shred_sig_src( sig ) != SHRED_SIG_FUTURE ) {
      if( FD_UNLIKELY( !sz || sz > in_ctx->mtu ||
                       chunk < in_ctx->chunk0 || chunk > in_ctx->wmark ) ) {
        ctx->frag_invalid = 1;
        return;
      }
    }
    ctx->chunk = chunk;
    break;

  default:
    if( FD_UNLIKELY( !sz || sz > in_ctx->mtu ||
                     chunk < in_ctx->chunk0 || chunk > in_ctx->wmark ) ) {
      ctx->frag_invalid = 1;
      return;
    }
    ctx->chunk = chunk;
    break;
  }
}

static inline void
after_frag( fd_repair_tile_t *  ctx,
            ulong               in_idx,
            ulong               seq FD_PARAM_UNUSED,
            ulong               sig,
            ulong               sz,
            ulong               tsorig,
            ulong               tspub,
            fd_stem_context_t * stem ) {
  if( FD_UNLIKELY( ctx->frag_invalid ) ) return;
  repair_in_ctx_t const * in_ctx = &ctx->in_links[ in_idx ];

  switch( ctx->in_kind[ in_idx ] ) {
  case IN_KIND_SHRED_OUT: {
    long rx_ts  = decomp_rx_ts( ctx->clock, tsorig );
    long now_ns = fd_clock_tile_now( ctx->clock );
    uchar const * src = (fd_shred_sig_src( sig ) == SHRED_SIG_FUTURE)
                        ? NULL
                        : (uchar const *)fd_chunk_to_laddr_const( in_ctx->mem, ctx->chunk );
    handle_shred_out( ctx, sig, src, sz, rx_ts, now_ns );
    break;
  }

  case IN_KIND_SHRED_REPAIR: {
    long rx_ts  = decomp_rx_ts( ctx->clock, tspub );
    long now_ns = fd_clock_tile_now( ctx->clock );
    handle_shred_repair( ctx, stem, ctx->net_rx_buf, sz, rx_ts, now_ns );
    break;
  }

  case IN_KIND_VOTOR:
    handle_votor( ctx, sig,
                  (fd_votor_msg_t const *)fd_chunk_to_laddr_const( in_ctx->mem, ctx->chunk ),
                  sz, fd_clock_tile_now( ctx->clock ) );
    break;

  case IN_KIND_REPLAY_SLOT:
    handle_replay_slot( ctx, sig, &ctx->replay_buf, sz );
    break;

  case IN_KIND_REPLAY_REPAIR:
    ctx->metrics.replay_missing_fec_rx++;
    fd_repair_missing_fec( ctx->repair );
    break;

  case IN_KIND_REPLAY_EPOCH:
    handle_replay_epoch( ctx, (fd_epoch_info_msg_t const *)fd_chunk_to_laddr_const( in_ctx->mem, ctx->chunk ) );
    break;

  case IN_KIND_GOSSIP:
    (void)fd_repair_strat_handle_gossip( ctx->strat,
                                         (fd_gossip_update_message_t const *)fd_chunk_to_laddr_const( in_ctx->mem, ctx->chunk ) );
    break;

  case IN_KIND_GENESI:
    handle_genesi( ctx, (fd_genesis_meta_t const *)fd_chunk_to_laddr_const( in_ctx->mem, ctx->chunk ) );
    break;

  case IN_KIND_SNAPIN: {
    fd_snapshot_manifest_t const * manif = (fd_ssmsg_sig_message( sig ) == FD_SSMSG_DONE)
                                           ? NULL
                                           : (fd_snapshot_manifest_t const *)fd_chunk_to_laddr_const( in_ctx->mem, ctx->chunk );
    handle_snapin( ctx, sig, manif );
    break;
  }

  case IN_KIND_SIGN:
    handle_sign( ctx, stem, in_idx, sig, sz );
    break;

  default:
    FD_LOG_ERR(( "unexpected in_kind %u", ctx->in_kind[ in_idx ] ));
  }

  drain_repair_reports( ctx );
}

static inline void
check_credit( fd_repair_tile_t *  ctx,
              fd_stem_context_t * stem        FD_PARAM_UNUSED,
              int *               charge_busy FD_PARAM_UNUSED,
              int *               is_backpressured ) {
  if( FD_UNLIKELY( is_draining_signatures( ctx ) ) ) *is_backpressured = 0;
}

static inline void
after_credit( fd_repair_tile_t *  ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in,
              int *               charge_busy ) {
  if( FD_UNLIKELY( is_draining_signatures( ctx ) ) ) return;

  long now_ns   = fd_clock_tile_now( ctx->clock );
  int  did_work = 0;

  /* Publish at most 1 FEC per credit check on reliable repair_out. */
  int in_deliver_streak = (ctx->deliver_streak > 0UL);
  if( drain_delivery_one( ctx, stem ) ) {
    did_work = 1;
    if( fd_repair_has_deliverable( ctx->repair ) &&
        ctx->deliver_streak < FD_REPAIR_DELIVER_STREAK_MAX ) {
      ctx->deliver_streak++;
      *opt_poll_in = 0;
    } else {
      ctx->deliver_streak = 0UL;
    }
  } else {
    ctx->deliver_streak = 0UL;
  }

  if( fd_repair_sched_expire_pending( ctx->sched, ctx->repair, ctx->strat,
                                      now_ns, FD_REPAIR_EXPIRE_PER_TICK ) ) {
    did_work = 1;
  }

  int can_schedule = (ctx->repair->root != ULONG_MAX) &&
                     fd_repair_sched_has_sign_reserve( ctx->sched ) &&
                     (now_ns >= fd_repair_sched_no_peer_until( ctx->sched ));

  if( FD_LIKELY( can_schedule && !in_deliver_streak ) ) {
    ulong max_disc = fd_ulong_min( fd_repair_sched_sign_free( ctx->sched ), FD_REPAIR_DISCOVER_PER_TICK );
    if( fd_repair_sched_discover( ctx->sched, ctx->repair, ctx->strat, ctx->mleaders,
                                  now_ns, max_disc ) ) {
      did_work = 1;
    }
  }

  ulong pings_sent = fd_repair_sched_drain_pings( ctx->sched, ctx->strat, ctx->rng,
                                                  now_ns, FD_REPAIR_SCHED_PING_BURST_MAX );
  ctx->more_pings_pending = (pings_sent == FD_REPAIR_SCHED_PING_BURST_MAX);
  if( pings_sent ) did_work = 1;

  if( FD_LIKELY( can_schedule ) ) {
    if( fd_repair_sched_fire_due( ctx->sched, ctx->repair, ctx->strat, ctx->mleaders,
                                  ctx->rnonce_ss, ctx->rng,
                                  now_ns, FD_REPAIR_FIRE_PER_TICK ) ) {
      did_work = 1;
    }
    if( drain_silent_probes( ctx, now_ns ) ) {
      did_work = 1;
    }
  }

  if( drain_sign_dispatches( ctx, stem ) ) did_work = 1;
  drain_repair_reports( ctx );
  drain_sched_events( ctx );

  if( did_work ) *charge_busy = 1;
}

static inline long
next_deadline( fd_repair_tile_t * ctx ) {
  if( fd_repair_has_deliverable( ctx->repair ) ) return 0L;

  if( ctx->more_pings_pending &&
      !fd_repair_sched_is_halted( ctx->sched ) &&
      fd_repair_sched_sign_free( ctx->sched ) > FD_REPAIR_SIGN_PONG_RESERVE ) {
    return 0L;
  }

  long due_ns        = fd_repair_sched_next_deadline( ctx->sched );
  long now_ns        = fd_clock_tile_now( ctx->clock );
  int  has_reserve   = fd_repair_sched_has_sign_reserve( ctx->sched );
  long no_peer_until = fd_repair_sched_no_peer_until( ctx->sched );

  long probe_due = silent_probe_next_deadline( ctx, now_ns, no_peer_until );
  if( probe_due < due_ns ) due_ns = probe_due;

  if( ctx->repair->root != ULONG_MAX && has_reserve ) {
    int has_treap_work = 0;
    for( uint r=0U; r<FD_REPAIR_ROLE_CNT; r++ ) {
      if( fd_repair_treap_ele_cnt( ctx->repair->treaps[ r ] ) > 0UL &&
          fd_repair_sched_timeout_pending_role( ctx->sched, r ) < ctx->timer_per_role ) {
        has_treap_work = 1;
        break;
      }
    }
    if( has_treap_work ) {
      if( now_ns >= no_peer_until ) return 0L;
      if( no_peer_until < due_ns ) due_ns = no_peer_until;
    }
  }

  if( due_ns == LONG_MAX ) return LONG_MAX;

  if( FD_UNLIKELY( !has_reserve && due_ns <= now_ns ) ) {
    if( !fd_repair_sched_request_in_flight( ctx->sched ) ) return LONG_MAX;
    due_ns = now_ns + FD_REPAIR_PARK_BACKOFF_NS;
  }

  long lo_ns = (now_ns > LONG_MIN + FD_REPAIR_DEADLINE_CLAMP_NS) ? (now_ns - FD_REPAIR_DEADLINE_CLAMP_NS) : LONG_MIN;
  long hi_ns = (now_ns < LONG_MAX - FD_REPAIR_DEADLINE_CLAMP_NS) ? (now_ns + FD_REPAIR_DEADLINE_CLAMP_NS) : LONG_MAX;
  due_ns     = fd_long_min( fd_long_max( due_ns, lo_ns ), hi_ns );
  return fd_clock_tile_wallclock_to_tickcount( ctx->clock, due_ns );
}

static inline void
during_housekeeping( fd_repair_tile_t * ctx ) {
  if( FD_UNLIKELY( fd_clock_tile_recal_due( ctx->clock ) ) ) {
    (void)fd_clock_tile_recal( ctx->clock );
  }

  int krc = fd_repair_sched_poll_keyswitch( ctx->sched, ctx->keyswitch, ctx->strat );
  if( FD_UNLIKELY( krc == FD_REPAIR_KEYSWITCH_UNHALTED ) ) {
    ctx->identity_pubkey = *fd_repair_sched_identity_pubkey( ctx->sched );
  }
}

static inline void
metrics_write( fd_repair_tile_t * ctx ) {
  fd_repair_sched_metrics_t const * sm     = fd_repair_sched_metrics( ctx->sched );
  long                              now_ns = fd_clock_tile_now( ctx->clock );

  FD_MCNT_SET      ( REPAIR, PKT_TX,                          sm->pkt_tx );
  FD_MCNT_ENUM_COPY( REPAIR, REQUEST_TX,                      sm->request_tx );

  FD_MGAUGE_SET    ( REPAIR, HIGHEST_DELIVERED_SLOT,          ctx->highest_delivered_slot );
  FD_MGAUGE_SET    ( REPAIR, HIGHEST_RECEIVED_SLOT,           ctx->highest_received_slot );
  FD_MGAUGE_SET    ( REPAIR, FIRST_TURBINE_SLOT,              ctx->first_turbine_slot );
  FD_MGAUGE_SET    ( REPAIR, CATCHUP_SLOT,                    ctx->catchup_slot );
  FD_MGAUGE_SET    ( REPAIR, BLOCK_PENDING,                   fd_repair_treap_pending_cnt( ctx->repair ) );
  FD_MGAUGE_SET    ( REPAIR, REQUEST_IN_FLIGHT,               fd_repair_sched_request_in_flight( ctx->sched ) );

  FD_MCNT_SET      ( REPAIR, FEC_DELIVERED,                   ctx->metrics.fec_delivered );
  FD_MCNT_SET      ( REPAIR, SHRED_OLD_IGNORED,               ctx->metrics.shred_old_ignored );
  FD_MCNT_ENUM_COPY( REPAIR, SHRED_RX,                        sm->shred_rx );

  FD_MCNT_SET      ( REPAIR, META_RX,                         sm->meta_rx + sm->meta_malformed_rejected );
  FD_MCNT_SET      ( REPAIR, META_MALFORMED_REJECTED,         sm->meta_malformed_rejected );
  FD_MCNT_SET      ( REPAIR, META_UNSOLICITED_REJECTED,       sm->meta_unsolicited_rejected );
  FD_MCNT_SET      ( REPAIR, PARENT_FEC_SET_COUNT_ACCEPTED,   sm->parent_fec_set_count_accepted );
  FD_MCNT_SET      ( REPAIR, PARENT_FEC_SET_COUNT_FAILED,     sm->parent_fec_set_count_failed );
  FD_MCNT_SET      ( REPAIR, FEC_SET_ROOT_ACCEPTED,           sm->fec_set_root_accepted );
  FD_MCNT_SET      ( REPAIR, FEC_SET_ROOT_FAILED,             sm->fec_set_root_failed );

  FD_MCNT_SET      ( REPAIR, REPLAY_ROOT_ADVANCED_RX,         ctx->metrics.replay_root_advanced_rx );
  FD_MCNT_SET      ( REPAIR, REPLAY_MISSING_FEC_RX,           ctx->metrics.replay_missing_fec_rx );
  FD_MCNT_ENUM_COPY( REPAIR, PING_REJECTED,                   ctx->metrics.ping_rejected );

  FD_MHIST_COPY    ( REPAIR, RESPONSE_LATENCY_NANOS,          (&sm->response_latency_nanos) );
  FD_MHIST_COPY    ( REPAIR, RETRY_DELAY_NANOS,               (&sm->retry_delay_nanos) );

  FD_MGAUGE_SET    ( REPAIR, TIMEOUT_PENDING,                 fd_repair_sched_timeout_pending( ctx->sched ) );
  FD_MCNT_SET      ( REPAIR, TIMEOUT_CANCELLED,               sm->timeout_cancelled );
  FD_MCNT_SET      ( REPAIR, TIMEOUT_NO_PEER_DEFERRED,        sm->timeout_no_peer_deferred );
  FD_MCNT_SET      ( REPAIR, REQUEST_HEDGED,                  sm->request_hedged );
  FD_MCNT_SET      ( REPAIR, REQUEST_EXPIRED,                 sm->request_expired );
  FD_MCNT_SET      ( REPAIR, REQUEST_BY_ID_EXPIRED,           sm->request_by_id_expired );
  FD_MCNT_SET      ( REPAIR, REQUEST_STUCK_ESCAPED,           sm->request_stuck_escaped );
  FD_MCNT_SET      ( REPAIR, REQUEST_LATE_RETRIED,            sm->request_late_retried );
  FD_MHIST_COPY    ( REPAIR, ESCAPE_PEER_HEDGE_DELAY_NANOS,   (&sm->escape_peer_hedge_delay_nanos) );
  FD_MCNT_SET      ( REPAIR, PEER_BY_ID_BANNED,               sm->peer_by_id_banned );
  FD_MCNT_SET      ( REPAIR, PING_PROBE_TX,                   sm->ping_probe_tx );

  FD_MGAUGE_SET    ( REPAIR, EAGER_DELAY_NANOS,               (ulong)fd_long_max( fd_repair_strat_eager_ns( ctx->strat, NULL ), 0L ) );
  FD_MGAUGE_SET    ( REPAIR, SIGN_REQUEST_PENDING,            fd_repair_sched_sign_used( ctx->sched ) );
  FD_MCNT_SET      ( REPAIR, TIMEOUT_NO_STAKED_PEER_DEFERRED, sm->timeout_no_staked_peer_deferred );
  FD_MCNT_ENUM_COPY( REPAIR, TIMEOUT_DEFERRED,                sm->timeout_deferred );
  FD_MCNT_SET      ( REPAIR, TIMEOUT_QUEUE_FULL_DROPPED,      sm->timeout_queue_full_dropped );
  FD_MCNT_SET      ( REPAIR, TIMEOUT_QUEUE_FULL_PAUSED,       sm->timeout_queue_full_paused );
  FD_MCNT_SET      ( REPAIR, SIGNING_HALTED,                  sm->signing_halted );
  FD_MGAUGE_SET    ( REPAIR, TIMEOUT_OVERDUE_NANOS,           fd_repair_sched_timeout_overdue_nanos( ctx->sched, now_ns ) );
  FD_MGAUGE_SET    ( REPAIR, FIRST_CERT_SLOT,                 ctx->first_cert_slot );
}

/* Initialization & Seccomp *******************************************/

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_repair_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_repair_tile_t), sizeof(fd_repair_tile_t) );
  fd_memset( ctx, 0, sizeof(fd_repair_tile_t) );

  FD_TEST( fd_rng_secure( &ctx->seed,    sizeof(ctx->seed)    ) );
  FD_TEST( fd_rng_secure( &ctx->rng_seq, sizeof(ctx->rng_seq) ) );
  FD_TEST( fd_rng_secure( &ctx->rng_idx, sizeof(ctx->rng_idx) ) );

  if( FD_LIKELY( tile->repair.identity_key_path[ 0 ] ) ) {
    uchar const * identity_key = fd_keyload_load( tile->repair.identity_key_path, /* pubkey_only: */ 1 );
    fd_memcpy( ctx->identity_pubkey.uc, identity_key, sizeof(fd_pubkey_t) );
  }
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  repair_tile_cfg_t  cfg  = repair_tile_cfg( tile );
  repair_tile_ptrs_t ptrs = {0};
  ulong              used = repair_tile_layout( scratch, &cfg, &ptrs );
  FD_TEST( used == scratch_footprint( tile ) );

  fd_repair_tile_t * ctx = ptrs.ctx;
  ctx->event_blk_buf     = ptrs.event_blk_buf;
  ctx->report_buf        = ptrs.report_buf;

  ctx->timer_per_role         = cfg.timer_per_role;
  ctx->allow_private_address  = tile->repair.allow_private_address;
  ctx->report_repair_requests = tile->repair.report_repair_requests;
  ctx->ns_per_slot            = FD_REPAIR_NS_PER_SLOT_DEFAULT;

  fd_clock_tile_init( ctx->clock );
  FD_TEST( fd_rng_join( fd_rng_new( ctx->rng, ctx->rng_seq, ctx->rng_idx ) ) );
  FD_TEST( fd_sha512_join( fd_sha512_new( ctx->sha512 ) ) );

  /* Copy rnonce_ss from shared topology memory without overwriting it. */
  ulong rnonce_obj_id = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "rnonce_ss" );
  if( FD_LIKELY( rnonce_obj_id != ULONG_MAX ) ) {
    fd_rnonce_ss_t const * rnonce_ptr = (fd_rnonce_ss_t const *)fd_topo_obj_laddr( topo, rnonce_obj_id );
    FD_TEST( rnonce_ptr );
    *ctx->rnonce_ss = *rnonce_ptr;
  }

  ctx->keyswitch = NULL;
  if( FD_LIKELY( tile->id_keyswitch_obj_id != ULONG_MAX ) ) {
    ctx->keyswitch = fd_keyswitch_join( fd_topo_obj_laddr( topo, tile->id_keyswitch_obj_id ) );
    FD_TEST( ctx->keyswitch );
  }

  ctx->repair_out.idx    = ULONG_MAX;
  ctx->repair_rserve.idx = ULONG_MAX;
  ctx->repair_net.idx    = ULONG_MAX;
  ctx->sign_out_cnt      = 0UL;
  for( ulong i=0UL; i<FD_REPAIR_SIGN_TILE_MAX; i++ ) ctx->sign_out[ i ].idx = ULONG_MAX;

  for( ulong out_idx=0UL; out_idx<tile->out_cnt; out_idx++ ) {
    fd_topo_link_t const * link   = &topo->links[ tile->out_link_id[ out_idx ] ];
    repair_out_ctx_t *     target = NULL;

    if(      0==strcmp( link->name, "repair_out"    ) ) target = &ctx->repair_out;
    else if( 0==strcmp( link->name, "repair_rserve" ) ) target = &ctx->repair_rserve;
    else if( 0==strcmp( link->name, "repair_net"    ) ) {
      if( ctx->repair_net.idx != ULONG_MAX ) continue;
      target = &ctx->repair_net;
    } else if( 0==strcmp( link->name, "repair_sign" ) ) {
      continue; /* paired below by link kind_id */
    } else {
      FD_LOG_ERR(( "repair tile has unexpected output link: %s", link->name ));
    }

    target->idx    = out_idx;
    target->mem    = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
    target->chunk0 = fd_dcache_compact_chunk0( target->mem, link->dcache );
    target->wmark  = fd_dcache_compact_wmark ( target->mem, link->dcache, link->mtu );
    target->chunk  = target->chunk0;
    target->mtu    = link->mtu;
  }

  FD_TEST( tile->in_cnt <= MAX_IN_LINKS );
  ctx->has_snapin_link = 0;
  for( ulong in_idx=0UL; in_idx<tile->in_cnt; in_idx++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ in_idx ] ];
    ctx->in_links[ in_idx ].sign_idx = ULONG_MAX;

    if(      0==strcmp( link->name, "shred_out"     ) ) ctx->in_kind[ in_idx ] = IN_KIND_SHRED_OUT;
    else if( 0==strcmp( link->name, "shred_repair"  ) ) ctx->in_kind[ in_idx ] = IN_KIND_SHRED_REPAIR;
    else if( 0==strcmp( link->name, "votor_out"     ) ) ctx->in_kind[ in_idx ] = IN_KIND_VOTOR;
    else if( 0==strcmp( link->name, "replay_slot"   ) ) ctx->in_kind[ in_idx ] = IN_KIND_REPLAY_SLOT;
    else if( 0==strcmp( link->name, "replay_repair" ) ) ctx->in_kind[ in_idx ] = IN_KIND_REPLAY_REPAIR;
    else if( 0==strcmp( link->name, "replay_epoch"  ) ) ctx->in_kind[ in_idx ] = IN_KIND_REPLAY_EPOCH;
    else if( 0==strcmp( link->name, "gossip_ciaddr" ) ) ctx->in_kind[ in_idx ] = IN_KIND_GOSSIP;
    else if( 0==strcmp( link->name, "genesi_out"    ) ) ctx->in_kind[ in_idx ] = IN_KIND_GENESI;
    else if( 0==strcmp( link->name, "snapin_manif"  ) ) {
      ctx->in_kind[ in_idx ] = IN_KIND_SNAPIN;
      ctx->has_snapin_link   = 1;
    } else if( 0==strcmp( link->name, "sign_repair" ) ) {
      ctx->in_kind[ in_idx ] = IN_KIND_SIGN;
    } else {
      FD_LOG_ERR(( "repair tile has unexpected input link: %s", link->name ));
    }

    if( link->dcache_obj_id != ULONG_MAX ) {
      ctx->in_links[ in_idx ].mem    = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
      ctx->in_links[ in_idx ].chunk0 = fd_dcache_compact_chunk0( ctx->in_links[ in_idx ].mem, link->dcache );
      ctx->in_links[ in_idx ].wmark  = fd_dcache_compact_wmark ( ctx->in_links[ in_idx ].mem, link->dcache, link->mtu );
      ctx->in_links[ in_idx ].mtu    = link->mtu;
    }
  }

  /* Pair repair_sign[s] and sign_repair[s] links by kind_id s. */
  ctx->sign_out_cnt = cfg.sign_cnt;
  for( ulong s=0UL; s<cfg.sign_cnt; s++ ) {
    ulong out_idx = fd_topo_find_tile_out_link( topo, tile, "repair_sign", s );
    ulong in_idx  = fd_topo_find_tile_in_link ( topo, tile, "sign_repair", s );
    FD_TEST( out_idx != ULONG_MAX && in_idx != ULONG_MAX );

    fd_topo_link_t const * sign_link = &topo->links[ tile->out_link_id[ out_idx ] ];
    FD_TEST( sign_link->mtu >= FD_REPAIR_SIG_SER_MAX );

    repair_out_ctx_t * sout = &ctx->sign_out[ s ];
    sout->idx    = out_idx;
    sout->mem    = topo->workspaces[ topo->objs[ sign_link->dcache_obj_id ].wksp_id ].wksp;
    sout->chunk0 = fd_dcache_compact_chunk0( sout->mem, sign_link->dcache );
    sout->wmark  = fd_dcache_compact_wmark ( sout->mem, sign_link->dcache, sign_link->mtu );
    sout->chunk  = sout->chunk0;
    sout->mtu    = sign_link->mtu;

    ctx->in_links[ in_idx ].sign_idx = s;
  }

  if( FD_UNLIKELY( ctx->repair_out.idx == ULONG_MAX ) ) FD_LOG_ERR(( "Missing repair_out output link" ));
  if( FD_UNLIKELY( ctx->repair_net.idx == ULONG_MAX ) ) FD_LOG_ERR(( "Missing repair_net output link" ));
  if( FD_UNLIKELY( !ctx->sign_out_cnt               ) ) FD_LOG_ERR(( "Missing repair_sign output link" ));

  ctx->repair = fd_repair_join( fd_repair_new( ptrs.repair_mem, cfg.slot_max, cfg.fec_max, cfg.fec_blk_max, ctx->seed ^ 0x1111UL ) );
  FD_TEST( ctx->repair );

  ctx->strat = fd_repair_strat_join( fd_repair_strat_new( ptrs.strat_mem, cfg.peer_max,
                                                          ctx->seed ^ 0x2222UL, &ctx->identity_pubkey,
                                                          ctx->allow_private_address ) );
  FD_TEST( ctx->strat );

  ctx->sched = fd_repair_sched_join( fd_repair_sched_new( ptrs.sched_mem, cfg.timer_per_role, cfg.pend_max,
                                                          cfg.sign_cnt, cfg.sign_depth,
                                                          &ctx->identity_pubkey,
                                                          tile->repair.repair_client_listen_port,
                                                          ctx->seed ^ 0x3333UL ) );
  FD_TEST( ctx->sched );
  fd_repair_sched_set_report_events( ctx->sched, ctx->report_repair_requests );

  ctx->mleaders = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( ptrs.mleaders_mem ) );
  FD_TEST( ctx->mleaders );
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo FD_PARAM_UNUSED,
                          fd_topo_tile_t const * tile FD_PARAM_UNUSED,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  populate_sock_filter_policy_fd_repair_tile( out_cnt, out, (uint)fd_log_private_logfile_fd() );
  return sock_filter_policy_fd_repair_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo FD_PARAM_UNUSED,
                      fd_topo_tile_t const * tile FD_PARAM_UNUSED,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  if( FD_UNLIKELY( out_fds_cnt < 2UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1 != fd_log_private_logfile_fd() ) ) {
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  }
  return out_cnt;
}

#define STEM_BURST (4UL)
#define STEM_LAZY  (128L*3000L)

#define STEM_CALLBACK_CONTEXT_TYPE        fd_repair_tile_t
#define STEM_CALLBACK_CONTEXT_ALIGN       alignof(fd_repair_tile_t)
#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping
#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_NEXT_DEADLINE       next_deadline
#define STEM_CALLBACK_CHECK_CREDIT        check_credit
#define STEM_CALLBACK_AFTER_CREDIT        after_credit
#define STEM_CALLBACK_BEFORE_FRAG         before_frag
#define STEM_CALLBACK_DURING_FRAG         during_frag
#define STEM_CALLBACK_AFTER_FRAG          after_frag

#include "../stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_repair = {
  .name                     = "repair",
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .max_event_sz             = max_event_sz,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
