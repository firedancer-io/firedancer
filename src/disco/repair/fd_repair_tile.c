#define _GNU_SOURCE

#include "../../disco/topo/fd_topo.h"
#include "../../disco/fd_clock_tile.h"
#include <linux/futex.h>
#include "generated/fd_repair_tile_seccomp.h"
#include "../../disco/shred/fd_shred_tile.h"
#include "fd_repair.h"
#include "../../choreo/votor/fd_cert.h"
#include "../../discof/genesis/fd_genesi_tile.h"
#include "../../discof/restore/utils/fd_ssmsg.h"
#include "../../discof/votor/fd_votor_tile.h"
#include "../../discof/replay/fd_replay_tile.h"
#include "../../disco/keyguard/fd_keyload.h"
#include "../../disco/keyguard/fd_keyswitch.h"
#include "../../flamenco/gossip/fd_gossip_message.h"
#include "../../flamenco/leaders/fd_leaders_base.h"
#include "../../flamenco/leaders/fd_multi_epoch_leaders.h"
#include "fd_repair_serde.h"
#include "fd_repair_strat.h"
#include "../../ballet/sha256/fd_sha256.h"
#include "../../ballet/chacha/fd_chacha_rng.h"
#include "../../disco/keyguard/fd_keyguard.h"
#include "../../disco/events/generated/fd_event_gen.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../../disco/net/fd_net_tile.h"
#include "../../disco/shred/fd_rnonce_ss.h"
#include "../../util/net/fd_net_headers.h"
#include "../../util/pod/fd_pod_format.h"
#include "fd_repair_tile.h"

/* timeout: tracks when a repair request has timed out and it's time to
   try again. */

struct timeout {
  long   timeout;   /* ns */
  ulong  slot;
  ulong  blk;       /* blk_pool idx, checked against slot when due */
  uint   fec_idx;   /* FEC index, WINDOW_INDEX only */
  uchar  tag;       /* FD_REPAIR_SERDE_TAG_*, WINDOW_INDEX for any FEC set */
  uchar  attempt;
  ushort last_peer; /* 1+strat slot of the peer last asked, 0 if none */
  uint   rcvd;      /* the FEC set's data_rcvd at the last attempt, UINT_MAX once complete */
  uint   stuck;     /* attempts in a row that brought no new shred */
};
typedef struct timeout timeout_t;
FD_STATIC_ASSERT( FD_REPAIR_STRAT_PEER_MAX<USHORT_MAX, last_peer );

#define PRQ_NAME    timeout_prq
#define PRQ_T       timeout_t
#include "../../util/tmpl/fd_prq.c"

/* pending: an outstanding request we're waiting for to either receive a
   response or get timed out.  one-to-many relationship with timeout
   (there can be many pendings per timeout). */

#define PENDING_TTL ((long)FD_RNONCE_SS_DELTA_MAX<<24) /* a shred reply's nonce stops verifying after this */
#define SIGN_NS     (6500L)                            /* fd_ed25519_sign of a request, test_ed25519 --bench */
#define FEC_SET_P90 (38UL)                             /* p90 fec_set_cnt */

struct pending {
  ulong key;
  ulong next; /* pool next */
  struct {
    ulong prev;
    ulong next;
  } map;
  struct {
    ulong prev;
    ulong next;
  } dlist;
  long        ts;          /* sent timestamp, nanos */
  ulong       slot;
  ulong       blk;         /* blk_pool idx */
  fd_hash_t   dmr;
  fd_pubkey_t peer;        /* id_key of the peer picked */
  uint        fec_idx;     /* FEC index */
  uint        fec_set_cnt; /* the blk's when sent */
  uint        tag;         /* FD_REPAIR_SERDE_TAG_* of the request */
  uint        mask;        /* bit i set while shred i of the FEC set is unanswered, bit 0 for a HIGHEST or ORPHAN; released when all answers arrive */
  uint        answered;    /* shreds matched so far */
  uint        ip4;
  ushort      port;
  uchar       attempt;
  uchar       pick;
  uchar       role;
};
typedef struct pending pending_t;

#define POOL_NAME pending_pool
#define POOL_T    pending_t
#include "../../util/tmpl/fd_pool.c"

#define MAP_NAME                           pending_map
#define MAP_ELE_T                          pending_t
#define MAP_PREV                           map.prev
#define MAP_NEXT                           map.next
#define MAP_MULTI                          1
#define MAP_OPTIMIZE_RANDOM_ACCESS_REMOVAL 1
#include "../../util/tmpl/fd_map_chain.c"

#define DLIST_NAME  pending_dlist
#define DLIST_ELE_T pending_t
#define DLIST_PREV  dlist.prev
#define DLIST_NEXT  dlist.next
#include "../../util/tmpl/fd_dlist.c"

#define SIGN_MAX     (16UL)
#define SIGN_RESERVE (8UL)  /* sign slots only pongs may take */
#define PING_MAX     (4UL)  /* pings per after_credit */

struct sign {
  ulong  next;
  uchar  buf[ FD_REPAIR_SER_MAX ];
  ulong  sz;
  ulong  sig_off; /* where the signature goes in buf */
  uint   saddr;   /* 0 lets the net tile choose */
  uint   daddr;
  ushort dport;   /* net order */
};
typedef struct sign sign_t;
FD_STATIC_ASSERT( FD_REPAIR_PONG_SER_SZ<=FD_REPAIR_SER_MAX,                                       repair_net_mtu );
FD_STATIC_ASSERT( sizeof(fd_ip4_udp_hdrs_t)+sizeof(((sign_t *)0)->buf)==FD_REPAIR_NET_MTU,          repair_net_mtu );
FD_STATIC_ASSERT( FD_REPAIR_NET_MTU<=FD_NET_MTU,                                                  repair_net_mtu );

#define POOL_NAME sign_pool
#define POOL_T    sign_t
#include "../../util/tmpl/fd_pool.c"

#define DEQUE_NAME ping_deque
#define DEQUE_T    fd_pubkey_t
#include "../../util/tmpl/fd_deque_dynamic.c"

#define PING_TTL  (500L*1000000L)   /* a ping is answered this long after we sent its peer a request, Agave's 2*DELTA */
#define BAN_TTL   (10L*1000000000L) /* a peer whose response fails to verify is not picked for this long */
#define STUCK_MAX (3U)              /* attempts with no new shred before a retry leaves the bucket order */
#define NO_PEER   (10L*1000000L)    /* a req with no peer to pick waits this long */

static fd_ed25519_sig_t const sig_null = {0};

#define IN_KIND_GENESIS (0)
#define IN_KIND_SHRED   (1)
#define IN_KIND_SNAP    (2)
#define IN_KIND_VOTOR   (3)
#define IN_KIND_NET     (4)
#define IN_KIND_GOSSIP  (5)
#define IN_KIND_REPLAY  (6)
#define IN_KIND_SIGN    (7)
#define IN_KIND_EPOCH   (8)
#define IN_KIND_SHRED_BAT (9) /* shred_bat, efficient mode: every shred_out message, batched */

struct fd_repair_tile {

  /* Signing */

  fd_pubkey_t      identity_key;
  int              staked;
  fd_keyswitch_t * keyswitch;
  int              halt_signing;
  sign_t *         sign_pool;
  ulong            sign_cnt;
  struct {
    ulong       idx;
    fd_wksp_t * mem;
    ulong       chunk0;
    ulong       wmark;
    ulong       chunk;
    ulong       free;
  } sign[SIGN_MAX];
  uchar sign_buf[FD_ED25519_SIG_SZ];

  /* Catchup */

  ulong     cert_slot0;      /* staked: first cert slot, 0 if none yet */
  ulong     turbine_slot0;   /* unstaked: first turbine slot, 0 if none yet */
  ulong     catchup_slot;    /* highest slot past the window with a verified cert (staked) or signed future shred (unstaked), 0 if none yet */
  ulong     highest_fec_complete_slot; /* highest slot a FEC set completed for off the network, our leader sets excluded: the cluster tip, 0 if none yet */

  /* Snapshot */

  ulong     snapshot_slot;   /* root of the snapshot being loaded, applied at FD_SSMSG_DONE */
  fd_mr32_t snapshot_blk_mr;

  /* Epoch metadata */

  fd_multi_epoch_leaders_t * mleaders;

  /* Repair data structures */

  ulong               seed;
  fd_repair_t *       repair;
  fd_repair_strat_t * strat;

  /* Requests */

  fd_clock_tile_t   clock[1];
  fd_rng_t          rng[1];
  fd_chacha_rng_t   nonce_rng[1];
  fd_rnonce_ss_t    rnonce_ss[1];
  timeout_t *       eager_prq;
  timeout_t *       notar_prq;
  timeout_t *       final_prq;
  pending_t *       pending_pool;
  pending_map_t *   pending_map;
  pending_dlist_t * pending_dlist;

  /* Networking */

  int               allow_private_address;
  int               report_repair_requests;
  fd_pubkey_t *     ping_deque;
  fd_ip4_udp_hdrs_t net_hdr[1];
  ushort            net_id;
  uchar             net_buf[ FD_NET_MTU ];
  fd_shred_base_t   bat_shred[1]; /* a shred_bat shred record as its shred_out message */

  /* Links */

  int in_kind[ FD_TOPO_MAX_TILE_IN_LINKS ];
  struct {
    fd_wksp_t * mem;
    ulong       chunk0;
    ulong       wmark;
    ulong       mtu;
    ulong       sign_idx; /* IN_KIND_SIGN, its sign tile in sign */
  } in[ FD_TOPO_MAX_TILE_IN_LINKS ];
  ulong chunk; /* reliable ins, after_frag */
  fd_replay_message_t replay_buf; /* replay_slot is unreliable */

  ulong       net_out_idx;
  fd_wksp_t * net_out_mem;
  ulong       net_out_chunk0;
  ulong       net_out_wmark;
  ulong       net_out_chunk;

  ulong       replay_out_idx;
  fd_wksp_t * replay_out_mem;
  ulong       replay_out_chunk0;
  ulong       replay_out_wmark;
  ulong       replay_out_chunk;

  ulong       rserve_out_idx;  /* ULONG_MAX if rserve is disabled */
  fd_wksp_t * rserve_out_mem;
  ulong       rserve_out_chunk0;
  ulong       rserve_out_wmark;
  ulong       rserve_out_chunk;

  /* Events */

  fd_event_block_received_t * event;

  /* Metrics */

  struct {
    ulong      pkt_tx;
    ulong      request_tx[ FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID+1U ]; /* by FD_REPAIR_SERDE_TAG_* */
    ulong      ping_tx;
    ulong      slot_highest_repaired;
    ulong      slot_current;
    ulong      fec_delivered;
    ulong      shred_old;
    ulong      shred_rx[ FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_CNT ];
    ulong      meta_rx;
    ulong      meta_malformed;
    ulong      meta_unsolicited;
    ulong      parent_fec_count_ok;
    ulong      parent_fec_count_failed;
    ulong      fec_root_ok;
    ulong      fec_root_failed;
    ulong      replay_root_advanced;
    ulong      replay_missing_fec;
    ulong      ping_malformed;
    ulong      ping_unknown_peer;
    ulong      ping_signature_failed;
    ulong      req_cancelled;
    ulong      req_no_peer;
    ulong      req_no_staked_peer;
    ulong      timeout_deferred[ FD_METRICS_ENUM_TIMEOUT_DEFER_REASON_CNT ];
    ulong      timeout_full;
    ulong      timeout_paused;
    ulong      sign_halted;
    ulong      ping_sign_unavailable;
    ulong      ping_address_mismatch;
    ulong      ping_unsolicited;
    ulong      req_hedged;
    ulong      req_expired;
    ulong      req_stuck_escaped;
    ulong      req_late_attempt;
    ulong      peer_byid_banned;
    ulong      byid_expired;
    fd_histf_t response_latency[ 1 ];
    fd_histf_t retry_delay[ 1 ];
    fd_histf_t escape_hedge[ 1 ];
  } metrics[ 1 ];
};
typedef struct fd_repair_tile fd_repair_tile_t;

/* push_timeout inserts req into its blk's role's timeout_prq.  A full
   timeout_prq drops it and rewinds the blk, back into its blk_treap,
   so the work is discovered again. */

static void
push_timeout( fd_repair_tile_t * ctx,
              fd_repair_blk_t *  blk,
              timeout_t const *  req ) {
  fd_repair_slot_meta_t const * meta = fd_repair_slot_meta( ctx->repair, blk->slot );
  ulong                         idx  = fd_repair_blk_pool_idx( ctx->repair->blk_pool, blk );
  timeout_t *                   prq  = meta->final_blk_idx==idx ? ctx->final_prq : meta->notar_blk_idx==idx ? ctx->notar_prq : ctx->eager_prq;
  if( FD_LIKELY( timeout_prq_cnt( prq )<timeout_prq_max( prq ) ) ) {
    timeout_prq_insert( prq, req );
    return;
  }
  ctx->metrics->timeout_full++;
  if( FD_LIKELY( req->tag==FD_REPAIR_SERDE_TAG_WINDOW_INDEX ) ) blk->wait_fec_cnt = fd_uint_min( blk->wait_fec_cnt, req->fec_idx );
  blk->meta_req    = ( blk->meta_req    && req->tag!=FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT );
  blk->highest_req = ( blk->highest_req && req->tag!=FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX      );
  blk->orphan_req  = ( blk->orphan_req  && req->tag!=FD_REPAIR_SERDE_TAG_ORPHAN                    );
  fd_repair_blk_treap_insert( ctx->repair, blk );
}

/* poll_timeout polls for one or more requests that have timed out. */

static fd_repair_blk_t *
poll_timeout( fd_repair_tile_t * ctx,
              long               now,
              timeout_t *        out ) {
  timeout_t * prqs[3] = { ctx->final_prq, ctx->notar_prq, ctx->eager_prq };
  for( ulong c=0UL; c<3; c++ ) {
    timeout_t * prq = prqs[ c ];
    while( timeout_prq_cnt( prq ) && prq[ 0 ].timeout<=now ) {
      timeout_t req = prq[ 0 ];
      timeout_prq_remove_min( prq );

      if( FD_UNLIKELY( req.slot <= ctx->repair->root ) ) continue;
      fd_repair_blk_t * blk = fd_repair_blk_map_ele_query( ctx->repair->blk_map, &req.slot, NULL, ctx->repair->blk_pool );
      while( blk && fd_repair_blk_pool_idx( ctx->repair->blk_pool, blk )!=req.blk ) blk = (fd_repair_blk_t *)fd_repair_blk_map_ele_next_const( blk, NULL, ctx->repair->blk_pool ); /* the req outlived its blk */
      if( FD_UNLIKELY( !blk ) ) { ctx->metrics->req_cancelled++; continue; }
      if( FD_UNLIKELY( blk->hard_dead ) ) { ctx->metrics->req_cancelled++; continue; } /* agave rejects it, never repaired */

      fd_repair_slot_meta_t const * meta = fd_repair_slot_meta( ctx->repair, blk->slot );
      if( FD_UNLIKELY( meta->final_blk_idx!=req.blk && meta->notar_blk_idx!=req.blk && meta->eager_blk_idx==req.blk && !blk->eager ) ) { ctx->metrics->req_cancelled++; continue; } /* the slot's eager blk, never repaired */
      fd_repair_fec_t const * fec = fd_repair_fec_pool_ele_const( ctx->repair->fec_pool, fd_ulong_if( req.tag==FD_REPAIR_SERDE_TAG_WINDOW_INDEX, blk->fecs[ req.fec_idx ], fd_repair_fec_pool_idx_null( ctx->repair->fec_pool ) ) );
      if( FD_UNLIKELY( req.tag==FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT && blk->parent_slot!=ULONG_MAX                   ) ) { ctx->metrics->req_cancelled++; continue; }
      if( FD_UNLIKELY( req.tag==FD_REPAIR_SERDE_TAG_WINDOW_INDEX             && fec && fec->fec_complete                          ) ) { ctx->metrics->req_cancelled++; continue; }
      if( FD_UNLIKELY( req.tag==FD_REPAIR_SERDE_TAG_WINDOW_INDEX             && !blk->eager && req.fec_idx>=blk->cmpl_fec_cnt ) ) { ctx->metrics->req_cancelled++; continue; } /* of a freed blk whose pool idx was reused */
      if( FD_UNLIKELY( req.tag==FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX     && blk->cmpl_fec_cnt                             ) ) { ctx->metrics->req_cancelled++; continue; }
      fd_repair_blk_t const * parent = fd_repair_blk_pool_ele_const( ctx->repair->blk_pool, blk->parent );
      if( FD_UNLIKELY( req.tag==FD_REPAIR_SERDE_TAG_ORPHAN && ( blk->parent_slot<=ctx->repair->root || ( parent && parent->parent_slot!=ULONG_MAX ) ) ) ) { blk->orphan_req = 0; ctx->metrics->req_cancelled++; continue; } /* its ancestry showed up, died with the root, or a lower blk asks */
      long eager_delta = fd_repair_strat_eager_ns( ctx->strat, fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, blk->slot ) );
      if( FD_UNLIKELY( req.tag==FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX     && blk->eager_ts+eager_delta>now                  ) ) { /* turbine is not quiet yet */
        ctx->metrics->timeout_deferred[ FD_METRICS_ENUM_TIMEOUT_DEFER_REASON_V_TURBINE_ACTIVE_IDX ]++;
        req.timeout = blk->eager_ts+eager_delta;
        push_timeout( ctx, blk, &req );
        continue;
      }
      *out = req;
      return blk;
    }
  }
  return NULL;
}

/* discover new requests translating repair treaps => repair requests. */

static void
discover( fd_repair_tile_t * ctx,
          fd_repair_blk_t *  blk,
          long               now ) {
  fd_repair_slot_meta_t const * meta = fd_repair_slot_meta( ctx->repair, blk->slot );
  ulong                         idx  = fd_repair_blk_pool_idx( ctx->repair->blk_pool, blk );
  if( FD_UNLIKELY( blk->slot<=ctx->repair->root ) ) return;
  if( FD_UNLIKELY( meta->final_blk_idx!=idx && meta->notar_blk_idx!=idx && meta->eager_blk_idx==idx && !blk->eager ) ) return; /* the slot's eager blk, never repaired */

  int       eager       = blk->eager;
  long      eager_delta = fd_repair_strat_eager_ns( ctx->strat, fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, blk->slot ) );
  timeout_t req         = { .slot = blk->slot, .blk = fd_repair_blk_pool_idx( ctx->repair->blk_pool, blk ) };

  if( FD_UNLIKELY( !eager && blk->parent_slot==ULONG_MAX && blk->meta_req ) ) return;
  if( FD_UNLIKELY( !eager && blk->parent_slot==ULONG_MAX ) ) {
    blk->meta_req = 1;
    req.tag       = FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT;
    req.timeout   = now;
    push_timeout( ctx, blk, &req );
    return;
  }

  fd_repair_blk_t const * parent      = fd_repair_blk_pool_ele_const( ctx->repair->blk_pool, blk->parent );
  int                     orphan_root = !parent || parent->parent_slot==ULONG_MAX; /* the root of its disconnected subtree, the blks under it wait on it */
  int                     orphaned    = orphan_root && !blk->orphan_req && blk->parent_slot!=ULONG_MAX && blk->parent_slot>ctx->repair->root && memcmp( &blk->parent_dmr, &hash_null, sizeof(fd_mr32_t) ) && !( eager && meta->invalidated );
  if( FD_UNLIKELY( orphaned ) ) {
    blk->orphan_req = 1;
    req.tag         = FD_REPAIR_SERDE_TAG_ORPHAN; /* its ancestry is unknown, learn up to 11 of it in one reply */
    req.timeout     = fd_long_if( eager, blk->eager_ts+eager_delta, now ); /* an eager blk's parent may still be on turbine */
    push_timeout( ctx, blk, &req );
  }

  if( FD_UNLIKELY( eager && !blk->cmpl_fec_cnt && !blk->highest_req ) ) {
    blk->highest_req = 1;
    req.tag          = FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX;
    req.timeout      = blk->eager_ts+eager_delta;
    push_timeout( ctx, blk, &req );
  }

  timeout_t * prq          = meta->final_blk_idx==idx ? ctx->final_prq : meta->notar_blk_idx==idx ? ctx->notar_prq : ctx->eager_prq;
  uint        cmpl_fec_cnt = fd_uint_if( !!blk->cmpl_fec_cnt, blk->cmpl_fec_cnt, fd_uint_if( eager, blk->rcvd_fec_cnt, 0U ) );
  uint        fec_idx      = blk->wait_fec_cnt;
  for( ; fec_idx<cmpl_fec_cnt && timeout_prq_cnt( prq )<timeout_prq_max( prq ); fec_idx++ ) {
    fd_repair_fec_t const * fec = fd_repair_fec_pool_ele_const( ctx->repair->fec_pool, blk->fecs[ fec_idx ] );
    if( FD_LIKELY( fec && fec->fec_complete ) ) continue;
    req.tag     = FD_REPAIR_SERDE_TAG_WINDOW_INDEX;
    req.fec_idx = fec_idx;
    req.timeout = fd_long_if( eager, ( fec ? fec->first_ts : blk->eager_ts )+eager_delta, now ); /* a partial set waits from its first shred, a missing one from the last set turbine showed */
    push_timeout( ctx, blk, &req );
  }
  blk->wait_fec_cnt = fec_idx;
  if( FD_LIKELY( timeout_prq_cnt( prq )<timeout_prq_max( prq ) ) ) return;
  int paused = fd_repair_blk_treap_insert( ctx->repair, blk ); /* timeout_prq filled up, resume later */
  ctx->metrics->timeout_paused += (ulong)paused;
}

FD_STATIC_ASSERT( FD_FEC_BLK_MAX<=FD_EVENT_BLOCK_RECEIVED_FEC_SETS_MAX, block_received_fec_sets );

static void
report_block_received( void *                  ctx_,
                       fd_repair_blk_t const * blk ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;
  fd_repair_tile_t *      ctx       = (fd_repair_tile_t *)ctx_;
  uint                    fec_cnt   = fd_uint_if( !!blk->cmpl_fec_cnt, blk->cmpl_fec_cnt, blk->rcvd_fec_cnt ); /* an incomplete blk reports what it received */
  fd_repair_fec_t const * last      = fd_repair_fec_pool_ele_const( ctx->repair->fec_pool, fec_cnt ? blk->fecs[ fec_cnt-1U ] : fd_repair_fec_pool_idx_null( ctx->repair->fec_pool ) );
  int                     is_leader = last && last->is_leader;
  int                     is_known  = fd_repair_slot_meta( ctx->repair, blk->slot )->eager_blk_idx!=fd_repair_blk_pool_idx( ctx->repair->blk_pool, blk );
  fd_event_block_received_t * ev =  ctx->event;
  fd_memset( ev, 0, FD_EVENT_BLOCK_RECEIVED_PREFIX_SZ );
  ev->slot             = blk->slot;
  ev->parent_slot      = blk->parent_slot;
  ev->cancelled        = !!blk->telemetry.cancelled_reason;
  ev->cancelled_reason = fd_int_if( !!blk->telemetry.cancelled_reason, blk->telemetry.cancelled_reason, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_NOT_CANCELLED );
  ev->cancelled_time   = fd_ulong_if( ev->cancelled, (ulong)blk->telemetry.cancelled_ts, 0UL );
  ev->notarized        = is_known && !is_leader;
  ev->is_leader        = is_leader;
  ev->caught_up        = fd_ulong_max( ctx->metrics->slot_current, ctx->catchup_slot )<=ctx->metrics->slot_highest_repaired+4UL;
  ev->fec_set_count    = blk->cmpl_fec_cnt;
  ev->slot_complete    = !!blk->cmpl_fec_cnt;
  ev->equivocation_detected_shred  = blk->telemetry.cancelled_reason==FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH;
  ev->last_completed_fec_set_index = blk->telemetry.last_cmpl_fec_idx;
  ev->last_shred_received_time     = (ulong)blk->telemetry.last_shred_ts;
  ev->turbine_shred_received       = blk->telemetry.turbine_shred_cnt;
  ev->repair_shred_received        = blk->telemetry.repair_shred_cnt;
  ev->recovered_shred_count        = blk->telemetry.recovered_shred_cnt;
  if( FD_LIKELY( !is_leader ) ) { /* our own blocks are never repaired */
    ev->repair_request_window_count             = blk->telemetry.req_window_cnt;
    ev->repair_request_highest_window_count     = blk->telemetry.req_highest_cnt;
    ev->repair_request_orphan_count             = blk->telemetry.req_orphan_cnt;
    ev->repair_request_shred_for_block_id_count = blk->telemetry.req_shred_bid_cnt;
    ev->repair_request_parent_fec_count         = blk->telemetry.req_parent_cnt;
    ev->repair_request_fec_root_count           = blk->telemetry.req_fec_root_cnt;
    ev->first_repair_request_time               = (ulong)blk->telemetry.first_req_ts;
    ev->repair_shred_responses_received         = blk->telemetry.shred_res_cnt;
    ev->parent_fec_count_responses_received     = blk->telemetry.parent_res_cnt;
    ev->fec_root_responses_received             = blk->telemetry.fec_root_res_cnt;
    ev->last_repair_received_time               = (ulong)blk->telemetry.last_shred_res_ts;
    ev->first_meta_received_time                = (ulong)blk->telemetry.first_meta_res_ts;
  }
  memcpy( ev->block_id,        blk->dmr.uc,           sizeof(fd_mr32_t) );
  memcpy( ev->parent_block_id, blk->parent_dmr.uc, sizeof(fd_mr32_t) );
  ev->fec_sets_cnt = fd_ulong_min( fec_cnt, FD_EVENT_BLOCK_RECEIVED_FEC_SETS_MAX );
  for( ulong k=0UL; k<ev->fec_sets_cnt; k++ ) {
    fd_repair_fec_t const *              fec = fd_repair_fec_pool_ele_const( ctx->repair->fec_pool, blk->fecs[ k ] );
    fd_event_block_received_fec_sets_t * f   = &ev->fec_sets[ k ];
    fd_memset( f, 0, sizeof(fd_event_block_received_fec_sets_t) );
    if( FD_UNLIKELY( !fec ) ) continue; /* an incomplete blk can miss FEC sets */
    if( FD_LIKELY( fec->fec_complete ) ) memcpy( f->merkle_root, fec->mr.mr32.uc, sizeof(fd_mr32_t) ); /* only the 20-byte key is known before */
    f->index                      = (uint)k*FD_FEC_SHRED_CNT;
    f->data_shreds_received_mask   = fd_uint_if( fec->fec_complete, fec->data_rcvd, 0U );
    f->parity_shreds_received_mask = fec->parity_rcvd;
    f->repair_shreds_received_mask = fec->repair_rcvd;
    f->first_shred_received_time  = (ulong)fec->first_ts;
    f->completed_time             = (ulong)fec->cmpl_ts;
    f->final_shred_source         = fec->is_leader     ? FD_EVENT_BLOCK_RECEIVED_FEC_SETS_FINAL_SHRED_SOURCE_LEADER  :
                                    !fec->fec_complete ? 0                                                           :
                                    !fec->data_rcvd    ? 0                                                           :
                                    fec->repair_rcvd   ? FD_EVENT_BLOCK_RECEIVED_FEC_SETS_FINAL_SHRED_SOURCE_REPAIR  :
                                                         FD_EVENT_BLOCK_RECEIVED_FEC_SETS_FINAL_SHRED_SOURCE_TURBINE;
    ev->first_shred_received_time = fd_ulong_if( fec->first_ts && ( !ev->first_shred_received_time || (ulong)fec->first_ts<ev->first_shred_received_time ), (ulong)fec->first_ts, ev->first_shred_received_time );
  }
  fd_event_report_block_received( ev );
}

static void
report_repair_request( fd_repair_tile_t * ctx,
                       pending_t const *  pending,
                       uint               bit_idx,
                       long               res_ts,
                       int                outcome,
                       int                ban ) {
  if( FD_LIKELY( !ctx->report_repair_requests || !fd_event_tl ) ) return;
  fd_repair_strat_peer_t const * peer = fd_repair_strat_query( ctx->strat, &pending->peer );
  fd_event_repair_request_t      ev   = {0};
  memcpy( ev.peer_identity, pending->peer.uc, sizeof(fd_pubkey_t) );
  if( FD_LIKELY( pending->ip4 ) ) {
    FD_STORE( ushort, ev.peer_ip+10, (ushort)0xffff );
    FD_STORE( uint,   ev.peer_ip+12, pending->ip4 );
  }
  switch( pending->tag ) {
  case FD_REPAIR_SERDE_TAG_WINDOW_INDEX:              ev.type = FD_EVENT_REPAIR_REQUEST_TYPE_WINDOW_INDEX;              break;
  case FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX:      ev.type = FD_EVENT_REPAIR_REQUEST_TYPE_HIGHEST_WINDOW_INDEX;      break;
  case FD_REPAIR_SERDE_TAG_ORPHAN:                    ev.type = FD_EVENT_REPAIR_REQUEST_TYPE_ORPHAN;                    break;
  case FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT:  ev.type = FD_EVENT_REPAIR_REQUEST_TYPE_PARENT_AND_FEC_SET_COUNT;  break;
  case FD_REPAIR_SERDE_TAG_FEC_SET_ROOT:              ev.type = FD_EVENT_REPAIR_REQUEST_TYPE_FEC_SET_ROOT;              break;
  case FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID: ev.type = FD_EVENT_REPAIR_REQUEST_TYPE_WINDOW_INDEX_FOR_BLOCK_ID; break;
  default: FD_LOG_CRIT(( "unhandled request tag %u", pending->tag ));
  }
  int fec = pending->tag==FD_REPAIR_SERDE_TAG_WINDOW_INDEX || pending->tag==FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID || pending->tag==FD_REPAIR_SERDE_TAG_FEC_SET_ROOT || pending->tag==FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX;
  memcpy( ev.block_id, pending->dmr.uc, sizeof(fd_mr32_t) );
  ev.peer_port     = pending->port;
  ev.peer_rank     = peer && (ulong)( peer-ctx->strat->cur.peers )<ctx->strat->staked_cnt ? (ushort)( peer-ctx->strat->cur.peers ) : USHORT_MAX;
  ev.slot          = pending->slot;
  ev.shred_idx     = fd_uint_if( fec, pending->fec_idx*FD_FEC_SHRED_CNT+bit_idx, 0U );
  ev.req_time      = (ulong)pending->ts;
  ev.res_time      = (ulong)res_ts;
  ev.outcome       = outcome;
  ev.ban           = ban;
  ev.attempt       = pending->attempt;
  ev.pick          = pending->pick;
  ev.role          = pending->role;
  fd_event_report_repair_request( &ev );
}


static inline void
handle_shred( fd_repair_tile_t * ctx,
              ulong              sig,
              uchar const *      chunk,
              long               rx_ts ) {
  if( FD_UNLIKELY( fd_shred_sig_src( sig )==SHRED_SIG_FEC_EVICTED ) ) {
    fd_fec_evicted_t const * evicted = (fd_fec_evicted_t const *)fd_type_pun_const( chunk );
    if( FD_UNLIKELY( evicted->slot<=ctx->repair->root || evicted->slot>=ctx->repair->root+ctx->repair->slot_max ) ) return; /* outside the window */
    if( FD_UNLIKELY( evicted->fec_set_idx>=ctx->repair->fec_blk_max*FD_FEC_SHRED_CNT ) ) return;
    fd_mr_t key; memcpy( key.mr32.uc, evicted->merkle_root.uc, sizeof(fd_mr32_t) );
    fd_repair_fec_evicted( ctx->repair, evicted->slot, evicted->fec_set_idx, &key );
    return;
  }

  ulong slot = ((fd_shred_base_t const *)fd_type_pun_const( chunk ))->shred.slot; /* complete and shred messages share the header position */
  ctx->metrics->shred_old          += (ulong)( slot<=ctx->repair->root && fd_shred_sig_src( sig )<=SHRED_SIG_SRC_BAD_REPAIR );
  ctx->metrics->slot_current        = fd_ulong_if( slot>ctx->repair->root && fd_shred_sig_src( sig )<=SHRED_SIG_SRC_BAD_REPAIR, fd_ulong_max( ctx->metrics->slot_current, slot ), ctx->metrics->slot_current );
  int turbine_first = slot>ctx->repair->root && slot<ctx->repair->root+ctx->repair->slot_max && fd_shred_sig_src( sig )==SHRED_SIG_SRC_TURBINE && !ctx->turbine_slot0;
  ctx->turbine_slot0 = fd_ulong_if( turbine_first, slot, ctx->turbine_slot0 );
  if( FD_UNLIKELY( slot<=ctx->repair->root || slot>=ctx->repair->root+ctx->repair->slot_max ) ) return; /* outside the window */

  if( FD_UNLIKELY( turbine_first && !ctx->staked ) ) fd_repair_slot_catchup( ctx->repair, slot ); /* unstaked has no certs, turbine is untrusted so staked never does this */

  switch( fd_shred_sig_src( sig ) ) {
  case SHRED_SIG_FEC_COMPLETE:
  case SHRED_SIG_FEC_COMPLETE_LEADER:
  case SHRED_SIG_FEC_COMPLETE_AGAIN: {
    fd_fec_complete_t const * complete = (fd_fec_complete_t const *)fd_type_pun_const( chunk );
    fd_shred_t const *        shred    = &complete->last_shred_hdr;

    ctx->highest_fec_complete_slot = fd_ulong_max( ctx->highest_fec_complete_slot, shred->slot );
    if( FD_UNLIKELY( shred->idx>=ctx->repair->fec_blk_max*FD_FEC_SHRED_CNT                           ) ) return;
    if( FD_UNLIKELY( !shred->data.parent_off || shred->data.parent_off>shred->slot-ctx->repair->root ) ) return; /* parent is the slot itself, or below the root */

    fd_block_header_t const *  block_header  = complete->is_block_header  ? &complete->block_marker.block_header  : NULL;
    fd_update_parent_t const * update_parent = complete->is_update_parent ? &complete->block_marker.update_parent : NULL;

    fd_repair_fec_t const * fec = fd_repair_fec_complete( ctx->repair, shred, fd_type_pun_const( &complete->merkle_root ), block_header, update_parent, sig==SHRED_SIG_FEC_COMPLETE_LEADER, (uint)complete->turbine_shred_cnt, (uint)complete->repair_shred_cnt, (uint)complete->reconstructed_shred_cnt, complete->data_shred_rcvd, complete->parity_shred_rcvd, complete->repair_data_rcvd, rx_ts );
    if( FD_UNLIKELY( sig!=SHRED_SIG_FEC_COMPLETE || !fec || !fec->first_ts ) ) break; /* a first completion from the network */

    fd_repair_strat_turbine_done( ctx->strat, fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, shred->slot ), rx_ts-fec->first_ts );
    break;
  }
  case SHRED_SIG_SRC_TURBINE:
  case SHRED_SIG_SRC_LEADER:
  case SHRED_SIG_SRC_RECONSTRUCTED:
  case SHRED_SIG_SRC_REPAIR:
  case SHRED_SIG_SRC_BAD_REPAIR: {
    fd_shred_base_t const * msg   = (fd_shred_base_t const *)fd_type_pun_const( chunk );
    fd_shred_t const *      shred = &msg->shred;
    long                    now   = fd_clock_tile_now( ctx->clock );

    if( FD_UNLIKELY( fd_shred_sig_res( sig )==SHRED_SIG_RESULT_EQVOC ) ) {
      ctx->metrics->shred_rx[ FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_EQVOC_IDX ] += (ulong)( fd_shred_sig_src( sig )==SHRED_SIG_SRC_REPAIR || fd_shred_sig_src( sig )==SHRED_SIG_SRC_BAD_REPAIR );
      fd_repair_slot_invalidated( ctx->repair, shred->slot, FD_EVENT_BLOCK_RECEIVED_CANCELLED_REASON_MERKLE_ROOT_MISMATCH, now );
      return;
    }

    if( FD_UNLIKELY( !fd_shred_is_data( fd_shred_type( shred->variant ) ) ) ) return;
    if( FD_UNLIKELY( shred->idx>=ctx->repair->fec_blk_max*FD_FEC_SHRED_CNT ) ) return;

    /* A repair shred answers the request whose nonce it carries: the
       first one ends that request's pick, the last one ends the
       request.  A HighestWindowIndex answer that does not complete the
       slot arrives as BAD_REPAIR. */

    int         normal  = fd_rnonce_ss_normal_repair( msg->rnonce );
    int         reply   = fd_shred_sig_src( sig )==SHRED_SIG_SRC_REPAIR || fd_shred_sig_src( sig )==SHRED_SIG_SRC_BAD_REPAIR;
    ulong       key     = (ulong)(uint)slot<<32 | fd_uint_if( normal, shred->idx/FD_FEC_SHRED_CNT, (uint)ctx->repair->fec_blk_max );
    uint        bit     = fd_uint_if( normal, 1U<<( shred->idx%FD_FEC_SHRED_CNT ), 1U );
    pending_t * pending = reply ? pending_map_ele_query( ctx->pending_map, &key, NULL, ctx->pending_pool ) : NULL;
    for( ; pending; pending = (pending_t *)pending_map_ele_next_const( pending, NULL, ctx->pending_pool ) ) {
      if( FD_UNLIKELY( !( pending->mask & bit ) ) ) continue; /* already answered, or not asked of this request */
      if( FD_LIKELY( fd_rnonce_ss_compute( ctx->rnonce_ss, normal, slot, shred->idx, pending->ts )!=msg->rnonce ) ) continue;
      if( FD_LIKELY( !pending->answered ) ) { /* rtt to the shred tile's network rx, not to this tile's turn at the frag */
        long rtt = fd_long_max( rx_ts-pending->ts, 1L );
        fd_repair_strat_request_done( ctx->strat, &pending->peer, rtt, pending->tag==FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID );
        fd_histf_sample( ctx->metrics->response_latency, (ulong)rtt );
      }
      pending->mask &= ~bit;
      pending->answered++;
      report_repair_request( ctx, pending, (uint)fd_uint_find_lsb( bit ), rx_ts, FD_EVENT_REPAIR_REQUEST_OUTCOME_ANSWERED, FD_EVENT_REPAIR_REQUEST_BAN_NONE );
      ctx->metrics->shred_rx[ fd_ulong_if( pending->tag==FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID, FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_FOR_BLOCK_ID_IDX, FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_SLOT_INDEX_IDX ) ]++;
      fd_repair_blk_t * blk = fd_repair_blk_map_ele_query( ctx->repair->blk_map, &pending->slot, NULL, ctx->repair->blk_pool );
      while( blk && memcmp( &blk->dmr, &pending->dmr, sizeof(fd_mr32_t) ) ) blk = (fd_repair_blk_t *)fd_repair_blk_map_ele_next_const( blk, NULL, ctx->repair->blk_pool ); /* not by pending->blk, it may be freed or reused, and a notar blk lives on as eager after dedup */
      if( FD_LIKELY( blk && ( pending->tag==FD_REPAIR_SERDE_TAG_WINDOW_INDEX || pending->tag==FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID ) ) ) {
        blk->telemetry.shred_res_cnt++;
        blk->telemetry.last_shred_res_ts = rx_ts;
      }
      if( FD_LIKELY( !pending->mask ) ) { /* every shred answered */
        pending_map_ele_remove_fast( ctx->pending_map,   pending, ctx->pending_pool );
        pending_dlist_ele_remove   ( ctx->pending_dlist, pending, ctx->pending_pool );
        pending_pool_ele_release   ( ctx->pending_pool,  pending );
      }
      break;
    }
    ctx->metrics->shred_rx[ FD_METRICS_ENUM_SHRED_RESPONSE_MATCH_RESULT_V_UNMATCHED_IDX ] += (ulong)( reply && !pending );

    if( FD_UNLIKELY( !shred->data.parent_off || shred->data.parent_off>shred->slot-ctx->repair->root ) ) return; /* parent is the slot itself, or below the root */

    fd_repair_shred_insert( ctx->repair, shred, fd_type_pun_const( &msg->merkle_root ), rx_ts );
    break;
  }
  default: FD_LOG_ERR(( "unhandled shred sig src %u", fd_shred_sig_src( sig ) ));
  }
}

static void
handle_snapshot( fd_repair_tile_t * ctx,
                 ulong              sig,
                 uchar const *      chunk ) {
  switch( fd_ssmsg_sig_message( sig ) ) {
  case FD_SSMSG_MANIFEST_FULL:
  case FD_SSMSG_MANIFEST_INCREMENTAL: {
    fd_snapshot_manifest_t const * manifest = (fd_snapshot_manifest_t const *)fd_type_pun_const( chunk );
    ctx->snapshot_slot = manifest->slot;
    memcpy( ctx->snapshot_blk_mr.uc, manifest->block_id, sizeof(fd_mr32_t) );
    break;
  }
  case FD_SSMSG_DONE:
    fd_repair_init( ctx->repair, ctx->snapshot_slot, &ctx->snapshot_blk_mr, report_block_received, ctx );
    break;
  default:
    FD_LOG_ERR(( "unexpected snapshot message %lu", fd_ssmsg_sig_message( sig ) ));
  }
}

static inline void
handle_votor( fd_repair_tile_t * ctx,
              ulong              sig,
              uchar const *      chunk ) {
  fd_votor_msg_t const * msg = (fd_votor_msg_t const *)fd_type_pun_const( chunk );
  long                   now = fd_clock_tile_now( ctx->clock );

  switch( sig ) {
  case FD_VOTOR_SIG_CERTED: {
    fd_votor_certed_t const * certed = &msg->certed;
    if( FD_UNLIKELY( certed->slot<=ctx->repair->root || certed->slot>=ctx->repair->root+ctx->repair->slot_max ) ) return; /* outside the window */
    if( FD_UNLIKELY( ctx->staked && !ctx->cert_slot0 ) ) {
      ctx->cert_slot0 = certed->slot;
      fd_repair_slot_catchup( ctx->repair, certed->slot );
    }
    switch( certed->kind ) {
    case FD_CERT_KIND_FINAL:
    case FD_CERT_KIND_FAST_FINAL:     fd_repair_blk_finalized( ctx->repair, certed->slot, fd_type_pun_const( &certed->block_id ), now ); break;
    case FD_CERT_KIND_NOTAR:          fd_repair_blk_notarized( ctx->repair, certed->slot, fd_type_pun_const( &certed->block_id ) ); break;
    case FD_CERT_KIND_NOTAR_FALLBACK: break;
    case FD_CERT_KIND_SKIP:           break; /* a skip cert alone is not final, see fd_repair_slot_skipped */
    default: FD_LOG_ERR(( "unhandled cert kind %u", certed->kind ));
    }
    break;
  }
  case FD_VOTOR_SIG_REPAIR: {
    ulong slot = msg->repair.slot;
    if( FD_UNLIKELY( slot<=ctx->repair->root ) ) return;
    if( FD_UNLIKELY( slot>=ctx->repair->root+ctx->repair->slot_max ) ) {
      if( FD_UNLIKELY( !ctx->staked || slot<=ctx->catchup_slot ) ) return;
      ctx->catchup_slot = slot;
      fd_repair_slot_catchup( ctx->repair, ctx->repair->root+ctx->repair->slot_max );
      return;
    }
    fd_repair_blk_notarized( ctx->repair, slot, fd_type_pun_const( &msg->repair.block_id ) );
    break;
  }
  case FD_VOTOR_SIG_QUORUM: {
    ulong slot = msg->quorum.slot;
    if( FD_UNLIKELY( slot<=ctx->repair->root || slot>=ctx->repair->root+ctx->repair->slot_max ) ) return; /* outside the window */
    switch( msg->quorum.kind ) {
    case FD_VOTOR_QUORUM_KIND_SAFE_TO_NOTAR:        break; /* replay already has the block */
    case FD_VOTOR_QUORUM_KIND_IMPLICITLY_FINALIZED: fd_repair_blk_finalized( ctx->repair, slot, fd_type_pun_const( &msg->quorum.block_id ), now ); break;
    case FD_VOTOR_QUORUM_KIND_IMPLICITLY_SKIPPED:   fd_repair_slot_skipped ( ctx->repair, slot );                        break;
    default: FD_LOG_ERR(( "unhandled quorum kind %u", msg->quorum.kind ));
    }
    break;
  }
  default: FD_LOG_ERR(( "unhandled votor sig %lu", sig ));
  }
}

static inline void
handle_replay( fd_repair_tile_t * ctx,
               ulong              sig,
               uchar const *      chunk ) {
  switch( sig ) {
  case REPLAY_SIG_ROOT_ADVANCED: {
    fd_replay_root_advanced_t const * root = (fd_replay_root_advanced_t const *)fd_type_pun_const( chunk );
    ctx->metrics->replay_root_advanced++;
    if( FD_UNLIKELY( root->slot<=ctx->repair->root ) ) return;
    fd_repair_root_advanced( ctx->repair, root->slot, fd_type_pun_const( &root->block_id ) );
    if( FD_UNLIKELY( ctx->catchup_slot>ctx->repair->root ) ) fd_repair_slot_catchup( ctx->repair, fd_ulong_min( ctx->catchup_slot+1UL, ctx->repair->root+ctx->repair->slot_max ) );
    break;
  }
  case REPLAY_SIG_SLOT_DEAD: {
    fd_replay_slot_dead_t const * dead = (fd_replay_slot_dead_t const *)fd_type_pun_const( chunk );
    if( FD_UNLIKELY( dead->slot<=ctx->repair->root ) ) return;
    fd_repair_blk_dead( ctx->repair, dead->slot, fd_type_pun_const( &dead->block_id ), dead->latest_fec_idx );
    break;
  }
  case REPLAY_SIG_MISSING_FEC:
    ctx->metrics->replay_missing_fec++;
    ctx->repair->reconsume = 1;
    break;
  default: FD_LOG_ERR(( "unhandled replay sig %lu", sig ));
  }
}

static void
handle_gossip( fd_repair_tile_t *                 ctx,
               ulong                              sig,
               fd_gossip_update_message_t const * msg ) {

  fd_pubkey_t id_key;
  memcpy( id_key.uc, msg->origin, sizeof(fd_pubkey_t) );

  switch( sig ) {
  case FD_GOSSIP_UPDATE_TAG_CONTACT_INFO: {
    fd_gossip_socket_t const * socket = &msg->contact_info->value->sockets[FD_GOSSIP_CONTACT_INFO_SOCKET_SERVE_REPAIR];
    uint                       ip4    = fd_uint_if( !socket->is_ipv6, socket->ip4, 0U );
    ushort                     port   = fd_ushort_bswap( socket->port );
    if( FD_UNLIKELY( fd_pubkey_eq( &id_key, &ctx->identity_key ) || !ip4 || !port || fd_ip4_addr_is_mcast( ip4 ) || ( !ctx->allow_private_address && !fd_ip4_addr_is_public( ip4 ) ) ) ) {
      fd_repair_strat_contact_info_removed( ctx->strat, &id_key );
      return;
    }

    fd_repair_strat_contact_info_updated( ctx->strat, &id_key, ip4, port );
    fd_repair_strat_peer_t const * peer = fd_repair_strat_query( ctx->strat, &id_key );
    if( FD_UNLIKELY( peer && !peer->ping_ts && !ping_deque_full( ctx->ping_deque ) ) ) ping_deque_push_tail( ctx->ping_deque, id_key ); /* new address */
    break;
  }
  case FD_GOSSIP_UPDATE_TAG_CONTACT_INFO_REMOVE:
    fd_repair_strat_contact_info_removed( ctx->strat, &id_key );
    break;
  default:
    FD_LOG_ERR(( "unexpected gossip sig %lu", sig ));
  }
}

/* Only answer a ping if it comes from the address of a peer we sent a
   request to in the last PING_TTL. */

static void
handle_ping( fd_repair_tile_t *   ctx,
             fd_stem_context_t *  stem,
             uchar const *        data,
             ulong                data_sz,
             fd_ip4_hdr_t const * ip4,
             fd_udp_hdr_t const * udp,
             long                 now ) {
  fd_pubkey_t      from;
  fd_hash_t        token;
  fd_ed25519_sig_t sig;
  if( FD_UNLIKELY( !fd_repair_ping_de( data, data_sz, &from, &token, sig ) && !fd_repair_block_id_ping_de( data, data_sz, &from, &token, sig ) ) ) { ctx->metrics->ping_malformed++; return; }

  fd_repair_strat_peer_t * peer = fd_repair_strat_query( ctx->strat, &from );
  if( FD_UNLIKELY( !peer                                                                  ) ) { ctx->metrics->ping_unknown_peer++; return; }
  if( FD_UNLIKELY( peer->ip4!=ip4->saddr || fd_ushort_bswap( peer->port )!=udp->net_sport ) ) { ctx->metrics->ping_address_mismatch++; return; }
  if( FD_UNLIKELY( now-peer->ping_ts>=PING_TTL                                            ) ) { ctx->metrics->ping_unsolicited++; return; }
  if( FD_UNLIKELY( ctx->halt_signing || !sign_pool_free( ctx->sign_pool )                 ) ) { ctx->metrics->ping_sign_unavailable++; return; }

  peer->ping_ts = now-PING_TTL; /* one verify per request we sent */
  fd_sha512_t sha[1];
  if( FD_UNLIKELY( fd_ed25519_verify( token.uc, sizeof(fd_hash_t), sig, from.uc, sha )!=FD_ED25519_SUCCESS ) ) { ctx->metrics->ping_signature_failed++; return; }

  ulong s = 0UL;
  for( ulong i=1UL; i<ctx->sign_cnt; i++ ) s = fd_ulong_if( ctx->sign[ i ].free>ctx->sign[ s ].free, i, s );
  uchar * preimage = fd_chunk_to_laddr( ctx->sign[ s ].mem, ctx->sign[ s ].chunk );
  memcpy( preimage,      "SOLANA_PING_PONG", 16UL              );
  memcpy( preimage+16UL, token.uc,           sizeof(fd_hash_t) );
  fd_repair_pong_t pong;
  fd_sha256_hash( preimage, 16UL+sizeof(fd_hash_t), pong.hash.uc );

  sign_t * pending = sign_pool_ele_acquire( ctx->sign_pool );
  *pending    = (sign_t){ .sig_off = FD_REPAIR_PONG_SER_SZ-FD_ED25519_SIG_SZ, .saddr = ip4->daddr, .daddr = ip4->saddr, .dport = udp->net_sport };
  pending->sz = fd_repair_pong_ser( &pong, sig_null, &ctx->identity_key, pending->buf );
  fd_stem_publish( stem, ctx->sign[ s ].idx, (sign_pool_idx( ctx->sign_pool, pending )<<32)|(ulong)FD_KEYGUARD_SIGN_TYPE_SHA256_ED25519, ctx->sign[ s ].chunk, 16UL+sizeof(fd_hash_t), 0UL, 0UL, 0UL );
  ctx->sign[ s ].chunk = fd_dcache_compact_next( ctx->sign[ s ].chunk, 16UL+sizeof(fd_hash_t), ctx->sign[ s ].chunk0, ctx->sign[ s ].wmark );
  ctx->sign[ s ].free--;
  ctx->metrics->request_tx[ FD_REPAIR_SERDE_TAG_PONG ]++;
}

static void
handle_parent_and_fec_set_count_res( fd_repair_tile_t *   ctx,
                                     uchar const *        data,
                                     ulong                data_sz,
                                     fd_ip4_hdr_t const * ip4,
                                     fd_udp_hdr_t const * udp,
                                     long                 now,
                                     long                 rx_ts ) {
  uint      fec_set_cnt;
  ulong     parent_slot;
  fd_hash_t parent_dmr;
  uchar     proof[ FD_REPAIR_PROOF_MAX ];
  ulong     proof_sz;
  uint      nonce;
  ctx->metrics->meta_rx++;
  if( FD_UNLIKELY( fd_repair_res_parent_fec_set_count_de( data, data_sz, &fec_set_cnt, &parent_slot, &parent_dmr, proof, &proof_sz, &nonce )!=data_sz ) ) { ctx->metrics->meta_malformed++; return; }

  pending_t * pending = pending_map_ele_query( ctx->pending_map, &(ulong){ nonce }, NULL, ctx->pending_pool );
  if( FD_UNLIKELY( !pending || pending->tag!=FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT ) ) { ctx->metrics->meta_unsolicited++; return; }

  fd_repair_strat_peer_t const * peer  = fd_repair_strat_query( ctx->strat, &pending->peer );
  int                            valid = !fd_repair_res_parent_fec_set_count_verify( fec_set_cnt, parent_slot, &parent_dmr, proof, proof_sz, &pending->dmr );
  int                            from  = peer && peer->ip4==ip4->saddr && fd_ushort_bswap( peer->port )==udp->net_sport;
  ctx->metrics->parent_fec_count_failed += (ulong)!valid;
  if( FD_UNLIKELY( !valid && !from ) ) return;

  pending_t sent = *pending;
  pending_map_ele_remove_fast( ctx->pending_map,   pending, ctx->pending_pool );
  pending_dlist_ele_remove   ( ctx->pending_dlist, pending, ctx->pending_pool );
  pending_pool_ele_release   ( ctx->pending_pool,  pending );
  report_repair_request( ctx, &sent, 0U, rx_ts, fd_int_if( valid, FD_EVENT_REPAIR_REQUEST_OUTCOME_ANSWERED, FD_EVENT_REPAIR_REQUEST_OUTCOME_BAD ), fd_int_if( valid, FD_EVENT_REPAIR_REQUEST_BAN_NONE, FD_EVENT_REPAIR_REQUEST_BAN_BAD_PROOF ) );
  if( FD_UNLIKELY( !valid ) ) {
    fd_repair_strat_request_failed( ctx->strat, &sent.peer, now+BAN_TTL );
    return;
  }
  fd_repair_strat_request_done( ctx->strat, &sent.peer, now-sent.ts, 0 );
  fd_histf_sample( ctx->metrics->response_latency, (ulong)( now-sent.ts ) );
  ctx->metrics->parent_fec_count_ok++;

  if( FD_UNLIKELY( sent.slot<=ctx->repair->root  ) ) return; /* rooted while in flight */
  if( FD_UNLIKELY( parent_slot<ctx->repair->root ) ) return; /* on a fork below the root */
  if( FD_UNLIKELY( parent_slot>=sent.slot        ) ) return; /* the leader signed a bad parent */

  fd_repair_blk_parented( ctx->repair, sent.slot, fd_type_pun_const( &sent.dmr ), parent_slot, fd_type_pun_const( &parent_dmr ), fec_set_cnt, now );
}

static void
handle_fec_set_root_res( fd_repair_tile_t *   ctx,
                         uchar const *        data,
                         ulong                data_sz,
                         fd_ip4_hdr_t const * ip4,
                         fd_udp_hdr_t const * udp,
                         long                 now,
                         long                 rx_ts ) {
  fd_mr_t   fec_mr = {0};
  uchar     proof[ FD_REPAIR_PROOF_MAX ];
  ulong     proof_sz;
  uint      nonce;
  ctx->metrics->meta_rx++;
  if( FD_UNLIKELY( fd_repair_res_fec_set_root_de( data, data_sz, fec_mr.mr20.uc, proof, &proof_sz, &nonce )!=data_sz ) ) { ctx->metrics->meta_malformed++; return; }

  pending_t * pending = pending_map_ele_query( ctx->pending_map, &(ulong){ nonce }, NULL, ctx->pending_pool );
  if( FD_UNLIKELY( !pending || pending->tag!=FD_REPAIR_SERDE_TAG_FEC_SET_ROOT ) ) { ctx->metrics->meta_unsolicited++; return; }

  fd_repair_strat_peer_t const * peer  = fd_repair_strat_query( ctx->strat, &pending->peer );
  int                            valid = !fd_repair_res_fec_set_root_verify( fec_mr.mr20.uc, proof, proof_sz, &pending->dmr, pending->fec_idx*FD_FEC_SHRED_CNT, pending->fec_set_cnt );
  int                            from  = peer && peer->ip4==ip4->saddr && fd_ushort_bswap( peer->port )==udp->net_sport;
  ctx->metrics->fec_root_failed  += (ulong)!valid;
  if( FD_UNLIKELY( !valid && !from ) ) return;

  pending_t sent = *pending;
  pending_map_ele_remove_fast( ctx->pending_map,   pending, ctx->pending_pool );
  pending_dlist_ele_remove   ( ctx->pending_dlist, pending, ctx->pending_pool );
  pending_pool_ele_release   ( ctx->pending_pool,  pending );
  report_repair_request( ctx, &sent, 0U, rx_ts, fd_int_if( valid, FD_EVENT_REPAIR_REQUEST_OUTCOME_ANSWERED, FD_EVENT_REPAIR_REQUEST_OUTCOME_BAD ), fd_int_if( valid, FD_EVENT_REPAIR_REQUEST_BAN_NONE, FD_EVENT_REPAIR_REQUEST_BAN_BAD_PROOF ) );
  if( FD_UNLIKELY( !valid ) ) {
    fd_repair_strat_request_failed( ctx->strat, &sent.peer, now+BAN_TTL );
    return;
  }
  fd_repair_strat_request_done( ctx->strat, &sent.peer, now-sent.ts, 0 );
  fd_histf_sample( ctx->metrics->response_latency, (ulong)( now-sent.ts ) );
  ctx->metrics->fec_root_ok++;

  if( FD_UNLIKELY( sent.slot<=ctx->repair->root ) ) return; /* rooted while in flight */
  fd_repair_fec_notarized( ctx->repair, sent.slot, fd_type_pun_const( &sent.dmr ), sent.fec_idx*FD_FEC_SHRED_CNT, &fec_mr, now );
}

static void
handle_net( fd_repair_tile_t *  ctx,
            fd_stem_context_t * stem,
            ulong               sz,
            long                rx_ts ) {
  uchar *        data;
  ulong          data_sz;
  fd_ip4_hdr_t * ip4;
  fd_udp_hdr_t * udp;
  if( FD_UNLIKELY( !fd_ip4_udp_hdr_strip( ctx->net_buf, sz, &data, &data_sz, NULL, &ip4, &udp ) ) ) return;
  if( FD_UNLIKELY( data_sz<sizeof(uint)                                                          ) ) return;

  long now = fd_clock_tile_now( ctx->clock );
  if( FD_UNLIKELY( data_sz==FD_REPAIR_PING_DE_SZ ) ) { /* no response has a ping's size */
    handle_ping( ctx, stem, data, data_sz, ip4, udp, now );
    return;
  }
  switch( FD_LOAD( uint, data ) ) {
  case FD_REPAIR_SERDE_TAG_PARENT_FEC_SET_COUNT_RES: handle_parent_and_fec_set_count_res( ctx, data, data_sz, ip4, udp, now, rx_ts ); break;
  case FD_REPAIR_SERDE_TAG_FEC_SET_ROOT_RES:         handle_fec_set_root_res            ( ctx, data, data_sz, ip4, udp, now, rx_ts ); break;
  default: break;
  }
}

/* handle_sign sends the message that was waiting for this signature. */

static void
handle_sign( fd_repair_tile_t *  ctx,
             fd_stem_context_t * stem,
             ulong               in_idx,
             ulong               sig ) {
  ctx->sign[ ctx->in[ in_idx ].sign_idx ].free++;
  sign_t * pending = sign_pool_ele( ctx->sign_pool, sig>>32 );
  memcpy( pending->buf+pending->sig_off, ctx->sign_buf, FD_ED25519_SIG_SZ );

  uchar *             packet = fd_chunk_to_laddr( ctx->net_out_mem, ctx->net_out_chunk );
  fd_ip4_udp_hdrs_t * hdr    = (fd_ip4_udp_hdrs_t *)packet;
  *hdr = *ctx->net_hdr;
  hdr->ip4->saddr       = pending->saddr;
  hdr->ip4->daddr       = pending->daddr;
  hdr->ip4->net_id      = fd_ushort_bswap( ctx->net_id++ );
  hdr->ip4->net_tot_len = fd_ushort_bswap( (ushort)( pending->sz+sizeof(fd_ip4_hdr_t)+sizeof(fd_udp_hdr_t) ) );
  hdr->ip4->check       = fd_ip4_hdr_check_fast( hdr->ip4 );
  hdr->udp->net_dport   = pending->dport;
  hdr->udp->net_len     = fd_ushort_bswap( (ushort)( pending->sz+sizeof(fd_udp_hdr_t) ) );
  memcpy( packet+sizeof(fd_ip4_udp_hdrs_t), pending->buf, pending->sz );

  ulong sz = pending->sz+sizeof(fd_ip4_udp_hdrs_t);
  ulong ts = fd_frag_meta_ts_comp( fd_tickcount() );
  fd_stem_publish( stem, ctx->net_out_idx, fd_disco_netmux_sig( pending->daddr, pending->dport, pending->daddr, DST_PROTO_OUTGOING, sizeof(fd_ip4_udp_hdrs_t) ), ctx->net_out_chunk, sz, 0UL, ts, ts );
  ctx->net_out_chunk = fd_dcache_compact_next( ctx->net_out_chunk, sz, ctx->net_out_chunk0, ctx->net_out_wmark );
  sign_pool_ele_release( ctx->sign_pool, pending );
  ctx->metrics->pkt_tx++;
}

static inline void
metrics_write( fd_repair_tile_t * ctx ) {
  long now = fd_clock_tile_now( ctx->clock );
  long due = now;
  due = fd_long_if( !!timeout_prq_cnt( ctx->eager_prq ), fd_long_min( due, ctx->eager_prq[ 0 ].timeout ), due );
  due = fd_long_if( !!timeout_prq_cnt( ctx->notar_prq ), fd_long_min( due, ctx->notar_prq[ 0 ].timeout ), due );
  due = fd_long_if( !!timeout_prq_cnt( ctx->final_prq ), fd_long_min( due, ctx->final_prq[ 0 ].timeout ), due );
  ulong queued  = fd_repair_treap_ele_cnt( ctx->repair->eager_treap ) + fd_repair_treap_ele_cnt( ctx->repair->notar_treap ) + fd_repair_treap_ele_cnt( ctx->repair->final_treap );
  ulong waiting = timeout_prq_cnt( ctx->eager_prq ) + timeout_prq_cnt  ( ctx->notar_prq ) + timeout_prq_cnt( ctx->final_prq );

  FD_MCNT_SET( REPAIR, PKT_TX,                               ctx->metrics->pkt_tx                                                      );
  FD_MCNT_SET( REPAIR, REQUEST_TX_WINDOW_INDEX,              ctx->metrics->request_tx[ FD_REPAIR_SERDE_TAG_WINDOW_INDEX ]              );
  FD_MCNT_SET( REPAIR, REQUEST_TX_HIGHEST_WINDOW_INDEX,      ctx->metrics->request_tx[ FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX ]      );
  FD_MCNT_SET( REPAIR, REQUEST_TX_ORPHAN,                    ctx->metrics->request_tx[ FD_REPAIR_SERDE_TAG_ORPHAN ]                    );
  FD_MCNT_SET( REPAIR, REQUEST_TX_PARENT_FEC_SET_COUNT,      ctx->metrics->request_tx[ FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT ]  );
  FD_MCNT_SET( REPAIR, REQUEST_TX_FEC_SET_ROOT,              ctx->metrics->request_tx[ FD_REPAIR_SERDE_TAG_FEC_SET_ROOT ]              );
  FD_MCNT_SET( REPAIR, REQUEST_TX_WINDOW_INDEX_FOR_BLOCK_ID, ctx->metrics->request_tx[ FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID ] );
  FD_MCNT_SET( REPAIR, REQUEST_TX_PONG,                      ctx->metrics->request_tx[ FD_REPAIR_SERDE_TAG_PONG ]                      );
  FD_MCNT_SET( REPAIR, PING_PROBE_TX,                        ctx->metrics->ping_tx                                                     );

  FD_MGAUGE_SET( REPAIR, HIGHEST_DELIVERED_SLOT, ctx->metrics->slot_highest_repaired                 );
  FD_MGAUGE_SET( REPAIR, HIGHEST_RECEIVED_SLOT,  ctx->metrics->slot_current                          );
  FD_MGAUGE_SET( REPAIR, FIRST_TURBINE_SLOT,     ctx->turbine_slot0                                  );
  FD_MGAUGE_SET( REPAIR, CATCHUP_SLOT,           ctx->catchup_slot                                   );
  FD_MGAUGE_SET( REPAIR, BLOCK_PENDING,          queued                                              );
  FD_MGAUGE_SET( REPAIR, REQUEST_IN_FLIGHT,      pending_pool_used( ctx->pending_pool )              );
  FD_MGAUGE_SET( REPAIR, TIMEOUT_PENDING,        waiting                                             );
  FD_MGAUGE_SET( REPAIR, EAGER_DELAY_NANOS,      (ulong)fd_repair_strat_eager_ns( ctx->strat, NULL ) );
  FD_MGAUGE_SET( REPAIR, SIGN_REQUEST_PENDING,   sign_pool_used( ctx->sign_pool )                    );
  FD_MGAUGE_SET( REPAIR, TIMEOUT_OVERDUE_NANOS,  (ulong)( now-due )                                  );
  FD_MGAUGE_SET( REPAIR, FIRST_CERT_SLOT,        ctx->cert_slot0                                     );

  FD_MCNT_SET( REPAIR, FEC_DELIVERED,            ctx->metrics->fec_delivered );
  FD_MCNT_SET( REPAIR, TIMEOUT_CANCELLED,        ctx->metrics->req_cancelled );
  FD_MCNT_SET( REPAIR, TIMEOUT_NO_PEER_DEFERRED, ctx->metrics->req_no_peer   );
  FD_MCNT_SET( REPAIR, REQUEST_HEDGED,           ctx->metrics->req_hedged    );
  FD_MCNT_SET( REPAIR, REQUEST_EXPIRED,          ctx->metrics->req_expired   );
  FD_MCNT_SET( REPAIR, REQUEST_BY_ID_EXPIRED,    ctx->metrics->byid_expired      );
  FD_MCNT_SET( REPAIR, REQUEST_STUCK_ESCAPED,    ctx->metrics->req_stuck_escaped );
  FD_MCNT_SET( REPAIR, REQUEST_LATE_RETRIED,     ctx->metrics->req_late_attempt  );
  FD_MCNT_SET( REPAIR, PEER_BY_ID_BANNED,        ctx->metrics->peer_byid_banned  );

  FD_MCNT_SET      ( REPAIR, TIMEOUT_NO_STAKED_PEER_DEFERRED, ctx->metrics->req_no_staked_peer );
  FD_MCNT_ENUM_COPY( REPAIR, TIMEOUT_DEFERRED,                ctx->metrics->timeout_deferred   );
  FD_MCNT_SET      ( REPAIR, TIMEOUT_QUEUE_FULL_DROPPED,      ctx->metrics->timeout_full       );
  FD_MCNT_SET      ( REPAIR, TIMEOUT_QUEUE_FULL_PAUSED,       ctx->metrics->timeout_paused     );
  FD_MCNT_SET      ( REPAIR, SIGNING_HALTED,                  ctx->metrics->sign_halted        );

  FD_MCNT_SET      ( REPAIR, SHRED_OLD_IGNORED, ctx->metrics->shred_old );
  FD_MCNT_ENUM_COPY( REPAIR, SHRED_RX,          ctx->metrics->shred_rx  );

  FD_MCNT_SET( REPAIR, META_RX,                          ctx->metrics->meta_rx                 );
  FD_MCNT_SET( REPAIR, META_MALFORMED_REJECTED,          ctx->metrics->meta_malformed          );
  FD_MCNT_SET( REPAIR, META_UNSOLICITED_REJECTED,        ctx->metrics->meta_unsolicited        );
  FD_MCNT_SET( REPAIR, PARENT_FEC_SET_COUNT_ACCEPTED,     ctx->metrics->parent_fec_count_ok     );
  FD_MCNT_SET( REPAIR, PARENT_FEC_SET_COUNT_FAILED,       ctx->metrics->parent_fec_count_failed );
  FD_MCNT_SET( REPAIR, FEC_SET_ROOT_ACCEPTED,       ctx->metrics->fec_root_ok             );
  FD_MCNT_SET( REPAIR, FEC_SET_ROOT_FAILED,         ctx->metrics->fec_root_failed         );

  FD_MCNT_SET( REPAIR, REPLAY_ROOT_ADVANCED_RX, ctx->metrics->replay_root_advanced );
  FD_MCNT_SET( REPAIR, REPLAY_MISSING_FEC_RX,   ctx->metrics->replay_missing_fec   );

  FD_MCNT_SET( REPAIR, PING_REJECTED_MALFORMED,        ctx->metrics->ping_malformed        );
  FD_MCNT_SET( REPAIR, PING_REJECTED_UNKNOWN_PEER,     ctx->metrics->ping_unknown_peer     );
  FD_MCNT_SET( REPAIR, PING_REJECTED_SIGNATURE_FAILED, ctx->metrics->ping_signature_failed );
  FD_MCNT_SET( REPAIR, PING_REJECTED_SIGN_UNAVAILABLE, ctx->metrics->ping_sign_unavailable );
  FD_MCNT_SET( REPAIR, PING_REJECTED_ADDRESS_MISMATCH, ctx->metrics->ping_address_mismatch );
  FD_MCNT_SET( REPAIR, PING_REJECTED_UNSOLICITED,      ctx->metrics->ping_unsolicited      );

  FD_MHIST_COPY( REPAIR, RESPONSE_LATENCY_NANOS, ctx->metrics->response_latency );
  FD_MHIST_COPY( REPAIR, RETRY_DELAY_NANOS,      ctx->metrics->retry_delay      );
  FD_MHIST_COPY( REPAIR, ESCAPE_PEER_HEDGE_DELAY_NANOS, ctx->metrics->escape_hedge );
}

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return 128UL;
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong sign_max    = tile->repair.repair_sign_depth*tile->repair.repair_sign_cnt;
  ulong timeout_max = tile->repair.slot_max*(FEC_SET_P90+1UL); /* one blk of the role per slot, each a FEC set req for its p90 FEC sets and a HIGHEST_WINDOW_INDEX or PARENT_AND_FEC_SET_COUNT, a full prq rewinds its blk */
  ulong pending_max = tile->repair.repair_sign_cnt*(ulong)( PENDING_TTL/SIGN_NS ); /* what the sign tiles can sign within PENDING_TTL, each pending is at least one */
  ulong chain_cnt   = pending_map_chain_cnt_est( pending_max );
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_repair_tile_t),          sizeof(fd_repair_tile_t)                         );
  l = FD_LAYOUT_APPEND( l, fd_repair_align(),                  fd_repair_footprint( tile->repair.slot_max, tile->repair.fec_max, tile->repair.max_shreds_per_block/FD_FEC_SHRED_CNT ) );
  l = FD_LAYOUT_APPEND( l, fd_repair_strat_align(),            fd_repair_strat_footprint()                      );
  l = FD_LAYOUT_APPEND( l, fd_multi_epoch_leaders_align(),     fd_multi_epoch_leaders_footprint()               );
  l = FD_LAYOUT_APPEND( l, ping_deque_align(),                 ping_deque_footprint( FD_REPAIR_STRAT_PEER_MAX ) );
  l = FD_LAYOUT_APPEND( l, timeout_prq_align(),                timeout_prq_footprint( timeout_max )             );
  l = FD_LAYOUT_APPEND( l, timeout_prq_align(),                timeout_prq_footprint( timeout_max )             );
  l = FD_LAYOUT_APPEND( l, timeout_prq_align(),                timeout_prq_footprint( timeout_max )             );
  l = FD_LAYOUT_APPEND( l, pending_pool_align(),               pending_pool_footprint( pending_max )            );
  l = FD_LAYOUT_APPEND( l, pending_map_align(),                pending_map_footprint( chain_cnt )               );
  l = FD_LAYOUT_APPEND( l, pending_dlist_align(),              pending_dlist_footprint()                        );
  l = FD_LAYOUT_APPEND( l, sign_pool_align(),                  sign_pool_footprint( sign_max )                  );
  l = FD_LAYOUT_APPEND( l, alignof(fd_event_block_received_t), sizeof(fd_event_block_received_t)                );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static inline void
after_credit( fd_repair_tile_t *  ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in,
              int *               charge_busy ) {

  /* Send one reassembled FEC to replay, then repair, which publishes
     only on unreliable links. */

  if( FD_LIKELY( !fd_repair_deque_empty( ctx->repair->reasm_deque ) ) ) {
    *opt_poll_in = 0;

    fd_repair_deque_t       out     = fd_repair_deque_pop_head( ctx->repair->reasm_deque );
    fd_repair_blk_t const * blk     = fd_repair_blk_pool_ele_const( ctx->repair->blk_pool, out.blk_idx );
    fd_repair_fec_t const * fec     = fd_repair_fec_pool_ele_const( ctx->repair->fec_pool, blk->fecs[ out.fec_idx ] );
    fd_repair_out_fec_t *   out_fec = fd_chunk_to_laddr( ctx->replay_out_mem, ctx->replay_out_chunk );
    memset( out_fec, 0, sizeof(fd_repair_out_fec_t) );
    out_fec->slot                  = blk->slot;
    out_fec->fec_set_idx           = out.fec_idx*FD_FEC_SHRED_CNT;
    out_fec->mr                    = FD_LOAD( fd_hash_t, fec->mr.mr32.uc );
    out_fec->parent_slot           = blk->parent_slot;
    out_fec->parent_block_id       = FD_LOAD( fd_hash_t, blk->parent_dmr.uc );
    out_fec->update_parent_fec_idx = blk->init_fec_cnt*FD_FEC_SHRED_CNT;
    out_fec->slot_complete         = out.fec_idx+1U==blk->cmpl_fec_cnt;
    out_fec->data_complete         = fec->data_complete;
    out_fec->is_leader             = fec->is_leader;
    out_fec->is_known              = fd_repair_slot_meta( ctx->repair, blk->slot )->eager_blk_idx!=out.blk_idx;
    out_fec->block_id              = FD_LOAD( fd_hash_t, blk->dmr.uc );
    out_fec->is_finalized          = out_fec->slot_complete && fd_repair_slot_meta( ctx->repair, blk->slot )->final_blk_idx==out.blk_idx;
    out_fec->highest_fec_complete_slot = fd_ulong_max( ctx->highest_fec_complete_slot, ctx->catchup_slot );
    out_fec->fec_completed_ts_nanos    = fec->cmpl_ts;       /* shred tile rx of the shred that completed it, 0 for our own */
    out_fec->votor_repaired            = (uchar)out_fec->is_known;
    fd_stem_publish( stem, ctx->replay_out_idx, REPAIR_SIG_FEC, ctx->replay_out_chunk, sizeof(fd_repair_out_fec_t), 0UL, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ) );
    ctx->replay_out_chunk = fd_dcache_compact_next( ctx->replay_out_chunk, sizeof(fd_repair_out_fec_t), ctx->replay_out_chunk0, ctx->replay_out_wmark );
    ctx->metrics->fec_delivered++;
    ctx->metrics->slot_highest_repaired = fd_ulong_if( out_fec->slot_complete, fd_ulong_max( ctx->metrics->slot_highest_repaired, blk->slot ), ctx->metrics->slot_highest_repaired );

    if( FD_UNLIKELY( out_fec->slot_complete && ctx->rserve_out_idx!=ULONG_MAX && blk->cmpl_fec_cnt<=FD_FEC_BLK_MAX ) ) { /* rserve serves protocol sized blocks only */
      fd_repair_out_blk_t * out_blk = fd_chunk_to_laddr( ctx->rserve_out_mem, ctx->rserve_out_chunk );
      out_blk->slot                 = blk->slot;
      out_blk->block_id             = FD_LOAD( fd_hash_t, blk->dmr.uc );
      out_blk->parent_slot          = blk->parent_slot;
      out_blk->parent_block_id      = FD_LOAD( fd_hash_t, blk->parent_dmr.uc );
      out_blk->fec_set_cnt          = blk->cmpl_fec_cnt;
      for( uint k=0U; k<blk->cmpl_fec_cnt; k++ ) memcpy( out_blk->merkle_roots[ k ], fd_repair_fec_pool_ele_const( ctx->repair->fec_pool, blk->fecs[ k ] )->mr.mr20.uc, FD_SHRED_MERKLE_NODE_SZ );
      ulong sz = offsetof(fd_repair_out_blk_t, merkle_roots) + (ulong)blk->cmpl_fec_cnt*FD_SHRED_MERKLE_NODE_SZ;
      fd_stem_publish( stem, ctx->rserve_out_idx, REPAIR_SIG_BLK, ctx->rserve_out_chunk, sz, 0UL, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ) );
      ctx->rserve_out_chunk = fd_dcache_compact_next( ctx->rserve_out_chunk, sz, ctx->rserve_out_chunk0, ctx->rserve_out_wmark );
    }
    *charge_busy = 1;
  }

  /* Then expire unanswered requests, discover as many blks off the
     blk_treaps as there are free sign slots (a blk yields at least one
     req, a req at least one sign request), and send pings and due
     reqs while sign slots and pending_pool entries last.  A req is one
     peer pick. */

  long now = fd_clock_tile_now( ctx->clock );

  while( !pending_dlist_is_empty( ctx->pending_dlist, ctx->pending_pool ) ) {
    pending_t * pending = pending_dlist_ele_peek_head( ctx->pending_dlist, ctx->pending_pool );
    if( FD_LIKELY( now-pending->ts<PENDING_TTL ) ) break;

    /* No rtt sample: silence also means a deduped reply, or a highest
       or orphan request no peer can answer yet.  Only a run of shred
       and meta requests left unanswered bans the peer.  A request
       answered in part settled its pick on the first shred. */

    int answerable = pending->slot>ctx->repair->root && pending->tag!=FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX && pending->tag!=FD_REPAIR_SERDE_TAG_ORPHAN;
    int byid = pending->tag==FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID;
    ctx->metrics->byid_expired += (ulong)( answerable && byid && !pending->answered );
    int ban = 0;
    if(      FD_UNLIKELY( pending->answered ) ) {}
    else if( FD_LIKELY  ( answerable        ) ) ban = fd_repair_strat_request_expired( ctx->strat, &pending->peer, now+BAN_TTL, byid );
    else                                        fd_repair_strat_request_failed ( ctx->strat, &pending->peer, 0           );
    ctx->metrics->peer_byid_banned += (ulong)( ban==1 );
    fd_repair_blk_t const * blk        = answerable || !ctx->report_repair_requests || !fd_event_tl ? NULL : fd_repair_blk_map_ele_query_const( ctx->repair->blk_map, &pending->slot, NULL, ctx->repair->blk_pool );
    while( blk && fd_repair_blk_pool_idx( ctx->repair->blk_pool, blk )!=pending->blk ) blk = fd_repair_blk_map_ele_next_const( blk, NULL, ctx->repair->blk_pool );
    fd_repair_blk_t const * parent     = blk ? fd_repair_blk_pool_ele_const( ctx->repair->blk_pool, blk->parent ) : NULL;
    int                     superseded = pending->slot>ctx->repair->root && blk && ( ( pending->tag==FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX && blk->cmpl_fec_cnt ) || ( pending->tag==FD_REPAIR_SERDE_TAG_ORPHAN && parent && parent->parent_slot!=ULONG_MAX ) );
    int                     outcome    = answerable ? FD_EVENT_REPAIR_REQUEST_OUTCOME_EXPIRED : superseded ? FD_EVENT_REPAIR_REQUEST_OUTCOME_SUPERSEDED : FD_EVENT_REPAIR_REQUEST_OUTCOME_UNANSWERABLE;
    int                     ban_kind   = fd_int_if( ban==1, FD_EVENT_REPAIR_REQUEST_BAN_BY_ID, fd_int_if( ban==-1, FD_EVENT_REPAIR_REQUEST_BAN_STREAK, FD_EVENT_REPAIR_REQUEST_BAN_NONE ) );
    for( uint m=pending->mask; m; m=fd_uint_pop_lsb( m ) ) report_repair_request( ctx, pending, (uint)fd_uint_find_lsb( m ), 0L, outcome, ban_kind );
    ctx->metrics->req_expired+= (ulong)!pending->answered;
    pending_dlist_ele_pop_head ( ctx->pending_dlist, ctx->pending_pool );
    pending_map_ele_remove_fast( ctx->pending_map,   pending, ctx->pending_pool );
    pending_pool_ele_release   ( ctx->pending_pool,  pending );
  }

  /* Discovery can reinsert the same block when its timeout queue is full.
     Skip saturated queues so we can drain due requests below. */
  for( ulong d=sign_pool_free(  ctx->sign_pool ); d; d-- ) {
    fd_repair_t *       repair = ctx->repair;
    fd_repair_treap_t * treap  = fd_repair_treap_ele_cnt( repair->final_treap ) && timeout_prq_cnt( ctx->final_prq )<timeout_prq_max( ctx->final_prq ) ? repair->final_treap :
                                 fd_repair_treap_ele_cnt( repair->notar_treap ) && timeout_prq_cnt( ctx->notar_prq )<timeout_prq_max( ctx->notar_prq ) ? repair->notar_treap :
                                 fd_repair_treap_ele_cnt( repair->eager_treap ) && timeout_prq_cnt( ctx->eager_prq )<timeout_prq_max( ctx->eager_prq ) ? repair->eager_treap :
                                                                                  NULL;
    if( FD_UNLIKELY( !treap ) ) break;
    fd_repair_blk_t * blk = fd_repair_treap_fwd_iter_ele( fd_repair_treap_fwd_iter_init( treap, repair->blk_pool ), repair->blk_pool );
    fd_repair_treap_ele_remove( treap, blk, repair->blk_pool );
    discover( ctx, blk, now );
  }
  if( FD_UNLIKELY( ctx->halt_signing ) ) return;

  /* A ping is any signed request: the peer pings before it answers.  No
     one has slot 0 under the null block id, so no one answers it. */

  ulong sent = 0UL;
  ulong ts   = (ulong)now/1000000UL;
  while(    sent<PING_MAX
         && !ping_deque_empty( ctx->ping_deque )
         && sign_pool_free(  ctx->sign_pool )>SIGN_RESERVE ) {
    fd_pubkey_t              id_key = ping_deque_pop_head( ctx->ping_deque );
    fd_repair_strat_peer_t * peer   = fd_repair_strat_query( ctx->strat, &id_key );
    sent++;
    if( FD_UNLIKELY( !peer || !peer->ip4 || peer->ping_ts ) ) continue; /* gone, or sent to since */
    peer->ping_ts = now;

    sign_t * pending = sign_pool_ele_acquire( ctx->sign_pool );
    *pending = (sign_t){ .sig_off = sizeof(uint), .daddr = peer->ip4, .dport = fd_ushort_bswap( peer->port ) };
    uint nonce = (uint)fd_chacha_rng_ulong( ctx->nonce_rng );
    pending->sz = fd_repair_req_parent_and_fec_set_count_ser( &(fd_repair_parent_fec_set_count_t){ .slot = 0UL }, sig_null, &ctx->identity_key, &id_key, ts, nonce, pending->buf );

    ulong s = 0UL;
    for( ulong i=1UL; i<ctx->sign_cnt; i++ ) s = fd_ulong_if( ctx->sign[ i ].free>ctx->sign[ s ].free, i, s );
    ulong sz = fd_repair_req_sig_ser( pending->buf, pending->sz, fd_chunk_to_laddr( ctx->sign[ s ].mem, ctx->sign[ s ].chunk ) );
    fd_stem_publish( stem, ctx->sign[ s ].idx, (sign_pool_idx( ctx->sign_pool, pending )<<32)|(ulong)FD_KEYGUARD_SIGN_TYPE_ED25519, ctx->sign[ s ].chunk, sz, 0UL, 0UL, 0UL );
    ctx->sign[ s ].chunk = fd_dcache_compact_next( ctx->sign[ s ].chunk, sz, ctx->sign[ s ].chunk0, ctx->sign[ s ].wmark );
    ctx->sign[ s ].free--;
    ctx->metrics->ping_tx++;
    *charge_busy = 1;
  }

  while( sign_pool_free( ctx->sign_pool )>=SIGN_RESERVE+FD_FEC_SHRED_CNT ) {
    timeout_t         req;
    fd_repair_blk_t * blk = poll_timeout( ctx, now, &req );
    if( FD_UNLIKELY(  !blk ) ) break;

    fd_repair_fec_t const * fec   = fd_repair_fec_pool_ele_const( ctx->repair->fec_pool, fd_ulong_if( req.tag==FD_REPAIR_SERDE_TAG_WINDOW_INDEX, blk->fecs[ req.fec_idx ], fd_repair_fec_pool_idx_null( ctx->repair->fec_pool ) ) );
    int                     eager = blk->eager;
    uint                    tag   = req.tag!=FD_REPAIR_SERDE_TAG_WINDOW_INDEX ? req.tag                                      : /* a FEC set req becomes what its blk still lacks */
                                    eager                                     ? FD_REPAIR_SERDE_TAG_WINDOW_INDEX             :
                                    !fec                                      ? FD_REPAIR_SERDE_TAG_FEC_SET_ROOT             :
                                                                                FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID;
    int                    meta  = tag==FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT || tag==FD_REPAIR_SERDE_TAG_FEC_SET_ROOT;
    uint                   mask  = fd_uint_if( tag==FD_REPAIR_SERDE_TAG_WINDOW_INDEX || tag==FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID, fec ? fd_uint_if( fec->fec_complete, 0U, ~fec->data_rcvd ) : UINT_MAX, 1U ); /* bit i is a message for shred i of the FEC set */
    if( FD_UNLIKELY( !mask ) ) { /* every shred arrived, the FEC set completes without repair */
      ctx->metrics->timeout_deferred[ FD_METRICS_ENUM_TIMEOUT_DEFER_REASON_V_ALL_RECEIVED_IDX ]++;
      req.timeout = now+fd_repair_strat_eager_ns( ctx->strat, fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, blk->slot ) );
      push_timeout( ctx, blk, &req );
      continue;
    }

    /* A retry asks someone else.  After STUCK_MAX attempts that brought
       no new shred, the fastest peers are not answering: pick a staked
       peer at random instead. */
    uint rcvd   = fec ? fd_uint_if( fec->fec_complete, UINT_MAX, fec->data_rcvd ) : 0U;
    uint stuck  = fd_uint_if( req.attempt && !( rcvd & ~req.rcvd ), req.stuck+1U, 0U ); /* only new shreds are progress, not an eviction; kept only once sent */
    int  escape = stuck>=STUCK_MAX && !blk->eager;
    fd_repair_strat_peer_t * peer = escape ? fd_repair_strat_pick_staked( ctx->strat, now, (ulong)req.last_peer-1UL, fd_rng_ulong( ctx->rng ) ) : NULL;
    int  escaped = !!peer;
    ctx->metrics->req_stuck_escaped += (ulong)!!peer;
    if( FD_UNLIKELY( peer ) ) fd_histf_sample( ctx->metrics->escape_hedge, (ulong)fd_long_if( !!peer->srtt_ns, peer->srtt_ns+4L*peer->rttvar_ns, FD_REPAIR_STRAT_HEDGE_NS ) ); /* uncapped */
    if( FD_LIKELY( !peer ) ) peer = fd_repair_strat_pick( ctx->strat, now, !blk->eager && req.attempt, (ulong)req.last_peer-1UL );
    if( FD_UNLIKELY( !peer ) ) {
      ctx->metrics->req_no_peer++;
      ctx->metrics->req_no_staked_peer += (ulong)( !blk->eager && req.attempt );
      req.timeout = now+NO_PEER;
      push_timeout( ctx, blk, &req );
      break;
    }
    peer->ping_ts = now;
    req.stuck     = stuck;
    req.rcvd      = rcvd;

    uint nonce = (uint)fd_chacha_rng_ulong( ctx->nonce_rng );
    while( meta && pending_map_ele_query_const( ctx->pending_map, &(ulong){ nonce }, NULL, ctx->pending_pool ) ) {
      nonce = (uint)fd_chacha_rng_ulong( ctx->nonce_rng );
    }

    if( FD_UNLIKELY( !pending_pool_free( ctx->pending_pool ) ) ) { /* evict the oldest, a reply to it no longer matches */
      pending_t * oldest = pending_dlist_ele_pop_head( ctx->pending_dlist, ctx->pending_pool );
      if( FD_LIKELY( !oldest->answered ) ) fd_repair_strat_request_failed( ctx->strat, &oldest->peer, 0 );
      for( uint m=oldest->mask; m; m=fd_uint_pop_lsb( m ) ) report_repair_request( ctx, oldest, (uint)fd_uint_find_lsb( m ), 0L, FD_EVENT_REPAIR_REQUEST_OUTCOME_EVICTED, FD_EVENT_REPAIR_REQUEST_BAN_NONE );
      pending_map_ele_remove_fast( ctx->pending_map, oldest, ctx->pending_pool );
      pending_pool_ele_release   ( ctx->pending_pool, oldest );
    }
    fd_repair_slot_meta_t const * slot_meta = fd_repair_slot_meta( ctx->repair, blk->slot );
    int                           role      = slot_meta->final_blk_idx==req.blk ? FD_EVENT_REPAIR_REQUEST_ROLE_FINAL : slot_meta->notar_blk_idx==req.blk ? FD_EVENT_REPAIR_REQUEST_ROLE_NOTAR : FD_EVENT_REPAIR_REQUEST_ROLE_EAGER;
    int                           pick      = escaped ? FD_EVENT_REPAIR_REQUEST_PICK_ESCAPE : !req.attempt ? FD_EVENT_REPAIR_REQUEST_PICK_FIRST : !blk->eager ? FD_EVENT_REPAIR_REQUEST_PICK_STAKED_HEDGE : FD_EVENT_REPAIR_REQUEST_PICK_HEDGE;
    pending_t * pending = pending_pool_ele_acquire( ctx->pending_pool );
    pending->key         = fd_ulong_if( meta, (ulong)nonce, (ulong)(uint)blk->slot<<32 | fd_uint_if( req.tag==FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX || req.tag==FD_REPAIR_SERDE_TAG_ORPHAN, (uint)ctx->repair->fec_blk_max, req.fec_idx ) ); /* an ORPHAN's first reply is of the slot itself, matched like a HIGHEST */
    pending->ts          = now;
    pending->slot        = blk->slot;
    pending->blk         = req.blk;
    pending->dmr         = FD_LOAD( fd_hash_t, blk->dmr.uc );
    pending->peer        = peer->id_key;
    pending->fec_idx     = fd_uint_if( tag==FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX, blk->rcvd_fec_cnt, req.fec_idx );
    pending->fec_set_cnt = blk->cmpl_fec_cnt;
    pending->tag         = tag;
    pending->mask        = mask;
    pending->answered    = 0U;
    pending->ip4         = peer->ip4;
    pending->port        = peer->port;
    pending->attempt     = req.attempt;
    pending->pick        = (uchar)pick;
    pending->role        = (uchar)role;
    pending_map_ele_insert     ( ctx->pending_map,   pending, ctx->pending_pool );
    pending_dlist_ele_push_tail( ctx->pending_dlist, pending, ctx->pending_pool );

    for( uint m=mask; m; m=fd_uint_pop_lsb( m ) ) {
      uint             idx          = req.fec_idx*FD_FEC_SHRED_CNT+(uint)fd_uint_find_lsb( m );
      uint             rnonce       = fd_uint_if( meta, nonce, fd_rnonce_ss_compute( ctx->rnonce_ss, tag!=FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX && tag!=FD_REPAIR_SERDE_TAG_ORPHAN, blk->slot, idx, now ) );
      sign_t *         sign         = sign_pool_ele_acquire( ctx->sign_pool );
      *sign = (sign_t){ .sig_off = sizeof(uint), .daddr = peer->ip4, .dport = fd_ushort_bswap( peer->port ) };
      switch( tag ) {
      case FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT:  sign->sz = fd_repair_req_parent_and_fec_set_count_ser ( &(fd_repair_parent_fec_set_count_t){ .slot = blk->slot, .block_id = FD_LOAD( fd_hash_t, blk->dmr.uc )                     }, sig_null, &ctx->identity_key, &peer->id_key, ts, rnonce, sign->buf ); break;
      case FD_REPAIR_SERDE_TAG_FEC_SET_ROOT:              sign->sz = fd_repair_req_fec_set_root_ser             ( &(fd_repair_fec_set_root_t){ .slot = blk->slot, .block_id = FD_LOAD( fd_hash_t, blk->dmr.uc ), .fec_set_idx = idx }, sig_null, &ctx->identity_key, &peer->id_key, ts, rnonce, sign->buf ); break;
      case FD_REPAIR_SERDE_TAG_ORPHAN:                    sign->sz = fd_repair_req_orphan_ser                   ( &(fd_repair_orphan_t){ .slot = blk->slot                                               }, sig_null, &ctx->identity_key, &peer->id_key, ts, rnonce, sign->buf ); break;
      case FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX:      sign->sz = fd_repair_req_highest_window_index_ser     ( &(fd_repair_highest_shred_t){ .slot = blk->slot, .shred_idx = blk->rcvd_fec_cnt*FD_FEC_SHRED_CNT }, sig_null, &ctx->identity_key, &peer->id_key, ts, rnonce, sign->buf ); break;
      case FD_REPAIR_SERDE_TAG_WINDOW_INDEX:              sign->sz = fd_repair_req_window_index_ser             ( &(fd_repair_shred_t){ .slot = blk->slot, .shred_idx = idx                                 }, sig_null, &ctx->identity_key, &peer->id_key, ts, rnonce, sign->buf ); break;
      case FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID: sign->sz = fd_repair_req_window_index_for_block_id_ser( &(fd_repair_shred_for_block_id_t){ .slot = blk->slot, .shred_idx = idx, .block_id = FD_LOAD( fd_hash_t, blk->dmr.uc ) }, sig_null, &ctx->identity_key, &peer->id_key, ts, rnonce, sign->buf ); break;
      }

      ulong s = 0UL;
      for( ulong i=1UL; i<ctx->sign_cnt; i++ ) s = fd_ulong_if( ctx->sign[ i ].free>ctx->sign[ s ].free, i, s );
      ulong sz = fd_repair_req_sig_ser( sign->buf, sign->sz, fd_chunk_to_laddr( ctx->sign[ s ].mem, ctx->sign[ s ].chunk ) );
      fd_stem_publish( stem, ctx->sign[ s ].idx, (sign_pool_idx( ctx->sign_pool, sign )<<32)|(ulong)FD_KEYGUARD_SIGN_TYPE_ED25519, ctx->sign[ s ].chunk, sz, 0UL, 0UL, 0UL );
      ctx->sign[ s ].chunk = fd_dcache_compact_next( ctx->sign[ s ].chunk, sz, ctx->sign[ s ].chunk0, ctx->sign[ s ].wmark );
      ctx->sign[ s ].free--;
    }
    ctx->metrics->request_tx[ tag ] += (ulong)fd_uint_popcnt( mask );
    ctx->metrics->req_hedged        += (ulong)!!req.attempt;
    ctx->metrics->req_late_attempt  += (ulong)( req.attempt>=3U );

    blk->telemetry.first_req_ts      = fd_long_if( !blk->telemetry.first_req_ts, now, blk->telemetry.first_req_ts );
    uint * req_cnt = NULL;
    switch( tag ) {
    case FD_REPAIR_SERDE_TAG_WINDOW_INDEX:              req_cnt = &blk->telemetry.req_window_cnt;    break;
    case FD_REPAIR_SERDE_TAG_HIGHEST_WINDOW_INDEX:      req_cnt = &blk->telemetry.req_highest_cnt;   break;
    case FD_REPAIR_SERDE_TAG_ORPHAN:                    req_cnt = &blk->telemetry.req_orphan_cnt;    break;
    case FD_REPAIR_SERDE_TAG_WINDOW_INDEX_FOR_BLOCK_ID: req_cnt = &blk->telemetry.req_shred_bid_cnt; break;
    case FD_REPAIR_SERDE_TAG_PARENT_AND_FEC_SET_COUNT:  req_cnt = &blk->telemetry.req_parent_cnt;    break;
    case FD_REPAIR_SERDE_TAG_FEC_SET_ROOT:              req_cnt = &blk->telemetry.req_fec_root_cnt;  break;
    }
    if( FD_LIKELY( req_cnt ) ) *req_cnt += (uint)fd_uint_popcnt( mask );

    long hedge  = fd_long_if( escape, 1L<<24, fd_long_min( fd_long_max( fd_repair_strat_hedge_ns( peer ), 1L<<24 ), FD_REPAIR_STRAT_HEDGE_NS ) );
    req.timeout = now+hedge; /* no backoff: a re-pick gets a new shred nonce, and a random escape pick does not slow the next one */
    req.attempt   = (uchar)fd_uint_min( req.attempt+1U, UCHAR_MAX );
    req.last_peer = (ushort)( 1UL+(ulong)( peer-ctx->strat->cur.peers ) );
    fd_histf_sample( ctx->metrics->retry_delay, (ulong)( req.timeout-now ) );
    push_timeout( ctx, blk, &req );
    *charge_busy = 1;
  }
}

/* handle_shred_future handles a SHRED_SIG_FUTURE for slot. */

static void
handle_shred_future( fd_repair_tile_t * ctx,
                     ulong              slot ) {
  if( FD_LIKELY( ctx->staked || slot<ctx->repair->root+ctx->repair->slot_max || slot<=ctx->catchup_slot ) ) return;
  ctx->catchup_slot = slot;
  fd_repair_slot_catchup( ctx->repair, ctx->repair->root+ctx->repair->slot_max );
}

/* handle_shred_bat handles the records of one shred_bat frag exactly
   as the same messages on shred_out.  A shred record carries the
   merkle root and rnonce of its shred_out message; a FEC complete or
   eviction payload is the shred_out message itself.  Each record's
   tsorig is its shred's network rx, so batching does not inflate a
   repair rtt. */

static void
handle_shred_bat( fd_repair_tile_t *         ctx,
                  fd_shred_bat_rec_t const * rec,
                  ulong                      rec_cnt ) {
  if( FD_UNLIKELY( rec_cnt>FD_SHRED_BAT_REC_MAX ) ) FD_LOG_ERR(( "shred_bat frag with %lu records", rec_cnt ));
  for( ulong i=0UL; i<rec_cnt; i++, rec=fd_shred_bat_rec_next( rec ) ) {
    ulong sig = rec->sig;
    if( FD_UNLIKELY( fd_shred_sig_src( sig )==SHRED_SIG_FUTURE ) ) { handle_shred_future( ctx, fd_shred_sig_future_slot( sig ) ); continue; }

    long now_tick = fd_tickcount();
    long rx_tick  = fd_frag_meta_ts_decomp( rec->tsorig, now_tick );
    if( FD_UNLIKELY( rx_tick>now_tick ) ) rx_tick -= 1L<<32;
    long rx_ts = fd_clock_tile_tickcount_to_wallclock( ctx->clock, rx_tick );

    uchar const * payload = fd_shred_bat_rec_payload( rec );
    if( FD_LIKELY( fd_shred_sig_src( sig )<=SHRED_SIG_SRC_BAD_REPAIR ) ) {
      if( FD_UNLIKELY( rec->sz>FD_SHRED_MAX_SZ ) ) FD_LOG_ERR(( "shred_bat shred record of %u bytes", rec->sz ));
      ctx->bat_shred->merkle_root = rec->merkle_root;
      fd_memcpy( ctx->bat_shred->shred_, payload, rec->sz );
      ctx->bat_shred->rnonce = rec->rnonce;
      payload = (uchar const *)ctx->bat_shred;
    }
    handle_shred( ctx, sig, payload, rx_ts );
  }
}

static int
before_frag( fd_repair_tile_t * ctx,
             ulong              in_idx,
             ulong              seq FD_PARAM_UNUSED,
             ulong              sig ) {
  switch( ctx->in_kind[ in_idx  ] ) {
  case IN_KIND_GENESIS:
    return 0;
  case IN_KIND_SHRED: {
    if( FD_UNLIKELY( ctx->repair->root==ULONG_MAX ) ) return -1; /* hold until the snapshot or genesis gives the root */
    if( FD_LIKELY( fd_shred_sig_src( sig )!=SHRED_SIG_FUTURE ) ) return 0;
    handle_shred_future( ctx, fd_shred_sig_future_slot( sig ) );
    return 1;
  }
  case IN_KIND_SHRED_BAT:
    if( FD_UNLIKELY( ctx->repair->root==ULONG_MAX ) ) return -1; /* hold until the snapshot or genesis gives the root */
    return 0;
  case IN_KIND_SNAP: {
    ulong msg = fd_ssmsg_sig_message( sig );
    return msg!=FD_SSMSG_MANIFEST_FULL && msg!=FD_SSMSG_MANIFEST_INCREMENTAL && msg!=FD_SSMSG_DONE;
  }
  case IN_KIND_VOTOR:
    if( FD_UNLIKELY( ctx->repair->root==ULONG_MAX ) ) return -1; /* hold until the snapshot or genesis gives the root */
    return sig!=FD_VOTOR_SIG_CERTED && sig!=FD_VOTOR_SIG_REPAIR && sig!=FD_VOTOR_SIG_QUORUM;
  case IN_KIND_REPLAY:
    return sig!=REPLAY_SIG_ROOT_ADVANCED && sig!=REPLAY_SIG_SLOT_DEAD && sig!=REPLAY_SIG_MISSING_FEC;
  case IN_KIND_EPOCH:
    return 0;
  case IN_KIND_GOSSIP:
    return sig!=FD_GOSSIP_UPDATE_TAG_CONTACT_INFO && sig!=FD_GOSSIP_UPDATE_TAG_CONTACT_INFO_REMOVE;
  case IN_KIND_NET:
    return fd_disco_netmux_sig_proto( sig )!=DST_PROTO_REPAIR;
  case IN_KIND_SIGN:
    return 0;
  default:
    FD_LOG_ERR(( "unexpected in_kind %d", ctx->in_kind[ in_idx ] ));
  }
}

static void
during_frag( fd_repair_tile_t * ctx,
             ulong              in_idx,
             ulong              seq FD_PARAM_UNUSED,
             ulong              sig FD_PARAM_UNUSED,
             ulong              chunk,
             ulong              sz,
             ulong              ctl FD_PARAM_UNUSED ) {
  switch( ctx->in_kind[ in_idx  ] ) {
  case IN_KIND_NET:
    if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz>ctx->in[ in_idx ].mtu ) ) {
      FD_LOG_ERR(( "chunk %lu sz %lu from in_kind %d out of bounds, chunk0 %lu wmark %lu",
                   chunk, sz, ctx->in_kind[ in_idx ], ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));
    }
    memcpy( ctx->net_buf, fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk ), sz );
    break;
  case IN_KIND_SIGN:
    if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz>ctx->in[ in_idx ].mtu ) ) {
      FD_LOG_ERR(( "chunk %lu sz %lu from in_kind %d out of bounds, chunk0 %lu wmark %lu",
                   chunk, sz, ctx->in_kind[ in_idx ], ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));
    }
    memcpy( ctx->sign_buf, fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk ), FD_ED25519_SIG_SZ );
    break;
  case IN_KIND_REPLAY:
    if( FD_UNLIKELY( sz!=0UL && ( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz>sizeof(ctx->replay_buf) ) ) ) { /* a missing FEC has no payload */
      FD_LOG_ERR(( "chunk %lu sz %lu from in_kind %d out of bounds, chunk0 %lu wmark %lu",
                   chunk, sz, ctx->in_kind[ in_idx ], ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));
    }
    memcpy( &ctx->replay_buf, fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk ), sz );
    break;
  default: /* reliable, read in place by after_frag */
    if( FD_UNLIKELY( sz!=0UL && ( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz>ctx->in[ in_idx ].mtu ) ) ) { /* a snapshot DONE has no payload */
      FD_LOG_ERR(( "chunk %lu sz %lu from in_kind %d out of bounds, chunk0 %lu wmark %lu",
                   chunk, sz, ctx->in_kind[ in_idx ], ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));
    }
    ctx->chunk = chunk;
    break;
  }
}

static void
after_frag( fd_repair_tile_t *  ctx,
            ulong               in_idx,
            ulong               seq    FD_PARAM_UNUSED,
            ulong               sig,
            ulong               sz,
            ulong               tsorig,
            ulong               tspub,
            fd_stem_context_t * stem ) {
  uchar const * src = fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, ctx->chunk );

  switch( ctx->in_kind[ in_idx ] ) {
  case IN_KIND_NET: {
    long now_tick = fd_tickcount();
    long rx_tick  = fd_frag_meta_ts_decomp( tspub, now_tick );
    if( FD_UNLIKELY( rx_tick>now_tick ) ) rx_tick -= 1L<<32;
    handle_net( ctx, stem, sz, fd_clock_tile_tickcount_to_wallclock( ctx->clock, rx_tick ) );
    break;
  }
  case IN_KIND_SIGN:
    handle_sign( ctx, stem, in_idx, sig );
    break;
  case IN_KIND_GENESIS: {
    fd_genesis_meta_t const * meta = (fd_genesis_meta_t const *)fd_type_pun_const( src );
    if( FD_UNLIKELY( !meta->bootstrap ) ) break; /* booting from a snapshot */
    fd_repair_init( ctx->repair, 0UL, fd_type_pun_const( &hash_null ), report_block_received, ctx );
    break;
  }
  case IN_KIND_SHRED: { /* tsorig is the shred tile's network rx of the shred, the completing one for a FEC set */
    long now_tick = fd_tickcount();
    long rx_tick  = fd_frag_meta_ts_decomp( tsorig, now_tick );
    if( FD_UNLIKELY( rx_tick>now_tick ) ) rx_tick -= 1L<<32;
    handle_shred( ctx, sig, src, fd_clock_tile_tickcount_to_wallclock( ctx->clock, rx_tick ) );
    break;
  }
  case IN_KIND_SHRED_BAT:
    handle_shred_bat( ctx, (fd_shred_bat_rec_t const *)fd_type_pun_const( src ), sig );
    break;
  case IN_KIND_SNAP:
    handle_snapshot( ctx, sig, src );
    break;
  case IN_KIND_VOTOR:
    handle_votor( ctx, sig, src );
    break;
  case IN_KIND_REPLAY:
    handle_replay( ctx, sig, (uchar const *)&ctx->replay_buf );
    break;
  case IN_KIND_EPOCH: {
    fd_epoch_info_msg_t const * msg = (fd_epoch_info_msg_t const *)fd_type_pun_const( src );
    fd_repair_strat_epoch_advanced( ctx->strat, fd_epoch_info_msg_id_weights( msg ), msg->staked_id_cnt );
    timeout_t * prqs[3] = { ctx->final_prq, ctx->notar_prq, ctx->eager_prq };
    for( ulong c=0UL; c<3UL; c++ ) { /* the re-sort moved peers, keep retries avoiding the same one */
      for( ulong i=0UL; i<timeout_prq_cnt( prqs[ c ] ); i++ ) {
        timeout_t * req = &prqs[ c ][ i ];
        req->last_peer = (ushort)( 1UL+fd_repair_strat_slot_remap( ctx->strat, (ulong)req->last_peer-1UL ) );
      }
    }
    fd_repair_strat_peer_t const * self = fd_repair_strat_query( ctx->strat, &ctx->identity_key );
    ctx->staked = self && (ulong)( self-ctx->strat->cur.peers )<ctx->strat->staked_cnt;
    fd_multi_epoch_leaders_epoch_msg_init( ctx->mleaders, msg );
    fd_multi_epoch_leaders_epoch_msg_fini( ctx->mleaders );
    break;
  }
  case IN_KIND_GOSSIP:
    handle_gossip( ctx, sig, (fd_gossip_update_message_t const *)fd_type_pun_const( src ) );
    break;
  default:
    FD_LOG_ERR(( "unexpected in_kind %d", ctx->in_kind[ in_idx ] ));
  }
}

/* next_deadline is when the tile next has work without a frag: the
   earliest timeout due, or the oldest pending expiring. */

static long
next_deadline( fd_repair_tile_t * ctx ) {
  long due = LONG_MAX;
  due = fd_long_if( !!timeout_prq_cnt( ctx->eager_prq ), fd_long_min( due, ctx->eager_prq[ 0 ].timeout ), due );
  due = fd_long_if( !!timeout_prq_cnt( ctx->notar_prq ), fd_long_min( due, ctx->notar_prq[ 0 ].timeout ), due );
  due = fd_long_if( !!timeout_prq_cnt( ctx->final_prq ), fd_long_min( due, ctx->final_prq[ 0 ].timeout ), due );
  if( FD_LIKELY( !pending_dlist_is_empty( ctx->pending_dlist, ctx->pending_pool ) ) ) due = fd_long_min( due, pending_dlist_ele_peek_head( ctx->pending_dlist, ctx->pending_pool )->ts+PENDING_TTL );
  if( FD_UNLIKELY( due==LONG_MAX ) ) return LONG_MAX;
  return fd_clock_tile_wallclock_to_tickcount( ctx->clock, due );
}

static inline void
during_housekeeping( fd_repair_tile_t * ctx ) {
  if( FD_UNLIKELY( fd_clock_tile_recal_due( ctx->clock ) ) ) fd_clock_tile_recal( ctx->clock );

  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->keyswitch )==FD_KEYSWITCH_STATE_UNHALT_PENDING ) ) {
    FD_CHECK_CRIT( ctx->halt_signing, "state machine corruption" );
    ctx->halt_signing = 0;

    /* Peers key their ping-pong cache by our pubkey, so every peer is
       cold for the new identity.  Re-warm them all. */
    ping_deque_remove_all( ctx->ping_deque );
    for( ulong i=0UL; i<FD_REPAIR_STRAT_PEER_MAX && !ping_deque_full( ctx->ping_deque ); i++ ) {
      fd_repair_strat_peer_t * peer = &ctx->strat->cur.peers[ i ];
      if( FD_LIKELY( !peer->ip4 ) ) continue; /* free slot, or no address */
      peer->ping_ts = 0L;
      ping_deque_push_tail( ctx->ping_deque, peer->id_key );
    }

    fd_keyswitch_state( ctx->keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
  }

  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) {
    ctx->metrics->sign_halted += (ulong)!ctx->halt_signing;
    ctx->halt_signing = 1;
    memcpy( ctx->identity_key.uc, ctx->keyswitch->bytes, 32UL );
    fd_repair_strat_peer_t const * self = fd_repair_strat_query( ctx->strat, &ctx->identity_key );
    ctx->staked = self && (ulong)( self-ctx->strat->cur.peers )<ctx->strat->staked_cnt;
    if( FD_LIKELY( sign_pool_free( ctx->sign_pool )==sign_pool_max( ctx->sign_pool ) ) ) fd_keyswitch_state( ctx->keyswitch, FD_KEYSWITCH_STATE_COMPLETED ); /* every sign request returned */
  }
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_repair_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_repair_tile_t), sizeof(fd_repair_tile_t) );
  fd_memset( ctx, 0, sizeof(fd_repair_tile_t) );

  FD_TEST( fd_rng_secure( &ctx->seed, sizeof(ulong) ) );
  uchar nonce_seed[ 32 ];
  FD_TEST( fd_rng_secure( nonce_seed, sizeof(nonce_seed) ) );
  FD_TEST( fd_chacha_rng_join( fd_chacha_rng_new( ctx->nonce_rng, FD_CHACHA_RNG_MODE_SHIFT ) ) );
  fd_chacha_rng_init( ctx->nonce_rng, nonce_seed, FD_CHACHA_RNG_ALGO_CHACHA8 );
  fd_memzero_explicit( nonce_seed, sizeof(nonce_seed) );

  uchar const * identity_key = fd_keyload_load( tile->repair.identity_key_path, /* pubkey only: */ 1 );
  fd_memcpy( ctx->identity_key.uc, identity_key, sizeof(fd_pubkey_t) );

  ulong rnonce_ss_id = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "rnonce_ss" );
  FD_TEST( rnonce_ss_id!=ULONG_MAX );
  memcpy( ctx->rnonce_ss, fd_topo_obj_laddr( topo, rnonce_ss_id ), sizeof(fd_rnonce_ss_t) );
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch   = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  ulong  sign_max    = tile->repair.repair_sign_depth*tile->repair.repair_sign_cnt;
  ulong  timeout_max = tile->repair.slot_max*(FEC_SET_P90+1UL);
  ulong  pending_max = tile->repair.repair_sign_cnt*(ulong)( PENDING_TTL/SIGN_NS );
  ulong  chain_cnt   = pending_map_chain_cnt_est( pending_max );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_repair_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_repair_tile_t),          sizeof(fd_repair_tile_t)                         );
  ctx->repair            = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_align(),                  fd_repair_footprint( tile->repair.slot_max, tile->repair.fec_max, tile->repair.max_shreds_per_block/FD_FEC_SHRED_CNT ) );
  void * strat           = FD_SCRATCH_ALLOC_APPEND( l, fd_repair_strat_align(),            fd_repair_strat_footprint()                      );
  void * mleaders        = FD_SCRATCH_ALLOC_APPEND( l, fd_multi_epoch_leaders_align(),     fd_multi_epoch_leaders_footprint()               );
  void * ping_deque      = FD_SCRATCH_ALLOC_APPEND( l, ping_deque_align(),                 ping_deque_footprint( FD_REPAIR_STRAT_PEER_MAX ) );
  void * eager_prq       = FD_SCRATCH_ALLOC_APPEND( l, timeout_prq_align(),                timeout_prq_footprint( timeout_max )             );
  void * notar_prq       = FD_SCRATCH_ALLOC_APPEND( l, timeout_prq_align(),                timeout_prq_footprint( timeout_max )             );
  void * final_prq       = FD_SCRATCH_ALLOC_APPEND( l, timeout_prq_align(),                timeout_prq_footprint( timeout_max )             );
  void * pending_pool    = FD_SCRATCH_ALLOC_APPEND( l, pending_pool_align(),               pending_pool_footprint( pending_max )            );
  void * pending_map     = FD_SCRATCH_ALLOC_APPEND( l, pending_map_align(),                pending_map_footprint( chain_cnt )               );
  void * pending_dlist   = FD_SCRATCH_ALLOC_APPEND( l, pending_dlist_align(),              pending_dlist_footprint()                        );
  void * sign_pool       = FD_SCRATCH_ALLOC_APPEND( l, sign_pool_align(),                  sign_pool_footprint( sign_max )                  );
  ctx->event             = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_event_block_received_t), sizeof(fd_event_block_received_t)                );
  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));

  ctx->repair = fd_repair_join( fd_repair_new( ctx->repair, tile->repair.slot_max, tile->repair.fec_max, tile->repair.max_shreds_per_block/FD_FEC_SHRED_CNT, ctx->seed ) );
  FD_TEST( ctx->repair );
  ctx->mleaders = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders ) );
  FD_TEST( ctx->mleaders );

  ctx->keyswitch = fd_keyswitch_join( fd_topo_obj_laddr( topo, tile->id_keyswitch_obj_id ) );
  FD_TEST( ctx->keyswitch );

  ctx->strat         = fd_repair_strat_join( fd_repair_strat_new( strat, ctx->seed ) );
  ctx->ping_deque    = ping_deque_join( ping_deque_new( ping_deque, FD_REPAIR_STRAT_PEER_MAX ) );
  ctx->eager_prq     = timeout_prq_join( timeout_prq_new( eager_prq, timeout_max ) );
  ctx->notar_prq     = timeout_prq_join( timeout_prq_new( notar_prq, timeout_max ) );
  ctx->final_prq     = timeout_prq_join( timeout_prq_new( final_prq, timeout_max ) );
  ctx->pending_pool  = pending_pool_join( pending_pool_new( pending_pool, pending_max ) );
  ctx->pending_map   = pending_map_join( pending_map_new( pending_map, chain_cnt, ctx->seed ) );
  ctx->pending_dlist = pending_dlist_join( pending_dlist_new( pending_dlist ) );
  ctx->sign_pool     = sign_pool_join( sign_pool_new( sign_pool, sign_max ) );
  FD_TEST( ctx->strat && ctx->ping_deque && ctx->eager_prq && ctx->notar_prq && ctx->final_prq && ctx->pending_pool && ctx->pending_map && ctx->pending_dlist && ctx->sign_pool );
  FD_TEST( fd_rng_join( fd_rng_new( ctx->rng, (uint)ctx->seed, ctx->seed>>32 ) ) );
  fd_clock_tile_init( ctx->clock );
  FD_TEST( fd_histf_join( fd_histf_new( ctx->metrics->response_latency, FD_MHIST_MIN( REPAIR, RESPONSE_LATENCY_NANOS ), FD_MHIST_MAX( REPAIR, RESPONSE_LATENCY_NANOS ) ) ) );
  FD_TEST( fd_histf_join( fd_histf_new( ctx->metrics->retry_delay,      FD_MHIST_MIN( REPAIR, RETRY_DELAY_NANOS      ), FD_MHIST_MAX( REPAIR, RETRY_DELAY_NANOS      ) ) ) );
  FD_TEST( fd_histf_join( fd_histf_new( ctx->metrics->escape_hedge,     FD_MHIST_MIN( REPAIR, ESCAPE_PEER_HEDGE_DELAY_NANOS ), FD_MHIST_MAX( REPAIR, ESCAPE_PEER_HEDGE_DELAY_NANOS ) ) ) );

  FD_TEST( tile->in_cnt<=sizeof(ctx->in_kind)/sizeof(ctx->in_kind[0]) );
  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];

    if     ( FD_LIKELY( !strcmp( link->name, "genesi_out"    ) ) ) ctx->in_kind[ i ] = IN_KIND_GENESIS;
    else if( FD_LIKELY( !strcmp( link->name, "shred_out"     ) ) ) ctx->in_kind[ i ] = IN_KIND_SHRED;
    else if( FD_LIKELY( !strcmp( link->name, "shred_bat"     ) ) ) ctx->in_kind[ i ] = IN_KIND_SHRED_BAT;
    else if( FD_LIKELY( !strcmp( link->name, "snapin_manif"  ) ) ) ctx->in_kind[ i ] = IN_KIND_SNAP;
    else if( FD_LIKELY( !strcmp( link->name, "votor_out"     ) ) ) ctx->in_kind[ i ] = IN_KIND_VOTOR;
    else if( FD_LIKELY( !strcmp( link->name, "shred_repair"  ) ) ) ctx->in_kind[ i ] = IN_KIND_NET;
    else if( FD_LIKELY( !strcmp( link->name, "gossip_ciaddr" ) ) ) ctx->in_kind[ i ] = IN_KIND_GOSSIP;
    else if( FD_LIKELY( !strcmp( link->name, "replay_slot"   ) ) ) ctx->in_kind[ i ] = IN_KIND_REPLAY;
    else if( FD_LIKELY( !strcmp( link->name, "replay_repair" ) ) ) ctx->in_kind[ i ] = IN_KIND_REPLAY;
    else if( FD_LIKELY( !strcmp( link->name, "sign_repair"   ) ) ) ctx->in_kind[ i ] = IN_KIND_SIGN;
    else if( FD_LIKELY( !strcmp( link->name, "replay_epoch"  ) ) ) ctx->in_kind[ i ] = IN_KIND_EPOCH;
    else FD_LOG_ERR(( "repair tile has unexpected input link %lu %s", i, link->name ));
    ctx->in[ i ].mem    = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
    ctx->in[ i ].chunk0 = fd_dcache_compact_chunk0( ctx->in[ i ].mem, link->dcache );
    ctx->in[ i ].wmark  = fd_dcache_compact_wmark ( ctx->in[ i ].mem, link->dcache, link->mtu );
    ctx->in[ i ].mtu    = link->mtu;
  }

  ctx->replay_out_idx = fd_topo_find_tile_out_link( topo, tile, "repair_out", 0UL );
  FD_TEST( ctx->replay_out_idx!=ULONG_MAX );
  fd_topo_link_t const * replay_out = &topo->links[ tile->out_link_id[ ctx->replay_out_idx ] ];
  ctx->replay_out_mem    = topo->workspaces[ topo->objs[ replay_out->dcache_obj_id ].wksp_id ].wksp;
  ctx->replay_out_chunk0 = fd_dcache_compact_chunk0( ctx->replay_out_mem, replay_out->dcache );
  ctx->replay_out_wmark  = fd_dcache_compact_wmark ( ctx->replay_out_mem, replay_out->dcache, replay_out->mtu );
  ctx->replay_out_chunk  = ctx->replay_out_chunk0;

  /* sign tile s takes repair_sign s and answers on sign_repair s */

  ctx->sign_cnt = tile->repair.repair_sign_cnt;
  FD_TEST( ctx->sign_cnt<=SIGN_MAX );
  for( ulong s=0UL; s<ctx->sign_cnt; s++ ) {
    ulong out_idx = fd_topo_find_tile_out_link( topo, tile, "repair_sign", s );
    ulong in_idx  = fd_topo_find_tile_in_link ( topo, tile, "sign_repair", s );
    FD_TEST( out_idx!=ULONG_MAX && in_idx!=ULONG_MAX );
    fd_topo_link_t const * sign_out = &topo->links[ tile->out_link_id[ out_idx ] ];
    FD_TEST( sign_out->mtu>=FD_REPAIR_SIG_SER_MAX );
    ctx->sign[ s ].idx         = out_idx;
    ctx->sign[ s ].mem         = topo->workspaces[ topo->objs[ sign_out->dcache_obj_id ].wksp_id ].wksp;
    ctx->sign[ s ].chunk0      = fd_dcache_compact_chunk0( ctx->sign[ s ].mem, sign_out->dcache );
    ctx->sign[ s ].wmark       = fd_dcache_compact_wmark ( ctx->sign[ s ].mem, sign_out->dcache, sign_out->mtu );
    ctx->sign[ s ].chunk       = ctx->sign[ s ].chunk0;
    ctx->sign[ s ].free        = tile->repair.repair_sign_depth;
    ctx->in[ in_idx ].sign_idx = s;
  }

  ctx->net_out_idx = fd_topo_find_tile_out_link( topo, tile, "repair_net", 0UL );
  FD_TEST( ctx->net_out_idx!=ULONG_MAX );
  fd_topo_link_t const * net_out = &topo->links[ tile->out_link_id[ ctx->net_out_idx ] ];
  ctx->net_out_mem    = topo->workspaces[ topo->objs[ net_out->dcache_obj_id ].wksp_id ].wksp;
  ctx->net_out_chunk0 = fd_dcache_compact_chunk0( ctx->net_out_mem, net_out->dcache );
  ctx->net_out_wmark  = fd_dcache_compact_wmark ( ctx->net_out_mem, net_out->dcache, net_out->mtu );
  ctx->net_out_chunk  = ctx->net_out_chunk0;
  fd_ip4_udp_hdr_init( ctx->net_hdr, 0UL, 0U, tile->repair.repair_client_listen_port );
  ctx->allow_private_address  = tile->repair.allow_private_address;
  ctx->report_repair_requests = tile->repair.report_repair_requests;

  ctx->rserve_out_idx = fd_topo_find_tile_out_link( topo, tile, "repair_rserve", 0UL );
  if( FD_LIKELY( ctx->rserve_out_idx!=ULONG_MAX ) ) {
    fd_topo_link_t const * rserve_out = &topo->links[ tile->out_link_id[ ctx->rserve_out_idx ] ];
    ctx->rserve_out_mem    = topo->workspaces[ topo->objs[ rserve_out->dcache_obj_id ].wksp_id ].wksp;
    ctx->rserve_out_chunk0 = fd_dcache_compact_chunk0( ctx->rserve_out_mem, rserve_out->dcache );
    ctx->rserve_out_wmark  = fd_dcache_compact_wmark ( ctx->rserve_out_mem, rserve_out->dcache, rserve_out->mtu );
    ctx->rserve_out_chunk  = ctx->rserve_out_chunk0;
  }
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
  if( FD_UNLIKELY( out_fds_cnt<2UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  return out_cnt;
}

#define STEM_BURST (1UL)
#define STEM_LAZY  (128L*3000L)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_repair_tile_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_repair_tile_t)

#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping
#define STEM_CALLBACK_NEXT_DEADLINE       next_deadline
#define STEM_CALLBACK_AFTER_CREDIT        after_credit
#define STEM_CALLBACK_BEFORE_FRAG         before_frag
#define STEM_CALLBACK_DURING_FRAG         during_frag
#define STEM_CALLBACK_AFTER_FRAG          after_frag

#include "../../disco/stem/fd_stem.c"

static ulong
max_event_sz( fd_topo_tile_t const * tile FD_PARAM_UNUSED ) {
  return sizeof(fd_event_block_received_t);
}

fd_topo_run_tile_t fd_tile_repair = {
  .name                     = "repair",
  .max_event_sz             = max_event_sz,
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .unprivileged_init        = unprivileged_init,
  .privileged_init          = privileged_init,
  .run                      = stem_run,
};
