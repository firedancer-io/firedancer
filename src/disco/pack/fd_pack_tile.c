#include "../tiles.h"

#include <linux/futex.h>
#include "generated/fd_pack_tile_seccomp.h"

#include "../../util/pod/fd_pod_format.h"
#include "../../discof/replay/fd_replay_tile.h" // layering violation
#include "../fd_txn_m.h"
#include "../keyguard/fd_keyload.h"
#include "../keyguard/fd_keyswitch.h"
#include "../keyguard/fd_keyguard.h"
#include "../keyguard/fd_keyguard_client.h"
#include "../metrics/fd_metrics.h"
#include "../pack/fd_pack.h"
#include "../pack/fd_pack_cost.h"
#include "../pack/fd_pack_pacing.h"
#include "../fd_clock_tile.h"

#include <string.h>

/* fd_pack is responsible for taking verified transactions, and
   arranging them into "microblocks" (groups) of transactions to
   be executed serially.  It can try to do clever things so that
   multiple microblocks can execute in parallel, if they don't
   write to the same accounts. */

#define IN_KIND_RESOLV       (0UL)
#define IN_KIND_EXECLE       (2UL)
#define IN_KIND_SIGN         (3UL)
#define IN_KIND_REPLAY       (4UL)

/* Minimum time between microblocks per execle.  Zero disables pacing. */
#define MICROBLOCK_DURATION_NS  (0L)

/* There are 151 accepted blockhashes.  The execle tile does the final
   check, but making this as precise as possible limits spam.  When we
   aren't leader, we don't have much information about what replay is
   doing, but we still want to be able to expire transactions before we
   become leader, so we snoop on the block heights of the recent
   blockhashes of transactions coming from resolv.  There's a small
   possibility that these are on a different fork than the one we become
   leader for, so we might not want to be fully strict until becoming
   leader, but having to delete a bunch of expired transactions lead to
   a 100us delay in sending out the first shred. */
#define TRANSACTION_LIFETIME_SLOTS 151UL

/* Time is normally a long, but pack expects a ulong.  Add -LONG_MIN to
   the time values so that LONG_MIN maps to 0, LONG_MAX maps to
   ULONG_MAX, and everything in between maps linearly with a slope of 1.
   Just subtracting LONG_MIN results in signed integer overflow, which
   is U.B. */
#define TIME_OFFSET 0x8000000000000000UL
FD_STATIC_ASSERT( (ulong)LONG_MIN+TIME_OFFSET==0UL,       time_offset );
FD_STATIC_ASSERT( (ulong)LONG_MAX+TIME_OFFSET==ULONG_MAX, time_offset );

/* 1.6 M cost units, enough for 1 max size transaction */
const ulong CUS_PER_MICROBLOCK = 1600000UL;

#define EFFECTIVE_TXN_PER_MICROBLOCK 1UL



/* Sync with src/app/shared/fd_config.c */
#define FD_PACK_STRATEGY_PERF     0
#define FD_PACK_STRATEGY_BALANCED 1
#define FD_PACK_STRATEGY_AUCTION  2

static char const * const schedule_strategy_strings[3] = { "PRF", "BAL", "AUC" };

/* Overview of how the "auction" strategy works:

   In the perf and balanced strategies, as soon as a transaction
   arrives it becomes eligible for scheduling. The auction strategy
   runs periodic batch "auctions". Transactions that arrive during the
   period when the auction is running are not immediately eligible for
   scheduling. These become eligible for scheduling when the auction
   ends. The exception is bundles, which are immediately eligible for
   scheduling regardless of whether an auction is running or not.

   Therefore, pack can be in one of 3 states:
   - 1) No auction running. New transactions that arrive are added to
        the pending/penalty treaps, but are not eligible for scheduling
        until the start of the next auction.
   - 2) Auction running. New transactions that arrive are added to the
        next_auction treap, which means they are not eligible for
        scheduling. Transactions in the pending/penalty treaps at the
        time of the auction starting are eligible for scheduling
        throughout the auction.
   - 3) The final 10ms of the leader rotation. All transactions are
        eligible for scheduling immediately.

   Each auction is limited to its proportional fraction of the blocks
   total CU limit. auction_cu_limit is the total block CU limit cost
   that the current auction cannot exceed. This is the fraction of the
   slot time (leader_slot_end_tick-leader_slot_start_tick) that will
   have elapsed when the auction ends (now+auction_interval_tick)
   multiplied by the total block CU limit (slot_max_cost).

   Auctions are run back to back, every 50ms (auction_interval_tick).
   auction_next_tick is the tick at which the next auction is due to
   start. This is set to start of the current auction +
   auction_interval_tick. Note that bundles adjust this value, to
   try and synchronize the start of the auction with a "burst" of
   bundles. This is because bundles typically arrive in bursts, and we
   want the pack auctions to coincide with the auctions held in the
   bundle engine. Therefore, each bundle arrival sets
   auction_next_tick to 5ms after that bundle arrived, so that the
   auction starts once the current bundle burst has ended. The
   following limits apply:
   - auction_next_tick can't be less than 40ms after the previous
     attempt (auction_last_attempt_tick + auction_spacing_tick). This
     is so that a short pause within a bundle burst does not trigger
     a new auction.
   - auction_next_tick can't be later than 50ms after the previous
     attempt (auction_last_attempt_tick + auction_interval_tick).

   Pack moves between the states as such:
   - An auction begins when we are leader, and all of the following are
     true:
     - The current tick (now) >= auction_next_tick
     - The current tick (now)  < auction_final_start_tick
     - The current block cost is less than the auction CU limit
       (auction_cu_limit). If the auction has exceeded the limit the
       attempt is cancelled, and tried again at the next
       auction_next_tick.
     Starting an auction means:
     - New transactions are held in next_auction and are not eligible
       for scheduling until the start of the next auction.
     - Transactions already in the pending/penalty treaps become
       eligible for scheduling.
   - An auction ends when we are leader, and one of the following is
     true:
     - The next auction is due (now>=auction_next_tick)
     - The current block cost has exceeded the auction CU limit
       (auction_cu_limit)
     - We are in the last 10ms of the leader rotation
       (now>=auction_final_start_tick)
     - The block ends for any other reason
     Ending an auction means:
     - Every transaction held in next_auction is moved into the
       penalty/pending treaps. New transactions are added to the
       penalty/pending treaps.
     - Transactions in the pending/penalty treaps are no longer eligible
       for scheduling, until the start of the next auction - unless
       we are in the final 10ms of the rotation.

   Note that none of the above applies to bundles, which are eligible
   for scheduling as soon as they arrive, on all execle tiles. */

/* FD_PACK_AUCTION_BUNDLE_END_GAP_NS is the amount of time for which,
   if we receive no bundles, we consider the bundle burst to be over. We
   start auctions after not observing any bundles for
   FD_PACK_AUCTION_BUNDLE_END_GAP_NS. This synchronizes the start of
   the auction with the end of the bundle burst. */
#define FD_PACK_AUCTION_BUNDLE_END_GAP_NS ( 5000000L)

/* FD_PACK_AUCTION_SPACING_NS is the minimum time gap between auctions.
   40ms was chosen so that a bundle burst with a short pause in the
   middle doesn't start two auctions. */
#define FD_PACK_AUCTION_SPACING_NS        (40000000L)

/* FD_PACK_AUCTION_INTERVAL_NS is the maximum time between auctions.
   This was chosen so that no transaction is ineligible for scheduling
   for more than 50ms. */
#define FD_PACK_AUCTION_INTERVAL_NS       (50000000L)

/* FD_PACK_AUCTION_FINAL_NS is the length of time before the end of the
   last slot of the leader rotation that we do not hold incoming
   transactions. This is so that all incoming transactions have a
   chance of being scheduled. */
#define FD_PACK_AUCTION_FINAL_NS          (10000000L)

/* Minimum spacing between leader state updates to the bundle tile */
#define FD_PACK_LEADER_STATE_INTERVAL_NS  ( 5000000L)

/* fast leader handover state machine */
#define FD_PACK_PARENT_SWITCH_NONE     (0) /* not switching parent */
#define FD_PACK_PARENT_SWITCH_DRAINING (1) /* microblocks of the old bank may still run */
#define FD_PACK_PARENT_SWITCH_DRAINED  (2) /* prefix is fully drained, PACK_UPDATE_PARENT sent, waiting for the new bank */
typedef struct {
  fd_acct_addr_t commission_pubkey[1];
  ulong          commission;
  ulong          bundle_id; /* local submission ID */
} block_builder_info_t;

typedef struct {
  long time;
  ulong sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_CNT ];
} fd_pack_sched_results_snap_t;

typedef struct {
  fd_wksp_t * mem;
  ulong       chunk0;
  ulong       wmark;
} fd_pack_in_ctx_t;

typedef struct {
  fd_wksp_t * mem;
  ulong       chunk0;
  ulong       wmark;
  ulong       chunk;
  ulong       out_idx;
} fd_pack_out_ctx_t;

typedef struct {
  fd_pack_t *  pack;
  fd_txn_e_t * cur_spot;
  int          is_bundle; /* is the current transaction a bundle */

  uchar executed_txn_sig[ 64UL ];
  uchar txn_committed;

  /* One of the FD_PACK_STRATEGY_* values defined above */
  int      strategy;

  /* The value passed to fd_pack_new, etc. */
  ulong    max_pending_transactions;

  /* The leader slot we are currently packing for, or ULONG_MAX if we
     are not the leader. */
  ulong  leader_slot;
  ulong        leader_bank_idx;
  ulong        leader_bank_seq;

  /* The block height of the last slot for which we became leader */
  ulong        block_height;

  fd_became_leader_t _became_leader[1];

  /* Fast leader handover: replay switched our slot to a new parent (on
     REPLAY_UPDATE_PARENT).  From then until the slot resumes on its new
     bank, nothing is scheduled and the slot does not end. parent_switch
     is FD_PACK_PARENT_SWITCH_DRAINING while microblocks of the old bank
     may still run, and FD_PACK_PARENT_SWITCH_DRAINED once every execle
     is idle and PACK_UPDATE_PARENT went out naming the new parent.
     switch_abandoned:
     replay gave the slot up (REPLAY_SIG_ABANDON_LEADER) while it was
     mid-switch.  It ends as abandoned once prefix is done draining. */
  int                      parent_switch;
  int                      switch_abandoned;
  fd_pack_update_parent_t  update_parent_pending[1];
  fd_replay_update_parent_t _replay_update_parent[1];

  /* The new bank (REPLAY_SIG_UPDATE_PARENT_BANK), held until the old one
     is drained, so none of its microblocks precede the UpdateParent.
     Its slot is ULONG_MAX until it arrives. */
  fd_replay_update_parent_bank_t update_parent_bank[1];

  /* Fast leader handover: the slot is built on an optimistic parent
     replay has not confirmed (fd_became_leader_t parent_unconfirmed).
     Such a slot does not end on time: at its end, pack stops scheduling
     and holds done packing (slot_end_held, its FD_PACK_END_SLOT_REASON_*
     in slot_end_held_reason) until replay resolves the parent. */
  int                      slot_parent_unconfirmed;
  int                      slot_end_held;
  int                      slot_end_held_reason;
  fd_replay_confirm_parent_t  _parent_confirmation[1];
  fd_replay_abandon_leader_t  _abandon_leader[1];

  /* The number of microblocks we have packed for the current leader
     slot.  Will always be <= slot_max_microblocks.  We must track
     this so that when we are done we can tell the PoH tile how many
     microblocks to expect in the slot. */
  ulong slot_microblock_cnt;

  /* Counter which increments when we've finished packing for a slot */
  uint pack_idx;

  ulong pack_txn_cnt; /* total num transactions packed since startup */

  long  slot_pack_start_ns;  /* wallclock ns production began for leader_slot */
  ulong slot_bundle_txn_cnt; /* bundled txns scheduled into leader_slot */

  /* The maximum number of microblocks that can be packed in this slot.
     Provided by the PoH tile when we become leader.*/
  ulong slot_max_microblocks;

  /* Cap (in bytes) of the amount of transaction data we produce in each
     block to avoid hitting the shred limits.  See where this is set for
     more explanation. */
  ulong slot_max_data;

  /* Consensus critical slot cost limits. */
  struct {
    ulong slot_max_cost;
    ulong slot_max_write_cost_per_acct;
    ulong slot_max_allocated_data_per_block;
    ulong slot_max_data_shreds;
    ulong slot_max_v1_account_locks;
  } limits;
  ulong max_cost_per_block;         /* config->limits.max_cost_per_block, caps leader's slot_max_cost */
  ulong max_shreds_per_block;       /* caps leader's slot_max_data_shreds, including the local block size limit */
  ulong bench_max_shreds_per_block; /* [development.bench], floors the leader's slot_max_data_shreds */

  /* If drain_execle is non-zero, then the pack tile must wait until all
     execle are idle before scheduling any more microblocks.  This is
     primarily helpful in irregular leader transitions, e.g. while being
     leader for slot N, we switch forks to a slot M (!=N+1) in which we
     are also leader.  We don't want to execute microblocks for
     different slots concurrently. */
  int drain_execle;

  fd_rng_t * rng;

  uint  rng_seed;
  ulong rng_idx;

  /* The end wallclock time of the leader slot we are currently packing
     for, if we are currently packing for a slot.*/
  long slot_end_ns;

  /* The batch auction bookkeeping state.
     leader_slot_start_tick:    the start tick of the leader slot
     leader_slot_end_tick:      the end tick of the leader slot
     auction_start_tick:        the tick when the current auction started
     auction_last_attempt_tick: the tick when we last started or skipped an auction
     auction_next_tick:         the tick when the next auction is due to be attempted
     auction_cu_limit:          the total number of CUs within a block at which the auction must stop (for pacing)
     auction_final_start_tick:  the tick at which the last auction in the rotation should end, to give any held transactions a chance to execute */
  long  leader_slot_start_tick;
  long  leader_slot_end_tick;
  long  auction_start_tick;
  long  auction_last_attempt_tick;
  long  auction_next_tick;
  long  auction_final_start_tick;
  ulong auction_cu_limit;

  /* The FD_PACK_AUCTION_*_NS constants, in ticks */
  long  auction_bundle_end_gap_tick;
  long  auction_spacing_tick;
  long  auction_interval_tick;

  /* pacer is used for pacing CUs through the slot, i.e. deciding when
     to schedule a microblock given the number of CUs that have been
     consumed so far.  It is an opaque pacing object, initialized when
     the pack tile is packing a slot. */
  fd_pack_pacing_t pacer[1];

  fd_clock_tile_t  clock[1];

  /* last_successful_insert stores the tickcount of the last
     successful transaction insert. */
  long last_successful_insert;

  /* highest_observed_block_height stores the highest block height we've
     seen from any transaction coming from the resolv tile.  When this
     increases, we expire old transactions. */
  ulong highest_observed_block_height;

  /* microblock_duration_ns scaled to be in ticks instead of nanoseconds */
  ulong microblock_duration_ticks;

  fd_pack_in_ctx_t in[ FD_TOPO_MAX_TILE_IN_LINKS ];
  int              in_kind[ FD_TOPO_MAX_TILE_IN_LINKS ];

  ulong    execle_cnt;
  ulong    execle_idle_bitset; /* bit i is 1 if we've observed *execle_current[i]==execle_expect[i] */
  int      poll_cursor; /* in [0, execle_cnt), the next execle to poll */
  int      use_consumed_cus;
  long     skip_cnt;
  ulong *  execle_current[ FD_PACK_MAX_EXECLE_TILES ];
  ulong    execle_expect[ FD_PACK_MAX_EXECLE_TILES  ];
  /* execle_ready_at[x] means don't check execle x until tickcount is at
     least execle_ready_at[x]. */
  long     execle_ready_at[ FD_PACK_MAX_EXECLE_TILES  ];

  fd_pack_out_ctx_t execle_out[ FD_PACK_MAX_EXECLE_TILES ];
  fd_pack_out_ctx_t poh_out;
  fd_pack_out_ctx_t bundle_out; /* out_idx ULONG_MAX if there is no bundle tile */

  /* Block builder specific state. */
  struct {
    /* 1 if active, 0 otherwise, NULL if not configured */
    ulong const * engine_active_fseq;
    /* 1 if the builder controls scheduling */
    int           sched_enabled;
    /* Final outcome for the current leader slot
       (FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_V_*_IDX). */
    uchar         slot_result;
    /* Deadline to receive the first block engine txn; falls back to
       normal packing if missed.  LONG_MAX once disarmed. */
    long          midpoint_tick;

    /* Allow local packing near the end of the last leader slot.  0
       disables local packing threshold(s). */
    ulong         local_window_ns;  /* last N ns of the slot */
    ulong         local_cus;        /* last N CUs of the slot */
    long          local_start_tick; /* local window start tick */
    int           leader_next_slot; /* 1 if also leader next slot */
  } builder[1];

  long leader_state_next_tick; /* Next report to the bundle tile. */

  ulong      insert_result[ FD_PACK_INSERT_RETVAL_CNT ];
  fd_histf_t schedule_duration[ 1 ];
  fd_histf_t no_sched_duration[ 1 ];
  fd_histf_t insert_duration  [ 1 ];
  fd_histf_t complete_duration[ 1 ];

  ulong      auction_started;
  ulong      auction_cancelled;
  ulong      auction_ended               [ FD_METRICS_ENUM_PACK_AUCTION_END_REASON_CNT        ];
  ulong      block_engine_slot_attempted [ FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_CNT ];
  fd_histf_t auction_duration             [ 1 ];
  fd_histf_t block_engine_first_txn_delay [ 1 ];

  struct {
    uint metric_state;
    long metric_state_begin;
    long metric_timing[ 16 ];
  };

  /* last_sched_metrics is a snapshot of the schedule outcome counters
     during the last schedule which included at least one successful
     outcome. */
  fd_pack_sched_results_snap_t last_sched_metrics[ 1 ];

    /* last_sched_metrics is a snapshot of the schedule outcome counters
       at the last start-of-leader-block event. */
  fd_pack_sched_results_snap_t start_block_sched_metrics[ 1 ];

  struct {
    ulong id;
    ulong txn_cnt;
    ulong txn_received;
    ulong min_blockhash_height;
    uint  flags;
    uchar drop_reason; /* 0 = partial bundle, 1 = block engine filter */
    fd_txn_e_t * _txn[ FD_PACK_MAX_TXN_PER_BUNDLE ];
    fd_txn_e_t * const * bundle; /* points to _txn when non-NULL */
  } current_bundle[1];

  block_builder_info_t blk_engine_cfg[1];

  struct {
    int                   enabled;
    int                   ib_inserted; /* in this slot */
    char                  block_engine_memo[ 4 ];
    fd_acct_addr_t        vote_pubkey[1];
    fd_acct_addr_t        identity_pubkey[1];
    fd_bundle_crank_gen_t gen[1];
    fd_acct_addr_t        tip_receiver_owner[1];
    ulong                 epoch;
    fd_bundle_crank_tip_payment_config_t prev_config[1]; /* as of start of slot, then updated */
    uchar                 recent_blockhash[32];
    fd_ed25519_sig_t      last_sig[1];

    fd_keyswitch_t *      keyswitch;
    fd_keyguard_client_t  keyguard_client[1];

    ulong                 metrics[4];
  } crank[1];


  /* Used between during_frag and after_frag */
  ulong pending_rebate_sz;
  union{ fd_pack_rebate_t rebate[1]; uchar footprint[USHORT_MAX]; } rebate[1];
} fd_pack_ctx_t;

#define BUNDLE_META_SZ sizeof(block_builder_info_t)

FD_FN_PURE static inline ulong
bundle_meta_sz( fd_topo_tile_t const * tile ) {
  return tile->pack.bundle.enabled ? BUNDLE_META_SZ : 0UL;
}

#define FD_PACK_METRIC_STATE_TRANSACTIONS 0
#define FD_PACK_METRIC_STATE_EXECLES      1
#define FD_PACK_METRIC_STATE_LEADER       2
#define FD_PACK_METRIC_STATE_MICROBLOCKS  3


/* Updates one component of the metric state.  If the state has changed,
   records the change.  effective_as_of may be earlier than the last
   update in the same callback, which credits nothing. */
static inline void
update_metric_state( fd_pack_ctx_t * ctx,
                     long            effective_as_of,
                     int             type,
                     int             status ) {
  uint current_state = fd_uint_insert_bit( ctx->metric_state, type, status );
  if( FD_UNLIKELY( current_state!=ctx->metric_state ) ) {
    ctx->metric_timing[ ctx->metric_state ] += fd_long_max( effective_as_of-ctx->metric_state_begin, 0L );
    ctx->metric_state_begin = fd_long_max( effective_as_of, ctx->metric_state_begin );
    ctx->metric_state = current_state;
  }
}

static inline void
remove_ib( fd_pack_ctx_t * ctx ) {
  /* It's likely the initializer bundle is long scheduled, but we want to
     try deleting it just in case. */
  if( FD_UNLIKELY( ctx->crank->enabled & ctx->crank->ib_inserted ) ) {
    ulong deleted = fd_pack_delete_transaction( ctx->pack, (fd_ed25519_sig_t const *)ctx->crank->last_sig );
    FD_MCNT_INC( PACK, TXN_EVICTED, deleted );
  }
  ctx->crank->ib_inserted = 0;
}

static inline void
cancel_partial_bundle( fd_pack_ctx_t * ctx ) {
  FD_MCNT_INC( PACK, TXN_DROPPED_PARTIAL_BUNDLE, ctx->current_bundle->txn_received );
  fd_pack_insert_bundle_cancel( ctx->pack, ctx->current_bundle->bundle, ctx->current_bundle->txn_cnt );
  ctx->current_bundle->bundle      = NULL;
  ctx->current_bundle->drop_reason = 0;
}

static inline void
begin_bundle( fd_pack_ctx_t *    ctx,
              fd_txn_m_t const * txnm ) {
  if( FD_UNLIKELY( ctx->current_bundle->bundle ) ) cancel_partial_bundle( ctx );
  /* Record bundle_id with bundle==NULL so remaining transactions in a
     rejected bundle are skipped without re-entering begin_bundle. */
  ctx->current_bundle->id          = txnm->block_engine.bundle_id;
  ctx->current_bundle->drop_reason = 0;

  int is_engine = !!txnm->block_engine.is_engine;
  /* If the transaction comes from a block engine, filter out if it
     falls outside the slot range.  If we get a regular bundle while
     the block builder is enabled, drop it. */
  if( is_engine ) {
    if( FD_UNLIKELY( ctx->leader_slot==ULONG_MAX ) ) {
      FD_MCNT_INC( PACK, BLOCK_ENGINE_BUNDLE_DROPPED_NOT_LEADER, 1UL );
      ctx->current_bundle->drop_reason = 1;
      return;
    }
    if( FD_UNLIKELY( ctx->leader_slot<txnm->block_engine.min_slot ||
                     ctx->leader_slot>txnm->block_engine.max_slot ) ) {
      FD_MCNT_INC( PACK, BLOCK_ENGINE_BUNDLE_DROPPED_OUT_OF_SLOT_RANGE, 1UL );
      ctx->current_bundle->drop_reason = 1;
      return;
    }
  } else if( ctx->builder->sched_enabled ) {
    ctx->current_bundle->drop_reason = 1;
    return;
  }

  if( FD_UNLIKELY( txnm->block_engine.bundle_txn_cnt==0UL ) ) {
    ctx->current_bundle->id = 0UL;
    return;
  }
  ctx->current_bundle->txn_cnt              = txnm->block_engine.bundle_txn_cnt;
  ctx->current_bundle->min_blockhash_height = ULONG_MAX;
  ctx->current_bundle->txn_received         = 0UL;
  ctx->blk_engine_cfg->bundle_id            = txnm->block_engine.bundle_id;
  ctx->blk_engine_cfg->commission           = txnm->block_engine.commission;
  memcpy( ctx->blk_engine_cfg->commission_pubkey->b, txnm->block_engine.commission_pubkey, 32UL );
  /* Block engine transactions outside a bundle land even if they fail.
     All block engine transactions come from resolv as bundles even
     if they are not; adjust the flags accordingly. */
  ctx->current_bundle->flags = fd_uint_if( txnm->block_engine.atomic, FD_TXN_P_FLAGS_BUNDLE,       0U )
                             | fd_uint_if( is_engine,                 FD_TXN_P_FLAGS_BLOCK_ENGINE, 0U );

  ctx->current_bundle->bundle = fd_pack_insert_bundle_init( ctx->pack, ctx->current_bundle->_txn, ctx->current_bundle->txn_cnt );
}

/* While the block engine is active, pack its bundles in arrival order.
   Local transactions may also be packed once either threshold is met in
   the last slot of a leader run.  On disconnect or if no valid bundle
   is accepted by midpoint, pack normally for the rest of the slot. */
static inline int
builder_schedule_flags( fd_pack_ctx_t * ctx,
                        int             execle_idx,
                        long            now,
                        int             flags ) {
  if( FD_LIKELY( !ctx->builder->sched_enabled ) ) return flags;

  /* Allow local txns only near the end of our last leader slot. */
  ulong cus_remaining = fd_ulong_sat_sub( ctx->limits.slot_max_cost, fd_pack_current_block_cost( ctx->pack ) );
  int   allow_local   = !ctx->builder->leader_next_slot &&
                        (now>=ctx->builder->local_start_tick || cus_remaining<ctx->builder->local_cus);
  if( !allow_local  ) flags &= ~FD_PACK_SCHEDULE_TXN;

  /* Keep bundles on execle 0 to preserve the block engine's order. */
  if( execle_idx!=0 ) flags &= ~FD_PACK_SCHEDULE_BUNDLE;
  return flags;
}

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return 4096UL;
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  fd_pack_limits_t limits[1] = {{
    .max_cost_per_block           = tile->pack.max_cost_per_block,
    .max_write_cost_per_acct      = FD_PACK_MAX_WRITE_COST_PER_ACCT_UPPER_BOUND,
    .max_data_bytes_per_block     = FD_PACK_MAX_DATA_PER_BLOCK*(tile->pack.max_shreds_per_block/FD_SHRED_BLK_MAX),
    .max_txn_per_microblock       = EFFECTIVE_TXN_PER_MICROBLOCK,
    .max_microblocks_per_block    = (ulong)UINT_MAX, /* Limit not known yet */
    .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
    .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS,
  }};

  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof( fd_pack_ctx_t ), sizeof( fd_pack_ctx_t )                                   );
  l = FD_LAYOUT_APPEND( l, fd_rng_align(),           fd_rng_footprint()                                        );
  l = FD_LAYOUT_APPEND( l, fd_pack_align(),          fd_pack_footprint( tile->pack.max_pending_transactions,
                                                                        bundle_meta_sz( tile ),
                                                                        tile->pack.execle_tile_count,
                                                                        limits                               ) );
  return FD_LAYOUT_FINI( l, scratch_align() );
}

static inline void
log_end_block_metrics( fd_pack_ctx_t * ctx,
                       long            now,
                       char const    * reason,
                       ulong           cus_consumed_in_block ) {
#define DELTA( m ) (fd_metrics_tl[ MIDX(COUNTER, PACK, TXN_SCHEDULE_ATTEMPTED_##m) ] - ctx->last_sched_metrics->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_##m##_IDX ])
#define AVAIL( m ) (fd_metrics_tl[ MIDX(GAUGE, PACK, TXN_PENDING_USED_##m) ])
    FD_LOG_INFO(( "pack_end_block(slot=%lu,%s,%lx,ticks_since_last_schedule=%ld,reasons=%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu;remaining=%lu+%lu+%lu+%lu;smallest=%lu;cus=%lu->%lu;builder=%d)",
          ctx->leader_slot, reason, ctx->execle_idle_bitset, now-ctx->last_sched_metrics->time,
          DELTA( TAKEN ), DELTA( CU_LIMIT ), DELTA( CONFLICT_FAST ), DELTA( BYTE_LIMIT ), DELTA( ALLOC_LIMIT ), DELTA( WRITE_COST ), DELTA( CONFLICT_SLOW ), DELTA( WRITE_COST_DEFERRED ),
          AVAIL(REGULAR), AVAIL(VOTE), AVAIL(BUNDLE), AVAIL(CONFLICTING),
          (fd_metrics_tl[ MIDX(GAUGE, PACK, TXN_PENDING_SMALLEST_COST) ]),
          (cus_consumed_in_block),
          (fd_metrics_tl[ MIDX(GAUGE, PACK, BLOCK_COST) ]),
          ctx->builder->sched_enabled
    ));
#undef AVAIL
#undef DELTA
}

static inline void
get_done_packing( fd_pack_ctx_t * ctx, fd_done_packing_t * done_packing, int reason ) {
  fd_pack_metrics_write( ctx->pack );

  FD_STATIC_ASSERT( FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_V_COMPLETED_IDX   +1==FD_PACK_BLOCK_ENGINE_RESULT_COMPLETED    &&
                    FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_V_DISCONNECTED_IDX+1==FD_PACK_BLOCK_ENGINE_RESULT_DISCONNECTED &&
                    FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_V_MIDPOINT_IDX    +1==FD_PACK_BLOCK_ENGINE_RESULT_MIDPOINT     &&
                    FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_V_CRANK_FAILED_IDX+1==FD_PACK_BLOCK_ENGINE_RESULT_CRANK_FAILED,
                    pack_block_engine_result_enum );
  done_packing->microblocks_in_slot = ctx->slot_microblock_cnt;
  done_packing->end_slot_reason     = reason;
  done_packing->max_data_shreds     = ctx->limits.slot_max_data_shreds;
  done_packing->block_engine_result = ctx->builder->engine_active_fseq ? (int)ctx->builder->slot_result+1 : FD_PACK_BLOCK_ENGINE_RESULT_NONE;
  done_packing->bank_seq            = ctx->leader_bank_seq;
  fd_pack_get_block_limits( ctx->pack, done_packing->limits_usage, done_packing->limits );

#define DELTA( mem, m ) (fd_metrics_tl[ MIDX(COUNTER, PACK, TXN_SCHEDULE_ATTEMPTED_##m) ] - ctx->mem->sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_##m##_IDX ])
    done_packing->block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_TAKEN_IDX               ] = DELTA( start_block_sched_metrics, TAKEN               );
    done_packing->block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CU_LIMIT_IDX            ] = DELTA( start_block_sched_metrics, CU_LIMIT            );
    done_packing->block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_FAST_IDX       ] = DELTA( start_block_sched_metrics, CONFLICT_FAST       );
    done_packing->block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_BYTE_LIMIT_IDX          ] = DELTA( start_block_sched_metrics, BYTE_LIMIT          );
    done_packing->block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_ALLOC_LIMIT_IDX         ] = DELTA( start_block_sched_metrics, ALLOC_LIMIT         );
    done_packing->block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_IDX          ] = DELTA( start_block_sched_metrics, WRITE_COST          );
    done_packing->block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_SLOW_IDX       ] = DELTA( start_block_sched_metrics, CONFLICT_SLOW       );
    done_packing->block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_DEFERRED_IDX ] = DELTA( start_block_sched_metrics, WRITE_COST_DEFERRED );

    done_packing->end_block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_TAKEN_IDX               ] = DELTA( last_sched_metrics, TAKEN               );
    done_packing->end_block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CU_LIMIT_IDX            ] = DELTA( last_sched_metrics, CU_LIMIT            );
    done_packing->end_block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_FAST_IDX       ] = DELTA( last_sched_metrics, CONFLICT_FAST       );
    done_packing->end_block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_BYTE_LIMIT_IDX          ] = DELTA( last_sched_metrics, BYTE_LIMIT          );
    done_packing->end_block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_ALLOC_LIMIT_IDX         ] = DELTA( last_sched_metrics, ALLOC_LIMIT         );
    done_packing->end_block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_IDX          ] = DELTA( last_sched_metrics, WRITE_COST          );
    done_packing->end_block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_CONFLICT_SLOW_IDX       ] = DELTA( last_sched_metrics, CONFLICT_SLOW       );
    done_packing->end_block_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_V_WRITE_COST_DEFERRED_IDX ] = DELTA( last_sched_metrics, WRITE_COST_DEFERRED );
#undef DELTA

  fd_pack_get_pending_smallest( ctx->pack, done_packing->pending_smallest );

  done_packing->bundle_txn_count = ctx->slot_bundle_txn_cnt;
  done_packing->pack_start_ns    = ctx->slot_pack_start_ns;
  done_packing->pack_end_ns      = fd_clock_tile_now( ctx->clock );
}

static inline void
metrics_write( fd_pack_ctx_t * ctx ) {
  long now = fd_tickcount();
  ctx->metric_timing[ ctx->metric_state ] += fd_long_max( now-ctx->metric_state_begin, 0L );
  ctx->metric_state_begin = fd_long_max( now, ctx->metric_state_begin );

  FD_MCNT_ENUM_COPY( PACK, TXN_INSERT_ATTEMPTED,          ctx->insert_result  );
  FD_MCNT_ENUM_COPY( PACK, SCHEDULE_REGIME_DURATION_NANOS,        ((ulong*)ctx->metric_timing) );
  FD_MCNT_ENUM_COPY( PACK, BUNDLE_CRANK_ATTEMPTED,           ctx->crank->metrics );
  FD_MHIST_COPY( PACK, MICROBLOCK_SCHEDULE_DURATION_NANOS, ctx->schedule_duration );
  FD_MHIST_COPY( PACK, MICROBLOCK_SCHEDULE_EMPTY_DURATION_NANOS, ctx->no_sched_duration );
  FD_MHIST_COPY( PACK, TXN_INSERT_DURATION_NANOS,            ctx->insert_duration   );
  FD_MHIST_COPY( PACK, MICROBLOCK_COMPLETE_DURATION_NANOS,   ctx->complete_duration );
  FD_MCNT_SET      ( PACK, AUCTION_STARTED,        ctx->auction_started   );
  FD_MCNT_SET      ( PACK, AUCTION_CANCELLED,      ctx->auction_cancelled );
  FD_MCNT_ENUM_COPY( PACK, AUCTION_ENDED,               ctx->auction_ended               );
  FD_MCNT_ENUM_COPY( PACK, BLOCK_ENGINE_SLOT_ATTEMPTED, ctx->block_engine_slot_attempted );
  FD_MHIST_COPY    ( PACK, AUCTION_DURATION_NANOS,           ctx->auction_duration             );
  FD_MHIST_COPY    ( PACK, BLOCK_ENGINE_FIRST_TXN_DELAY_NANOS, ctx->block_engine_first_txn_delay );

  fd_pack_metrics_write( ctx->pack );
}

static inline void
during_housekeeping( fd_pack_ctx_t * ctx ) {
  if( FD_UNLIKELY( fd_clock_tile_recal_due( ctx->clock ) ) ) {
    fd_clock_tile_recal( ctx->clock );
  }

  if( FD_UNLIKELY( ctx->crank->enabled && fd_keyswitch_state_query( ctx->crank->keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) {
    fd_memcpy( ctx->crank->identity_pubkey, ctx->crank->keyswitch->bytes, 32UL );
    fd_keyswitch_state( ctx->crank->keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
  }
}

static inline void
before_credit( fd_pack_ctx_t *     ctx,
               fd_stem_context_t * stem,
               int *               charge_busy ) {
  (void)stem;

  if( FD_UNLIKELY( (ctx->cur_spot!=NULL) & !ctx->is_bundle ) ) {
    *charge_busy = 1;

    /* If we were overrun while processing a frag from an in, then
       cur_spot is left dangling and not cleaned up, so clean it up here
       (by returning the slot to the pool of free slots).  If the last
       transaction was a bundle, then we don't want to return it.  When
       we try to process the first transaction in the next bundle, we'll
       see we never got the full bundle and cancel the whole last
       bundle, returning all the storage to the pool. */
    fd_pack_insert_txn_cancel( ctx->pack, ctx->cur_spot );
    ctx->cur_spot = NULL;
  }
}

static inline int
prevent_park( fd_pack_ctx_t * ctx ) {
  /* skip_cnt counts loop iterations, not time, never park through it */
  return ctx->skip_cnt>0L;
}

static inline void
auction_end( fd_pack_ctx_t * ctx,
             long            now_tick,
             ulong           reason ) {
  if( !fd_pack_auction_running( ctx->pack ) ) return;
  ctx->auction_ended[ reason ]++;
  fd_histf_sample( ctx->auction_duration, (ulong)fd_long_max( now_tick-ctx->auction_start_tick, 0L ) );
  fd_pack_auction_end( ctx->pack );
}

/* end_slot ends our leader slot: it publishes done packing to motor,
   with reason (FD_PACK_END_SLOT_REASON_*), and drains the execles. */

static void
end_slot( fd_pack_ctx_t *     ctx,
          fd_stem_context_t * stem,
          long                now,
          int                 reason,
          char const *        reason_str ) {
  fd_done_packing_t * done_packing = fd_chunk_to_laddr( ctx->poh_out.mem, ctx->poh_out.chunk );
  get_done_packing( ctx, done_packing, reason ); /* needs to be called before fd_pack_end_block */
  log_end_block_metrics( ctx, now, reason_str, done_packing->limits_usage->block_cost ); /* reads gauges fd_pack_end_block resets */
  fd_pack_end_block( ctx->pack );
  fd_pack_get_top_writers( ctx->pack, done_packing->limits_usage->top_writers ); /* needs to be called after fd_pack_end_block */

  if( FD_UNLIKELY( ctx->builder->engine_active_fseq ) ) ctx->block_engine_slot_attempted[ ctx->builder->slot_result ]++;

  metrics_write( ctx ); /* final for the slot before poh ends it */
  fd_stem_publish( stem, ctx->poh_out.out_idx, fd_disco_execle_sig( ctx->leader_slot, ctx->pack_idx ), ctx->poh_out.chunk, sizeof(fd_done_packing_t), 0UL, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ) );
  ctx->poh_out.chunk = fd_dcache_compact_next( ctx->poh_out.chunk, sizeof(fd_done_packing_t), ctx->poh_out.chunk0, ctx->poh_out.wmark );
  ctx->pack_idx++;

  auction_end( ctx, now, FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_SLOT_END_IDX );
  ctx->drain_execle        = 1;
  ctx->leader_slot         = ULONG_MAX;
  ctx->leader_bank_seq     = ULONG_MAX; /* late rebates for the bank are dropped */
  ctx->slot_microblock_cnt = 0UL;
  ctx->slot_end_held       = 0;

  ctx->builder->sched_enabled = 0;
  remove_ib( ctx );
  if( FD_UNLIKELY( ctx->builder->engine_active_fseq ) ) {
    if( FD_UNLIKELY( ctx->current_bundle->bundle && (ctx->current_bundle->flags & FD_TXN_P_FLAGS_BLOCK_ENGINE) ) ) {
      cancel_partial_bundle( ctx );
    }
    ulong deleted = fd_pack_delete_block_engine_bundles( ctx->pack );
    FD_MCNT_INC( PACK, TXN_DROPPED_EXPIRED, deleted );
  }

  update_metric_state( ctx, now, FD_PACK_METRIC_STATE_LEADER,      0 );
  update_metric_state( ctx, now, FD_PACK_METRIC_STATE_EXECLES,     0 );
  update_metric_state( ctx, now, FD_PACK_METRIC_STATE_MICROBLOCKS, 0 );
}

static void
begin_slot( fd_pack_ctx_t * ctx,
            long            now_ticks,
            int             resume );

static inline void
auction_begin( fd_pack_ctx_t * ctx,
               long            now_tick ) {
  ctx->auction_last_attempt_tick = now_tick;
  ctx->auction_next_tick         = now_tick+ctx->auction_interval_tick;

  long  span    = fd_long_max( ctx->leader_slot_end_tick-ctx->leader_slot_start_tick, 1L );
  long  elapsed = fd_long_min( fd_long_max( now_tick+ctx->auction_interval_tick-ctx->leader_slot_start_tick, 0L ), span );
  ulong limit   = (ulong)( (double)ctx->limits.slot_max_cost*(double)elapsed/(double)span );
  if( FD_UNLIKELY( fd_pack_current_block_cost( ctx->pack )>=limit ) ) {
    ctx->auction_cancelled++;
    return;
  }

  ctx->auction_started++;
  ctx->auction_start_tick = now_tick;
  ctx->auction_cu_limit   = limit;
  fd_pack_auction_begin( ctx->pack );
}

static void
publish_leader_state( fd_pack_ctx_t *     ctx,
                      fd_stem_context_t * stem,
                      long                now_tick ) {
  fd_became_leader_t const * leader = ctx->_became_leader;
  fd_pack_leader_state_t *   state  = fd_chunk_to_laddr( ctx->bundle_out.mem, ctx->bundle_out.chunk );
  long elapsed_ns = fd_long_max( fd_clock_tile_tickcount_to_wallclock( ctx->clock, now_tick )-leader->slot_start_ns, 0L );
  state->slot          = ctx->leader_slot;
  state->slot_start_ns = leader->slot_start_ns;
  state->slot_end_ns   = ctx->slot_end_ns;
  state->tick          = leader->tick_duration_ns ? fd_ulong_min( (ulong)elapsed_ns/leader->tick_duration_ns, leader->ticks_per_slot ) : 0UL;
  state->cus_remaining = fd_ulong_sat_sub( ctx->limits.slot_max_cost, fd_pack_current_block_cost( ctx->pack ) );
  fd_stem_publish( stem, ctx->bundle_out.out_idx, state->slot, ctx->bundle_out.chunk, sizeof(fd_pack_leader_state_t), 0UL, 0UL, fd_frag_meta_ts_comp( now_tick ) );
  ctx->bundle_out.chunk = fd_dcache_compact_next( ctx->bundle_out.chunk, sizeof(fd_pack_leader_state_t), ctx->bundle_out.chunk0, ctx->bundle_out.wmark );
  ctx->leader_state_next_tick = now_tick + (long)( (double)FD_PACK_LEADER_STATE_INTERVAL_NS*ctx->clock->epoch->w );
}

static inline long
next_deadline( fd_pack_ctx_t * ctx ) {
  if( FD_LIKELY( ctx->leader_slot==ULONG_MAX ) ) return LONG_MAX;
  long now      = fd_tickcount();
  long deadline = fd_clock_tile_wallclock_to_tickcount( ctx->clock, ctx->slot_end_ns );
  if( FD_UNLIKELY( ctx->bundle_out.out_idx!=ULONG_MAX ) ) deadline = fd_long_min( deadline, ctx->leader_state_next_tick );
  if( ctx->strategy==FD_PACK_STRATEGY_AUCTION ) {
    if( now<ctx->auction_final_start_tick ) {
      deadline = fd_long_min( deadline, fd_long_min( ctx->auction_next_tick, ctx->auction_final_start_tick ) );
    }
    return deadline;
  }
  ulong enabled = fd_ulong_min( fd_pack_pacing_enabled_bank_cnt( ctx->pacer, now ), ctx->execle_cnt );
  if( FD_UNLIKELY( enabled>=ctx->execle_cnt ) ) return deadline;
  return fd_long_min( deadline, fd_pack_pacing_next_enable( ctx->pacer, enabled ) );
}

static inline void
after_credit( fd_pack_ctx_t *     ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in FD_PARAM_UNUSED,
              int *               charge_busy ) {
  if( FD_UNLIKELY( (ctx->skip_cnt--)>0L ) ) return; /* It would take ages for this to hit LONG_MIN */

  long now = fd_tickcount();

  /* Once we fall back, pack locally for the rest of the slot. */
  if( FD_UNLIKELY( ctx->builder->sched_enabled ) ) {
    int disconnected = !fd_fseq_query( ctx->builder->engine_active_fseq );
    if( FD_UNLIKELY( disconnected || now>=ctx->builder->midpoint_tick ) ) {
      ctx->builder->sched_enabled = 0;
      ctx->builder->slot_result   = disconnected ? FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_V_DISCONNECTED_IDX
                                                 : FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_V_MIDPOINT_IDX;
      FD_LOG_WARNING(( "block engine fallback for slot %lu (%s)", ctx->leader_slot, disconnected ? "disconnected" : "midpoint" ));
    }
  }

  /* If we are leader and are due to send a status update to the bundle
     tile, send one. */
  if( FD_UNLIKELY( ctx->leader_slot!=ULONG_MAX && ctx->bundle_out.out_idx!=ULONG_MAX && now>=ctx->leader_state_next_tick &&
                   ctx->parent_switch==FD_PACK_PARENT_SWITCH_NONE && !ctx->slot_end_held ) ) {
    publish_leader_state( ctx, stem, now );
    *charge_busy = 1;
  }

  ulong execle_cnt = ctx->execle_cnt;

  int pacing_execle_cnt = (int)fd_ulong_min( fd_pack_pacing_enabled_bank_cnt( ctx->pacer, now ), execle_cnt );

  /* If any execle are busy, check one of the busy ones see if it is
     still busy. */
  if( FD_LIKELY( ctx->execle_idle_bitset!=fd_ulong_mask_lsb( (int)execle_cnt ) ) ) {
    int   poll_cursor = ctx->poll_cursor;
    ulong busy_bitset = (~ctx->execle_idle_bitset) & fd_ulong_mask_lsb( (int)execle_cnt );

    /* Suppose execle_cnt is 4 and idle_bitset looks something like this
       (pretending it's a uchar):
                0000 1001
                       ^ busy cursor is 1
       Then busy_bitset is
                0000 0110
       Rotate it right by 2 bits
                1000 0001
       Find lsb returns 0, so busy cursor remains 2, and we poll
       execle 2.

       If instead idle_bitset were
                0000 1110
                       ^
       The rotated version would be
                0100 0000
       Find lsb will return 6, so busy cursor would be set to 0, and
       we'd poll execle 0, which is the right one. */
    poll_cursor++;
    poll_cursor = (poll_cursor + fd_ulong_find_lsb( fd_ulong_rotate_right( busy_bitset, (poll_cursor&63) ) )) & 63;

    if( FD_UNLIKELY(
        /* if microblock duration is 0, bypass the execle_ready_at check
           to avoid a potential cache miss.  Can't use an ifdef here
           because FD_UNLIKELY is a macro, but the compiler should
           eliminate the check easily. */
        ( (MICROBLOCK_DURATION_NS==0L) || (ctx->execle_ready_at[poll_cursor]<now) ) &&
        (fd_fseq_query( ctx->execle_current[poll_cursor] )==ctx->execle_expect[poll_cursor]) ) ) {
      *charge_busy = 1;
      ctx->execle_idle_bitset |= 1UL<<poll_cursor;

      long complete_duration = -fd_tickcount();
      int completed = fd_pack_microblock_complete( ctx->pack, (ulong)poll_cursor );
      complete_duration      += fd_tickcount();
      if( FD_LIKELY( completed ) ) fd_histf_sample( ctx->complete_duration, (ulong)complete_duration );
    }

    ctx->poll_cursor = poll_cursor;
  }


  /* Our slot is switching to a new parent.  Once every execle is idle,
     no microblock of the old bank is left, so tell motor, in pack_idx
     order.  Then, once the new bank is built, resume the slot on it:
     motor continues the hash chain from the new parent before taking
     any of its microblocks.  In between nothing is scheduled, and the
     slot doesn't end. */
  if( FD_UNLIKELY( ctx->parent_switch==FD_PACK_PARENT_SWITCH_DRAINING ) ) {
    if( FD_LIKELY( ctx->execle_idle_bitset==fd_ulong_mask_lsb( (int)execle_cnt ) ) ) {
      fd_pack_update_parent_t * msg = fd_chunk_to_laddr( ctx->poh_out.mem, ctx->poh_out.chunk );
      *msg = *ctx->update_parent_pending;
      fd_stem_publish( stem, ctx->poh_out.out_idx, fd_disco_execle_sig( msg->slot, ctx->pack_idx ), ctx->poh_out.chunk, sizeof(fd_pack_update_parent_t), 0UL, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ) );
      ctx->poh_out.chunk = fd_dcache_compact_next( ctx->poh_out.chunk, sizeof(fd_pack_update_parent_t), ctx->poh_out.chunk0, ctx->poh_out.wmark );
      ctx->pack_idx++;
      ctx->parent_switch = FD_PACK_PARENT_SWITCH_DRAINED;
      *charge_busy = 1;
    }
    return;
  }

  if( FD_UNLIKELY( ctx->parent_switch==FD_PACK_PARENT_SWITCH_DRAINED && ctx->switch_abandoned ) ) {
    ctx->update_parent_bank->slot = ULONG_MAX; /* replay builds none once it gave the slot up */
    ctx->parent_switch            = FD_PACK_PARENT_SWITCH_NONE;
    ctx->switch_abandoned         = 0;
    end_slot( ctx, stem, now, FD_PACK_END_SLOT_REASON_ABANDONED, "abandoned" );
    *charge_busy = 1;
    return;
  }

  if( FD_UNLIKELY( ctx->parent_switch==FD_PACK_PARENT_SWITCH_DRAINED ) ) {
    if( FD_LIKELY( ctx->update_parent_bank->slot==ULONG_MAX ) ) return;

    *ctx->_became_leader = *ctx->update_parent_bank;
    ctx->update_parent_bank->slot = ULONG_MAX;
    ctx->parent_switch            = FD_PACK_PARENT_SWITCH_NONE;
    begin_slot( ctx, now, 1 );

    fd_pack_resume_t * msg = fd_chunk_to_laddr( ctx->poh_out.mem, ctx->poh_out.chunk );
    msg->slot = ctx->leader_slot;
    memcpy( msg->parent_blockhash, ctx->_became_leader->parent_blockhash.uc, sizeof(fd_hash_t) );
    fd_stem_publish( stem, ctx->poh_out.out_idx, fd_disco_execle_sig( ctx->leader_slot, ctx->pack_idx ), ctx->poh_out.chunk, sizeof(fd_pack_resume_t), 0UL, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ) );
    ctx->poh_out.chunk = fd_dcache_compact_next( ctx->poh_out.chunk, sizeof(fd_pack_resume_t), ctx->poh_out.chunk0, ctx->poh_out.wmark );
    ctx->pack_idx++;
    *charge_busy = 1;
    return;
  }

  /* A slot on an optimistic parent ended, and waits for replay to
     confirm the parent (fast leader handover): nothing is scheduled.
     The slot ends on REPLAY_SIG_CONFIRM_PARENT, goes on on a new bank
     after REPLAY_SIG_UPDATE_PARENT, or is given up on
     REPLAY_SIG_ABANDON_LEADER. */
  if( FD_UNLIKELY( ctx->slot_end_held ) ) return;

  /* If we time out on our slot, then stop being leader. */
  if( FD_UNLIKELY( ctx->leader_slot!=ULONG_MAX &&
                   fd_clock_tile_tickcount_to_wallclock( ctx->clock, now )>=ctx->slot_end_ns ) ) {
    *charge_busy = 1;

    /* On an unconfirmed parent, stop the slot without ending it: done
       packing waits for replay (see slot_end_held). */
    if( FD_UNLIKELY( ctx->slot_parent_unconfirmed ) ) {
      auction_end( ctx, now, FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_SLOT_END_IDX );
      remove_ib( ctx );
      ctx->slot_end_held        = 1;
      ctx->slot_end_held_reason = FD_PACK_END_SLOT_REASON_TIME;
      return;
    }
    end_slot( ctx, stem, now, FD_PACK_END_SLOT_REASON_TIME, "time" );
    return;
  }

  /* Am I in drain mode?  If so, check if I can exit it */
  if( FD_UNLIKELY( ctx->drain_execle ) ) {
    if( FD_LIKELY( ctx->execle_idle_bitset==fd_ulong_mask_lsb( (int)execle_cnt ) ) ) {
      ctx->drain_execle = 0;

      /* Notify consumers of pack_poh (e.g. the GUI) that execle are
         drained by sending a FD_PACK_MSG_DONE_DRAINING sig. */
      fd_stem_publish( stem, ctx->poh_out.out_idx, FD_PACK_MSG_DONE_DRAINING, 0UL, 0UL, 0UL, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ) );
      *charge_busy = 1;
      return;
    } else {
      return;
    }
  }

  /* Am I leader? */
  if( FD_UNLIKELY( ctx->leader_slot==ULONG_MAX ) ) {
    return;
  }

  if( ctx->strategy==FD_PACK_STRATEGY_AUCTION ) {
    if( now>=ctx->auction_final_start_tick ) {
      auction_end( ctx, now, FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_FINAL_IDX );
    } else if( now>=ctx->auction_next_tick ) {
      /* End the current auction, if one is running. This will flush
         all transactions held in next_auction. */
      auction_end( ctx, now, FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_RESTARTED_IDX );
      /* Start the new auction, holding any new transactions in
         next_auction. */
      auction_begin( ctx, now );
    }
  }

  /* Have I sent the max allowed microblocks? Nothing to do. */
  if( FD_UNLIKELY( ctx->slot_microblock_cnt>=ctx->slot_max_microblocks ) ) return;

  /* Hold block engine work until replay confirms the parent block so
     dispatched batches cannot be lost on a parent switch. */
  if( FD_UNLIKELY( ctx->builder->sched_enabled && ctx->slot_parent_unconfirmed ) ) return;

  int   any_ready     = 0;
  int   any_scheduled = 0;
  ulong bundle_id     = 0UL;

  *charge_busy = 1;

  if( FD_LIKELY( ctx->crank->enabled ) ) {
    block_builder_info_t const * top_meta = fd_pack_peek_bundle_meta( ctx->pack );
    if( FD_UNLIKELY( top_meta ) ) {
      /* Have bundles, in a reasonable state to crank. */
      bundle_id = top_meta->bundle_id;

      fd_txn_e_t * _bundle[ 1UL ];
      fd_txn_e_t * const * bundle = fd_pack_insert_bundle_init( ctx->pack, _bundle, 1UL );

      /* The memo will only get set on-chain if fd_bundle_crank_generate
         decides to emit a new crank.  This means that the memo can be
         updated (e.g. fallback from builder to local packing) without
         seeing a new bundle crank txn. */
      if( ctx->crank->block_engine_memo[ 0 ] ) fd_bundle_crank_gen_set_memo( ctx->crank->gen, ctx->builder->sched_enabled ? ctx->crank->block_engine_memo : schedule_strategy_strings[ ctx->strategy ] );

      ulong txn_sz = fd_bundle_crank_generate( ctx->crank->gen, ctx->crank->prev_config, top_meta->commission_pubkey,
          ctx->crank->identity_pubkey, ctx->crank->tip_receiver_owner, ctx->crank->epoch, top_meta->commission,
          bundle[0]->txnp->payload, TXN( bundle[0]->txnp ) );

      if( FD_LIKELY( txn_sz==0UL ) ) { /* Everything in good shape! */
        fd_pack_insert_bundle_cancel( ctx->pack, bundle, 1UL );
        fd_pack_set_initializer_bundles_ready( ctx->pack, 1 );
        ctx->crank->metrics[ 0 ]++; /* BUNDLE_CRANK_ATTEMPTED_UP_TO_DATE */
      }
      else if( FD_LIKELY( txn_sz<ULONG_MAX ) ) {
        bundle[0]->txnp->payload_sz  = (ushort)txn_sz;
        bundle[0]->txnp->source_tpu  = FD_TXN_M_TPU_SOURCE_BUNDLE;
        bundle[0]->txnp->source_ipv4 = 0; /* not applicable */
        bundle[0]->txnp->scheduler_arrival_time_nanos = fd_clock_tile_now( ctx->clock );
        bundle[0]->txnp->first_seen_nanos = bundle[0]->txnp->scheduler_arrival_time_nanos;
        memcpy( bundle[0]->txnp->payload+TXN(bundle[0]->txnp)->recent_blockhash_off, ctx->crank->recent_blockhash, 32UL );

        fd_keyguard_client_sign( ctx->crank->keyguard_client, bundle[0]->txnp->payload+1UL,
            bundle[0]->txnp->payload+65UL, txn_sz-65UL, FD_KEYGUARD_SIGN_TYPE_ED25519 );

        memcpy( ctx->crank->last_sig, bundle[0]->txnp->payload+1UL, 64UL );

        ctx->crank->ib_inserted = 1;
        ulong deleted;
        int retval = fd_pack_insert_bundle_fini( ctx->pack, bundle, 1UL, ctx->block_height-1UL, FD_TXN_P_FLAGS_BUNDLE | FD_TXN_P_FLAGS_INITIALIZER_BUNDLE, NULL, &deleted );
        FD_MCNT_INC( PACK, TXN_EVICTED, deleted );
        ctx->insert_result[ retval + FD_PACK_INSERT_RETVAL_OFF ]++;
        if( FD_UNLIKELY( retval<0 ) ) {
          fd_pack_set_initializer_bundles_ready( ctx->pack, 0 );
          if( ctx->builder->sched_enabled ) {
            ctx->builder->sched_enabled = 0;
            ctx->builder->slot_result   = FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_V_CRANK_FAILED_IDX;
          }
          ctx->crank->metrics[ 3 ]++; /* BUNDLE_CRANK_ATTEMPTED_INSERTION_FAILED */
          FD_LOG_WARNING(( "inserting initializer bundle returned %i", retval ));
        } else {
          /* Update the cached copy of the on-chain state.  This seems a
             little dangerous, since we're updating it as if the bundle
             succeeded without knowing if that's true, but here's why
             it's safe:

             Until the initializer bundle is scheduled, peek_bundle_meta
             returns NULL because the top bundle is an initializer.  Once
             scheduled, [Pending] state keeps it NULL until the rebate.

             Then, if the initializer bundle failed, we'll go into
             [Failed] IB state until the end of the block, which will
             cause top_meta to remain NULL so we don't read these values
             again.

             Otherwise, the initializer bundle succeeded, which means
             that these are the right values to use. */
          fd_bundle_crank_apply( ctx->crank->gen, ctx->crank->prev_config, top_meta->commission_pubkey,
                                 ctx->crank->tip_receiver_owner, ctx->crank->epoch, top_meta->commission );
          ctx->crank->metrics[ 1 ]++; /* BUNDLE_CRANK_ATTEMPTED_INSERTED */
        }
      } else {
        /* Already logged a warning in this case */
        fd_pack_set_initializer_bundles_ready( ctx->pack, 0 );
        if( ctx->builder->sched_enabled ) {
          ctx->builder->sched_enabled = 0;
          ctx->builder->slot_result   = FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_V_CRANK_FAILED_IDX;
        }
        fd_pack_insert_bundle_cancel( ctx->pack, bundle, 1UL );
        ctx->crank->metrics[ 2 ]++; /* BUNDLE_CRANK_ATTEMPTED_CREATION_FAILED */
      }
    }
  }

  /* Try to schedule the next microblock. */
  if( FD_LIKELY( ctx->execle_idle_bitset ) ) { /* Optimize for schedule */
    any_ready = 1;

    int i = fd_ulong_find_lsb( ctx->execle_idle_bitset );

    int flags;

    switch( ctx->strategy ) {
      default:
      case FD_PACK_STRATEGY_PERF:
        flags = FD_PACK_SCHEDULE_BUNDLE | FD_PACK_SCHEDULE_TXN;
        break;
      case FD_PACK_STRATEGY_BALANCED:
        /* It doesn't really make much sense to pace bundles, because
           they get scheduled in FIFO order.  However, we keep pacing
           for normal transactions (votes included).  For example, if
           pacing_execle_cnt is 0, then pack won't schedule normal
           transactions to any execle tile. */
        flags = fd_int_if( i==0,                FD_PACK_SCHEDULE_BUNDLE, 0 )
              | fd_int_if( i<pacing_execle_cnt, FD_PACK_SCHEDULE_TXN,    0 );
        break;
      case FD_PACK_STRATEGY_AUCTION: {
        int allow = fd_pack_auction_running( ctx->pack ) | (now>=ctx->auction_final_start_tick);
        flags     = FD_PACK_SCHEDULE_BUNDLE | fd_int_if( allow, FD_PACK_SCHEDULE_TXN, 0 );
        break;
      }
    }
    flags = builder_schedule_flags( ctx, i, now, flags );

    fd_pack_out_ctx_t * execle_out = &ctx->execle_out[ i ];
    fd_txn_e_t * microblock_dst = fd_chunk_to_laddr( execle_out->mem, execle_out->chunk );
    long schedule_duration = -fd_tickcount();
    ulong schedule_cnt = fd_pack_schedule_next_microblock( ctx->pack, CUS_PER_MICROBLOCK, (ulong)i, flags, microblock_dst );
    schedule_duration      += fd_tickcount();
    fd_histf_sample( (schedule_cnt>0UL) ? ctx->schedule_duration : ctx->no_sched_duration, (ulong)schedule_duration );

    if( fd_pack_auction_running( ctx->pack ) ) {
      /* End the auction early if we have reached the CU limit. */
      if( fd_pack_current_block_cost( ctx->pack )>=ctx->auction_cu_limit ) {
        auction_end( ctx, now, FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_LIMIT_IDX );
      }
    }

    if( FD_LIKELY( schedule_cnt ) ) {
      any_scheduled = 1;
      long  now2   = fd_tickcount();
      ulong tsorig = (ulong)fd_frag_meta_ts_comp( now  ); /* A bound on when we observed execle was idle */
      ulong tspub  = (ulong)fd_frag_meta_ts_comp( now2 );
      ulong chunk  = execle_out->chunk;
      ulong msg_sz = schedule_cnt*sizeof(fd_txn_e_t);
      fd_microblock_execle_trailer_t * trailer = (fd_microblock_execle_trailer_t*)(microblock_dst+schedule_cnt);
      trailer->bank_idx = ctx->leader_bank_idx;
      trailer->bank_seq = ctx->leader_bank_seq;
      trailer->microblock_idx = ctx->slot_microblock_cnt;
      trailer->pack_idx = ctx->pack_idx;
      trailer->pack_txn_idx = ctx->pack_txn_cnt;
      int is_engine = !!(microblock_dst->txnp->flags & FD_TXN_P_FLAGS_BLOCK_ENGINE);
      trailer->is_bundle = !!(microblock_dst->txnp->flags & FD_TXN_P_FLAGS_BUNDLE);
      trailer->bundle_id = is_engine ? bundle_id : 0UL;

      /* When sending MAX_TXN_PER_MICROBLOCK transactions as fd_txn_e_t
         to execle, there must be room for the trailer at the end. */
      FD_STATIC_ASSERT( MAX_TXN_PER_MICROBLOCK*sizeof(fd_txn_e_t)+sizeof(fd_microblock_execle_trailer_t)<=MAX_MICROBLOCK_SZ, pack_execle_mtu );

      ulong sig = fd_disco_poh_sig( ctx->leader_slot, POH_PKT_TYPE_MICROBLOCK, (ulong)i );
      ctx->execle_expect[ i ] = fd_stem_publish( stem, execle_out->out_idx, sig, chunk, msg_sz+sizeof(fd_microblock_execle_trailer_t), 0UL, tsorig, tspub );
      ctx->execle_ready_at[i] = now2 + (long)ctx->microblock_duration_ticks;
      execle_out->chunk = fd_dcache_compact_next( execle_out->chunk, msg_sz+sizeof(fd_microblock_execle_trailer_t), execle_out->chunk0, execle_out->wmark );
      ctx->slot_microblock_cnt += fd_ulong_if( trailer->is_bundle, schedule_cnt, 1UL );
      ctx->pack_idx += fd_uint_if( trailer->is_bundle, (uint)schedule_cnt, 1U );
      ctx->pack_txn_cnt += schedule_cnt;
      ctx->slot_bundle_txn_cnt += fd_ulong_if( trailer->is_bundle, schedule_cnt, 0UL );

      ctx->execle_idle_bitset = fd_ulong_pop_lsb( ctx->execle_idle_bitset );
      ctx->skip_cnt           = (long)schedule_cnt * fd_long_if( ctx->use_consumed_cus, (long)execle_cnt/2L, 1L );
      fd_pack_pacing_update_consumed_cus( ctx->pacer, fd_pack_current_block_cost( ctx->pack ), now2 );

      ctx->last_sched_metrics->time = now2;
      fd_pack_get_sched_metrics( ctx->pack, ctx->last_sched_metrics->sched_results );

      /* If we're using CU rebates, then we have one in for each execle
         in addition to the two normal ones.  We want to skip schedule
         attempts for (execle_cnt + 1) link polls after a successful
         schedule attempt. */
      fd_long_store_if( ctx->use_consumed_cus, &(ctx->skip_cnt), (long)(ctx->execle_cnt + 1) );
    }
  }

  update_metric_state( ctx, now, FD_PACK_METRIC_STATE_EXECLES,     any_ready     );
  update_metric_state( ctx, now, FD_PACK_METRIC_STATE_MICROBLOCKS, any_scheduled );
  now = fd_tickcount();
  update_metric_state( ctx, now, FD_PACK_METRIC_STATE_TRANSACTIONS, fd_pack_avail_txn_cnt( ctx->pack )>0 );

  /* Did we send the maximum allowed microblocks? Then end the slot. */
  if( FD_UNLIKELY( ctx->slot_microblock_cnt==ctx->slot_max_microblocks )) {
    *charge_busy = 1;

    /* The pack object also does this accounting and increases this
       metric, but we end the slot early so won't see it unless we also
       increment it here. */
    FD_MCNT_INC( PACK, BLOCK_MICROBLOCK_LIMIT_REACHED, 1UL );

    if( FD_UNLIKELY( ctx->slot_parent_unconfirmed ) ) {
      auction_end( ctx, now, FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_SLOT_END_IDX );
      remove_ib( ctx );
      ctx->slot_end_held        = 1;
      ctx->slot_end_held_reason = FD_PACK_END_SLOT_REASON_MICROBLOCK;
      return;
    }
    end_slot( ctx, stem, now, FD_PACK_END_SLOT_REASON_MICROBLOCK, "microblock" );
    return;
  }
}


/* At this point, we have started receiving frag seq with details in
   mline at time now.  Speculatively process it here. */

static inline int
before_frag( fd_pack_ctx_t * ctx,
             ulong           in_idx,
             ulong           seq FD_PARAM_UNUSED,
             ulong           sig ) {
  if( FD_UNLIKELY( ctx->in_kind[ in_idx ]==IN_KIND_REPLAY ) ) {
    return sig!=REPLAY_SIG_TXN_EXECUTED   && sig!=REPLAY_SIG_BECAME_LEADER      &&
           sig!=REPLAY_SIG_UPDATE_PARENT  && sig!=REPLAY_SIG_UPDATE_PARENT_BANK &&
           sig!=REPLAY_SIG_CONFIRM_PARENT && sig!=REPLAY_SIG_ABANDON_LEADER;
  }
  if( FD_UNLIKELY( ctx->in_kind[ in_idx ]==IN_KIND_EXECLE ) ) {
    return sig!=ctx->leader_bank_seq; /* rebates are keyed by bank, see during_frag */
  }
  return 0;
}

static inline void
during_frag( fd_pack_ctx_t * ctx,
             ulong           in_idx,
             ulong           seq FD_PARAM_UNUSED,
             ulong           sig,
             ulong           chunk,
             ulong           sz,
             ulong           ctl FD_PARAM_UNUSED ) {

  uchar const * dcache_entry = fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk );

  switch( ctx->in_kind[ in_idx ] ) {
  case IN_KIND_REPLAY: {
    if( FD_LIKELY( sig==REPLAY_SIG_TXN_EXECUTED ) ) {
      fd_replay_txn_executed_t const * txn_executed = fd_type_pun_const( dcache_entry );
      ctx->txn_committed = !!txn_executed->is_committable;
      if( FD_UNLIKELY( !txn_executed->is_committable ) ) return;
      memcpy( ctx->executed_txn_sig, fd_txn_get_signatures( TXN(txn_executed->txn), txn_executed->txn->payload ), FD_TXN_SIGNATURE_SZ );
      return;
    }
    if( FD_UNLIKELY( sig==REPLAY_SIG_UPDATE_PARENT ) ) {
      if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz!=sizeof(fd_replay_update_parent_t) ) )
        FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));
      fd_memcpy( ctx->_replay_update_parent, dcache_entry, sizeof(fd_replay_update_parent_t) );
      return;
    }
    if( FD_UNLIKELY( sig==REPLAY_SIG_UPDATE_PARENT_BANK ) ) {
      if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz!=sizeof(fd_replay_update_parent_bank_t) ) )
        FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));
      fd_memcpy( ctx->update_parent_bank, dcache_entry, sizeof(fd_replay_update_parent_bank_t) );
      return;
    }
    if( FD_UNLIKELY( sig==REPLAY_SIG_CONFIRM_PARENT ) ) {
      if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz!=sizeof(fd_replay_confirm_parent_t) ) )
        FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));
      fd_memcpy( ctx->_parent_confirmation, dcache_entry, sizeof(fd_replay_confirm_parent_t) );
      return;
    }
    if( FD_UNLIKELY( sig==REPLAY_SIG_ABANDON_LEADER ) ) {
      if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz!=sizeof(fd_replay_abandon_leader_t) ) )
        FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));
      fd_memcpy( ctx->_abandon_leader, dcache_entry, sizeof(fd_replay_abandon_leader_t) );
      return;
    }

    if( FD_LIKELY( sig!=REPLAY_SIG_BECAME_LEADER ) ) return;

    /* There was a leader transition.  Handle it. */
    if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz!=sizeof(fd_became_leader_t) ) )
      FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));

    fd_memcpy( ctx->_became_leader, dcache_entry, sizeof(fd_became_leader_t) );
    return;
  }
  case IN_KIND_EXECLE: {
    FD_TEST( ctx->use_consumed_cus );
    if( FD_UNLIKELY( sig!=ctx->leader_bank_seq ) ) return; /* for a previous bank*/

    if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz<FD_PACK_REBATE_MIN_SZ
          || sz>FD_PACK_REBATE_MAX_SZ ) )
      FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));

    ctx->pending_rebate_sz = sz;
    fd_memcpy( ctx->rebate, dcache_entry, sz );
    return;
  }
  case IN_KIND_RESOLV: {
    if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz>FD_TPU_RESOLVED_MTU ) )
      FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));

    fd_txn_m_t * txnm = (fd_txn_m_t *)dcache_entry;
    ulong payload_sz  = txnm->payload_sz;
    ulong txn_t_sz    = txnm->txn_t_sz;
    uint  source_ipv4 = txnm->source_ipv4;
    uchar source_tpu  = txnm->source_tpu;
    FD_TEST( payload_sz<=FD_TPU_MTU    );
    FD_TEST( txn_t_sz  <=FD_TXN_MAX_SZ );
    fd_txn_t * txn  = fd_txn_m_txn_t( txnm );

    ulong addr_table_sz = 32UL*txn->addr_table_adtl_cnt;
    FD_TEST( addr_table_sz<=32UL*FD_TXN_ALT_ADDR_MAX );

    if( FD_UNLIKELY( (ctx->leader_slot==ULONG_MAX) & (sig>ctx->highest_observed_block_height) ) ) {
      /* Using the resolv tile's knowledge of the current block height
         is a bit of a hack, since we don't get any info if there are no
         transactions and we're not leader.  We're actually in exactly
         the case where that's okay though.  The point of calling
         expire_before long before we become leader is so that we don't
         drop new but low-fee-paying transactions when pack is clogged
         with expired but high-fee-paying transactions.  That can only
         happen if we are getting transactions.

         FIXME: this should use rooted slots instead. */
      ctx->highest_observed_block_height = sig;
      ulong exp_cnt = fd_pack_expire_before( ctx->pack, fd_ulong_max( ctx->highest_observed_block_height, TRANSACTION_LIFETIME_SLOTS )-TRANSACTION_LIFETIME_SLOTS );
      FD_MCNT_INC( PACK, TXN_DROPPED_EXPIRED, exp_cnt );
    }

    ulong bundle_id = txnm->block_engine.bundle_id;
    if( FD_UNLIKELY( bundle_id ) ) {
      ctx->is_bundle = 1;
      if( FD_LIKELY( bundle_id!=ctx->current_bundle->id ) ) begin_bundle( ctx, txnm );
      if( FD_UNLIKELY( !ctx->current_bundle->bundle ) ) {
        if( ctx->current_bundle->drop_reason ) FD_MCNT_INC( PACK, TXN_DROPPED_BLOCK_ENGINE,   1UL );
        else                                   FD_MCNT_INC( PACK, TXN_DROPPED_PARTIAL_BUNDLE, 1UL );
        return; /* rejected or cancelled bundle */
      }
      ctx->cur_spot = ctx->current_bundle->bundle[ ctx->current_bundle->txn_received ];
      int is_nonce = fd_disco_tpu_is_durable_nonce( txn, fd_txn_m_payload( txnm ) );
      /* If it's a nonce transaction, we don't want to include the slot
         of the nonce in the min calculation, so we use the highest
         block height we know about, which might be block_height if
         we've been leader for a while in a row. */
      ulong block_height_to_use = fd_ulong_if( is_nonce, fd_ulong_max( ctx->block_height, ctx->highest_observed_block_height ), sig );
      ctx->current_bundle->min_blockhash_height = fd_ulong_min( ctx->current_bundle->min_blockhash_height, block_height_to_use );
    } else {
      ctx->is_bundle = 0;
      ctx->cur_spot = fd_pack_insert_txn_init( ctx->pack );
    }

    /* We get transactions from the resolv tile.
       The transactions should have been parsed and verified. */
    FD_MCNT_INC( PACK, TXN_RX, 1UL );

    fd_memcpy( ctx->cur_spot->txnp->payload, fd_txn_m_payload( txnm ), payload_sz    );
    fd_memcpy( TXN(ctx->cur_spot->txnp),     txn,                      txn_t_sz      );
    fd_memcpy( ctx->cur_spot->alt_accts,     fd_txn_m_alut( txnm ),    addr_table_sz );
    ctx->cur_spot->txnp->scheduler_arrival_time_nanos = fd_clock_tile_now( ctx->clock );
    ctx->cur_spot->txnp->first_seen_nanos = txnm->first_seen_nanos;
    ctx->cur_spot->txnp->payload_sz  = (ushort)payload_sz;
    ctx->cur_spot->txnp->source_ipv4 = source_ipv4;
    ctx->cur_spot->txnp->source_tpu  = source_tpu;

    break;
  }
  }
}



/* update_parent_replay stops our slot on its old bank, which replay
   killed to switch the slot to a new parent.  The slot does not end:
   no done packing goes out, it goes on on the new bank, so a held slot
   end is dropped.  Nothing is scheduled until every execle is idle,
   then after_credit sends PACK_UPDATE_PARENT.  A slot on an unconfirmed
   parent never ends, so we are still leader for it. */

static void
update_parent_replay( fd_pack_ctx_t * ctx,
                      long            now ) {
  fd_replay_update_parent_t const * kill = ctx->_replay_update_parent;
  FD_LOG_INFO(( "pack_update_parent(slot=%lu,parent=%lu)", kill->slot, kill->parent_slot ));
  FD_TEST( ctx->leader_slot==kill->slot && ctx->slot_parent_unconfirmed );

  fd_pack_update_parent_t * prefix = ctx->update_parent_pending;
  prefix->slot        = kill->slot;
  prefix->parent_slot = kill->parent_slot;
  prefix->bank_idx    = ctx->leader_bank_idx;
  prefix->bank_seq    = ctx->leader_bank_seq;
  memcpy( prefix->parent_dmr, kill->parent_dmr, sizeof(fd_hash_t) );
  FD_TEST( ctx->parent_switch==FD_PACK_PARENT_SWITCH_NONE );
  ctx->parent_switch           = FD_PACK_PARENT_SWITCH_DRAINING;
  ctx->slot_parent_unconfirmed = 0;
  ctx->slot_end_held           = 0;

  auction_end( ctx, now, FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_SLOT_END_IDX );
  remove_ib( ctx );
}

/* begin_slot starts packing for our leader slot as _became_leader
   describes it: its bank, limits, timing and bundle crank state.  With
   resume, the slot already started on another bank and switched parent
   (REPLAY_SIG_UPDATE_PARENT_BANK): it goes on on this one, keeping its
   start, with the old bank's block accounting cleared. */

static void
begin_slot( fd_pack_ctx_t * ctx,
            long            now_ticks,
            int             resume ) {
  long now_ns = fd_log_wallclock();

  ulong leader_slot = ctx->_became_leader->slot;
  ctx->leader_slot = leader_slot;
  ulong slots_left = 3UL - (leader_slot%4UL);
  long  slot_ns    = (long)( ctx->_became_leader->ticks_per_slot*ctx->_became_leader->tick_duration_ns );
  fd_pack_set_rotation_end_ns( ctx->pack, ctx->_became_leader->slot_end_ns + (long)slots_left*slot_ns );
  ctx->block_height = ctx->_became_leader->block_height;

  ulong prefix_data = 0UL;
  if( FD_LIKELY( !resume ) ) {
    ctx->slot_pack_start_ns  = now_ns;
    ctx->slot_bundle_txn_cnt = 0UL;
  } else {
    /* The old bank's block accounting is not the new bank's.  A slot
       start does not need this, the last slot's end cleared it.  The
       old bank's entry bytes stay in the slot though, they come off
       the byte budget below. */
    fd_pack_limits_usage_t usage[1];
    fd_pack_get_block_limits( ctx->pack, usage, NULL );
    prefix_data = usage->block_data_bytes;
    fd_pack_end_block( ctx->pack );
    ctx->slot_microblock_cnt = 0UL;
  }

  ulong exp_cnt = fd_pack_expire_before( ctx->pack, fd_ulong_max( ctx->block_height, TRANSACTION_LIFETIME_SLOTS )-TRANSACTION_LIFETIME_SLOTS );
  FD_MCNT_INC( PACK, TXN_DROPPED_EXPIRED, exp_cnt );

  ctx->leader_bank_idx         = ctx->_became_leader->bank_idx;
  ctx->leader_bank_seq         = ctx->_became_leader->bank_seq;
  ctx->slot_parent_unconfirmed = ctx->_became_leader->parent_unconfirmed;
  ctx->slot_end_held           = 0;
  ctx->slot_max_microblocks = ctx->_became_leader->max_microblocks_in_slot;

  /* Cap pack's entry bytes at the worst case: how many entry bytes
     fit in max_shred_idx given our shredding.  We fill a batch until
     the next microblock would not fit in two FEC sets, then pad out
     that batch.  An Alpenglow block has no tick entries besides the
     closing alpentick, which the end of block reserve covers. */
  ulong leader_max_shreds = fd_ulong_max( ctx->_became_leader->limits.slot_max_data_shreds, ctx->bench_max_shreds_per_block );
  ulong shreds            = fd_ulong_min( leader_max_shreds, ctx->max_shreds_per_block );
  ulong max_microblock_sz = sizeof(fd_entry_batch_header_t) + EFFECTIVE_TXN_PER_MICROBLOCK*FD_TPU_MTU;
  ulong base_max_data     = fd_shred_batch_pack_data_max( shreds, max_microblock_sz );
  FD_TEST( base_max_data );
  ctx->slot_max_data        = base_max_data;

  /* A slot that switched parent keeps the old bank's entries, the
     prefix, in front of the UpdateParent marker.  Those bytes are
     prefix_data, an upper bound: old bank rebates still in flight are
     dropped.  The marker costs FEC sets the worst case above does not
     count: shred closes the pending batch early, padded to at most 2
     FEC sets however few bytes it holds, and the marker takes 1 of its
     own.  Round those 3 up to 2 worst-case batches. */
  if( FD_UNLIKELY( resume ) ) {
    ulong marker_data  = 2UL*( FD_SHRED_BATCH_WMARK_CHAINED-max_microblock_sz );
    ctx->slot_max_data = fd_ulong_sat_sub( ctx->slot_max_data, prefix_data+marker_data );
  }

  ctx->limits.slot_max_cost                     = fd_ulong_min( ctx->_became_leader->limits.slot_max_cost, ctx->max_cost_per_block );
  ctx->limits.slot_max_write_cost_per_acct      = ctx->_became_leader->limits.slot_max_write_cost_per_acct;
  ctx->limits.slot_max_allocated_data_per_block = ctx->_became_leader->limits.slot_max_allocated_data_per_block;
  ctx->limits.slot_max_data_shreds              = leader_max_shreds;
  ctx->limits.slot_max_v1_account_locks         = ctx->_became_leader->limits.slot_max_v1_account_locks;

  double tick_per_ns = ctx->clock->epoch->w;
  long end_ticks = now_ticks + (long)((double)fd_long_max( ctx->_became_leader->slot_end_ns - now_ns, 1L )*tick_per_ns);
  /* We may still get overrun, but then we'll never use this and just
     reinitialize it the next time when we actually become leader. */
  fd_pack_pacing_init( ctx->pacer, now_ticks, end_ticks, (float)tick_per_ns, ctx->limits.slot_max_cost );

  if( FD_UNLIKELY( ctx->crank->enabled ) ) {
    /* If we get overrun, we'll just never use these values, but the
       old values aren't really useful either. */
    ctx->crank->epoch = ctx->_became_leader->epoch;
    *(ctx->crank->prev_config) = *(ctx->_became_leader->bundle->config);
    memcpy( ctx->crank->recent_blockhash,   ctx->_became_leader->bundle->last_blockhash,     32UL );
    memcpy( ctx->crank->tip_receiver_owner, ctx->_became_leader->bundle->tip_receiver_owner, 32UL );
  }

  FD_LOG_INFO(( "pack_became_leader(slot=%lu,ends_at=%ld,resume=%d)", ctx->leader_slot, ctx->_became_leader->slot_end_ns, resume ));

  update_metric_state( ctx, fd_tickcount(), FD_PACK_METRIC_STATE_LEADER, 1 );

  /* If there is currently an auction running from a previous slot, end it. */
  auction_end( ctx, now_ticks, FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_SLOT_END_IDX );

  ctx->slot_end_ns                   = ctx->_became_leader->slot_end_ns;
  if( FD_LIKELY( !resume ) ) ctx->leader_slot_start_tick = now_ticks + (long)((double)( ctx->_became_leader->slot_start_ns - now_ns )*tick_per_ns);
  ctx->leader_slot_end_tick          = end_ticks;
  ctx->auction_final_start_tick      = fd_long_if( ctx->leader_slot%4UL==3UL,
                                                   end_ticks-(long)(tick_per_ns*(double)FD_PACK_AUCTION_FINAL_NS), LONG_MAX );
  ctx->builder->local_start_tick     = ctx->builder->local_window_ns
                                     ? end_ticks-(long)(tick_per_ns*(double)ctx->builder->local_window_ns)
                                     : LONG_MAX;
  ctx->builder->leader_next_slot     = ctx->_became_leader->leader_next_slot;
  if( FD_LIKELY( !resume || ctx->builder->midpoint_tick!=LONG_MAX ) ) {
    ctx->builder->midpoint_tick = ctx->leader_slot_start_tick + (end_ticks-ctx->leader_slot_start_tick)/2L;
  }

  /* Block builder is active, stop local packing and drop any queued or
     partial bundles that we have. */
  if( FD_UNLIKELY( !resume && ctx->builder->engine_active_fseq ) ) {
    if( FD_UNLIKELY( !fd_fseq_query( ctx->builder->engine_active_fseq ) ) ) {
      ctx->builder->slot_result = FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_V_DISCONNECTED_IDX;
    } else if( FD_UNLIKELY( now_ticks>=ctx->builder->midpoint_tick ) ) {
      ctx->builder->slot_result = FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_V_MIDPOINT_IDX;
    } else {
      ctx->builder->sched_enabled = 1;
      ctx->builder->slot_result   = FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_V_COMPLETED_IDX;
      if( FD_UNLIKELY( ctx->current_bundle->bundle ) ) cancel_partial_bundle( ctx );
      ulong deleted = fd_pack_delete_bundles( ctx->pack );
      FD_MCNT_INC( PACK, TXN_EVICTED, deleted );
    }
  }
  ctx->skip_cnt                      = 0L;
  ctx->leader_state_next_tick        = now_ticks;
  ctx->auction_last_attempt_tick     = now_ticks - ctx->auction_interval_tick;
  ctx->auction_next_tick             = now_ticks;
  fd_pack_limits_t limits[ 1 ];
  limits->max_cost_per_block = ctx->limits.slot_max_cost;
  limits->max_data_bytes_per_block = ctx->slot_max_data;
  limits->max_microblocks_per_block = ctx->slot_max_microblocks;
  limits->max_write_cost_per_acct = ctx->limits.slot_max_write_cost_per_acct;
  limits->max_txn_per_microblock = ULONG_MAX; /* unused */
  limits->max_allocated_data_per_block = ctx->limits.slot_max_allocated_data_per_block;
  limits->max_v1_account_locks = ctx->limits.slot_max_v1_account_locks;
  fd_pack_set_block_limits( ctx->pack, limits );
  fd_pack_pacing_update_consumed_cus( ctx->pacer, fd_pack_current_block_cost( ctx->pack ), now_ticks );
}

/* After the transaction has been fully received, and we know we were
   not overrun while reading it, insert it into pack. */

static inline void
after_frag( fd_pack_ctx_t *     ctx,
            ulong               in_idx,
            ulong               seq,
            ulong               sig,
            ulong               sz,
            ulong               tsorig,
            ulong               tspub,
            fd_stem_context_t * stem ) {
  (void)seq;
  (void)sz;
  (void)tsorig;
  (void)tspub;

  long now = fd_tickcount();

  ulong leader_slot = ULONG_MAX;
  switch( ctx->in_kind[ in_idx ] ) {
    case IN_KIND_REPLAY:
      if( FD_LIKELY( sig==REPLAY_SIG_TXN_EXECUTED && ctx->txn_committed ) ) {
        ulong deleted = fd_pack_delete_transaction( ctx->pack, fd_type_pun( ctx->executed_txn_sig ) );
        FD_MCNT_INC( PACK, TXN_DROPPED_ALREADY_EXECUTED, deleted );
        update_metric_state( ctx, now, FD_PACK_METRIC_STATE_TRANSACTIONS, fd_pack_avail_txn_cnt( ctx->pack )>0 );
      }
      if( FD_UNLIKELY( sig==REPLAY_SIG_UPDATE_PARENT ) ) {
        update_parent_replay( ctx, now );
        return;
      }
      if( FD_UNLIKELY( sig==REPLAY_SIG_UPDATE_PARENT_BANK ) ) {
        /* after_credit resumes on it once the old bank drained */
        FD_TEST( ctx->parent_switch!=FD_PACK_PARENT_SWITCH_NONE && ctx->update_parent_bank->slot==ctx->leader_slot );
        return;
      }
      if( FD_UNLIKELY( sig==REPLAY_SIG_CONFIRM_PARENT ) ) {
        if( FD_UNLIKELY( ctx->_parent_confirmation->slot!=ctx->leader_slot ) ) return;
        ctx->slot_parent_unconfirmed = 0;
        if( FD_UNLIKELY( ctx->slot_end_held ) ) end_slot( ctx, stem, now, ctx->slot_end_held_reason, "confirmed" );
        return;
      }
      if( FD_UNLIKELY( sig==REPLAY_SIG_ABANDON_LEADER ) ) {
        if( FD_UNLIKELY( ctx->_abandon_leader->slot!=ctx->leader_slot ) ) return;
        ctx->slot_parent_unconfirmed = 0;
        /* We are mid-switch, so end the slot only after PACK_UPDATE_PARENT (prefix has been fully drained). */
        if( FD_UNLIKELY( ctx->parent_switch!=FD_PACK_PARENT_SWITCH_NONE ) ) { ctx->switch_abandoned = 1; return; }
        end_slot( ctx, stem, now, FD_PACK_END_SLOT_REASON_ABANDONED, "abandoned" );
        return;
      }
      if( FD_UNLIKELY( sig!=REPLAY_SIG_BECAME_LEADER ) ) return;
      leader_slot = ctx->_became_leader->slot;

      ctx->start_block_sched_metrics->time = now;
      fd_pack_get_sched_metrics( ctx->pack, ctx->start_block_sched_metrics->sched_results );
      break;
    default:
      break;
  }

  switch( ctx->in_kind[ in_idx ] ) {
  case IN_KIND_REPLAY: {
    /* Replay sends the next became leader only once the previous leader
       slot ended, which pack's done packing starts. */
    if( FD_UNLIKELY( ctx->leader_slot!=ULONG_MAX ) ) FD_LOG_CRIT(( "invariant violation: became leader for slot %lu while packing for slot %lu", leader_slot, ctx->leader_slot ));
    begin_slot( ctx, now, 0 );

    break;
  }
  case IN_KIND_EXECLE: {
    /* For a previous bank */
    if( FD_UNLIKELY( sig!=ctx->leader_bank_seq ) ) return;

    fd_pack_rebate_cus( ctx->pack, ctx->rebate->rebate );
    if( FD_UNLIKELY( ctx->rebate->rebate->ib_result<0 ) ) {
      FD_LOG_WARNING(( "initializer bundle failed in leader slot %lu; no bundles until the slot ends", ctx->leader_slot ));
      if( ctx->builder->sched_enabled ) {
        ctx->builder->sched_enabled = 0;
        ctx->builder->slot_result   = FD_METRICS_ENUM_PACK_BLOCK_ENGINE_SLOT_RESULT_V_CRANK_FAILED_IDX;
      }
    }
    ctx->pending_rebate_sz = 0UL;
    fd_pack_pacing_update_consumed_cus( ctx->pacer, fd_pack_current_block_cost( ctx->pack ), now );
    break;
  }
  case IN_KIND_RESOLV: {
    if( FD_UNLIKELY( ctx->is_bundle ) ) {
      /* Handle bundle and block engine transactions */
      if( FD_UNLIKELY( !ctx->current_bundle->bundle ) ) return;
      if( FD_UNLIKELY( ++(ctx->current_bundle->txn_received)==ctx->current_bundle->txn_cnt ) ) {
        ulong deleted;
        long insert_duration = -fd_tickcount();
        int result = fd_pack_insert_bundle_fini( ctx->pack, ctx->current_bundle->bundle, ctx->current_bundle->txn_cnt, ctx->current_bundle->min_blockhash_height, ctx->current_bundle->flags, ctx->blk_engine_cfg, &deleted );
        insert_duration       += fd_tickcount();
        /* Disarm midpoint timer if we get a valid engine txn in time */
        if( FD_UNLIKELY( (ctx->current_bundle->flags & FD_TXN_P_FLAGS_BLOCK_ENGINE) && result>=0 &&
                         ctx->builder->midpoint_tick!=LONG_MAX && now<ctx->builder->midpoint_tick ) ) {
          ctx->builder->midpoint_tick = LONG_MAX;
          fd_histf_sample( ctx->block_engine_first_txn_delay, (ulong)fd_long_max( now-ctx->leader_slot_start_tick, 0L ) );
        }
        long burst             = fd_long_max( now+ctx->auction_bundle_end_gap_tick, ctx->auction_last_attempt_tick+ctx->auction_spacing_tick );
        long fallback          = ctx->auction_last_attempt_tick+ctx->auction_interval_tick;
        ctx->auction_next_tick = fd_long_min( burst, fallback );
        FD_MCNT_INC( PACK, TXN_EVICTED, deleted );
        ctx->insert_result[ result + FD_PACK_INSERT_RETVAL_OFF ] += ctx->current_bundle->txn_received;
        fd_histf_sample( ctx->insert_duration, (ulong)insert_duration );
        ctx->current_bundle->bundle = NULL;
      }
    } else {
      /* Normal TPU transaction case */
      ulong blockhash_height = sig;
      ulong deleted;
      long insert_duration = -fd_tickcount();
      int result = fd_pack_insert_txn_fini( ctx->pack, ctx->cur_spot, blockhash_height, &deleted );
      insert_duration += fd_tickcount();
      FD_MCNT_INC( PACK, TXN_EVICTED, deleted );
      ctx->insert_result[ result + FD_PACK_INSERT_RETVAL_OFF ]++;
      fd_histf_sample( ctx->insert_duration, (ulong)insert_duration );
      if( FD_LIKELY( result>=0 ) ) ctx->last_successful_insert = now;
    }

    ctx->cur_spot = NULL;
    break;
  }
  }

  update_metric_state( ctx, now, FD_PACK_METRIC_STATE_TRANSACTIONS, fd_pack_avail_txn_cnt( ctx->pack )>0 );
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_pack_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_pack_ctx_t ), sizeof( fd_pack_ctx_t ) );

  if( FD_UNLIKELY( !fd_rng_secure( &ctx->rng_seed, sizeof(uint) ) ) ) {
    FD_LOG_CRIT(( "fd_rng_secure failed" ));
  }
  if( FD_UNLIKELY( !fd_rng_secure( &ctx->rng_idx, sizeof(ulong) ) ) ) {
    FD_LOG_CRIT(( "fd_rng_secure failed" ));
  }

  if( FD_LIKELY( !tile->pack.bundle.enabled ) ) return;
  if( FD_UNLIKELY( !tile->pack.bundle.vote_account_path[0] ) ) {
    FD_LOG_WARNING(( "Disabling bundle crank because no vote account was specified" ));
    return;
  }

  if( FD_UNLIKELY( !strcmp( tile->pack.bundle.identity_key_path, "" ) ) )
    FD_LOG_ERR(( "identity_key_path not set" ));

  const uchar * identity_key = fd_keyload_load( tile->pack.bundle.identity_key_path, /* pubkey only: */ 1 );
  fd_memcpy( ctx->crank->identity_pubkey->b, identity_key, 32UL );

  if( FD_UNLIKELY( !fd_base58_decode_32( tile->pack.bundle.vote_account_path, ctx->crank->vote_pubkey->b ) ) ) {
    const uchar * vote_key = fd_keyload_load( tile->pack.bundle.vote_account_path, /* pubkey only: */ 1 );
    fd_memcpy( ctx->crank->vote_pubkey->b, vote_key, 32UL );
  }
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  if( FD_UNLIKELY( tile->pack.max_pending_transactions >= USHORT_MAX-10UL ) ) FD_LOG_ERR(( "pack tile supports up to %lu pending transactions", USHORT_MAX-11UL ));

  fd_pack_limits_t limits_upper[1] = {{
    .max_cost_per_block           = tile->pack.max_cost_per_block,
    .max_write_cost_per_acct      = FD_PACK_MAX_WRITE_COST_PER_ACCT_UPPER_BOUND,
    .max_data_bytes_per_block     = FD_PACK_MAX_DATA_PER_BLOCK*(tile->pack.max_shreds_per_block/FD_SHRED_BLK_MAX),
    .max_txn_per_microblock       = EFFECTIVE_TXN_PER_MICROBLOCK,
    .max_microblocks_per_block    = (ulong)UINT_MAX, /* Limit not known yet */
    .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
    .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS,
  }};

  ulong pack_footprint = fd_pack_footprint( tile->pack.max_pending_transactions, bundle_meta_sz( tile ), tile->pack.execle_tile_count, limits_upper );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_pack_ctx_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof( fd_pack_ctx_t ), sizeof( fd_pack_ctx_t ) );
  fd_rng_t *      rng = fd_rng_join( fd_rng_new( FD_SCRATCH_ALLOC_APPEND( l, fd_rng_align(), fd_rng_footprint() ), ctx->rng_seed, ctx->rng_idx ) );
  if( FD_UNLIKELY( !rng ) ) FD_LOG_ERR(( "fd_rng_new failed" ));

  fd_pack_limits_t limits_lower[1] = {{
    .max_cost_per_block           = FD_PACK_MAX_COST_PER_BLOCK_LOWER_BOUND, /* replaced by the chain's at become-leader */
    .max_write_cost_per_acct      = FD_PACK_MAX_WRITE_COST_PER_ACCT_LOWER_BOUND,
    .max_data_bytes_per_block     = FD_PACK_MAX_DATA_PER_BLOCK*(tile->pack.max_shreds_per_block/FD_SHRED_BLK_MAX),
    .max_txn_per_microblock       = EFFECTIVE_TXN_PER_MICROBLOCK,
    .max_microblocks_per_block    = (ulong)UINT_MAX, /* Limit not known yet */
    .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
    .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS_V0,
  }};

  ctx->pack = fd_pack_join( fd_pack_new( FD_SCRATCH_ALLOC_APPEND( l, fd_pack_align(), pack_footprint ),
                                         tile->pack.max_pending_transactions, bundle_meta_sz( tile ), tile->pack.execle_tile_count,
                                         limits_upper,
                                         fd_type_pun_const( tile->pack.acct_blocklist ), tile->pack.acct_blocklist_cnt,
                                         rng ) );
  if( FD_UNLIKELY( !ctx->pack ) ) FD_LOG_ERR(( "fd_pack_new failed" ));

  fd_pack_set_block_limits( ctx->pack, limits_lower );

  ulong in_max = sizeof(ctx->in)/sizeof(ctx->in[0]);
  if( FD_UNLIKELY( tile->in_cnt>in_max ) )
    FD_LOG_ERR(( "Too many input links (%lu>%lu) to pack tile", tile->in_cnt, in_max ));
  FD_TEST( in_max==sizeof(ctx->in_kind)/sizeof(ctx->in_kind[0]) );
  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];

    if( FD_LIKELY(      !strcmp( link->name, "resolv_pack"  ) ) ) ctx->in_kind[ i ] = IN_KIND_RESOLV;
    else if( FD_LIKELY( !strcmp( link->name, "execle_pack"  ) ) ) ctx->in_kind[ i ] = IN_KIND_EXECLE;
    else if( FD_LIKELY( !strcmp( link->name, "sign_pack"    ) ) ) ctx->in_kind[ i ] = IN_KIND_SIGN;
    else if( FD_LIKELY( !strcmp( link->name, "replay_out"   ) ) ) ctx->in_kind[ i ] = IN_KIND_REPLAY;
    else FD_LOG_ERR(( "pack tile has unexpected input link %lu %s", i, link->name ));
  }

  if( FD_UNLIKELY( tile->pack.execle_tile_count>FD_PACK_MAX_EXECLE_TILES ) ) FD_LOG_ERR(( "pack tile connects to too many execle tiles" ));

  FD_TEST( (tile->pack.schedule_strategy>=0) & (tile->pack.schedule_strategy<=FD_PACK_STRATEGY_AUCTION) );

  ctx->crank->enabled = tile->pack.bundle.enabled;
  fd_cstr_ncpy( ctx->crank->block_engine_memo, tile->pack.bundle.block_engine_memo, sizeof(ctx->crank->block_engine_memo) );
  if( FD_UNLIKELY( tile->pack.bundle.enabled ) ) {
    if( FD_UNLIKELY( !fd_bundle_crank_gen_init( ctx->crank->gen, (fd_acct_addr_t const *)tile->pack.bundle.tip_distribution_program_addr,
            (fd_acct_addr_t const *)tile->pack.bundle.tip_payment_program_addr,
            (fd_acct_addr_t const *)ctx->crank->vote_pubkey->b,
            (fd_acct_addr_t const *)tile->pack.bundle.tip_distribution_authority,
            schedule_strategy_strings[ tile->pack.schedule_strategy ],
            tile->pack.bundle.commission_bps ) ) ) {
      FD_LOG_ERR(( "constructing bundle generator failed" ));
    }

    ulong sign_in_idx  = fd_topo_find_tile_in_link ( topo, tile, "sign_pack", tile->kind_id );
    ulong sign_out_idx = fd_topo_find_tile_out_link( topo, tile, "pack_sign", tile->kind_id );
    FD_TEST( sign_in_idx!=ULONG_MAX );
    fd_topo_link_t const * sign_in = &topo->links[ tile->in_link_id[ sign_in_idx ] ];
    fd_topo_link_t const * sign_out = &topo->links[ tile->out_link_id[ sign_out_idx ] ];

    fd_sleep_t * sleep = NULL;
    if( FD_UNLIKELY( topo->sleep_obj_id!=ULONG_MAX ) ) {
      sleep = fd_sleep_join( fd_topo_obj_laddr( topo, topo->sleep_obj_id ) );
      FD_TEST( sleep );
    }

    if( FD_UNLIKELY( !fd_keyguard_client_join( fd_keyguard_client_new( ctx->crank->keyguard_client,
            sign_out->mcache,
            sign_out->dcache,
            sign_in->mcache,
            sign_in->dcache,
            sign_out->mtu,
            sign_in->mtu,
            sleep,
            sign_out->id,
            fd_topo_find_link_consumer( topo, sign_out ) ) ) ) ) {
      FD_LOG_ERR(( "failed to construct keyguard" ));
    }
    /* Initialize enough of the prev config that it produces a
       transaction */
    ctx->crank->prev_config->discriminator       = 0x82ccfa1ee0aa0c9bUL;
    ctx->crank->prev_config->tip_receiver->b[1]  = 1;
    ctx->crank->prev_config->block_builder->b[2] = 1;

    memset( ctx->crank->tip_receiver_owner, '\0', 32UL );
    memset( ctx->crank->recent_blockhash,   '\0', 32UL );
    memset( ctx->crank->last_sig,           '\0', 64UL );
    ctx->crank->ib_inserted    = 0;
    ctx->crank->epoch          = 0UL;
    ctx->crank->keyswitch = fd_keyswitch_join( fd_topo_obj_laddr( topo, tile->id_keyswitch_obj_id ) );
    FD_TEST( ctx->crank->keyswitch );
  } else {
    memset( ctx->crank, '\0', sizeof(ctx->crank) );
  }


  ctx->cur_spot                      = NULL;
  ctx->is_bundle                     = 0;
  ctx->strategy                      = tile->pack.schedule_strategy;
  ctx->builder->local_window_ns      = tile->pack.block_engine_slot_end_ns;
  ctx->builder->local_cus            = tile->pack.block_engine_slot_end_cus;
  ctx->max_pending_transactions      = tile->pack.max_pending_transactions;
  ctx->leader_slot                   = ULONG_MAX;
  ctx->block_height                  = 0UL;
  ctx->auction_last_attempt_tick     = 0L;
  ctx->auction_next_tick             = LONG_MAX;
  ctx->auction_final_start_tick      = LONG_MAX;
  ctx->builder->local_start_tick     = LONG_MAX;
  ctx->builder->midpoint_tick        = LONG_MAX;
  ctx->builder->sched_enabled        = 0;
  ctx->leader_bank_idx               = ULONG_MAX;
  ctx->leader_bank_seq               = ULONG_MAX;
  ctx->parent_switch                 = FD_PACK_PARENT_SWITCH_NONE;
  ctx->switch_abandoned              = 0;
  ctx->update_parent_bank->slot      = ULONG_MAX;
  ctx->slot_parent_unconfirmed       = 0;
  ctx->slot_end_held                 = 0;
  ctx->pack_idx                      = 0UL;
  ctx->slot_microblock_cnt           = 0UL;
  ctx->pack_txn_cnt                  = 0UL;
  ctx->slot_max_microblocks          = 0UL;
  ctx->slot_max_data                 = 0UL;
  ctx->drain_execle                  = 0;
  ctx->rng                           = rng;
  fd_clock_tile_init( ctx->clock );
  double tick_per_ns                 = ctx->clock->epoch->w;
  ctx->last_successful_insert        = 0L;
  ctx->highest_observed_block_height = 0UL;
  ctx->microblock_duration_ticks     = (ulong)(tick_per_ns*(double)MICROBLOCK_DURATION_NS  + 0.5);
  ctx->auction_bundle_end_gap_tick   = (long)(tick_per_ns*(double)FD_PACK_AUCTION_BUNDLE_END_GAP_NS);
  ctx->auction_spacing_tick          = (long)(tick_per_ns*(double)FD_PACK_AUCTION_SPACING_NS);
  ctx->auction_interval_tick         = (long)(tick_per_ns*(double)FD_PACK_AUCTION_INTERVAL_NS);
  ctx->use_consumed_cus              = tile->pack.use_consumed_cus;
  ctx->max_cost_per_block            = tile->pack.max_cost_per_block;
  ctx->max_shreds_per_block          = tile->pack.max_shreds_per_block;
  ctx->bench_max_shreds_per_block    = tile->pack.bench_max_shreds_per_block;
  ctx->crank->enabled                = tile->pack.bundle.enabled;

  if( tile->pack.max_block_size_bytes ) {
    ctx->max_shreds_per_block = fd_ulong_min( ctx->max_shreds_per_block, tile->pack.max_block_size_bytes / FD_SHRED_MIN_SZ );
  }

  ctx->limits.slot_max_cost                     = limits_lower->max_cost_per_block;
  ctx->limits.slot_max_write_cost_per_acct      = limits_lower->max_write_cost_per_acct;
  ctx->limits.slot_max_allocated_data_per_block = limits_lower->max_allocated_data_per_block;
  ctx->limits.slot_max_data_shreds              = tile->pack.max_shreds_per_block;
  ctx->limits.slot_max_v1_account_locks         = limits_lower->max_v1_account_locks;

  ctx->execle_cnt       = tile->pack.execle_tile_count;
  ctx->poll_cursor      = 0;
  ctx->skip_cnt         = 0L;
  ctx->execle_idle_bitset = fd_ulong_mask_lsb( (int)tile->pack.execle_tile_count );
  for( ulong i=0UL; i<tile->pack.execle_tile_count; i++ ) {
    ulong busy_obj_id = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "execle_busy.%lu", i );
    FD_TEST( busy_obj_id!=ULONG_MAX );
    ctx->execle_current[ i ] = fd_fseq_join( fd_topo_obj_laddr( topo, busy_obj_id ) );
    ctx->execle_expect[ i ] = ULONG_MAX;
    if( FD_UNLIKELY( !ctx->execle_current[ i ] ) ) FD_LOG_ERR(( "execle tile %lu has no busy flag", i ));
    ctx->execle_ready_at[ i ] = 0L;
    FD_TEST( ULONG_MAX==fd_fseq_query( ctx->execle_current[ i ] ) );
  }

  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    fd_topo_wksp_t const * link_wksp = &topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ];

    ctx->in[ i ].mem    = link_wksp->wksp;
    ctx->in[ i ].chunk0 = fd_dcache_compact_chunk0( ctx->in[ i ].mem, link->dcache );
    ctx->in[ i ].wmark  = fd_dcache_compact_wmark ( ctx->in[ i ].mem, link->dcache, link->mtu );
  }

  char const * execle_out_name = fd_topo_find_tile_out_link( topo, tile, "pack_execle", 0UL )!=ULONG_MAX ? "pack_execle" : "pack_bank";
  for( ulong i=0UL; i<ctx->execle_cnt; i++ ) {
    fd_pack_out_ctx_t * out = &ctx->execle_out[ i ];
    out->out_idx = fd_topo_find_tile_out_link( topo, tile, execle_out_name, i );
    FD_TEST( out->out_idx!=ULONG_MAX );
    fd_topo_link_t const * link = &topo->links[ tile->out_link_id[ out->out_idx ] ];
    out->mem    = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
    out->chunk0 = fd_dcache_compact_chunk0( out->mem, link->dcache );
    out->wmark  = fd_dcache_compact_wmark ( out->mem, link->dcache, link->mtu );
    out->chunk  = out->chunk0;
  }

  ctx->poh_out.out_idx = fd_topo_find_tile_out_link( topo, tile, "pack_poh", 0UL );
  FD_TEST( ctx->poh_out.out_idx!=ULONG_MAX );
  fd_topo_link_t const * poh_out_link = &topo->links[ tile->out_link_id[ ctx->poh_out.out_idx ] ];
  ctx->poh_out.mem    = topo->workspaces[ topo->objs[ poh_out_link->dcache_obj_id ].wksp_id ].wksp;
  ctx->poh_out.chunk0 = fd_dcache_compact_chunk0( ctx->poh_out.mem, poh_out_link->dcache );
  ctx->poh_out.wmark  = fd_dcache_compact_wmark ( ctx->poh_out.mem, poh_out_link->dcache, poh_out_link->mtu );
  ctx->poh_out.chunk  = ctx->poh_out.chunk0;

  ctx->bundle_out.out_idx = fd_topo_find_tile_out_link( topo, tile, "pack_bundle", 0UL );
  if( FD_UNLIKELY( ctx->bundle_out.out_idx!=ULONG_MAX ) ) {
    fd_topo_link_t const * bundle_out_link = &topo->links[ tile->out_link_id[ ctx->bundle_out.out_idx ] ];
    ctx->bundle_out.mem    = topo->workspaces[ topo->objs[ bundle_out_link->dcache_obj_id ].wksp_id ].wksp;
    ctx->bundle_out.chunk0 = fd_dcache_compact_chunk0( ctx->bundle_out.mem, bundle_out_link->dcache );
    ctx->bundle_out.wmark  = fd_dcache_compact_wmark ( ctx->bundle_out.mem, bundle_out_link->dcache, bundle_out_link->mtu );
    ctx->bundle_out.chunk  = ctx->bundle_out.chunk0;
  }
  ulong active_obj_id = fd_pod_query_ulong( topo->props, "bundle_active", ULONG_MAX );
  ctx->builder->engine_active_fseq = active_obj_id!=ULONG_MAX ? fd_fseq_join( fd_topo_obj_laddr( topo, active_obj_id ) ) : NULL;

  /* Initialize metrics storage */
  memset( ctx->insert_result, '\0', FD_PACK_INSERT_RETVAL_CNT * sizeof(ulong) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->schedule_duration, FD_MHIST_EDGES_NS( PACK, MICROBLOCK_SCHEDULE_DURATION_NANOS ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->no_sched_duration, FD_MHIST_EDGES_NS( PACK, MICROBLOCK_SCHEDULE_EMPTY_DURATION_NANOS ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->insert_duration,   FD_MHIST_EDGES_NS( PACK, TXN_INSERT_DURATION_NANOS ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->complete_duration, FD_MHIST_EDGES_NS( PACK, MICROBLOCK_COMPLETE_DURATION_NANOS ) ) );
  ctx->auction_started   = 0UL;
  ctx->auction_cancelled = 0UL;
  memset( ctx->auction_ended,               0, sizeof(ctx->auction_ended)               );
  memset( ctx->block_engine_slot_attempted, 0, sizeof(ctx->block_engine_slot_attempted) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->auction_duration,             FD_MHIST_EDGES_NS( PACK, AUCTION_DURATION_NANOS             ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->block_engine_first_txn_delay, FD_MHIST_EDGES_NS( PACK, BLOCK_ENGINE_FIRST_TXN_DELAY_NANOS ) ) );
  ctx->metric_state = 0;
  ctx->metric_state_begin = fd_tickcount();
  memset( ctx->metric_timing,             '\0', 16*sizeof(long)                        );
  memset( ctx->current_bundle,            '\0', sizeof(ctx->current_bundle)            );
  memset( ctx->blk_engine_cfg,            '\0', sizeof(ctx->blk_engine_cfg)            );
  memset( ctx->last_sched_metrics,        '\0', sizeof(ctx->last_sched_metrics)        );
  memset( ctx->start_block_sched_metrics, '\0', sizeof(ctx->start_block_sched_metrics) );
  memset( ctx->crank->metrics,            '\0', sizeof(ctx->crank->metrics)            );

  FD_LOG_INFO(( "packing microblocks of at most %lu transactions to %lu execle tiles using strategy %i", EFFECTIVE_TXN_PER_MICROBLOCK, tile->pack.execle_tile_count, ctx->strategy ));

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

  populate_sock_filter_policy_fd_pack_tile( out_cnt, out, (uint)fd_log_private_logfile_fd() );
  return sock_filter_policy_fd_pack_tile_instr_cnt;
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

#define STEM_BURST (2UL)

#define STEM_LAZY  (128L*3000L)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_pack_ctx_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_pack_ctx_t)

#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping
#define STEM_CALLBACK_PREVENT_PARK        prevent_park
#define STEM_CALLBACK_NEXT_DEADLINE       next_deadline
#define STEM_CALLBACK_BEFORE_CREDIT       before_credit
#define STEM_CALLBACK_AFTER_CREDIT        after_credit
#define STEM_CALLBACK_BEFORE_FRAG         before_frag
#define STEM_CALLBACK_DURING_FRAG         during_frag
#define STEM_CALLBACK_AFTER_FRAG          after_frag
#define STEM_CALLBACK_METRICS_WRITE       metrics_write

#include "../stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_pack = {
  .name                     = "pack",
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
