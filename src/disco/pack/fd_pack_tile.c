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
#include "../pack/fd_pack_est.h"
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

/* Microblocks pack keeps queued at each execle.  With one, the execle
   idles from finishing a microblock until pack sees the fseq, schedules
   and publishes the next; with two the next is already on the link.
   Each queued microblock is its own bank tile to fd_pack, so account
   locks are held and released per microblock as before. */
#define PACK_INFLIGHT (2UL)

#define TIMING_SAMPLE (64UL)

/* Minimum time between microblocks per execle.  Zero disables pacing. */
#define MICROBLOCK_DURATION_NS  (2000L) /* skip the fseq read until an execle can plausibly be done */

/* Most passes in a row that skip input polling to drain a backlog */
#define PACK_DRAIN_MAX (8UL)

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


/* fast leader handover state machine */
#define FD_PACK_PARENT_SWITCH_NONE     (0) /* not switching parent */
#define FD_PACK_PARENT_SWITCH_DRAINING (1) /* microblocks of the old bank may still run */
#define FD_PACK_PARENT_SWITCH_DRAINED  (2) /* prefix is fully drained, PACK_UPDATE_PARENT sent, waiting for the new bank */
typedef struct {
  fd_acct_addr_t commission_pubkey[1];
  ulong          commission;
} block_builder_info_t;

typedef struct {
  long time;
  ulong sched_results[ FD_METRICS_ENUM_PACK_TXN_SCHEDULE_RESULT_CNT ];
} fd_pack_sched_results_snap_t;

typedef struct {
  fd_wksp_t * mem;
  ulong       chunk0;
  ulong       wmark;
  fd_frag_meta_t const * mcache; /* to look a frag ahead */
  ulong                  depth;
} fd_pack_in_ctx_t;

/* An execle's rebate link, read from after_credit instead of the round
   robin: rebates come every REBATE_BATCH microblocks, so a poll of the
   link almost never finds anything, and the misses cost pack one
   iteration each. */
typedef struct {
  fd_frag_meta_t const * mcache;
  ulong                  depth;
  ulong                  seq;
  ulong *                fseq;
  fd_wksp_t *            mem;
  ulong                  chunk0;
  ulong                  wmark;
} fd_pack_rebate_in_t;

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
  ulong replay_chunk; /* chunk of the replay_bat frag in flight, read in after_frag */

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
  ulong slot_express_cnt;    /* txns dispatched from after_frag without pooling */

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
  ulong max_shreds_per_block;       /* config->limits.max_shreds_per_block, caps leader's slot_max_data_shreds */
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

  ulong               rebate_in_cnt;
  fd_pack_rebate_in_t rebate_in[ FD_PACK_MAX_EXECLE_TILES ];

  fd_pack_est_ctx_t est[ 1 ]; /* for crank bundles */

  ulong    execle_cnt;
  ulong    mblk_txn_max; /* txns that fit a pack_execle frag */
  ulong    execle_idle_bitset; /* bit i is 1 if execle i has fewer than PACK_INFLIGHT microblocks queued */
  int      use_consumed_cus;
  long     skip_cnt;
  ulong    drain_cnt; /* consecutive passes that skipped input polling */
  /* rdtsc is ~40 cycles and pack took ten per transaction, mostly for
     the per-operation duration histograms.  Those now time one
     operation in TIMING_SAMPLE and add it with that weight. */
  ulong    timing_seq;
  ulong *  execle_current[ FD_PACK_MAX_EXECLE_TILES ];
  /* Per execle, the microblocks on its link in dispatch order: the seq
     its busy fseq reaches when each is done, and the bank tile it was
     scheduled as (i + slot*execle_cnt). */
  ulong    execle_inflight_cnt[ FD_PACK_MAX_EXECLE_TILES ];
  ulong    execle_inflight_seq[ FD_PACK_MAX_EXECLE_TILES ][ PACK_INFLIGHT ];
  ulong    execle_inflight_vb [ FD_PACK_MAX_EXECLE_TILES ][ PACK_INFLIGHT ];
  ulong    execle_slot_free   [ FD_PACK_MAX_EXECLE_TILES ]; /* bitmask over PACK_INFLIGHT slots */
  ulong    execle_inflight_total;
  /* execle_ready_at[x] means don't check execle x until tickcount is at
     least execle_ready_at[x]. */
  long     execle_ready_at[ FD_PACK_MAX_EXECLE_TILES  ];

  fd_pack_out_ctx_t execle_out[ FD_PACK_MAX_EXECLE_TILES ];
  fd_pack_out_ctx_t poh_out;

  ulong      insert_result[ FD_PACK_INSERT_RETVAL_CNT ];
  fd_histf_t schedule_duration[ 1 ];
  fd_histf_t no_sched_duration[ 1 ];
  fd_histf_t insert_duration  [ 1 ];
  fd_histf_t complete_duration[ 1 ];

  ulong      auction_started;
  ulong      auction_cancelled;
  ulong      auction_ended    [ FD_METRICS_ENUM_PACK_AUCTION_END_REASON_CNT   ];
  fd_histf_t auction_duration [ 1 ];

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
    fd_txn_e_t * _txn[ FD_PACK_MAX_TXN_PER_BUNDLE ];
    fd_txn_e_t * const * bundle; /* points to _txn when non-NULL */
  } current_bundle[1];

  block_builder_info_t blk_engine_cfg[1];

  struct {
    int                   enabled;
    int                   ib_inserted; /* in this slot */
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

#define BUNDLE_META_SZ 40UL
FD_STATIC_ASSERT( sizeof(block_builder_info_t)==BUNDLE_META_SZ, blk_engine_cfg );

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
                                                                        tile->pack.execle_tile_count*PACK_INFLIGHT,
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
    FD_LOG_INFO(( "pack_end_block(slot=%lu,%s,%lx,ticks_since_last_schedule=%ld,reasons=%lu,%lu,%lu,%lu,%lu,%lu,%lu,%lu;remaining=%lu+%lu+%lu+%lu;smallest=%lu;cus=%lu->%lu;microblocks=%lu;express=%lu)",
          ctx->leader_slot, reason, ctx->execle_idle_bitset, now-ctx->last_sched_metrics->time,
          DELTA( TAKEN ), DELTA( CU_LIMIT ), DELTA( CONFLICT_FAST ), DELTA( BYTE_LIMIT ), DELTA( ALLOC_LIMIT ), DELTA( WRITE_COST ), DELTA( CONFLICT_SLOW ), DELTA( WRITE_COST_DEFERRED ),
          AVAIL(REGULAR), AVAIL(VOTE), AVAIL(BUNDLE), AVAIL(CONFLICTING),
          (fd_metrics_tl[ MIDX(GAUGE, PACK, TXN_PENDING_SMALLEST_COST) ]),
          (cus_consumed_in_block),
          (fd_metrics_tl[ MIDX(GAUGE, PACK, BLOCK_COST) ]),
          ctx->slot_microblock_cnt, ctx->slot_express_cnt
    ));
#undef AVAIL
#undef DELTA
}

static inline void
get_done_packing( fd_pack_ctx_t * ctx, fd_done_packing_t * done_packing, int reason ) {
  fd_pack_metrics_write( ctx->pack );

  done_packing->microblocks_in_slot = ctx->slot_microblock_cnt;
  done_packing->end_slot_reason = reason;
  done_packing->bank_seq        = ctx->leader_bank_seq;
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
  FD_MCNT_ENUM_COPY( PACK, AUCTION_ENDED,          ctx->auction_ended     );
  FD_MHIST_COPY    ( PACK, AUCTION_DURATION_NANOS, ctx->auction_duration  );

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
  remove_ib( ctx );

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

static inline long
next_deadline( fd_pack_ctx_t * ctx ) {
  if( FD_LIKELY( ctx->leader_slot==ULONG_MAX ) ) return LONG_MAX;
  long now      = fd_tickcount();
  long deadline = fd_clock_tile_wallclock_to_tickcount( ctx->clock, ctx->slot_end_ns );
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
publish_microblock( fd_pack_ctx_t *     ctx,
                    fd_stem_context_t * stem,
                    int                 i,
                    ulong               vb, /* the bank tile it was scheduled as */
                    fd_txn_e_t *        microblock_dst,
                    ulong               schedule_cnt,
                    long                now,
                    long                now2 ) {
  fd_pack_out_ctx_t * execle_out = &ctx->execle_out[ i ];
  ulong tsorig = (ulong)fd_frag_meta_ts_comp( now  );
  ulong tspub  = (ulong)fd_frag_meta_ts_comp( now2 );
  ulong chunk  = execle_out->chunk;
  ulong msg_sz = schedule_cnt*sizeof(fd_txn_e_t);
  fd_microblock_execle_trailer_t * trailer = (fd_microblock_execle_trailer_t*)(microblock_dst+schedule_cnt);
  trailer->bank_idx = ctx->leader_bank_idx;
  trailer->bank_seq = ctx->leader_bank_seq;
  trailer->microblock_idx = ctx->slot_microblock_cnt;
  trailer->pack_idx = ctx->pack_idx;
  trailer->pack_txn_idx = ctx->pack_txn_cnt;
  trailer->is_bundle = !!(microblock_dst->txnp->flags & FD_TXN_P_FLAGS_BUNDLE);

  /* When sending MAX_TXN_PER_MICROBLOCK transactions as fd_txn_e_t
     to execle, there must be room for the trailer at the end. */
  FD_STATIC_ASSERT( MAX_TXN_PER_MICROBLOCK*sizeof(fd_txn_e_t)+sizeof(fd_microblock_execle_trailer_t)<=MAX_MICROBLOCK_SZ, pack_execle_mtu );

  ulong sig = fd_disco_poh_sig( ctx->leader_slot, POH_PKT_TYPE_MICROBLOCK, (ulong)i );
  ulong seq = fd_stem_publish( stem, execle_out->out_idx, sig, chunk, msg_sz+sizeof(fd_microblock_execle_trailer_t), 0UL, tsorig, tspub );
  ulong k = ctx->execle_inflight_cnt[ i ]++;
  ctx->execle_inflight_seq[ i ][ k ] = seq;
  ctx->execle_inflight_vb [ i ][ k ] = vb;
  ctx->execle_slot_free   [ i ]     &= ~(1UL<<(vb/ctx->execle_cnt));
  ctx->execle_inflight_total++;
  ctx->execle_ready_at[i] = now2 + (long)ctx->microblock_duration_ticks;
  execle_out->chunk = fd_dcache_compact_next( execle_out->chunk, msg_sz+sizeof(fd_microblock_execle_trailer_t), execle_out->chunk0, execle_out->wmark );
  ctx->slot_microblock_cnt += fd_ulong_if( trailer->is_bundle, schedule_cnt, 1UL );
  ctx->pack_idx += fd_uint_if( trailer->is_bundle, (uint)schedule_cnt, 1U );
  ctx->pack_txn_cnt += schedule_cnt;
  ctx->slot_bundle_txn_cnt += fd_ulong_if( trailer->is_bundle, schedule_cnt, 0UL );

  if( FD_LIKELY( ctx->execle_inflight_cnt[ i ]==PACK_INFLIGHT ) ) ctx->execle_idle_bitset &= ~(1UL<<i);
  ctx->skip_cnt           = 0L;
  fd_pack_pacing_update_consumed_cus( ctx->pacer, fd_pack_current_block_cost( ctx->pack ), now2 );

  ctx->last_sched_metrics->time = now2;
  fd_pack_get_sched_metrics( ctx->pack, ctx->last_sched_metrics->sched_results );
}

static inline void
after_credit( fd_pack_ctx_t *     ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in,
              int *               charge_busy ) {
  if( FD_UNLIKELY( (ctx->skip_cnt--)>0L ) ) return; /* It would take ages for this to hit LONG_MIN */

  long now = fd_tickcount();

  ulong execle_cnt = ctx->execle_cnt;

  int pacing_execle_cnt = (int)fd_ulong_min( fd_pack_pacing_enabled_bank_cnt( ctx->pacer, now ), execle_cnt );

  /* Retire every microblock the execles have finished.  The busy fseq
     is the seq of the last one an execle completed, and it completes
     them in order. */
  for( ulong i=0UL; i<execle_cnt; i++ ) {
    if( FD_LIKELY( !ctx->execle_inflight_cnt[ i ] ) ) continue;
    /* if microblock duration is 0, bypass the execle_ready_at check to
       avoid a potential cache miss */
    if( FD_LIKELY( (MICROBLOCK_DURATION_NS!=0L) && (ctx->execle_ready_at[i]>=now) ) ) continue;
    ulong done_seq = fd_fseq_query( ctx->execle_current[i] );
    while( ctx->execle_inflight_cnt[ i ] && fd_seq_ge( done_seq, ctx->execle_inflight_seq[ i ][ 0 ] ) ) {
      *charge_busy = 1;
      ulong vb = ctx->execle_inflight_vb[ i ][ 0 ];

      int  timed = !(ctx->timing_seq++ % TIMING_SAMPLE);
      long complete_duration = timed ? -fd_tickcount() : 0L;
      int completed = fd_pack_microblock_complete( ctx->pack, vb );
      if( FD_UNLIKELY( timed ) ) {
        complete_duration += fd_tickcount();
        if( FD_LIKELY( completed ) ) fd_histf_sample_n( ctx->complete_duration, (ulong)complete_duration, TIMING_SAMPLE );
      }

      ctx->execle_slot_free[ i ] |= 1UL<<(vb/execle_cnt);
      for( ulong k=1UL; k<ctx->execle_inflight_cnt[ i ]; k++ ) {
        ctx->execle_inflight_seq[ i ][ k-1UL ] = ctx->execle_inflight_seq[ i ][ k ];
        ctx->execle_inflight_vb [ i ][ k-1UL ] = ctx->execle_inflight_vb [ i ][ k ];
      }
      ctx->execle_inflight_cnt[ i ]--;
      ctx->execle_inflight_total--;
      ctx->execle_idle_bitset |= 1UL<<i;
    }
  }


  /* Take any rebates the execles have published.  The link is
     reliable, so the frag cannot change under us. */
  for( ulong i=0UL; i<ctx->rebate_in_cnt; i++ ) {
    fd_pack_rebate_in_t * r = ctx->rebate_in+i;
    ulong seq = r->seq;
    for(;;) {
      fd_frag_meta_t const * mline = r->mcache + fd_mcache_line_idx( seq, r->depth );
      if( FD_LIKELY( fd_seq_ne( fd_frag_meta_seq_query( mline ), seq ) ) ) break;
      ulong sig   = mline->sig;
      ulong chunk = mline->chunk;
      ulong sz    = mline->sz;
      if( FD_UNLIKELY( chunk<r->chunk0 || chunk>r->wmark || sz<FD_PACK_REBATE_MIN_SZ || sz>FD_PACK_REBATE_MAX_SZ ) )
        FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, r->chunk0, r->wmark ));
      if( FD_LIKELY( sig==ctx->leader_bank_seq ) ) { /* else for a previous bank */
        fd_pack_rebate_t const * rebate = fd_chunk_to_laddr_const( r->mem, chunk );
        fd_pack_rebate_cus( ctx->pack, rebate );
        if( FD_UNLIKELY( rebate->ib_result<0 ) ) FD_LOG_WARNING(( "initializer bundle failed in leader slot %lu; no bundles until the slot ends", ctx->leader_slot ));
        fd_pack_pacing_update_consumed_cus( ctx->pacer, fd_pack_current_block_cost( ctx->pack ), now );
      }
      seq++;
      *charge_busy = 1;
    }
    if( FD_UNLIKELY( seq!=r->seq ) ) { r->seq = seq; if( FD_LIKELY( r->fseq ) ) fd_fseq_update( r->fseq, seq ); }
  }

  /* Our slot is switching to a new parent.  Once no microblock is in
     flight at any execle, none of the old bank is left, so tell motor,
     in pack_idx order.  Then, once the new bank is built, resume the
     slot on it: motor continues the hash chain from the new parent
     before taking any of its microblocks.  In between nothing is
     scheduled, and the slot doesn't end. */
  if( FD_UNLIKELY( ctx->parent_switch==FD_PACK_PARENT_SWITCH_DRAINING ) ) {
    if( FD_LIKELY( !ctx->execle_inflight_total ) ) {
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
    if( FD_LIKELY( !ctx->execle_inflight_total ) ) {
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

  int any_ready     = 0;
  int any_scheduled = 0;

  *charge_busy = 1;

  if( FD_LIKELY( ctx->crank->enabled ) ) {
    block_builder_info_t const * top_meta = fd_pack_peek_bundle_meta( ctx->pack );
    if( FD_UNLIKELY( top_meta ) ) {
      /* Have bundles, in a reasonable state to crank. */

      fd_txn_e_t * _bundle[ 1UL ];
      fd_txn_e_t * const * bundle = fd_pack_insert_bundle_init( ctx->pack, _bundle, 1UL );

      ulong txn_sz = fd_bundle_crank_generate( ctx->crank->gen, ctx->crank->prev_config, top_meta->commission_pubkey,
          ctx->crank->identity_pubkey, ctx->crank->tip_receiver_owner, ctx->crank->epoch, top_meta->commission,
          bundle[0]->txnp->payload, TXN( bundle[0]->txnp ) );

      if( FD_LIKELY( txn_sz==0UL ) ) { /* Everything in good shape! */
        fd_pack_insert_bundle_cancel( ctx->pack, bundle, 1UL );
        fd_pack_set_initializer_bundles_ready( ctx->pack );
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
        fd_pack_est_txn( ctx->est, TXN(bundle[0]->txnp), bundle[0]->txnp->payload, fd_txn_e_alt( bundle[0] ), &bundle[0]->txnp->pack_est );

        ctx->crank->ib_inserted = 1;
        ulong deleted;
        int retval = fd_pack_insert_bundle_fini( ctx->pack, bundle, 1UL, ctx->block_height-1UL, 1, NULL, &deleted );
        FD_MCNT_INC( PACK, TXN_EVICTED, deleted );
        ctx->insert_result[ retval + FD_PACK_INSERT_RETVAL_OFF ]++;
        if( FD_UNLIKELY( retval<0 ) ) {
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
        fd_pack_insert_bundle_cancel( ctx->pack, bundle, 1UL );
        ctx->crank->metrics[ 2 ]++; /* BUNDLE_CRANK_ATTEMPTED_CREATION_FAILED */
      }
    }
  }

  /* Schedule a microblock to every idle execle. */
  long now2 = now; /* end of the last schedule attempt */
  while( FD_LIKELY( ctx->execle_idle_bitset ) ) { /* Optimize for schedule */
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

    fd_pack_out_ctx_t * execle_out = &ctx->execle_out[ i ];
    fd_txn_e_t * microblock_dst = fd_chunk_to_laddr( execle_out->mem, execle_out->chunk );
    ulong vb = (ulong)i + (ulong)fd_ulong_find_lsb( ctx->execle_slot_free[ i ] )*execle_cnt;
    int  timed = !(ctx->timing_seq++ % TIMING_SAMPLE);
    long schedule_duration = timed ? -fd_tickcount() : 0L;
    ulong schedule_cnt = fd_pack_schedule_next_microblock( ctx->pack, CUS_PER_MICROBLOCK, vb, flags, microblock_dst );
    if( FD_UNLIKELY( timed ) ) {
      now2 = fd_tickcount();
      schedule_duration += now2;
      fd_histf_sample_n( (schedule_cnt>0UL) ? ctx->schedule_duration : ctx->no_sched_duration, (ulong)schedule_duration, TIMING_SAMPLE );
    }

    if( fd_pack_auction_running( ctx->pack ) ) {
      /* End the auction early if we have reached the CU limit. */
      if( fd_pack_current_block_cost( ctx->pack )>=ctx->auction_cu_limit ) {
        auction_end( ctx, now, FD_METRICS_ENUM_PACK_AUCTION_END_REASON_V_LIMIT_IDX );
        now2 = fd_tickcount();
      }
    }

    if( FD_LIKELY( schedule_cnt ) ) {
      FD_TEST( schedule_cnt<=ctx->mblk_txn_max );
      any_scheduled = 1;
      int is_bundle = !!(microblock_dst->txnp->flags & FD_TXN_P_FLAGS_BUNDLE);
      publish_microblock( ctx, stem, i, vb, microblock_dst, schedule_cnt, now, now2 );
      /* The next bundle may need a crank first, and the slot or an
         auction may have ended or the pacer slowed down */
      if( FD_UNLIKELY( is_bundle ) ) break;
      if( FD_UNLIKELY( ctx->slot_microblock_cnt>=ctx->slot_max_microblocks ) ) break;
      if( FD_UNLIKELY( fd_clock_tile_tickcount_to_wallclock( ctx->clock, now2 )>=ctx->slot_end_ns ) ) break;
      if( FD_UNLIKELY( ctx->strategy==FD_PACK_STRATEGY_AUCTION && now<ctx->auction_final_start_tick &&
                       ( now2>=ctx->auction_next_tick || now2>=ctx->auction_final_start_tick ) ) ) break;
      pacing_execle_cnt = (int)fd_ulong_min( fd_pack_pacing_enabled_bank_cnt( ctx->pacer, now2 ), execle_cnt );
    } else break;
  }

  /* Drain a backlog before taking in more, while it drains (something
     was scheduled this pass), and unless an initializer bundle waits on
     its rebate, which arrives on an in.  Poll at least every
     PACK_DRAIN_MAX passes for replay control and rebates. */
  int drain = any_scheduled && fd_pack_avail_txn_cnt( ctx->pack )>64UL && !fd_pack_initializer_bundle_pending( ctx->pack );
  ctx->drain_cnt = fd_ulong_if( drain && ctx->drain_cnt<PACK_DRAIN_MAX, ctx->drain_cnt+1UL, 0UL );
  if( FD_LIKELY( ctx->drain_cnt ) ) *opt_poll_in = 0;

  update_metric_state( ctx, now, FD_PACK_METRIC_STATE_EXECLES,     any_ready     );
  update_metric_state( ctx, now, FD_PACK_METRIC_STATE_MICROBLOCKS, any_scheduled );
  now = any_ready ? now2 : fd_tickcount();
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
    return sig!=REPLAY_SIG_TXN_EXECUTED   && sig!=REPLAY_SIG_TXN_EXECUTED_BAT   &&
           sig!=REPLAY_SIG_BECAME_LEADER  &&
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
             ulong           seq,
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
      memcpy( ctx->executed_txn_sig, txn_executed->signature, FD_TXN_SIGNATURE_SZ );
      return;
    }
    if( FD_LIKELY( sig==REPLAY_SIG_TXN_EXECUTED_BAT ) ) { /* reliable, read in after_frag */
      if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz>FD_REPLAY_BAT_MTU ) )
        FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));
      ctx->replay_chunk = chunk;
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

#if FD_HAS_X86
    /* The frag lives in another core's cache; fetch all its lines at
       once instead of header, then payload, then txn.  Start on the
       next frag's mcache line too, for the look ahead below. */
    fd_frag_meta_t const * next_mline = ctx->in[ in_idx ].mcache + fd_mcache_line_idx( seq+1UL, ctx->in[ in_idx ].depth );
    _mm_prefetch( next_mline, _MM_HINT_T0 );
    for( ulong off=0UL; off<sz; off+=64UL ) _mm_prefetch( dcache_entry+off, _MM_HINT_T0 );
#endif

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
    FD_TEST( payload_sz+addr_table_sz<=FD_TPU_MTU ); /* ALTs follow the payload in fd_txn_e_t */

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
      if( FD_LIKELY( bundle_id!=ctx->current_bundle->id ) ) {
        if( FD_UNLIKELY( ctx->current_bundle->bundle ) ) {
          FD_MCNT_INC( PACK, TXN_DROPPED_PARTIAL_BUNDLE, ctx->current_bundle->txn_received );
          fd_pack_insert_bundle_cancel( ctx->pack, ctx->current_bundle->bundle, ctx->current_bundle->txn_cnt );
        }
        ctx->current_bundle->id                   = bundle_id;
        ctx->current_bundle->txn_cnt              = txnm->block_engine.bundle_txn_cnt;
        ctx->current_bundle->min_blockhash_height = ULONG_MAX;
        ctx->current_bundle->txn_received         = 0UL;

        if( FD_UNLIKELY( ctx->current_bundle->txn_cnt==0UL ) ) {
          FD_MCNT_INC( PACK, TXN_DROPPED_PARTIAL_BUNDLE, 1UL );
          ctx->current_bundle->id = 0UL;
          return;
        }
        ctx->blk_engine_cfg->commission = txnm->block_engine.commission;
        memcpy( ctx->blk_engine_cfg->commission_pubkey->b, txnm->block_engine.commission_pubkey, 32UL );

        ctx->current_bundle->bundle = fd_pack_insert_bundle_init( ctx->pack, ctx->current_bundle->_txn, ctx->current_bundle->txn_cnt );
      }
      ctx->cur_spot                             = ctx->current_bundle->bundle[ ctx->current_bundle->txn_received ];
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

    /* From the source, which nothing here has stored to */
    fd_pack_insert_txn_prefetch( ctx->pack, txn, fd_txn_m_payload( txnm ), fd_txn_m_alut( txnm ) );

    fd_memcpy( ctx->cur_spot->txnp->payload,             fd_txn_m_payload( txnm ), payload_sz    );
    fd_memcpy( TXN(ctx->cur_spot->txnp),                 txn,                      txn_t_sz      );
    fd_memcpy( ctx->cur_spot->txnp->payload+payload_sz, fd_txn_m_alut( txnm ),    addr_table_sz );
    /* scheduler_arrival_time_nanos is stamped in after_frag */
    ctx->cur_spot->txnp->first_seen_nanos = txnm->first_seen_nanos;
    ctx->cur_spot->txnp->payload_sz  = (ushort)payload_sz;
    ctx->cur_spot->txnp->source_ipv4 = source_ipv4;
    ctx->cur_spot->txnp->source_tpu  = source_tpu;
    ctx->cur_spot->txnp->pack_est    = txnm->pack_est;

#if FD_HAS_X86 && FD_HAS_AVX
    /* Look a frag ahead: when the next one on this link is published,
       fetch its lines now so they are here by the time the stem polls
       it, under this frag's insert instead of in front of the next.
       The read may tear against the producer, so trust nothing in it
       past bounds; a prefetch of a wrong line is harmless. */
    fd_frag_meta_v256_t next = FD_VOLATILE_CONST( next_mline->avx );
    ulong next_chunk = fd_frag_meta_avx_chunk( next );
    ulong next_sz    = fd_ulong_min( fd_frag_meta_avx_sz( next ), FD_TPU_RESOLVED_MTU );
    if( FD_LIKELY( (fd_frag_meta_avx_seq( next )==seq+1UL) & (next_chunk>=ctx->in[ in_idx ].chunk0) & (next_chunk<=ctx->in[ in_idx ].wmark) ) ) {
      uchar const * next_entry = fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, next_chunk );
      for( ulong off=0UL; off<next_sz; off+=64UL ) _mm_prefetch( next_entry+off, _MM_HINT_T0 );
    }
#endif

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
    ctx->slot_express_cnt    = 0UL;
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
  ulong shreds            = fd_ulong_min( fd_ulong_max( ctx->_became_leader->limits.slot_max_data_shreds, ctx->bench_max_shreds_per_block ),
                                          ctx->max_shreds_per_block );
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
  ctx->limits.slot_max_data_shreds              = shreds;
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

  /* The resolv path reads the clock once: insert timer start, arrival
     stamp and now. */
  long now = 0L;
  if( ctx->in_kind[ in_idx ]!=IN_KIND_RESOLV ) now = fd_tickcount();

  ulong leader_slot = ULONG_MAX;
  switch( ctx->in_kind[ in_idx ] ) {
    case IN_KIND_REPLAY:
      if( FD_LIKELY( sig==REPLAY_SIG_TXN_EXECUTED && ctx->txn_committed ) ) {
        ulong deleted = fd_pack_delete_transaction( ctx->pack, fd_type_pun( ctx->executed_txn_sig ) );
        FD_MCNT_INC( PACK, TXN_DROPPED_ALREADY_EXECUTED, deleted );
        update_metric_state( ctx, now, FD_PACK_METRIC_STATE_TRANSACTIONS, fd_pack_avail_txn_cnt( ctx->pack )>0 );
      }
      if( FD_LIKELY( sig==REPLAY_SIG_TXN_EXECUTED_BAT ) ) { /* efficient mode replay_bat, see fd_replay_bat_rec_t */
        uchar const * src = fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, ctx->replay_chunk );
        /* Warm the signature map chain heads of the whole batch, then
           the transactions at those heads, then delete in record
           order (see fd_pack_delete_prefetch). */
        fd_ed25519_sig_t const * sigs[ FD_REPLAY_BAT_REC_MAX ];
        ulong sig_cnt = 0UL;
        fd_replay_bat_rec_t const * rec = fd_type_pun_const( src );
        for( uchar const * end=src+sz; (uchar const *)rec<end; rec=fd_replay_bat_rec_next( rec ) ) {
          if( FD_UNLIKELY( !rec->is_committable ) ) continue;
          FD_TEST( sig_cnt<FD_REPLAY_BAT_REC_MAX );
          sigs[ sig_cnt ] = fd_txn_get_signatures( fd_replay_bat_rec_txn( rec ), fd_replay_bat_rec_payload( rec ) );
          fd_pack_delete_prefetch( ctx->pack, sigs[ sig_cnt++ ], 0 );
        }
        for( ulong i=0UL; i<sig_cnt; i++ ) fd_pack_delete_prefetch( ctx->pack, sigs[ i ], 1 );
        for( ulong i=0UL; i<sig_cnt; i++ ) {
          ulong deleted = fd_pack_delete_transaction( ctx->pack, sigs[ i ] );
          FD_MCNT_INC( PACK, TXN_DROPPED_ALREADY_EXECUTED, deleted );
        }
        update_metric_state( ctx, now, FD_PACK_METRIC_STATE_TRANSACTIONS, fd_pack_avail_txn_cnt( ctx->pack )>0 );
        return;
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
    if( FD_UNLIKELY( ctx->rebate->rebate->ib_result<0 ) ) FD_LOG_WARNING(( "initializer bundle failed in leader slot %lu; no bundles until the slot ends", ctx->leader_slot ));
    ctx->pending_rebate_sz = 0UL;
    fd_pack_pacing_update_consumed_cus( ctx->pacer, fd_pack_current_block_cost( ctx->pack ), now );
    break;
  }
  case IN_KIND_RESOLV: {
    /* Normal transaction case */
    if( FD_UNLIKELY( ctx->is_bundle & (ctx->current_bundle->txn_cnt==0UL) ) ) return;
    now = fd_tickcount();
    int timed = !(ctx->timing_seq++ % TIMING_SAMPLE);
    ctx->cur_spot->txnp->scheduler_arrival_time_nanos = fd_clock_tile_tickcount_to_wallclock( ctx->clock, now );
    if( FD_UNLIKELY( ctx->is_bundle ) ) {
      if( FD_UNLIKELY( ++(ctx->current_bundle->txn_received)==ctx->current_bundle->txn_cnt ) ) {
        ulong deleted;
        int result = fd_pack_insert_bundle_fini( ctx->pack, ctx->current_bundle->bundle, ctx->current_bundle->txn_cnt, ctx->current_bundle->min_blockhash_height, 0, ctx->blk_engine_cfg, &deleted );
        long burst             = fd_long_max( now+ctx->auction_bundle_end_gap_tick, ctx->auction_last_attempt_tick+ctx->auction_spacing_tick );
        long fallback          = ctx->auction_last_attempt_tick+ctx->auction_interval_tick;
        ctx->auction_next_tick = fd_long_min( burst, fallback );
        FD_MCNT_INC( PACK, TXN_EVICTED, deleted );
        ctx->insert_result[ result + FD_PACK_INSERT_RETVAL_OFF ] += ctx->current_bundle->txn_received;
        if( FD_UNLIKELY( timed ) ) fd_histf_sample_n( ctx->insert_duration, (ulong)(fd_tickcount()-now), TIMING_SAMPLE );
        ctx->current_bundle->bundle = NULL;
      }
    } else {
      ulong blockhash_height = sig;
      ulong deleted        = 0UL;
      int   result         = FD_PACK_INSERT_ACCEPT_NONVOTE_ADD;

      /* Express lane: leader with nothing pending and an idle execle
         that may take normal transactions makes the arriving
         transaction the only candidate; dispatch it without pooling.
         Never take the last allowed microblock: after_credit ends the
         slot when its own dispatch reaches the bound. */
      int i = -1; /* the express execle */
      if( (ctx->leader_slot!=ULONG_MAX) & !ctx->drain_execle & !!ctx->execle_idle_bitset &
          (ctx->slot_microblock_cnt+1UL<ctx->slot_max_microblocks) & !fd_pack_avail_txn_cnt( ctx->pack ) ) {
        i = fd_ulong_find_lsb( ctx->execle_idle_bitset );
        if( (ctx->strategy==FD_PACK_STRATEGY_BALANCED) && ((ulong)i>=fd_pack_pacing_enabled_bank_cnt( ctx->pacer, now )) ) i = -1;
      }
      int express = 0;
      if( i>=0 ) {
        fd_txn_e_t * microblock_dst = fd_chunk_to_laddr( ctx->execle_out[ i ].mem, ctx->execle_out[ i ].chunk );
        ulong vb = (ulong)i + (ulong)fd_ulong_find_lsb( ctx->execle_slot_free[ i ] )*ctx->execle_cnt;
        express = fd_pack_insert_txn_fini_express( ctx->pack, ctx->cur_spot, blockhash_height, vb, microblock_dst );
        if( express ) {
          publish_microblock( ctx, stem, i, vb, microblock_dst, 1UL, now, now );
          ctx->slot_express_cnt++;
          update_metric_state( ctx, now, FD_PACK_METRIC_STATE_EXECLES,     1 );
          update_metric_state( ctx, now, FD_PACK_METRIC_STATE_MICROBLOCKS, 1 );
        }
      }
      if( !express ) result = fd_pack_insert_txn_fini( ctx->pack, ctx->cur_spot, blockhash_height, &deleted );
      FD_MCNT_INC( PACK, TXN_EVICTED, deleted );
      ctx->insert_result[ result + FD_PACK_INSERT_RETVAL_OFF ]++;
      if( FD_UNLIKELY( timed ) ) fd_histf_sample_n( ctx->insert_duration, (ulong)(fd_tickcount()-now), TIMING_SAMPLE );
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

  ulong pack_footprint = fd_pack_footprint( tile->pack.max_pending_transactions, bundle_meta_sz( tile ), tile->pack.execle_tile_count*PACK_INFLIGHT, limits_upper );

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
                                         tile->pack.max_pending_transactions, bundle_meta_sz( tile ), tile->pack.execle_tile_count*PACK_INFLIGHT,
                                         limits_upper, rng ) );
  if( FD_UNLIKELY( !ctx->pack ) ) FD_LOG_ERR(( "fd_pack_new failed" ));
  if( FD_UNLIKELY( !fd_pack_est_ctx_init( ctx->est, fd_type_pun_const( tile->pack.acct_blocklist ), tile->pack.acct_blocklist_cnt, rng ) ) )
    FD_LOG_ERR(( "fd_pack_est_ctx_init failed" ));

  fd_pack_set_block_limits( ctx->pack, limits_lower );

  ctx->rebate_in_cnt = 0UL;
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
    else if( FD_LIKELY( !strcmp( link->name, "replay_bat"   ) ) ) ctx->in_kind[ i ] = IN_KIND_REPLAY;
    else FD_LOG_ERR(( "pack tile has unexpected input link %lu %s", i, link->name ));
  }

  if( FD_UNLIKELY( tile->pack.execle_tile_count*PACK_INFLIGHT>FD_PACK_MAX_EXECLE_TILES ) ) FD_LOG_ERR(( "pack tile connects to too many execle tiles" ));

  FD_TEST( (tile->pack.schedule_strategy>=0) & (tile->pack.schedule_strategy<=FD_PACK_STRATEGY_AUCTION) );

  ctx->crank->enabled = tile->pack.bundle.enabled;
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
  ctx->max_pending_transactions      = tile->pack.max_pending_transactions;
  ctx->leader_slot                   = ULONG_MAX;
  ctx->block_height                  = 0UL;
  ctx->auction_last_attempt_tick     = 0L;
  ctx->auction_next_tick             = LONG_MAX;
  ctx->auction_final_start_tick      = LONG_MAX;
  ctx->leader_bank_idx               = ULONG_MAX;
  ctx->leader_bank_seq               = ULONG_MAX;
  ctx->parent_switch                 = FD_PACK_PARENT_SWITCH_NONE;
  ctx->switch_abandoned              = 0;
  ctx->update_parent_bank->slot     = ULONG_MAX;
  ctx->slot_parent_unconfirmed       = 0;
  ctx->slot_end_held                 = 0;
  ctx->pack_idx                      = 0UL;
  ctx->slot_microblock_cnt           = 0UL;
  ctx->pack_txn_cnt                  = 0UL;
  ctx->slot_express_cnt              = 0UL;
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

  ctx->limits.slot_max_cost                = limits_lower->max_cost_per_block;
  ctx->limits.slot_max_write_cost_per_acct = limits_lower->max_write_cost_per_acct;
  ctx->limits.slot_max_v1_account_locks    = limits_lower->max_v1_account_locks;

  ctx->execle_cnt       = tile->pack.execle_tile_count;
  ctx->skip_cnt         = 0L;
  ctx->drain_cnt        = 0UL;
  ctx->timing_seq       = 0UL;
  ctx->execle_idle_bitset    = fd_ulong_mask_lsb( (int)tile->pack.execle_tile_count );
  ctx->execle_inflight_total = 0UL;
  for( ulong i=0UL; i<tile->pack.execle_tile_count; i++ ) {
    ulong busy_obj_id = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "execle_busy.%lu", i );
    FD_TEST( busy_obj_id!=ULONG_MAX );
    ctx->execle_current[ i ] = fd_fseq_join( fd_topo_obj_laddr( topo, busy_obj_id ) );
    ctx->execle_inflight_cnt[ i ] = 0UL;
    ctx->execle_slot_free   [ i ] = fd_ulong_mask_lsb( (int)PACK_INFLIGHT );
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
    ctx->in[ i ].mcache = link->mcache;
    ctx->in[ i ].depth  = fd_mcache_depth( link->mcache );

    if( FD_UNLIKELY( ctx->in_kind[ i ]==IN_KIND_EXECLE && !tile->in_link_poll[ i ] ) ) {
      if( FD_UNLIKELY( ctx->rebate_in_cnt>=FD_PACK_MAX_EXECLE_TILES ) ) FD_LOG_ERR(( "too many rebate links" ));
      fd_pack_rebate_in_t * r = ctx->rebate_in + ctx->rebate_in_cnt++;
      r->mcache = link->mcache;
      r->depth  = fd_mcache_depth( link->mcache );
      r->seq    = fd_mcache_seq_query( fd_mcache_seq_laddr_const( link->mcache ) );
      r->fseq   = tile->in_link_fseq[ i ];
      r->mem    = ctx->in[ i ].mem;
      r->chunk0 = ctx->in[ i ].chunk0;
      r->wmark  = ctx->in[ i ].wmark;
      if( FD_LIKELY( r->fseq ) ) fd_fseq_update( r->fseq, r->seq ); /* diagnostic only, the link is unreliable */
    }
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
    ulong txn_max = (fd_ulong_max( link->mtu, sizeof(fd_microblock_execle_trailer_t) )-sizeof(fd_microblock_execle_trailer_t))/sizeof(fd_txn_e_t);
    FD_TEST( txn_max>=EFFECTIVE_TXN_PER_MICROBLOCK );
    FD_TEST( !tile->pack.bundle.enabled || txn_max>=FD_PACK_MAX_TXN_PER_BUNDLE );
    ctx->mblk_txn_max = i ? fd_ulong_min( ctx->mblk_txn_max, txn_max ) : txn_max;
  }

  ctx->poh_out.out_idx = fd_topo_find_tile_out_link( topo, tile, "pack_poh", 0UL );
  FD_TEST( ctx->poh_out.out_idx!=ULONG_MAX );
  fd_topo_link_t const * poh_out_link = &topo->links[ tile->out_link_id[ ctx->poh_out.out_idx ] ];
  ctx->poh_out.mem    = topo->workspaces[ topo->objs[ poh_out_link->dcache_obj_id ].wksp_id ].wksp;
  ctx->poh_out.chunk0 = fd_dcache_compact_chunk0( ctx->poh_out.mem, poh_out_link->dcache );
  ctx->poh_out.wmark  = fd_dcache_compact_wmark ( ctx->poh_out.mem, poh_out_link->dcache, poh_out_link->mtu );
  ctx->poh_out.chunk  = ctx->poh_out.chunk0;

  /* Initialize metrics storage */
  memset( ctx->insert_result, '\0', FD_PACK_INSERT_RETVAL_CNT * sizeof(ulong) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->schedule_duration, FD_MHIST_EDGES_NS( PACK, MICROBLOCK_SCHEDULE_DURATION_NANOS ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->no_sched_duration, FD_MHIST_EDGES_NS( PACK, MICROBLOCK_SCHEDULE_EMPTY_DURATION_NANOS ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->insert_duration,   FD_MHIST_EDGES_NS( PACK, TXN_INSERT_DURATION_NANOS ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->complete_duration, FD_MHIST_EDGES_NS( PACK, MICROBLOCK_COMPLETE_DURATION_NANOS ) ) );
  ctx->auction_started   = 0UL;
  ctx->auction_cancelled = 0UL;
  memset( ctx->auction_ended,   0, sizeof(ctx->auction_ended)   );
  fd_histf_join( fd_metrics_histf_new_ns( ctx->auction_duration,  FD_MHIST_EDGES_NS( PACK, AUCTION_DURATION_NANOS ) ) );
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
#define STEM_STICKY_POLL_MAX (4UL)

#define STEM_LAZY  (32000L)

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
