#define _GNU_SOURCE
#include <linux/futex.h> /* FUTEX_WAKE */
#include <sys/syscall.h> /* SYS_futex */
#include <unistd.h> /* syscall(2) */

#include "fd_replay_tile.h"
#include "fd_replay_tile_private.h"
#include "../../ballet/bls/fd_bls12_381.h"
#include "fd_sched.h"
#include "fd_execrp.h"
#include "generated/fd_replay_tile_seccomp.h"

#include "../admin/fd_adminctl.h"
#include <errno.h>
#include <fcntl.h>
#include "../genesis/fd_genesi_tile.h"
#include "../poh/fd_poh.h"
#include "../votor/fd_votor_tile.h"
#include "../resolv/fd_resolv_tile.h"
#include "../restore/utils/fd_ssload.h"
#include "../restore/utils/fd_wfs.h"
#include "../../flamenco/gossip/fd_gossip_message.h"

#include "../../disco/tiles.h"
#include "../../disco/fd_txn_m.h"
#include "../../disco/shred/fd_fec_set.h"
#include "../../disco/shred/fd_shred_tile.h"
#include "../../disco/pack/fd_pack.h"
#include "../../disco/pack/fd_pack_cost.h"
#include "../backup/fd_snapmk_tile.h"
#include "../../disco/keyguard/fd_keyload.h"
#include "../../disco/genesis/fd_genesis_cluster.h"
#include "../../discof/genesis/genesis_hash.h"
#include "../../util/pod/fd_pod.h"
#include "../../flamenco/rewards/fd_rewards.h"
#include "../../flamenco/leaders/fd_multi_epoch_leaders.h"
#include "../../flamenco/stakes/fd_stakes.h"
#include "../../flamenco/progcache/fd_progcache_admin.h"
#include "../../flamenco/rewards/fd_rewards.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../../flamenco/events/fd_event_runtime.h"
#include "../../disco/events/generated/fd_event_gen.h"
#include "../../disco/repair/fd_repair_tile.h"
#include "../../flamenco/runtime/fd_runtime.h"
#include "../../flamenco/runtime/fd_runtime_stack_tmpl.h"

#include "../../flamenco/runtime/sysvar/fd_sysvar_cache.h"
#include "../../flamenco/runtime/sysvar/fd_sysvar_epoch_rewards.h"
#include "../../flamenco/runtime/sysvar/fd_sysvar_stake_history.h"
#include "../../flamenco/runtime/sysvar/fd_sysvar_clock.h"
#include "../../flamenco/runtime/sysvar/fd_sysvar_epoch_rewards.h"
#include "../../flamenco/runtime/sysvar/fd_sysvar_epoch_schedule.h"
#include "../../flamenco/runtime/sysvar/fd_sysvar_rent.h"
#include "../../flamenco/runtime/program/fd_precompiles.h"
#include "../../flamenco/runtime/program/vote/fd_vote_state_versioned.h"
#include "../../flamenco/runtime/program/vote/fd_vote_codec_tmpl.h"
#include "../../flamenco/runtime/tests/fd_dump_pb.h"
#include "../../disco/events/fd_event_report.h"
#include "../../disco/metrics/fd_metrics_sample.h"

/* Replay concepts:

   - Blocks are aggregations of entries aka. microblocks which are
     groupings of txns and are constructed by the block producer (see
     fd_pack).

   - Entries are grouped into entry batches by the block producer (see
     fd_pack / fd_shredder).

   - Entry batches are divided into chunks known as shreds by the block
     producer (see fd_shredder).

   - Shreds are grouped into forward-error-correction sets (FEC sets) by
     the block producer (see fd_shredder).

   - Shreds are transmitted to the rest of the cluster via the Turbine
     protocol (see fd_shredder / fd_shred).

   - Once enough shreds within a FEC set are received to recover the
     entirety of the shred data encoded by that FEC set, the receiver
     can "complete" the FEC set (see fd_fec_resolver).

   - If shreds in the FEC set are missing such that it can't complete,
     the receiver can use the Repair protocol to request missing shreds
     in FEC set (see fd_repair).

  -  The current Repair protocol does not support requesting coding
     shreds.  As a result, some FEC sets might be actually complete
     (contain all data shreds).  Repair currently hacks around this by
     forcing completion but the long-term solution is to add support for
     fec_repairing coding shreds via Repair.

  - FEC sets are delivered in partial-order to the Replay tile by the
    Repair tile.  Currently Replay only supports replaying entry batches
    so FEC sets need to reassembled into an entry batch before they can
    be replayed.  The new Dispatcher will change this by taking a FEC
    set as input instead. */

/* Agave defines TIME_TO_COMPLETE_BLOCK_BROADCAST to adjust their slot
   end.  Our own telemetry data of finishing pack => shredding last
   batch suggests roughly the same delay, so we mirror the constant. */

#define FD_TIME_TO_COMPLETE_BROADCAST_NS (6000000L)

#define IN_KIND_SNAP       ( 0)
#define IN_KIND_GENESIS    ( 1)
#define IN_KIND_IPECHO     ( 2)
#define IN_KIND_RESOLV     ( 4)
#define IN_KIND_MOTOR      ( 5)
#define IN_KIND_EXECRP     ( 6)
#define IN_KIND_REPAIR     ( 7)
#define IN_KIND_VOTOR      ( 8)
#define IN_KIND_RPC        ( 9)
#define IN_KIND_GOSSIP_OUT (10)
#define IN_KIND_SNAPMK     (11)
#define IN_KIND_ADMIN      (12)
#define IN_KIND_DRAGON     (13)

#define DEBUG_LOGGING 0

/* The first bank that the replay tile produces either for genesis
   or the snapshot boot will always be at bank index 0. */
#define FD_REPLAY_BOOT_BANK_IDX (0UL)

static inline ulong
fd_block_id_ele_get_idx( fd_block_id_ele_t * ele_arr, fd_block_id_ele_t * ele ) {
  return (ulong)(ele - ele_arr);
}

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return 128UL;
}
FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong chain_cnt = fd_block_id_map_chain_cnt_est( tile->replay.max_live_slots );

  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_replay_tile_t),           sizeof(fd_replay_tile_t) );
  l = FD_LAYOUT_APPEND( l, fd_genesis_align(),                  fd_genesis_footprint( fd_genesis_account_max( tile->replay.genesis_max_message_size ) ) );
  l = FD_LAYOUT_APPEND( l, fd_runtime_stack_align(),            fd_runtime_stack_footprint( FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS, FD_RUNTIME_MAX_STAKED_VOTE_ACCOUNTS, FD_RUNTIME_MAX_STAKE_ACCOUNTS ) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_block_id_ele_t),          sizeof(fd_block_id_ele_t) * tile->replay.max_live_slots );
  l = FD_LAYOUT_APPEND( l, alignof(ulong),                      sizeof(ulong) * tile->replay.max_live_slots );
  if( FD_UNLIKELY( tile->replay.report_runtime_diffs ) ) {
    l = FD_LAYOUT_APPEND( l, alignof(fd_hash_t),                  sizeof(fd_hash_t) * FD_FEC_BLK_MAX * tile->replay.max_live_slots );
    l = FD_LAYOUT_APPEND( l, 8UL,                                 FD_EVENT_RUNTIME_SLOT_DIFFS_FOOTPRINT * tile->replay.max_live_slots );
  }
  l = FD_LAYOUT_APPEND( l, fd_block_id_map_align(),             fd_block_id_map_footprint( chain_cnt ) );
  l = FD_LAYOUT_APPEND( l, fd_bhm_map_align(),                  fd_bhm_map_footprint( chain_cnt ) );
  l = FD_LAYOUT_APPEND( l, fd_bhm_pool_align(),                 fd_bhm_pool_footprint( tile->replay.max_live_slots ) );
  l = FD_LAYOUT_APPEND( l, fd_bhm_dlist_align(),                fd_bhm_dlist_footprint() );
  l = FD_LAYOUT_APPEND( l, fd_txncache_align(),                 fd_txncache_footprint( tile->replay.max_live_slots ) );
  l = FD_LAYOUT_APPEND( l, fd_accdb_align(),                    fd_accdb_footprint( tile->replay.max_live_slots, 0 ) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_reception_stats_t),       sizeof(fd_reception_stats_t)*tile->replay.max_live_slots );
  l = FD_LAYOUT_APPEND( l, fd_sched_align(),                    fd_sched_footprint( tile->replay.sched_depth, tile->replay.max_live_slots, tile->replay.max_shreds_per_block, tile->replay.max_txn_per_slot ) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_pubkey_t),                FD_SCHED_LTHASH_START_WRITES_MAX*sizeof(fd_pubkey_t) );
  l = FD_LAYOUT_APPEND( l, fd_capture_ctx_align(),              fd_capture_ctx_footprint() );
  l = FD_LAYOUT_APPEND( l, alignof(fd_dump_proto_ctx_t),        sizeof(fd_dump_proto_ctx_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_event_block_completed_t), sizeof(fd_event_block_completed_t) );
  l = FD_LAYOUT_APPEND( l, fd_timing_slot_pool_align(),         fd_timing_slot_pool_footprint( FD_REPLAY_TXN_TIMING_SLOTS ) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_replay_txn_timing_t),     FD_REPLAY_TXN_TIMING_SLOTS*tile->replay.max_txn_per_slot*sizeof(fd_replay_txn_timing_t) );
  if( FD_LIKELY( tile->event_link_id!=ULONG_MAX ) ) {
    l = FD_LAYOUT_APPEND( l, alignof(fd_replay_task_timing_t),    FD_REPLAY_TXN_TIMING_SLOTS*FD_REPLAY_TASK_TIMING_MAX*sizeof(fd_replay_task_timing_t) );
    l = FD_LAYOUT_APPEND( l, alignof(fd_replay_lthash_ref_t),     FD_REPLAY_TXN_TIMING_SLOTS*FD_REPLAY_LTHASH_REF_MAX*sizeof(fd_replay_lthash_ref_t) );
  }
  l = FD_LAYOUT_APPEND( l, alignof(ulong),                      tile->replay.max_live_slots*sizeof(ulong) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_replay_footer_end_t),     tile->replay.max_live_slots*sizeof(fd_replay_footer_end_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_replay_dragon_grant_t),   fd_ulong_max( 1UL, tile->replay.dragon_tile_cnt )*tile->replay.max_live_slots*sizeof(fd_replay_dragon_grant_t) );

  if( FD_UNLIKELY( tile->replay.dump_block_to_pb ) ) {
    l = FD_LAYOUT_APPEND( l, fd_block_dump_context_align(), fd_block_dump_context_footprint() );
  }

  l = FD_LAYOUT_FINI( l, scratch_align() );

  return l;
}

/* wait_info_healthy returns 1 if the replay tile is healthy: caught up
   and not falling behind turbine by more than 12 slots. */

static inline int
wait_info_healthy( int   caught_up,
                   ulong catch_up_max_fec_slot,
                   ulong reset_slot ) {
  ulong turbine_slot = catch_up_max_fec_slot==ULONG_MAX ? 0UL : catch_up_max_fec_slot;
  ulong health_reset = reset_slot==ULONG_MAX            ? 0UL : reset_slot;
  return caught_up && !( turbine_slot>health_reset && turbine_slot-health_reset>12UL );
}

/* query_next_leader_slot returns the next slot at or after from the
   one we lead, ULONG_MAX if the schedules hold none. */

static ulong
query_next_leader_slot( fd_replay_tile_t * ctx,
                        ulong              from ) {
  if( FD_UNLIKELY( ctx->next_leader_query_start==ULONG_MAX ||
                   from<ctx->next_leader_query_start       ||
                   from>ctx->next_leader_query_slot        ) ) {
    ctx->next_leader_query_start = from;
    ctx->next_leader_query_slot  = fd_multi_epoch_leaders_get_next_slot( ctx->mleaders, from, ctx->identity_pubkey );
  }
  return ctx->next_leader_query_slot;
}

/* refresh_epoch_info republishes the epoch fields wait_info exposes. */

static void
refresh_epoch_info( fd_replay_tile_t * ctx,
                    fd_bank_t const *  bank,
                    ulong              slot ) {
  fd_epoch_schedule_t const * sched = &bank->f.epoch_schedule;
  ulong ep = fd_slot_to_epoch( sched, slot, NULL );
  ctx->epoch_end_slot  = fd_epoch_slot0( sched, ep ) + fd_epoch_slot_cnt( sched, ep ) - 1UL;
  ctx->slots_per_epoch = sched->slots_per_epoch;
  ctx->ns_per_slot     = bank->f.slot_params.ns_per_slot;
}

/* wait_info_publish writes the wait_info topology object so the wait
   command can read a consistent snapshot without touching metrics. */

static void
wait_info_publish( fd_replay_tile_t * ctx ) {
  if( FD_UNLIKELY( !ctx->wait_info ) ) return; /* not in this topology */

  /* Query the schedule, not ctx->next_leader_slot: there ULONG_MAX
     means already consumed, but the wire maps it to 0, which the gap
     check reads as no upcoming leader slot and passes. */

  ulong highwater = fd_ulong_if( ctx->highwater_leader_slot==ULONG_MAX, 0UL, ctx->highwater_leader_slot );
  ulong from = fd_ulong_max( ctx->reset_slot==ULONG_MAX ? 0UL : ctx->reset_slot+1UL,
                             fd_ulong_if( !highwater, 0UL, highwater+1UL ) );
  int   next_leader_known = !!fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, from );
  ulong nl                = query_next_leader_slot( ctx, from );
  ulong next_leader       = nl==ULONG_MAX ? 0UL : nl;
  int   healthy           = wait_info_healthy( ctx->caught_up, ctx->catch_up_max_fec_slot, ctx->reset_slot );

  fd_wait_info_write_begin( ctx->wait_info );
  ctx->wait_info->info.caught_up                  = healthy;
  ctx->wait_info->info.reset_slot                 = ctx->reset_slot==ULONG_MAX ? 0UL : ctx->reset_slot;
  ctx->wait_info->info.tip_slot                   = ctx->catch_up_max_fec_slot==ULONG_MAX ? 0UL : ctx->catch_up_max_fec_slot;
  ctx->wait_info->info.leader_highwater_slot      = highwater;
  ctx->wait_info->info.next_leader_known          = next_leader_known;
  ctx->wait_info->info.next_leader_slot           = ctx->leader_bank ? ctx->leader_bank->f.slot : next_leader;
  ctx->wait_info->info.leader_slot                = ctx->leader_bank ? ctx->leader_bank->f.slot : 0UL;
  ctx->wait_info->info.epoch_end_slot             = ctx->epoch_end_slot;
  ctx->wait_info->info.slots_per_epoch            = ctx->slots_per_epoch;
  ctx->wait_info->info.ns_per_slot                = ctx->ns_per_slot;
  ctx->wait_info->info.delinquent_known           = ctx->delinquent_known;
  ctx->wait_info->info.delinquent_stake_lamports  = ctx->delinquent_stake_lamports;
  ctx->wait_info->info.cluster_active_stake_lamports = ctx->cluster_active_stake_lamports;
  ctx->wait_info->info.snap_active                = ctx->snapmk.active;
  ctx->wait_info->info.snap_finished_full         = ctx->snapmk.snap_finished_full;
  ctx->wait_info->info.snap_finished_incr         = ctx->snapmk.snap_finished_incr;
  ctx->wait_info->info.snap_full_interval_blocks  = ctx->snapmk.full_interval_blocks;
  ctx->wait_info->info.snap_incr_interval_blocks  = ctx->snapmk.incremental_interval_blocks;
  ctx->wait_info->info.snap_produced_incr_cnt     = ctx->snapmk.snap_produced_incr_cnt;
  fd_wait_info_write_end( ctx->wait_info );
}

static inline void
metrics_write( fd_replay_tile_t * ctx ) {
  fd_accdb_flush_metrics( ctx->accdb );

  ulong store_fec_spilled    = 0UL;
  ulong store_fec_spill_bytes= 0UL;
  ulong store_fec_spill_reads= 0UL;
  ulong store_fec_spill_read_bytes = 0UL;
  ulong store_fec_cache_used = 0UL;
  ulong store_fec_cache_max  = 0UL;
  ulong store_fec_cache_pinned = 0UL;
  if( FD_LIKELY( ctx->store ) ) {
    store_fec_spilled          = FD_VOLATILE_CONST( ctx->store->fec_spill_cnt );
    store_fec_spill_bytes      = FD_VOLATILE_CONST( ctx->store->fec_spill_bytes );
    store_fec_spill_reads      = FD_VOLATILE_CONST( ctx->store->fec_spill_read_cnt );
    store_fec_spill_read_bytes = FD_VOLATILE_CONST( ctx->store->fec_spill_read_bytes );
    store_fec_cache_pinned     = FD_VOLATILE_CONST( ctx->store->cache_pinned_cnt );

    store_fec_cache_max = FD_VOLATILE_CONST( ctx->store->cache_slot_cnt );
    ulong store_fec_cache_free = fd_ulong_min( FD_VOLATILE_CONST( ctx->store->cache_free_cnt ), store_fec_cache_max );
    store_fec_cache_used = store_fec_cache_max - store_fec_cache_free;
  }

  FD_MHIST_COPY( REPLAY, STORE_QUERY_DURATION_NANOS,     ctx->metrics.store_query_work        );
  FD_MCNT_SET  ( REPLAY, STORE_FEC_QUERIED,              ctx->metrics.store_query_cnt         );
  FD_MCNT_SET  ( REPLAY, STORE_FEC_QUERY_MISSED,        ctx->metrics.store_query_missing_cnt );
  FD_MCNT_SET  ( REPLAY, STORE_FEC_SPILLED,          store_fec_spilled                    );
  FD_MCNT_SET  ( REPLAY, STORE_FEC_SPILLED_BYTES,      store_fec_spill_bytes                );
  FD_MCNT_SET  ( REPLAY, STORE_FEC_SPILL_READ,       store_fec_spill_reads                );
  FD_MCNT_SET  ( REPLAY, STORE_FEC_SPILL_READ_BYTES, store_fec_spill_read_bytes           );
  FD_MGAUGE_SET( REPLAY, STORE_FEC_CACHE_USED,       store_fec_cache_used                 );
  FD_MGAUGE_SET( REPLAY, STORE_FEC_CACHE_CAPACITY,   store_fec_cache_max                  );
  FD_MGAUGE_SET( REPLAY, STORE_FEC_CACHE_PINNED,     store_fec_cache_pinned               );

  fd_txncache_metrics_t txncache_metrics[1];
  fd_txncache_metrics_snap( ctx->txncache, txncache_metrics );
  FD_MCNT_SET  ( REPLAY, TXNCACHE_PAGE_MISS,                       txncache_metrics->page_miss_cnt         );
  FD_MCNT_SET  ( REPLAY, TXNCACHE_PAGE_SPILLED,                    txncache_metrics->page_spilled_cnt      );
  FD_MCNT_SET  ( REPLAY, TXNCACHE_PAGE_SPILL_READ,                 txncache_metrics->page_spill_read_cnt   );
  FD_MCNT_SET  ( REPLAY, TXNCACHE_FRAME_EVICTED,                   txncache_metrics->frame_evicted_cnt     );
  FD_MCNT_SET  ( REPLAY, TXNCACHE_SPILL_DURATION_NANOS,            txncache_metrics->spill_ticks           );
  FD_MCNT_SET  ( REPLAY, TXNCACHE_LOCK_READ_WAIT_DURATION_NANOS,   txncache_metrics->lock_read_wait_ticks  );
  FD_MCNT_SET  ( REPLAY, TXNCACHE_LOCK_WRITE_WAIT_DURATION_NANOS,  txncache_metrics->lock_write_wait_ticks );
  FD_MGAUGE_SET( REPLAY, TXNCACHE_PAGE_USED,                       txncache_metrics->page_used             );
  FD_MGAUGE_SET( REPLAY, TXNCACHE_PAGE_CAPACITY,                   txncache_metrics->page_capacity         );
  FD_MGAUGE_SET( REPLAY, TXNCACHE_FRAME_USED,                      txncache_metrics->frame_used            );
  FD_MGAUGE_SET( REPLAY, TXNCACHE_FRAME_CAPACITY,                  txncache_metrics->frame_capacity        );

  fd_stake_delegations_metrics_t stake_delegations_metrics[1];
  fd_stake_delegations_metrics_snap( fd_banks_stake_delegations_root_query( ctx->banks ), stake_delegations_metrics );
  FD_MGAUGE_SET( REPLAY, STAKE_DELEGATION_ROOT_USED,           stake_delegations_metrics->root_used         );
  FD_MGAUGE_SET( REPLAY, STAKE_DELEGATION_ROOT_CAPACITY,       stake_delegations_metrics->root_capacity     );
  FD_MGAUGE_SET( REPLAY, STAKE_DELEGATION_ROOT_DISK_COUNT,     stake_delegations_metrics->root_disk_cnt     );
  FD_MGAUGE_SET( REPLAY, STAKE_DELEGATION_DELTA_USED,          stake_delegations_metrics->delta_used        );
  FD_MGAUGE_SET( REPLAY, STAKE_DELEGATION_DELTA_CAPACITY,      stake_delegations_metrics->delta_capacity    );
  FD_MGAUGE_SET( REPLAY, STAKE_DELEGATION_DELTA_DISK_COUNT,    stake_delegations_metrics->delta_disk_cnt    );
  FD_MCNT_SET  ( REPLAY, STAKE_DELEGATION_ROOT_SPILLED,        stake_delegations_metrics->root_spilled_cnt  );
  FD_MCNT_SET  ( REPLAY, STAKE_DELEGATION_DELTA_SPILLED,       stake_delegations_metrics->delta_spilled_cnt );
  FD_MCNT_SET  ( REPLAY, STAKE_DELEGATION_DISK_READ,           stake_delegations_metrics->disk_read_cnt     );
  FD_MCNT_SET  ( REPLAY, STAKE_DELEGATION_DISK_WRITTEN,        stake_delegations_metrics->disk_written_cnt  );
  FD_MCNT_SET  ( REPLAY, STAKE_DELEGATION_DISK_DURATION_NANOS, stake_delegations_metrics->disk_ticks        );

  FD_MGAUGE_SET( REPLAY, ROOT_SLOT, ctx->consensus_root_slot==ULONG_MAX ? 0UL : ctx->consensus_root_slot );
  ulong leader_slot = ctx->leader_bank ? ctx->leader_bank->f.slot : 0UL;

  if( FD_LIKELY( ctx->leader_bank ) ) {
    FD_MGAUGE_SET( REPLAY, NEXT_LEADER_SLOT, leader_slot );
    FD_MGAUGE_SET( REPLAY, LEADER_SLOT, leader_slot );
  } else {
    FD_MGAUGE_SET( REPLAY, NEXT_LEADER_SLOT, ctx->next_leader_slot==ULONG_MAX ? 0UL : ctx->next_leader_slot );
    FD_MGAUGE_SET( REPLAY, LEADER_SLOT, 0UL );
  }
  FD_MGAUGE_SET( REPLAY, RESET_SLOT, ctx->reset_slot==ULONG_MAX ? 0UL : ctx->reset_slot );
  if( FD_UNLIKELY( ctx->reset_slot!=ULONG_MAX && ctx->consensus_root_slot!=ULONG_MAX ) ) {
    FD_MGAUGE_SET( REPLAY, ROOT_SLOT_DISTANCE, fd_ulong_sat_sub( ctx->reset_slot, ctx->consensus_root_slot ) );
  }
  FD_MGAUGE_SET( REPLAY, LAST_REWARDED_VOTE_SLOT, fd_ulong_if( ctx->metrics.voted_slot==ULONG_MAX, 0UL, ctx->metrics.voted_slot ) );

  FD_MGAUGE_SET( REPLAY, BANK_USED, fd_banks_pool_used_cnt( ctx->banks ) );

  FD_MCNT_SET( REPLAY, BANK_FROZEN, ctx->metrics.slots_total );
  FD_MGAUGE_SET( REPLAY, CHAIN_TXN_HEIGHT, ctx->metrics.transactions_total );

  FD_MGAUGE_SET( REPLAY, LAST_REASSEMBLY_DEQUEUED_SLOT,      ctx->metrics.reasm_latest_slot );
  FD_MGAUGE_SET( REPLAY, LAST_REASSEMBLY_DEQUEUED_FEC_INDEX, ctx->metrics.reasm_latest_fec_idx );

  fd_sched_metrics_write( ctx->sched, ctx->clock );

  FD_MCNT_SET( REPLAY, FEC_POLL_SKIPPED_SCHED_FULL,          ctx->metrics.sched_full );
  FD_MCNT_SET( REPLAY, FEC_POLL_SKIPPED_LEADER_FREEZE_WAIT,  ctx->metrics.leader_bid_wait );
  FD_MCNT_SET( REPLAY, FEC_POLL_SKIPPED_BANK_FULL,           ctx->metrics.banks_full );
  FD_MCNT_SET( REPLAY, FEC_POLL_SKIPPED_LANE_WAIT,           ctx->metrics.lane_wait );
  FD_MCNT_SET( REPLAY, FEC_PARENT_MISSING_DROPPED,           ctx->metrics.parent_unavailable );
  FD_MCNT_SET( REPLAY, LEADER_WINDOW_ALREADY_PRODUCED,       ctx->metrics.leader_slot_already_produced );
  FD_MCNT_SET( REPLAY, LEADER_WINDOW_SUPERSEDED,             ctx->metrics.leader_window_superseded     );
  FD_MCNT_SET( REPLAY, FEC_ROOTED_PAST_SKIPPED,              ctx->metrics.fec_rooted_past    );
  FD_MCNT_SET( REPLAY, ROOT_ADVANCE_DEFERRED,               ctx->metrics.storage_root_behind );

  fd_progcache_admin_metrics_t const * pcm = &fd_progcache_admin_metrics_g;
  FD_MCNT_SET( REPLAY, PROGCACHE_ROOTED, pcm->root_cnt );

  /* Shared metrics for the program cache */
  ulong pc_class_used[ FD_PROGCACHE_CACHE_CLASS_CNT ];
  ulong pc_class_max [ FD_PROGCACHE_CACHE_CLASS_CNT ];
  fd_progcache_cache_class_occupancy( ctx->progcache, pc_class_used, pc_class_max );
  FD_MGAUGE_ENUM_COPY( REPLAY, PROGCACHE_CLASS_USED,     pc_class_used );
  FD_MGAUGE_ENUM_COPY( REPLAY, PROGCACHE_CLASS_CAPACITY, pc_class_max  );

  FD_ACCDB_METRICS_WRITE( REPLAY, fd_accdb_metrics( ctx->accdb ) );
}

static void
metrics_trigger( fd_replay_tile_t * ctx,
                 uint               reason,
                 ulong              slot ) {
  FD_COMPILER_MFENCE();
  metrics_write( ctx );
  FD_COMPILER_MFENCE();
  fd_event_metrics_trigger( reason, slot, ULONG_MAX );
}

/* Agave: delinquent once the last vote is this far behind.
   https://github.com/anza-xyz/agave/blob/v4.2.1/rpc-client-types/src/request.rs#L166 */

#define DELINQUENT_VALIDATOR_SLOT_DISTANCE 128UL

/* Sampling interval for the O(vote accounts) stake walk, a quarter of
   DELINQUENT_VALIDATOR_SLOT_DISTANCE so the figure cannot lag far
   behind the threshold it feeds.  Stamping is not gated by it: a cert
   not stamped when it arrives is lost. */

#define DELINQUENT_SAMPLE_SLOTS 32UL

static ushort
replay_voter_rank( fd_replay_tile_t * ctx,
                   fd_bank_t *        bank,
                   ulong              epoch ) {
  if( FD_LIKELY( ctx->voter_rank_cached && ctx->voter_rank_epoch==epoch ) ) return ctx->voter_rank;

  ushort fork_id    = bank->vote_stakes_fork_id;
  ulong  fork_epoch = fd_vote_stakes_fork_epoch( fd_bank_vote_stakes( bank ), fork_id );
  int   iter_kind  = FD_VOTE_STAKES_ITER_T_2;
  if( FD_UNLIKELY( epoch!=fork_epoch ) ) {
    if( FD_UNLIKELY( !fork_epoch || epoch!=fork_epoch-1UL ) ) return USHORT_MAX;
    iter_kind = FD_VOTE_STAKES_ITER_T_3;
  }

  ushort rank = USHORT_MAX;
  fd_vote_stakes_t * vote_stakes = fd_bank_vote_stakes( bank );
  uchar __attribute__((aligned(FD_VOTE_STAKES_ITER_ALIGN))) iter_mem[ FD_VOTE_STAKES_ITER_FOOTPRINT ];
  for( fd_vote_stakes_iter_t * iter = fd_vote_stakes_iter_init( vote_stakes, fork_id, iter_kind, iter_mem );
       !fd_vote_stakes_iter_done( vote_stakes, fork_id, iter_kind, iter );
       fd_vote_stakes_iter_next( vote_stakes, fork_id, iter_kind, iter ) ) {
    fd_vote_stakes_ele_t ele[1];
    fd_vote_stakes_iter_ele( vote_stakes, fork_id, iter_kind, iter, ele );
    if( FD_UNLIKELY( fd_pubkey_eq( &ele->node_account, ctx->identity_pubkey ) ) ) { rank = ele->rank; break; }
  }
  ctx->voter_rank_cached = 1;
  ctx->voter_rank_epoch  = epoch;
  ctx->voter_rank        = rank;
  return rank;
}

/* fd_rank_is_current returns 1 if the rank's last observed vote is
   recent enough. */

static inline int
fd_rank_is_current( ulong last_settled,
                    ulong rank_last_voted ) {
  return fd_ulong_sat_sub( last_settled, rank_last_voted )<DELINQUENT_VALIDATOR_SLOT_DISTANCE;
}

/* fd_delinquent_epoch_roll clears the rank table when the epoch
   advances and raises the settled watermark.  Ranks are remapped across
   the rollover, so the previous epoch's figure no longer describes the
   current stake set and reads unknown until a sample repopulates the
   table.  The watermark cannot regress. */

static void
fd_delinquent_epoch_roll( fd_replay_tile_t * ctx,
                          ulong              reward_slot,
                          ulong              reward_epoch ) {
  if( FD_UNLIKELY( ctx->ag_last_voted_epoch==ULONG_MAX ||
                   reward_epoch>ctx->ag_last_voted_epoch ) ) {
    fd_memset( ctx->ag_last_voted, 0, sizeof(ctx->ag_last_voted) );
    ctx->ag_last_voted_epoch = reward_epoch;
    ctx->delinquent_known    = 0;
    ctx->ag_stamp_since      = ULONG_MAX;
  }
  ctx->ag_last_settled = fd_ulong_max( ctx->ag_last_settled, reward_slot );
}

/* fd_update_delinquent stamps the reward cert's signers into
   ag_last_voted and recomputes delinquent stake. */

static void
fd_update_delinquent( fd_replay_tile_t *   ctx,
                      fd_bank_t const *    bank,
                      ulong                reward_slot,
                      ulong                reward_epoch,
                      fd_bls_set_t const * reward_set ) {
  if( FD_UNLIKELY( !ctx->wait_info ) ) return; /* not in this topology */

  ushort fork_id    = bank->vote_stakes_fork_id;
  ulong  fork_epoch = fd_vote_stakes_fork_epoch( fd_bank_vote_stakes( bank ), fork_id );

  /* Roll on the fork's epoch, not the cert's: the cert trails the bank
     by FD_NUM_SLOTS_FOR_REWARD slots, so it still names the old epoch
     over the first slots of a new one. */
  fd_delinquent_epoch_roll( ctx, ctx->ag_last_settled, fork_epoch );

  /* Only T-2 exposes stake and is_valid. */
  if( FD_UNLIKELY( reward_epoch!=fork_epoch ) ) return;

  /* Ranks are epoch-scoped, and forks can complete an epoch-E block
     after an epoch-E+1 one. */
  if( FD_UNLIKELY( ctx->ag_last_voted_epoch!=ULONG_MAX &&
                   reward_epoch<ctx->ag_last_voted_epoch ) ) return;

  /* Raise the watermark, so stamps age out as certs settle. */
  fd_delinquent_epoch_roll( ctx, reward_slot, reward_epoch );

  /* An empty cert is absence of evidence, so it stamps nothing.  With no
     figure yet there is nothing to age either, but once one is known the
     walk below must still run: the roll above advanced ag_last_settled,
     so existing stamps age out even while certs are absent. */
  if( FD_UNLIKELY( fd_bls_set_is_null( reward_set ) && !ctx->delinquent_known ) ) return;

  if( FD_UNLIKELY( ctx->ag_stamp_since==ULONG_MAX ) ) ctx->ag_stamp_since = reward_slot;

  /* Stamp straight off the cert: O(signers), no vote stakes walk.  No
     need to filter: entries the walk skips are never read. */
  for( ulong rank=fd_bls_set_const_iter_init( reward_set );
       !fd_bls_set_const_iter_done( rank );
       rank=fd_bls_set_const_iter_next( reward_set, rank ) ) {
    if( FD_UNLIKELY( rank>=FD_VOTOR_VAT_MAX ) ) break; /* FD_BLS_SET_MAX is sized separately */
    ctx->ag_last_voted[ rank ] = fd_ulong_max( ctx->ag_last_voted[ rank ], reward_slot );
  }

  if( FD_LIKELY( ctx->delinquent_known &&
                 reward_slot<ctx->delinquent_sample_slot+DELINQUENT_SAMPLE_SLOTS ) ) return;
  if( FD_UNLIKELY( reward_slot<ctx->ag_stamp_since+DELINQUENT_SAMPLE_SLOTS ) ) return;
  /* Slots arrive out of order across forks, so hold the watermark. */
  ctx->delinquent_sample_slot = fd_ulong_max( ctx->delinquent_sample_slot, reward_slot );

  fd_vote_stakes_t * vote_stakes = fd_bank_vote_stakes( bank );
  ulong              delinquent  = 0UL;
  ulong              total       = 0UL;

  uchar __attribute__((aligned(FD_VOTE_STAKES_ITER_ALIGN))) iter_mem[ FD_VOTE_STAKES_ITER_FOOTPRINT ];
  for( fd_vote_stakes_iter_t * iter = fd_vote_stakes_iter_init( vote_stakes, fork_id, FD_VOTE_STAKES_ITER_T_2, iter_mem );
       !fd_vote_stakes_iter_done( vote_stakes, fork_id, FD_VOTE_STAKES_ITER_T_2, iter );
       fd_vote_stakes_iter_next( vote_stakes, fork_id, FD_VOTE_STAKES_ITER_T_2, iter ) ) {
    fd_vote_stakes_ele_t ele[1];
    fd_vote_stakes_iter_ele( vote_stakes, fork_id, FD_VOTE_STAKES_ITER_T_2, iter, ele );
    ulong  stake = ele->stake;
    ushort rank  = ele->rank;
    if( FD_UNLIKELY( !ele->is_valid || rank==FD_VOTE_STAKES_ALPENGLOW_RANK_NULL ) ) continue;
    FD_TEST( rank<FD_VOTOR_VAT_MAX );

    total += stake;
    if( FD_UNLIKELY( !fd_rank_is_current( ctx->ag_last_settled, ctx->ag_last_voted[ rank ] ) ) ) {
      delinquent += stake;
    }
  }

  ctx->delinquent_stake_lamports     = delinquent;
  ctx->cluster_active_stake_lamports = total;

  /* Over-counts delinquency, so a partial union blocks rather than
     passes. */
  ctx->delinquent_known = 1;
}

static int
replay_reward_cert_voted( fd_replay_tile_t * ctx,
                          fd_bank_t *        bank,
                          ushort *           rank_out,
                          ushort *           count_out ) {
  *rank_out = USHORT_MAX;
  *count_out = USHORT_MAX;
  if( FD_UNLIKELY( bank->f.slot<FD_NUM_SLOTS_FOR_REWARD ) ) return 0;

  ulong  reward_slot  = bank->f.slot-FD_NUM_SLOTS_FOR_REWARD;
  ulong  reward_epoch = fd_slot_to_epoch( &bank->f.epoch_schedule, reward_slot, NULL );
  ushort rank         = replay_voter_rank( ctx, bank, reward_epoch );
  *rank_out = rank;

  fd_block_footer_t const * footer = bank==ctx->leader_bank ? ctx->leader_footer : fd_sched_get_footer( ctx->sched, bank->idx );
  if( FD_UNLIKELY( !footer ) ) return 0;

  /* A validator included in both reward certificates is counted once. */
  fd_bls_set_t reward_set[ fd_bls_set_word_cnt ];
  fd_bls_set_null( reward_set );
  if( FD_UNLIKELY( footer->has_skip_reward_cert ) ) fd_bls_set_union( reward_set, reward_set, footer->skip_reward_cert.signer_set  );
  if( FD_LIKELY( footer->has_notar_reward_cert ) ) fd_bls_set_union( reward_set, reward_set, footer->notar_reward_cert.signer_set );
  *count_out = (ushort)fd_bls_set_cnt( reward_set );

  fd_update_delinquent( ctx, bank, reward_slot, reward_epoch, reward_set );

  if( FD_UNLIKELY( rank==USHORT_MAX ) ) return 0;

  /* bits at or past the cert's nbits are left clear at decode, so the
     set test alone bounds the rank */
  int in_cert = fd_bls_set_test( reward_set, rank );

  if( FD_UNLIKELY( in_cert && ( ctx->metrics.voted_slot==ULONG_MAX || reward_slot>ctx->metrics.voted_slot ) ) ) ctx->metrics.voted_slot = reward_slot;
  return in_cert;
}

static void
publish_epoch_info( fd_replay_tile_t *  ctx,
                    fd_stem_context_t * stem,
                    fd_bank_t *         bank,
                    int                 next_epoch ) {
  fd_epoch_schedule_t const * schedule = &bank->f.epoch_schedule;
  ulong epoch = fd_slot_to_epoch( schedule, bank->f.slot, NULL ) + fd_ulong_if( next_epoch, 1UL, 0UL );

  fd_features_t const * features = &bank->f.features;

  fd_runtime_stack_t * runtime_stack = ctx->runtime_stack;

  fd_epoch_info_msg_t * epoch_info_msg = fd_chunk_to_laddr( ctx->epoch_out->mem, ctx->epoch_out->chunk );

  epoch_info_msg->staked_vote_cnt   = next_epoch ? runtime_stack->epoch_weights.next_stake_weights_cnt : runtime_stack->epoch_weights.stake_weights_cnt;
  epoch_info_msg->staked_id_cnt     = next_epoch ? runtime_stack->epoch_weights.next_id_weights_cnt    : runtime_stack->epoch_weights.id_weights_cnt;
  epoch_info_msg->epoch_schedule    = *schedule;
  epoch_info_msg->features          = *features;
  epoch_info_msg->epoch             = epoch;
  epoch_info_msg->start_slot        = fd_epoch_slot0( schedule, epoch );
  epoch_info_msg->slot_cnt          = fd_epoch_slot_cnt( schedule, epoch );
  epoch_info_msg->ns_per_slot       = fd_slot_params_at_slot( bank, epoch_info_msg->start_slot ).ns_per_slot;

  fd_vote_stake_weight_t * stake_weights = fd_type_pun( epoch_info_msg + 1 );
  fd_vote_stake_weight_t * src_stake_weights = next_epoch ? runtime_stack->epoch_weights.next_stake_weights : runtime_stack->epoch_weights.stake_weights;
  memcpy( stake_weights, src_stake_weights, epoch_info_msg->staked_vote_cnt * sizeof(fd_vote_stake_weight_t) );

  fd_stake_weight_t * id_weights = fd_epoch_info_msg_id_weights( epoch_info_msg );
  fd_stake_weight_t * src_id_weights = next_epoch ? runtime_stack->epoch_weights.next_id_weights : runtime_stack->epoch_weights.id_weights;
  fd_memcpy( id_weights, src_id_weights, epoch_info_msg->staked_id_cnt * sizeof(fd_stake_weight_t) );

  ulong epoch_info_sz = fd_epoch_info_msg_sz( epoch_info_msg->staked_vote_cnt, epoch_info_msg->staked_id_cnt );
  ulong epoch_info_sig = 4UL;
  /* epoch_info_sz can exceed USHORT_MAX, consumers derive it from the
     message */
  fd_stem_publish( stem, ctx->epoch_out->idx, epoch_info_sig, ctx->epoch_out->chunk, 0UL, 0UL, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ) );
  ctx->epoch_out->chunk = fd_dcache_compact_next( ctx->epoch_out->chunk, epoch_info_sz, ctx->epoch_out->chunk0, ctx->epoch_out->wmark );

  fd_multi_epoch_leaders_epoch_msg_init( ctx->mleaders, epoch_info_msg );
  fd_multi_epoch_leaders_epoch_msg_fini( ctx->mleaders );

  ctx->next_leader_query_start = ULONG_MAX;
}

static void
publish_replay_out( fd_replay_tile_t *  ctx,
                    fd_stem_context_t * stem,
                    ulong               sig,
                    ulong               sz ) {
  ulong tspub = fd_frag_meta_ts_comp( fd_tickcount() );
  if( FD_UNLIKELY( sig!=REPLAY_SIG_TXN_EXECUTED && sig!=REPLAY_SIG_SLOT_STATES ) ) {
    fd_replay_out_link_t * out = sig==REPLAY_SIG_MISSING_FEC ? ctx->rotor_out : ctx->slot_out;
    if( FD_LIKELY( out->idx!=ULONG_MAX ) ) { /* backtest has no rotor */
      fd_memcpy( fd_chunk_to_laddr( out->mem, out->chunk ), fd_chunk_to_laddr_const( ctx->replay_out->mem, ctx->replay_out->chunk ), sz );
      fd_stem_publish( stem, out->idx, sig, out->chunk, sz, 0UL, 0UL, tspub );
      out->chunk = fd_dcache_compact_next( out->chunk, sz, out->chunk0, out->wmark );
    }
  }
  fd_stem_publish( stem, ctx->replay_out->idx, sig, ctx->replay_out->chunk, sz, 0UL, 0UL, tspub );
  ctx->replay_out->chunk = fd_dcache_compact_next( ctx->replay_out->chunk, sz, ctx->replay_out->chunk0, ctx->replay_out->wmark );
}

/**********************************************************************/
/* Transaction execution state machine helpers                        */
/**********************************************************************/

static inline void
timing_slot_release( fd_replay_tile_t * ctx,
                     ulong              bank_idx ) {
  ulong tslot = ctx->timing_slot_of_bank[ bank_idx ];
  if( FD_LIKELY( tslot!=fd_timing_slot_pool_idx_null( ctx->timing_slot_pool ) ) ) {
    fd_timing_slot_pool_idx_release( ctx->timing_slot_pool, tslot );
    ctx->timing_slot_of_bank[ bank_idx ] = fd_timing_slot_pool_idx_null( ctx->timing_slot_pool );
  }
}

/* Leases a capture slot to the bank if one is free.  A bank without one
   captures nothing. */
static inline void
timing_slot_acquire( fd_replay_tile_t * ctx,
                     ulong              bank_idx ) {
  FD_TEST( ctx->timing_slot_of_bank[ bank_idx ]==fd_timing_slot_pool_idx_null( ctx->timing_slot_pool ) );
  if( FD_UNLIKELY( !fd_timing_slot_pool_free( ctx->timing_slot_pool ) ) ) return;
  ulong tslot = fd_timing_slot_pool_idx_acquire( ctx->timing_slot_pool );
  fd_replay_txn_timing_slot_t * slot = fd_timing_slot_pool_ele( ctx->timing_slot_pool, tslot );
  slot->cnt        = 0UL;
  slot->task_cnt   = 0UL;
  slot->ref_cnt    = 0UL;
  slot->demote_cnt = 0UL;
  ctx->timing_slot_of_bank[ bank_idx ] = tslot;
}

static inline void
timing_record_txn( fd_replay_tile_t *          ctx,
                   ulong                       bank_idx,
                   fd_sched_txn_info_t const * txn_info ) {
  FD_TEST( txn_info->index_in_slot<ctx->max_txn_per_slot );
  ulong tslot = ctx->timing_slot_of_bank[ bank_idx ];
  if( FD_UNLIKELY( tslot==fd_timing_slot_pool_idx_null( ctx->timing_slot_pool ) ) ) return;
  fd_replay_txn_timing_slot_t * slot = fd_timing_slot_pool_ele( ctx->timing_slot_pool, tslot );
  fd_replay_txn_timing_t * t = ctx->timing_rec + tslot*ctx->max_txn_per_slot + txn_info->index_in_slot;
  t->received_ns             = txn_info->received_ns;
  t->parsed_ticks            = txn_info->tick_parsed;
  t->sigverify_disp_ticks    = txn_info->tick_sigverify_disp;
  t->sigverify_done_ticks    = txn_info->tick_sigverify_done;
  t->exec_disp_ticks         = txn_info->tick_exec_disp;
  t->exec_done_ticks         = txn_info->tick_exec_done;
  t->exec_tile_idx           = (uchar)txn_info->exec_tile_idx;
  t->sigverify_exec_tile_idx = (uchar)txn_info->sigverify_exec_tile_idx;
  slot->cnt = fd_ulong_max( slot->cnt, txn_info->index_in_slot+1UL );
}

static inline int
task_is_lthash( uchar task_type ) {
  return task_type==FD_EVENT_BLOCK_COMPLETED_EXEC_TASK_TIMING_TASK_TYPE_LTHASH_SUB ||
         task_type==FD_EVENT_BLOCK_COMPLETED_EXEC_TASK_TIMING_TASK_TYPE_LTHASH_ADD ||
         task_type==FD_EVENT_BLOCK_COMPLETED_EXEC_TASK_TIMING_TASK_TYPE_LTHASH_SPEC;
}

/* Records a task other than a transaction as it leaves for an exec
   tile, if this tile has an event link to report it on.  The task's
   account references are appended to an array of their own.  So tasks
   and references stay in the same order, and each task records how many
   it owns, which is what ties a reference to its task.  A task or a
   reference that finds its array full is dropped.  An LtHash task that
   follows a demotion of its block first drops the LtHash records made
   before the demotion.  The exec tile's note says where the record is.
   An exec tile runs one task at a time, so the note stays until the
   task's result lands. */
static void
task_timing_start( fd_replay_tile_t * ctx,
                   ulong              exec_idx,
                   ulong              bank_idx,
                   uchar              task_type,
                   ulong              item_cnt,
                   uint const *       refs,
                   ulong              ref_cnt,
                   uint               demote_cnt ) {
  if( FD_UNLIKELY( !ctx->task_rec ) ) return;
  FD_TEST( exec_idx<FD_SCHED_MAX_EXEC_TILE_CNT && ref_cnt<=FD_SCHED_LTHASH_BATCH_MAX && (!ref_cnt || refs) );
  fd_replay_task_pending_t * pending = ctx->task_pending+exec_idx;
  pending->bank_idx = ULONG_MAX;
  ulong tslot = ctx->timing_slot_of_bank[ bank_idx ];
  if( FD_UNLIKELY( tslot==fd_timing_slot_pool_idx_null( ctx->timing_slot_pool ) ) ) return;
  fd_replay_txn_timing_slot_t * slot = fd_timing_slot_pool_ele( ctx->timing_slot_pool, tslot );
  fd_replay_task_timing_t *     task = ctx->task_rec+tslot*FD_REPLAY_TASK_TIMING_MAX;

  if( task_is_lthash( task_type ) ) {
    if( FD_UNLIKELY( demote_cnt!=slot->demote_cnt ) ) {
      /* The block was demoted since its last LtHash record.  Demotion
         threw away the LtHash work those records describe, and the
         block is redoing all of it.  We drop the records, so that the
         capture never holds more than one round of LtHash work, which
         is what its bound assumes.  Every reference belongs to a
         dropped record. */
      ulong kept_cnt = 0UL;
      for( ulong i=0UL; i<slot->task_cnt; i++ ) {
        if( task_is_lthash( task[ i ].task_type ) ) continue;
        /* A record we keep may belong to a task still out on its tile.
           Update the note to point at the latest record.  A record we
           drop cannot have a corresponding note, because a block is
           demoted only with nothing in flight.  Demotion is essentially
           a quiescent state. */
        fd_replay_task_pending_t * note = ctx->task_pending+task[ i ].exec_tile_idx;
        if( FD_UNLIKELY( note->bank_idx==bank_idx && note->task_idx==i ) ) note->task_idx = kept_cnt;
        task[ kept_cnt++ ] = task[ i ];
      }
      slot->task_cnt   = kept_cnt;
      slot->ref_cnt    = 0UL;
      slot->demote_cnt = demote_cnt;
    }
  }

  if( FD_UNLIKELY( slot->task_cnt==FD_REPLAY_TASK_TIMING_MAX ) ) return;
  ref_cnt = fd_ulong_min( ref_cnt, FD_REPLAY_LTHASH_REF_MAX-slot->ref_cnt );
  pending->bank_idx = bank_idx;
  pending->task_idx = slot->task_cnt;
  task[ slot->task_cnt++ ] = (fd_replay_task_timing_t){
    .disp_ticks    = fd_tickcount(),
    .done_ticks    = LONG_MAX,
    .item_cnt      = (uchar)fd_ulong_min( item_cnt, UCHAR_MAX ),
    .task_type     = task_type,
    .exec_tile_idx = (uchar)exec_idx,
    .ref_cnt       = (uchar)ref_cnt,
  };

  fd_replay_lthash_ref_t * ref = ctx->ref_rec+tslot*FD_REPLAY_LTHASH_REF_MAX;
  for( ulong i=0UL; i<ref_cnt; i++ ) {
    int none = refs[ i ]==FD_SCHED_LTHASH_REF_NONE;
    ref[ slot->ref_cnt++ ] = (fd_replay_lthash_ref_t){
      .index_in_slot = none ? UINT_MAX  : (uint) fd_sched_lthash_ref_index_in_slot( refs[ i ] ),
      .index_in_txn  = none ? UCHAR_MAX : (uchar)fd_sched_lthash_ref_index_in_txn ( refs[ i ] ),
    };
  }
}

static inline void
task_timing_done( fd_replay_tile_t * ctx,
                  ulong              exec_idx,
                  ulong              bank_idx ) {
  if( FD_UNLIKELY( !ctx->task_rec ) ) return;
  fd_replay_task_pending_t * pending = ctx->task_pending+exec_idx;
  ulong pending_bank_idx = pending->bank_idx;
  pending->bank_idx = ULONG_MAX;
  if( FD_UNLIKELY( pending_bank_idx==ULONG_MAX ) ) return;
  FD_TEST( pending_bank_idx==bank_idx );
  ulong tslot = ctx->timing_slot_of_bank[ bank_idx ];
  if( FD_UNLIKELY( tslot==fd_timing_slot_pool_idx_null( ctx->timing_slot_pool ) ) ) return;
  /* A bank is leased a capture once, when it starts, and the bank
     outlives its tasks in flight.  So the capture here is the one the
     note points into. */
  ctx->task_rec[ tslot*FD_REPLAY_TASK_TIMING_MAX+pending->task_idx ].done_ticks = fd_tickcount();
}

static void
replay_block_start( fd_replay_tile_t * ctx,
                    ulong              bank_idx,
                    ulong              parent_bank_idx,
                    ulong              slot,
                    int                lthash_inband ) {
  long before = fd_clock_tile_now( ctx->clock );

  fd_bank_t * bank = fd_banks_bank_query( ctx->banks, bank_idx );
  FD_CHECK_CRIT( bank, "invariant violation: bank is NULL" );
  FD_CHECK_CRIT( bank->state==FD_BANK_STATE_INIT, "invariant violation: bank is not in correct state" );

  bank->preparation_begin_nanos = before;

  fd_replay_footer_end_t * end = ctx->footer_end + bank_idx;
  end->leader_credits = 0UL;
  end->finalized      = 0;

  timing_slot_acquire( ctx, bank_idx );

  fd_bank_t * parent_bank = fd_banks_bank_query( ctx->banks, parent_bank_idx );
  FD_CHECK_CRIT( parent_bank, "invariant violation: parent bank is NULL" );
  FD_CHECK_CRIT( parent_bank->state==FD_BANK_STATE_FROZEN || parent_bank->state==FD_BANK_STATE_PRUNABLE, "invariant violation: parent bank is not in correct state" );

  /* Clone the bank from the parent. */

  bank = fd_banks_clone_from_parent( ctx->banks, bank_idx );
  if( FD_UNLIKELY( !bank ) ) {
    FD_LOG_CRIT(( "invariant violation: bank is NULL for bank index %lu", bank_idx ));
  }
  fd_pubkey_t const * leader = fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, slot );
  FD_TEST( leader );
  bank->f.slot               = slot;
  bank->leader               = *leader;
  bank->txncache_fork_id     = fd_txncache_attach_child ( ctx->txncache,  parent_bank->txncache_fork_id  );
  bank->progcache_fork_id    = fd_progcache_attach_child( ctx->progcache, parent_bank->progcache_fork_id );
  bank->accdb_fork_id        = fd_accdb_attach_child    ( ctx->accdb,     parent_bank->accdb_fork_id     );
  bank->parent_accdb_fork_id = parent_bank->accdb_fork_id;

  ulong new_epoch  = fd_slot_to_epoch( &parent_bank->f.epoch_schedule, slot, NULL );
  ulong root_epoch = fd_slot_to_epoch( &parent_bank->f.epoch_schedule, ctx->published_root_slot, NULL );
  if( FD_UNLIKELY( new_epoch>root_epoch+1UL ) ) {
    FD_LOG_CRIT(( "firedancer replay does not support replaying more than one epoch ahead of the current root" ));
  }

  FD_TEST( bank->lthash_mode==FD_BANK_LTHASH_MODE_INBAND );
  if( FD_LIKELY( !lthash_inband ) ) {
    ctx->lthash_rec->cnt = 0UL;
    bank->lthash_rec     = ctx->lthash_rec;
    bank->lthash_mode    = FD_BANK_LTHASH_MODE_OOB_RECORD;
  }

  /* Update required runtime state and handle potential boundary. */

  int is_epoch_boundary = 0;
  fd_runtime_block_execute_prepare( ctx->banks, bank, ctx->accdb, ctx->runtime_stack, ctx->capture_ctx, &is_epoch_boundary );
  FD_CHECK_CRIT( !is_epoch_boundary || FD_FEATURE_ACTIVE_BANK( bank, alpenglow ), "alpenglow feature is not active" );

  if( FD_LIKELY( !lthash_inband ) ) {
    fd_sched_block_start_writes( ctx->sched, bank_idx, fd_type_pun_const( ctx->lthash_rec->keys ), ctx->lthash_rec->cnt );
    bank->lthash_rec  = NULL;
    bank->lthash_mode = FD_BANK_LTHASH_MODE_OOB_SKIP;
  }

  ulong max_tick_height;
  if( FD_UNLIKELY( FD_RUNTIME_EXECUTE_SUCCESS!=fd_runtime_compute_max_tick_height( parent_bank->f.ticks_per_slot, slot, &max_tick_height ) ) ) {
    FD_LOG_CRIT(( "couldn't compute tick height/max tick height slot %lu ticks_per_slot %lu", slot, parent_bank->f.ticks_per_slot ));
  }
  bank->f.max_tick_height = max_tick_height;
  /* in alpenglow, we expect only one tick per block.  Instead of
     adjusting max tick height, we match agave behavior by setting
     tick height to max tick height - 1. These fields must stay in
     line with agave behavior. */
  bank->f.tick_height = bank->f.max_tick_height - 1UL;
  fd_sched_set_poh_params( ctx->sched, bank->idx, bank->f.tick_height, bank->f.max_tick_height, &parent_bank->f.poh );
  fd_sched_set_flh_active( ctx->sched, bank->idx, FD_FEATURE_ACTIVE_BANK( bank, alpenglow_fast_leader_handover ) );

  FD_LOG_DEBUG(( "replay_block_start: bank_idx=%lu slot=%lu parent_bank_idx=%lu", bank_idx, slot, parent_bank_idx ));
}

static void
cost_tracker_snap( fd_bank_t * bank, fd_replay_slot_completed_t * slot_info ) {
  if( FD_LIKELY( bank->cost_tracker_fork_id!=USHORT_MAX ) ) {
    fd_cost_tracker_t const * cost_tracker = fd_cost_tracker_store_pin( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id );
    if( FD_UNLIKELY( cost_tracker->block_cost_limit==0UL ) ) {
      memset( &slot_info->cost_tracker, -1 /* ULONG_MAX */, sizeof(slot_info->cost_tracker) );
    } else {
      slot_info->cost_tracker.block_cost                   = cost_tracker->block_cost;
      slot_info->cost_tracker.allocated_accounts_data_size = cost_tracker->allocated_accounts_data_size;
      slot_info->cost_tracker.block_cost_limit             = cost_tracker->block_cost_limit;
      slot_info->cost_tracker.account_cost_limit           = cost_tracker->account_cost_limit;
    }
    fd_cost_tracker_store_unpin( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id );
  } else {
    memset( &slot_info->cost_tracker, -1 /* ULONG_MAX */, sizeof(slot_info->cost_tracker) );
  }
  slot_info->cost_tracker.pool_idx = fd_ulong_if( bank->cost_tracker_fork_id==USHORT_MAX, ULONG_MAX, bank->cost_tracker_fork_id );
}

static int
sched_dead_reason_to_event( int sched_reason ) {
  switch( sched_reason ) {
    case FD_SCHED_DEAD_REASON_UNPARSEABLE_CONTENT:         return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_UNPARSEABLE_CONTENT;
    case FD_SCHED_DEAD_REASON_SHORT_BLOCK:                 return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_SHORT_BLOCK;
    case FD_SCHED_DEAD_REASON_TOO_MANY_TXNS:               return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_TOO_MANY_TXNS;
    case FD_SCHED_DEAD_REASON_TOO_MANY_MICROBLOCKS:        return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_TOO_MANY_MICROBLOCKS;
    case FD_SCHED_DEAD_REASON_DUPLICATE_ACCOUNT:           return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_DUPLICATE_ACCOUNT;
    case FD_SCHED_DEAD_REASON_TRAILING_ENTRY:              return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_TRAILING_ENTRY;
    case FD_SCHED_DEAD_REASON_TOO_MANY_TICKS:              return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_TOO_MANY_TICKS;
    case FD_SCHED_DEAD_REASON_TOO_FEW_TICKS:               return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_TOO_FEW_TICKS;
    case FD_SCHED_DEAD_REASON_TICK_HASH_MISMATCH:          return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_TICK_HASH_MISMATCH;
    case FD_SCHED_DEAD_REASON_ENTRY_HASH_MISMATCH:         return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_ENTRY_HASH_MISMATCH;
    case FD_SCHED_DEAD_REASON_ENTRY_HASH_MISMATCH_INGEST:  return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_ENTRY_HASH_MISMATCH_INGEST;
    case FD_SCHED_DEAD_REASON_DEAD_ANCESTOR:               return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_PARENT_DEAD;
    case FD_SCHED_DEAD_REASON_BAD_BLOCK_MARKER:            return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_BAD_BLOCK_MARKER;
    case FD_SCHED_DEAD_REASON_ALPENGLOW_HASH_CNT:          return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_ALPENGLOW_HASH_CNT;
    case FD_SCHED_DEAD_REASON_MISSING_PARENT_MARKER:       return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_MISSING_PARENT_MARKER;
    case FD_SCHED_DEAD_REASON_MULTIPLE_BLOCK_HEADERS:      return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_MULTIPLE_BLOCK_HEADERS;
    case FD_SCHED_DEAD_REASON_GENESIS_CERT_OUT_OF_ORDER:   return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_GENESIS_CERT_OUT_OF_ORDER;
    case FD_SCHED_DEAD_REASON_MULTIPLE_BLOCK_FOOTERS:      return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_MULTIPLE_BLOCK_FOOTERS;
    case FD_SCHED_DEAD_REASON_ENTRY_AFTER_BLOCK_FOOTER:    return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_ENTRY_AFTER_BLOCK_FOOTER;
    case FD_SCHED_DEAD_REASON_INVALID_ALPENTICK_POSITION:  return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_INVALID_ALPENTICK_POSITION;
    case FD_SCHED_DEAD_REASON_MISSING_BLOCK_FOOTER:        return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_MISSING_BLOCK_FOOTER;
    case FD_SCHED_DEAD_REASON_SPURIOUS_UPDATE_PARENT:      return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_SPURIOUS_UPDATE_PARENT;
    case FD_SCHED_DEAD_REASON_TOO_MANY_WRITABLE_ACCOUNTS:  return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_TOO_MANY_WRITABLE_ACCOUNTS;
    case FD_SCHED_DEAD_REASON_MULTIPLE_UPDATE_PARENTS:     return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_MULTIPLE_UPDATE_PARENTS;
    case FD_SCHED_DEAD_REASON_UPDATE_PARENT_MISMATCH:      return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_UPDATE_PARENT_MISMATCH;
    default: FD_LOG_CRIT(( "unmapped scheduler dead reason %d", sched_reason ));
  }
}

static int
sched_block_dead_reason_to_event( fd_replay_tile_t * ctx, ulong bank_idx ) {
  if( FD_UNLIKELY( fd_sched_block_is_discarded( ctx->sched, bank_idx ) ) ) return FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_NOT_DEAD;
  return sched_dead_reason_to_event( fd_sched_get_dead_reason( ctx->sched, bank_idx ) );
}

/* The stats array is keyed by bank idx. */

static void
block_completed_event_fill_reception( fd_replay_tile_t *           ctx,
                                      fd_event_block_completed_t * ev,
                                      ulong                        bank_idx ) {
  ev->lowest_verified_fec_index    = 0U;
  ev->last_completed_fec_set_index = UINT_MAX;

    fd_bank_t const * bank = bank_idx==ULONG_MAX ? NULL : fd_banks_bank_query( ctx->banks, bank_idx );
    if( FD_UNLIKELY( !bank ) ) return;

    fd_block_id_ele_t const * ele = &ctx->block_id_arr[ bank_idx ];
    ev->fec_set_count = ele->fec_cnt;

    if( FD_LIKELY( bank->parent_idx!=ULONG_MAX ) ) {
      fd_block_id_ele_t const * parent = &ctx->block_id_arr[ bank->parent_idx ];
      fd_memcpy( ev->parent_block_id, parent->dmr.uc, sizeof(ev->parent_block_id) );
      if( !ev->parent_slot ) ev->parent_slot = parent->slot;
    }

    /* A mismatched bank_seq means the entry belongs to a previous
       occupant of this bank idx, i.e. we have no stats for this block. */
    fd_reception_stats_t const * s = &ctx->reception_stats[ bank_idx ];
    if( FD_UNLIKELY( s->bank_seq!=bank->bank_seq ) ) return;
    ev->votor_repaired = !!s->votor_repaired;
}

static void
block_completed_event_fill_bank( fd_replay_tile_t *           ctx,
                                 fd_event_block_completed_t * ev,
                                 fd_bank_t *                  bank ) {
  fd_bank_t * parent_bank = fd_banks_get_parent( ctx->banks, bank );

  int   prepared = bank->preparation_begin_nanos!=0L;
  ulong slot     = prepared ? bank->f.slot : ctx->block_id_arr[ bank->idx ].slot;

  ev->bank_seq    = bank->bank_seq;
  ev->slot        = slot;
  ev->parent_slot = prepared                    ? bank->f.parent_slot
                  : bank->parent_idx!=ULONG_MAX ? ctx->block_id_arr[ bank->parent_idx ].slot
                  :                               0UL;
  if(      FD_LIKELY( prepared )                ) ev->epoch = bank->f.epoch;
  else if( FD_LIKELY( ctx->notified_root_bank ) ) ev->epoch = fd_slot_to_epoch( &ctx->notified_root_bank->f.epoch_schedule, slot, NULL );
  fd_block_id_ele_t const * ele = &ctx->block_id_arr[ bank->idx ];
  fd_memcpy( ev->block_id, ele->block_id_seen ? ele->dmr.uc : ele->latest_mr.uc, sizeof(ev->block_id) );
  if( FD_LIKELY( bank->block_completed_nanos ) ) fd_memcpy( ev->bank_hash, bank->f.bank_hash.uc, sizeof(ev->bank_hash) );

  ev->first_fec_set_received_time      = bank->is_leader ? 0UL : (ulong)bank->first_fec_set_received_nanos;
  ev->preparation_begin_time           = (ulong)bank->preparation_begin_nanos;
  ev->first_transaction_scheduled_time = (ulong)bank->first_transaction_scheduled_nanos;
  ev->last_transaction_finished_time   = (ulong)bank->last_transaction_finished_nanos;
  ev->block_completed_time             = (ulong)bank->block_completed_nanos;
  ev->parent_block_completed_time      = parent_bank ? (ulong)parent_bank->block_completed_nanos : 0UL;

  if( FD_UNLIKELY( bank->cost_tracker_fork_id!=USHORT_MAX ) ) {
    fd_cost_tracker_t const * ct = fd_cost_tracker_store_pin( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id );
    ev->cost_tracker_block_cost                   = ct->block_cost;
    ev->cost_tracker_allocated_accounts_data_size = ct->allocated_accounts_data_size;
    ev->cost_tracker_block_cost_limit             = ct->block_cost_limit;
    ev->cost_tracker_account_cost_limit           = ct->account_cost_limit;
    fd_cost_tracker_store_unpin( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id );
  }

  ev->bank_idx = bank->idx;
  if( FD_LIKELY( prepared ) ) {
    ev->txncache_fork_id            = bank->txncache_fork_id.val;
    ev->progcache_fork_id           = bank->progcache_fork_id;
    ev->accdb_fork_id               = bank->accdb_fork_id.val;
    ev->vote_stakes_fork_id         = bank->vote_stakes_fork_id;
    ev->stake_rewards_fork_id       = bank->stake_rewards_fork_id;
    ev->epoch_credits_fork_id       = bank->epoch_credits_fork_id;
    ev->stake_delegations_fork_id   = bank->stake_delegations_fork_id;
    ev->cost_tracker_pool_idx       = fd_ulong_if( bank->cost_tracker_fork_id==USHORT_MAX, ULONG_MAX, bank->cost_tracker_fork_id );
  }

  block_completed_event_fill_reception( ctx, ev, bank->idx );
}

static int
pack_end_reason_to_event( int reason ) {
  switch( reason ) {
    case FD_PACK_END_SLOT_REASON_TIME:       return FD_EVENT_BLOCK_COMPLETED_PACK_END_REASON_TIME;
    case FD_PACK_END_SLOT_REASON_MICROBLOCK: return FD_EVENT_BLOCK_COMPLETED_PACK_END_REASON_MICROBLOCK_LIMIT;
    case FD_PACK_END_SLOT_REASON_ABANDONED:  return FD_EVENT_BLOCK_COMPLETED_PACK_END_REASON_ABANDONED;
    case FD_PACK_END_SLOT_REASON_REPARENTED: return FD_EVENT_BLOCK_COMPLETED_PACK_END_REASON_REPARENTED;
    default:                                 FD_LOG_CRIT(( "unmapped pack end reason %d", reason ));
  }
}

static void
block_completed_event_fill_leader( fd_replay_tile_t *           ctx,
                                   fd_event_block_completed_t * ev,
                                   fd_bank_t *                  bank ) {
  FD_TEST( ctx->leader_stats.slot==bank->f.slot );

  ev->became_leader_time     = (ulong)ctx->leader_stats.became_leader_nanos;
  ev->leader_slot_start_time = (ulong)ctx->leader_stats.leader_slot_start_nanos;

  ev->first_fec_set_received_time = (ulong)ctx->leader_stats.first_fec_returned_nanos;
  ev->recovered_shred_count = 0UL;

  ev->microblock_count = ctx->leader_stats.microblock_count;
  ev->pack_block_cost  = ctx->leader_stats.pack_block_cost;
  ev->pack_vote_cost   = 0UL;
  ev->pack_data_bytes  = ctx->leader_stats.pack_data_bytes;
  ev->bundle_txn_count = ctx->leader_stats.bundle_txn_count;
  ev->pack_start_time  = (ulong)ctx->leader_stats.pack_start_nanos;
  ev->pack_end_time    = (ulong)ctx->leader_stats.pack_end_nanos;
  ev->pack_end_reason  = pack_end_reason_to_event( ctx->leader_stats.pack_end_reason );
}

static void
block_completed_event_fill_leader_txn_timing( fd_replay_tile_t *           ctx,
                                              fd_event_block_completed_t * ev,
                                              fd_bank_t *                  bank ) {
  ulong tidx = ctx->leader_stats.timing_table_idx;
  if( FD_UNLIKELY( !ctx->leader_txn_timing || tidx>=FD_LEADER_TXN_TIMING_TABLE_CNT ) ) return;
  fd_leader_txn_timing_table_t const * table = fd_leader_txn_timing_table_const( ctx->leader_txn_timing, tidx, ctx->max_txn_per_slot );
  if( FD_UNLIKELY( table->slot!=bank->f.slot ) ) return;

  ulong cnt = fd_ulong_min( table->cnt, FD_EVENT_BLOCK_COMPLETED_TXN_TIMING_MAX );
  long  first_dispatch = LONG_MAX;
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_leader_txn_timing_rec_t const * rec = &table->rec[ i ];
    first_dispatch = fd_long_min( first_dispatch, rec->dispatched_ticks );
    ev->txn_timing[ i ] = (fd_event_block_completed_txn_timing_t){
      .received_time   = (ulong)rec->received_ns,
      .dispatched_time = rec->dispatched_ticks==LONG_MAX ? 0UL : (ulong)fd_clock_epoch_y( ctx->clock->epoch, rec->dispatched_ticks ),
      .replayed_time   = rec->replayed_ticks  ==LONG_MAX ? 0UL : (ulong)fd_clock_epoch_y( ctx->clock->epoch, rec->replayed_ticks   ),
      .poh_mixed_time  = rec->poh_mixed_ticks ==LONG_MAX ? 0UL : (ulong)fd_clock_epoch_y( ctx->clock->epoch, rec->poh_mixed_ticks  ),
      .exec_tile_idx   = rec->exec_tile_idx,
    };
  }
  ev->txn_timing_cnt = cnt;

  ev->first_transaction_scheduled_time = first_dispatch==LONG_MAX ? 0UL : (ulong)fd_clock_epoch_y( ctx->clock->epoch, first_dispatch );
}

static void
block_completed_event_fill_timing( fd_replay_tile_t *           ctx,
                                   fd_event_block_completed_t * ev,
                                   fd_bank_t *                  bank ) {
  ulong tslot = ctx->timing_slot_of_bank[ bank->idx ];
  if( FD_UNLIKELY( tslot==fd_timing_slot_pool_idx_null( ctx->timing_slot_pool ) ) ) return;
  fd_replay_txn_timing_slot_t const * slot = fd_timing_slot_pool_ele( ctx->timing_slot_pool, tslot );

  fd_replay_txn_timing_t const * rec = ctx->timing_rec + tslot*ctx->max_txn_per_slot;
  ulong cnt = fd_ulong_min( slot->cnt, FD_EVENT_BLOCK_COMPLETED_TXN_TIMING_MAX );
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_replay_txn_timing_t const * t = &rec[ i ];
    ev->txn_timing[ i ] = (fd_event_block_completed_txn_timing_t){
      .received_time             = (ulong)t->received_ns, /* already wallclock */
      .parsed_time               = t->parsed_ticks        ==LONG_MAX ? 0UL : (ulong)fd_clock_epoch_y( ctx->clock->epoch, t->parsed_ticks         ),
      .sigverify_dispatched_time = t->sigverify_disp_ticks==LONG_MAX ? 0UL : (ulong)fd_clock_epoch_y( ctx->clock->epoch, t->sigverify_disp_ticks ),
      .sigverify_done_time       = t->sigverify_done_ticks==LONG_MAX ? 0UL : (ulong)fd_clock_epoch_y( ctx->clock->epoch, t->sigverify_done_ticks ),
      .dispatched_time           = t->exec_disp_ticks     ==LONG_MAX ? 0UL : (ulong)fd_clock_epoch_y( ctx->clock->epoch, t->exec_disp_ticks      ),
      .replayed_time             = t->exec_done_ticks     ==LONG_MAX ? 0UL : (ulong)fd_clock_epoch_y( ctx->clock->epoch, t->exec_done_ticks      ),
      .exec_tile_idx             = t->exec_tile_idx,
      .sigverify_exec_tile_idx   = t->sigverify_exec_tile_idx,
    };
  }
  ev->txn_timing_cnt = cnt;

  fd_replay_task_timing_t const * task = ctx->task_rec + tslot*FD_REPLAY_TASK_TIMING_MAX;
  for( ulong i=0UL; i<slot->task_cnt; i++ ) {
    /* A block completes only once every task's result is back. */
    FD_TEST( task[ i ].done_ticks!=LONG_MAX );
    ev->exec_task_timing[ i ] = (fd_event_block_completed_exec_task_timing_t){
      .task_type       = task[ i ].task_type,
      .exec_tile_idx   = task[ i ].exec_tile_idx,
      .dispatched_time = (ulong)fd_clock_epoch_y( ctx->clock->epoch, task[ i ].disp_ticks ),
      .done_time       = (ulong)fd_clock_epoch_y( ctx->clock->epoch, task[ i ].done_ticks ),
      .item_count      = task[ i ].item_cnt,
      .nested_cnt      = task[ i ].ref_cnt,
    };
  }
  ev->exec_task_timing_cnt = slot->task_cnt;

  /* The references of all the tasks follow in task order.  Each task
     owns as many as its nested_cnt says. */
  fd_replay_lthash_ref_t const * ref = ctx->ref_rec + tslot*FD_REPLAY_LTHASH_REF_MAX;
  for( ulong i=0UL; i<slot->ref_cnt; i++ ) {
    ev->exec_task_timing_nested[ i ] = (fd_event_block_completed_exec_task_timing_nested_t){
      .accounts_index_in_slot = ref[ i ].index_in_slot,
      .accounts_index_in_txn  = ref[ i ].index_in_txn,
    };
  }
  ev->exec_task_timing_nested_cnt = slot->ref_cnt;
}

static void
report_block_completed( fd_replay_tile_t *                 ctx,
                        fd_bank_t *                        bank,
                        int                                is_leader,
                        fd_replay_slot_completed_t const * slot_info ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;

  fd_event_block_completed_t * ev = ctx->block_completed_event;
  memset( ev, 0, FD_EVENT_BLOCK_COMPLETED_PREFIX_SZ );

  block_completed_event_fill_bank( ctx, ev, bank );

  if( FD_LIKELY( slot_info->cost_tracker.block_cost_limit!=ULONG_MAX ) ) {
    ev->cost_tracker_block_cost                   = slot_info->cost_tracker.block_cost;
    ev->cost_tracker_allocated_accounts_data_size = slot_info->cost_tracker.allocated_accounts_data_size;
    ev->cost_tracker_block_cost_limit             = slot_info->cost_tracker.block_cost_limit;
    ev->cost_tracker_account_cost_limit           = slot_info->cost_tracker.account_cost_limit;
  }
  ev->cost_tracker_pool_idx = slot_info->cost_tracker.pool_idx;

  ev->root_slot    = ctx->consensus_root_slot;
  ev->storage_slot = ctx->published_root_slot;
  ev->caught_up            = !!ctx->caught_up;
  ev->turbine_slot         = ctx->catch_up_max_fec_slot==ULONG_MAX ? 0UL : ctx->catch_up_max_fec_slot;
  ev->fork_width           = ctx->banks->curr_fork_width;
  ev->snapshot_in_progress = !!ctx->snapmk.active;
  ev->live_bank_count      = fd_banks_pool_used_cnt( ctx->banks );
  ev->is_leader    = is_leader;

  ev->pack_end_reason = FD_EVENT_BLOCK_COMPLETED_PACK_END_REASON_NOT_LEADER;
  if( FD_UNLIKELY( is_leader ) ) block_completed_event_fill_leader( ctx, ev, bank );

  ev->dead             = 0;
  ev->dead_reason      = FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_NOT_DEAD;
  ev->dead_time        = 0UL;
  ev->abandoned        = 0;
  ev->abandoned_reason = FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_NOT_ABANDONED;
  ev->abandoned_time   = 0UL;

  if( FD_UNLIKELY( is_leader ) ) block_completed_event_fill_leader_txn_timing( ctx, ev, bank );
  else                           block_completed_event_fill_timing( ctx, ev, bank );

  if( FD_UNLIKELY( !ev->first_transaction_scheduled_time ) ) ev->first_transaction_scheduled_time = ev->last_transaction_finished_time;

  fd_event_report_block_completed( ev );
}

static void
update_metric_identity_balance( fd_replay_tile_t *  ctx,
                                fd_accdb_fork_id_t  fork_id,
                                fd_pubkey_t const * identity ) {
  ulong identity_balance = fd_accdb_lamports( ctx->accdb, fork_id, identity->uc );
  FD_MGAUGE_SET( REPLAY, IDENTITY_BALANCE_LAMPORTS, identity_balance );
}

static void
update_metric_vote_account( fd_replay_tile_t *  ctx,
                            fd_bank_t const *   bank,
                            fd_accdb_fork_id_t  fork_id,
                            fd_pubkey_t const * vote_key ) {
  ulong epoch_credits = 0UL;
  fd_acc_t ro = fd_accdb_read_one( ctx->accdb, fork_id, vote_key->uc );
  /* Unstaked voters are never admitted; don't flag them.  Once set,
     sticky until an epoch boundary actually admits the account. */
  int admitted = fd_vote_stakes_query_t_1( fd_bank_vote_stakes( bank ), bank->vote_stakes_fork_id, vote_key, NULL );
  /* SIMD-0123: delegator rewards do not count towards the balance
     https://github.com/anza-xyz/agave/blob/v4.4/vote/src/vote_account.rs#L225-L234 */
  ulong available_balance = ro.lamports;
  if( FD_FEATURE_ACTIVE_BANK( bank, block_revenue_sharing ) ) {
    ulong pending_delegator_rewards = 0UL;
    if( FD_LIKELY( !fd_vote_account_pending_delegator_rewards( ro.data, ro.data_len, &pending_delegator_rewards ) ) ) {
      available_balance = fd_ulong_sat_sub( ro.lamports, pending_delegator_rewards );
    }
  }
  if( FD_UNLIKELY( !fd_stakes_vote_account_is_admissible( bank, available_balance, ro.owner, ro.data, ro.data_len ) ) ) {
    ctx->vote_account_inadmissible = ctx->vote_account_staked || admitted;
  } else if( FD_UNLIKELY( ctx->vote_account_inadmissible ) ) {
    ctx->vote_account_inadmissible = ctx->vote_account_staked && !admitted;
  }

  if( FD_LIKELY( ro.lamports ) ) {
    fd_vote_state_versioned_t vsv[1];
    if( FD_LIKELY( fd_vote_state_versioned_deserialize( vsv, ro.data, ro.data_len ) ) ) {
      fd_vote_epoch_credits_t const * last_ec = fd_vsv_get_last_epoch_credits( vsv );
      if( last_ec && last_ec->epoch==bank->f.epoch ) {
        epoch_credits = fd_ulong_sat_sub( last_ec->credits, last_ec->prev_credits ); /* credits is the lifetime total */
      }
    }
  }
  fd_accdb_unread_one( ctx->accdb, &ro );

  FD_MGAUGE_SET( REPLAY, EPOCH_CREDITS,                epoch_credits                         );
  FD_MGAUGE_SET( REPLAY, IS_VOTE_ACCOUNT_INADMISSIBLE, (ulong)ctx->vote_account_inadmissible );
}

static void
update_metric_active_stake( fd_bank_t const *   bank,
                            fd_pubkey_t const * vote_key ) {
  ulong my_active_stake = 0UL;

  fd_vote_stakes_ele_t ele[1];
  if( fd_vote_stakes_query_t_1( fd_bank_vote_stakes( bank ), bank->vote_stakes_fork_id, vote_key, ele ) ) my_active_stake = ele->stake;

  FD_MGAUGE_SET( REPLAY, ACTIVE_STAKE_LAMPORTS, my_active_stake );
}

static void
update_metric_balances( fd_replay_tile_t * ctx,
                        fd_bank_t *        bank ) {
  fd_accdb_fork_id_t fork_id = bank->accdb_fork_id;
  fd_node_info_t node_info[1]; fd_node_info_read( node_info, ctx->node_info );
  if( !fd_pubkey_check_zero( &node_info->identity ) ) {
    update_metric_identity_balance( ctx, fork_id, &node_info->identity );
  }

  if( !fd_pubkey_check_zero( &node_info->vote_account ) ) {
    update_metric_vote_account( ctx, bank, fork_id, &node_info->vote_account );
    update_metric_active_stake(      bank,          &node_info->vote_account );
  }
  FD_MGAUGE_SET( REPLAY, CLUSTER_ACTIVE_STAKE_LAMPORTS, bank->f.total_epoch_stake );
}

/* try_advance_root attempts to advance root to finalized_block_id.  For
   something to be rooted, it must be BOTH finalized AND replayed.  This
   walks up the bank lineage in the block id map to find and set root.

   ON FINALIZED

   If finalized is ahead of replayed => root does not advance
   If replayed is ahead of finalized => root advances

   ON REPLAYED

   If finalized is ahead of replayed => root advances
   If replayed is ahead of finalized => root does not advance

   consensus_root moves straight to the finalized block, and
   try_notify_consensus_root hands it off as REPLAY_SIG_ROOT_ADVANCED. */

static void
try_advance_root( fd_replay_tile_t * ctx,
                  fd_block_id_t      finalized_block_id ) {

  if( FD_UNLIKELY( finalized_block_id.slot<=ctx->consensus_root_slot ) ) return;

  if( FD_UNLIKELY( fd_bhm_map_ele_query( ctx->bhm_map, &finalized_block_id, NULL, ctx->bhm_pool ) ) ) {
    FD_BASE58_ENCODE_32_BYTES( finalized_block_id.hash.uc, block_id_b58 );
    FD_LOG_ERR(( "HARD FORK DETECTED for slot %lu block ID `%s`", finalized_block_id.slot, block_id_b58 ));
  }

  fd_block_id_t ancestor_block_id = finalized_block_id;
  fd_bank_t *   finalized_bank    = NULL;

  while( FD_LIKELY( ancestor_block_id.slot>ctx->consensus_root_slot ) ) {
    fd_block_id_ele_t * ele  = fd_block_id_map_ele_query( ctx->block_id_map, &ancestor_block_id, NULL, ctx->block_id_arr );
    fd_bank_t *         bank = ele ? fd_banks_bank_query( ctx->banks, fd_block_id_ele_get_idx( ctx->block_id_arr, ele ) ) : NULL;
    if( FD_UNLIKELY( !bank || bank->bank_seq!=ele->bank_seq || bank->state!=FD_BANK_STATE_FROZEN || bank->parent_idx==ULONG_MAX ) ) break; /* not replayed */
    if( !finalized_bank ) finalized_bank = bank;
    ancestor_block_id = ctx->block_id_arr[ bank->parent_idx ].block_info;
  }

  if( FD_LIKELY( ancestor_block_id.slot==ctx->consensus_root_slot && !memcmp( &ancestor_block_id.hash, ctx->consensus_root.uc, sizeof(fd_hash_t) ) ) ) {
    ctx->consensus_root_slot = finalized_block_id.slot;
    memcpy( ctx->consensus_root.uc, &finalized_block_id.hash, sizeof(fd_hash_t) );
    if( FD_UNLIKELY( ctx->next_leader_slot!=ULONG_MAX && finalized_block_id.slot>ctx->votor_leader->parent_slot ) ) ctx->next_leader_slot = ULONG_MAX;
    update_metric_balances( ctx, finalized_bank ); /* Alpenglow has no optimistic confirmation */
    return;
  }

    /* When a block id is finalized ahead of replay, we need to cache it
       and process it when replay catches up.  Certificates can arrive
       out of order, so lo keeps the oldest and hi the newest. */

  if( FD_UNLIKELY( finalized_block_id.slot<ctx->finalized_block_id_lo.slot || ctx->finalized_block_id_lo.slot<=ctx->consensus_root_slot ) ) {
    if( FD_UNLIKELY( ctx->finalized_block_id_lo.slot>ctx->finalized_block_id_hi.slot ) ) fd_swap( ctx->finalized_block_id_lo, ctx->finalized_block_id_hi );
    ctx->finalized_block_id_lo = finalized_block_id;
  } else if( FD_LIKELY( finalized_block_id.slot>ctx->finalized_block_id_hi.slot ) ) {
    ctx->finalized_block_id_hi = finalized_block_id;
  }
}

/* dragon_grant_seq is the sequence number the frag about to carry a
   grant gets on the link the dragon tile reads, replay_slot; a
   topology without that link leaves the tile on replay_out. */

static inline ulong
dragon_grant_seq( fd_replay_tile_t const * ctx,
                  fd_stem_context_t const * stem ) {
  ulong idx = ctx->slot_out->idx!=ULONG_MAX ? ctx->slot_out->idx : ctx->replay_out->idx;
  return stem->seqs[ idx ];
}

/* dragon_grant_add records that the reference just granted to the
   dragon tile for bank_idx was published with sequence number seq.
   Grants arrive in sequence order; when the table is full the two
   oldest fold into the newer one's sequence number, which delays
   their release rather than allowing an early one. */

static void
dragon_grant_add( fd_replay_tile_t * ctx,
                  ulong              tile_idx,
                  ulong              bank_idx,
                  ulong              seq ) {
  fd_replay_dragon_grant_t * g = &ctx->dragon_grant[ tile_idx*ctx->max_live_slots + bank_idx ];

  if( FD_LIKELY( g->entry_cnt && g->seq[ g->entry_cnt-1UL ]==seq ) ) {
    g->cnt[ g->entry_cnt-1UL ]++;
    return;
  }

  if( FD_UNLIKELY( g->entry_cnt>=FD_REPLAY_DRAGON_GRANT_MAX ) ) {
    g->cnt[ 0 ] += g->cnt[ 1 ];
    g->seq[ 0 ]  = g->seq[ 1 ];
    for( ulong i=1UL; i<FD_REPLAY_DRAGON_GRANT_MAX-1UL; i++ ) {
      g->seq[ i ] = g->seq[ i+1UL ];
      g->cnt[ i ] = g->cnt[ i+1UL ];
    }
    g->entry_cnt--;
  }

  g->seq[ g->entry_cnt ] = seq;
  g->cnt[ g->entry_cnt ] = 1UL;
  g->entry_cnt++;
}

/* dragon_grant_release gives back the grants for bank_idx that were
   published below seq_bound, and returns how many there were. */

static ulong
dragon_grant_release( fd_replay_tile_t * ctx,
                      ulong              tile_idx,
                      ulong              bank_idx,
                      ulong              seq_bound ) {
  fd_replay_dragon_grant_t * g = &ctx->dragon_grant[ tile_idx*ctx->max_live_slots + bank_idx ];

  ulong released = 0UL;
  ulong keep     = 0UL;
  for( ulong i=0UL; i<g->entry_cnt; i++ ) {
    if( g->seq[ i ]<seq_bound ) {
      released += g->cnt[ i ];
      continue;
    }
    g->seq[ keep ] = g->seq[ i ];
    g->cnt[ keep ] = g->cnt[ i ];
    keep++;
  }
  g->entry_cnt = keep;
  return released;
}

/* dragon_grant_all grants every attached dragon tile a reference to
   the bank just published. */

static void
dragon_grant_all( fd_replay_tile_t *  ctx,
                  fd_bank_t *         bank,
                  fd_stem_context_t * stem ) {
  ulong seq = dragon_grant_seq( ctx, stem );
  for( ulong t=0UL; t<ctx->dragon_tile_cnt; t++ ) {
    if( !( ctx->dragon_attached & ( 1UL<<t ) ) ) continue;
    bank->refcnt++;
    dragon_grant_add( ctx, t, bank->idx, seq );
  }
}

/* dragon_detach handles a dragon tile's last message.  Nothing
   releases a reference once the tile is gone, and a bank that keeps
   one is a bank that can never be pruned: the storage root stops
   advancing, and when the pool fills the prunable bank never drains
   and FEC processing stops with it.  So every grant to that tile goes
   back, and none is made to it for the rest of the run.

   Once the last tile is gone, clearing the banks-wide flag stops the
   executors producing records nobody reads.  They load it once per
   commit (fd_bank_dragon_enabled) and it is an aligned int, so a
   block whose records stop partway is the worst this can do, and the
   only readers of those records have left. */

static void
dragon_detach( fd_replay_tile_t * ctx,
               ulong              tile_idx ) {
  ulong released = 0UL;
  for( ulong bank_idx=0UL; bank_idx<ctx->max_live_slots; bank_idx++ ) {
    ulong cnt = dragon_grant_release( ctx, tile_idx, bank_idx, ULONG_MAX );
    if( FD_LIKELY( !cnt ) ) continue;
    released += cnt;
    fd_bank_t * bank = fd_banks_bank_query( ctx->banks, bank_idx );
    if( FD_UNLIKELY( !bank ) ) continue;
    bank->refcnt -= cnt;
  }

  ctx->dragon_attached &= ~( 1UL<<tile_idx );
  if( !ctx->dragon_attached ) {
    ctx->dragon_enabled        = 0;
    ctx->banks->dragon_enabled = 0;
  }

  FD_LOG_WARNING(( "dragon tile %lu detached: %lu bank references given back, no more are granted to it (%lu tiles remain)",
                   tile_idx, released, (ulong)fd_ulong_popcnt( ctx->dragon_attached ) ));
}

static void
publish_slot_completed( fd_replay_tile_t *        ctx,
                        fd_stem_context_t *       stem,
                        fd_bank_t *               bank,
                        int                       is_initial,
                        int                       is_leader,
                        ulong                     execution_fees_pre_settle,
                        ulong                     priority_fees_pre_settle,
                        fd_block_footer_t const * footer ) {

  ulong slot = bank->f.slot;

  if( FD_UNLIKELY( slot>=ctx->reset_slot ) ) {
    ctx->reset_slot = slot;
    /* Do not touch next_leader_slot: try_fini_leader uses ULONG_MAX
       to continue the leader window. */
    refresh_epoch_info( ctx, bank, slot );
  }

  if( FD_UNLIKELY( is_initial ) ) bank->block_completed_nanos = fd_clock_tile_now( ctx->clock );

  fd_block_id_ele_t * block_id_ele = &ctx->block_id_arr[ bank->idx ];

  /* HACKY: hacky way of checking if we should send a null parent block
     id */
  fd_hash_t block_id        = block_id_ele->dmr;
  fd_hash_t parent_block_id = {0};
  if( FD_LIKELY( !is_initial ) ) {
    fd_block_id_ele_t const * parent_ele = &ctx->block_id_arr[ bank->parent_idx ];
    parent_block_id = parent_ele->dmr;
  }

  fd_hash_t const * bank_hash  = &bank->f.bank_hash;
  fd_hash_t const * block_hash = fd_blockhashes_peek_last_hash( &bank->f.block_hash_queue );
  FD_TEST( block_hash );

  if( FD_LIKELY( !is_initial ) ) fd_txncache_finalize_fork( ctx->txncache, bank->txncache_fork_id, 0UL, block_hash->uc );

  fd_epoch_schedule_t const * epoch_schedule = &bank->f.epoch_schedule;
  ulong slot_idx;
  ulong epoch = fd_slot_to_epoch( epoch_schedule, slot, &slot_idx );

  ctx->metrics.slots_total++;
  ctx->metrics.transactions_total = bank->f.parent_txn_count + bank->f.txn_count;

  /* Caught up once replay completes a slot within a few slots of the
     cluster tip.  Require the tip to have advanced a few times first so
     a brief view of the tip right after boot does not count. */
  if( FD_UNLIKELY( !ctx->caught_up && !is_initial &&
                   ctx->catch_up_tip_advance_cnt>=12UL &&
                   ctx->catch_up_max_fec_slot<slot+3UL ) ) {
    ctx->caught_up = 1;
    FD_MGAUGE_SET( REPLAY, IS_CAUGHT_UP, 1UL );
    metrics_trigger( ctx, FD_METRICS_SAMPLE_REASON_CAUGHT_UP, slot );
    double boot_secs = (double)(fd_log_wallclock()-ctx->boot_timestamp_nanos)/1e9;
    FD_LOG_NOTICE(( "caught up to cluster at slot %s%lu%s %s(%.1f seconds since boot)%s",
                    fd_log_style_bold(), slot, fd_log_style_normal(),
                    fd_log_style_dim(), boot_secs, fd_log_style_normal() ));
  }

  fd_replay_slot_completed_t * slot_info = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
  slot_info->slot                  = slot;
  slot_info->root_slot             = ctx->consensus_root_slot;
  slot_info->storage_slot          = ctx->published_root_slot;
  slot_info->epoch                 = epoch;
  slot_info->slot_in_epoch         = slot_idx;
  slot_info->slots_per_epoch       = fd_epoch_slot_cnt( epoch_schedule, epoch );
  slot_info->block_height          = bank->f.block_height;
  slot_info->parent_slot           = bank->f.parent_slot;
  slot_info->block_id              = block_id;
  slot_info->parent_block_id       = parent_block_id;
  slot_info->bank_hash             = *bank_hash;
  slot_info->block_hash            = *block_hash;
  slot_info->transaction_count     = bank->f.parent_txn_count + bank->f.txn_count;

  fd_inflation_t inflation = bank->f.inflation;
  slot_info->inflation.foundation      = inflation.foundation;
  slot_info->inflation.foundation_term = inflation.foundation_term;
  slot_info->inflation.terminal        = inflation.terminal;
  slot_info->inflation.initial         = inflation.initial;
  slot_info->inflation.taper           = inflation.taper;

  fd_rent_t rent = bank->f.rent;
  slot_info->rent.burn_percent            = rent.burn_percent;
  slot_info->rent.lamports_per_uint8_year = rent.lamports_per_uint8_year;
  slot_info->rent.exemption_threshold     = rent.exemption_threshold;

  slot_info->first_fec_set_received_nanos      = bank->first_fec_set_received_nanos;
  slot_info->preparation_begin_nanos           = bank->preparation_begin_nanos;
  slot_info->first_transaction_scheduled_nanos = bank->first_transaction_scheduled_nanos;
  slot_info->last_transaction_finished_nanos   = bank->last_transaction_finished_nanos;
  slot_info->completion_time_nanos             = fd_clock_tile_now( ctx->clock );
  slot_info->footer                            = footer ? *footer : (fd_block_footer_t){0};
  if( !slot_info->first_transaction_scheduled_nanos ) { /* edge case: empty slot */
    slot_info->first_transaction_scheduled_nanos = slot_info->last_transaction_finished_nanos;
  }

  /* refcnt should be incremented by 1 for each consumer that uses
     `bank_idx`.  Each consumer should decrement the bank's refcnt once
     they are done using the bank. */
  if( FD_LIKELY( ctx->rpc_enabled ) ) bank->refcnt++; /* rpc tile */
  if( FD_UNLIKELY( ctx->dragon_enabled ) ) dragon_grant_all( ctx, bank, stem ); /* dragon tiles */
  slot_info->bank_idx = bank->idx;
  slot_info->bank_seq = bank->bank_seq;
  slot_info->accdb_fork_id = bank->accdb_fork_id;

  fd_bank_t * parent_bank = fd_banks_get_parent( ctx->banks, bank );
  slot_info->parent_bank_idx = parent_bank ? parent_bank->idx      : ULONG_MAX;
  slot_info->parent_bank_seq = parent_bank ? parent_bank->bank_seq : ULONG_MAX;
  if( FD_LIKELY( parent_bank ) ) {
    ulong total_txn_cnt          = bank->f.txn_count;
    ulong nonvote_txn_cnt        = bank->f.nonvote_txn_count;
    ulong failed_txn_cnt         = bank->f.failed_txn_count;
    ulong nonvote_failed_txn_cnt = bank->f.nonvote_failed_txn_count;

    slot_info->nonvote_success = nonvote_txn_cnt - nonvote_failed_txn_cnt;
    slot_info->nonvote_failed  = nonvote_failed_txn_cnt;
    slot_info->vote_failed     = failed_txn_cnt - nonvote_failed_txn_cnt;
    slot_info->vote_success    = total_txn_cnt - nonvote_txn_cnt - slot_info->vote_failed;
  } else {
    slot_info->vote_failed     = ULONG_MAX;
    slot_info->vote_success    = ULONG_MAX;
    slot_info->nonvote_success = ULONG_MAX;
    slot_info->nonvote_failed  = ULONG_MAX;
  }

  slot_info->is_leader = is_leader;
  slot_info->transaction_fee = execution_fees_pre_settle;
  slot_info->transaction_fee -= (slot_info->transaction_fee>>1); /* burn */
  slot_info->priority_fee = priority_fees_pre_settle;
  slot_info->tips = bank->f.tips;
  slot_info->shred_cnt = bank->f.shred_cnt;

  /* Block metadata for the geyser consumers: agave's block_time is the
     clock sysvar's timestamp at freeze (replay_stage.rs:4279), its
     entry count is the entries it replayed, none for its own blocks
     (replay_stage.rs:3723-3725), and its block rewards hold the fee
     shares the block paid out. */
  fd_sol_sysvar_clock_t clock[1];
  slot_info->block_time = fd_sysvar_clock_read( ctx->accdb, bank->accdb_fork_id, clock ) ? clock->unix_timestamp : LONG_MIN;
  if( FD_LIKELY( parent_bank ) ) slot_info->parent_block_hash = parent_bank->f.poh;
  else                           fd_memset( &slot_info->parent_block_hash, 0, sizeof(fd_hash_t) );
  /* agave's get_rewards_and_num_partitions (partitioned_epoch_rewards/mod.rs:359-374) */
  slot_info->epoch_reward_partitions = ULONG_MAX;
  if( FD_UNLIKELY( parent_bank && parent_bank->f.epoch<bank->f.epoch ) ) {
    fd_sysvar_epoch_rewards_t epoch_rewards[1];
    if( fd_sysvar_epoch_rewards_read( ctx->accdb, bank->accdb_fork_id, epoch_rewards ) && epoch_rewards->active )
      slot_info->epoch_reward_partitions = epoch_rewards->num_partitions;
  }
  slot_info->entry_cnt  = is_leader ? 0UL : (ulong)fd_sched_get_mblk_cnt( ctx->sched, bank->idx );
  slot_info->fee_reward_cnt = fd_ulong_min( bank->f.fee_reward_cnt, 2UL );
  for( ulong i=0UL; i<slot_info->fee_reward_cnt; i++ ) {
    slot_info->fee_reward[ i ].pubkey       = bank->f.fee_reward[ i ].pubkey;
    slot_info->fee_reward[ i ].lamports     = bank->f.fee_reward[ i ].lamports;
    slot_info->fee_reward[ i ].post_balance = bank->f.fee_reward[ i ].post_balance;
  }

  slot_info->voted = replay_reward_cert_voted( ctx, bank, &slot_info->voted_rank, &slot_info->vote_count );

  slot_info->vote_balance    = ULONG_MAX;
  slot_info->vote_commission = USHORT_MAX;
  if( FD_UNLIKELY( ctx->has_vote_account && slot%512UL==0UL ) ) {
    fd_acc_t acc = fd_accdb_read_one( ctx->accdb, bank->accdb_fork_id, ctx->vote_account->uc );
    if( FD_LIKELY( acc.lamports ) ) {
      slot_info->vote_balance = acc.lamports;

      ushort bps;
      if( FD_LIKELY( !fd_vote_account_commission_bps( acc.data, acc.data_len, FD_FEATURE_ACTIVE_BANK( bank, commission_rate_in_basis_points ), &bps ) ) ) slot_info->vote_commission = bps;
    }
    fd_accdb_unread_one( ctx->accdb, &acc );
  }

  publish_replay_out( ctx, stem, REPLAY_SIG_SLOT_COMPLETED, sizeof(fd_replay_slot_completed_t) );

  fd_replay_next_leader_t * next_leader = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
  next_leader->slot             = ctx->reset_slot;
  next_leader->next_leader_slot = ctx->leader_bank ? ctx->leader_bank->f.slot :
                                  query_next_leader_slot( ctx, fd_ulong_max( ctx->reset_slot+1UL, fd_ulong_if( ctx->highwater_leader_slot==ULONG_MAX, 0UL, ctx->highwater_leader_slot+1UL ) ) );
  publish_replay_out( ctx, stem, REPLAY_SIG_NEXT_LEADER, sizeof(fd_replay_next_leader_t) );

  /* Skip the telemetry event for the initial boot block (snapshot /
     genesis): it was not replayed. */
  if( FD_LIKELY( !is_initial ) ) report_block_completed( ctx, bank, is_leader, slot_info );
  timing_slot_release( ctx, bank->idx );

  if( FD_UNLIKELY( slot==ctx->finalized_block_id_lo.slot && !memcmp( block_id.uc, &ctx->finalized_block_id_lo.hash, sizeof(fd_hash_t) ) ) ) { /* finalized ahead of replay, replay caught up */
    try_advance_root( ctx, ctx->finalized_block_id_lo );
    ctx->finalized_block_id_lo = ctx->finalized_block_id_hi; /* hi becomes lo once lo is reached */
  }
}

static void
report_block_incomplete( fd_replay_tile_t * ctx,
                         ulong              slot,
                         fd_hash_t const *  block_id,
                         fd_bank_t *        bank,
                         int                dead_reason,
                         int                abandoned_reason ) {
  if( FD_LIKELY( !fd_event_tl ) ) return;

  fd_event_block_completed_t * ev = ctx->block_completed_event;
  memset( ev, 0, FD_EVENT_BLOCK_COMPLETED_PREFIX_SZ );
  if( FD_LIKELY( bank ) ) {
    block_completed_event_fill_bank( ctx, ev, bank );
    ev->is_leader = !!bank->is_leader;
  } else {
    ev->slot = slot;
    if( FD_LIKELY( ctx->notified_root_bank ) ) ev->epoch = fd_slot_to_epoch( &ctx->notified_root_bank->f.epoch_schedule, slot, NULL );
    fd_memcpy( ev->block_id, block_id->uc, sizeof(ev->block_id) );
    block_completed_event_fill_reception( ctx, ev, ULONG_MAX );
  }
  ev->root_slot    = ctx->consensus_root_slot;
  ev->storage_slot = ctx->published_root_slot;
  ev->caught_up            = !!ctx->caught_up;
  ev->turbine_slot         = ctx->catch_up_max_fec_slot==ULONG_MAX ? 0UL : ctx->catch_up_max_fec_slot;
  ev->fork_width           = ctx->banks->curr_fork_width;
  ev->snapshot_in_progress = !!ctx->snapmk.active;
  ev->live_bank_count      = fd_banks_pool_used_cnt( ctx->banks );

  int  dead      = dead_reason     !=FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_NOT_DEAD;
  int  abandoned = abandoned_reason!=FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_NOT_ABANDONED;
  long now       = fd_clock_tile_now( ctx->clock );

  ev->dead             = dead;
  ev->dead_reason      = dead_reason;
  ev->dead_time        = dead      ? (ulong)now : 0UL;
  ev->abandoned        = abandoned;
  ev->abandoned_reason = abandoned_reason;
  ev->abandoned_time   = abandoned ? (ulong)now : 0UL;

  ev->pack_end_reason = FD_EVENT_BLOCK_COMPLETED_PACK_END_REASON_NOT_LEADER;
  if( FD_UNLIKELY( bank && bank->is_leader ) ) {
    block_completed_event_fill_leader( ctx, ev, bank );
    block_completed_event_fill_leader_txn_timing( ctx, ev, bank );
  }

  fd_event_report_block_completed( ev );
}

static void
publish_slot_dead( fd_replay_tile_t *        ctx,
                   fd_stem_context_t *       stem,
                   ulong                     slot,
                   fd_hash_t const *         block_id,
                   uint                      latest_fec_idx,
                   fd_block_footer_t const * footer ) {
  fd_replay_slot_dead_t * slot_dead = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
  slot_dead->slot                   = slot;
  slot_dead->block_id               = *block_id;
  slot_dead->latest_fec_idx         = latest_fec_idx;
  slot_dead->footer                 = footer ? *footer : (fd_block_footer_t){0};
  publish_replay_out( ctx, stem, REPLAY_SIG_SLOT_DEAD, sizeof(fd_replay_slot_dead_t) );
}

static void
publish_txn_executed( fd_replay_tile_t *  ctx,
                      fd_stem_context_t * stem,
                      ulong               bank_idx,
                      ulong               txn_idx ) {
  fd_sched_txn_info_t * txn_info = fd_sched_get_txn_info( ctx->sched, txn_idx );
  timing_record_txn( ctx, bank_idx, txn_info );

  fd_replay_txn_executed_t * txn_executed = fd_type_pun( fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk ) );
  *txn_executed->txn = *fd_sched_get_txn( ctx->sched, txn_idx );
  txn_executed->txn_err = txn_info->txn_err;
  txn_executed->is_committable = !!(txn_info->flags&FD_SCHED_TXN_IS_COMMITTABLE);
  txn_executed->is_fees_only = !!(txn_info->flags&FD_SCHED_TXN_IS_FEES_ONLY);
  txn_executed->is_noop = !!(txn_info->flags&FD_SCHED_TXN_IS_NOOP);
  txn_executed->tick_parsed = txn_info->tick_parsed;
  txn_executed->tick_sigverify_disp = txn_info->tick_sigverify_disp;
  txn_executed->tick_sigverify_done = txn_info->tick_sigverify_done;
  txn_executed->tick_exec_disp = txn_info->tick_exec_disp;
  txn_executed->tick_exec_done = txn_info->tick_exec_done;

  txn_executed->tick_load_start = txn_info->tick_load_start;
  txn_executed->tick_check_start = txn_info->tick_check_start;
  txn_executed->tick_exec_start = txn_info->tick_exec_start;
  txn_executed->tick_commit_start = txn_info->tick_commit_start;
  txn_executed->tick_commit_end = txn_info->tick_commit_end;

  txn_executed->slot = txn_info->slot;
  txn_executed->bank_seq = txn_info->bank_seq;
  txn_executed->index_in_slot = txn_info->index_in_slot;
  txn_executed->exec_tile_idx = txn_info->exec_tile_idx;
  txn_executed->sigverify_exec_tile_idx = txn_info->sigverify_exec_tile_idx;
  txn_executed->compute_units_consumed = txn_info->compute_units_consumed;
  txn_executed->max_compute_units = txn_info->max_compute_units;
  txn_executed->transaction_fee = txn_info->transaction_fee;
  txn_executed->priority_fee = txn_info->priority_fee;
  txn_executed->tips = txn_info->tips;
  publish_replay_out( ctx, stem, REPLAY_SIG_TXN_EXECUTED, sizeof(*txn_executed) );
}

/* Emit the runtime_block event for a finalized bank (replayed or
   leader-produced).  The fee arguments are the bank's values snapshotted
   before fd_runtime_block_execute_finalize, which settles (zeroes) the
   fee fields and applies the tip commission. */

static void
replay_runtime_block_emit( fd_replay_tile_t * ctx,
                           fd_bank_t *        bank,
                           ulong              execution_fees,
                           ulong              priority_fees,
                           ulong              tips ) {
  fd_block_id_ele_t const * ele        = &ctx->block_id_arr[ bank->idx ];
  fd_hash_t         const * block_id   = &ele->dmr;
  fd_hash_t parent_block_id = {0};
  if( FD_LIKELY( bank->parent_idx!=ULONG_MAX ) ) {
    fd_block_id_ele_t const * parent_ele = &ctx->block_id_arr[ bank->parent_idx ];
    parent_block_id = parent_ele->dmr;
  }
  fd_pubkey_t leader = {0};
  fd_pubkey_t const * _leader = fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, bank->f.slot );
  if( FD_LIKELY( _leader ) ) leader = *_leader;
  fd_sol_sysvar_clock_t clock = {0};
  if( FD_UNLIKELY( !fd_sysvar_clock_read( ctx->accdb, bank->accdb_fork_id, &clock ) ) ) FD_LOG_ERR(( "failed to read clock sysvar for slot %lu", bank->f.slot ));
  fd_event_runtime_block_emit( bank, block_id->uc, parent_block_id.uc, leader.uc,
                               execution_fees, priority_fees, tips, bank->f.shred_cnt, &clock,
                               ctx->fec_chain + bank->idx*FD_FEC_BLK_MAX,
                               ctx->block_id_arr[ bank->idx ].fec_cnt );
}

static void
mark_bank_dead( fd_replay_tile_t *        ctx,
                fd_stem_context_t *       stem,
                ulong                     bank_idx,
                int                       dead_reason,
                int                       abandoned_reason,
                fd_block_footer_t const * footer );


/**********************************************************************/
/* Leader bank management                                             */
/**********************************************************************/

/* prepare_leader_bank builds the leader bank of slot on the frozen
   parent_bank, and fills msg.  Returns the bank, which holds a leader
   refcount and its cost tracker pin until the slot is done. */

static fd_bank_t *
prepare_leader_bank( fd_replay_tile_t *        ctx,
                     fd_bank_t *               parent_bank,
                     fd_block_id_ele_t const * parent_ele,
                     ulong                     slot,
                     long                      now,
                     long                      parent_ready_ns,
                     fd_became_leader_t *      msg ) {

  /* Make sure that we are not already leader. */
  FD_TEST( ctx->leader_bank==NULL );

  fd_hash_t const * parent_blockhash = fd_blockhashes_peek_last_hash( &parent_bank->f.block_hash_queue );
  FD_TEST( parent_blockhash );

  ctx->leader_bank = fd_banks_new_bank( ctx->banks, parent_bank->idx, now, 1 );
  if( FD_UNLIKELY( !ctx->leader_bank ) ) {
    FD_LOG_CRIT(( "invariant violation: leader bank is NULL for slot %lu", slot ));
  }

  ctx->leader_bank = fd_banks_clone_from_parent( ctx->banks, ctx->leader_bank->idx );
  if( FD_UNLIKELY( !ctx->leader_bank ) ) {
    FD_LOG_CRIT(( "invariant violation: bank is NULL for slot %lu", slot ));
  }

  /* pin the cost tracker for the duration of the leader slot */
  fd_cost_tracker_store_pin( fd_bank_cost_tracker( ctx->leader_bank ), ctx->leader_bank->cost_tracker_fork_id );

  ctx->leader_bank->preparation_begin_nanos = now;

  ctx->leader_bank->f.slot = slot;
  ctx->leader_bank->leader = ctx->identity_pubkey[ 0 ];

  /* Clear the previous occupant of this reused bank idx from whichever
     map it is currently keyed in. */
  fd_block_id_ele_t * block_id_ele = &ctx->block_id_arr[ ctx->leader_bank->idx ];
  if( FD_LIKELY( fd_block_id_map_ele_query( ctx->block_id_map, &block_id_ele->block_info, NULL, ctx->block_id_arr )==block_id_ele ) ) {
    FD_TEST( fd_block_id_map_ele_remove( ctx->block_id_map, &block_id_ele->block_info, NULL, ctx->block_id_arr ) );
  }

  block_id_ele->block_id_seen  = 0;
  block_id_ele->slot           = slot;
  block_id_ele->bank_seq       = ctx->leader_bank->bank_seq;
  block_id_ele->latest_fec_idx = 0U;
  block_id_ele->fec_cnt        = 0U;
  memset( &block_id_ele->latest_mr,  0, sizeof(fd_hash_t) );
  memset( &block_id_ele->dmr,        0, sizeof(fd_hash_t) );

  ctx->leader_bank->txncache_fork_id     = fd_txncache_attach_child ( ctx->txncache,  parent_bank->txncache_fork_id  );
  ctx->leader_bank->progcache_fork_id    = fd_progcache_attach_child( ctx->progcache, parent_bank->progcache_fork_id );
  ctx->leader_bank->accdb_fork_id        = fd_accdb_attach_child    ( ctx->accdb,     parent_bank->accdb_fork_id     );
  ctx->leader_bank->parent_accdb_fork_id = parent_bank->accdb_fork_id;

  int is_epoch_boundary = 0;
  fd_runtime_block_execute_prepare( ctx->banks, ctx->leader_bank, ctx->accdb, ctx->runtime_stack, ctx->capture_ctx, &is_epoch_boundary );
  FD_CHECK_CRIT( !is_epoch_boundary || FD_FEATURE_ACTIVE_BANK( ctx->leader_bank, alpenglow ), "alpenglow feature is not active" );

  ulong max_tick_height;
  if( FD_UNLIKELY( FD_RUNTIME_EXECUTE_SUCCESS!=fd_runtime_compute_max_tick_height( parent_bank->f.ticks_per_slot, slot, &max_tick_height ) ) ) {
    FD_LOG_CRIT(( "couldn't compute tick height/max tick height slot %lu ticks_per_slot %lu", slot, parent_bank->f.ticks_per_slot ));
  }
  ctx->leader_bank->f.max_tick_height = max_tick_height;

  /* Now that a bank has been created for the leader slot, increment the
     reference count until we are done with the leader slot. */
  ctx->leader_bank->refcnt++;

  fd_bank_t * bank = ctx->leader_bank;

  fd_bundle_crank_tip_payment_config_t config[1] = { 0 };
  fd_pubkey_t tip_receiver_owner = {0};

  if( FD_UNLIKELY( ctx->bundle.enabled ) ) {
    fd_acct_addr_t tip_payment_config[1];
    fd_acct_addr_t tip_receiver[1];
    fd_bundle_crank_get_addresses( ctx->bundle.gen, bank->f.epoch, tip_payment_config, tip_receiver );

    fd_acc_t tip_config_acc = fd_accdb_read_one( ctx->accdb, bank->accdb_fork_id, tip_payment_config->b );
    if( FD_UNLIKELY( !tip_config_acc.lamports ) ) {
      FD_BASE58_ENCODE_32_BYTES( tip_payment_config->b, tip_config_acc_b58 );
      FD_LOG_WARNING(( "tip payment config account %s does not exist", tip_config_acc_b58 ));
      fd_accdb_unread_one( ctx->accdb, &tip_config_acc );
    } else if( FD_UNLIKELY( tip_config_acc.data_len<sizeof(fd_bundle_crank_tip_payment_config_t) ) ) {
      FD_LOG_HEXDUMP_WARNING(( "invalid tip payment config account data", tip_config_acc.data, tip_config_acc.data_len ));
      fd_accdb_unread_one( ctx->accdb, &tip_config_acc );
    } else {
      memcpy( config, tip_config_acc.data, sizeof(fd_bundle_crank_tip_payment_config_t) );
      fd_accdb_unread_one( ctx->accdb, &tip_config_acc );
    }

    /* It is possible that the tip receiver account does not exist yet
       if it is the first time in an epoch. */
    fd_acc_t tip_receiver_acc = fd_accdb_read_one( ctx->accdb, bank->accdb_fork_id, tip_receiver->b );
    if( FD_LIKELY( tip_receiver_acc.lamports ) ) {
      fd_memcpy( tip_receiver_owner.uc, tip_receiver_acc.owner, 32UL );
    }
    fd_accdb_unread_one( ctx->accdb, &tip_receiver_acc );
  }

  msg->slot                = slot;
  msg->parent_slot         = parent_bank->f.slot;
  msg->parent_cmr          = parent_ele->latest_mr;
  msg->parent_dmr          = parent_ele->dmr;
  msg->parent_blockhash    = *parent_blockhash;
  msg->block_height        = bank->f.block_height;
  msg->slot_start_ns       = now;
  long slot_end_ns = parent_ready_ns
                   + (long)( ( slot%FD_VOTOR_SLOTS_PER_WINDOW+1UL )*bank->f.slot_params.ns_per_slot )
                   - (long)FD_TARGET_SLOT_ADJUSTMENT_NS - FD_TIME_TO_COMPLETE_BROADCAST_NS;
  msg->slot_end_ns         = fd_long_max( slot_end_ns, now );
  msg->bank_idx            = bank->idx;
  msg->bank_seq            = bank->bank_seq;
  msg->ticks_per_slot      = bank->f.ticks_per_slot;
  msg->tick_duration_ns    = bank->f.slot_params.ns_per_slot_adjusted/msg->ticks_per_slot;
  msg->bundle->config[0]   = config[0];
  memcpy( msg->bundle->last_blockhash,     bank->f.poh.hash,      sizeof(fd_hash_t)   );
  memcpy( msg->bundle->tip_receiver_owner, tip_receiver_owner.uc, sizeof(fd_pubkey_t) );

  msg->max_microblocks_in_slot = FD_POH_ALPENGLOW_MAX_MICROBLOCKS_PER_SLOT;
  msg->parent_unconfirmed      = ctx->leader_parent_unconfirmed;

  msg->epoch = fd_slot_to_epoch( &bank->f.epoch_schedule, slot, NULL );

  fd_cost_tracker_t const * cost_tracker = fd_cost_tracker_store_peek( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id );

  msg->limits.slot_max_cost                     = cost_tracker->block_cost_limit;
  msg->limits.slot_max_write_cost_per_acct      = cost_tracker->account_cost_limit;
  msg->limits.slot_max_allocated_data_per_block = cost_tracker->data_size_limit;
  msg->limits.slot_max_data_shreds              = bank->f.slot_params.max_shred_idx;
  msg->limits.slot_max_v1_account_locks         = FD_FEATURE_ACTIVE_BANK( bank, increase_tx_v1_account_lock_limit_96 ) ? MAX_TX_ACCOUNT_LOCKS : MAX_TX_ACCOUNT_LOCKS_V0;

  return bank;
}

static inline void
maybe_switch_identity( fd_replay_tile_t * ctx ) {

  if( FD_LIKELY( fd_keyswitch_state_query( ctx->keyswitch )!=FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) return;

  /* Switch identity */

  FD_LOG_DEBUG(( "keyswitch: switching identity" ));

  memcpy( ctx->identity_pubkey, ctx->keyswitch->bytes, 32UL );
  ctx->voter_rank_cached = 0;
  ctx->identity_dirty = 1;

  ctx->metrics.voted_slot = ULONG_MAX;

  fd_node_info_write_begin( ctx->node_info );
  ctx->node_info->info.identity = *ctx->identity_pubkey;
  fd_node_info_write_end  ( ctx->node_info );

  ctx->next_leader_query_start = ULONG_MAX;

  /* Save the current sequence so the voter knows what sequence to
     consume up to. */
  ctx->keyswitch->result = fd_mcache_seq_query( ctx->slot_out_seq );
  fd_keyswitch_state( ctx->keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
}

static void
construct_footer_certs( fd_replay_tile_t const * ctx,
                        ulong                    leader_slot,
                        ulong                    migration_slot,
                        fd_block_footer_t *      footer ) {
  fd_votor_certed_t const * fin = ctx->votor_final;
  int use_fast = fin->slot!=ULONG_MAX && fin->kind==FD_CERT_KIND_FAST_FINAL;
  int use_slow = fin->slot!=ULONG_MAX && fin->kind==FD_CERT_KIND_FINAL;

  footer->has_fast_final_cert = use_fast;
  footer->has_final_cert      = use_slow;
  if( footer->has_fast_final_cert ) {
    footer->has_fast_final_cert = fd_block_footer_cert_from_agg( &footer->fast_final_cert, fin->slot, fin->block_id.uc, &fin->agg );
  }
  if( footer->has_final_cert ) {
    footer->has_final_cert = fd_block_footer_cert_from_agg( &footer->final_cert, fin->slot, NULL,             &fin->agg  ) &&
                             fd_block_footer_cert_from_agg( &footer->notar_cert, fin->slot, fin->block_id.uc, &fin->agg2 );
  }

  int reward_ok = migration_slot!=ULONG_MAX &&
                  leader_slot>=migration_slot+FD_NUM_SLOTS_FOR_REWARD+1UL;
  if( FD_LIKELY( reward_ok ) ) {
    ulong                     reward_slot = leader_slot-FD_NUM_SLOTS_FOR_REWARD;
    fd_votor_reward_t const * reward      = &ctx->votor_reward[ reward_slot%(FD_NUM_SLOTS_FOR_REWARD+FD_VOTOR_SLOTS_PER_WINDOW+1UL) ];
    footer->has_notar_reward_cert = reward->slot==reward_slot && !fd_bls_set_is_null( reward->agg_notar.set ) && fd_block_footer_cert_from_agg( &footer->notar_reward_cert, reward_slot, reward->block_id.uc, &reward->agg_notar );
    footer->has_skip_reward_cert  = reward->slot==reward_slot && !fd_bls_set_is_null( reward->agg_skip.set  ) && fd_block_footer_cert_from_agg( &footer->skip_reward_cert,  reward_slot, NULL,                &reward->agg_skip  );
  }
}

static void
leader_user_agent_init( fd_replay_tile_t * ctx,
                        int                bundle_enabled,
                        char const *       schedule_strategy ) {
  FD_TEST( fd_cstr_printf_check( ctx->leader_user_agent, sizeof(ctx->leader_user_agent), &ctx->leader_user_agent_len,
                                 "firedancer/v%s (%sscheduler:%s)", fd_version_cstr, bundle_enabled ? "jito; " : "", schedule_strategy ) );
}

static void
publish_leader_footer( fd_replay_tile_t *        ctx,
                       fd_stem_context_t *       stem,
                       ulong                     slot,
                       fd_block_footer_t const * footer ) {
  fd_replay_leader_footer_t * msg = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
  msg->slot   = slot;
  msg->footer = *footer;

  ulong sz = sizeof(fd_replay_leader_footer_t);
  publish_replay_out( ctx, stem, REPLAY_SIG_LEADER_FOOTER, sz );
}

/* 1. no more PoH-hashing and 2. picking the reset bank is based on
   ParentReady rather than fork choice. */

static inline int
try_become_leader( fd_replay_tile_t *  ctx,
                   fd_stem_context_t * stem,
                   uint                reason,
                   ulong               end_slot ) {

  if( FD_LIKELY( ctx->next_leader_slot==ULONG_MAX ||
                 ctx->is_leader ||
                 ctx->replay_out->idx==ULONG_MAX ||
                 !ctx->wfs_complete ) ) {
    return 0;
  }

  ulong             parent_slot     = ctx->votor_leader->parent_slot;
  fd_hash_t const * parent_block_id = &ctx->votor_leader->parent_block_id;
  fd_block_id_t     parent_key      = fd_block_id( parent_slot, parent_block_id->uc );

  /* A finalization above the parent, or a root that excludes it, means
     we should give up our leader slot. */
  if( FD_UNLIKELY( ( ctx->votor_final->slot!=ULONG_MAX && ctx->votor_final->slot>parent_slot ) ||
                   ( ctx->consensus_root_slot!=ULONG_MAX && ctx->consensus_root_slot>parent_slot ) ||
                   ( ctx->consensus_root_slot==parent_slot && !fd_hash_eq( &ctx->consensus_root, parent_block_id ) ) ) ) {
    ctx->next_leader_slot = ULONG_MAX;
    return 0;
  }

  /* Certs made a later window ParentReady after votor sent this one:
     the cluster skipped it. */
  if( FD_UNLIKELY( ctx->next_leader_slot<ctx->votor_parent_ready_slot ) ) {
    ctx->metrics.leader_window_superseded++;
    ctx->next_leader_slot = ULONG_MAX;
    return 0;
  }

  fd_block_id_ele_t * block_id_ele = fd_block_id_map_ele_query( ctx->block_id_map, &parent_key, NULL, ctx->block_id_arr );
  if( FD_UNLIKELY( !block_id_ele ) ) return 0;
  fd_bank_t * reset_bank = fd_banks_bank_query( ctx->banks, fd_block_id_ele_get_idx( ctx->block_id_arr, block_id_ele ) );
  if( FD_UNLIKELY( !reset_bank || reset_bank->bank_seq!=block_id_ele->bank_seq || reset_bank->state!=FD_BANK_STATE_FROZEN ) ) return 0;

  if( FD_UNLIKELY( !fd_banks_can_start_bank( ctx->banks ) ) ) return 0;
  if( FD_UNLIKELY( ctx->halt_replay ) ) return 0;
  if( !ctx->supports_leader ) return 0;

  /* Don't become leader if the slot is not scheduled for the identity.
     This can only happen in cases where the identity just switched. */
  fd_pubkey_t const * leader = fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, ctx->next_leader_slot );
  if( FD_UNLIKELY( !leader || !fd_pubkey_eq( leader, ctx->identity_pubkey ) ) ) {
    ctx->next_leader_slot = ULONG_MAX;
    return 0;
  }

  /* The cluster already produced a slot of this window, eg. our own
     past slots replayed during catch-up after a restart. */
  ulong window_end = ctx->next_leader_slot - ctx->next_leader_slot%FD_VOTOR_SLOTS_PER_WINDOW + FD_VOTOR_SLOTS_PER_WINDOW;
  for( ulong idx=0UL; idx<ctx->block_id_len; idx++ ) {
    fd_block_id_ele_t const * ele = &ctx->block_id_arr[ idx ];
    if( FD_LIKELY( ele->slot<ctx->next_leader_slot || ele->slot>=window_end ) ) continue;
    fd_bank_t const * bank = fd_banks_bank_query( ctx->banks, idx );
    if( FD_UNLIKELY( bank && bank->bank_seq==ele->bank_seq && !bank->is_leader ) ) {
      ctx->metrics.leader_slot_already_produced++;
      ctx->next_leader_slot = ULONG_MAX;
      return 0;
    }
  }

  /* In Alpenglow, the "reset" block is signaled by ParentReady (a state
     transition in the Votor consensus logic).  ParentReady can occur
     ahead of replay, so we reset here, once we know we are certain we
     can build off the ParentReady bank.  The parent is published to
     the leader pipeline as part of the became leader message below. */

  ctx->reset_slot = parent_slot;

  FD_TEST( ctx->next_leader_slot>ctx->reset_slot );
  long now       = fd_tickcount();
  long now_nanos = fd_clock_epoch_y( ctx->clock->epoch, now );

  ctx->is_leader = 1;
  ctx->recv_poh  = 0;

  memset( &ctx->leader_stats, 0, sizeof(ctx->leader_stats) );
  ctx->leader_stats.slot                = ctx->next_leader_slot;
  ctx->leader_stats.timing_table_idx    = ULONG_MAX;
  ctx->leader_stats.became_leader_nanos = now_nanos;
  ctx->leader_stats.leader_slot_start_nanos = now_nanos;

  FD_TEST( ctx->highwater_leader_slot==ULONG_MAX || ctx->highwater_leader_slot<ctx->next_leader_slot );
  ctx->highwater_leader_slot = ctx->next_leader_slot;

  FD_LOG_INFO(( "becoming leader for slot %lu, parent slot is %lu", ctx->next_leader_slot, ctx->reset_slot ));

  fd_became_leader_t * msg = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
  prepare_leader_bank( ctx, reset_bank, block_id_ele, ctx->next_leader_slot, now_nanos, ctx->votor_leader->parent_ready_ns, msg );

  publish_replay_out( ctx, stem, REPLAY_SIG_BECAME_LEADER, sizeof(fd_became_leader_t) );
  metrics_trigger( ctx, reason, reason==FD_METRICS_SAMPLE_REASON_LEADER_START ? msg->slot : end_slot );

  ctx->leader_window_start_ns = ctx->votor_leader->parent_ready_ns;
  ctx->next_leader_slot       = ULONG_MAX;

  return 1;
}

/* try_optimistic_leader arms our leader window on votor's
   OPTIMISTIC_LEADER (fast leader handover): replay completed the last
   block of the window before ours, and votor, which owns whether we may
   lead the window (vote history and leader floors, failover vote
   authority) and has recorded it in the vote history, says we may
   start it on that block ahead of the ParentReady that names the
   parent.  Replay checks the feature gate on the parent's bank and that
   the parent is still frozen.  LEADER later confirms the parent or
   switches it. */

static void
try_optimistic_leader( fd_replay_tile_t *        ctx,
                       fd_votor_leader_t const * optimistic ) {
  ulong slot = optimistic->slot;
  if( ctx->next_leader_slot!=ULONG_MAX || ctx->is_leader || !ctx->supports_leader ) return; /* a LEADER or our own window is pending */
  if( ctx->highwater_leader_slot!=ULONG_MAX && ctx->highwater_leader_slot>=slot ) return;
  if( ctx->votor_parent_ready_slot>=slot ) return; /* our window is ParentReady: LEADER names the parent */

  fd_block_id_t       parent_key = fd_block_id( optimistic->parent_slot, optimistic->parent_block_id.uc );
  fd_block_id_ele_t * parent_ele = fd_block_id_map_ele_query( ctx->block_id_map, &parent_key, NULL, ctx->block_id_arr );
  if( FD_UNLIKELY( !parent_ele ) ) return;
  fd_bank_t const * parent = fd_banks_bank_query( ctx->banks, fd_block_id_ele_get_idx( ctx->block_id_arr, parent_ele ) );
  if( FD_UNLIKELY( !parent || parent->bank_seq!=parent_ele->bank_seq || parent->state!=FD_BANK_STATE_FROZEN ) ) return;
  if( FD_LIKELY( !FD_FEATURE_ACTIVE_BANK( parent, alpenglow_fast_leader_handover ) ) ) return;

  *ctx->votor_leader = (fd_votor_leader_t){
    .slot            = slot,
    .parent_slot     = optimistic->parent_slot,
    .parent_block_id = optimistic->parent_block_id,
    .parent_ready_ns = parent->block_completed_nanos /* the block timer starts at the freeze */
  };
  ctx->next_leader_slot          = slot;
  ctx->leader_parent_unconfirmed = 1;
}

/* replay_block_complete checks the footer's bank hash, then freezes and
   publishes a finalized bank, whose footer certs all verified.  Returns
   1 if it marked the bank dead. */

static int
replay_block_complete( fd_replay_tile_t *        ctx,
                       fd_stem_context_t *       stem,
                       fd_bank_t *               bank,
                       fd_block_footer_t const * footer,
                       ulong                     execution_fees_pre_settle,
                       ulong                     priority_fees_pre_settle ) {
  fd_hash_t const * footer_bank_hash = &footer->bank_hash;
  if( FD_UNLIKELY( memcmp( footer_bank_hash->uc, bank->f.bank_hash.uc, sizeof(fd_hash_t) ) ) ) {
    FD_BASE58_ENCODE_32_BYTES( footer_bank_hash->uc,   footer_bank_hash_b58   );
    FD_BASE58_ENCODE_32_BYTES( bank->f.bank_hash.uc, executed_bank_hash_b58 );
    FD_LOG_WARNING(( "slot %lu: bank hash mismatch, footer declares %s but executed %s. ", bank->f.slot, footer_bank_hash_b58, executed_bank_hash_b58 ));

    /* A bank hash mismatch detected now is only considered a true BHM
       if the block_id also becomes finalized.  If the finalization
       already arrived, ahead of replay, check the parked
       finalized_block_id_lo/hi.  Rotor may also have detected the block
       is finalized, on its delivery or a redelivery, so check the
       block_id_ele. */
    fd_block_id_t const * block_id = &ctx->block_id_arr[ bank->idx ].block_info;
    if( FD_UNLIKELY( fd_block_id_eq( block_id, &ctx->finalized_block_id_lo ) || fd_block_id_eq( block_id, &ctx->finalized_block_id_hi )
                     || ctx->block_id_arr[ bank->idx ].finalized ) ) {
      FD_BASE58_ENCODE_32_BYTES( block_id->hash.uc, block_id_b58 );
      FD_LOG_ERR(( "HARD FORK DETECTED for slot %lu block ID `%s`", block_id->slot, block_id_b58 ));
    }

    if( FD_LIKELY( !fd_bhm_map_ele_query( ctx->bhm_map, block_id, NULL, ctx->bhm_pool ) ) ) {
      if( FD_UNLIKELY( !fd_bhm_pool_free( ctx->bhm_pool ) ) ) {
        /* Pool exhausted, evict the oldest entry. */
        fd_bhm_ele_t * oldest = fd_bhm_dlist_ele_pop_head( ctx->bhm_dlist, ctx->bhm_pool );
        FD_TEST( fd_bhm_map_ele_remove( ctx->bhm_map, &oldest->block_id, NULL, ctx->bhm_pool )==oldest );
        fd_bhm_pool_ele_release( ctx->bhm_pool, oldest );
      }

      fd_bhm_ele_t * ele = fd_bhm_pool_ele_acquire( ctx->bhm_pool );
      ele->block_id = *block_id;
      FD_TEST( fd_bhm_map_ele_insert( ctx->bhm_map, ele, ctx->bhm_pool ) );
      fd_bhm_dlist_ele_push_tail( ctx->bhm_dlist, ele, ctx->bhm_pool );
    }

    mark_bank_dead( ctx, stem, bank->idx, FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_BAD_FOOTER, FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_NOT_ABANDONED, footer );
    return 1;
  } else {
    FD_BASE58_ENCODE_32_BYTES( footer_bank_hash->uc,   footer_bank_hash_b58 );
    FD_BASE58_ENCODE_32_BYTES( bank->f.bank_hash.uc, executed_bank_hash_b58 );
    FD_LOG_INFO(( "slot %lu: bank hash matches, footer declares %s, executed %s", bank->f.slot, footer_bank_hash_b58, executed_bank_hash_b58 ));
  }

  /* Copy out cost tracker fields before freezing */
  fd_replay_slot_completed_t * slot_info = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
  cost_tracker_snap( bank, slot_info );

  /* fetch identity balance infrequently and after set-identity. */
  slot_info->identity_balance = ULONG_MAX;
  if( FD_UNLIKELY( ctx->identity_dirty || bank->f.slot%4096UL==0UL ) ) {
    ctx->identity_dirty = 0;
    slot_info->identity_balance = fd_accdb_lamports( ctx->accdb, bank->accdb_fork_id, ctx->identity_pubkey->uc );
  }

  /* Mark the bank as frozen. */
  fd_block_id_ele_t const * block_id_ele = &ctx->block_id_arr[ bank->idx ];
  bank->f.block_id = block_id_ele->dmr;
  fd_banks_mark_bank_frozen( bank );
  bank->block_completed_nanos = fd_clock_tile_now( ctx->clock );

  /* Must be last so we can measure completion time correctly, even
     though we could technically do this before the hash cmp. */
  publish_slot_completed( ctx, stem, bank, 0, 0 /* is_leader */, execution_fees_pre_settle, priority_fees_pre_settle, footer );

  /* The footer's finalization cert can also finalize. */
  if( footer->has_fast_final_cert ) { try_advance_root( ctx, fd_block_id( footer->fast_final_cert.slot, footer->fast_final_cert.block_id.uc ) ); }
  else if( footer->has_final_cert ) { try_advance_root( ctx, fd_block_id( footer->final_cert.slot,      footer->notar_cert.block_id.uc      ) ); }

  /* If enabled, dump the block to a file and reset the dumping
     context state */
  if( FD_UNLIKELY( ctx->dump_proto_ctx && ctx->dump_proto_ctx->dump_block_to_pb ) ) {
    fd_dump_block_to_protobuf( ctx->block_dump_ctx, ctx->banks, bank, ctx->accdb, ctx->dump_proto_ctx, ctx->runtime_stack );
    fd_block_dump_context_reset( ctx->block_dump_ctx );
  }
  return 0;
}

/* Finishes a block whose footer tasks ran on exec tiles, once all of
   them have returned.  This updates the leader's vote account with the
   reward slices' summed leader credits and the bank hash.  Returns 1 if
   it marked the bank dead. */

static int
replay_block_end( fd_replay_tile_t *        ctx,
                  fd_stem_context_t *       stem,
                  fd_bank_t *               bank,
                  fd_block_footer_t const * footer,
                  ulong                     execution_fees_pre_settle,
                  ulong                     priority_fees_pre_settle ) {
  fd_replay_footer_end_t * end = ctx->footer_end + bank->idx;
  fd_runtime_block_footer_end( bank, ctx->accdb, ctx->footer_cache, &end->plan, end->leader_credits );
  return replay_block_complete( ctx, stem, bank, footer, execution_fees_pre_settle, priority_fees_pre_settle );
}

/* The last footer task back finishes and publishes the block, before
   sched can start its child. */

static void
replay_footer_task_done( fd_replay_tile_t *  ctx,
                         fd_stem_context_t * stem,
                         fd_bank_t *         bank ) {
  if( bank->footer_task_cnt || !ctx->footer_end[ bank->idx ].finalized || bank->state!=FD_BANK_STATE_REPLAYABLE || fd_sched_block_is_discarded( ctx->sched, bank->idx ) ) return;
  if( FD_UNLIKELY( replay_block_end( ctx, stem, bank, fd_sched_get_footer( ctx->sched, bank->idx ), bank->execution_fees_pre_settle, bank->priority_fees_pre_settle ) ) ) {
    fd_sched_block_abandon( ctx->sched, bank->idx, FD_SCHED_ABANDON_INVALID );
  }
}

/* Sends one footer cert of the bank to an exec tile as a cert verify
   task.  The bank holds a reference and counts the footer task until
   the tile reports back. */

static void
replay_cert_publish( fd_replay_tile_t *             ctx,
                     fd_stem_context_t *            stem,
                     fd_bank_t *                    bank,
                     fd_block_footer_cert_t const * cert,
                     uint                           tag,
                     ulong                          quorum,
                     ulong                          exec_idx ) {
  FD_TEST( ctx->shred_version && exec_idx<ctx->exec_cnt );
  ctx->cert_payload_sz[ exec_idx ] = fd_alpenglow_cert_payload( cert, tag, ctx->shred_version, ctx->cert_payload[ exec_idx ] );

  fd_bls_hash_t const * hm = fd_footer_cache_hash_query( ctx->footer_cache, ctx->cert_payload[ exec_idx ], ctx->cert_payload_sz[ exec_idx ] );

  fd_replay_out_link_t * exec_out = &ctx->exec_out[ exec_idx ];
  fd_execrp_cert_verify_msg_t * msg = fd_chunk_to_laddr( exec_out->mem, exec_out->chunk );
  msg->bank_idx      = bank->idx;
  msg->quorum        = quorum;
  msg->tag           = tag;
  msg->shred_version = ctx->shred_version;
  msg->has_hm        = !!hm;
  if( hm ) msg->hm   = *hm;
  *msg->cert         = *cert;

  bank->refcnt++;
  bank->footer_task_cnt++;

  task_timing_start( ctx, exec_idx, bank->idx, FD_EVENT_BLOCK_COMPLETED_EXEC_TASK_TIMING_TASK_TYPE_CERT_VERIFY, 1UL, NULL, 0UL, 0U );
  fd_stem_publish( stem, exec_out->idx, (FD_EXECRP_TT_CERT_VERIFY<<32) | exec_idx, exec_out->chunk, sizeof(fd_execrp_cert_verify_msg_t), 0UL, 0UL, 0UL );
  exec_out->chunk = fd_dcache_compact_next( exec_out->chunk, sizeof(*msg), exec_out->chunk0, exec_out->wmark );
}

/* Finishes a block at its BLOCK_END.  cert_disp_cnt of the footer's
   certs went out as cert verify tasks already.  Returns 1 if it marked
   the bank dead. */

static int
replay_block_finalize( fd_replay_tile_t *  ctx,
                       fd_stem_context_t * stem,
                       fd_bank_t *         bank,
                       ulong               cert_disp_cnt ) {
  bank->last_transaction_finished_nanos = fd_clock_tile_now( ctx->clock );

  /* Set poh hash in bank. */
  fd_hash_t * poh = fd_sched_get_poh( ctx->sched, bank->idx );
  bank->f.poh = *poh;

  /* Set shred count in bank. */
  bank->f.shred_cnt = fd_sched_get_shred_cnt( ctx->sched, bank->idx );

  ulong execution_fees_pre_settle = bank->f.execution_fees;
  ulong priority_fees_pre_settle  = bank->f.priority_fees;
  ulong tips_pre_settle           = bank->f.tips;

  fd_block_footer_t const * footer = NULL;
  footer = fd_sched_get_footer( ctx->sched, bank->idx );

  /* Revert to in-band hashing for the end-of-block writers (sysvars,
     fee settlement, incinerator, footer).  With the delta folded in,
     the bank's lthash covers every account as it currently is on this
     fork, so it is correct to subtract the current fork version on
     write.  An in-band block's lthash is complete as it is. */
  if( FD_LIKELY( bank->lthash_mode==FD_BANK_LTHASH_MODE_OOB_SKIP ) ) {
    fd_lthash_value_t * lthash = fd_bank_lthash_locking_modify( bank );
    fd_lthash_add( lthash, fd_sched_lthash_delta( ctx->sched, bank->idx ) );
    fd_bank_lthash_end_locking_modify( bank );
    bank->lthash_mode = FD_BANK_LTHASH_MODE_INBAND;
  } else {
    FD_TEST( bank->lthash_mode==FD_BANK_LTHASH_MODE_INBAND );
  }

  /* Capture and runtime diff runs verify every cert on this tile and
     finish the block serially, footer and all.  A block with no footer
     has nothing to fan out and finishes the same way.  The footer cache
     stays out of it while another bank's slices may be writing its
     memo. */
  if( FD_UNLIKELY( !footer || ctx->capture_ctx || ctx->report_runtime_diffs ) ) {
    if( FD_UNLIKELY( fd_runtime_block_execute_finalize( bank, ctx->accdb, ctx->capture_ctx, footer, ctx->shred_version, ctx->rewards_in_flight_cnt ? NULL : ctx->footer_cache ) ) ) goto bad_footer;
    if( FD_UNLIKELY( ctx->report_runtime_diffs ) ) replay_runtime_block_emit( ctx, bank, execution_fees_pre_settle, priority_fees_pre_settle, tips_pre_settle );
    return replay_block_complete( ctx, stem, bank, footer, execution_fees_pre_settle, priority_fees_pre_settle );
  }

  /* Footer certs not already out on exec tiles go to idle ones now.
     The rest verify here.  The footer's vote rewards go to the tiles
     still idle as slices, while this tile freezes the sysvars.  The
     fees settle after the slices, since the leader's collector may be a
     signer's vote account.  The bank fully completes on its last footer
     task done. */
  fd_block_footer_cert_t const * cert  [ FD_ALPENGLOW_FOOTER_CERT_MAX ];
  uint                           tag   [ FD_ALPENGLOW_FOOTER_CERT_MAX ];
  ulong                          quorum[ FD_ALPENGLOW_FOOTER_CERT_MAX ];
  ulong cnt = fd_alpenglow_footer_certs( footer, cert, tag, quorum );
  FD_TEST( cert_disp_cnt<=cnt );
  ulong tiles = fd_sched_footer_dispatch( ctx->sched, bank->idx, cnt-cert_disp_cnt );
  for( ; tiles; cert_disp_cnt++, tiles=fd_ulong_pop_lsb( tiles ) ) {
    replay_cert_publish( ctx, stem, bank, cert[ cert_disp_cnt ], tag[ cert_disp_cnt ], quorum[ cert_disp_cnt ], (ulong)fd_ulong_find_lsb( tiles ) );
  }

  bank->execution_fees_pre_settle = execution_fees_pre_settle;
  bank->priority_fees_pre_settle  = priority_fees_pre_settle;
  for( ulong i=cert_disp_cnt; i<cnt; i++ ) {
    if( FD_UNLIKELY( fd_alpenglow_cert_verify( bank, cert[ i ], tag[ i ], quorum[ i ], ctx->shred_version, ctx->footer_cache, NULL, NULL ) ) ) goto bad_footer;
  }

  fd_replay_footer_end_t * end = ctx->footer_end + bank->idx;
  if( FD_UNLIKELY( fd_runtime_block_footer_begin( bank, ctx->accdb, footer, &end->plan ) ) ) goto bad_footer;
  /* The footer cache memo has one slot per rank shared by every bank,
     and a slice keeps pointers into a slot until it has hashed the
     image there.  Slices of another bank, dead or not, may still be out
     on tiles, so this footer stays off the memo while any are. */
  end->plan.use_memo = !ctx->rewards_in_flight_cnt;
  if( FD_LIKELY( end->plan.has_reward || end->plan.has_final ) ) {
    ulong slice_tiles = fd_sched_footer_dispatch( ctx->sched, bank->idx, ULONG_MAX );
    ulong slice_cnt   = (ulong)fd_ulong_popcnt( slice_tiles );
    if( FD_UNLIKELY( !slice_cnt ) ) {
      /* No idle exec tile.  Run the one slice here. */
      fd_lthash_value_t delta[1];
      fd_lthash_zero( delta );
      if( FD_UNLIKELY( fd_alpenglow_rewards_apply_slice( bank, ctx->accdb, NULL, ctx->footer_cache, &end->plan, 0UL, 1UL, delta, &end->leader_credits ) ) ) goto bad_footer;
      fd_lthash_add( fd_bank_lthash_locking_modify( bank ), delta );
      fd_bank_lthash_end_locking_modify( bank );
    }
    for( ulong i=0UL; slice_tiles; i++, slice_tiles=fd_ulong_pop_lsb( slice_tiles ) ) {
      ulong t = (ulong)fd_ulong_find_lsb( slice_tiles );

      fd_replay_out_link_t * exec_out = &ctx->exec_out[ t ];
      fd_execrp_rewards_msg_t * msg = fd_chunk_to_laddr( exec_out->mem, exec_out->chunk );
      msg->bank_idx  = bank->idx;
      msg->slice_idx = i;
      msg->slice_cnt = slice_cnt;
      msg->plan      = end->plan;

      bank->refcnt++;

      task_timing_start( ctx, t, bank->idx, FD_EVENT_BLOCK_COMPLETED_EXEC_TASK_TIMING_TASK_TYPE_VOTE_REWARDS, 1UL, NULL, 0UL, 0U );
      fd_stem_publish( stem, exec_out->idx, (FD_EXECRP_TT_REWARDS<<32) | t, exec_out->chunk, sizeof(fd_execrp_rewards_msg_t), 0UL, 0UL, 0UL );
      exec_out->chunk = fd_dcache_compact_next( exec_out->chunk, sizeof(*msg), exec_out->chunk0, exec_out->wmark );
    }
    bank->footer_task_cnt      += slice_cnt;
    ctx->rewards_in_flight_cnt += slice_cnt;
  }
  fd_runtime_freeze_sysvars( bank, ctx->accdb, NULL );

  end->finalized = 1;
  if( FD_LIKELY( bank->footer_task_cnt ) ) return 0;
  return replay_block_end( ctx, stem, bank, footer, execution_fees_pre_settle, priority_fees_pre_settle );

bad_footer:
  mark_bank_dead( ctx, stem, bank->idx, FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_BAD_FOOTER, FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_NOT_ABANDONED, NULL );
  return 1;
}

static int
try_fini_leader( fd_replay_tile_t *  ctx,
                 fd_stem_context_t * stem ) {

  /* If we are leader, we can only unbecome the leader iff we have
     received the poh hash from the poh tile and block id from reasm.
     The block id entry is claimed for the leader slot in
     prepare_leader_bank, so a slot mismatch here means the claim
     discipline broke. */

  if( FD_LIKELY( !ctx->is_leader ) ) return 0;

  /* Certs skipped our window before LEADER confirmed its optimistic
     parent, so votor never sends that LEADER.  Pack holds the slot until
     the parent is confirmed: tell it to give the slot up.  The bank dies
     on the aborted slot ended that comes back. */

  if( FD_UNLIKELY( ctx->leader_parent_unconfirmed && ctx->leader_bank && ( ctx->votor_parent_ready_slot>ctx->leader_bank->f.slot ||
                     ( ctx->votor_final->slot!=ULONG_MAX && ctx->votor_final->slot>=ctx->leader_bank->f.slot ) ||
                     ( ctx->consensus_root_slot!=ULONG_MAX && ctx->consensus_root_slot>=ctx->leader_bank->f.slot ) ) ) ) {
    ctx->metrics.leader_window_superseded++;
    ctx->leader_parent_unconfirmed = 0;
    fd_replay_abandon_leader_t * msg = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
    msg->slot = ctx->leader_bank->f.slot;
    publish_replay_out( ctx, stem, REPLAY_SIG_ABANDON_LEADER, sizeof(fd_replay_abandon_leader_t) );
    return 1;
  }

  /* Certs skipped our window while it was switching parent, before the
     new bank was built, or a finalization or root settled past it, as
     above.  The new parent may never freeze, so don't wait for it:
     build nothing, and tell pack to give the slot up.  Pack still
     drains the old bank first, so motor sends the marker and its drain
     report releases the old bank as usual.  The aborted slot ended
     that follows finds no leader bank. */

  fd_votor_leader_t * sw = ctx->votor_leader_switch;
  if( FD_UNLIKELY( sw->slot!=ULONG_MAX &&
                   ( ctx->votor_parent_ready_slot>sw->slot ||
                     ( ctx->votor_final->slot!=ULONG_MAX && ctx->votor_final->slot>=sw->slot ) ||
                     ( ctx->consensus_root_slot!=ULONG_MAX && ctx->consensus_root_slot>=sw->slot ) ) ) ) {
    FD_TEST( !ctx->leader_bank );
    ctx->metrics.leader_window_superseded++;
    fd_replay_abandon_leader_t * msg = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
    msg->slot = sw->slot;
    publish_replay_out( ctx, stem, REPLAY_SIG_ABANDON_LEADER, sizeof(fd_replay_abandon_leader_t) );
    sw->slot = ULONG_MAX;
    return 1;
  }

  if( !ctx->recv_poh ) return 0;

  /* The consensus root only advances through FROZEN banks and the
     leader bank is frozen only below, so a root at or past our slot
     can never include the leader bank.

     We can't include votor-only messages, because it's possible our
     block was retransmitted but replay hasn't processed the FEC yet
     (due to bespoke repair <=> replay concurrency).  */

  if( FD_UNLIKELY( !ctx->block_id_arr[ ctx->leader_bank->idx ].block_id_seen &&
                   ctx->consensus_root_slot!=ULONG_MAX &&
                   ctx->consensus_root_slot>=ctx->leader_bank->f.slot ) ) {
    ulong bank_idx = ctx->leader_bank->idx;
    metrics_trigger( ctx, FD_METRICS_SAMPLE_REASON_LEADER_END, ctx->leader_bank->f.slot );
    ctx->leader_bank->refcnt--;
    ctx->leader_bank               = NULL;
    ctx->recv_poh                  = 0;
    ctx->is_leader                 = 0;
    ctx->leader_parent_unconfirmed = 0;
    mark_bank_dead( ctx, stem, bank_idx, FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_NOT_DEAD, FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_PRUNED, NULL );
    return 1;
  }

  if( !ctx->block_id_arr[ ctx->leader_bank->idx ].block_id_seen ) return 0;
  FD_TEST( ctx->block_id_arr[ ctx->leader_bank->idx ].slot==ctx->leader_bank->f.slot );

  ulong curr_slot = ctx->leader_bank->f.slot;

  ulong execution_fees_pre_settle;
  ulong priority_fees_pre_settle;
  ulong tips_pre_settle;

  /* Already finalized above, when the footer was published. */

  execution_fees_pre_settle = ctx->leader_execution_fees;
  priority_fees_pre_settle  = ctx->leader_priority_fees;
  tips_pre_settle           = ctx->leader_tips;

  ctx->leader_bank->f.shred_cnt = (ulong)ctx->block_id_arr[ ctx->leader_bank->idx ].fec_cnt*FD_FEC_SHRED_CNT;

  if( FD_UNLIKELY( ctx->report_runtime_diffs ) ) replay_runtime_block_emit( ctx, ctx->leader_bank, execution_fees_pre_settle, priority_fees_pre_settle, tips_pre_settle );

  fd_replay_slot_completed_t * slot_info = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
  cost_tracker_snap( ctx->leader_bank, slot_info );
  slot_info->identity_balance = ULONG_MAX;
  if( FD_UNLIKELY( ctx->identity_dirty || curr_slot%4096UL==0UL ) ) {
    ctx->identity_dirty         = 0;
    slot_info->identity_balance = fd_accdb_lamports( ctx->accdb, ctx->leader_bank->accdb_fork_id, ctx->identity_pubkey->uc );
  }

  ctx->leader_bank->f.block_id = ctx->block_id_arr[ ctx->leader_bank->idx ].dmr;
  fd_banks_mark_bank_frozen( ctx->leader_bank );
  ctx->leader_bank->block_completed_nanos = fd_clock_tile_now( ctx->clock );

  publish_slot_completed( ctx, stem, ctx->leader_bank, 0, 1 /* is_leader */, execution_fees_pre_settle, priority_fees_pre_settle, ctx->leader_footer );

  /* The reference on the bank is finally no longer needed. */
  ctx->leader_bank->refcnt--;

  fd_bank_t * completed = ctx->leader_bank;

  /* We are no longer leader so we can clear the bank index we use for
     being the leader. */
  ctx->leader_bank = NULL;
  ctx->recv_poh    = 0;
  ctx->is_leader   = 0;
  FD_CHECK_CRIT( !ctx->leader_parent_unconfirmed, "invariant violation: pack ended a slot on an unconfirmed parent" );

  if( FD_UNLIKELY( ctx->next_leader_slot==ULONG_MAX && (curr_slot+1UL)%FD_VOTOR_SLOTS_PER_WINDOW ) ) {
    *ctx->votor_leader = (fd_votor_leader_t){
      .slot            = curr_slot+1UL,
      .parent_slot     = curr_slot,
      .parent_block_id = ctx->block_id_arr[ completed->idx ].dmr,
      .parent_ready_ns = ctx->leader_window_start_ns
    };
    ctx->next_leader_slot = curr_slot+1UL;
    if( try_become_leader( ctx, stem, FD_METRICS_SAMPLE_REASON_LEADER_END_START, curr_slot ) ) return 1;
  }

  metrics_trigger( ctx, FD_METRICS_SAMPLE_REASON_LEADER_END, curr_slot );
  return 1;
}

static void
publish_root_advanced( fd_replay_tile_t *  ctx,
                       fd_stem_context_t * stem,
                       fd_bank_t *         bank ) {

  /* If the new consensus root is in the next epoch from the one the
     replay tile currently holds, send the next epoch's leader schedule.
     We can't use the new root's parent slot safely here. */
  if( FD_UNLIKELY( bank->f.epoch>fd_slot_to_epoch( &bank->f.epoch_schedule, ctx->notified_root_slot, NULL ) ) ) {
    fd_runtime_update_next_leaders( bank, ctx->runtime_stack );
    publish_epoch_info( ctx, stem, bank, 1 );
  }

  if( ctx->rpc_enabled ) {
    bank->refcnt++;
    FD_LOG_DEBUG(( "bank (idx=%lu, slot=%lu) refcnt incremented to %lu for rpc", bank->idx, bank->f.slot, bank->refcnt ));

    /* Under Alpenglow Agave treats a rooted bank as both confirmed
       and finalized.  The rpc tile holds an independent reference for
       each alias. */
    bank->refcnt++;
    FD_LOG_DEBUG(( "bank (idx=%lu, slot=%lu) refcnt incremented to %lu for rpc (confirmed alias)", bank->idx, bank->f.slot, bank->refcnt ));
  }

  if( FD_UNLIKELY( ctx->dragon_enabled ) ) {
    dragon_grant_all( ctx, bank, stem );
    FD_LOG_DEBUG(( "bank (idx=%lu, slot=%lu) refcnt incremented to %lu for dragon", bank->idx, bank->f.slot, bank->refcnt ));
  }

  /* Increment the reference count on the consensus root bank to account
     for the number of resolv tiles that are waiting on it. */
  bank->refcnt += ctx->resolv_tile_cnt;
  FD_LOG_DEBUG(( "bank (idx=%lu, slot=%lu) refcnt incremented to %lu for resolv", bank->idx, bank->f.slot, bank->refcnt ));

  fd_replay_root_advanced_t * msg = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
  /* f.* first: gcc 11 SLP otherwise materialises the 27 KB idx..f.slot gap element-wise */
  msg->slot      = bank->f.slot;
  msg->bank_hash = bank->f.bank_hash;
  msg->block_id  = bank->f.block_id;
  msg->bank_idx  = bank->idx;
  msg->bank_seq  = bank->bank_seq;

  publish_replay_out( ctx, stem, REPLAY_SIG_ROOT_ADVANCED, sizeof(fd_replay_root_advanced_t) );

  /* Drop every FEC set below the new root from the store. */

  fd_store_publish( ctx->store, ctx->map_join, bank->f.slot );
}

/* publish_boot_slot announces the snapshot slot, which the validator
   did not replay, as completed and rooted. */

static void
publish_boot_slot( fd_replay_tile_t *  ctx,
                   fd_stem_context_t * stem,
                   fd_bank_t *         bank ) {
  fd_replay_slot_completed_t * slot_info = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
  cost_tracker_snap( bank, slot_info );
  slot_info->identity_balance = fd_accdb_lamports( ctx->accdb, bank->accdb_fork_id, ctx->identity_pubkey->uc );

  fd_block_footer_t footer = { .bank_hash = bank->f.bank_hash }; /* dummy footer for the snapshot slot */
  publish_slot_completed( ctx, stem, bank, 1, 0 /* is_leader */, 0, 0, &footer );
  publish_root_advanced( ctx, stem, bank );
}

/* Determine the default slot params to use for slots where no
   reduce_slot_time feature gate is in effect.  This is important for
   the inflation calculations, which use the slot times for historical
   slots as input.  Therefore we need the same semantics as Agave, even
   after the reduce_slot_time feature gates are active.
   https://github.com/anza-xyz/agave/blob/4f8937b9568f7672ce0edcf67501666a95df015b/runtime/src/bank.rs#L2919-L2942 */
static fd_slot_params_t
restore_default_slot_params( fd_bank_t const *    bank,
                             fd_genesis_t const * genesis ) {
  fd_slot_params_t genesis_params = fd_slot_params_from_genesis( genesis );

  /* A reduction is effective if any reduce_slot_time gate with a slot
     time no greater than the genesis slot time is effective.
     https://github.com/anza-xyz/agave/blob/4f8937b9568f7672ce0edcf67501666a95df015b/runtime/src/slot_params.rs#L332-L349 */
  int reduction_effective = fd_slot_params_any_reduction_effective( &bank->f.features,
                                                                    &bank->f.epoch_schedule,
                                                                    bank->f.slot,
                                                                    genesis_params.ns_per_slot );

  /* If a reduction is effective, the restored bank's slot params no
     longer describe the pre-reduction slots, so use the genesis slot
     params as the default. */
  if( reduction_effective ) return genesis_params;

  /* If a reduction is not effective, use the slot params from the
     manifest.  These may differ from genesis for values changed by
     older feature gates (e.g. hashes_per_tick). */
  return bank->f.slot_params;
}

/* refresh_vote_account_staked recomputes vote_account_staked from the
   root stake delegations and seeds vote_account_inadmissible if stake
   effective in the root's epoch was not admitted at its boundary.
   Admitted implies staked, so only a non-admitted vote account pays
   for the scan.  Called at boot and when the root crosses an epoch. */

static void
refresh_vote_account_staked( fd_replay_tile_t * ctx,
                             fd_bank_t *        bank ) {
  fd_node_info_t node_info[1]; fd_node_info_read( node_info, ctx->node_info );
  fd_pubkey_t const * vote_key = &node_info->vote_account;
  int has_vote_key = !fd_pubkey_check_zero( vote_key );
  int admitted     = has_vote_key && fd_vote_stakes_query_t_1( fd_bank_vote_stakes( bank ), bank->vote_stakes_fork_id, vote_key, NULL );
  ctx->vote_account_staked = admitted;
  if( FD_LIKELY( admitted || !has_vote_key ) ) return;

  uchar                      stake_history_data[ FD_SYSVAR_STAKE_HISTORY_BINCODE_SZ ];
  fd_stake_history_t         stake_history_[1];
  fd_stake_history_t const * stake_history = fd_sysvar_stake_history_read( ctx->accdb, bank->accdb_fork_id, stake_history_data, stake_history_ );
  fd_stake_history_entry_t   status        = fd_stake_delegations_vote_account_status(
      fd_banks_stake_delegations_root_query( ctx->banks ), vote_key, bank->f.epoch, stake_history,
      &bank->f.warmup_cooldown_rate_epoch );
  ctx->vote_account_staked       = status.effective || status.activating;
  ctx->vote_account_inadmissible = !!status.effective;
}

static void
init_after_snapshot( fd_replay_tile_t *  ctx,
                     fd_stem_context_t * stem ) {
  /* snapin built the root stake delegations while writing the accounts
     db index.  Refresh finalizes them in memory. */
  fd_bank_t * bank = fd_banks_bank_query( ctx->banks, FD_REPLAY_BOOT_BANK_IDX );
  if( FD_UNLIKELY( !bank ) ) {
    FD_LOG_CRIT(( "invariant violation: replay bank is NULL at bank index %lu", FD_REPLAY_BOOT_BANK_IDX ));
  }

  char const * one_offs[ 16UL ];
  for( ulong i=0UL; i<ctx->enable_features_cnt; i++ ) one_offs[ i ] = ctx->enable_features[ i ];
  fd_features_enable_one_offs( &bank->f.features, one_offs, (uint)ctx->enable_features_cnt, 0UL );
  FD_CHECK_CRIT( FD_FEATURE_ACTIVE_BANK( bank, alpenglow ), "alpenglow feature is not active" );
  bank->f.alpenglow_migration_slot = fd_alpenglow_migration_slot( bank, ctx->accdb );

  /* Set slot params based on the feature gates in the snapshot,
     and assert that these are consistent with the values from the
     manifest. These assertions match Agave:
     https://github.com/anza-xyz/agave/blob/v4.2/runtime/src/bank.rs#L4839-L4869 */
  fd_slot_params_t manifest_params = bank->f.slot_params;
  bank->f.slot_params_default      = restore_default_slot_params( bank, ctx->genesis );
  bank->f.slot_params              = fd_slot_params_at_slot( bank, bank->f.slot );
  FD_TEST( bank->f.slot_params.ns_per_slot    == manifest_params.ns_per_slot  );
  FD_TEST( bank->f.slot_params.slots_per_year == manifest_params.slots_per_year );

  fd_runtime_update_next_leaders( bank, ctx->runtime_stack );
  fd_runtime_update_leaders( bank, ctx->runtime_stack );

  /* Publish the current and next epochs at boot.  Normal epoch
     transitions publish the next epoch only. */
  publish_epoch_info( ctx, stem, bank, 0 );
  publish_epoch_info( ctx, stem, bank, 1 );
  fd_pubkey_t const * leader = fd_multi_epoch_leaders_get_leader_for_slot( ctx->mleaders, bank->f.slot );
  FD_TEST( leader );
  bank->leader = *leader;

  /* Agave asserts that the manifest leader_id matches the computed slot
     leader.  At slot 0, Agave uses the highest staked node instead.
     https://github.com/anza-xyz/agave/blob/v4.2.0/runtime/src/bank.rs#L2056-L2082 */
  if( FD_UNLIKELY( bank->f.slot && !fd_pubkey_eq( leader, &ctx->manifest_leader_id ) ) ) {
    FD_BASE58_ENCODE_32_BYTES( ctx->manifest_leader_id.uc, manifest_b58 );
    FD_BASE58_ENCODE_32_BYTES( leader->uc,                 computed_b58 );
    FD_LOG_ERR(( "invalid snapshot: leader_id %s does not match computed slot leader %s at slot %lu",
                 manifest_b58, computed_b58, bank->f.slot ));
  }

  fd_progcache_reset( ctx->progcache );
  bank->progcache_fork_id = fd_progcache_fork_id_initial();

  bank->f.warmup_cooldown_rate_epoch = fd_slot_to_epoch( &bank->f.epoch_schedule, bank->f.features.reduce_stake_warmup_cooldown, NULL );
  fd_stake_delegations_t * root_delegations = fd_banks_stake_delegations_root_query( ctx->banks );
  uchar              stake_history_data[ FD_SYSVAR_STAKE_HISTORY_BINCODE_SZ ];
  fd_stake_history_t stake_history_[1];
  fd_stake_history_t const * stake_history = fd_sysvar_stake_history_read( ctx->accdb, bank->accdb_fork_id, stake_history_data, stake_history_ );
  fd_sysvar_epoch_rewards_t epoch_rewards[1];
  int in_epoch_rewards_period =
      !!fd_sysvar_epoch_rewards_read( ctx->accdb, bank->accdb_fork_id, epoch_rewards ) && epoch_rewards->active;
  fd_stake_delegations_refresh(
      root_delegations,
      bank->f.epoch,
      stake_history, /* may be NULL */
      &bank->f.warmup_cooldown_rate_epoch,
      FD_FEATURE_ACTIVE_BANK( bank, remove_inactive_stakes ),
      in_epoch_rewards_period );
  fd_stake_history_entry_t totals = fd_stake_delegations_totals( root_delegations );
  bank->f.total_effective_stake    = totals.effective;
  bank->f.total_activating_stake   = totals.activating;
  bank->f.total_deactivating_stake = totals.deactivating;

  /* Emit the stake-delegations boot baseline from the finalized root
     cache (snapshot accepted and refreshed, or genesis loaded), so the
     rows match the post-reconciliation cache rather than the raw
     account stream. */
  if( FD_UNLIKELY( ctx->report_runtime_diffs ) ) {
    fd_stake_delegations_iter_t iter_[1];
    for( fd_stake_delegations_iter_t * iter = fd_stake_delegations_iter_init( iter_, root_delegations );
         !fd_stake_delegations_iter_done( iter );
         fd_stake_delegations_iter_next( iter ) ) {
      fd_stake_delegation_t const * d = fd_stake_delegations_iter_ele( iter );
      ulong ae = d->activation_epoch  ==(ushort)USHORT_MAX ? ULONG_MAX : (ulong)d->activation_epoch;
      ulong de = d->deactivation_epoch==(ushort)USHORT_MAX ? ULONG_MAX : (ulong)d->deactivation_epoch;
      fd_event_runtime_stake_delegation_bootup_emit( bank->f.slot, bank->f.epoch, d->stake_account.uc,
                                                     d->vote_account.uc, d->stake, ae, de, d->credits_observed );
    }
  }

  fd_vote_stakes_refresh( fd_bank_vote_stakes( bank ), bank->vote_stakes_fork_id, ctx->accdb, bank->accdb_fork_id );

  refresh_vote_account_staked( ctx, bank );

  /* After both snapshots have been loaded in, we can determine if we should
     start distributing rewards. */

  fd_rewards_recalculate_partitioned_rewards( bank, ctx->accdb, ctx->runtime_stack, ctx->capture_ctx );

  /* Signals fd_startup_gate */
  FD_MGAUGE_SET( REPLAY, IS_RUNTIME_LOADED, 1UL );
  metrics_trigger( ctx, FD_METRICS_SAMPLE_REASON_REPLAY_READY, bank->f.slot );
}

static ulong
enforce_nanosecond_clock_bounds( fd_replay_tile_t * ctx,
                                 fd_bank_t *        bank,
                                 ulong              now_nanos ) {
  long lo, hi;
  fd_alpenglow_producer_time_bounds( bank, ctx->accdb, &lo, &hi );
  return (ulong)fd_long_max( lo, fd_long_min( hi, (long)fd_ulong_min( now_nanos, (ulong)LONG_MAX ) ) );
}

/* prepare_update_parent switches our optimistic slot to the parent LEADER
   named.  Pack stops and drains the old bank; the old bank is marked
   dead quietly.  It keeps its leader refcount and cost tracker pin;
   execle may still read both, until we are sure execles are drained.
   Until the new bank is prepared, is_leader is set with no leader_bank,
   and votor_leader_switch holds the slot and its new parent.
   votor_leader is left alone: a LEADER for a later window can arrive
   while this slot switches. */

static void
prepare_update_parent( fd_replay_tile_t *        ctx,
                       fd_stem_context_t *       stem,
                       fd_votor_leader_t const * leader ) {
  fd_bank_t * old = ctx->leader_bank;
  FD_LOG_NOTICE(( "slot %lu: ParentReady names parent slot %lu, not the optimistic parent slot %lu, switching parent", leader->slot, leader->parent_slot, ctx->votor_leader->parent_slot ));

  /* Like Agave's, the block timer restarts from ParentReady. */
  long now         = fd_clock_tile_now( ctx->clock );
  long slot_end_ns = leader->parent_ready_ns
                   + (long)( ( leader->slot%FD_VOTOR_SLOTS_PER_WINDOW+1UL )*old->f.slot_params.ns_per_slot )
                   - (long)FD_TARGET_SLOT_ADJUSTMENT_NS - FD_TIME_TO_COMPLETE_BROADCAST_NS;

  fd_replay_update_parent_t * msg = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
  msg->slot        = leader->slot;
  msg->parent_slot = leader->parent_slot;
  memcpy( msg->parent_dmr, leader->parent_block_id.uc, sizeof(fd_hash_t) );
  msg->slot_end_ns = fd_long_max( slot_end_ns, now );
  publish_replay_out( ctx, stem, REPLAY_SIG_UPDATE_PARENT, sizeof(fd_replay_update_parent_t) );

  FD_TEST( !ctx->recv_poh );
  ctx->leader_bank               = NULL;
  ctx->leader_parent_unconfirmed = 0;
  ctx->leader_window_start_ns    = leader->parent_ready_ns; /* the rest of the window chains from ParentReady */
  *ctx->votor_leader_switch      =*leader;
  ctx->reset_slot                = leader->parent_slot;
  ctx->leader_stats.pack_end_reason = FD_PACK_END_SLOT_REASON_REPARENTED; /* the old bank's row */
  mark_bank_dead( ctx, stem, old->idx, FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_NOT_DEAD, FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_REPARENTED, NULL );
}

/* try_update_parent_bank builds the new leader bank of a slot that
   switched parent, on votor_leader_switch's parent: it must be frozen and a
   bank must be free.  It does not need to wait for the old bank to
   drain: pack holds the new bank's microblocks back until then.
   Returns 1 if it published, which ends the switch. */

static int
try_update_parent_bank( fd_replay_tile_t *  ctx,
                        fd_stem_context_t * stem ) {
  fd_votor_leader_t const * switch_parent = ctx->votor_leader_switch;
  if( FD_LIKELY( switch_parent->slot==ULONG_MAX ) ) return 0;
  FD_TEST( ctx->is_leader && !ctx->leader_bank );

  /* Certs skipped our window: try_fini_leader gives the slot up
     instead, even if the new parent is frozen. */
  if( FD_UNLIKELY( ctx->votor_parent_ready_slot>switch_parent->slot ||
                   ( ctx->votor_final->slot!=ULONG_MAX && ctx->votor_final->slot>=switch_parent->slot ) ||
                   ( ctx->consensus_root_slot!=ULONG_MAX && ctx->consensus_root_slot>=switch_parent->slot ) ) ) return 0;

  fd_block_id_t       parent_key = fd_block_id( switch_parent->parent_slot, switch_parent->parent_block_id.uc );
  fd_block_id_ele_t * parent_ele = fd_block_id_map_ele_query( ctx->block_id_map, &parent_key, NULL, ctx->block_id_arr );
  if( FD_UNLIKELY( !parent_ele ) ) return 0;
  fd_bank_t * parent = fd_banks_bank_query( ctx->banks, fd_block_id_ele_get_idx( ctx->block_id_arr, parent_ele ) );
  if( FD_UNLIKELY( !parent || parent->bank_seq!=parent_ele->bank_seq || parent->state!=FD_BANK_STATE_FROZEN ) ) return 0;
  if( FD_UNLIKELY( !fd_banks_can_start_bank( ctx->banks ) ) ) return 0;

  ulong slot      = switch_parent->slot;
  long  now_nanos = fd_clock_epoch_y( ctx->clock->epoch, fd_tickcount() );
  FD_LOG_INFO(( "slot %lu: switching parent, new leader bank on parent slot %lu", slot, switch_parent->parent_slot ));

  /* Pack takes the prefix's bytes off the new bank's byte budget. */
  fd_replay_update_parent_bank_t * msg = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
  prepare_leader_bank( ctx, parent, parent_ele, slot, now_nanos, ctx->leader_window_start_ns, msg );
  msg->slot_start_ns = ctx->leader_stats.leader_slot_start_nanos; /* the slot keeps its start */
  publish_replay_out( ctx, stem, REPLAY_SIG_UPDATE_PARENT_BANK, sizeof(fd_replay_update_parent_bank_t) );
  ctx->votor_leader_switch->slot = ULONG_MAX;
  return 1;
}

static void
process_motor_done( fd_replay_tile_t *                 ctx,
                    fd_stem_context_t *                stem,
                    fd_poh_leader_slot_ended_t const * slot_ended ) {

  FD_TEST( ctx->is_booted );
  FD_TEST( ctx->is_leader );

  FD_TEST( ctx->highwater_leader_slot>=slot_ended->slot );
  FD_TEST( ctx->next_leader_slot>ctx->highwater_leader_slot );

  if( FD_LIKELY( ctx->leader_stats.slot==slot_ended->slot ) ) {
    ctx->leader_stats.microblock_count = slot_ended->microblock_count;
    ctx->leader_stats.pack_block_cost  = slot_ended->pack_block_cost;
    ctx->leader_stats.pack_data_bytes  = slot_ended->pack_data_bytes;
    ctx->leader_stats.bundle_txn_count = slot_ended->bundle_txn_count;
    ctx->leader_stats.pack_end_reason  = slot_ended->pack_end_reason;
    ctx->leader_stats.pack_start_nanos = slot_ended->pack_start_ns;
    ctx->leader_stats.pack_end_nanos   = slot_ended->pack_end_ns;
    ctx->leader_stats.timing_table_idx = slot_ended->timing_table_idx;
  }

  /* The slot was given up while it switched parent, before its new
     bank (see try_fini_leader).  The old bank went with the drain
     report, so there is no bank left. */
  if( FD_UNLIKELY( !ctx->leader_bank ) ) {
    FD_TEST( !slot_ended->completed && ctx->votor_leader_switch->slot==ULONG_MAX );
    metrics_trigger( ctx, FD_METRICS_SAMPLE_REASON_LEADER_END, slot_ended->slot );
    ctx->recv_poh  = 0;
    ctx->is_leader = 0;
    return;
  }

  /* unpin when we know leader bank done executing txns */
  fd_cost_tracker_store_unpin( fd_bank_cost_tracker( ctx->leader_bank ), ctx->leader_bank->cost_tracker_fork_id );

  if( FD_UNLIKELY( !slot_ended->completed ) ) {
    /* The leader slot was aborted by a reset mid-production.  The
       block-complete entry was never emitted, so no slot-complete FEC
       (and thus no block id) will ever arrive. */
    ulong bank_idx = ctx->leader_bank->idx;
    metrics_trigger( ctx, FD_METRICS_SAMPLE_REASON_LEADER_END, slot_ended->slot );
    ctx->leader_bank->refcnt--;
    ctx->leader_bank = NULL;
    ctx->recv_poh    = 0;
    ctx->is_leader   = 0;
    mark_bank_dead( ctx, stem, bank_idx, FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_NOT_DEAD, FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_RESET, NULL );
    return;
  }

  /* Update the poh hash in the bank.  We will want to maintain a refcnt
     on the bank until we have received the block id for the block after
     it has been shredded. */

  memcpy( &ctx->leader_bank->f.poh, slot_ended->blockhash, sizeof(fd_hash_t) );

  ctx->recv_poh = 1;

  ctx->leader_bank->last_transaction_finished_nanos = fd_clock_tile_now( ctx->clock );
  fd_sched_block_add_done( ctx->sched, ctx->leader_bank->idx, ctx->leader_bank->parent_idx, ctx->leader_bank->f.slot );

  /* cache fees before runtime zeros */

  ctx->leader_execution_fees = ctx->leader_bank->f.execution_fees;
  ctx->leader_priority_fees  = ctx->leader_bank->f.priority_fees;
  ctx->leader_tips           = ctx->leader_bank->f.tips;

  fd_block_footer_t * footer = ctx->leader_footer;
  fd_memset( footer, 0, sizeof(fd_block_footer_t) );
  footer->block_producer_time_nanos = enforce_nanosecond_clock_bounds( ctx, ctx->leader_bank, (ulong)fd_clock_tile_now( ctx->clock ) );
  footer->user_agent_len = ctx->leader_user_agent_len;
  fd_memcpy( footer->user_agent, ctx->leader_user_agent, ctx->leader_user_agent_len );

  ulong migration_slot = fd_alpenglow_migration_slot( ctx->leader_bank, ctx->accdb );
  construct_footer_certs( ctx, ctx->leader_bank->f.slot, migration_slot, footer );

  /* The block goes out regardless: the certs are already committed to
     the bank hash, so there is nothing left to fall back to. */
  /* The footer cache stays out of this while another bank's slices may
     be writing its memo. */
  if( FD_UNLIKELY( fd_runtime_block_execute_finalize( ctx->leader_bank, ctx->accdb, ctx->capture_ctx, footer, ctx->shred_version, ctx->rewards_in_flight_cnt ? NULL : ctx->footer_cache ) ) ) {
    FD_LOG_WARNING(( "slot %lu: our own block footer certs did not apply; the block we produce will be dead to the cluster", ctx->leader_bank->f.slot ));
  }
  footer->bank_hash = ctx->leader_bank->f.bank_hash;

  publish_leader_footer( ctx, stem, ctx->leader_bank->f.slot, footer );
}

static void
boot_genesis( fd_replay_tile_t *        ctx,
              fd_stem_context_t *       stem,
              fd_genesis_meta_t const * meta ) {

  if( FD_UNLIKELY( ctx->wfs_enabled ) ) {
    FD_LOG_ERR(( "wait_for_supermajority is enabled but the validator is booting from genesis. "
                 "Remove [consensus.wait_for_supermajority_at_slot] and "
                 "[consensus.wait_for_supermajority_with_bank_hash] configuration and restart." ));
  }

  /* Firedancer only boots Alpenglow clusters from genesis.  The
     genesis certificate certifies slot 0 with a zero block id. */
  fd_memset( &ctx->initial_block_id, 0, sizeof(fd_hash_t) );

  ctx->caught_up = 1;
  FD_MGAUGE_SET( REPLAY, IS_CAUGHT_UP, 1UL );
  metrics_trigger( ctx, FD_METRICS_SAMPLE_REASON_CAUGHT_UP, 0UL );

  ctx->hard_fork_cnt = 0UL;

  uchar const * genesis_blob = (uchar const *)( meta+1 );
  FD_TEST( meta->bootstrap && meta->has_lthash );
  FD_TEST( fd_genesis_parse( ctx->genesis, genesis_blob, meta->blob_sz ) );

  fd_bank_t * bank = fd_banks_init_bank( ctx->banks );
  FD_TEST( bank );
  bank->f.slot = 0UL;
  FD_TEST( bank->idx==FD_REPLAY_BOOT_BANK_IDX );

  FD_TEST( meta->accdb_root.val!=USHORT_MAX );
  bank->accdb_fork_id = meta->accdb_root;
  bank->parent_accdb_fork_id = bank->accdb_fork_id;

  fd_runtime_read_genesis( ctx->banks, bank, ctx->accdb, NULL, &meta->genesis_hash, &meta->lthash, ctx->genesis, genesis_blob, ctx->runtime_stack );
  FD_TEST( fd_sysvar_cache_validate( bank, ctx->accdb ) );

  fd_txncache_reset( ctx->txncache );
  bank->txncache_fork_id  = fd_txncache_attach_child ( ctx->txncache, (fd_txncache_fork_id_t){USHORT_MAX} );

  fd_hash_t const * block_hash = fd_blockhashes_peek_last_hash( &bank->f.block_hash_queue );
  fd_txncache_finalize_fork( ctx->txncache, bank->txncache_fork_id, 0UL, block_hash->uc );

  init_after_snapshot( ctx, stem );

  ctx->published_root_slot = 0UL;
  fd_sched_block_add_done( ctx->sched, bank->idx, ULONG_MAX, 0UL );

  ctx->consensus_root          = ctx->initial_block_id;
  ctx->consensus_root_slot     = 0UL;
  ctx->finalized_block_id_lo   = fd_block_id( 0UL, ctx->initial_block_id.uc );
  ctx->finalized_block_id_hi   = ctx->finalized_block_id_lo;
  ctx->notified_root           = ctx->initial_block_id;
  ctx->notified_root_slot      = 0UL;
  ctx->notified_root_bank      = bank;
  ctx->published_root_slot     = 0UL;
  ctx->published_root_bank_idx = 0UL;
  if( FD_UNLIKELY( ctx->snapmk.full_interval_blocks ) ) {
    ulong interval = ctx->snapmk.full_interval_blocks;
    ctx->snapmk.next_full_block_height = ((bank->f.block_height/interval)+1UL)*interval;
  }
  if( FD_UNLIKELY( ctx->snapmk.incremental_interval_blocks ) ) {
    ulong interval = ctx->snapmk.incremental_interval_blocks;
    ctx->snapmk.next_incremental_block_height = ((bank->f.block_height/interval)+1UL)*interval;
  }

  ctx->reset_slot      = 0UL;
  ctx->epoch_end_slot  = 0UL;
  ctx->slots_per_epoch = 0UL;
  ctx->ns_per_slot     = 0UL;

  ctx->has_cluster_type = 1;

  ctx->is_booted = 1;

  fd_hash_t initial_block_id = ctx->initial_block_id;

  fd_block_id_ele_t * block_id_ele = &ctx->block_id_arr[ 0 ];
  block_id_ele->latest_mr      = initial_block_id;
  block_id_ele->dmr            = initial_block_id;
  block_id_ele->slot           = 0UL;
  block_id_ele->bank_seq       = bank->bank_seq;
  block_id_ele->block_id_seen  = 1;
  block_id_ele->latest_fec_idx = 0U;
  block_id_ele->block_info     = fd_block_id( 0UL, initial_block_id.uc );
  bank->f.block_id             = initial_block_id;
  FD_TEST( fd_block_id_map_ele_insert( ctx->block_id_map, block_id_ele, ctx->block_id_arr ) );

  fd_replay_slot_completed_t * slot_info = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
  cost_tracker_snap( bank, slot_info );

  slot_info->identity_balance = fd_accdb_lamports( ctx->accdb, bank->accdb_fork_id, ctx->identity_pubkey->uc );

  FD_LOG_INFO(( "replay ready at slot %lu (%.3f s after snapshot done, %.3f s since boot)",
                0UL, 0.0, (double)(fd_log_wallclock()-ctx->boot_timestamp_nanos)/1e9 ));

  fd_block_footer_t footer = { .bank_hash = bank->f.bank_hash  }; /* dummy footer for genesis slot */
  publish_slot_completed( ctx, stem, bank, 1, 0 /* is_leader */, 0, 0, &footer );
  publish_root_advanced( ctx, stem, bank );

}

static inline void
maybe_verify_cluster_type( fd_replay_tile_t * ctx ) {
  if( FD_UNLIKELY( !ctx->has_cluster_type || !ctx->has_genesis_hash ) ) {
    return;
  }

  FD_BASE58_ENCODE_32_BYTES( ctx->genesis_hash->uc, hash_cstr );
  ulong cluster = fd_genesis_cluster_identify( hash_cstr );
  /* Map pyth-related clusters to unknown. */
  switch( cluster ) {
    case FD_CLUSTER_PYTHNET:
    case FD_CLUSTER_PYTHTEST:
      cluster = FD_CLUSTER_UNKNOWN;
  }

  if( FD_UNLIKELY( cluster!=ctx->cluster_type ) ) {
    FD_LOG_ERR(( "Your genesis.bin file at `%s` has a genesis hash of `%s` which means the cluster is %s "
                 "but the snapshot you loaded is for a different cluster %s. If you are trying to join the "
                 "%s cluster, you can delete the genesis.bin file and restart the node to download the correct "
                 "genesis file automatically.",
                 ctx->genesis_path,
                 hash_cstr,
                 fd_genesis_cluster_name( cluster ),
                 fd_genesis_cluster_name( ctx->cluster_type ),
                 fd_genesis_cluster_name( cluster ) ));
  }
}

static void
on_snapshot_message( fd_replay_tile_t *  ctx,
                     fd_stem_context_t * stem,
                     ulong               in_idx,
                     ulong               chunk,
                     ulong               sig ) {
  ulong msg = fd_ssmsg_sig_message( sig );
  if( FD_LIKELY( msg==FD_SSMSG_DONE ) ) {
    long snapshot_done_nanos = fd_log_wallclock();

    /* An end of message notification indicates the snapshot is loaded.
       Replay is able to start executing from this point onwards. */
    /* TODO: replay should finish booting. Could make replay a
       state machine and set the state here accordingly. */
    ctx->is_booted = 1;

    fd_bank_t * bank = fd_banks_bank_query( ctx->banks, FD_REPLAY_BOOT_BANK_IDX );
    if( FD_UNLIKELY( !bank ) ) {
      FD_LOG_CRIT(( "invariant violation: bank is NULL for bank index %lu", FD_REPLAY_BOOT_BANK_IDX ));
    }

    ulong snapshot_slot = bank->f.slot;

    fd_hash_t bank_hash = bank->f.bank_hash;
    if( FD_UNLIKELY( ctx->wfs_enabled ) ) {
      /* Classify boot against WFS (see fd_wfs.h). */
      int wfs_mode = fd_wfs_mode( ctx->wait_for_supermajority_at_slot,
                                  ctx->wfs_hash_is_zero,
                                  (ulong)ctx->expected_shred_version,
                                  snapshot_slot );
      switch( wfs_mode ) {
        case FD_WFS_MODE_MATCH: {
          if( FD_UNLIKELY( memcmp( ctx->expected_bank_hash.uc, bank_hash.uc, sizeof(fd_hash_t) ) ) ) {
            FD_BASE58_ENCODE_32_BYTES( ctx->expected_bank_hash.uc, expected_bank_hash_cstr );
            FD_BASE58_ENCODE_32_BYTES( bank_hash.uc,               actual_bank_hash_cstr );
            FD_LOG_ERR(( "[consensus.wait_for_supermajority_with_bank_hash] expected_bank_hash=%s does not match snapshot slot"
                         "=%lu bank_hash=%s. If you are loading a snapshot from the network, check that the slot matches the "
                         "cluster restart slot.", expected_bank_hash_cstr, snapshot_slot, actual_bank_hash_cstr ));
          }
          if( FD_LIKELY( !ctx->wfs_complete ) ) {
            FD_LOG_NOTICE(( "waiting for supermajority at snapshot slot %lu", snapshot_slot ));
          }
          break;
        }
        case FD_WFS_MODE_ERROR: {
          FD_LOG_ERR(( "snapshot slot %lu is behind [consensus.wait_for_supermajority_at_slot] %lu "
                       "and no incremental snapshot bridged the gap. "
                       "Provide a snapshot at that slot, or clear it and "
                       "[consensus.wait_for_supermajority_with_bank_hash] to disable WFS.",
                       snapshot_slot, ctx->wait_for_supermajority_at_slot ));
          break;
        }
        case FD_WFS_MODE_NOOP: {
          FD_LOG_WARNING(( "snapshot slot %lu is ahead of [consensus.wait_for_supermajority_at_slot] %lu, "
                           "skipping wait for supermajority and bank hash verification",
                           snapshot_slot, ctx->wait_for_supermajority_at_slot ));
          ctx->wfs_complete = 1;
          break;
        }
        default: {
          /* DISABLED and UNRESOLVED are unreachable under wfs_enabled. */
          FD_LOG_CRIT(( "unexpected WFS mode %d (%s) at boot slot %lu",
                        wfs_mode, fd_wfs_mode_str( wfs_mode ), snapshot_slot ));
        }
      }
    }

    /* Manifest message must arrive before DONE */
    if( FD_UNLIKELY( !ctx->has_expected_genesis_timestamp ) ) {
      FD_LOG_CRIT(( "snapshot DONE received before manifest" ));
    }

    /* FIXME: This is a hack when the block id of the snapshot slot
       is not provided in the snapshot (Agave versions <4.1). A
       possible solution is to get the block id of the snapshot slot
       from repair. */
    fd_hash_t manifest_block_id = ctx->has_manifest_block_id ? ctx->manifest_block_id : ctx->initial_block_id;

    FD_TEST( fd_sysvar_cache_validate( bank, ctx->accdb ) );
    /* The manifest rent is unused; load from sysvar account */
    FD_TEST( fd_sysvar_rent_read( ctx->accdb, bank->accdb_fork_id, &bank->f.rent ) );

    ctx->consensus_root          = manifest_block_id;
    ctx->consensus_root_slot     = snapshot_slot;
    ctx->finalized_block_id_lo   = fd_block_id( snapshot_slot, manifest_block_id.uc );
    ctx->finalized_block_id_hi   = ctx->finalized_block_id_lo;
    ctx->notified_root           = manifest_block_id;
    ctx->notified_root_slot      = snapshot_slot;
    ctx->notified_root_bank      = bank;
    ctx->published_root_slot     = ctx->consensus_root_slot;
    ctx->published_root_bank_idx = 0UL;
    if( FD_UNLIKELY( ctx->snapmk.full_interval_blocks ) ) {
      ulong interval = ctx->snapmk.full_interval_blocks;
      ctx->snapmk.next_full_block_height = ((bank->f.block_height/interval)+1UL)*interval;
    }
    if( FD_UNLIKELY( ctx->snapmk.incremental_interval_blocks ) ) {
      ulong interval = ctx->snapmk.incremental_interval_blocks;
      ctx->snapmk.next_incremental_block_height = ((bank->f.block_height/interval)+1UL)*interval;
    }

    ctx->reset_slot = snapshot_slot;
    refresh_epoch_info( ctx, bank, snapshot_slot );

    fd_sched_block_add_done( ctx->sched, bank->idx, ULONG_MAX, snapshot_slot );
    FD_TEST( bank->idx==0UL );

    fd_block_id_ele_t * block_id_ele = &ctx->block_id_arr[ 0 ];
    block_id_ele->latest_mr      = manifest_block_id;
    block_id_ele->dmr            = manifest_block_id;
    block_id_ele->slot           = snapshot_slot;
    block_id_ele->bank_seq       = bank->bank_seq;
    block_id_ele->block_id_seen  = 1;
    block_id_ele->latest_fec_idx = 0U;
    bank->f.block_id             = manifest_block_id;

    block_id_ele->block_info = fd_block_id( snapshot_slot, manifest_block_id.uc );
    FD_TEST( fd_block_id_map_ele_insert( ctx->block_id_map, block_id_ele, ctx->block_id_arr ) );

    init_after_snapshot( ctx, stem );

    long now = fd_log_wallclock();
    FD_LOG_INFO(( "replay ready at slot %lu (%.3f s after snapshot done, %.3f s since boot)",
                  snapshot_slot, (double)(now-snapshot_done_nanos)/1e9, (double)(now-ctx->boot_timestamp_nanos)/1e9 ));

    publish_boot_slot( ctx, stem, bank );


    return;
  }

  switch( msg ) {
    case FD_SSMSG_MANIFEST_FULL:
    case FD_SSMSG_MANIFEST_INCREMENTAL: {
      /* We may either receive a full snapshot manifest or an
         incremental snapshot manifest.  Note that this external message
         id is only used temporarily because replay cannot yet receive
         the firedancer-internal snapshot manifest message. */
      if( FD_UNLIKELY( chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark ) )
        FD_LOG_ERR(( "chunk %lu from in %d corrupt, not in range [%lu,%lu]", chunk, ctx->in_kind[ in_idx ], ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));

      /* Malformed manifests are rejected recoverably by snapin via
         fd_ssload_manifest_validate.  If recover fails here, then the
         bank is partially mutated, and we must abort. */
      if( FD_UNLIKELY( fd_ssload_recover( fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk ),
                                          ctx->banks,
                                          fd_banks_bank_query( ctx->banks, FD_REPLAY_BOOT_BANK_IDX ),
                                          ctx->blockhash_seed ) ) ) {
        FD_LOG_ERR(( "Snapshot manifest recovery failed, aborting." ));
      }

      ctx->has_cluster_type = 1;
      ctx->cluster_type     = fd_banks_bank_query( ctx->banks, FD_REPLAY_BOOT_BANK_IDX )->f.cluster_type;

      fd_snapshot_manifest_t const * manifest = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );
      /* hard_fork_cnt already validated by fd_ssload_recover. */
      ctx->hard_fork_cnt = manifest->hard_fork_cnt;
      for( ulong i=0UL; i<manifest->hard_fork_cnt; i++ ) {
        ctx->hard_forks[ i ] = manifest->hard_forks[ i ];
      }
      ctx->has_expected_genesis_timestamp = 1;
      ctx->expected_genesis_timestamp     = manifest->creation_time_seconds;
      ctx->has_manifest_block_id          = manifest->has_block_id;
      if( manifest->has_block_id ) memcpy( ctx->manifest_block_id.uc, manifest->block_id, 32UL );
      memcpy( ctx->manifest_leader_id.uc, manifest->leader_id, 32UL );
      if( FD_UNLIKELY( msg==FD_SSMSG_MANIFEST_FULL ) ) {
        ctx->snapmk.base_slot = manifest->slot;
      }
      break;
    }
    default: {
      FD_LOG_ERR(( "Received unknown snapshot message with msg %lu", msg ));
      return;
    }
  }

  return;
}

static void
dispatch_task( fd_replay_tile_t *  ctx,
               fd_stem_context_t * stem,
               fd_sched_task_t *   task ) {

  switch( task->task_type ) {
    case FD_SCHED_TT_TXN_EXEC: {
      fd_txn_p_t * txn_p = fd_sched_get_txn( ctx->sched, task->txn_exec->txn_idx );

      fd_bank_t * bank = fd_banks_bank_query( ctx->banks, task->txn_exec->bank_idx );
      FD_TEST( bank );

      /* Add the transaction to the block dumper if necessary. This
         logic doesn't need to be fork-aware since it's only meant to
         be used in backtest. */
      if( FD_UNLIKELY( ctx->dump_proto_ctx && ctx->dump_proto_ctx->dump_block_to_pb ) ) {
        fd_dump_block_to_protobuf_collect_tx( ctx->block_dump_ctx, txn_p );
      }

      bank->refcnt++;

      fd_cost_tracker_store_pin( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id );

      if( FD_UNLIKELY( !bank->first_transaction_scheduled_nanos ) ) bank->first_transaction_scheduled_nanos = fd_clock_tile_now( ctx->clock );

      FD_TEST( task->txn_exec->exec_idx<ctx->exec_cnt );
      fd_replay_out_link_t * exec_out = &ctx->exec_out[ task->txn_exec->exec_idx ];
      fd_execrp_txn_exec_msg_t * exec_msg = fd_chunk_to_laddr( exec_out->mem, exec_out->chunk );
      fd_txn_p_copy( exec_msg->txn, txn_p );
      exec_msg->bank_idx = task->txn_exec->bank_idx;
      exec_msg->txn_idx  = task->txn_exec->txn_idx;
      memcpy( exec_msg->fec_merkle_root, ctx->block_id_arr[ task->txn_exec->bank_idx ].latest_mr.uc, 32UL );
      fd_sched_txn_info_t const * txn_info = fd_sched_get_txn_info( ctx->sched, task->txn_exec->txn_idx );
      exec_msg->index_in_slot = txn_info->index_in_slot;
      exec_msg->want_alts     = !!(txn_info->flags & FD_SCHED_TXN_ALT_UNRESOLVED);
      if( FD_UNLIKELY( ctx->capture_ctx ) ) {
        exec_msg->capture_txn_idx = ctx->capture_ctx->current_txn_idx++;
      }
      fd_stem_publish( stem, exec_out->idx, (FD_EXECRP_TT_TXN_EXEC<<32) | task->txn_exec->exec_idx, exec_out->chunk, sizeof(*exec_msg), 0UL, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ) );
      exec_out->chunk = fd_dcache_compact_next( exec_out->chunk, sizeof(*exec_msg), exec_out->chunk0, exec_out->wmark );
      break;
    }
    case FD_SCHED_TT_CERT_VERIFY: {
      /* Capture and runtime diff runs turn cert dispatch off at
         init. */
      FD_TEST( !ctx->capture_ctx && !ctx->report_runtime_diffs );
      fd_bank_t * bank = fd_banks_bank_query( ctx->banks, task->cert_verify->bank_idx );
      FD_TEST( bank );
      fd_block_footer_t const * footer = fd_sched_get_footer( ctx->sched, bank->idx );
      FD_TEST( footer );
      fd_block_footer_cert_t const * cert  [ FD_ALPENGLOW_FOOTER_CERT_MAX ];
      uint                           tag   [ FD_ALPENGLOW_FOOTER_CERT_MAX ];
      ulong                          quorum[ FD_ALPENGLOW_FOOTER_CERT_MAX ];
      ulong cnt = fd_alpenglow_footer_certs( footer, cert, tag, quorum );
      ulong k   = task->cert_verify->cert_idx;
      FD_TEST( k<cnt );
      replay_cert_publish( ctx, stem, bank, cert[ k ], tag[ k ], quorum[ k ], task->cert_verify->exec_idx );
      break;
    }
    case FD_SCHED_TT_TXN_SIGVERIFY: {
      fd_bank_t * bank = fd_banks_bank_query( ctx->banks, task->txn_sigverify->bank_idx );
      FD_TEST( bank );
      bank->refcnt++;

      FD_TEST( task->txn_sigverify->exec_idx<ctx->exec_cnt );
      fd_replay_out_link_t * exec_out = &ctx->exec_out[ task->txn_sigverify->exec_idx ];
      fd_execrp_txn_sigverify_msg_t * exec_msg = fd_chunk_to_laddr( exec_out->mem, exec_out->chunk );
      FD_TEST( task->txn_sigverify->cnt && task->txn_sigverify->cnt<=FD_EXECRP_SIGVERIFY_SIG_PARA );
      exec_msg->bank_idx = task->txn_sigverify->bank_idx;
      exec_msg->cnt      = task->txn_sigverify->cnt;
      for( ulong i=0UL; i<task->txn_sigverify->cnt; i++ ) {
        ulong txn_idx = task->txn_sigverify->txn_idx[ i ];
        exec_msg->txn_idx[ i ] = txn_idx;
        fd_txn_p_copy( exec_msg->txn+i, fd_sched_get_txn( ctx->sched, txn_idx ) );
      }
      ulong exec_msg_sz = offsetof( fd_execrp_txn_sigverify_msg_t, txn )+task->txn_sigverify->cnt*sizeof(fd_txn_p_t);
      fd_stem_publish( stem, exec_out->idx, (FD_EXECRP_TT_TXN_SIGVERIFY<<32) | task->txn_sigverify->exec_idx, exec_out->chunk, exec_msg_sz, 0UL, 0UL, 0UL );
      exec_out->chunk = fd_dcache_compact_next( exec_out->chunk, exec_msg_sz, exec_out->chunk0, exec_out->wmark );
      break;
    };
    case FD_SCHED_TT_POH_HASH: {
      fd_bank_t * bank = fd_banks_bank_query( ctx->banks, task->poh_hash->bank_idx );
      FD_TEST( bank );
      bank->refcnt++;

      FD_TEST( task->poh_hash->exec_idx<ctx->exec_cnt );
      fd_replay_out_link_t * exec_out = &ctx->exec_out[ task->poh_hash->exec_idx ];
      fd_execrp_poh_hash_msg_t * exec_msg = fd_chunk_to_laddr( exec_out->mem, exec_out->chunk );
      exec_msg->bank_idx = task->poh_hash->bank_idx;
      exec_msg->cnt      = task->poh_hash->cnt;
      exec_msg->hashcnt  = task->poh_hash->hashcnt;
      FD_STATIC_ASSERT( FD_SCHED_POH_PARA==FD_EXECRP_POH_PARA, poh batch width mismatch );
      memcpy( exec_msg->hash, task->poh_hash->hash, task->poh_hash->cnt*sizeof(fd_hash_t) );
      task_timing_start( ctx, task->poh_hash->exec_idx, task->poh_hash->bank_idx, FD_EVENT_BLOCK_COMPLETED_EXEC_TASK_TIMING_TASK_TYPE_POH_HASH, task->poh_hash->cnt, NULL, 0UL, 0U );
      fd_stem_publish( stem, exec_out->idx, (FD_EXECRP_TT_POH_HASH<<32) | task->poh_hash->exec_idx, exec_out->chunk, sizeof(*exec_msg), 0UL, 0UL, 0UL );
      exec_out->chunk = fd_dcache_compact_next( exec_out->chunk, sizeof(*exec_msg), exec_out->chunk0, exec_out->wmark );
      break;
    };
    case FD_SCHED_TT_LTHASH_SUB:
    case FD_SCHED_TT_LTHASH_ADD: {
      fd_bank_t * bank = fd_banks_bank_query( ctx->banks, task->lthash->bank_idx );
      FD_TEST( bank );
      bank->refcnt++;

      FD_TEST( task->lthash->exec_idx<ctx->exec_cnt );
      FD_TEST( task->lthash->cnt && task->lthash->cnt<=FD_SCHED_LTHASH_BATCH_MAX );
      fd_replay_out_link_t * exec_out = &ctx->exec_out[ task->lthash->exec_idx ];
      fd_execrp_lthash_msg_t * exec_msg = fd_chunk_to_laddr( exec_out->mem, exec_out->chunk );
      exec_msg->bank_idx = task->lthash->bank_idx;
      exec_msg->cnt      = task->lthash->cnt;
      fd_memcpy( exec_msg->acct, task->lthash->accts, task->lthash->cnt*sizeof(fd_acct_addr_t) );
      ulong kind = task->task_type==FD_SCHED_TT_LTHASH_SUB ? FD_EXECRP_TT_LTHASH_SUB : FD_EXECRP_TT_LTHASH_ADD;
      ulong sz   = fd_execrp_lthash_msg_sz( task->lthash->cnt );
      ulong task_type = task->task_type==FD_SCHED_TT_LTHASH_SUB ? FD_EVENT_BLOCK_COMPLETED_EXEC_TASK_TIMING_TASK_TYPE_LTHASH_SUB
                      : task->lthash->spec                      ? FD_EVENT_BLOCK_COMPLETED_EXEC_TASK_TIMING_TASK_TYPE_LTHASH_SPEC
                      :                                           FD_EVENT_BLOCK_COMPLETED_EXEC_TASK_TIMING_TASK_TYPE_LTHASH_ADD;
      task_timing_start( ctx, task->lthash->exec_idx, task->lthash->bank_idx, (uchar)task_type, task->lthash->cnt, task->lthash->refs, task->lthash->cnt, task->lthash->demote_cnt );
      fd_stem_publish( stem, exec_out->idx, (kind<<32) | task->lthash->exec_idx, exec_out->chunk, sz, 0UL, 0UL, 0UL );
      exec_out->chunk = fd_dcache_compact_next( exec_out->chunk, sz, exec_out->chunk0, exec_out->wmark );
      break;
    }
    default: {
      FD_LOG_CRIT(( "unexpected task type %lu", task->task_type ));
    }
  }
}

static void
mark_bank_dead( fd_replay_tile_t *        ctx,
                fd_stem_context_t *       stem,
                ulong                     bank_idx,
                int                       dead_reason,
                int                       abandoned_reason,
                fd_block_footer_t const * footer ) {
  /* UINT_MAX only when the bank knows FLH is off: repair treats the death
     as final.  A bank still in INIT was never cloned, so its
     features are unknown: count it as a possible prefix.  At worst
     rotor finishes repairing a dead slot whose FEC sets replay drops.

     Remove this garbage after FLH is stable. */
  fd_block_id_ele_t * block_id_ele   = &ctx->block_id_arr[ bank_idx ];
  fd_bank_t *         dead_bank      = fd_banks_bank_query( ctx->banks, bank_idx );
  int                 flh_active     = dead_bank->state==FD_BANK_STATE_INIT || FD_FEATURE_ACTIVE_BANK( dead_bank, alpenglow_fast_leader_handover );
  uint                latest_fec_idx = flh_active ? block_id_ele->latest_fec_idx : UINT_MAX;

  ulong * dead_idxs     = ctx->dead_idxs;
  ulong   dead_idxs_cnt = 0UL;
  fd_banks_mark_bank_dead( ctx->banks, bank_idx, dead_idxs, &dead_idxs_cnt );

  if( block_id_ele->block_id_seen ) publish_slot_dead( ctx, stem, block_id_ele->slot, &block_id_ele->dmr, latest_fec_idx, footer );
  else if( dead_reason!=FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_NOT_DEAD && !memcmp( &block_id_ele->block_info.hash, ((fd_hash_t){0}).uc, sizeof(fd_hash_t) ) ) publish_slot_dead( ctx, stem, block_id_ele->slot, &(fd_hash_t){ 0 }, latest_fec_idx, footer ); /* an incomplete turbine copy, keyed {slot,0}: rotor frees its eager blk */

  /* Report each newly dead bank now (dead_idxs excludes already-dead,
     already-reported subtrees): the failing bank with its real reason and
     descendants as parent_dead, or the whole lineage with the caller's
     abandoned flavor.  Exactly one of the two reasons is set.
     A previously PRUNABLE (evicted) bank converted by this walk reports
     here like any other: eviction emits no row, and the sched-drain
     emission is gated on the state still being PRUNABLE. */
  int abandoned = abandoned_reason!=FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_NOT_ABANDONED;
  for( ulong i=0UL; i<dead_idxs_cnt; i++ ) {
    fd_block_id_ele_t * ele = &ctx->block_id_arr[ dead_idxs[ i ] ];
    fd_bank_t *         bank = fd_banks_bank_query( ctx->banks, dead_idxs[ i ] );
    timing_slot_release( ctx, dead_idxs[ i ] );
    int dr = abandoned                 ? FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_NOT_DEAD
           : dead_idxs[ i ]==bank_idx  ? dead_reason
           :                             FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_PARENT_DEAD;
    fd_hash_t * block_id = ele->block_id_seen ? &ele->dmr : &ele->latest_mr;
    report_block_incomplete( ctx, ele->slot, block_id, bank, dr, abandoned_reason );
  }
}

static int
try_replay( fd_replay_tile_t *  ctx,
            fd_stem_context_t * stem ) {

  if( FD_UNLIKELY( !ctx->is_booted ) ) return 0;

  /* Hold off executing until the computed shred version is known, so
     footer certs verify under it. */
  if( FD_UNLIKELY( !ctx->shred_version ) ) return 0;

  int charge_busy = 0;
  fd_sched_task_t task[ 1 ];
  if( FD_UNLIKELY( !fd_sched_task_next_ready( ctx->sched, task ) ) ) {
    return charge_busy; /* Nothing to execute or do. */
  }

  charge_busy = 1;

  switch( task->task_type ) {
    case FD_SCHED_TT_BLOCK_START: {
      replay_block_start( ctx, task->block_start->bank_idx, task->block_start->parent_bank_idx, task->block_start->slot, task->block_start->lthash_inband );
      int res = fd_sched_task_done( ctx->sched, FD_SCHED_TT_BLOCK_START, ULONG_MAX, ULONG_MAX, NULL );
      if( FD_UNLIKELY( res ) ) mark_bank_dead( ctx, stem, task->block_start->bank_idx, sched_dead_reason_to_event( res ), FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_NOT_ABANDONED, NULL );
      break;
    }
    case FD_SCHED_TT_BLOCK_END: {
      fd_bank_t * bank = fd_banks_bank_query( ctx->banks, task->block_end->bank_idx );
      int dead = 0;
      if( FD_LIKELY( bank->state==FD_BANK_STATE_REPLAYABLE ) ) dead = replay_block_finalize( ctx, stem, bank, task->block_end->cert_disp_cnt );
      fd_sched_task_done( ctx->sched, FD_SCHED_TT_BLOCK_END, ULONG_MAX, ULONG_MAX, NULL );
      if( FD_UNLIKELY( dead ) ) fd_sched_block_abandon( ctx->sched, bank->idx, FD_SCHED_ABANDON_INVALID );
      break;
    }
    case FD_SCHED_TT_TXN_EXEC:
    case FD_SCHED_TT_TXN_SIGVERIFY:
    case FD_SCHED_TT_POH_HASH:
    case FD_SCHED_TT_LTHASH_SUB:
    case FD_SCHED_TT_LTHASH_ADD:
    case FD_SCHED_TT_CERT_VERIFY: {
      dispatch_task( ctx, stem, task );
      break;
    }
    case FD_SCHED_TT_MARK_DEAD: {
      int dr = sched_block_dead_reason_to_event( ctx, task->mark_dead->bank_idx );
      int ar = dr==FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_NOT_DEAD ? FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_PRUNED
                                                                 : FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_NOT_ABANDONED;
      mark_bank_dead( ctx, stem, task->mark_dead->bank_idx, dr, ar, NULL );
      break;
    }
    default: {
      FD_LOG_CRIT(( "unexpected task type %lu", task->task_type ));
    }
  }

  return charge_busy;
}

#define PROCESS_FEC_WAIT 0  /* Put back on dcache for later retry */
#define PROCESS_FEC_OK   1  /* Process FEC set */
#define PROCESS_FEC_DROP 2  /* Drop FEC set and notify rotor to start redelivery */
#define PROCESS_FEC_SKIP 3  /* Good to skip this FEC set, drop from dcache */
#define PROCESS_FEC_FULL 4  /* Wait on sched space or a staging lane, which only an execrp completion frees */

/* live_block_id_ele returns ele if it is backed by a live bank (same
   bank_seq, not PRUNABLE), else NULL.  Map entries outlive their banks
   through eviction.  TODO if we remove block_id_eles with banks, we
   can get rid of this */
static fd_block_id_ele_t *
live_block_id_ele( fd_replay_tile_t *  ctx,
                   fd_block_id_ele_t * ele ) {
  if( FD_UNLIKELY( !ele ) ) return NULL;
  fd_bank_t * bank = fd_banks_bank_query( ctx->banks, fd_block_id_ele_get_idx( ctx->block_id_arr, ele ) );
  if( FD_UNLIKELY( !bank || bank->bank_seq!=ele->bank_seq || bank->state==FD_BANK_STATE_PRUNABLE ) ) return NULL;
  return ele;
}

static int
can_process_rotor_fec( fd_replay_tile_t       * ctx,
                       fd_repair_out_fec_t    * fec,
                       int *                    evict_banks_out ) {
  /* We can process a FEC set if a few conditions are met:
     - sched has capacity
     - banks has capacity.  Evict if we don't (see below)
     Our leader FECs are not replayed, so none of the checks below apply
     to them.  Only the slot-complete one matters, for the block id.  It
     ends with the footer, which replay only sends on the slot's last
     leader bank, so that bank is still the leader bank when it arrives.
     Every other one is skipped, including the prefix of a slot that
     switched parent, so they never wait or ask for a redelivery. */

  if( FD_UNLIKELY( fec->is_leader ) ) {
    /* The leader event's first_fec_set_received_time: the slot's first
       FEC set back, a skipped one or the prefix of a switch included. */
    if( FD_UNLIKELY( ctx->leader_stats.slot==fec->slot && !ctx->leader_stats.first_fec_returned_nanos ) ) {
      ctx->leader_stats.first_fec_returned_nanos = fd_log_wallclock();
    }
    if( FD_LIKELY( !fec->slot_complete ) ) return PROCESS_FEC_SKIP;
    if( FD_UNLIKELY( !ctx->leader_bank || ctx->leader_bank->f.slot!=fec->slot ) ) return PROCESS_FEC_SKIP;
    if( FD_UNLIKELY( ctx->block_id_arr[ ctx->leader_bank->idx ].block_id_seen ) ) return PROCESS_FEC_SKIP; /* a redelivery */
    return PROCESS_FEC_OK;
  }

  /* The FEC sets before an UpdateParent are the abandoned prefix,
     built on the leader's optimistic parent.  The block replays from
     the UpdateParent FEC set onto the new parent. */
  if( FD_UNLIKELY( fec->fec_set_idx<fec->update_parent_fec_idx ) ) {
    FD_LOG_DEBUG(( "skipping FEC set (slot=%lu, fec_set_idx=%u) before the UpdateParent at fec set idx %u", fec->slot, fec->fec_set_idx, fec->update_parent_fec_idx ));
    return PROCESS_FEC_SKIP;
  }

  if( FD_UNLIKELY( fd_sched_can_ingest_cnt( ctx->sched )==0UL ) ) {
    ctx->metrics.sched_full++;
    return PROCESS_FEC_FULL;
  }

  /* Recovery redelivery re-publishes the entire ancestry path from the
     rotor root, but most of those blocks are already replayed.  A
     fully replayed block is always keyed by {slot, block_id_real}; a
     turbine block still in flight is keyed by {slot, 0}.  Rotor fills
     in block_id on redelivered FECs whenever it knows it, so try the id
     key first and fall back to the slot key for a turbine version.

     A turbine FEC only counts a {slot, block_id} hit if that block is
     complete.  An incomplete one is the repaired copy of the same
     block, a different stream that may be ahead of or behind the
     turbine copy: rotor merges the two copies into the turbine one
     without changing its is_known, so the turbine copy keeps building
     its own {slot, 0} bank, and the repaired one is abandoned once the
     turbine bank completes and takes its {slot, block_id} key. */
  {
    fd_block_id_ele_t * self = NULL;
    if( FD_LIKELY( !fd_hash_check_zero( &fec->block_id ) ) ) {
      fd_block_id_t self_key = fd_block_id( fec->slot, fec->block_id.uc );
      self = live_block_id_ele( ctx, fd_block_id_map_ele_query( ctx->block_id_map, &self_key, NULL, ctx->block_id_arr ) );
      if( FD_UNLIKELY( self && !self->block_id_seen && !fec->is_known ) ) self = NULL;
    }
    if( FD_LIKELY( !self && !fec->is_known ) ) {
      fd_block_id_t self_key = { .slot = fec->slot };
      self = live_block_id_ele( ctx, fd_block_id_map_ele_query( ctx->block_id_map, &self_key, NULL, ctx->block_id_arr ) );
    }
    if( FD_UNLIKELY( self && ( self->block_id_seen || self->latest_fec_idx>=fec->fec_set_idx ) ) ) return PROCESS_FEC_SKIP;
  }

  /* Rooted past: the block is rooted or on a dead fork, so no
     redelivery can help.  A DROP would ask for another, and during
     catch-up that one also lands behind the backlog, rooted past. */

  if( FD_UNLIKELY( ctx->published_root_slot!=ULONG_MAX &&
                   ( fec->slot<=ctx->published_root_slot ||
                     fec->parent_slot<ctx->published_root_slot ) ) ) {
    ctx->metrics.fec_rooted_past++;
    return PROCESS_FEC_SKIP;
  }

  ulong               parent_bank_idx = UINT_MAX;
  fd_block_id_ele_t * parent          = NULL;
  if( FD_UNLIKELY( fec->fec_set_idx==fec->update_parent_fec_idx ) ) {
    fd_block_id_t parent_key = fd_block_id( fec->parent_slot, fec->parent_block_id.uc );
    parent = fd_block_id_map_ele_query( ctx->block_id_map, &parent_key, NULL, ctx->block_id_arr );
    if( FD_UNLIKELY( !parent ) ) {
      FD_BASE58_ENCODE_32_BYTES( fec->parent_block_id.uc, parent_key_b58 );
      FD_LOG_INFO(( "parent bank not found for slot %lu fec set idx %u, parent slot %lu parent block_id %s", fec->slot, fec->fec_set_idx, fec->parent_slot, parent_key_b58 ));

      /* We cannot tell here why the parent is missing -- dropped on a
         dead lineage, evicted with its tracking slot reused, or rooted
         past -- and the latter two are routine and recoverable, so do
         not emit events; they would be emitted in bulk during the
         redelivery that recovers them. */
      ctx->metrics.parent_unavailable++;
      return PROCESS_FEC_DROP;
    }
    parent_bank_idx = fd_block_id_ele_get_idx( ctx->block_id_arr, parent );
  } else {
    fd_block_id_t key = { .slot = fec->slot };
    if( FD_LIKELY( fec->is_known ) ) key = fd_block_id( fec->slot, fec->block_id.uc );

    parent = fd_block_id_map_ele_query( ctx->block_id_map, &key, NULL, ctx->block_id_arr );
    if( FD_UNLIKELY( !parent ) ) {
      FD_BASE58_ENCODE_32_BYTES( fec->block_id.uc, block_id_b58 );
      FD_LOG_INFO(( "parent bank not found for slot %lu fec set idx %u slot_bid %s. parent slot %lu", fec->slot, fec->fec_set_idx, block_id_b58, fec->parent_slot ));
      ctx->metrics.parent_unavailable++;
      return PROCESS_FEC_DROP; // either pruned or bank evicted
    }
    parent_bank_idx = fd_block_id_ele_get_idx( ctx->block_id_arr, parent );
  }

  ctx->metrics.reasm_latest_slot    = fec->slot;
  ctx->metrics.reasm_latest_fec_idx = fec->fec_set_idx;

  /* If the FEC we are building off of is for a prunable bank, we must
     wait to process the FEC until the bank has been evicted. */
  fd_bank_t * parent_fec_bank = parent_bank_idx==UINT_MAX ? NULL : fd_banks_bank_query( ctx->banks, parent_bank_idx );
  if( FD_UNLIKELY( parent_fec_bank && parent_fec_bank->bank_seq==parent->bank_seq && parent_fec_bank->state==FD_BANK_STATE_PRUNABLE ) ) {
    FD_LOG_DEBUG(( "waiting to process FEC set (slot=%lu, fec_set_idx=%u) because parent bank is being pruned", fec->slot, fec->fec_set_idx ));
    return PROCESS_FEC_WAIT;
  }

  if( FD_UNLIKELY( ctx->is_leader && ctx->leader_bank && /* none while switching parent */
                   fec->fec_set_idx==fec->update_parent_fec_idx &&
                   parent_bank_idx==ctx->leader_bank->idx &&
                   parent->bank_seq==ctx->leader_bank->bank_seq ) ) {
    /* This guards against a rare race where we receive the FEC set for
       the slot right after our leader rotation before we freeze the
       bank for the last slot in our leader rotation.  Leader slot
       freezing happens only after if we've received the final PoH hash
       from the poh tile as well as the final FEC set for the leader
       slot.  So the race happens when FEC sets are delivered and
       processed sooner than the PoH hash, aka when the
       poh=>shred=>replay path for the block id beats the poh=>replay
       path for the poh hash.  To mitigate this race, we must block on
       ingesting the FEC set for the ensuing slot before the leader
       bank freezes, because that would violate ordering invariants in
       banks and sched.  Both the bank index and sequence must match
       because bank indices are recycled after eviction. */
    FD_TEST( ctx->block_id_arr[ ctx->leader_bank->idx ].block_id_seen );
    FD_TEST( !ctx->recv_poh );
    ctx->metrics.leader_bid_wait++;
    return PROCESS_FEC_WAIT;
  }

  /* Should we evict banks if there are no more free banks?  The answer
     is it depends.  Eviction should only happen if we can make no
     forward replay progress.  This can only happen if:
     1. banks are full
     2. sched is drained: pending txns could complete a block and
        eventually advance the root.
     AND
     3. next reasm FEC needs a new bank.  A fec that chains off of a
        bank that is already allocated can be processed.  A FEC can
        require a new bank in three ways:
        - fec_set_idx==0: we don't have any free banks to provision a
          new bank for this FEC.
        - equivocation: a FEC may be in the middle of a block, but if
          it's the first equivocating FEC detected, we need to allocate
          a new bank for the version of the block.
        - backfill: the parent FEC's bank was never created or has been
          evicted and must be reconstructed.


     - Without reasm there is no backfill: if the parent bank was
       evicted or its bank idx was reused, this FEC can't be
       processed, so drop it and notify rotor to redeliver.
     - Rotor equivocating slots are guaranteed to be delivered starting
       from FEC 0, so even equivocations mid-slot are delivered from
       fec 0 */

  int invalid_parent = !parent_fec_bank || parent_fec_bank->bank_seq!=parent->bank_seq;
  if( FD_UNLIKELY( invalid_parent ) ) {
    FD_LOG_INFO(( "parent bank evicted for slot %lu fec set idx %u, parent slot %lu", fec->slot, fec->fec_set_idx, fec->parent_slot ));
    ctx->metrics.parent_unavailable++;
    return PROCESS_FEC_DROP;
  } else if( FD_UNLIKELY( fec->fec_set_idx!=fec->update_parent_fec_idx && parent->latest_fec_idx!=fec->fec_set_idx - FD_FEC_SHRED_CNT ) ) {
    /* Similar to the very first condition in can_process_rotor_fec,
       but this would hit if we were halfway through replaying a slot
       and then requested redelivery from rotor. Then we can skip
       replaying the first half of the slot. */
    FD_LOG_INFO(( "fec redelivered for slot %lu fec set idx %u, parent slot %lu. bank_idx %lu, latest_fec_idx %u", fec->slot, fec->fec_set_idx, fec->parent_slot, fd_block_id_ele_get_idx( ctx->block_id_arr, parent ), parent->latest_fec_idx ));
    return PROCESS_FEC_SKIP; // context for slot exists, but this is an earlier or non-contiguous FEC. Safe to skip.
  }

  if( FD_UNLIKELY( !fd_banks_can_start_bank( ctx->banks ) ) ) {
    int is_new_block = fec->fec_set_idx==fec->update_parent_fec_idx;
    if( FD_UNLIKELY( is_new_block ) ) {
      ctx->metrics.banks_full++;
      if( FD_UNLIKELY( fd_sched_is_drained( ctx->sched ) && !ctx->snapmk.active ) ) *evict_banks_out = 1; /* see can_process_rotor_fec */
      return PROCESS_FEC_WAIT;
    }
  }

  /* A block's first FEC set needs a staging lane.  This comes after the
     eviction decision so that a wait for a lane doesn't shadow it.  If
     this is a postfix on a parent switch block, we let it through
     because it could cancel execution on a prefix and free up a lane. */
  if( FD_UNLIKELY( fec->fec_set_idx==0U && fd_sched_fec_waits_for_lane( ctx->sched, parent_bank_idx, 1 ) ) ) {
    ctx->metrics.lane_wait++;
    return PROCESS_FEC_FULL;
  }

  /* Otherwise, banks may not be full, so we can always create a new
     bank if needed.  Or, if banks are full, the current fec set's
     ancestor (idx 0) already created a bank for this slot. */
  return PROCESS_FEC_OK;
}

static int
try_notify_consensus_root( fd_replay_tile_t *  ctx,
                           fd_stem_context_t * stem ) {

  /* Other tiles cannot prune while we are leader - replay may still be
     waiting for the remaining FEC sets of our own slots to be
     delivered, and if the upstream tiles prune too early, they may fail
     to forward our own leader FECs.  Then we would be permanently stuck
     in the leader state. */
  if( FD_UNLIKELY( ctx->is_leader ) ) return 0;

  if( FD_LIKELY( ctx->notified_root_slot==ctx->consensus_root_slot &&
                 fd_hash_eq( &ctx->notified_root, &ctx->consensus_root ) ) ) return 0;

  fd_block_id_t root_key = fd_block_id( ctx->consensus_root_slot, ctx->consensus_root.uc );
  fd_block_id_ele_t * block_id_ele = fd_block_id_map_ele_query( ctx->block_id_map, &root_key, NULL, ctx->block_id_arr );
  if( FD_UNLIKELY( !block_id_ele ) ) return 0;

  fd_bank_t * bank = fd_banks_bank_query( ctx->banks, fd_block_id_ele_get_idx( ctx->block_id_arr, block_id_ele ) );
  if( FD_UNLIKELY( !bank ||
                   bank->bank_seq!=block_id_ele->bank_seq ||
                   !fd_hash_eq( &bank->f.block_id, &ctx->consensus_root ) ||
                   bank->state==FD_BANK_STATE_PRUNABLE ) ) return 0;

  fd_sched_root_notify( ctx->sched, bank->idx );
  publish_root_advanced( ctx, stem, bank );

  ctx->notified_root      = ctx->consensus_root;
  ctx->notified_root_slot = ctx->consensus_root_slot;
  ctx->notified_root_bank = bank;
  return 1;
}

/* Periodic snapshots use block height, matching Agave.  Manually
   scheduled snapshots remain slot based. */

static int
snapshot_due_for_root( fd_replay_tile_t * ctx,
                       ulong              published_root_block_height,
                       ulong              advanceable_root_slot,
                       ulong              advanceable_root_block_height,
                       ulong              consensus_root_block_height,
                       int *              out_incremental ) {
  *out_incremental = 0;
  if( FD_LIKELY( !ctx->snapmk.supported || ctx->snapmk.active ) ) return 0;

  int   caught_up   = ctx->caught_up; /* suspend periodic snaps until caught up */
  ulong full_target = ULONG_MAX;
  ulong interval    = ctx->snapmk.full_interval_blocks;
  if( FD_UNLIKELY( interval && caught_up ) ) {
    if( FD_UNLIKELY( ctx->snapmk.next_full_block_height==ULONG_MAX ) ) {
      ctx->snapmk.next_full_block_height = ((published_root_block_height/interval)+1UL)*interval;
    }

    /* If snapshot production fell behind by more than one interval,
       skip ahead to the latest due interval. */
    full_target = fd_ulong_max( ctx->snapmk.next_full_block_height,
                                (consensus_root_block_height/interval)*interval );
  }

  /* Manual slot scheduling always requests a full snapshot. */
  if( FD_UNLIKELY( advanceable_root_slot>=ctx->snapmk.scheduled_at_slot ) ) return 1;

  /* An incremental snapshot is only possible once a full snapshot
     exists to serve as its base. */
  ulong incremental_target = ULONG_MAX;
  ulong incr_interval      = ctx->snapmk.incremental_interval_blocks;
  if( FD_UNLIKELY( incr_interval && caught_up && ctx->snapmk.base_slot!=ULONG_MAX ) ) {
    if( FD_UNLIKELY( ctx->snapmk.next_incremental_block_height==ULONG_MAX ) ) {
      ctx->snapmk.next_incremental_block_height = ((published_root_block_height/incr_interval)+1UL)*incr_interval;
    }
    incremental_target = fd_ulong_max( ctx->snapmk.next_incremental_block_height,
                                       (consensus_root_block_height/incr_interval)*incr_interval );
  }

  /* A full snapshot due at the same block height supersedes the
     incremental snapshot. */
  ulong target      = full_target;
  int   incremental = incremental_target<full_target;
  if( FD_UNLIKELY( incremental ) ) target = incremental_target;
  if( FD_LIKELY( advanceable_root_block_height<target ) ) return 0;
  *out_incremental = incremental;
  return 1;
}

static void
snapmk_start( fd_replay_tile_t *  ctx,
              fd_stem_context_t * stem,
              int                 incremental );

static int
try_advance_published_root( fd_replay_tile_t *  ctx,
                            fd_stem_context_t * stem ) {

  if( FD_LIKELY( ctx->published_root_slot==ctx->consensus_root_slot ) ) return 0;

  /* accdb does not root while producing a snapshot. */
  if( FD_UNLIKELY( ctx->snapmk.active ) ) return 0;

  /* If the new root is not available because the bank is/has been
     evicted, we can't advance the root.  Try again later. */

  fd_block_id_t consensus_root_key = fd_block_id( ctx->consensus_root_slot, ctx->consensus_root.uc );
  fd_block_id_ele_t * block_id_ele = fd_block_id_map_ele_query( ctx->block_id_map, &consensus_root_key, NULL, ctx->block_id_arr );
  if( FD_UNLIKELY( !block_id_ele ) ) return 0;
  fd_bank_t * target_bank = fd_banks_bank_query( ctx->banks, fd_block_id_ele_get_idx( ctx->block_id_arr, block_id_ele ) );
  if( FD_UNLIKELY( !target_bank ||
                   target_bank->bank_seq!=block_id_ele->bank_seq ||
                   !fd_hash_eq( &target_bank->f.block_id, &ctx->consensus_root ) ||
                   target_bank->state==FD_BANK_STATE_PRUNABLE ) ) {
    return 0;
  }

  fd_bank_t * published_root_bank = fd_banks_bank_query( ctx->banks, ctx->published_root_bank_idx );
  FD_TEST( published_root_bank );
  ulong published_root_block_height = published_root_bank->f.block_height;
  ulong consensus_root_block_height = target_bank->f.block_height;

  ulong advanceable_root_idx = ULONG_MAX;
  if( FD_UNLIKELY( !fd_banks_advance_root_prepare( ctx->banks, target_bank->idx, &advanceable_root_idx ) ) ) {
    ctx->metrics.storage_root_behind++;
    return 0;
  }

  fd_bank_t * bank = fd_banks_bank_query( ctx->banks, advanceable_root_idx );
  FD_TEST( bank );

  if( FD_UNLIKELY( advanceable_root_idx>=ctx->block_id_len ) ) {
    FD_LOG_CRIT(( "invariant violation: advanceable root ele out of bounds [0, %lu) index %lu", ctx->block_id_len, advanceable_root_idx ));
  }
  /* Telemetry: banks still mid-replay (started but never completed) on
     forks not descending from the new root are about to be cancelled by
     fd_banks_advance_root without ever emitting a block_completed row.
     Emit them as abandoned with reason `pruned`: the block was not
     invalid, it lost the fork race.  Every live bank is linked in the
     bank tree under the current root, so one preorder pass that skips
     the new root's subtree visits exactly the banks about to go. */
  if( FD_UNLIKELY( fd_event_tl ) ) {
    ulong       root_idx = fd_banks_root( ctx->banks )->idx;
    ulong       s        = root_idx;
    fd_bank_t * b        = fd_banks_root( ctx->banks );
    for(;;) {
      if( FD_LIKELY( s!=advanceable_root_idx ) ) {
        if( FD_UNLIKELY( b->state==FD_BANK_STATE_INIT || b->state==FD_BANK_STATE_REPLAYABLE ) ) {
          fd_block_id_ele_t * ele = &ctx->block_id_arr[ s ];
          report_block_incomplete( ctx, ele->slot, ele->block_id_seen ? &ele->dmr : &ele->latest_mr, b, FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_NOT_DEAD, FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_PRUNED );
        }
        if( FD_LIKELY( b->child_idx!=ULONG_MAX ) ) { s = b->child_idx; b = fd_banks_bank_query( ctx->banks, s ); continue; }
      }
      while( s!=root_idx && b->sibling_idx==ULONG_MAX ) { s = b->parent_idx; b = fd_banks_bank_query( ctx->banks, s ); }
      if( s==root_idx ) break;
      s = b->sibling_idx; b = fd_banks_bank_query( ctx->banks, s );
    }
  }

  ulong advanceable_root_slot = bank->f.slot;
  int   root_epoch_changed    = bank->f.epoch!=published_root_bank->f.epoch;
  uchar              stake_history_data[ FD_SYSVAR_STAKE_HISTORY_BINCODE_SZ ];
  fd_stake_history_t stake_history_[1];
  fd_stake_history_t const * stake_history = fd_sysvar_stake_history_read( ctx->accdb, bank->accdb_fork_id, stake_history_data, stake_history_ );
  fd_txncache_advance_root( ctx->txncache, bank->txncache_fork_id );
  fd_progcache_advance_root( ctx->progcache, bank->progcache_fork_id );
  fd_accdb_advance_root( ctx->accdb, bank->accdb_fork_id );
  fd_sched_advance_root( ctx->sched, advanceable_root_idx );
  fd_banks_advance_root( ctx->banks, advanceable_root_idx, stake_history );
  if( FD_UNLIKELY( root_epoch_changed ) ) refresh_vote_account_staked( ctx, bank );

  for( ulong b=0UL; b<ctx->max_live_slots; b++ ) {
    if( FD_UNLIKELY( ctx->timing_slot_of_bank[ b ]!=fd_timing_slot_pool_idx_null( ctx->timing_slot_pool ) && !fd_banks_bank_query( ctx->banks, b ) ) ) timing_slot_release( ctx, b );
  }

  int snap_incremental;
  int snap_due = snapshot_due_for_root( ctx,
                                        published_root_block_height,
                                        advanceable_root_slot,
                                        bank->f.block_height,
                                        consensus_root_block_height,
                                        &snap_incremental );

  ctx->published_root_slot     = advanceable_root_slot;
  ctx->published_root_bank_idx = advanceable_root_idx;

  if( FD_UNLIKELY( snap_due ) ) {
    snapmk_start( ctx, stem, snap_incremental );
    if( FD_UNLIKELY( !snap_incremental ) ) {
      if( FD_UNLIKELY( ctx->snapmk.full_interval_blocks &&
                       bank->f.block_height>=ctx->snapmk.next_full_block_height ) ) {
        ulong interval = ctx->snapmk.full_interval_blocks;
        ctx->snapmk.next_full_block_height = ((bank->f.block_height/interval)+1UL)*interval;
      }
      if( FD_UNLIKELY( advanceable_root_slot>=ctx->snapmk.scheduled_at_slot ) ) {
        ctx->snapmk.scheduled_at_slot = ULONG_MAX;
      }
    }
    if( FD_UNLIKELY( ctx->snapmk.incremental_interval_blocks ) ) {
      ulong interval = ctx->snapmk.incremental_interval_blocks;
      ctx->snapmk.next_incremental_block_height = ((bank->f.block_height/interval)+1UL)*interval;
    }
  }

  return 1;
}

static int
try_prune_sched( fd_replay_tile_t * ctx ) {
  ulong bank_idx;
  int   pruned = 0;
  while( (bank_idx=fd_sched_pruned_block_next( ctx->sched ) )!=ULONG_MAX ) {
    fd_bank_t * bank = fd_banks_bank_query( ctx->banks, bank_idx );
    FD_TEST( bank );
    /* An evicted bank drains here with its verdict final: every
       in-flight task has resolved, so still PRUNABLE means none ruled
       it invalid (that would have converted it to DEAD and reported a
       dead row), and this is the block's only row.  A frozen victim
       already reported a completed row. */
    if( FD_UNLIKELY( bank->state==FD_BANK_STATE_PRUNABLE && !bank->block_completed_nanos ) ) {
      fd_block_id_ele_t * ele = &ctx->block_id_arr[ bank_idx ];
      report_block_incomplete( ctx, ele->slot, ele->block_id_seen ? &ele->dmr : &ele->latest_mr, bank,
                               FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_NOT_DEAD,
                               FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_EVICTED );
    }
    bank->refcnt--;
    FD_LOG_DEBUG(( "bank (idx=%lu) refcnt decremented to %lu for sched", bank->idx, bank->refcnt ));
    pruned = 1;
  }
  return pruned;
}

static int
try_prune_bank( fd_replay_tile_t * ctx ) {
  fd_banks_prune_cancel_info_t cancel_info[ 1 ];

  int pruned = fd_banks_prune_one_bank( ctx->banks, cancel_info );
  switch( pruned ) {
    case 2: { /* pruning bank + cancellation is needed */
      fd_txncache_cancel_fork( ctx->txncache,  cancel_info->txncache_fork_id );
      fd_progcache_cancel_fork( ctx->progcache, cancel_info->progcache_fork_id );
      fd_accdb_purge( ctx->accdb, cancel_info->accdb_fork_id );
      __attribute__((fallthrough));
    }
    case 1: { /* pruning bank + no cancellation is needed */
      /* A sched block exists, and can be marked dead, for a bank as
         soon as its first FEC has been ingested, which can happen
         before the bank ever set itself up for actual execution (e.g. a
         block that parses as bad on its very first FEC).  So always
         instruct sched to prune the block whenever banks prunes the
         bank.  The txncache/progcache/accdb forks, on the other hand,
         are only created once the bank started actual execution. */
      fd_sched_cancel( ctx->sched, cancel_info->bank_idx );
      timing_slot_release( ctx, cancel_info->bank_idx );
      return 1;
    }
    case 0: /* no bank to prune */
      return 0;
    default:
      FD_LOG_ERR(( "unreachable" ));
  }
}

static void
after_credit( fd_replay_tile_t *  ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in,
              int *               charge_busy ) {
  /* Publish slot state intervals before the halt checks. */
  fd_replay_slot_states_t * states = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
  states->cnt = fd_sched_slot_states_drain( ctx->sched, states->states );
  if( FD_UNLIKELY( states->cnt ) ) publish_replay_out( ctx, stem, REPLAY_SIG_SLOT_STATES, sizeof(fd_replay_slot_states_t) );

  if( FD_UNLIKELY( ctx->halt_replay && !ctx->is_leader ) ) return;
  if( FD_UNLIKELY( !ctx->is_booted || !ctx->wfs_complete ) ) return;

  /* The overall priority for the replay tile in order is:
     1. Make sure replay has room to progress:
        a. evicting pending FECs from the reassembler
        b. queueing up evictable banks for pruning if needed
        c. clearing any pending bank eviction victims.
     2. Drain outstanding bank references from the scheduler.  This
        happens after a block gets completed or a fork gets pruned.
     3. Notify sched and bank consumers of a new consensus root, then
        advance the storage root once old references drain.
     4. Replay.  If there is work to do for replay, do it.  This is
        more important than ingesting more FEC sets.
     5. If replay has nothing to do, ingest more FEC sets.
     WARNING: The ordering here is VERY load bearing and it should not
     be changed without extreme caution. */

  if( FD_UNLIKELY( try_prune_sched( ctx ) ) ) {
    *charge_busy = 1;
    *opt_poll_in = 0;
    return;
  }

  if( FD_UNLIKELY( try_notify_consensus_root( ctx, stem ) ) ) {
    *charge_busy = 1;
    *opt_poll_in = 0;
    return;
  }

  if( FD_UNLIKELY( try_prune_bank( ctx ) ) ) {
    *charge_busy = 1;
    *opt_poll_in = 0;
    return;
  }

  if( FD_UNLIKELY( try_update_parent_bank( ctx, stem ) ) ) {
    *charge_busy = 1;
    *opt_poll_in = 0;
    return;
  }

  if( FD_UNLIKELY( try_become_leader( ctx, stem, FD_METRICS_SAMPLE_REASON_LEADER_START, 0UL ) ) ) {
    *charge_busy = 1;
    *opt_poll_in = 0;
    return;
  }

  if( FD_UNLIKELY( try_fini_leader( ctx, stem ) ) ) {
    *charge_busy = 1;
    *opt_poll_in = 0;
    return;
  }

  if( FD_UNLIKELY( try_advance_published_root( ctx, stem ) ) ) {
    *charge_busy = 1;
    *opt_poll_in = 0;
    return;
  }

  if( FD_LIKELY( try_replay( ctx, stem ) ) ) {
    *charge_busy = 1;
    *opt_poll_in = 0;
    return;
  }

  ctx->execrp_idle_cnt++;
}

static int
before_frag( fd_replay_tile_t * ctx,
             ulong              in_idx,
             ulong              seq FD_PARAM_UNUSED,
             ulong              sig ) {

  if( FD_UNLIKELY( ctx->in_kind[ in_idx ]==IN_KIND_GOSSIP_OUT && sig!=FD_GOSSIP_UPDATE_TAG_WFS_DONE ) ) return 1;
  return 0;
}

static void
process_exec_task_done( fd_replay_tile_t *          ctx,
                        fd_stem_context_t *         stem,
                        fd_execrp_task_done_msg_t * msg,
                        ulong                       sz,
                        ulong                       sig ) {

  ulong exec_tile_idx = sig&0xFFFFFFFFUL;
  FD_TEST( sz==sizeof(fd_execrp_task_done_msg_t) );

  fd_bank_t * bank = fd_banks_bank_query( ctx->banks, msg->bank_idx );
  FD_TEST( bank );
  bank->refcnt--;

  switch( sig>>32 ) {
    case FD_EXECRP_TT_TXN_EXEC: {
      ulong txn_idx           = msg->txn_exec->txn_idx;
      ulong max_compute_units = fd_cost_tracker_store_peek( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id )->block_cost_limit;
      fd_cost_tracker_store_unpin( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id );

      if( FD_UNLIKELY( !msg->txn_exec->is_committable && bank->state!=FD_BANK_STATE_DEAD) ) {
        /* Every transaction in a valid block has to execute.
           Otherwise, we should mark the block as dead.  Non-committable
           means the txn failed before account loading or failed the cost
           tracker; txn_err distinguishes the cases for telemetry. */
        int dead_reason;
        switch( msg->txn_exec->txn_err ) {
          case FD_RUNTIME_TXN_ERR_WOULD_EXCEED_MAX_BLOCK_COST_LIMIT:
            dead_reason = FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_BLOCK_COST_LIMIT;
            break;
          case FD_RUNTIME_TXN_ERR_WOULD_EXCEED_MAX_ACCOUNT_COST_LIMIT:
            dead_reason = FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_ACCOUNT_COST_LIMIT;
            break;
          case FD_RUNTIME_TXN_ERR_WOULD_EXCEED_MAX_VOTE_COST_LIMIT:
            dead_reason = FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_VOTE_COST_LIMIT;
            break;
          case FD_RUNTIME_TXN_ERR_WOULD_EXCEED_ACCOUNT_DATA_BLOCK_LIMIT:
          case FD_RUNTIME_TXN_ERR_WOULD_EXCEED_ACCOUNT_DATA_TOTAL_LIMIT:
            dead_reason = FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_ACCOUNT_DATA_LIMIT;
            break;
          case FD_RUNTIME_TXN_ERR_ACCOUNT_LOADED_TWICE: /* exec-path duplicate, same taxonomy as the chkdup ruling */
            dead_reason = FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_DUPLICATE_ACCOUNT;
            break;
          default:
            dead_reason = FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_TXN_FAILED_TO_LOAD;
        }
        mark_bank_dead( ctx, stem, bank->idx, dead_reason, FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_NOT_ABANDONED, NULL );
        fd_sched_block_abandon( ctx->sched, bank->idx, FD_SCHED_ABANDON_INVALID );
      }
      fd_sched_txn_alts_t alts[ 1 ] = { { .cnt = msg->txn_exec->alt_writable_cnt, .addrs = fd_type_pun_const( ctx->execrp_result[ exec_tile_idx ].alt_writable ) } };
      int res = fd_sched_task_done( ctx->sched, FD_SCHED_TT_TXN_EXEC, txn_idx, exec_tile_idx, alts->cnt ? alts : NULL );
      if( FD_UNLIKELY( res && bank->state!=FD_BANK_STATE_DEAD ) ) {
        mark_bank_dead( ctx, stem, bank->idx, sched_dead_reason_to_event( res ), FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_NOT_ABANDONED, NULL );
      }
      fd_sched_txn_info_t * txn_info = fd_sched_get_txn_info( ctx->sched, txn_idx );
      txn_info->flags |= FD_SCHED_TXN_EXEC_DONE;
      txn_info->bank_seq = msg->txn_exec->bank_seq;

      txn_info->tick_load_start        = msg->txn_exec->tick_load_start;
      txn_info->tick_check_start       = msg->txn_exec->tick_check_start;
      txn_info->tick_exec_start        = msg->txn_exec->tick_exec_start;
      txn_info->tick_commit_start      = msg->txn_exec->tick_commit_start;
      txn_info->tick_commit_end        = msg->txn_exec->tick_commit_end;

      txn_info->compute_units_consumed = msg->txn_exec->compute_units_consumed;
      txn_info->max_compute_units      = max_compute_units;
      txn_info->transaction_fee        = msg->txn_exec->transaction_fee;
      txn_info->priority_fee           = msg->txn_exec->priority_fee;
      txn_info->tips                   = msg->txn_exec->tips;
      if( FD_LIKELY( !(txn_info->flags&FD_SCHED_TXN_SIGVERIFY_DONE)||!txn_info->txn_err ) ) { /* Set execution status if sigverify hasn't happened yet or if sigverify was a success. */
        txn_info->txn_err = msg->txn_exec->txn_err;
        txn_info->flags  |= fd_ulong_if( msg->txn_exec->is_committable, FD_SCHED_TXN_IS_COMMITTABLE, 0UL );
        txn_info->flags  |= fd_ulong_if( msg->txn_exec->is_fees_only,   FD_SCHED_TXN_IS_FEES_ONLY,   0UL );
        txn_info->flags  |= fd_ulong_if( msg->txn_exec->is_noop,        FD_SCHED_TXN_IS_NOOP,        0UL );
      }
      if( FD_UNLIKELY( (txn_info->flags&FD_SCHED_TXN_REPLAY_DONE)==FD_SCHED_TXN_REPLAY_DONE ) ) { /* UNLIKELY because generally exec happens before sigverify. */
        publish_txn_executed( ctx, stem, bank->idx, txn_idx );
      }
      break;
    }
    case FD_EXECRP_TT_TXN_SIGVERIFY: {
      ulong cnt = msg->txn_sigverify->cnt;
      FD_TEST( cnt && cnt<=FD_EXECRP_SIGVERIFY_SIG_PARA );
      int err = msg->txn_sigverify->err;
      for( ulong i=0UL; i<cnt; i++ ) {
        fd_sched_txn_info_t * txn_info = fd_sched_get_txn_info( ctx->sched, msg->txn_sigverify->txn_idx[ i ] );
        txn_info->flags |= FD_SCHED_TXN_SIGVERIFY_DONE;
        if( FD_UNLIKELY( err ) ) {
          /* The block dies on any failed signature, so every
             transaction of the task carries the failure. */
          txn_info->txn_err = FD_RUNTIME_TXN_ERR_SIGNATURE_FAILURE;
          txn_info->flags  &= ~FD_SCHED_TXN_IS_COMMITTABLE;
          txn_info->flags  &= ~FD_SCHED_TXN_IS_FEES_ONLY;
          txn_info->flags  &= ~FD_SCHED_TXN_IS_NOOP;
        }
      }
      if( FD_UNLIKELY( err && bank->state!=FD_BANK_STATE_DEAD ) ) {
        /* Every transaction in a valid block has to sigverify.
           Otherwise, we should mark the block as dead.  Also freeze the
           bank if possible. */
        mark_bank_dead( ctx, stem, bank->idx, FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_SIGVERIFY_FAILED, FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_NOT_ABANDONED, NULL );
        fd_sched_block_abandon( ctx->sched, bank->idx, FD_SCHED_ABANDON_INVALID );
      }
      int res = fd_sched_task_done( ctx->sched, FD_SCHED_TT_TXN_SIGVERIFY, ULONG_MAX, exec_tile_idx, NULL );
      FD_TEST( res==0 );
      for( ulong i=0UL; i<cnt; i++ ) {
        ulong txn_idx = msg->txn_sigverify->txn_idx[ i ];
        fd_sched_txn_info_t const * txn_info = fd_sched_get_txn_info( ctx->sched, txn_idx );
        if( FD_LIKELY( (txn_info->flags&FD_SCHED_TXN_REPLAY_DONE)==FD_SCHED_TXN_REPLAY_DONE ) ) {
          publish_txn_executed( ctx, stem, bank->idx, txn_idx );
        }
      }
      break;
    }
    case FD_EXECRP_TT_POH_HASH: {
      task_timing_done( ctx, exec_tile_idx, bank->idx );
      int res = fd_sched_task_done( ctx->sched, FD_SCHED_TT_POH_HASH, ULONG_MAX, exec_tile_idx, msg->poh_hash );
      if( FD_UNLIKELY( res && bank->state!=FD_BANK_STATE_DEAD ) ) {
        mark_bank_dead( ctx, stem, bank->idx, sched_dead_reason_to_event( res ), FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_NOT_ABANDONED, NULL );
      }
      break;
    }
    case FD_EXECRP_TT_CERT_VERIFY: {
      task_timing_done( ctx, exec_tile_idx, bank->idx );
      FD_TEST( bank->footer_task_cnt );
      bank->footer_task_cnt--;
      if( msg->cert_verify->has_hm ) fd_footer_cache_hash_insert( ctx->footer_cache, ctx->cert_payload[ exec_tile_idx ], ctx->cert_payload_sz[ exec_tile_idx ], &msg->cert_verify->hm );
      if( FD_UNLIKELY( msg->cert_verify->err && bank->state!=FD_BANK_STATE_DEAD ) ) {
        mark_bank_dead( ctx, stem, bank->idx, FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_BAD_FOOTER, FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_NOT_ABANDONED, NULL );
        fd_sched_block_abandon( ctx->sched, bank->idx, FD_SCHED_ABANDON_INVALID );
      }
      replay_footer_task_done( ctx, stem, bank );
      FD_TEST( !fd_sched_task_done( ctx->sched, FD_SCHED_TT_CERT_VERIFY, ULONG_MAX, exec_tile_idx, NULL ) );
      break;
    }
    case FD_EXECRP_TT_REWARDS: {
      task_timing_done( ctx, exec_tile_idx, bank->idx );
      FD_TEST( bank->footer_task_cnt && ctx->rewards_in_flight_cnt );
      bank->footer_task_cnt--;
      ctx->rewards_in_flight_cnt--;
      if( FD_UNLIKELY( msg->rewards->err ) ) {
        if( bank->state!=FD_BANK_STATE_DEAD ) {
          mark_bank_dead( ctx, stem, bank->idx, FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_BAD_FOOTER, FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_NOT_ABANDONED, NULL );
          fd_sched_block_abandon( ctx->sched, bank->idx, FD_SCHED_ABANDON_INVALID );
        }
      } else {
        fd_replay_footer_end_t * end = ctx->footer_end + bank->idx;
        end->leader_credits = fd_ulong_sat_add( end->leader_credits, msg->rewards->leader_credits );
        fd_lthash_add( fd_bank_lthash_locking_modify( bank ), &ctx->execrp_result[ exec_tile_idx ].lthash );
        fd_bank_lthash_end_locking_modify( bank );
      }
      replay_footer_task_done( ctx, stem, bank );
      FD_TEST( !fd_sched_task_done( ctx->sched, FD_SCHED_TT_REWARDS, ULONG_MAX, exec_tile_idx, NULL ) );
      break;
    }
    case FD_EXECRP_TT_LTHASH_SUB:
    case FD_EXECRP_TT_LTHASH_ADD: {
      task_timing_done( ctx, exec_tile_idx, bank->idx );
      ulong task_type = (sig>>32)==FD_EXECRP_TT_LTHASH_SUB ? FD_SCHED_TT_LTHASH_SUB : FD_SCHED_TT_LTHASH_ADD;
      int res = fd_sched_task_done( ctx->sched, task_type, ULONG_MAX, exec_tile_idx, &ctx->execrp_result[ exec_tile_idx ].lthash );
      FD_TEST( res==0 );
      break;
    }
    default: FD_LOG_CRIT(( "unexpected sig 0x%lx", sig ));
  }

  /* Reference counter just decreased, and an exec tile just got freed
     up.  If there's a need to be more aggressively pruning, we could
     check here if more slots just became publishable and publish.  Not
     publishing here shouldn't bloat the fork tree too much though.  We
     mark minority forks dead as soon as we can, and execution dispatch
     stops on dead blocks.  So shortly afterwards, dead blocks should be
     eligible for pruning as in-flight transactions retire from the
     execution pipeline. */

}

/* Processes a FEC set directly from the rotor dcache.
   All FECs processed by this function must be safe to be forever
   removed from the dcache. */
static void
process_rotor_fec( fd_replay_tile_t       * ctx,
                   fd_stem_context_t      * stem,
                   fd_repair_out_fec_t    * fec ) {
  if( FD_LIKELY( fec->highest_fec_complete_slot && ( ctx->catch_up_max_fec_slot==ULONG_MAX || fec->highest_fec_complete_slot>ctx->catch_up_max_fec_slot ) ) ) {
    ctx->catch_up_max_fec_slot = fec->highest_fec_complete_slot;
    ctx->catch_up_tip_advance_cnt++;
  }

  /* Our own slot-complete FEC set (see can_process_rotor_fec): its
     merkle root chains the next slot, and its block id lets
     try_fini_leader end the slot.  The block isn't replayed, so its
     payload isn't read. */
  if( FD_UNLIKELY( fec->is_leader ) ) {
    FD_TEST( fec->slot_complete );
    fd_block_id_ele_t * ele = &ctx->block_id_arr[ ctx->leader_bank->idx ];
    ele->latest_mr      = fec->mr;
    ele->latest_fec_idx = fec->fec_set_idx;
    ele->fec_cnt        = fec->fec_set_idx/FD_FEC_SHRED_CNT+1U; /* every FEC set of the block, an abandoned prefix included */
    ele->block_id_seen  = 1;
    ele->dmr            = fec->block_id;
    ele->finalized      = !!fec->is_finalized;
    ele->block_info     = fd_block_id( fec->slot, fec->block_id.uc );
    fd_block_id_map_ele_remove( ctx->block_id_map, &ele->block_info, NULL, ctx->block_id_arr ); /* a stale, evicted copy */
    FD_TEST( fd_block_id_map_ele_insert( ctx->block_id_map, ele, ctx->block_id_arr ) );
    return;
  }

  ulong parent_bank_idx = ULONG_MAX;
  if( FD_UNLIKELY( fec->fec_set_idx==fec->update_parent_fec_idx ) ) {
    fd_block_id_t parent_key = fd_block_id( fec->parent_slot, fec->parent_block_id.uc );
    fd_block_id_ele_t * parent = fd_block_id_map_ele_query( ctx->block_id_map, &parent_key, NULL, ctx->block_id_arr );
    FD_TEST( parent );
    parent_bank_idx = fd_block_id_ele_get_idx( ctx->block_id_arr, parent );
  } else {
    /* Known blocks use {slot, block_id}; turbine blocks use {slot, 0}
       until their slot-complete FEC rekeys the bank. */
    fd_block_id_t key = { .slot = fec->slot };
    if( FD_LIKELY( fec->is_known ) ) {
      key = fd_block_id( fec->slot, fec->block_id.uc );
    }

    fd_block_id_ele_t * parent = fd_block_id_map_ele_query( ctx->block_id_map, &key, NULL, ctx->block_id_arr );
    FD_TEST( parent );
    parent_bank_idx = fd_block_id_ele_get_idx( ctx->block_id_arr, parent );
  }

  fd_bank_t * parent_bank = fd_banks_bank_query( ctx->banks, parent_bank_idx );
  FD_TEST( parent_bank );

  if( FD_UNLIKELY( parent_bank->state==FD_BANK_STATE_DEAD ) ) {
    FD_LOG_WARNING(( "parent bank is dead for slot %lu, fec set idx %u, parent slot %lu, dropping", fec->slot, fec->fec_set_idx, fec->parent_slot ));
    return;
  }

  long work = fd_tickcount();

  fd_store_fec_data_view_t data_view[1];
  fd_rwlock_read( &ctx->store->fec_lock );
  fd_store_fec_t * store_fec = fd_store_query( ctx->map_join, &fec->mr );
  ctx->metrics.store_query_cnt++;
  int view_err = store_fec ? fd_store_fec_data_view( ctx->store, ctx->store_disk_fd, store_fec, data_view ) : -1;
  fd_rwlock_unread( &ctx->store->fec_lock );

  /* A missing store entry is expected: replay removes FEC sets when
     publishing the root, so a FEC delivered for a slice that has
     since been pruned/rooted is no longer in the store.  The lookup and
     payload pin are one lifetime transaction under fec_lock: remove may
     unlink the key only after the view has pinned the pool element. */
  if( FD_UNLIKELY( !store_fec || view_err ) ) {
    ctx->metrics.store_query_missing_cnt++;
    FD_BASE58_ENCODE_32_BYTES( fec->mr.key, key_b58 );
    FD_LOG_INFO(( "store fec for slot: %lu unavailable (pruned by publish); abandoning slice. root: %lu. merkle: %s", fec->slot, ctx->consensus_root_slot, key_b58 ));
    return;
  }

  long now = fd_log_wallclock();
  fd_block_id_ele_t * block_id_ele;
  fd_bank_t *         bank;
  if( FD_UNLIKELY( fec->fec_set_idx==fec->update_parent_fec_idx ) ) {
    /* Give up on the prefix bank if it exists: the block is not at
       fault, so its sched block is discarded, not invalid, and
       SLOT_DEAD is not published. */
    fd_block_id_t       prefix_key = fec->is_known ? fd_block_id( fec->slot, fec->block_id.uc ) : (fd_block_id_t){ .slot = fec->slot };
    fd_block_id_ele_t * prefix     = fec->update_parent_fec_idx ? live_block_id_ele( ctx, fd_block_id_map_ele_query( ctx->block_id_map, &prefix_key, NULL, ctx->block_id_arr ) ) : NULL;
    if( FD_UNLIKELY( prefix ) ) {
      ulong opt_idx = fd_block_id_ele_get_idx( ctx->block_id_arr, prefix );
      FD_TEST( fd_block_id_map_ele_remove( ctx->block_id_map, &prefix->block_info, NULL, ctx->block_id_arr )==prefix );
      fd_sched_block_abandon( ctx->sched, opt_idx, FD_SCHED_ABANDON_DISCARDED );
      ulong dead_idxs_cnt = 0UL;
      fd_banks_mark_bank_dead( ctx->banks, opt_idx, ctx->dead_idxs, &dead_idxs_cnt );
      for( ulong i=0UL; i<dead_idxs_cnt; i++ ) {
        fd_block_id_ele_t * dead = &ctx->block_id_arr[ ctx->dead_idxs[ i ] ];
        timing_slot_release( ctx, ctx->dead_idxs[ i ] );
        report_block_incomplete( ctx, dead->slot, dead->block_id_seen ? &dead->dmr : &dead->latest_mr, fd_banks_bank_query( ctx->banks, ctx->dead_idxs[ i ] ),
                                 FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_NOT_DEAD, FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_REPARENTED );
      }
      FD_LOG_INFO(( "abandoned optimistic bank (idx=%lu, slot=%lu), replaying the slot from its UpdateParent", opt_idx, fec->slot ));
      try_prune_sched( ctx );
    }
    bank = fd_banks_new_bank( ctx->banks, parent_bank_idx, now, 0 );

    block_id_ele = &ctx->block_id_arr[ bank->idx ];
    /* Clear the previous occupant of this reused bank idx  */
    if( FD_LIKELY( fd_block_id_map_ele_query( ctx->block_id_map, &block_id_ele->block_info, NULL, ctx->block_id_arr )==block_id_ele ) ) {
      FD_TEST( fd_block_id_map_ele_remove( ctx->block_id_map, &block_id_ele->block_info, NULL, ctx->block_id_arr ) );
    }

    block_id_ele->block_id_seen  = 0;
    block_id_ele->bank_seq       = bank->bank_seq;
    block_id_ele->slot           = fec->slot;
    block_id_ele->latest_fec_idx = fec->fec_set_idx;
    block_id_ele->fec_cnt        = 0U;
    block_id_ele->finalized      = 0;
    block_id_ele->block_info     = fec->is_known ? fd_block_id( fec->slot, fec->block_id.uc ) : (fd_block_id_t){ .slot = fec->slot };

    /* If this fec 0 is rebuilding an evicted block (recovery redelivery),
       the evicted bank's stale map entry may still hold this key at a
       DIFFERENT idx. */
    fd_block_id_map_ele_remove( ctx->block_id_map, &block_id_ele->block_info, NULL, ctx->block_id_arr ); // evicted / stale entry
    FD_TEST( fd_block_id_map_ele_insert( ctx->block_id_map, block_id_ele, ctx->block_id_arr ) );
  } else { /* FEC for the middle or end of a block */
    /* Assign bank idx + seqno to the FEC.  Update block id pool ele.
       The block stays keyed by {slot, 0} in the compound map. */
    block_id_ele = &ctx->block_id_arr[ parent_bank_idx ];
    block_id_ele->latest_fec_idx = fec->fec_set_idx;
    bank = fd_banks_bank_query( ctx->banks, parent_bank_idx );
  }

  block_id_ele->latest_mr = fec->mr;

  if( FD_UNLIKELY( ctx->report_runtime_diffs && block_id_ele->fec_cnt<FD_FEC_BLK_MAX ) ) {
    ctx->fec_chain[ bank->idx*FD_FEC_BLK_MAX + block_id_ele->fec_cnt ] = fec->mr;
  }
  block_id_ele->fec_cnt++;

  fd_reception_stats_t * stats = &ctx->reception_stats[ bank->idx ];
  stats->bank_seq      = bank->bank_seq;
  stats->fec_set_idx   = fec->fec_set_idx;
  stats->votor_repaired = fec->votor_repaired;

  if( FD_UNLIKELY( fec->slot_complete ) ) {
    FD_BASE58_ENCODE_32_BYTES( fec->block_id.uc, block_id_b58 );
    FD_LOG_INFO(( "slot %lu fec set idx %u slot_bid %s is complete, inserted to map. finalized: %d", fec->slot, fec->fec_set_idx, block_id_b58, fec->is_finalized ));
    block_id_ele->block_id_seen = 1;
    block_id_ele->dmr           = fec->block_id;
    block_id_ele->finalized     = !!fec->is_finalized;

    /* Block is complete and DMR block id is now known, so re-key. */
    FD_TEST( fd_block_id_map_ele_remove( ctx->block_id_map, &block_id_ele->block_info, NULL, ctx->block_id_arr )==block_id_ele );
    fd_block_id_t key = fd_block_id( fec->slot, fec->block_id.uc );
    block_id_ele->block_info = key;
    fd_block_id_map_ele_remove( ctx->block_id_map, &key, NULL, ctx->block_id_arr ); // evicted / stale entry
    FD_TEST( fd_block_id_map_ele_insert( ctx->block_id_map, block_id_ele, ctx->block_id_arr ) );
  }

  /* Forks form a partial ordering over FEC sets. The Rotor tile
     delivers FEC sets in-order per fork, but FEC set ordering across
     forks is arbitrary */
  fd_sched_fec_t sched_fec[ 1 ];
  sched_fec->shred_cnt         = FD_FEC_SHRED_CNT;
  sched_fec->is_last_in_batch  = !!fec->data_complete;
  sched_fec->is_last_in_block  = !!fec->slot_complete;
  sched_fec->bank_idx          = bank->idx;
  sched_fec->parent_bank_idx   = bank->parent_idx;
  sched_fec->slot              = fec->slot;
  sched_fec->parent_slot       = fec->parent_slot;
  sched_fec->is_first_in_block       = fec->fec_set_idx==fec->update_parent_fec_idx;
  sched_fec->starts_at_update_parent = sched_fec->is_first_in_block && fec->update_parent_fec_idx!=0U; /* the feature is checked at BLOCK_START, after the bank is cloned */
  sched_fec->fec               = store_fec;
  sched_fec->data              = data_view->data;
  sched_fec->alut_ctx->fork_id = fd_banks_bank_query( ctx->banks, ctx->published_root_bank_idx )->accdb_fork_id;
  sched_fec->alut_ctx->accdb   = ctx->accdb;
  sched_fec->alut_ctx->els     = ctx->published_root_slot;
  sched_fec->completed_ns      = fec->fec_completed_ts_nanos;

  if( sched_fec->is_first_in_block ) {
    bank->refcnt++;
    FD_LOG_DEBUG(( "bank (idx=%lu, slot=%lu) refcnt incremented to %lu for sched", bank->idx, sched_fec->slot, bank->refcnt ));
  }

  int ingested = fd_sched_fec_ingest( ctx->sched, sched_fec );
  fd_store_fec_data_view_release( ctx->store, data_view );

  if( FD_UNLIKELY( !ingested ) ) {
    int dr = sched_block_dead_reason_to_event( ctx, sched_fec->bank_idx );
    int ar = dr==FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_NOT_DEAD ? FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_PRUNED
                                                               : FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_NOT_ABANDONED;
    mark_bank_dead( ctx, stem, sched_fec->bank_idx, dr, ar, NULL );
    return;
  }

  fd_histf_sample( ctx->metrics.store_query_work, (ulong)( fd_tickcount() - work ) );
  ctx->execrp_idle_cnt = 0UL;
  return;
}

static void
process_resolv_slot_completed( fd_replay_tile_t * ctx, ulong bank_idx ) {
  fd_bank_t * bank = fd_banks_bank_query( ctx->banks, bank_idx );
  FD_TEST( bank );
  bank->refcnt--;
  FD_LOG_DEBUG(( "bank (idx=%lu, slot=%lu) refcnt decremented to %lu for resolv", bank->idx, bank->f.slot, bank->refcnt ));
}

static inline void
maybe_verify_shred_version( fd_replay_tile_t * ctx ) {
  if( FD_LIKELY( ctx->has_genesis_hash && ctx->hard_fork_cnt!=ULONG_MAX ) ) {
    ctx->shred_version = compute_shred_version( ctx->genesis_hash->uc, ctx->hard_forks, ctx->hard_fork_cnt );
  }

  if( FD_LIKELY( ctx->expected_shred_version && ctx->ipecho_shred_version ) ) {
    if( FD_UNLIKELY( ctx->expected_shred_version!=ctx->ipecho_shred_version ) ) {
      FD_LOG_ERR(( "shred version mismatch: expected %u but got %u from ipecho", ctx->expected_shred_version, ctx->ipecho_shred_version ) );
    }
  }

  /* The configured shred version is the post-restart one.  Compare it
     only on the boot bank: before boot the hard forks are the full
     snapshot's, predating the restart. */
  if( FD_UNLIKELY( ctx->wfs_enabled && !ctx->is_booted && ctx->expected_shred_version ) ) return;

  if( FD_LIKELY( ctx->shred_version && (ctx->expected_shred_version || ctx->ipecho_shred_version) ) ) {
    ushort expected_shred_version = ctx->expected_shred_version ? ctx->expected_shred_version : ctx->ipecho_shred_version;
    ushort actual_shred_version   = ctx->shred_version;

    if( FD_UNLIKELY( expected_shred_version!=actual_shred_version ) ) {
      char const * expected_source = ctx->expected_shred_version ?
                                     "[consensus.expected_shred_version]" : "the boot entrypoint";
      FD_LOG_ERR(( "genesis.bin at `%s` plus the loaded snapshot's hard_forks give shred version %hu, "
                   "but %s reports %hu. Delete genesis.bin to re-download it, or the snapshot if it "
                   "predates the latest hard fork, and restart.",
                   ctx->genesis_path, actual_shred_version, expected_source, expected_shred_version ));
    }
  }
}

static inline void
maybe_verify_genesis_timestamp( fd_replay_tile_t * ctx ) {
  if( FD_LIKELY( !ctx->has_expected_genesis_timestamp || !ctx->has_genesis_timestamp ) ) return;
  if( FD_LIKELY( ctx->genesis_timestamp==ctx->expected_genesis_timestamp ) ) return;

  FD_LOG_ERR(( "Your genesis.bin file at `%s` has a genesis timestamp of %lu but the snapshot you loaded has a genesis "
               "timestamp of %lu. This either means that the genesis.bin file you have is for a different cluster than "
               "the one you are trying to connect to, or you have loaded a snapshot for the wrong cluster. In either "
               "case, you can delete the problematic file and restart the node to download the correct one automatically.",
               ctx->genesis_path, ctx->genesis_timestamp, ctx->expected_genesis_timestamp ));
}

/* snapmk_start instructs the snapmk tile to start producing a snapshot. */

static void
snapmk_start( fd_replay_tile_t *  ctx,
              fd_stem_context_t * stem,
              int                 incremental ) {

  FD_CHECK_CRIT( !ctx->snapmk.active, "snapshot creation already in progress" );

  /* pin current produced bank */
  fd_bank_t * bank = fd_banks_bank_query( ctx->banks, ctx->published_root_bank_idx );
  FD_CHECK_CRIT( bank, "invalid published_root_bank_idx" );

  if( FD_UNLIKELY( incremental ) ) {
    FD_CHECK_CRIT( ctx->snapmk.base_slot!=ULONG_MAX, "incremental snapshot without a base full snapshot" );
    FD_CHECK_CRIT( bank->f.slot>ctx->snapmk.base_slot, "incremental snapshot at or below its base slot" );
  }

  bank->refcnt++;
  ctx->snapmk.bank_idx    = bank->idx;
  ctx->snapmk.incremental = !!incremental;

  /* Snapmk reads the bank's epoch credits in place, so they stay
     pinned in memory until snapmk_done. */
  FD_TEST( fd_epoch_credits_view_init( ctx->snapmk.epoch_credits_view, fd_bank_epoch_credits( bank ), bank->epoch_credits_fork_id ) );

  /* Send SNAP_START message to snapmk. */
  fd_replay_snap_start_t * msg = fd_chunk_to_laddr( ctx->snapmk_out->mem, ctx->snapmk_out->chunk );
  *msg = (fd_replay_snap_start_t) {
    .bank_idx  = ctx->published_root_bank_idx,
    .base_slot = incremental ? ctx->snapmk.base_slot : bank->f.slot,
    .slot      = bank->f.slot,
    .leader    = bank->leader
  };
  ulong out_idx = ctx->snapmk_out->idx;
  ulong sig     = REPLAY_SIG_SNAP_START;
  ulong chunk   = ctx->snapmk_out->chunk;
  ulong tspub   = fd_frag_meta_ts_comp( fd_tickcount() );
  ulong sz      = sizeof(fd_replay_snap_start_t);
  ulong seq     = fd_stem_publish( stem, out_idx, sig, chunk, sz, 0UL, 0UL, tspub );
  ctx->snapmk_out->chunk = fd_dcache_compact_next( ctx->snapmk_out->chunk, sz, ctx->snapmk_out->chunk0, ctx->snapmk_out->wmark );

  /* wake up the snapmk tile */
  fd_frag_meta_t * replay_snapmk = stem->mcaches[ out_idx ];
  ulong *          snap_sync     = fd_mcache_seq_laddr( replay_snapmk );
  fd_mcache_seq_update( snap_sync, fd_seq_inc( seq, 1UL ) );
  long ret = syscall( SYS_futex, snap_sync, FUTEX_WAKE, 1 );
  if( FD_UNLIKELY( ret<0 ) ) {
    FD_LOG_ERR(( "FUTEX_WAKE(snap_sync,seq=%u) failed (%i-%s)", (uint)seq, errno, fd_io_strerror( errno ) ));
  }

  /* update internal state */
  ctx->snapmk.active = 1;
}

/* snapmk_done reacts to the snapmk tile reporting completion. */

static void
snapmk_done( fd_replay_tile_t *  ctx,
             fd_stem_context_t * stem,
             int                 success ) {
  (void)stem;

  FD_CHECK_CRIT( ctx->snapmk.active, "spurious snap complete msg (not creating snapshot)" );

  /* release bank */
  fd_bank_t * bank = fd_banks_bank_query( ctx->banks, ctx->snapmk.bank_idx );
  FD_CHECK_CRIT( bank, "invalid snapmk.bank_idx" );
  FD_CHECK_CRIT( bank->refcnt > 0UL, "invalid snapmk.bank_idx refcnt" );

  /* A completed full snapshot becomes the base of later incrementals. */
  if( FD_LIKELY( success && !ctx->snapmk.incremental ) ) {
    ctx->snapmk.base_slot = bank->f.slot;
  }

  if( FD_LIKELY( success ) ) {
    if( FD_UNLIKELY( ctx->snapmk.incremental ) ) {
      ctx->snapmk.snap_finished_incr = bank->f.slot;
      ctx->snapmk.snap_produced_incr_cnt++;
    } else {
      ctx->snapmk.snap_finished_full = bank->f.slot;
    }
  }

  fd_epoch_credits_view_fini( ctx->snapmk.epoch_credits_view );
  bank->refcnt--;
  ctx->snapmk.active = 0;
}

static void
msg_snapmk( fd_replay_tile_t *  ctx,
            fd_stem_context_t * stem,
            ulong               msg_type,
            ulong               in_idx,
            ulong               chunk ) {
  switch( msg_type ) {
  case FD_SNAPMK_MSG_FOUND: {
    fd_snapmk_msg_found_t const * found = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );
    if( FD_UNLIKELY( found->base_slot==ULONG_MAX ) ) {
      if( found->slot > ctx->snapmk.snap_finished_full ) ctx->snapmk.snap_finished_full = found->slot;
    } else {
      if( found->slot > ctx->snapmk.snap_finished_incr ) ctx->snapmk.snap_finished_incr = found->slot;
    }
    break;
  }
  case FD_SNAPMK_MSG_DELETED: {
    /* Zeroing loses older surviving snapshots, but keeping a stale
       watermark would claim one that no longer exists. */
    fd_snapmk_msg_deleted_t const * deleted = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );
    if( FD_UNLIKELY( deleted->base_slot==ULONG_MAX ) ) {
      if( deleted->slot==ctx->snapmk.snap_finished_full ) ctx->snapmk.snap_finished_full = 0UL;
    } else {
      if( deleted->slot==ctx->snapmk.snap_finished_incr ) ctx->snapmk.snap_finished_incr = 0UL;
    }
    break;
  }
  case FD_SNAPMK_MSG_CREATED:
    snapmk_done( ctx, stem, 1 );
    break;
  case FD_SNAPMK_MSG_FAILED:
    snapmk_done( ctx, stem, 0 );
    break;
  default:
    break;
  }
}

/* admin command handlers
   every admin command must trigger one response frag */

static void
admin_respond( fd_replay_tile_t *  ctx,
               fd_stem_context_t * stem,
               ulong               orig,
               ulong               err ) {
  ulong ctl   = fd_frag_meta_ctl( orig, 0, 0, !!err );
  ulong tspub = fd_frag_meta_ts_comp( fd_tickcount() );
  fd_stem_publish( stem, ctx->admin_out_idx, err, 0UL, 0UL, ctl, 0UL, tspub );
}

static void
admin_snap_create( fd_replay_tile_t *  ctx,
                   fd_stem_context_t * stem,
                   ulong               sig ) {
  ulong target_slot = sig;

  if( FD_UNLIKELY( !ctx->snapmk.supported ) ) {
    FD_LOG_WARNING(( "admin requested snapshot creation, but current config cannot create snapshots. increase [layout.snapzp_tile_count]?" ));
    admin_respond( ctx, stem, FD_ADMINCTL_CMD_SNAP_CREATE, FD_ADMINCTL_RESULT_UNSUPPORTED );
    return;
  }

  if( FD_UNLIKELY( !ctx->is_booted ) ) {
    FD_LOG_WARNING(( "admin requested snapshot creation, but client has not yet started" ));
    admin_respond( ctx, stem, FD_ADMINCTL_CMD_SNAP_CREATE, FD_SNAPSHOT_CREATE_RESULT_NOT_READY );
    return;
  }

  if( FD_UNLIKELY( target_slot ) ) {
    if( FD_UNLIKELY( target_slot<=ctx->published_root_slot ) ) {
      FD_LOG_WARNING(( "admin requested snapshot creation at slot %lu, but rooting is already past it (published root slot %lu)", target_slot, ctx->published_root_slot ));
      admin_respond( ctx, stem, FD_ADMINCTL_CMD_SNAP_CREATE, FD_SNAPSHOT_CREATE_RESULT_SLOT_IN_PAST );
      return;
    }


    if( FD_UNLIKELY( ctx->snapmk.scheduled_at_slot!=ULONG_MAX &&
                     ctx->snapmk.scheduled_at_slot!=target_slot ) ) {
      FD_LOG_WARNING(( "admin requested snapshot creation at slot %lu, but a snapshot is already scheduled at slot %lu. ignoring ...", target_slot, ctx->snapmk.scheduled_at_slot ));
      admin_respond( ctx, stem, FD_ADMINCTL_CMD_SNAP_CREATE, FD_SNAPSHOT_CREATE_RESULT_BUSY );
      return;
    }

    ctx->snapmk.scheduled_at_slot = target_slot;
    FD_LOG_NOTICE(( "snapshot creation scheduled at slot %lu", target_slot ));
    admin_respond( ctx, stem, FD_ADMINCTL_CMD_SNAP_CREATE, FD_ADMINCTL_RESULT_SUCCESS );
    return;
  }

  if( FD_UNLIKELY( ctx->snapmk.active ) ) {
    FD_LOG_WARNING(( "admin requested snapshot creation, but currently busy creating another snapshot. ignoring ..." ));
    admin_respond( ctx, stem, FD_ADMINCTL_CMD_SNAP_CREATE, FD_SNAPSHOT_CREATE_RESULT_BUSY );
    return;
  }

  snapmk_start( ctx, stem, 0 );
  admin_respond( ctx, stem, FD_ADMINCTL_CMD_SNAP_CREATE, FD_ADMINCTL_RESULT_SUCCESS );
}

static void
msg_admin( fd_replay_tile_t *  ctx,
           fd_stem_context_t * stem,
           ulong               orig,
           ulong               sig ) {
  switch( orig ) {
  case FD_ADMINCTL_CMD_SNAP_CREATE:
    admin_snap_create( ctx, stem, sig );
    break;
  default:
    FD_LOG_CRIT(( "unknown admin cmd (orig=%lu, sig=%lu)", orig, sig ));
  }
}

static inline int
returnable_frag( fd_replay_tile_t *  ctx,
                 ulong               in_idx,
                 ulong               seq,
                 ulong               sig,
                 ulong               chunk,
                 ulong               sz,
                 ulong               ctl,
                 ulong               tsorig,
                 ulong               tspub,
                 fd_stem_context_t * stem ) {
  (void)seq;
  (void)ctl;
  (void)tsorig;
  (void)tspub;

  if( FD_UNLIKELY( sz!=0UL && (chunk<ctx->in[ in_idx ].chunk0 || chunk>ctx->in[ in_idx ].wmark || sz>ctx->in[ in_idx ].mtu ) ) )
    FD_LOG_CRIT(( "chunk %lu %lu from in %d corrupt, not in range [%lu,%lu]", chunk, sz, ctx->in_kind[ in_idx ], ctx->in[ in_idx ].chunk0, ctx->in[ in_idx ].wmark ));

  switch( ctx->in_kind[in_idx] ) {
    case IN_KIND_GENESIS: {
      fd_genesis_meta_t const * meta = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );
      ctx->has_genesis_hash = 1;
      ctx->has_genesis_timestamp = 1;
      ctx->genesis_timestamp = meta->creation_time_seconds;
      *ctx->genesis_hash = meta->genesis_hash;
      fd_node_info_write_begin( ctx->node_info );
      ctx->node_info->info.genesis_hash = *ctx->genesis_hash;
      fd_node_info_write_end( ctx->node_info );
      if( FD_LIKELY( meta->bootstrap ) ) {
        boot_genesis( ctx, stem, meta );
      } else {
        uchar const * genesis_blob = (uchar const *)( meta+1 );
        FD_TEST( fd_genesis_parse( ctx->genesis, genesis_blob, meta->blob_sz ) );
      }
      ctx->has_genesis_timestamp = 1;
      ctx->genesis_timestamp     = ctx->genesis->creation_time;

      maybe_verify_cluster_type( ctx );
      maybe_verify_shred_version( ctx );
      maybe_verify_genesis_timestamp( ctx );
      break;
    }
    case IN_KIND_IPECHO: {
      FD_TEST( sig && sig<=USHORT_MAX );
      ctx->ipecho_shred_version = (ushort)sig;
      maybe_verify_shred_version( ctx );
      break;
    }
    case IN_KIND_SNAP: {
      /* Booting from the snapshot needs the parsed genesis (see
         restore_default_slot_params).  genesi_out and snapin_manif are
         independent links, so hold DONE until genesis has arrived. */
      if( FD_UNLIKELY( fd_ssmsg_sig_message( sig )==FD_SSMSG_DONE && !ctx->has_genesis_hash ) ) return 1;
      on_snapshot_message( ctx, stem, in_idx, chunk, sig );
      maybe_verify_cluster_type( ctx );
      maybe_verify_shred_version( ctx );
      maybe_verify_genesis_timestamp( ctx );
      break;
    }
    case IN_KIND_EXECRP: {
      process_exec_task_done( ctx, stem, fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk ), sz, sig );
      ctx->execrp_idle_cnt = 0UL;
      break;
    }
    case IN_KIND_MOTOR: {
      if( FD_UNLIKELY( sig==FD_POH_SIG_PREFIX_DRAINED ) ) {
        fd_motor_prefix_drained_t const * drained = (fd_motor_prefix_drained_t const *)fd_type_pun_const( fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk ) );
        fd_bank_t * old = fd_banks_bank_query( ctx->banks, drained->bank_idx );
        FD_TEST( old && old->bank_seq==drained->bank_seq && old->state==FD_BANK_STATE_DEAD && old->refcnt );
        fd_cost_tracker_store_unpin( fd_bank_cost_tracker( old ), old->cost_tracker_fork_id );
        old->refcnt--;
        break;
      }
      process_motor_done( ctx, stem, fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk ) );
      break;
    }
    case IN_KIND_RESOLV: {
      fd_resolv_slot_exchanged_t * exchanged_slot = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );
      process_resolv_slot_completed( ctx, exchanged_slot->bank_idx );
      break;
    }
    case IN_KIND_VOTOR: {
      if( FD_UNLIKELY( sig==FD_VOTOR_SIG_LEADER ) ) {
        fd_votor_leader_t const * leader = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );
        if( FD_LIKELY( ctx->leader_parent_unconfirmed && ctx->leader_bank && ctx->leader_bank->f.slot==leader->slot ) ) {
          /* We already lead this window on an optimistic parent. */
          if( FD_UNLIKELY( leader->parent_slot!=ctx->votor_leader->parent_slot || !fd_hash_eq( &leader->parent_block_id, &ctx->votor_leader->parent_block_id ) ) ) {
            prepare_update_parent( ctx, stem, leader );
          } else {
            /* Confirm the parent to pack. */
            ctx->leader_parent_unconfirmed = 0;
            fd_replay_confirm_parent_t * msg = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
            msg->slot = leader->slot;
            publish_replay_out( ctx, stem, REPLAY_SIG_CONFIRM_PARENT, sizeof(fd_replay_confirm_parent_t) );
          }
        } else if( FD_UNLIKELY( ctx->highwater_leader_slot!=ULONG_MAX && leader->slot<=ctx->highwater_leader_slot ) ) {
          /* A LEADER for a window we already started, and gave up on
             while it was still in flight: a finalization or root (eg.
             from a replayed footer) settled past our optimistic slot
             before votor's LEADER for it was read.  Every real LEADER
             names a later window, so drop it rather than rearm the slot
             being abandoned. */
        } else {
          if( FD_LIKELY( !ctx->is_leader ) ) ctx->leader_parent_unconfirmed = 0; /* an armed start that never began */
          *ctx->votor_leader    = *leader;
          ctx->next_leader_slot = leader->slot;
          try_become_leader( ctx, stem, FD_METRICS_SAMPLE_REASON_LEADER_START, 0UL );
        }
      } else if( FD_LIKELY( sig==FD_VOTOR_SIG_CERTED ) ) {
        fd_votor_certed_t const * certed = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );
        fd_votor_certed_t *       fin    = ctx->votor_final;
        switch( certed->kind ) {
        case FD_CERT_KIND_FINAL:
          if( fin->slot==ULONG_MAX || certed->slot>fin->slot ) *fin = *certed;
          try_advance_root( ctx, fd_block_id( certed->slot, certed->block_id.uc ) );
          break;
        case FD_CERT_KIND_FAST_FINAL: /* fast beats slow at the same slot */
          if( fin->slot==ULONG_MAX || certed->slot>fin->slot || ( certed->slot==fin->slot && fin->kind==FD_CERT_KIND_FINAL ) ) *fin = *certed;
          try_advance_root( ctx, fd_block_id( certed->slot, certed->block_id.uc ) );
          break;
        default: break;
        }
      } else if( FD_UNLIKELY( sig==FD_VOTOR_SIG_OPTIMISTIC_LEADER ) ) {
        try_optimistic_leader( ctx, fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk ) );
        try_become_leader( ctx, stem, FD_METRICS_SAMPLE_REASON_LEADER_START, 0UL );
      } else if( FD_UNLIKELY( sig==FD_VOTOR_SIG_PARENT_READY ) ) {
        fd_votor_parent_ready_t const * parent_ready = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );
        ctx->votor_parent_ready_slot = fd_ulong_max( ctx->votor_parent_ready_slot, parent_ready->slot );
      } else if( FD_UNLIKELY( sig==FD_VOTOR_SIG_SKIP_TIMEOUT ) ) {
        fd_votor_skip_timeout_t const * skip_timeout = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );
        if( FD_UNLIKELY( skip_timeout->slot<=ctx->votor_final->slot ) ) break;
        for( ulong idx=0UL; idx<ctx->block_id_len; idx++ ) {
          fd_block_id_ele_t const * ele  = &ctx->block_id_arr[ idx ];
          fd_bank_t *               bank = fd_banks_bank_query( ctx->banks, idx );
          if( FD_LIKELY( ele->slot!=skip_timeout->slot || !bank || bank->bank_seq!=ele->bank_seq || bank->is_leader || bank->state!=FD_BANK_STATE_REPLAYABLE ) ) continue;
          fd_sched_block_abandon( ctx->sched, idx, FD_SCHED_ABANDON_DISCARDED );
          ulong dead_idxs_cnt = 0UL;
          fd_banks_mark_bank_dead( ctx->banks, idx, ctx->dead_idxs, &dead_idxs_cnt );
          for( ulong i=0UL; i<dead_idxs_cnt; i++ ) {
            fd_block_id_ele_t * dead = &ctx->block_id_arr[ ctx->dead_idxs[ i ] ];
            if( FD_LIKELY( fd_block_id_map_ele_query( ctx->block_id_map, &dead->block_info, NULL, ctx->block_id_arr )==dead ) ) FD_TEST( fd_block_id_map_ele_remove( ctx->block_id_map, &dead->block_info, NULL, ctx->block_id_arr ) );
            timing_slot_release( ctx, ctx->dead_idxs[ i ] );
            report_block_incomplete( ctx, dead->slot, dead->block_id_seen ? &dead->dmr : &dead->latest_mr, fd_banks_bank_query( ctx->banks, ctx->dead_idxs[ i ] ),
                                     FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_NOT_DEAD, FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_PRUNED );
          }
        }
        try_prune_sched( ctx );
      } else if( FD_UNLIKELY( sig==FD_VOTOR_SIG_QUORUM ) ) {
        fd_votor_quorum_t const * quorum = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );
        if( FD_UNLIKELY( quorum->kind==FD_VOTOR_QUORUM_KIND_IMPLICITLY_FINALIZED ) ) {
          fd_block_id_t block_id = fd_block_id( quorum->slot, quorum->block_id.uc );
          if( FD_UNLIKELY( fd_bhm_map_ele_query( ctx->bhm_map, &block_id, NULL, ctx->bhm_pool ) ) ) {
            FD_BASE58_ENCODE_32_BYTES( block_id.hash.uc, block_id_b58 );
            FD_LOG_ERR(( "HARD FORK DETECTED for slot %lu block ID `%s`", block_id.slot, block_id_b58 ));
          }
        }
      } else if( FD_UNLIKELY( sig==FD_VOTOR_SIG_REWARD ) ) {
        fd_votor_reward_t const * reward = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );
        fd_votor_reward_t *       ring   = &ctx->votor_reward[ reward->slot%(FD_NUM_SLOTS_FOR_REWARD+FD_VOTOR_SLOTS_PER_WINDOW+1UL) ];
        if( ring->slot==ULONG_MAX || reward->slot>=ring->slot ) *ring = *reward;
      }
      break;
    }
    case IN_KIND_REPAIR: {
      if( FD_UNLIKELY( sig!=REPAIR_SIG_FEC ) ) break;

      /* process rotor incoming FECs. 1 to keep frag for retry, returning 0 consumes it. */

      fd_repair_out_fec_t * fec = fd_chunk_to_laddr( ctx->in[ in_idx ].mem, chunk );
      if( FD_UNLIKELY( !( ctx->execrp_idle_cnt>=2UL*ctx->in_cnt || ctx->is_leader ) ) ) return 1; /* pace behind exec notifications, retry */

      /* Rare case where we replayed a slot completely, but on re-delivery
         we discover the FEC is finalized. */
      if( FD_UNLIKELY( fec->is_finalized && fec->slot_complete ) ) {
        fd_block_id_t key = fd_block_id( fec->slot, fec->block_id.uc );
        if( FD_UNLIKELY( fd_bhm_map_ele_query( ctx->bhm_map, &key, NULL, ctx->bhm_pool ) ) ) {
          FD_BASE58_ENCODE_32_BYTES( key.hash.uc, block_id_b58 );
          FD_LOG_ERR(( "HARD FORK DETECTED for slot %lu block ID `%s`", key.slot, block_id_b58 ));
        }
        fd_block_id_ele_t * ele = live_block_id_ele( ctx, fd_block_id_map_ele_query( ctx->block_id_map, &key, NULL, ctx->block_id_arr ) );
        if( FD_LIKELY( ele && ele->block_id_seen ) ) ele->finalized = 1;
      }

      int evict_banks = 0;
      int res = can_process_rotor_fec( ctx, fec, &evict_banks );

      /* drain_rotor_fecs: a bank eviction broke the replayable chain of
         FECs delivered from rotor (we lost a parent we needed to
         replay off of).  While draining, ignore DROP/SKIP FECs until
         one is replayable again (PROCESS_FEC_OK, i.e. its parent
         context is present), then resume normal processing.  WAIT must
         fall through to the retry/eviction logic below: WAIT's contract
         is keep-and-retry, and the redelivered FEC that rebuilds the
         evicted block can itself return WAIT+evict_banks (banks full) --
         swallowing it would consume the frag, never queue the eviction,
         and wedge recovery. */
      if( FD_UNLIKELY( ctx->drain_rotor_fecs ) ) {
        if( FD_LIKELY( res==PROCESS_FEC_OK ) ) {
          ctx->drain_rotor_fecs = 0; /* chain re-established, resume */
        }
        else if( res!=PROCESS_FEC_WAIT && res!=PROCESS_FEC_FULL ) return 0; /* swallow DROPs/SKIPs, do evict_banks if needed */
      }

      switch( res ) {
        case PROCESS_FEC_OK: {
          process_rotor_fec( ctx, stem, fec );
          return 0;
        }
        case PROCESS_FEC_DROP: {
          /* enter drain state */
          ctx->drain_rotor_fecs = 1;
          publish_replay_out( ctx, stem, REPLAY_SIG_MISSING_FEC, 0 );
          return 0;
        }
        case PROCESS_FEC_SKIP: { return 0; }
        case PROCESS_FEC_FULL: {
          /* The stem may park until an execrp completion frag frees
             space.  Keep polling instead while an accdb request is
             pending (it rings no one when done) or while sched owes
             polls that free space without a completion. */
          return ( fd_accdb_requests_pending( ctx->accdb ) || fd_sched_owes_poll( ctx->sched ) ) ? 1 : 2;
        }
        case PROCESS_FEC_WAIT: {
          /* queue an eviction, then retry the frag. */
          if( FD_UNLIKELY( evict_banks ) ) {
            ulong evictable_bank_idx = fd_banks_get_evictable_bank( ctx->banks, ctx->notified_root_bank );
            if( FD_UNLIKELY( evictable_bank_idx==ULONG_MAX ) ) {
              FD_LOG_DEBUG(( "replay has no banks to mark as prunable, it's possible that there is one bank already marked as prunable" ));
              return 1;
            }

            FD_LOG_WARNING(( "banks full, evicting bank (idx=%lu)", evictable_bank_idx ));

            timing_slot_release( ctx, evictable_bank_idx );

            if( FD_UNLIKELY( fd_sched_block_is_discarded( ctx->sched, evictable_bank_idx ) ) ) {
              fd_block_id_ele_t * ele = &ctx->block_id_arr[ evictable_bank_idx ];
              report_block_incomplete( ctx, ele->slot, ele->block_id_seen ? &ele->dmr : &ele->latest_mr, fd_banks_bank_query( ctx->banks, evictable_bank_idx ),
                                       FD_EVENT_BLOCK_COMPLETED_DEAD_REASON_NOT_DEAD, FD_EVENT_BLOCK_COMPLETED_ABANDONED_REASON_PRUNED );
            }

            /* Send a notification to other tiles to drop a reference to the
               evictable bank.  The RPC tile is the only tile which holds onto
               non-rooted banks, non-transiently. */
            fd_replay_drop_bank_ref_t * msg = fd_chunk_to_laddr( ctx->replay_out->mem, ctx->replay_out->chunk );
            fd_sched_block_abandon( ctx->sched, evictable_bank_idx, FD_SCHED_ABANDON_DISCARDED );
            msg->bank_idx = evictable_bank_idx;
            publish_replay_out( ctx, stem, REPLAY_SIG_DROP_BANK_REF, sizeof(fd_replay_drop_bank_ref_t) );
          }
          return 1;
        }
        default:
          FD_LOG_CRIT(( "unhandled process_rotor_fec result: %d", res ));
      }
      break;
    }
    case IN_KIND_GOSSIP_OUT: {
      FD_TEST( sig==FD_GOSSIP_UPDATE_TAG_WFS_DONE );
      if( FD_UNLIKELY( ctx->wfs_complete ) ) break;
      ctx->wfs_complete = 1;
      maybe_verify_shred_version( ctx );

      FD_LOG_NOTICE(( "Done waiting for supermajority. More than 80 percent of cluster stake has joined." ));

      if( FD_LIKELY( ctx->replay_out->idx!=ULONG_MAX ) ) {
        publish_replay_out( ctx, stem, REPLAY_SIG_WFS_DONE, 0UL );
      }
      break;
    }
    case IN_KIND_RPC: {
      fd_bank_t * bank = fd_banks_bank_query( ctx->banks, sig );
      FD_TEST( bank );
      bank->refcnt--;
      FD_LOG_DEBUG(( "bank (idx=%lu, slot=%lu) refcnt decremented to %lu for %s", bank->idx, bank->f.slot, bank->refcnt, ctx->in_kind[ in_idx ]==IN_KIND_RPC ? "rpc" : "gui" ));
      break;
    }
    case IN_KIND_DRAGON: {
      /* A release gives back every reference granted for the bank
         index below the bound it carries, so dragon can recover
         references it lost track of by releasing every index, and a
         release it decided on before this index was recycled cannot
         take back the grant of the bank now at it.  A release naming
         grants replay does not have does nothing.  The detach
         sentinel is the tile's last message. */
      if( FD_UNLIKELY( sz<sizeof(fd_dragon_release_t) ) ) {
        FD_LOG_WARNING(( "dragon released with a %lu byte message", sz ));
        break;
      }
      fd_dragon_release_t const * rel = fd_chunk_to_laddr_const( ctx->in[ in_idx ].mem, chunk );
      ulong tile_idx = ctx->in_dragon_tile[ in_idx ];
      ulong bank_idx = rel->bank_idx;
      if( FD_UNLIKELY( bank_idx==FD_DRAGON_RELEASE_DETACH ) ) {
        dragon_detach( ctx, tile_idx );
        break;
      }
      if( FD_UNLIKELY( bank_idx>=ctx->max_live_slots ) ) {
        FD_LOG_WARNING(( "dragon released out of range bank idx %lu", bank_idx ));
        break;
      }
      ulong cnt = dragon_grant_release( ctx, tile_idx, bank_idx, rel->seq_bound );
      if( FD_LIKELY( !cnt ) ) break;
      fd_bank_t * bank = fd_banks_bank_query( ctx->banks, bank_idx );
      if( FD_UNLIKELY( !bank ) ) {
        FD_LOG_WARNING(( "dragon released bank idx %lu, which replay does not have", bank_idx ));
        break;
      }
      bank->refcnt -= cnt;
      FD_LOG_DEBUG(( "bank (idx=%lu, slot=%lu) refcnt decremented by %lu to %lu for dragon", bank->idx, bank->f.slot, cnt, bank->refcnt ));
      break;
    }
    case IN_KIND_SNAPMK:
      msg_snapmk( ctx, stem, sig, in_idx, chunk );
      break;
    case IN_KIND_ADMIN:
      msg_admin( ctx, stem, fd_frag_meta_ctl_orig( ctl ), sig );
      break;
    default:
      FD_LOG_ERR(( "unhandled kind %d", ctx->in_kind[ in_idx ] ));
  }

  return 0;
}

#undef PROCESS_FEC_DROP
#undef PROCESS_FEC_WAIT
#undef PROCESS_FEC_SKIP
#undef PROCESS_FEC_FULL
#undef PROCESS_FEC_OK

static inline fd_replay_out_link_t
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

  if( FD_UNLIKELY( idx==ULONG_MAX ) ) return (fd_replay_out_link_t){ .idx = ULONG_MAX, .mem = NULL, .chunk0 = 0, .wmark = 0, .chunk = 0 };

  void * mem = topo->workspaces[ topo->objs[ topo->links[ tile->out_link_id[ idx ] ].dcache_obj_id ].wksp_id ].wksp;
  ulong chunk0 = fd_dcache_compact_chunk0( mem, topo->links[ tile->out_link_id[ idx ] ].dcache );
  ulong wmark  = fd_dcache_compact_wmark ( mem, topo->links[ tile->out_link_id[ idx ] ].dcache, topo->links[ tile->out_link_id[ idx ] ].mtu );

  return (fd_replay_out_link_t){ .idx = idx, .mem = mem, .chunk0 = chunk0, .wmark = wmark, .chunk = chunk0 };
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_replay_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_replay_tile_t), sizeof(fd_replay_tile_t) );

  if( FD_UNLIKELY( !strcmp( tile->replay.identity_key_path, "" ) ) ) FD_LOG_ERR(( "identity_key_path not set" ));

  ctx->identity_pubkey[ 0 ] = *(fd_pubkey_t const *)fd_type_pun_const( fd_keyload_load( tile->replay.identity_key_path, /* pubkey only: */ 1 ) );
  ctx->voter_rank_cached    = 0;
  ctx->identity_dirty       = 0;

  ctx->vote_account_staked       = 0;
  ctx->vote_account_inadmissible = 0;

  ctx->metrics.voted_slot = ULONG_MAX;

  ctx->has_vote_account = !!tile->replay.vote_account_path[ 0 ];
  if( FD_LIKELY( ctx->has_vote_account ) ) {
    if( FD_UNLIKELY( !fd_base58_decode_32( tile->replay.vote_account_path, ctx->vote_account->uc ) ) ) {
      uchar const * vote_key = fd_keyload_load( tile->replay.vote_account_path, /* pubkey only: */ 1 );
      fd_memcpy( ctx->vote_account->uc, vote_key, sizeof(fd_pubkey_t) );
    }
  }

  ctx->bundle.enabled = tile->replay.bundle.enabled;
  if( FD_UNLIKELY( !tile->replay.bundle.vote_account_path[0] ) ) {
    ctx->bundle.enabled = 0;
  }

  if( FD_UNLIKELY( ctx->bundle.enabled ) ) {
    if( FD_UNLIKELY( !fd_base58_decode_32( tile->replay.bundle.vote_account_path, ctx->bundle.vote_account.uc ) ) ) {
      const uchar * vote_key = fd_keyload_load( tile->replay.bundle.vote_account_path, /* pubkey only: */ 1 );
      fd_memcpy( ctx->bundle.vote_account.uc, vote_key, 32UL );
    }
  }

  FD_TEST( fd_rng_secure( &ctx->rng_seed,             sizeof(ctx->rng_seed) ) );
  FD_TEST( fd_rng_secure( &ctx->blockhash_seed,       sizeof(ulong) )         );
  FD_TEST( fd_rng_secure( &ctx->block_id_map_seed,    sizeof(ulong) )         );
  FD_TEST( fd_rng_secure( &ctx->bhm_map_seed,         sizeof(ulong) )         );
  FD_TEST( fd_rng_secure( &ctx->initial_block_id,     sizeof(fd_hash_t) )     );
  FD_TEST( fd_rng_secure( &ctx->runtime_stack_seed,   sizeof(ulong) )         );

  ctx->store_disk_fd = -1;
  ulong store_obj_id = fd_pod_query_ulong( topo->props, "store", ULONG_MAX );
  if( FD_LIKELY( store_obj_id!=ULONG_MAX ) ) {
    fd_store_t * store = fd_store_join( fd_topo_obj_laddr( topo, store_obj_id ) );
    FD_TEST( store && store->magic==FD_STORE_MAGIC );
    ctx->store_disk_fd = FD_STORE_FD_RO;
    if( FD_UNLIKELY( fcntl( ctx->store_disk_fd, F_GETFD )<0 ) )
      FD_LOG_ERR(( "store file descriptor was not inherited (%i-%s)", errno, fd_io_strerror( errno ) ));
  }
}

static FD_TL fd_event_reporter_t replay_diff_reporter[1];

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  void * block_id_map_mem = NULL;
  ulong chain_cnt  = fd_block_id_map_chain_cnt_est( tile->replay.max_live_slots );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_replay_tile_t * ctx    = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_replay_tile_t),   sizeof(fd_replay_tile_t) );
  void * genesis_mem        = FD_SCRATCH_ALLOC_APPEND( l, fd_genesis_align(),          fd_genesis_footprint( fd_genesis_account_max( tile->replay.genesis_max_message_size ) ) );
  void * runtime_stack_mem  = FD_SCRATCH_ALLOC_APPEND( l, fd_runtime_stack_align(),    fd_runtime_stack_footprint( FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS, FD_RUNTIME_MAX_STAKED_VOTE_ACCOUNTS, FD_RUNTIME_MAX_STAKE_ACCOUNTS ) );
  void * block_id_arr_mem   = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_block_id_ele_t),  sizeof(fd_block_id_ele_t) * tile->replay.max_live_slots );
  void * dead_idxs_mem      = FD_SCRATCH_ALLOC_APPEND( l, alignof(ulong),              sizeof(ulong) * tile->replay.max_live_slots );
  void * fec_chain_mem      = tile->replay.report_runtime_diffs ?
                              FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_hash_t),          sizeof(fd_hash_t) * FD_FEC_BLK_MAX * tile->replay.max_live_slots ) : NULL;
  void * slot_diffs_mem     = tile->replay.report_runtime_diffs ?
                              FD_SCRATCH_ALLOC_APPEND( l, 8UL,                         FD_EVENT_RUNTIME_SLOT_DIFFS_FOOTPRINT * tile->replay.max_live_slots ) : NULL;
    block_id_map_mem        = FD_SCRATCH_ALLOC_APPEND( l, fd_block_id_map_align(),     fd_block_id_map_footprint( chain_cnt ) );
  void * bhm_map_mem        = FD_SCRATCH_ALLOC_APPEND( l, fd_bhm_map_align(),          fd_bhm_map_footprint( chain_cnt ) );
  void * bhm_pool_mem       = FD_SCRATCH_ALLOC_APPEND( l, fd_bhm_pool_align(),         fd_bhm_pool_footprint( tile->replay.max_live_slots ) );
  void * bhm_dlist_mem      = FD_SCRATCH_ALLOC_APPEND( l, fd_bhm_dlist_align(),        fd_bhm_dlist_footprint() );

  void * _txncache          = FD_SCRATCH_ALLOC_APPEND( l, fd_txncache_align(),                 fd_txncache_footprint( tile->replay.max_live_slots ) );
  void * _accdb             = FD_SCRATCH_ALLOC_APPEND( l, fd_accdb_align(),                    fd_accdb_footprint( tile->replay.max_live_slots, 0 ) );
  void * recp_stats_mem     = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_reception_stats_t),       sizeof(fd_reception_stats_t)*tile->replay.max_live_slots );
  void * sched_mem          = FD_SCRATCH_ALLOC_APPEND( l, fd_sched_align(),                    fd_sched_footprint( tile->replay.sched_depth, tile->replay.max_live_slots, tile->replay.max_shreds_per_block, tile->replay.max_txn_per_slot ) );
  void * lthash_rec_keys    = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_pubkey_t),                FD_SCHED_LTHASH_START_WRITES_MAX*sizeof(fd_pubkey_t) );
  void * _capture_ctx       = FD_SCRATCH_ALLOC_APPEND( l, fd_capture_ctx_align(),              fd_capture_ctx_footprint() );
  void * dump_proto_ctx_mem = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_dump_proto_ctx_t),        sizeof(fd_dump_proto_ctx_t) );
  void * block_completed_ev = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_event_block_completed_t), sizeof(fd_event_block_completed_t) );
  void * timing_pool_mem    = FD_SCRATCH_ALLOC_APPEND( l, fd_timing_slot_pool_align(),         fd_timing_slot_pool_footprint( FD_REPLAY_TXN_TIMING_SLOTS ) );
  void * timing_rec_mem     = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_replay_txn_timing_t),     FD_REPLAY_TXN_TIMING_SLOTS*tile->replay.max_txn_per_slot*sizeof(fd_replay_txn_timing_t) );
  void * task_rec_mem       = tile->event_link_id!=ULONG_MAX ?
                              FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_replay_task_timing_t),    FD_REPLAY_TXN_TIMING_SLOTS*FD_REPLAY_TASK_TIMING_MAX*sizeof(fd_replay_task_timing_t) ) : NULL;
  void * ref_rec_mem        = tile->event_link_id!=ULONG_MAX ?
                              FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_replay_lthash_ref_t),     FD_REPLAY_TXN_TIMING_SLOTS*FD_REPLAY_LTHASH_REF_MAX*sizeof(fd_replay_lthash_ref_t) ) : NULL;
  void * timing_of_bank_mem = FD_SCRATCH_ALLOC_APPEND( l, alignof(ulong),                      tile->replay.max_live_slots*sizeof(ulong) );
  void * footer_end_mem     = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_replay_footer_end_t),     tile->replay.max_live_slots*sizeof(fd_replay_footer_end_t) );
  void * dragon_grant_mem   = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_replay_dragon_grant_t),   fd_ulong_max( 1UL, tile->replay.dragon_tile_cnt )*tile->replay.max_live_slots*sizeof(fd_replay_dragon_grant_t) );
  void * block_dump_ctx     = NULL;
  if( FD_UNLIKELY( tile->replay.dump_block_to_pb ) ) {
    block_dump_ctx = FD_SCRATCH_ALLOC_APPEND( l, fd_block_dump_context_align(), fd_block_dump_context_footprint() );
  }

  ctx->genesis = fd_genesis_new( genesis_mem, fd_genesis_account_max( tile->replay.genesis_max_message_size ) );
  FD_TEST( ctx->genesis );

  ctx->runtime_stack = fd_runtime_stack_join( fd_runtime_stack_new( runtime_stack_mem, FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS, FD_RUNTIME_MAX_STAKED_VOTE_ACCOUNTS, FD_RUNTIME_MAX_STAKE_ACCOUNTS, ctx->runtime_stack_seed ) );
  FD_TEST( ctx->runtime_stack );

  ctx->wksp = topo->workspaces[ topo->objs[ tile->tile_obj_id ].wksp_id ].wksp;

  ulong store_obj_id = fd_pod_query_ulong( topo->props, "store", ULONG_MAX );
  FD_TEST( store_obj_id!=ULONG_MAX );
  ctx->store = fd_store_join( fd_topo_obj_laddr( topo, store_obj_id ) );
  FD_TEST( ctx->store );
  FD_TEST( fd_store_map_ljoin( ctx->store, ctx->map_join ) );

  ulong banks_obj_id = fd_pod_query_ulong( topo->props, "banks", ULONG_MAX );
  FD_TEST( banks_obj_id!=ULONG_MAX );

  ctx->banks = fd_banks_join( fd_topo_obj_laddr( topo, banks_obj_id ) );
  FD_TEST( ctx->banks );

  ulong footer_cache_obj_id = fd_pod_query_ulong( topo->props, "footer_cache", ULONG_MAX );
  ctx->footer_cache = NULL;
  if( footer_cache_obj_id!=ULONG_MAX ) {
    ctx->footer_cache = fd_footer_cache_join( fd_topo_obj_laddr( topo, footer_cache_obj_id ) );
    FD_TEST( ctx->footer_cache );
  }

  ctx->leader_txn_timing = NULL;
  ulong ldr_tt_obj_id = fd_pod_query_ulong( topo->props, "ldr_tt", ULONG_MAX );
  if( FD_LIKELY( ldr_tt_obj_id!=ULONG_MAX ) ) ctx->leader_txn_timing = fd_topo_obj_laddr( topo, ldr_tt_obj_id );

  ulong node_info_obj_id = fd_pod_query_ulong( topo->props, "node_info", ULONG_MAX );
  FD_TEST( node_info_obj_id!=ULONG_MAX );
  ctx->node_info = fd_node_info_box_join( fd_topo_obj_laddr( topo, node_info_obj_id ) );
  FD_TEST( ctx->node_info );
  fd_node_info_write_begin( ctx->node_info );
  ctx->node_info->info.identity = *ctx->identity_pubkey;
  if( FD_LIKELY( ctx->has_vote_account ) ) ctx->node_info->info.vote_account = *ctx->vote_account;
  fd_node_info_write_end( ctx->node_info );

  ulong wait_info_obj_id = fd_pod_query_ulong( topo->props, "wait_info", ULONG_MAX );
  if( FD_LIKELY( wait_info_obj_id!=ULONG_MAX ) ) {
    ctx->wait_info = fd_wait_info_box_join( fd_topo_obj_laddr( topo, wait_info_obj_id ) );
    FD_TEST( ctx->wait_info );
  } else {
    ctx->wait_info = NULL;
  }

  FD_MGAUGE_SET( REPLAY, BANK_CAPACITY, fd_banks_pool_max_cnt( ctx->banks ) );

  ctx->delinquent_known              = 0;
  ctx->delinquent_sample_slot        = 0UL;
  ctx->delinquent_stake_lamports     = 0UL;
  ctx->cluster_active_stake_lamports = 0UL;
  ctx->ag_last_voted_epoch = ULONG_MAX;
  ctx->ag_last_settled     = 0UL;
  ctx->ag_stamp_since      = ULONG_MAX;
  ctx->consensus_root_slot = ULONG_MAX;
  ctx->consensus_root      = ctx->initial_block_id;
  ctx->finalized_block_id_lo = fd_block_id( ULONG_MAX, ctx->initial_block_id.uc );
  ctx->finalized_block_id_hi = ctx->finalized_block_id_lo;
  ctx->notified_root_slot  = ULONG_MAX;
  ctx->notified_root       = ctx->initial_block_id;
  ctx->notified_root_bank = NULL;
  ctx->published_root_slot = ULONG_MAX;

  ctx->expected_shred_version = tile->replay.expected_shred_version;
  ctx->ipecho_shred_version = 0;
  ctx->shred_version        = 0;
  fd_memcpy( ctx->genesis_path, tile->replay.genesis_path, sizeof(ctx->genesis_path) );
  ctx->has_genesis_hash = 0;
  ctx->has_cluster_type = 0;
  ctx->has_genesis_timestamp          = 0;
  ctx->has_expected_genesis_timestamp = 0;
  ctx->cluster_type = FD_CLUSTER_UNKNOWN;
  ctx->hard_fork_cnt = ULONG_MAX;
  ctx->has_manifest_block_id = 0;

  if( FD_UNLIKELY( ctx->bundle.enabled ) ) {
    if( FD_UNLIKELY( !fd_bundle_crank_gen_init( ctx->bundle.gen,
             (fd_acct_addr_t const *)tile->replay.bundle.tip_distribution_program_addr,
             (fd_acct_addr_t const *)tile->replay.bundle.tip_payment_program_addr,
             (fd_acct_addr_t const *)ctx->bundle.vote_account.uc,
             (fd_acct_addr_t const *)ctx->bundle.vote_account.uc, "NAN", 0UL ) ) ) {
      FD_LOG_ERR(( "failed to initialize bundle crank gen" ));
    }
  }

  /* The bundle tile runs whenever it is configured, even when the
     crank above is off for want of a vote account. */
  leader_user_agent_init( ctx, tile->replay.bundle.enabled, tile->replay.schedule_strategy );

  FD_TEST( tile->replay.enable_features_cnt<=sizeof(ctx->enable_features)/sizeof(ctx->enable_features[0]) );
  ctx->enable_features_cnt = tile->replay.enable_features_cnt;
  for( ulong i=0UL; i<tile->replay.enable_features_cnt; i++ ) {
    fd_memcpy( ctx->enable_features[ i ], tile->replay.enable_features[ i ], FD_BASE58_ENCODED_32_SZ );
  }

  ulong progcache_obj_id; FD_TEST( (progcache_obj_id = fd_pod_query_ulong( topo->props, "progcache", ULONG_MAX ) )!=ULONG_MAX );
  FD_TEST( fd_progcache_shmem_join( ctx->progcache, fd_topo_obj_laddr( topo, progcache_obj_id       ) ) );

  void * _txncache_shmem = fd_topo_obj_laddr( topo, tile->replay.txncache_obj_id );
  fd_txncache_shmem_t * txncache_shmem = fd_txncache_shmem_join( _txncache_shmem );
  FD_TEST( txncache_shmem );
  ctx->txncache = fd_txncache_join( fd_txncache_new( _txncache, txncache_shmem, FD_TXNCACHE_FD ) );
  FD_TEST( ctx->txncache );

  void * _accdb_shmem = fd_topo_obj_laddr( topo, tile->replay.accdb_obj_id );
  fd_accdb_shmem_t * accdb_shmem = fd_accdb_shmem_join( _accdb_shmem );
  FD_TEST( accdb_shmem );
  fd_sleep_t * accdb_sleep = topo->sleep_obj_id!=ULONG_MAX ? fd_sleep_join( fd_topo_obj_laddr( topo, topo->sleep_obj_id ) ) : NULL;
  ctx->accdb = fd_accdb_join( fd_accdb_new( _accdb, accdb_shmem, FD_ACCDB_FD_RW, 0UL, NULL, accdb_sleep, fd_topo_find_tile( topo, "accdb", 0UL ), 0 ) );
  FD_TEST( ctx->accdb );

  ctx->capture_ctx = NULL;
  if( FD_UNLIKELY( strcmp( "", tile->replay.solcap_capture ) ) ) {
    ctx->capture_ctx = fd_capture_ctx_join( fd_capture_ctx_new( _capture_ctx ) );
    ctx->capture_ctx->solcap_start_slot = tile->replay.capture_start_slot;
    ctx->capture_ctx->capture_solcap = 1;
  }

  ctx->block_completed_event = block_completed_ev;

  ctx->timing_slot_pool = fd_timing_slot_pool_join( fd_timing_slot_pool_new( timing_pool_mem, FD_REPLAY_TXN_TIMING_SLOTS ) );
  FD_TEST( ctx->timing_slot_pool );
  ctx->timing_rec          = timing_rec_mem;
  ctx->task_rec            = task_rec_mem;
  ctx->ref_rec             = ref_rec_mem;
  ctx->timing_slot_of_bank = timing_of_bank_mem;
  for( ulong i=0UL; i<tile->replay.max_live_slots; i++ ) ctx->timing_slot_of_bank[ i ] = fd_timing_slot_pool_idx_null( ctx->timing_slot_pool );
  for( ulong i=0UL; i<FD_SCHED_MAX_EXEC_TILE_CNT; i++ ) ctx->task_pending[ i ].bank_idx = ULONG_MAX;

  ctx->dragon_grant = dragon_grant_mem;
  fd_memset( ctx->dragon_grant, 0, fd_ulong_max( 1UL, tile->replay.dragon_tile_cnt )*tile->replay.max_live_slots*sizeof(fd_replay_dragon_grant_t) );

  ctx->dump_proto_ctx = NULL;
  if( FD_UNLIKELY( strcmp( "", tile->replay.dump_proto_dir ) ) ) {
    ctx->dump_proto_ctx                        = dump_proto_ctx_mem;
    ctx->dump_proto_ctx->dump_proto_output_dir = tile->replay.dump_proto_dir;
    if( FD_LIKELY( tile->replay.dump_block_to_pb ) ) {
      ctx->dump_proto_ctx->dump_block_to_pb = !!tile->replay.dump_block_to_pb;
    }
  }

  if( FD_UNLIKELY( tile->replay.dump_block_to_pb ) ) {
    ctx->block_dump_ctx = fd_block_dump_context_join( fd_block_dump_context_new( block_dump_ctx ) );
  } else {
    ctx->block_dump_ctx = NULL;
  }

  ctx->is_booted = 0;

  fd_clock_tile_init( ctx->clock );

  ctx->max_txn_per_slot     = tile->replay.max_txn_per_slot;
  ctx->max_shreds_per_block = tile->replay.max_shreds_per_block;

  FD_TEST( fd_rng_new( ctx->rng, ctx->rng_seed, 0UL ) );

  ctx->reception_stats     = recp_stats_mem;
  ctx->reception_stats_cnt = tile->replay.max_live_slots;
  FD_TEST( ctx->reception_stats_cnt );
  memset( ctx->reception_stats, 0, sizeof(fd_reception_stats_t)*ctx->reception_stats_cnt );

  ctx->leader_stats.slot = ULONG_MAX;
  ctx->sched = fd_sched_join( fd_sched_new( sched_mem, ctx->rng, tile->replay.sched_depth, tile->replay.max_live_slots, ctx->max_shreds_per_block, ctx->max_txn_per_slot, fd_topo_tile_name_cnt( topo, "execrp" ) ) );
  FD_TEST( ctx->sched );

  ctx->lthash_rec->cnt  = 0UL;
  ctx->lthash_rec->max  = FD_SCHED_LTHASH_START_WRITES_MAX;
  ctx->lthash_rec->keys = lthash_rec_keys;
  ulong execrp_result_obj_id = fd_pod_query_ulong( topo->props, "execrp_result", ULONG_MAX );
  FD_TEST( execrp_result_obj_id!=ULONG_MAX );
  ctx->execrp_result = fd_topo_obj_laddr( topo, execrp_result_obj_id );

  ctx->in_cnt          = tile->in_cnt;
  ctx->execrp_idle_cnt = 0UL;


  ctx->footer_end            = footer_end_mem;
  ctx->rewards_in_flight_cnt = 0UL;

  ctx->wfs_hash_is_zero = !memcmp( tile->replay.wait_for_supermajority_with_bank_hash.uc, ((fd_hash_t){0}).uc, sizeof(fd_hash_t) );
  ctx->wfs_enabled = fd_wfs_configured( tile->replay.wait_for_supermajority_at_slot,
                                        ctx->wfs_hash_is_zero,
                                        (ulong)tile->replay.expected_shred_version );
  ctx->wait_for_supermajority_at_slot = tile->replay.wait_for_supermajority_at_slot;
  ctx->expected_bank_hash = tile->replay.wait_for_supermajority_with_bank_hash;
  ctx->wfs_complete = !ctx->wfs_enabled;

  ctx->mleaders = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( ctx->mleaders_mem ) );
  FD_TEST( ctx->mleaders );
  ctx->next_leader_query_start = ULONG_MAX;

  ctx->is_leader             = 0;
  ctx->drain_rotor_fecs      = 0;
  ctx->supports_leader       = fd_topo_find_tile( topo, "pack", 0UL )!=ULONG_MAX;
  ctx->snapmk.active                        = 0;
  ctx->snapmk.supported                     = fd_topo_find_tile( topo, "snapmk", 0UL )!=ULONG_MAX;
  ctx->snapmk.scheduled_at_slot             = ULONG_MAX;
  ctx->snapmk.full_interval_blocks          = tile->replay.full_snapshot_interval_blocks;
  ctx->snapmk.next_full_block_height        = ULONG_MAX;
  ctx->snapmk.incremental_interval_blocks   = tile->replay.incremental_snapshot_interval_blocks;
  ctx->snapmk.next_incremental_block_height = ULONG_MAX;
  ctx->snapmk.base_slot                     = ULONG_MAX;
  ctx->snapmk.snap_finished_full            = 0UL;
  ctx->snapmk.snap_finished_incr            = 0UL;
  ctx->snapmk.snap_produced_incr_cnt        = 0UL;
  if( FD_UNLIKELY( !ctx->snapmk.supported ) ) {
    ctx->snapmk.full_interval_blocks        = 0UL;
    ctx->snapmk.incremental_interval_blocks = 0UL;
  }
  ctx->reset_slot            = 0UL;
  ctx->epoch_end_slot        = 0UL;
  ctx->slots_per_epoch       = 0UL;
  ctx->ns_per_slot           = 0UL;
  ctx->next_leader_slot      = ULONG_MAX;
  ctx->highwater_leader_slot = ULONG_MAX;
  ctx->leader_parent_unconfirmed = 0;
  ctx->votor_leader_switch->slot = ULONG_MAX;

  ctx->votor_final->slot       = ULONG_MAX;
  ctx->votor_parent_ready_slot = 0UL;
  for( ulong i=0UL; i<FD_NUM_SLOTS_FOR_REWARD+FD_VOTOR_SLOTS_PER_WINDOW+1UL; i++ ) ctx->votor_reward[ i ].slot = ULONG_MAX;

  ctx->caught_up                = 0;
  ctx->catch_up_max_fec_slot    = ULONG_MAX;
  ctx->catch_up_tip_advance_cnt = 0UL;
  ctx->boot_timestamp_nanos     = tile->replay.boot_timestamp_nanos;
  ctx->leader_bank = NULL;

  ctx->block_id_len   = tile->replay.max_live_slots;
  ctx->max_live_slots = tile->replay.max_live_slots;
  ctx->block_id_arr = (fd_block_id_ele_t *)block_id_arr_mem;
  ctx->dead_idxs    = (ulong *)dead_idxs_mem;

  ctx->fec_chain    = (fd_hash_t *)fec_chain_mem;
  if( FD_UNLIKELY( slot_diffs_mem ) ) fd_event_runtime_slot_diffs_init( slot_diffs_mem, tile->replay.max_live_slots );

  ctx->block_id_map = fd_block_id_map_join( fd_block_id_map_new( block_id_map_mem, chain_cnt, ctx->block_id_map_seed ) );
  FD_TEST( ctx->block_id_map );
  ctx->bhm_map  = fd_bhm_map_join( fd_bhm_map_new( bhm_map_mem, chain_cnt, ctx->bhm_map_seed ) );
  FD_TEST( ctx->bhm_map );
  ctx->bhm_pool = fd_bhm_pool_join( fd_bhm_pool_new( bhm_pool_mem, tile->replay.max_live_slots ) );
  FD_TEST( ctx->bhm_pool );
  ctx->bhm_dlist = fd_bhm_dlist_join( fd_bhm_dlist_new( bhm_dlist_mem ) );
  FD_TEST( ctx->bhm_dlist );


  for( ulong i=0UL; i<tile->replay.max_live_slots; i++ ) {
    ctx->block_id_arr[ i ].block_id_seen = 0;
    ctx->block_id_arr[ i ].fec_cnt       = 0U;
    memset( &ctx->block_id_arr[ i ].block_info, 0, sizeof(fd_block_id_t) );
  }

  ctx->resolv_tile_cnt = fd_topo_tile_name_cnt( topo, "resolv" );

  ctx->keyswitch = fd_keyswitch_join( fd_topo_obj_laddr( topo, tile->id_keyswitch_obj_id ) );
  FD_TEST( ctx->keyswitch );
  ctx->halt_replay = 0;

  FD_TEST( tile->in_cnt<=sizeof(ctx->in)/sizeof(ctx->in[0]) );
  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->in_link_id[ i ] ];
    fd_topo_wksp_t const * link_wksp = &topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ];

    if( FD_LIKELY( link->dcache ) ) {
      ctx->in[ i ].mem    = link_wksp->wksp;
      ctx->in[ i ].chunk0 = fd_dcache_compact_chunk0( ctx->in[ i ].mem, link->dcache );
      ctx->in[ i ].wmark  = fd_dcache_compact_wmark ( ctx->in[ i ].mem, link->dcache, link->mtu );
      ctx->in[ i ].mtu    = link->mtu;
    }

    if(      !strcmp( link->name, "genesi_out"    ) ) ctx->in_kind[ i ] = IN_KIND_GENESIS;
    else if( !strcmp( link->name, "ipecho_out"    ) ) ctx->in_kind[ i ] = IN_KIND_IPECHO;
    else if( !strcmp( link->name, "snapin_manif"  ) ) ctx->in_kind[ i ] = IN_KIND_SNAP;
    else if( !strcmp( link->name, "execrp_replay" ) ) ctx->in_kind[ i ] = IN_KIND_EXECRP;
    else if( !strcmp( link->name, "poh_replay"    ) ) ctx->in_kind[ i ] = IN_KIND_MOTOR;
    else if( !strcmp( link->name, "resolv_replay" ) ) ctx->in_kind[ i ] = IN_KIND_RESOLV;
    else if( !strcmp( link->name, "shred_out"     ) ) ctx->in_kind[ i ] = IN_KIND_REPAIR;
    else if( !strcmp( link->name, "repair_out"    ) ) ctx->in_kind[ i ] = IN_KIND_REPAIR;
    else if( !strcmp( link->name, "rpc_replay"    ) ) ctx->in_kind[ i ] = IN_KIND_RPC;
    else if( !strcmp( link->name, "dragon_replay" ) ) { ctx->in_kind[ i ] = IN_KIND_DRAGON; ctx->in_dragon_tile[ i ] = (uchar)link->kind_id; }
    else if( !strcmp( link->name, "gossip_misc"   ) ) ctx->in_kind[ i ] = IN_KIND_GOSSIP_OUT;
    else if( !strcmp( link->name, "snapmk_out"    ) ) ctx->in_kind[ i ] = IN_KIND_SNAPMK;
    else if( !strcmp( link->name, "admin_replay"  ) ) ctx->in_kind[ i ] = IN_KIND_ADMIN;
    else if( !strcmp( link->name, "votor_out"     ) ) ctx->in_kind[ i ] = IN_KIND_VOTOR;
    else FD_LOG_ERR(( "unexpected input link name %s", link->name ));

    if( ctx->in_kind[ i ]==IN_KIND_ADMIN ) {
      FD_TEST( ( ctx->admin_out_idx = fd_topo_find_tile_out_link( topo, tile, "replay_admin", 0UL ) )!=ULONG_MAX );
    }
  }

  *ctx->epoch_out  = out1( topo, tile, "replay_epoch" ); FD_TEST( ctx->epoch_out->idx!=ULONG_MAX );
  *ctx->replay_out = out1( topo, tile, "replay_out"   ); FD_TEST( ctx->replay_out->idx!=ULONG_MAX );
  *ctx->slot_out   = out1( topo, tile, "replay_slot"  ); FD_TEST( ctx->slot_out->idx!=ULONG_MAX );
  *ctx->rotor_out  = out1( topo, tile, "replay_repair" );
  *ctx->snapmk_out = out1( topo, tile, "replay_snapmk" ); FD_TEST( ctx->snapmk.supported == (ctx->snapmk_out->idx!=ULONG_MAX) );

  ctx->exec_cnt = 0UL;
  for( ulong i=0UL; i<FD_SCHED_MAX_EXEC_TILE_CNT; i++ ) ctx->exec_out[ i ].idx = ULONG_MAX;
  for( ulong i=0UL; i<tile->out_cnt; i++ ) {
    fd_topo_link_t const * link = &topo->links[ tile->out_link_id[ i ] ];
    if( strcmp( link->name, "replay_execrp" ) ) continue;
    FD_TEST( link->kind_id<FD_SCHED_MAX_EXEC_TILE_CNT && ctx->exec_out[ link->kind_id ].idx==ULONG_MAX );
    void * mem = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
    ulong chunk0 = fd_dcache_compact_chunk0( mem, link->dcache );
    ctx->exec_out[ link->kind_id ] = (fd_replay_out_link_t){
      .idx    = i,
      .mem    = mem,
      .chunk0 = chunk0,
      .wmark  = fd_dcache_compact_wmark( mem, link->dcache, link->mtu ),
      .chunk  = chunk0,
    };
    ctx->exec_cnt++;
  }
  FD_TEST( ctx->exec_cnt && ctx->exec_cnt==fd_topo_tile_name_cnt( topo, "execrp" ) );
  for( ulong i=0UL; i<ctx->exec_cnt; i++ ) FD_TEST( ctx->exec_out[ i ].idx!=ULONG_MAX );

  ctx->slot_out_seq   = fd_mcache_seq_laddr_const( topo->links[ tile->out_link_id[ ctx->slot_out->idx   ] ].mcache );

  ctx->rpc_enabled    = fd_topo_find_tile( topo, "rpc",    0UL )!=ULONG_MAX;
  ctx->dragon_tile_cnt = tile->replay.dragon_tile_cnt;
  FD_TEST( ctx->dragon_tile_cnt<=64UL );
  ctx->dragon_attached = ctx->dragon_tile_cnt ? fd_ulong_mask_lsb( (int)ctx->dragon_tile_cnt ) : 0UL;
  ctx->dragon_enabled  = ctx->dragon_tile_cnt>0UL;

  if( FD_UNLIKELY( strcmp( "", tile->replay.solcap_capture ) ) ) {
    ulong idx = fd_topo_find_tile_out_link( topo, tile, "cap_repl", 0UL );
    FD_TEST( idx!=ULONG_MAX );
    fd_topo_link_t const * link = &topo->links[ tile->out_link_id[ idx ] ];


    fd_capture_link_buf_t * cap_repl_out = ctx->cap_repl_out;
    cap_repl_out->base.vt = &fd_capture_link_buf_vt;
    cap_repl_out->idx     = idx;
    cap_repl_out->mem     = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
    cap_repl_out->chunk0  = fd_dcache_compact_chunk0( cap_repl_out->mem, link->dcache );
    cap_repl_out->wmark   = fd_dcache_compact_wmark( cap_repl_out->mem, link->dcache, link->mtu );
    cap_repl_out->chunk   = cap_repl_out->chunk0;
    cap_repl_out->mcache  = link->mcache;
    cap_repl_out->depth   = fd_mcache_depth( link->mcache );
    cap_repl_out->seq     = 0UL;

    ctx->capture_ctx->capctx_type.buf  = cap_repl_out;
    ctx->capture_ctx->capture_link    = &cap_repl_out->base;
    ctx->capture_ctx->current_txn_idx = 0UL;


    ulong consumer_tile_idx = fd_topo_find_tile( topo, "solcap", 0UL );
    fd_topo_tile_t const * consumer_tile = &topo->tiles[ consumer_tile_idx ];
    cap_repl_out->fseq = NULL;
    for( ulong j = 0UL; j < consumer_tile->in_cnt; j++ ) {
      if( FD_UNLIKELY( consumer_tile->in_link_id[ j ]  == link->id ) ) {
        cap_repl_out->fseq = fd_fseq_join( fd_topo_obj_laddr( topo, consumer_tile->in_link_fseq_obj_id[ j ] ) );
        FD_TEST( cap_repl_out->fseq );
        break;
      }
    }
  }

  fd_memset( &ctx->metrics, 0, sizeof(ctx->metrics) );

  fd_histf_join( fd_metrics_histf_new_ns( ctx->metrics.store_query_work,   FD_MHIST_EDGES_NS( REPLAY, STORE_QUERY_DURATION_NANOS ) ) );

  /* Ensure precompiles are available, crash fast otherwise */
  fd_precompiles();

  ctx->report_runtime_diffs = tile->replay.report_runtime_diffs;
  ctx->banks->report_runtime_diffs = tile->replay.report_runtime_diffs;
  /* Capture and runtime diff runs verify every footer cert on this tile
     at block end. */
  fd_sched_set_cert_dispatch( ctx->sched, !ctx->capture_ctx && !ctx->report_runtime_diffs );

  ulong diff_link_id = fd_topo_find_link( topo, "replay_diff", 0UL );
  if( FD_UNLIKELY( diff_link_id!=ULONG_MAX ) ) fd_event_runtime_diff_tl = fd_event_reporter_join( replay_diff_reporter, topo, diff_link_id );

  /* Every tile that executes against these banks reads the dragon
     flags from them, so replay publishes them once here. */
  ctx->banks->dragon_enabled  = tile->replay.dragon_enabled;
  ctx->banks->dragon_accounts = tile->replay.dragon_accounts;
  FD_TEST( ctx->dragon_enabled==!!tile->replay.dragon_enabled );

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_replay_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_replay_tile_t), sizeof(fd_replay_tile_t) );
  populate_sock_filter_policy_fd_replay_tile( out_cnt, out, (uint)fd_log_private_logfile_fd(), FD_ACCDB_FD_RW, (uint)ctx->store_disk_fd, FD_STAKE_DELEGATIONS_FD, FD_EPOCH_CREDITS_FD, FD_COST_TRACKER_FD, FD_VOTE_STAKES_FD, (uint)FD_TXNCACHE_FD );
  return sock_filter_policy_fd_replay_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_replay_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_replay_tile_t), sizeof(fd_replay_tile_t) );
  if( FD_UNLIKELY( out_fds_cnt<9UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) )
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  out_fds[ out_cnt++ ] = FD_ACCDB_FD_RW; /* accounts db */
  out_fds[ out_cnt++ ] = FD_STAKE_DELEGATIONS_FD; /* stake delegation disk spill */
  out_fds[ out_cnt++ ] = FD_EPOCH_CREDITS_FD; /* epoch credits disk spill */
  out_fds[ out_cnt++ ] = FD_COST_TRACKER_FD; /* cost tracker disk spill */
  out_fds[ out_cnt++ ] = FD_VOTE_STAKES_FD; /* vote stakes disk spill */
  out_fds[ out_cnt++ ] = FD_TXNCACHE_FD; /* transaction cache spill */
  if( FD_LIKELY( ctx->store_disk_fd>=0 ) )
    out_fds[ out_cnt++ ] = ctx->store_disk_fd;

  return out_cnt;
}

static inline void
during_housekeeping( fd_replay_tile_t * ctx ) {
  wait_info_publish( ctx );

  if( FD_UNLIKELY( fd_clock_tile_recal_due( ctx->clock ) ) ) fd_clock_tile_recal( ctx->clock );

  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->keyswitch )==FD_KEYSWITCH_STATE_UNHALT_PENDING ) ) {
    FD_CHECK_CRIT( ctx->halt_replay, "state machine corruption" );
    FD_LOG_DEBUG(( "keyswitch: unhalting replay" ));
    ctx->halt_replay = 0;
    fd_keyswitch_state( ctx->keyswitch, FD_KEYSWITCH_STATE_COMPLETED );
  }

  if( FD_UNLIKELY( fd_keyswitch_state_query( ctx->keyswitch )==FD_KEYSWITCH_STATE_SWITCH_PENDING ) ) {
    if( FD_LIKELY( !ctx->halt_replay ) ) FD_LOG_DEBUG(( "keyswitch: halting replay" ));
    ctx->halt_replay = 1;
    if( !ctx->is_leader && ctx->is_booted ) maybe_switch_identity( ctx );
  }
}

#undef DEBUG_LOGGING

/* Credits are checked against the out link with the fewest, so the
   burst is the most frags one stem iteration publishes to any one out
   link.  after_credit publishes at most 3, from boot (slot completed,
   next leader, root advanced) or try_fini_leader chaining into the
   next leader slot (slot completed, next leader, became leader).
   returnable_frag publishes the most on a completed sigverify task:
   slot dead plus one txn_executed per transaction.  Every
   after_credit path that publishes returns nonzero, which skips the
   input poll, except REPLAY_SIG_SLOT_STATES, which adds one to each. */
#define STEM_BURST (fd_ulong_max( 5UL, FD_EXECRP_SIGVERIFY_SIG_PARA+2UL ))

/* Housekeeping interval in nanoseconds, tuned independently of output-link
   depths. */
#define STEM_LAZY ((long)36865)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_replay_tile_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_replay_tile_t)

#define STEM_CALLBACK_METRICS_WRITE       metrics_write
#define STEM_CALLBACK_AFTER_CREDIT        after_credit
#define STEM_CALLBACK_BEFORE_FRAG         before_frag
#define STEM_CALLBACK_RETURNABLE_FRAG     returnable_frag
#define STEM_CALLBACK_DURING_HOUSEKEEPING during_housekeeping

#include "../../disco/stem/fd_stem.c"

static ulong
max_event_sz( fd_topo_tile_t const * tile ) {
  /* replay always emits block_completed; runtime_block (the largest
     runtime event) is added when runtime diffs are on. */
  ulong sz = fd_ulong_max( sizeof(fd_event_block_completed_t), sizeof(fd_event_metrics_trigger_t) );
  if( tile->replay.report_runtime_diffs && sizeof(fd_event_runtime_block_t)>sz ) sz = sizeof(fd_event_runtime_block_t);
  return sz;
}

fd_topo_run_tile_t fd_tile_replay = {
  .name                     = "replay",
  .max_event_sz             = max_event_sz,
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
