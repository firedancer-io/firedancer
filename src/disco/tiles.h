#ifndef HEADER_fd_src_disco_tiles_h
#define HEADER_fd_src_disco_tiles_h

#include "stem/fd_stem.h"
#include "shred/fd_shredder.h"
#include "../ballet/shred/fd_shred.h"
#include "../flamenco/leaders/fd_leaders_base.h"
#include "pack/fd_pack.h"
#include "topo/fd_topo.h"
#include "bundle/fd_bundle_crank.h"
#include "../disco/metrics/generated/fd_metrics_pack.h"

#include <linux/filter.h>

struct fd_became_leader {
   ulong slot;

  /* The parent block the leader slot builds on. parent_cmr is the
     merkle root of the parent's last FEC set, which chains our first
     FEC set.  parent_dmr is the parent's double merkle root (block id),
     which goes in the block header.  parent_blockhash is the parent's
     last blockhash (its alpentick). */

  ulong     parent_slot;
  fd_hash_t parent_cmr;
  fd_hash_t parent_dmr;
  fd_hash_t parent_blockhash;

  /* Start and end time of the slot in nanoseconds (from
     fd_log_wallclock()). */
  long   slot_start_ns;
  long   slot_end_ns;

  /* The bank_idx of the leader bank, which has already been
     refcounted by the replay tile. */
  ulong bank_idx;

  /* The app-wide bank sequence number of the leader bank (the durable
     fork discriminator; bank_idx is reused, bank_seq is not).  Used by
     monitoring (the GUI) to key per-fork transaction history. */
  ulong bank_seq;

  /* The maximum number of microblocks that pack is allowed to put
     into the block. This allows PoH to accurately track and make sure
     microblocks do not need to be dropped. */
  ulong max_microblocks_in_slot;

  /* The number of ticks (effectively empty microblocks) that the PoH
     tile will put in the block.  This is used to adjust some pack
     limits. */
  ulong ticks_per_slot;

  ulong tick_duration_ns;

  /* The epoch of the slot for which we are becoming leader. */
  ulong epoch;

  /* The block height of the slot for which we are becoming leader. */
  ulong block_height;

  /* 1 if we are also leader for the slot after it, 0 otherwise. */
  int leader_next_slot;

  /* Consensus-critical cost limits for the slot we are becoming leader.
     These are typically unchanging, but may change after a feature
     activation. */
  struct {
    ulong slot_max_cost;
    ulong slot_max_write_cost_per_acct;
    ulong slot_max_allocated_data_per_block;
    ulong slot_max_data_shreds;
    ulong slot_max_v1_account_locks;
  } limits;

  /* Information from the accounts database as of the start of the slot
     determined by the bank above that is necessary to crank the bundle
     tip programs properly.  If bundles are not enabled (determined
     externally, but the relevant tiles should know), these fields are
     set to 0. */
  struct {
    fd_bundle_crank_tip_payment_config_t config[1];
    uchar                                tip_receiver_owner[32];
    uchar                                last_blockhash[32];
  } bundle[1];

  /* Fast leader handover: the slot is built on an optimistic parent
     that ParentReady has not confirmed yet.  Pack holds done_packing
     until replay sends REPLAY_SIG_CONFIRM_PARENT,
     REPLAY_SIG_UPDATE_PARENT or REPLAY_SIG_ABANDON_LEADER. */
  int parent_unconfirmed;
};
typedef struct fd_became_leader fd_became_leader_t;

/* fd_pack_leader_state_t is published on pack_bundle as a status update
   which is sent periodically through a leader slot. */
struct fd_pack_leader_state {
  ulong slot;
  long  slot_start_ns; /* fd_log_wallclock() */
  long  slot_end_ns;
  ulong tick;          /* ticks elapsed in [0, ticks_per_slot] */
  ulong cus_remaining; /* block cost limit minus cost packed so far */
};
typedef struct fd_pack_leader_state fd_pack_leader_state_t;

/* fd_bundle_tpu_t is published on bundle_gossip in order to start
   advertising a different TPU. */
struct fd_bundle_tpu {
  uint   ip4;
  uint   fwd_ip4;
  ushort port;
  ushort fwd_port;
};
typedef struct fd_bundle_tpu fd_bundle_tpu_t;

/* fd_bundle_shred_dests_t is published on bundle_shred whenever the
   shred dests for forwarding are updated. */
struct fd_bundle_shred_dests {
  ulong  cnt;
  uint   ip4 [ FD_TOPO_ADTL_DESTS_MAX ];
  ushort port[ FD_TOPO_ADTL_DESTS_MAX ];
};
typedef struct fd_bundle_shred_dests fd_bundle_shred_dests_t;

/* fd_txn_ns_dt contains nanosecond offsets for an executed solana
   transaction relative to the publish event by pack for its
   corresponding microblock.  These states align with the struct
   declaration order. */
struct __attribute__((packed)) fd_txn_ns_dt {
  float load_start;
  float check_start;
  float exec_start;
  float commit_start;
  float commit_end;
};

typedef struct fd_txn_ns_dt fd_txn_ns_dt_t;

struct fd_microblock_trailer {
  /* The hash of the transactions in the microblock, ready to be
     mixed into PoH. */
  uchar hash[ 32UL ];

   /* A sequentially increasing index of the first transaction in the
     microblock, across all slots ever processed by pack.  This is used
     by monitoring tools that maintain an ordered history of
     transactions. */
  ulong pack_txn_idx;

  /* The tips included in the transaction, in lamports. 0 for non-bundle
     transactions */
  ulong tips;

  /* The app-wide bank sequence number of the bank this microblock was
     executed against (the durable fork discriminator).  Used by
     monitoring (the GUI) to key per-fork transaction history. */
  ulong bank_seq;

  /* Each transaction is matched to a bundle (if it's part of one) and
     also the location within a bundle.  This is used to report
     transaction results back to a remote block engine. */
  ulong bundle_id;
  uint  bundle_txn_idx; /* Index of transaction in the bundle */

  fd_txn_ns_dt_t txn_ns_dt;

  /* When the exec tile began executing this microblock (for a bundle,
     the bundle start) and when its transaction finished committing
     (LONG_MAX if nothing committed). */
  long exec_start_ticks;
  long exec_end_ticks;
};
typedef struct fd_microblock_trailer fd_microblock_trailer_t;

/* Sentinel sig values for messages on the pack_poh.  Normal
   done_packing messages use fd_disco_execle_sig( slot, pack_idx ). */
#define FD_PACK_MSG_DONE_DRAINING   (ULONG_MAX)

/* fd_pack_update_parent is sent once every execle is idle after an
   UPDATE_PARENT, so no microblock on the slot's old bank follows
   it.  Its signal is fd_disco_execle_sig( slot, pack_idx ). On this
   signal, Motor sends the UpdateParent marker naming the new parent,
   and passes the old bank on to replay, which releases it. */

struct fd_pack_update_parent {
  ulong slot;
  ulong parent_slot;      /* the new parent */
  uchar parent_dmr[ 32 ]; /* its block id */
  ulong bank_idx;         /* the old bank */
  ulong bank_seq;
};
typedef struct fd_pack_update_parent fd_pack_update_parent_t;

/* fd_pack_resume is sent after update_parent, when our slot
   resumes on its new bank, before any of the new bank's microblocks.
   Motor continues the hash chain from the new parent's last blockhash
   (its alpentick). */
struct fd_pack_resume {
  ulong slot;
  uchar parent_blockhash[ 32 ];
};
typedef struct fd_pack_resume fd_pack_resume_t;

#define FD_PACK_END_SLOT_REASON_TIME       (1)
#define FD_PACK_END_SLOT_REASON_MICROBLOCK (2)
#define FD_PACK_END_SLOT_REASON_ABANDONED  (3)
#define FD_PACK_END_SLOT_REASON_REPARENTED (4)

#define FD_PACK_BLOCK_ENGINE_RESULT_NONE         (0)
#define FD_PACK_BLOCK_ENGINE_RESULT_COMPLETED    (1)
#define FD_PACK_BLOCK_ENGINE_RESULT_DISCONNECTED (2)
#define FD_PACK_BLOCK_ENGINE_RESULT_MIDPOINT     (3)
#define FD_PACK_BLOCK_ENGINE_RESULT_CRANK_FAILED (4)

struct fd_done_packing {
  ulong microblocks_in_slot;

  fd_pack_limits_usage_t limits_usage[ 1 ];
  fd_pack_limits_t limits[ 1 ];

  ulong block_results    [ FD_METRICS_COUNTER_PACK_TXN_SCHEDULE_ATTEMPTED_CNT ];
  ulong end_block_results[ FD_METRICS_COUNTER_PACK_TXN_SCHEDULE_ATTEMPTED_CNT ];

  fd_pack_smallest_t pending_smallest[ 1 ];

  int end_slot_reason;
  int block_engine_result;

  long  pack_start_ns;
  long  pack_end_ns;
  ulong bundle_txn_count;

  ulong max_data_shreds;

  ulong bank_seq; /* The bank seq the slot ended on */
};
typedef struct fd_done_packing fd_done_packing_t;

struct fd_microblock_execle_trailer {
  /* The index of the bank in a pool of banks.  The lifetime is fully
     managed by the replay tile, which has given us a refcount while we
     are leader for this bank. */
  ulong bank_idx;

  /* The app-wide bank sequence number of the leader bank (the durable
     fork discriminator; bank_idx is reused, bank_seq is not).  Used by
     monitoring (the GUI) to key per-fork transaction history. */
  ulong bank_seq;

  /* The sequentially increasing index of the microblock, across all
     execles.  This is used by PoH to ensure microblocks get committed
     in the same order they are executed. */
  ulong microblock_idx;
  uint  pack_idx;

  /* A sequentially increasing index of the first transaction in the
     microblock, across all slots ever processed by pack.  This is used
     by monitoring tools that maintain an ordered history of
     transactions. */
  ulong pack_txn_idx;

  /* If the microblock is a bundle, with a set of potentially
     conflicting transactions that should be executed in order, and
     all either commit or fail atomically. */
  int is_bundle;

  /* The ID assigned by the bundle tile to a block engine bundle, or
     zero otherwise.  Execle copies this ID into each transaction's
     execution result. */
  ulong bundle_id;
};
typedef struct fd_microblock_execle_trailer fd_microblock_execle_trailer_t;

/* Exact worst-case frag sizes for the pack_execle and execle_poh
   links.  execle strips the ALT accounts from each fd_txn_e_t before
   forwarding to poh, so the poh side is smaller. */
#define FD_PACK_EXECLE_MTU (MAX_TXN_PER_MICROBLOCK*sizeof(fd_txn_e_t)+sizeof(fd_microblock_execle_trailer_t))
#define FD_EXECLE_POH_MTU  (MAX_TXN_PER_MICROBLOCK*sizeof(fd_txn_p_t)+sizeof(fd_microblock_trailer_t))

#endif /* HEADER_fd_src_disco_tiles_h */
