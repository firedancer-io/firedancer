#ifndef HEADER_fd_src_discof_replay_fd_replay_tile_h
#define HEADER_fd_src_discof_replay_fd_replay_tile_h

/* Banks and Reasm
   =================

   OVERVIEW

   Reasm maintains a tree of FEC sets organized as a main tree (rooted
   at the published root) plus orphan trees.  Each FEC set in the
   connected tree may be associated with a bank via bank_idx, or be
   still unreplayed.  In general, reasm tries to approximate the state
   of banks as closely as possible.  It's inexact, because reasm is
   stored at the FEC unit, while banks are stored at the slot unit.

   When reasm delivers a FEC set (via fd_reasm_pop), the replay tile
   processes it by assigning it a bank.  If it's the first FEC in a
   slot (fec_set_idx==0), a new bank is provisioned from the parent's
   bank.  Subsequent FECs in the same slot inherit the bank_idx from
   the preceding FEC.  This means all FEC sets within a single slot
   share the same bank_idx, with the exception of equivocating FECs.

   PUBLISHING (ROOT ADVANCEMENT)

   When a new consensus root is finalized, replay advances the
   published root along the rooted fork as far as possible.  A block
   on the rooted fork is safe to prune when it and all minority fork
   subtrees branching from it have refcnt 0.  Publishing calls
   fd_store_publish to prune the store of any FEC sets below the new
   root.

   REASM EVICTION (POOL-PRESSURE EVICTION)

   When the reasm pool is nearly full (1 free element remaining) and a
   new FEC needs to be inserted, reasm runs its eviction policy to free
   space.  The eviction in general prioritizes orphans first, and then
   frontier slots that are incomplete.

   If eviction succeeds, the evicted chain is returned as a linked
   list of pool elements (removed from maps but still acquired in
   the pool).  The replay tile is responsible for:
     1. Publishing each evicted FEC to repair (REPLAY_SIG_REASM_EVICTED)
        so repair can re-request the data.
     2. Releasing each evicted element back to the reasm pool before
        the next insert.

   It's important to note that replay bank eviction is NOT coupled with
   reasm FEC eviction.  Reasm FEC eviction is triggered by the reasm pool
   being full, and is independent of the replay bank eviction.  Reasm
   FEC eviction is triggered by the reasm pool being full while banks
   eviction is triggered by the banks being full and the scheduler
   being drained.

   By evicting and publishing evicted FECs to repair, replay is
   attempting a "go-around" strategy to ensure progress is made even
   when memory pressure is high.  An evicted FEC - if valid - will be
   requested by repair and eventually re-delivered to replay, where
   hopefully by then there will be pool capacity to insert and replay
   the FEC.

   SNAPSHOT PRODUCTION

   Snapshot production is either periodically scheduled (driven by
   replay tile) or externally requested (through admin tile).  The
   replay tile stops compaction (via snapshot_sync) and rooting until
   the snapshot is created.

   ALPENGLOW

   Under alpenglow, the replay tile doesn't use the reasm, but rather
   relies on rotor to deliver FECs. Similar to reasm, rotor delivers
   FECs in replayable order, with no restrictions on interleaving
   between forks. Every delivered FEC is already in store. Alpenglow
   also introduces the double merkle root, which uniquely identifies
   each FEC set as part of one slot version. For equivocating slots, the
   block_id is known before delivery, and so replay can identify how to
   allocate banks in the equivocation case.

   Replay can rely on the fact that any new version of the slot
   (equivocations or not) is delivered from FEC 0 — blocks are never
   delivered starting mid-block. There is also at most one live delivery
   stream per logical block.  When the turbine version is being streamed
   in, the block_id is still unknown, but if a votor-driven version of
   the block arrives before the turbine copy is complete, replay keeps
   the turbine stream and abandons the votor-driven copy.

   Alpenglow simplifies eviction logic by removing the notion of reasm
   evictions.  Rotor is sized to protocol limits and will not have
   evictions; and thus can be relied on to always have all data since
   the root. Banks can still evict.  On an eviction, some context in the
   replayable chain of FECs is lost, and newer incoming FECs may be
   unlinked.  When this happens, replay sends a signal to rotor to send
   the next FEC with the full replayable path from root. Replay will
   need to drain the rotor dcache until it receives a FEC that is
   connected, and then resume normal replay.  It may need to drop FECs
   that have already been replayed, or send multiple signals to rotor to
   re-deliver. */

#include "../../disco/tiles.h"
#include "../../choreo/votor/fd_cert.h"
#include "../../flamenco/alpenglow/fd_block_marker.h"
#include "fd_sched.h"

#define REPLAY_SIG_SLOT_COMPLETED (0)
#define REPLAY_SIG_SLOT_DEAD      (1)
#define REPLAY_SIG_ROOT_ADVANCED  (2)
#define REPLAY_SIG_BECAME_LEADER  (4)
#define REPLAY_SIG_OC_ADVANCED    (5)
#define REPLAY_SIG_TXN_EXECUTED   (6)
#define REPLAY_SIG_WFS_DONE       (8)
#define REPLAY_SIG_DROP_BANK_REF  (9)
#define REPLAY_SIG_SNAP_START     (10)
#define REPLAY_SIG_LEADER_FOOTER  (12)
#define REPLAY_SIG_MISSING_FEC    (13)
#define REPLAY_SIG_NEXT_LEADER    (14)
#define REPLAY_SIG_SLOT_STATES    (15)
#define REPLAY_SIG_UPDATE_PARENT  (16)
#define REPLAY_SIG_CONFIRM_PARENT (17)
#define REPLAY_SIG_ABANDON_LEADER     (18)
#define REPLAY_SIG_UPDATE_PARENT_BANK (19) /* see fd_replay_update_parent_bank_t */

/* fd_replay_slot_completed promises that it will deliver at most 2
   frags for a given slot (at most 2 equivocating blocks).  The first
   block is the first one we replay to completion.  The second version
   (if there is) is always the confirmed equivocating block.  This
   guarantee is provided by fd_reasm. */

struct fd_replay_slot_completed {
  ulong slot;
  ulong root_slot;
  ulong storage_slot;
  ulong epoch;
  ulong slot_in_epoch;
  ulong slots_per_epoch;
  ulong block_height;
  ulong parent_slot;

  fd_hash_t block_id;        /* block id (double merkle root) of the slot received from replay */
  fd_hash_t parent_block_id; /* parent block id of the slot received from replay */
  fd_hash_t bank_hash;       /* bank hash of the slot received from replay */
  fd_hash_t block_hash;      /* last microblock header hash of slot received from replay */
  ulong     transaction_count;   /* since genesis */

  struct {
    double initial;
    double terminal;
    double taper;
    double foundation;
    double foundation_term;
  } inflation;

  struct {
    double total;
    double validator;
    double foundation;
  } inflation_rate;

  struct {
    ulong lamports_per_uint8_year;
    double exemption_threshold;
    uchar burn_percent;
  } rent;

  /* Reference to the bank for this completed slot. */
  ulong bank_idx;
  ulong bank_seq;
  ulong parent_bank_idx;   /* parent bank's pool index (ULONG_MAX if none) */
  ulong parent_bank_seq;   /* parent bank's app-wide seq    (ULONG_MAX if none) */
  fd_accdb_fork_id_t accdb_fork_id;

  long first_fec_set_received_nanos;      /* timestamp when replay received the first fec of the slot from turbine or repair */
  long preparation_begin_nanos;           /* timestamp when replay began preparing the state to begin execution of the slot */
  long first_transaction_scheduled_nanos; /* timestamp when replay first sent a transaction to be executed */
  long last_transaction_finished_nanos;   /* timestamp when replay received the last execution completion */
  long completion_time_nanos;             /* timestamp when replay completed finalizing the slot */

  int is_leader; /* whether we were leader for this slot */
  ulong identity_balance;

  /* since slot start, default ULONG_MAX */
  ulong vote_success;
  ulong vote_failed;
  ulong nonvote_success;
  ulong nonvote_failed;

  ulong transaction_fee;
  ulong priority_fee;
  ulong tips;
  ulong shred_cnt;

  int    voted;           /* our vote was in the reward cert this block carried */
  ushort voted_rank;      /* our rank in the reward slot's epoch, USHORT_MAX if we are not a voter */
  ushort vote_count;      /* distinct signers of the reward certs this block carried (votes for slot-FD_NUM_SLOTS_FOR_REWARD), USHORT_MAX if unknown */
  ulong  vote_balance;    /* ULONG_MAX if not sampled */
  ushort vote_commission; /* USHORT_MAX if not sampled */

  struct {
    ulong block_cost;
    ulong allocated_accounts_data_size;
    ulong block_cost_limit;
    ulong account_cost_limit;
    ulong pool_idx;
  } cost_tracker;

  fd_block_footer_t footer;
};

typedef struct fd_replay_slot_completed fd_replay_slot_completed_t;

struct fd_replay_slot_dead {
  ulong             slot;
  fd_hash_t         block_id;
  uint              latest_fec_idx; /* highest fec_set_idx ingested by the dead slot, >= fec with the dead transaction.  UINT_MAX if alpenglow_fast_leader_handover is not active on the dead bank */

  /* Agave can finalize off the certs in a dead block's footer.

     TODO dead blocks short-circuit from parsing out the footer unless
     it's a BHM.  Always read the footer? */

  fd_block_footer_t footer;
};
typedef struct fd_replay_slot_dead fd_replay_slot_dead_t;

struct fd_replay_oc_advanced {
  ulong slot;
  ulong bank_idx;
  ulong bank_seq;  /* fork discriminator of the optimistically-confirmed bank */
};
typedef struct fd_replay_oc_advanced fd_replay_oc_advanced_t;

struct fd_replay_root_advanced {
  ulong     bank_idx;
  ulong     bank_seq;  /* fork discriminator of the rooted bank */
  ulong     slot;
  fd_hash_t bank_hash;
  fd_hash_t block_id;
};
typedef struct fd_replay_root_advanced fd_replay_root_advanced_t;

struct fd_replay_txn_executed {
  uchar  signature[ FD_TXN_SIGNATURE_SZ ]; /* first signature */
  ushort start_shred_idx;
  ushort end_shred_idx;
  uint   compute_units_requested; /* cost at requested limits, 0 if unknown */
  ulong  payload_head;            /* payload bytes 1..8 and the last 8, for fd_verify_dedup_route_ends */
  ulong  payload_tail;
  int is_committable;
  int is_fees_only;
  int is_noop;
  int txn_err;

  /* LONG_MAX if stage was not reached */
  long  tick_parsed;
  long  tick_sigverify_disp;
  long  tick_sigverify_done;
  long  tick_exec_disp;
  long  tick_exec_done;
  long  tick_load_start;
  long  tick_check_start;
  long  tick_exec_start;
  long  tick_commit_start;
  long  tick_commit_end;

  ulong slot;
  ulong bank_seq;
  ulong index_in_slot;
  ulong exec_tile_idx;
  ulong sigverify_exec_tile_idx;
  uint  compute_units_consumed; /* possibly zero if is_committable is zero */
  ulong max_compute_units;
  ulong transaction_fee;
  ulong priority_fee;
  ulong tips;
};
typedef struct fd_replay_txn_executed fd_replay_txn_executed_t;

/* replay_bat (efficient mode only) replaces replay_out for its readers
   (dedup, pack).  It carries every replay_out message, in
   replay_out order, but with the TXN_EXECUTED stream batched: a frag
   with sig REPLAY_SIG_TXN_EXECUTED_BAT holds up to FD_REPLAY_BAT_REC_MAX
   compact records back to back, each an fd_replay_bat_rec_t followed
   by payload_sz bytes of transaction payload and the fd_txn_t
   descriptor, padded to 8.  Every other message is published as on
   replay_out, after flushing the pending batch, so the relative order
   of TXN_EXECUTED and the slot level messages is unchanged.  The
   replay tile publishes a batch when it has FD_REPLAY_BAT_REC_MAX
   records, FD_REPLAY_BAT_MTU bytes, or FD_REPLAY_BAT_FLUSH_NS after its
   first record; while it is leader it flushes immediately (see
   bat_append in fd_replay_tile.c). */

#define REPLAY_SIG_TXN_EXECUTED_BAT (20) /* after the replay_out sigs, which replay_bat also carries */

struct fd_replay_bat_rec {
  ulong  slot;
  ulong  bank_seq;
  long   tick_exec_done;  /* fd_tickcount when replay saw the exec completion */
  uint   index_in_slot;
  ushort start_shred_idx; /* fd_txn_p_t::start_shred_idx */
  ushort end_shred_idx;   /* fd_txn_p_t::end_shred_idx */
  ushort payload_sz;
  ushort txn_sz;          /* fd_txn_footprint of the descriptor */
  uchar  is_committable;
  uchar  is_fees_only;
  uchar  _pad[2];
  int    txn_err;
};
typedef struct fd_replay_bat_rec fd_replay_bat_rec_t;

#define FD_REPLAY_BAT_REC_MAX  (16UL)
#define FD_REPLAY_BAT_REC_SZ   (sizeof(fd_replay_bat_rec_t)+((FD_TPU_MTU+FD_TXN_MAX_SZ+7UL)&~7UL))
#define FD_REPLAY_BAT_MTU      (FD_REPLAY_BAT_REC_MAX*FD_REPLAY_BAT_REC_SZ)
#define FD_REPLAY_BAT_FLUSH_NS (2L*1000L*1000L)

FD_STATIC_ASSERT( sizeof(fd_replay_bat_rec_t)==48UL, replay_bat_rec_layout );

static inline uchar const *
fd_replay_bat_rec_payload( fd_replay_bat_rec_t const * rec ) {
  return (uchar const *)(rec+1);
}

/* The descriptor follows the payload, aligned to fd_txn_t (2). */

static inline fd_txn_t const *
fd_replay_bat_rec_txn( fd_replay_bat_rec_t const * rec ) {
  return (fd_txn_t const *)fd_ulong_align_up( (ulong)(rec+1)+rec->payload_sz, alignof(fd_txn_t) );
}

static inline ulong
fd_replay_bat_rec_sz( ulong payload_sz,
                      ulong txn_sz ) {
  return fd_ulong_align_up( fd_ulong_align_up( sizeof(fd_replay_bat_rec_t)+payload_sz, alignof(fd_txn_t) )+txn_sz, 8UL );
}

static inline fd_replay_bat_rec_t const *
fd_replay_bat_rec_next( fd_replay_bat_rec_t const * rec ) {
  return (fd_replay_bat_rec_t const *)( (uchar const *)rec + fd_replay_bat_rec_sz( rec->payload_sz, rec->txn_sz ) );
}

struct fd_replay_fec_evicted {
  fd_hash_t mr;
  ulong     slot;
  uint      fec_set_idx;
  ulong     bank_idx;
};
typedef struct fd_replay_fec_evicted fd_replay_fec_evicted_t;

/* Only rpc needs to consume this message since the resolv tile holds
   onto a bank reference based on the root, which will never be forced
   to drop its bank reference. */
struct fd_replay_drop_bank_ref {
  ulong bank_idx;
};
typedef struct fd_replay_drop_bank_ref fd_replay_drop_bank_ref_t;

/* The replay tile broadcasts fd_replay_snap_start_t
   (REPLAY_SIG_SNAP_START) just before starting snapshot creation.
   Replay keeps the bank's epoch credits pinned in memory until the
   snapshot is done. */

struct fd_replay_snap_start {
  ulong       bank_idx;
  ulong       base_slot;
  ulong       slot;   /* ==base_slot implies full snapshot, else incremental */
  fd_pubkey_t leader; /* leader of slot, written to the manifest for Agave */
};
typedef struct fd_replay_snap_start fd_replay_snap_start_t;

/* fd_replay_final_cert carries the finalization cert parsed out of an
   Alpenglow block footer. */
struct fd_replay_final_cert {
  ulong     slot;     /* the block whose footer carried the cert */
  uint      cert_cnt;
  fd_cert_t certs[ 2 ];
};
typedef struct fd_replay_final_cert fd_replay_final_cert_t;

struct fd_replay_leader_footer {
  ulong             slot;
  fd_block_footer_t footer;
};
typedef struct fd_replay_leader_footer fd_replay_leader_footer_t;

struct fd_replay_next_leader {
  ulong slot;
  ulong next_leader_slot;
};
typedef struct fd_replay_next_leader fd_replay_next_leader_t;

/* fd_replay_update_parent tells pack that we lead the slot on an
   optimistic parent and ParentReady named another: stop the slot's old
   bank and drain it, it continues on a new bank built on parent_slot.
   The block timer restarts from ParentReady.

   REPLAY_SIG_UPDATE_PARENT_BANK then resumes the slot on that new bank,
   as a fd_became_leader_t for the same slot on the new parent.  It only
   goes to pack: it is not a new leader slot for anyone else. */

struct fd_replay_update_parent {
  ulong slot;
  ulong parent_slot;      /* the new parent */
  uchar parent_dmr[ 32 ]; /* its block id, which the UpdateParent marker names */
  long  slot_end_ns;
};
typedef struct fd_replay_update_parent fd_replay_update_parent_t;

/* fd_replay_{confirm_parent,abandon_leader} tells pack how our slot on
   an optimistic parent resolved.  REPLAY_SIG_CONFIRM_PARENT:
   ParentReady named the optimistic parent, so pack may end the slot.
   REPLAY_SIG_ABANDON_LEADER: certs skipped our window before
   ParentReady named a parent, so pack gives the slot up. */
struct fd_replay_confirm_parent {
  ulong slot;
};
typedef struct fd_replay_confirm_parent fd_replay_confirm_parent_t;
typedef struct fd_replay_confirm_parent fd_replay_abandon_leader_t;

/* fd_replay_update_parent_bank resumes our slot on its new bank after a
   parent switch (REPLAY_SIG_UPDATE_PARENT_BANK): a fd_became_leader_t
   for the same slot on the new parent.  slot_start_ns is the slot's
   start on its first bank.  parent_slot, parent_cmr, parent_dmr and
   parent_unconfirmed don't apply, the slot keeps its header's parent,
   and UPDATE_PARENT named the new one. */
typedef fd_became_leader_t fd_replay_update_parent_bank_t;

struct fd_replay_slot_states {
  ulong                 cnt;
  fd_sched_slot_state_t states[ FD_SCHED_SLOT_STATE_MAX ];
};
typedef struct fd_replay_slot_states fd_replay_slot_states_t;

union fd_replay_message {
  fd_replay_slot_completed_t  slot_completed;
  fd_replay_slot_dead_t       slot_dead;
  fd_replay_root_advanced_t   root_advanced;
  fd_replay_oc_advanced_t     oc_advanced;
  fd_became_leader_t          became_leader;
  fd_replay_txn_executed_t    txn_executed;
  fd_replay_fec_evicted_t     reasm_evicted;
  fd_replay_drop_bank_ref_t   drop_bank_ref;
  fd_replay_leader_footer_t   leader_footer;
  fd_replay_next_leader_t     next_leader;
  fd_replay_slot_states_t     slot_states;
  fd_replay_update_parent_t   update_parent;
  fd_replay_confirm_parent_t  confirm_parent;
  fd_replay_abandon_leader_t  abandon_leader;
  fd_replay_update_parent_bank_t update_parent_bank;
};

typedef union fd_replay_message fd_replay_message_t;

#endif /* HEADER_fd_src_discof_replay_fd_replay_tile_h */
