#ifndef HEADER_fd_src_flamenco_runtime_fd_runtime_h
#define HEADER_fd_src_flamenco_runtime_fd_runtime_h

#include "fd_runtime_const.h"
#include "fd_runtime_stack.h"
#include "fd_compute_budget_details.h"
#include "fd_runtime_helpers.h"
#include "fd_txncache.h"
#include "program/vote/fd_vote_codec.h"
#include "program/fd_system_program.h"
#include "context/fd_exec_instr_ctx.h"
#include "../fd_flamenco_base.h"
#include "../accdb/fd_accdb.h"
#include "../../util/fd_hash32.h"
#include "../alpenglow/fd_alpenglow.h"
#include "../../disco/events/generated/fd_event_gen.h"
#include "../../disco/pack/fd_microblock.h"

/* The general structure for executing transactions in Firedancer can
   be thought of as a state machine where transaction execution is a
   deterministic state transition over various data structures.

   The starting and ending state before a transaction is executed is
   represented by the bank, accounts database, and status cache.  The
   bank holds Solana state not represented by accounts (see fd_bank.c/h
   for more details) and each bank is per-slot.  The latter two data
   structures are contained by the runtime.

   The runtime also owns valid joins to important data structures which
   are non-deterministically transitioned through execution such as the
   program cache which is a pure cache on top of the accounts database.
   The runtime also owns bounded out temporary memory regions used for
   transaction execution and valid joins to other scratch memory regions
   (e.g. acc_pool).

   So we expect the state of the runtime and the bank to change as a
   result of execution.

   The transaction, or the input to said state machine is represented by
   a fd_txn_in_t.  The fd_txn_in_t is just a parsed transaction message
   and any state that may have accrued as a result of bundle execution.

   Executing a transaction produces a set of results.  This is
   represented by a fd_txn_out_t.  The fd_txn_out_t consists of any
   information that needs to be applied to the bank and runtime.

   We can execute a fd_txn_in_t against a given fd_runtime_t and a
   fd_bank_t and expect to produce a fd_txn_out_t.  Then a fd_txn_out_t
   can be applied/committed on top of a fd_runtime_t and fd_bank_t.
   Execution is done via fd_runtime_prepare_and_execute_txn.  If a
   transaction is committable, it should be committed via
   fd_runtime_commit_txn.  If a transaction is not committable, it
   should be canceled via fd_runtime_cancel_txn.

   TLDR: The runtime is a state machine that executes transactions and
   produces results that are applied to various data structures
   including the bank, account database, and status cache.  The
   transaction is executed via a call to
   fd_runtime_prepare_and_execute_txn.  If the transaction is
   committable, it should be committed via fd_runtime_commit_txn.  If
   the transaction is not committable (txn_out->err.is_committable is 0),
   it should be canceled via fd_runtime_cancel_txn.

               input                                  output
   fd_runtime_t ->
   fd_txn_in_t  -> fd_runtime_prepare_and_execute_txn() -> fd_txn_out_t
   fd_bank_t    ->

   fd_txn_out_t is the state transition output of a transaction.

   txn_out (committable)     --> fd_runtime_commit_txn()
   txn_out (not committable) --> fd_runtime_cancel_txn()
*/

/* Leader-only bundle execution overlay: holds uncommitted mutated
   account state across up to FD_PACK_MAX_TXN_PER_BUNDLE sequential
   bundle members on execle so accdb stays strictly single-transaction
   (<=MAX_TX_ACCOUNT_LOCKS).  Allocated only on bundle-capable execle
   tiles (NULL on execrp and non-bundle execle tiles). */

#define FD_BUNDLE_OVERLAY_ACCT_MAX  (FD_PACK_MAX_TXN_PER_BUNDLE * MAX_TX_ACCOUNT_LOCKS)
#define FD_BUNDLE_OVERLAY_MAP_CNT   (1024UL)
#define FD_BUNDLE_OVERLAY_MAP_EMPTY ((ushort)0xFFFFU)
#define FD_BUNDLE_OVERLAY_DATA_SZ   (422UL<<20)

FD_STATIC_ASSERT( FD_BUNDLE_OVERLAY_MAP_CNT>FD_BUNDLE_OVERLAY_ACCT_MAX &&
                  !(FD_BUNDLE_OVERLAY_MAP_CNT & (FD_BUNDLE_OVERLAY_MAP_CNT-1UL)),
                  bundle_overlay_map_pow2 );
FD_STATIC_ASSERT( FD_BUNDLE_OVERLAY_DATA_SZ>=FD_PACK_MAX_TXN_PER_BUNDLE *
                  ( FD_VM_LOADED_ACCOUNTS_DATA_SIZE_LIMIT +
                    FD_RUNTIME_ACC_DATA_GROWTH_MAX_PER_TXN +
                    MAX_TX_ACCOUNT_LOCKS * 64UL ),
                  bundle_overlay_data_sz );

struct fd_bundle_overlay_entry {
  fd_pubkey_t pubkey;
  ulong       lamports;
  uchar       owner[ 32UL ];
  int         executable;
  int         pd_write;
  ulong       data_len;
  ulong       data_off;
  ulong       data_cap;
  uchar       stake_update;
  uchar       vote_update;
  uchar       last_writer_idx;
};
typedef struct fd_bundle_overlay_entry fd_bundle_overlay_entry_t;

struct __attribute__((aligned(64))) fd_bundle_overlay {
  /* Small per-bundle header reset via memset(..., offsetof(..., map)). */
  int                 failed;
  ulong               prepared_cnt;
  ulong               ok_cnt;
  ulong               commit_cnt;
  ulong               cnt;          /* entries[0..cnt) in use */
  ulong               buf_used;     /* bump cursor into buf[] */
  fd_bank_t *         bank;
  fd_txn_out_t *      txn_outs;     /* contiguous txn_outs[0..prepared_cnt) */
  fd_txn_in_t const * commit_txn_ins[ FD_PACK_MAX_TXN_PER_BUNDLE ];
  fd_txn_out_t *      last_txn_out; /* last executed member awaiting capture & release */
  ulong               map_seed;     /* set lazily when cnt==0 */
  ulong               diff_cnt      [ FD_PACK_MAX_TXN_PER_BUNDLE ];

  /* Large tables/arena below are never bulk-zeroed on reset. */
  ushort                               map    [ FD_BUNDLE_OVERLAY_MAP_CNT ];
  fd_bundle_overlay_entry_t            entries[ FD_BUNDLE_OVERLAY_ACCT_MAX ];
  fd_event_runtime_txn_account_diffs_t diffs  [ FD_PACK_MAX_TXN_PER_BUNDLE ][ MAX_TX_ACCOUNT_LOCKS ];
  uchar                                buf    [ FD_BUNDLE_OVERLAY_DATA_SZ ] __attribute__((aligned(64)));
};
typedef struct fd_bundle_overlay fd_bundle_overlay_t;

FD_STATIC_ASSERT( sizeof(fd_bundle_overlay_t)<=(424UL<<20), bundle_overlay_footprint );

#define FD_RUNTIME_PD_HDR_CACHE_SETS (512UL)
#define FD_RUNTIME_PD_HDR_CACHE_WAYS (2UL)
#define FD_RUNTIME_PD_HDR_PREFIX_SZ  (45UL)

struct fd_runtime_pd_hdr_entry {
  fd_pubkey_t pubkey;
  uint        parent_gen;
  uchar       valid;
  uchar       owner[ 32UL ];
  ulong       data_len;
  uchar       prefix[ FD_RUNTIME_PD_HDR_PREFIX_SZ ];
};
typedef struct fd_runtime_pd_hdr_entry fd_runtime_pd_hdr_entry_t;

enum {
  FD_TXN_PD_SRC_NONE      = 0, /* charge only (absent/dead on parent) */
  FD_TXN_PD_SRC_PARENT    = 1, /* distinct frozen parent fork (pd_write gate) */
  FD_TXN_PD_SRC_SAME_FORK = 2, /* parent == cur fork (slot gate) */
  FD_TXN_PD_SRC_OVERLAY   = 3, /* bundle overlay entry (slot gate) */
  FD_TXN_PD_SRC_FIXTURE   = 4, /* fd_instr_harness in-memory synthetic acc */
};

struct fd_txn_pd {
  fd_pubkey_t key;
  uint        cur_len;
  uint        parent_gen; /* accmeta->key.generation of frozen parent version */
  uchar       cur_live;
  uchar       pd_write;
  uchar       source;
  union {
    fd_bundle_overlay_entry_t const * overlay;
    fd_acc_t const *                  fixture;
  };
};
typedef struct fd_txn_pd fd_txn_pd_t;

struct fd_runtime {
  fd_accdb_t *      accdb;
  fd_txncache_t *   status_cache;
  fd_progcache_t *  progcache;

  /* Sysvars of the bank with sequence number sysvar_bank_seq (0 if
     none).  Refilled by fd_runtime_sysvar_cache_refresh. */
  ulong             sysvar_bank_seq;
  fd_sysvar_cache_t sysvar_cache[1];

  struct {
    uchar               stack_sz;                                /* Current depth of the instruction execution stack. */
    fd_exec_instr_ctx_t stack[ FD_MAX_INSTRUCTION_STACK_DEPTH_SIMD_0268 ]; /* Instruction execution stack. */
    /* The memory for all of the instructions in the transaction
       (including CPI instructions) is preallocated.  trace[] records
       instructions in invocation order.  trace[ trace_length ] is scratch
       space for the next instruction, hence the +1.  trace_length is
       incremented on stack push, after the trace length check and
       before the call depth check.  CPIs rejected earlier are not
       recorded, those exceeding call depth are. */
    fd_instr_info_t trace[ FD_MAX_INSTRUCTION_TRACE_LENGTH+1UL ];
    ulong           trace_length;
    /* The current instruction index being executed */
    int             current_idx;
  } instr;

  struct {
    /* fd_txn_out_t only stores pointers into this runtime-owned memory.
       Every transaction (including individual bundle members) acquires
       at most MAX_TX_ACCOUNT_LOCKS accounts from accdb at a time. */
    ulong    account_cnt;
    ulong    refcnt[ MAX_TX_ACCOUNT_LOCKS ];
    fd_acc_t account[ MAX_TX_ACCOUNT_LOCKS ];
  } accounts;

  /* Per-tile 2-way cache of validated frozen parent-fork ProgramData
     headers, keyed by (pubkey, accmeta->key.generation).  Avoids
     repeated cold 45 B prefix reads on warm progcache hits without
     pinning Class-7 lines. */
  fd_runtime_pd_hdr_entry_t pd_hdr_cache[ FD_RUNTIME_PD_HDR_CACHE_SETS ][ FD_RUNTIME_PD_HDR_CACHE_WAYS ];

  fd_bundle_overlay_t * bundle; /* NULL on non-bundle tiles */

  struct {
    int                   enable_log_collector;
    fd_log_collector_t *  log_collector; /* Log collector instance */
    fd_capture_ctx_t *    capture_ctx;
    fd_dump_proto_ctx_t * dump_proto_ctx;
    fd_txn_dump_ctx_t *   txn_dump_ctx;

    /* Pointer to buffer used for dumping instructions and transactions
       into protobuf files. */
    uchar *               dumping_mem;
    /* Pointer to buffer used for tracing instructions and transactions
       into protobuf files. */
    int                   enable_vm_tracing;
    uchar *               tracing_mem;
  } log;

  /* Each caller's serialized input stays live across CPIs. */
  struct {
    uchar frame[ FD_MAX_INSTRUCTION_STACK_DEPTH_SIMD_0268 ][ BPF_LOADER_SERIALIZATION_FOOTPRINT ] __attribute__((aligned(FD_RUNTIME_EBPF_HOST_ALIGN)));
  } bpf_loader_serialization;

  union {
    struct {
      fd_vote_state_versioned_t vote_state;
    } authorize;

    struct {
      fd_vote_state_versioned_t vote_state;
    } update_validator_identity;

    struct {
      fd_vote_state_versioned_t vote_state;
    } update_commission;

    struct {
      fd_vote_state_versioned_t vote_state;
    } update_commission_bps;

    struct {
      fd_vote_state_versioned_t vote_state;
    } update_commission_collector;

    struct {
      fd_vote_state_versioned_t vote_state;
    } update_location;

    struct {
      fd_vote_state_versioned_t vote_state;
    } withdraw;

    struct {
      fd_vote_state_versioned_t vote_state;
    } init_account;

  } vote_program;

  struct {

    /* Ticks spent spent preparing a txn-level VM (zeroing memory,
       copying account data, etc) */
    ulong vm_setup_cum_ticks;

    /* Ticks spent committing txn-level VM results (copying account
       data, etc) */
    ulong vm_commit_cum_ticks;

    /* Ticks spent in top-level VM interpreter (includes CPI setup/commit
       ticks) */
    ulong vm_exec_cum_ticks;

    /* Ticks spent preparing/committing a cross-program invocation) */
    ulong cpi_setup_cum_ticks;
    ulong cpi_commit_cum_ticks;

    ulong cu_cum;
    ulong instr_cum;
    ulong cpi_cum;

    /* Committed writable accounts left byte-identical by the txn,
       whose lthash update was skipped */
    ulong lthash_unchanged_cnt;

    ulong bank_switch_cnt;
  } metrics;

  struct {
    int enabled;
    int reclaim_accounts;
  } fuzz;

  fd_bpf_deploy_scratch_t bpf_deploy[1];
};
typedef struct fd_runtime fd_runtime_t;

struct fd_txn_in {
  fd_txn_p_t const * txn;

  /* FEC-set merkle root at dispatch time. */
  uchar fec_merkle_root[ 32 ];

  /* 0-indexed position of this txn within its block. */
  ulong index_in_slot;

  struct {
    int            is_bundle;
    fd_txn_out_t * prev_txn_outs[ FD_PACK_MAX_TXN_PER_BUNDLE ];
    ulong          prev_txn_cnt;
  } bundle;
};
typedef struct fd_txn_in fd_txn_in_t;

struct fd_txn_out {
  struct {
    int  is_committable;
    int  is_fees_only;
    int  is_noop;
    int  txn_err;
    /* These are error fields produced by instruction execution
       when txn_err == FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR (-9). */
    int  exec_err;
    int  exec_err_kind;
    uint exec_err_idx;
    uint custom_err;
  } err;

  struct {
    long                        load_start_ticks;
    long                        check_start_ticks;
    long                        exec_start_ticks;
    long                        commit_start_ticks;

    fd_compute_budget_details_t compute_budget;            /* Compute budget details */
    fd_transaction_cost_t       txn_cost;                  /* Transaction cost */
    ulong                       loaded_accounts_data_size; /* The actual transaction loaded data size */
    long                        accounts_resize_delta;     /* Transaction level tracking for account resizing */

    fd_txn_return_data_t        return_data;               /* Data returned from `return_data` syscalls */

    fd_hash_t                   blake_txn_msg_hash;        /* Hash of raw transaction message used by the status cache */
    fd_hash_t                   blockhash;                 /* Blockhash of the block that the transaction is being executed in */

    ulong                       execution_fee;             /* Execution fee paid by the fee payer in the transaction */
    ulong                       priority_fee;              /* Priority fee paid by the fee payer in the transaction */
    ulong                       tips;                      /* Jito tips paid during execution */

    ulong                       signature_count;           /* Number of signatures in the transaction */
    fd_signature_t              signature;                 /* First transaction signature */
    ulong                       commit_index_in_slot;      /* 0-indexed commit-completion order within this slot */
  } details;

  /* During sanitization, v0 transactions are allowed to have up to 256 accounts:
     https://github.com/anza-xyz/solana-sdk/blob/message%40v6.0.0/message/src/versions/v0/mod.rs#L167
     Nonetheless, when Agave prepares a sanitized batch for execution and tries to lock accounts, a lower limit is enforced:
     https://github.com/anza-xyz/agave/blob/v4.5.0/accounts-db/src/account_locks.rs#L166
     That is the limit we are going to use here. */
  struct {
    /* is_setup is set to 1 if account data buffer resources have been
       acquired for the transaction and 0 if they have not.  If the flag
       has been set, memory resources must be released. */
    int         is_setup;
    int         is_bundle; /* Part of a bundle (state carried via runtime->bundle). */
    ulong       cnt;
    fd_pubkey_t keys[ MAX_TX_ACCOUNT_LOCKS ];
    fd_acc_t *  account[ MAX_TX_ACCOUNT_LOCKS ];
    uchar       is_writable[ MAX_TX_ACCOUNT_LOCKS ];
    uchar       account_acquired[ MAX_TX_ACCOUNT_LOCKS ];
    ulong       starting_lamports[ MAX_TX_ACCOUNT_LOCKS ];
    ulong       starting_data_len[ MAX_TX_ACCOUNT_LOCKS ];
    fd_pubkey_t starting_owner[ MAX_TX_ACCOUNT_LOCKS ];

    /* Unlisted BPF upgradeable ProgramData accounts derived from
       declared Program accounts, probed via fd_accdb_probe_pd_batch
       without acquiring Class-7 accdb cache lines. */
    ushort      pd_cnt;
    fd_txn_pd_t pd[ MAX_TX_ACCOUNT_LOCKS ];

    /* Flags to demarcate if an account is queued up to update the vote
       or stakes caches in the commit stage of a transaction. */
    uchar stake_update[ MAX_TX_ACCOUNT_LOCKS ];
    uchar vote_update [ MAX_TX_ACCOUNT_LOCKS ];
    uchar new_vote    [ MAX_TX_ACCOUNT_LOCKS ];
    uchar rm_vote     [ MAX_TX_ACCOUNT_LOCKS ];

    /* Set when the transaction modifies the account (agave's touch).
       Only touched writable accounts are committed. */
    uchar touched     [ MAX_TX_ACCOUNT_LOCKS ];

    ulong nonce_idx_in_txn; /* !=ULONG_MAX if exists */
    ulong nonce_rollback_data_len;
    uchar nonce_rollback_data[ FD_RUNTIME_ACC_SZ_MAX ];
    ulong fee_payer_rollback_lamports;

    /* Backing buffer for the sysvar instructions account.  This account
       is constructed on-the-fly by the SVM and never persisted to the
       accounts database, so the accdb returns data=NULL for it. */
    uchar sysvar_instructions_data[ FD_SYSVAR_INSTRUCTIONS_FOOTPRINT ] __attribute__((aligned(FD_ACCOUNT_REC_ALIGN)));
  } accounts;
};
typedef struct fd_txn_out fd_txn_out_t;

FD_PROTOTYPES_BEGIN

/* fd_runtime_v1_account_lock_limit returns the number of accounts a V1
   transaction may lock in this bank's block, given the bank's
   feature set. */

static inline ulong
fd_runtime_v1_account_lock_limit( fd_bank_t const * bank ) {
  if( !FD_FEATURE_ACTIVE_BANK( bank, increase_tx_v1_account_lock_limit_96  ) ) return MAX_TX_ACCOUNT_LOCKS_V0;
  if( !FD_FEATURE_ACTIVE_BANK( bank, increase_tx_v1_account_lock_limit_128 ) ) return MAX_TX_ACCOUNT_LOCKS_V1_96;
  return MAX_TX_ACCOUNT_LOCKS;
}

/* fd_runtime_block_execute_prepare kicks off the execution of a block.
   After this function is called, transactions can be executed and
   committed against the block.  This function handles epoch boundary
   and rewards updates if needed and updates sysvars.  It assumes that
   the bank and accounts database have been setup to execute against
   the bank: the bank has already been cloned from the parent bank and
   that the bank's accdb fork is attached to the parent bank's fork. */

void
fd_runtime_block_execute_prepare( fd_banks_t *         banks,
                                  fd_bank_t *          bank,
                                  fd_accdb_t  *        accdb,
                                  fd_runtime_stack_t * runtime_stack,
                                  fd_capture_ctx_t *   capture_ctx,
                                  int *                is_epoch_boundary );

/* fd_runtime_block_execute_finalize finishes the execution of the block
   by applying optional Alpenglow footer effects, paying a fee out to
   the block leader, updating any sysvars, and updating the bank hash.
   footer is NULL for blocks without an Alpenglow footer.  cache may be
   NULL.  Returns -1 if the footer is invalid and 0 otherwise. */

int
fd_runtime_block_execute_finalize( fd_bank_t *               bank,
                                   fd_accdb_t *              accdb,
                                   fd_capture_ctx_t *        capture_ctx,
                                   fd_block_footer_t const * footer,
                                   ushort                    shred_version,
                                   fd_footer_cache_t *       cache );

/* fd_runtime_block_footer_begin starts the footer effects of a follower
   bank whose cert signatures the caller checks itself, discarding the
   bank unless they pass.  It rewrites the clock and alpenclock and
   plans the footer's vote rewards.  The caller applies the plan's
   slices on tiles, freezes the sysvars meanwhile, and completes it with
   fd_runtime_block_footer_end.  No capture or runtime diffs.  Returns
   -1 if the footer is invalid and 0 otherwise. */

int
fd_runtime_block_footer_begin( fd_bank_t *                   bank,
                               fd_accdb_t *                  accdb,
                               fd_block_footer_t const *     footer,
                               fd_alpenglow_rewards_plan_t * plan );

/* fd_runtime_freeze_sysvars updates the recent hashes and slot history
   sysvars once the block's transactions are done.  It writes no vote
   account, so it may run while the footer's reward slices are out on
   tiles. */

void
fd_runtime_freeze_sysvars( fd_bank_t *        bank,
                           fd_accdb_t *       accdb,
                           fd_capture_ctx_t * capture_ctx );

/* fd_runtime_freeze_fees settles the block's fees and removes the
   incinerator.  The leader's fee collector may be any account, a
   signer's vote account included, so call it after the last vote
   account write of the block and before the bank hash. */

void
fd_runtime_freeze_fees( fd_bank_t *        bank,
                        fd_accdb_t *       accdb,
                        fd_capture_ctx_t * capture_ctx );

/* fd_runtime_block_footer_end completes a block begun with
   fd_runtime_block_footer_begin once every reward slice is done and the
   sysvars are frozen.  It updates the leader's vote account with the
   slices' summed leader credits, settles the fees, and then the bank
   hash. */

void
fd_runtime_block_footer_end( fd_bank_t *                         bank,
                             fd_accdb_t *                        accdb,
                             fd_footer_cache_t *                 cache,
                             fd_alpenglow_rewards_plan_t const * plan,
                             ulong                               leader_credits );

/* fd_runtime_fee_split computes the burned portion and the leader
   reward for a block's collected fees: half the execution fees burn,
   the rest plus all priority fees go to the leader.  Single source of
   truth for fee settlement and telemetry. */

void
fd_runtime_fee_split( ulong   execution_fees,
                      ulong   priority_fees,
                      ulong * burn,
                      ulong * reward );

/* fd_runtime_sysvar_cache_refresh makes runtime->sysvar_cache hold the
   sysvars of bank, reading them from the accounts database if the cache
   holds a different bank.  Must not be called while an accdb acquire is
   open, unless the cache already holds bank (then it is a no-op). */

void
fd_runtime_sysvar_cache_refresh( fd_runtime_t *    runtime,
                                 fd_bank_t const * bank );

/* fd_runtime_prepare_and_execute_txn is responsible for executing a
   fd_txn_in_t against a fd_runtime_t and a fd_bank_t.  The results of
   the transaction execution are set in the fd_txn_out_t.  The caller
   is responsible for correctly setting up the fd_txn_in_t and the
   fd_runtime_t handles.

   TODO: fd_runtime_t and fd_bank_t should be const here. */

void
fd_runtime_prepare_and_execute_txn( fd_runtime_t *      runtime,
                                    fd_bank_t *         bank,
                                    fd_txn_in_t const * txn_in,
                                    fd_txn_out_t *      txn_out );

/* fd_runtime_commit_txn commits the results of a transaction execution
   as represented by the fd_txn_out_t to the bank and the accounts
   database. */

void
fd_runtime_commit_txn( fd_runtime_t *      runtime,
                       fd_bank_t *         bank,
                       fd_txn_in_t const * txn_in,
                       fd_txn_out_t *      txn_out );

/* fd_runtime_cancel_txn cancels the result of a transaction execution
   and frees any resources that may have been acquired.  A transaction
   should only be canceled when the transaction is not committable.
   1. An invalid transaction that causes a block to be rejected/
      considered invalid/'bad'.
   2. All transactions in a bundle with a failed transaction should be
      canceled as they will not be included in the block. */

void
fd_runtime_cancel_txn( fd_runtime_t *      runtime,
                       fd_bank_t *         bank,
                       fd_txn_in_t const * txn_in,
                       fd_txn_out_t *      txn_out );

static inline void
fd_runtime_pd_hdr_cache_clear( fd_runtime_t * runtime ) {
  fd_memset( runtime->pd_hdr_cache, 0, sizeof(runtime->pd_hdr_cache) );
}

/* Attach bundle overlay (or NULL).  Resets only the header before map[]
   so demand-paged test workspaces do not fault buf[] until used. */

static inline void
fd_runtime_set_bundle_overlay( fd_runtime_t *        runtime,
                               fd_bundle_overlay_t * overlay ) {
  if( overlay ) fd_memset( overlay, 0, offsetof(fd_bundle_overlay_t, map) );
  runtime->bundle = overlay;
}

static inline fd_bundle_overlay_entry_t *
fd_runtime_bundle_overlay_find( fd_runtime_t *      runtime,
                                fd_pubkey_t const * pubkey ) {
  fd_bundle_overlay_t * bundle = runtime->bundle;
  if( FD_LIKELY( !bundle || !bundle->cnt ) ) return NULL;
  ulong mask = FD_BUNDLE_OVERLAY_MAP_CNT - 1UL;
  ulong slot = fd_hash32( pubkey->uc, bundle->map_seed ) & mask;
  for( ulong probe=0UL; probe<FD_BUNDLE_OVERLAY_MAP_CNT; probe++ ) {
    ushort idx = bundle->map[ slot ];
    if( idx==FD_BUNDLE_OVERLAY_MAP_EMPTY ) return NULL;
    fd_bundle_overlay_entry_t * ent = &bundle->entries[ idx ];
    if( FD_LIKELY( fd_pubkey_eq( &ent->pubkey, pubkey ) ) ) return ent;
    slot = (slot + 1UL) & mask;
  }
  return NULL;
}

/* Reset the bundle overlay and validate each member's keys (incl. ALUTs)
   and lock counts without acquiring from accdb.  Execute members in
   order into txn_outs[0..txn_cnt-1] (account[] pointers stay valid only
   until the next member runs or commit starts), then commit all in order
   on full success or cancel and close with fd_runtime_fini_bundle. */

int
fd_runtime_prepare_bundle_accounts( fd_runtime_t *      runtime,
                                    fd_bank_t *         bank,
                                    fd_txn_in_t const * txn_ins,
                                    fd_txn_out_t *      txn_outs,
                                    ulong               txn_cnt );

/* fd_runtime_fini_bundle must be called unconditionally after
   attempting to execute a bundle regardless of success or failure.
   Releases any remaining accdb references and clears the overlay. */

void
fd_runtime_fini_bundle( fd_runtime_t * runtime );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_runtime_h */
