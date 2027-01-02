#ifndef HEADER_fd_src_flamenco_runtime_fd_runtime_const_h
#define HEADER_fd_src_flamenco_runtime_fd_runtime_const_h

#include "../../ballet/txn/fd_txn.h" /* for FD_TXN_ACCT_ADDR_MAX */
#include "../vm/fd_vm_base.h" /* fd_vm_trace_t */

FD_PROTOTYPES_BEGIN

/* FD_INSTR_SIGNERS_MAX: The (inclusive) maximum number of distinct
   signers a single instruction can have.

   This is the runtime bound, which is larger than the transaction
   parser bound because during CPI calls PDAs can be promoted to
   signers. Therefore in the runtime, the effective limit is the
   amount of distinct accounts the transaction can access. */
#define FD_INSTR_SIGNERS_MAX FD_TXN_ACCT_ADDR_MAX

/* FD_RUNTIME_MAX_STAKE_ACCOUNTS bounds cached per-stake reward-calculation
   results in the runtime stack.  Stake-delegation cache capacity is
   configured separately. */

#define FD_RUNTIME_MAX_STAKE_ACCOUNTS (2150000UL)

/* FD_RUNTIME_MAX_STAKE_DELEGATION_DISK_RECORDS is the maximum number
   of stake-delegation delta records on disk.  The disk root capacity
   is FD_RUNTIME_MAX_STAKE_ACCOUNTS plus twice this limit. */

#define FD_RUNTIME_MAX_STAKE_DELEGATION_DISK_RECORDS (500000000UL)

/* The runtime only supports post-validator_admission_ticket banks.  The
   accumulator can still see one distinct voter per stake account before
   the final eligible set is reduced to the VAT limit below. */

#define FD_RUNTIME_MAX_STAKED_VOTE_ACCOUNTS (FD_RUNTIME_MAX_STAKE_ACCOUNTS)

/* Maximum number of vote accounts eligible to receive rewards or
   meaningfully contribute to consensus after
   validator_admission_ticket activation. */

#define FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS (2000UL)

/* The maximum number of epoch stakes that are needed to be parsed out
   from the manifest.  Agave produced snapshots include 5 epoch stakes
   (MAX_LEADER_SCHEDULE_STAKES), E-3..E+1 for a snapshot in epoch E, and
   a block footer may carry a finalization cert from any of E-3..E, so
   all 5 are loaded. */

#define FD_RUNTIME_MANIFEST_EPOCH_STAKES_LEN (5UL)

#define FD_RUNTIME_SLOTS_PER_EPOCH (432000UL)

/* FD_MAX_LEADER_SCHEDULE_EPOCH_OFFSET is Agave's
   MAX_LEADER_SCHEDULE_EPOCH_OFFSET.  Genesis load refuses a
   leader_schedule_slot_offset that spans more than this many epochs,
   because VoteAccount state otherwise grows too large.

   https://github.com/anza-xyz/agave/blob/master/core/src/validator.rs */

#define FD_MAX_LEADER_SCHEDULE_EPOCH_OFFSET (3UL)

/* FD_RUNTIME_ACC_SZ_MAX is the protocol level hardcoded size limit of a
   Solana account. */

#define FD_RUNTIME_ACC_SZ_MAX (10UL<<20) /* 10MiB */

/* Bound the number of distinct writable accounts that can enter the
   cost tracker in a 100M CU block (FD_SLOT_PARAMS_MAX_BLOCK_UNITS),
   the largest block cost limit of any slot params regime and of the
   raise_block_limit_200ms feature gates.  Clusters with a larger block
   cost limit ([development.bench]) are not supported.  A transaction
   with w writable accounts costs at least 720+300*w CUs and carries at
   most MAX_TX_ACCOUNT_LOCKS (128) writable accounts.  Thus W writables
   need at least ceil(W/128) transactions:

     300*W + 720*ceil(W/128) <= 100000000

   The largest solution is 327196: 2556 full 128-account transactions
   cost 99990720 CUs, and one more with 28 writables brings the total to
   99999840 CUs.  A 327197th writable would cost 100000140 CUs. */

#define FD_RUNTIME_MAX_TXN_ACC_WRITES_PER_SLOT (327196UL)

/* With 100M stake accounts, ceil(100M/4096)=24415 partitions.
   Assuming uniform hashing, one partition has
   X~Binomial(100M,1/24415), with mean 4095.84. So,
   P(any partition has X>8192) <= 24415*P(X>=8193) ~= 5.75e-686. */

#define FD_RUNTIME_MAX_EPOCH_REWARD_ACC_WRITES_PER_SLOT (8192UL)

/* FD_RUNTIME_MAX_ACC_WRITES_PER_SLOT defines a reasonable upper bound
   on the number of unique accounts that can be written to in a single
   slot.  The worst case can be defined by:
   1. Worst case number of writable accounts in a slot from worst-case
      transactions.  This bound comes from the cost tracker: 327196.
   2. During partitioned epoch rewards.  A reasonable upper bound is
      8192 accounts per stake partition since the odds of this happening
      are very very low.
   3. All of the other account updates that can happen in a slot.  In
      the standard case this would be the sysvars, the incinerator,
      and the fee collector (up to 9 accounts, including Alpenglow updates).
      - Clock
      - SlotHashes
      - RecentBlockhashes
      - SlotHistory
      - Epoch Rewards
      - Fee Collector
      - Incinerator
      - Alpenclock (Alpenglow)
      - Leader Vote Account (Alpenglow)
   4. Alpenglow rewards can touch the full VAT vote set up to 2 times.
      This happens in the case near the epoch boundary where the reward
      cert and the finalization cert are in two different epochs.
   5. An arbitrary amount of padding (4096 accounts) to account for
      the fact that there are a small number of accesses with no
      protocol bound, for example feature gate activations.
      Note that feature gate activations are limited to the pubkeys in
      Firedancer's feature map, so these are not unbounded, but there
      is not a strict protocol bound. 4096 gives us a lot of headroom. */
#define FD_RUNTIME_MAX_ACC_WRITES_PER_SLOT (FD_RUNTIME_MAX_TXN_ACC_WRITES_PER_SLOT + \
                                            FD_RUNTIME_MAX_EPOCH_REWARD_ACC_WRITES_PER_SLOT + \
                                            9UL + \
                                            (2UL * FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS) + \
                                            4096UL)

/* FD_RUNTIME_ACC_DATA_GROWTH_MAX_PER_TXN is the protocol level hardcoded
   limit on the total account data growth (sum of resize deltas) across a
   single transaction.  Defined here (alongside FD_RUNTIME_ACC_SZ_MAX) so
   low-level size bounds can reference it; fd_borrowed_account.h's
   MAX_PERMITTED_ACCOUNT_DATA_ALLOCS_PER_TXN and fd_vm_private.h's
   FD_MAX_ACCOUNT_DATA_GROWTH_PER_TRANSACTION are kept equal to this via
   static asserts in those headers. */

#define FD_RUNTIME_ACC_DATA_GROWTH_MAX_PER_TXN (2UL*FD_RUNTIME_ACC_SZ_MAX) /* 20MiB */

/* Genesis creation times for major Solana clusters */

#define FD_RUNTIME_GENESIS_CREATION_TIME_MAINNET (1584368940UL)
#define FD_RUNTIME_GENESIS_CREATION_TIME_TESTNET (1580834132UL)
#define FD_RUNTIME_GENESIS_CREATION_TIME_DEVNET  (1597081016UL)

/* FeeStructure constants. Bank is always initialized with
   `FeeStructure::default()`
   https://github.com/anza-xyz/agave/blob/v4.5.0/runtime/src/bank.rs#L2312
   https://github.com/anza-xyz/solana-sdk/blob/fee-structure%40v4.1.0/fee-structure/src/lib.rs#L122 */
#define FD_RUNTIME_FEE_STRUCTURE_LAMPORTS_PER_SIGNATURE (5000UL)

/* Various constant values used by the runtime. */

#define MICRO_LAMPORTS_PER_LAMPORT (1000000UL)

#define SECONDS_PER_YEAR ((double)(365.242199 * 24.0 * 60.0 * 60.0))

/* https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/lib.rs#L26 */
#define FD_MAX_INSTRUCTION_TRACE_LENGTH (64UL)
/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/execution_budget.rs#L8 */
#define FD_MAX_INSTRUCTION_STACK_DEPTH  (5UL)
/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/execution_budget.rs#L10 */
#define FD_MAX_INSTRUCTION_STACK_DEPTH_SIMD_0268 (9UL)


#define FD_RUNTIME_VM_TRACE_EVENT_MAX (128UL<<20)

#define FD_RUNTIME_VM_TRACE_STATIC_FOOTPRINT (FD_RUNTIME_VM_TRACE_EVENT_MAX + sizeof(fd_vm_trace_t))
#define FD_RUNTIME_VM_TRACE_STATIC_ALIGN     (8UL)

/* Maximum CPI instruction data size. 10 KiB was chosen to ensure that
   CPI instructions are not more limited than transaction instructions
   if the size of transactions is doubled in the future.
   https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/lib.rs#L18 */
#define FD_RUNTIME_CPI_MAX_INSTR_DATA_LEN (10240UL)

/* The bpf loader's serialization footprint (the size of the per-stack-
   frame input region buffer) is bounded by FD_BPF_LOADER_INPUT_REGION_
   FOOTPRINT / BPF_LOADER_SERIALIZATION_FOOTPRINT below: account
   metadata plus the instruction/program-id/pointer-array trailers. */
#define MAX_PERMITTED_DATA_INCREASE (10240UL) // 10KB
#define FD_BPF_ALIGN_OF_U128        (8UL)
#define FD_ACCOUNT_REC_ALIGN        (8UL)
/* https://github.com/anza-xyz/sbpf/blob/v0.27.0/src/ebpf.rs#L35-L36 */
#define FD_RUNTIME_EBPF_HOST_ALIGN  (16UL)

/* FD_BPF_LOADER_UNIQUE_ACCOUNT_FOOTPRINT is the serialization footprint
   of a unique account's metadata. */
#define FD_BPF_LOADER_UNIQUE_ACCOUNT_FOOTPRINT                                     \
                                              (1UL                  /* dup byte          */ + \
                                               sizeof(uchar)        /* is_signer         */ + \
                                               sizeof(uchar)        /* is_writable       */ + \
                                               sizeof(uchar)        /* executable        */ + \
                                               sizeof(uint)         /* original_data_len */ + \
                                               sizeof(fd_pubkey_t)  /* key               */ + \
                                               sizeof(fd_pubkey_t)  /* owner             */ + \
                                               sizeof(ulong)        /* lamports          */ + \
                                               sizeof(ulong)        /* data len          */ + \
                                               FD_BPF_ALIGN_OF_U128 /* alignment padding */ + \
                                               sizeof(ulong))       /* rent_epoch        */
#define FD_BPF_LOADER_DUPLICATE_ACCOUNT_FOOTPRINT (8UL) /* 1 dup byte + 7 bytes for padding */

/* FD_SYSVAR_INSTRUCTIONS_FOOTPRINT bounds the worst-case serialized
   size of the sysvar instructions account.  See
   fd_sysvar_instructions.c for the format.

   Worst case size for V0/legacy transactions.  Each bullet is bounded by
   its own maximum; those maxima compete for the same 1232-byte tx and
   can't all be reached at once, so the sum is a deliberately loose
   over-estimate:
     - 2 bytes header (num_instructions)
     - instruction offsets: 2 bytes * FD_TXN_INSTR_MAX (64) = 128 bytes
     - per-instr fixed: 2 (num_accounts) + 32 (program_id) + 2 (data_len)
       = 36 bytes * FD_TXN_INSTR_MAX (64) = 2304 bytes
     - account refs: each takes 1 byte (an index) in the tx but serializes
       to 33 bytes (1 flag + 32-byte pubkey); a 1232-byte tx holds at most
       ~1094 indices across all its instructions, so 33 * 1094 = 36102 bytes
     - instr data: bounded by the legacy MTU FD_TXN_MTU_V0 (1232 bytes)
     - 2 bytes tail (current_instr_idx)
   Total: 39770 bytes

   Worst case size for V1 transactions:
   Instruction start offsets are u16, so an accepted sysvar has every
   offset <= 65535; a larger offset overflows and is rejected (matching
   agave).  The worst case is the last instruction starting at 65535:

     - 65535 bytes (offset of the last instruction)
     - per-acct ref: 33 bytes * 255 = 8415 bytes
     - per-instr fixed: 2 (num_accounts) + 32 (program_id) + 2 (data_len)
       = 36 bytes
     - instr data: bounded by FD_TXN_MTU (4096 bytes)
     - 2 bytes tail (current_instr_idx)
   Total: 78084 bytes, rounded up to 81920. */
#define FD_SYSVAR_INSTRUCTIONS_FOOTPRINT (81920UL)

/* FD_BPF_LOADER_INPUT_REGION_FOOTPRINT bounds the bytes a single
   instruction can serialize into one input region.  An instruction
   serializes at most account_lock_limit unique accounts; the remaining
   instruction accounts are duplicates. */
#define FD_BPF_LOADER_INPUT_REGION_FOOTPRINT(account_lock_limit)                                                                                    \
                                              (FD_ULONG_ALIGN_UP( (sizeof(ulong)                      /* acct_cnt       */                          +     \
                                                                   (account_lock_limit)*FD_BPF_LOADER_UNIQUE_ACCOUNT_FOOTPRINT                      +     \
                                                                   (FD_TXN_INSTR_ACCT_MAX-(account_lock_limit))*FD_BPF_LOADER_DUPLICATE_ACCOUNT_FOOTPRINT + \
                                                                   sizeof(ulong)                      /* instr data len */                          +     \
                                                                   FD_RUNTIME_CPI_MAX_INSTR_DATA_LEN  /* instr data  */                             +     \
                                                                   sizeof(fd_pubkey_t)                /* program id     */                          +     \
                                                                   (FD_BPF_ALIGN_OF_U128-1UL) +                                                           \
                                                                   FD_TXN_INSTR_ACCT_MAX*sizeof(ulong) /* direct_account_pointers_in_program_input */),   \
                                                                   FD_RUNTIME_EBPF_HOST_ALIGN ))

#define BPF_LOADER_SERIALIZATION_FOOTPRINT (FD_BPF_LOADER_INPUT_REGION_FOOTPRINT(MAX_TX_ACCOUNT_LOCKS))

#define FD_HARD_FORKS_MAX (64UL)

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_runtime_const_h */
