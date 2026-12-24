#ifndef HEADER_fd_src_disco_pack_fd_pack_cost_h
#define HEADER_fd_src_disco_pack_fd_pack_cost_h

#include "../../ballet/fd_ballet_base.h"
#include "fd_pack.h"
#include "fd_compute_budget_program.h"
#include "../../flamenco/runtime/fd_system_ids_pp.h"
#include "../../ballet/txn/fd_txn.h"
#include "../../ballet/txn/fd_txn_v1.h"
#include "../../ballet/utf8/fd_utf8.h"

/* Transaction cost estimates sum signature, write-lock, instruction
   data, execution and loaded-account data costs.  Execution and loaded
   data costs use compute-budget limits before execution.

   The perfect hash below identifies builtins for the default compute
   budget when no explicit execution limit is provided. */

struct __attribute__((aligned(32))) fd_pack_builtin_prog_cost {
  uchar program_id[32];
  ulong cost_per_instr;
};
typedef struct fd_pack_builtin_prog_cost fd_pack_builtin_prog_cost_t;

#define MAP_PERFECT_NAME      fd_pack_builtin
#define MAP_PERFECT_LG_TBL_SZ 4
#define MAP_PERFECT_T         fd_pack_builtin_prog_cost_t
#define MAP_PERFECT_HASH_C    478U
#define MAP_PERFECT_KEY       program_id
#define MAP_PERFECT_KEY_T     fd_acct_addr_t const *
#define MAP_PERFECT_ZERO_KEY  (0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0)
#define MAP_PERFECT_COMPLEX_KEY 1
#define MAP_PERFECT_KEYS_EQUAL(k1,k2) (!memcmp( (k1), (k2), 32UL ))

#define PERFECT_HASH( u ) (((478U*(u))>>28)&0xFU)

#define MAP_PERFECT_HASH_PP( a00,a01,a02,a03,a04,a05,a06,a07,a08,a09,a10,a11,a12,a13,a14,a15, \
                             a16,a17,a18,a19,a20,a21,a22,a23,a24,a25,a26,a27,a28,a29,a30,a31) \
                                          PERFECT_HASH( (a08 | (a09<<8) | (a10<<16) | (a11<<24)) )
#define MAP_PERFECT_HASH_R( ptr ) PERFECT_HASH( fd_uint_load_4( (uchar const *)ptr->b + 8UL ) )


/* The cost model estimates 200,000 CUs for builtin programs that were migrated to BPF */
#define MAP_PERFECT_0  ( SYS_PROG_ID             ), .cost_per_instr= FD_COMPUTE_BUDGET_MAX_BUILTIN_CU_LIMIT
#define MAP_PERFECT_1  ( COMPUTE_BUDGET_PROG_ID  ), .cost_per_instr= FD_COMPUTE_BUDGET_MAX_BUILTIN_CU_LIMIT
#define MAP_PERFECT_2  ( BPF_UPGRADEABLE_PROG_ID ), .cost_per_instr= FD_COMPUTE_BUDGET_MAX_BUILTIN_CU_LIMIT
#define MAP_PERFECT_3  ( BPF_LOADER_1_PROG_ID    ), .cost_per_instr= FD_COMPUTE_BUDGET_MAX_BUILTIN_CU_LIMIT
#define MAP_PERFECT_4  ( BPF_LOADER_2_PROG_ID    ), .cost_per_instr= FD_COMPUTE_BUDGET_MAX_BUILTIN_CU_LIMIT
#define MAP_PERFECT_5  ( LOADER_V4_PROG_ID       ), .cost_per_instr= FD_COMPUTE_BUDGET_MAX_BUILTIN_CU_LIMIT
#define MAP_PERFECT_6  ( KECCAK_SECP_PROG_ID     ), .cost_per_instr= FD_COMPUTE_BUDGET_MAX_BUILTIN_CU_LIMIT
#define MAP_PERFECT_7  ( ED25519_SV_PROG_ID      ), .cost_per_instr= FD_COMPUTE_BUDGET_MAX_BUILTIN_CU_LIMIT
#define MAP_PERFECT_8  ( SECP256R1_PROG_ID       ), .cost_per_instr= 0UL /* Not officially a builtin */

#include "../../util/tmpl/fd_map_perfect.c"

/* Redefine it so we can use it below */
#define MAP_PERFECT_HASH_PP( a00,a01,a02,a03,a04,a05,a06,a07,a08,a09,a10,a11,a12,a13,a14,a15, \
                             a16,a17,a18,a19,a20,a21,a22,a23,a24,a25,a26,a27,a28,a29,a30,a31) \
                                          PERFECT_HASH( ((uint)a08 | ((uint)a09<<8) | ((uint)a10<<16) | ((uint)a11<<24)) )

#define FD_PACK_COST_PER_SIGNATURE                    (  720U)
#define FD_PACK_COST_PER_ED25519_SIGNATURE            ( 2400U)
#define FD_PACK_COST_PER_SECP256K1_SIGNATURE          ( 6690U)
#define FD_PACK_COST_PER_SECP256R1_SIGNATURE          ( 4800U)
#define FD_PACK_COST_PER_WRITABLE_ACCT                (  300U)
#define FD_PACK_INV_COST_PER_INSTR_DATA_BYTE          (    4U)

/* The computation here is similar to the computation for the max
   fd_txn_t size.  There are various things a transaction can include
   that consume CUs, and they also consume some bytes of payload.  It
   then becomes an integer linear programming problem.  First, the best
   use of bytes is to request 1.4M CUs, which for a V1 transaction is
   done using the config value, consuming 4 bytes of payload.  This is
   350,000 CUs per byte, which is obviously the best move.

   Precompile signatures are not counted against CU limit, so the best
   use of bytes is precompiles, which consume <609 CUs per byte in the
   worst case: each secp256k1 signature consumes 6690 CUs and 11 bytes.
   Firedancer limits the number of precompile signatures to 16.

   With the 16 precompile signatures used, we can only continue to
   increase the cost by adding writable accounts or writable signer
   accounts.  Writable signers consume 96 bytes use 1020 CUs.  Writable
   non-signers consume 32 bytes and use 300 CUs.  That's 10.6 CUs/byte
   and 9.4 CUs/byte, respectively, so in general, writable signers are
   more efficient and we want to add as many as we can, up to the
   limits of 12 signatures and 96 accounts.

   Finally, with any bytes that remain, we can add them to one of the
   instruction datas for 0.25 CUs/byte.

   Note that by default, 64MiB of data are assumed for the loaded
   accounts data size cost. This corresponds (currently) to 16384 CUs.

   This gives a transaction that looks like
     Field                       bytes consumed          CUs used
     version byte                     1                        0
     sig cnt                          1                        0
     ro signed + ro unsigned          2                        0
     config mask                      4                        0
     Recent blockhash                32                        0
     instr cnt + acct addr cnt        2                        0
     12 signatures                  768                    8,640
     96 writable pubkeys          3,072                   28,800
     cu limit config value            4                1,400,000
     loaded data config value         4                   16,384
     secp256k1 precompile header      4                        0
     16 secp256k1 sigs              177                  107,040
     remaining bytes                 25                        0
     instr data cost                  0                       50
   + ---------------------------------------------------------------
                                  4,096                1,560,914

   One of the main take-aways from this is that the cost of a
   transaction easily fits in a uint. */
#define FD_PACK_MAX_TXN_COST (1560914UL)
FD_STATIC_ASSERT( FD_PACK_MAX_TXN_COST < (ulong)UINT_MAX, fd_pack_max_cost );

/* Every transaction has at least a fee payer, a writable signer. */
#define FD_PACK_MIN_TXN_COST (FD_PACK_COST_PER_SIGNATURE+FD_PACK_COST_PER_WRITABLE_ACCT)

/* The Solana protocol tries to impose a limit on the total amount of
   account data that can be allocated in a block (via the creation of
   new accounts and the growth of existing accounts).  Unfortunately,
   the way this limit is specified by the protocol is buggy and means
   that it is neither an upper bound nor a lower bound for what it is
   supposed to measure.  If USE_TRUE_ALLOC_BOUND is set to 1, this code
   will compute a true upper bound for the amount the transaction can
   allocate.  If it is set to 0, it will compute the value in an
   Agave-compatible way, that is, a value that is normally identical to
   what Agave produces, but slightly higher in certain cases. */
#define FD_PACK_COST_USE_TRUE_ALLOC_BOUND 0

/* NOTE: THE FOLLOWING CONSTANTS ARE CONSENSUS CRITICAL AND CANNOT BE
   CHANGED WITHOUT COORDINATING WITH ANZA. */

/* These are bounds on known limits. Upper bound values are used to
   calculate memory footprints while lower bounds are used for
   initializing consensus-dependent logic and invariant checking.  As a
   leader, it is OK to produce blocks using limits smaller than the
   active on-chain limits. Replay should always use the correct
   chain-derived limits.

   The actual limits used by pack may be updated dynamically to some
   in-bounds value. If there is an anticipated feature activation that
   changes these limits, the upper bound should be the largest
   anticipated value while the lower bound should be the current active
   limit. */
#define FD_PACK_MAX_COST_PER_BLOCK_LOWER_BOUND      (50000000UL)
#define FD_PACK_MAX_WRITE_COST_PER_ACCT_LOWER_BOUND (20000000UL)

/* The largest block cost limit of any slot params regime, including
   all raise_block_limit_200ms feature gates.  Clusters with a larger
   block cost limit are not supported. */
#define FD_PACK_MAX_COST_PER_BLOCK_UPPER_BOUND      (100000000UL)
#define FD_PACK_MAX_WRITE_COST_PER_ACCT_UPPER_BOUND ( FD_PACK_MAX_COST_PER_BLOCK_UPPER_BOUND * 4UL / 10UL ) /* simd 0306 */

/* https://github.com/anza-xyz/agave/blob/v4.5.0/cost-model/src/block_cost_limits.rs#L35-L37 */
#define FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK        ( 100UL*1000UL*1000UL )

FD_STATIC_ASSERT( FD_MAX_TXN_PER_SLOT_CU==(FD_PACK_MAX_COST_PER_BLOCK_UPPER_BOUND/FD_PACK_MIN_TXN_COST), max_txn_per_slot_cu );

/* The txncache should at most store one entry for each transaction, so
   you would expect this value to be just FD_MAX_TXN_PER_SLOT.  But
   there's a minor complication ... Agave inserts each transaction into
   the status cache twice, once with the signature as the key, and
   once with the message hash as the key.  This is to support querying
   transactions by either signature or message hash.  We load snapshots
   from Agave nodes which serve both entries, and there is no way to
   filter out the by signature entries which are useless to us, so
   initially the status cache needs twice as much space. */
#define FD_PACK_MAX_TXNCACHE_TXN_PER_SLOT (2UL*FD_MAX_TXN_PER_SLOT)

/* Matches fd_system_program_instruction_decode() (limited to FD_TXN_MTU_V0)
   so pack ignores allocations from undecodable System instructions or
   instructions following one.  Returns 0 on valid decode, -1 on error. */
static inline int
fd_pack_system_instr_alloc( uchar const * base,
                            ulong         data_sz,
                            ulong *       out_space ) {
  ulong rem = fd_ulong_min( data_sz, FD_TXN_MTU_V0 );
  if( FD_UNLIKELY( rem<4UL ) ) return -1;
  uint discriminant = FD_LOAD( uint, base );
  base += 4UL; rem -= 4UL;
  ulong seed_len;
  ulong space = 0UL;
  switch( discriminant ) {
    case 0U: /* FD_SYSTEM_PROGRAM_INSTR_CREATE_ACCOUNT */
    case 13U: /* FD_SYSTEM_PROGRAM_INSTR_CREATE_ACCOUNT_ALLOW_PREFUND */
      /* Agave returns 0 for disc 13 until the feature gate activates.
         Act conservatively on valid decode rather than feature-gating. */
      if( FD_UNLIKELY( rem<48UL ) ) return -1;
      space = FD_LOAD( ulong, base+8UL );
      break;
    case 1U: /* FD_SYSTEM_PROGRAM_INSTR_ASSIGN */
    case 6U: /* FD_SYSTEM_PROGRAM_INSTR_INITIALIZE_NONCE_ACCOUNT */
    case 7U: /* FD_SYSTEM_PROGRAM_INSTR_AUTHORIZE_NONCE_ACCOUNT */
      if( FD_UNLIKELY( rem<32UL ) ) return -1;
      break;
    case 2U: /* FD_SYSTEM_PROGRAM_INSTR_TRANSFER */
    case 5U: /* FD_SYSTEM_PROGRAM_INSTR_WITHDRAW_NONCE_ACCOUNT */
      if( FD_UNLIKELY( rem<8UL ) ) return -1;
      break;
    case 3U: /* FD_SYSTEM_PROGRAM_INSTR_CREATE_ACCOUNT_WITH_SEED */
      if( FD_UNLIKELY( rem<40UL ) ) return -1;
      seed_len = FD_LOAD( ulong, base+32UL );
      base += 40UL; rem -= 40UL;
      if( FD_UNLIKELY( rem<seed_len ) ) return -1;
      if( seed_len && FD_UNLIKELY( !fd_utf8_verify( (char const *)base, seed_len ) ) ) return -1;
      base += seed_len; rem -= seed_len;
      if( FD_UNLIKELY( rem<48UL ) ) return -1;
      space = FD_LOAD( ulong, base+8UL );
      break;
    case 4U: /* FD_SYSTEM_PROGRAM_INSTR_ADVANCE_NONCE_ACCOUNT */
    case 12U: /* FD_SYSTEM_PROGRAM_INSTR_UPGRADE_NONCE_ACCOUNT */
      break;
    case 8U: /* FD_SYSTEM_PROGRAM_INSTR_ALLOCATE */
      if( FD_UNLIKELY( rem<8UL ) ) return -1;
      space = FD_LOAD( ulong, base );
      break;
    case 9U: /* FD_SYSTEM_PROGRAM_INSTR_ALLOCATE_WITH_SEED */
      if( FD_UNLIKELY( rem<40UL ) ) return -1;
      seed_len = FD_LOAD( ulong, base+32UL );
      base += 40UL; rem -= 40UL;
      if( FD_UNLIKELY( rem<seed_len ) ) return -1;
      if( seed_len && FD_UNLIKELY( !fd_utf8_verify( (char const *)base, seed_len ) ) ) return -1;
      base += seed_len; rem -= seed_len;
      if( FD_UNLIKELY( rem<40UL ) ) return -1;
      space = FD_LOAD( ulong, base );
      break;
    case 10U: /* FD_SYSTEM_PROGRAM_INSTR_ASSIGN_WITH_SEED */
      if( FD_UNLIKELY( rem<40UL ) ) return -1;
      seed_len = FD_LOAD( ulong, base+32UL );
      base += 40UL; rem -= 40UL;
      if( FD_UNLIKELY( rem<seed_len ) ) return -1;
      if( seed_len && FD_UNLIKELY( !fd_utf8_verify( (char const *)base, seed_len ) ) ) return -1;
      base += seed_len; rem -= seed_len;
      if( FD_UNLIKELY( rem<32UL ) ) return -1;
      break;
    case 11U: /* FD_SYSTEM_PROGRAM_INSTR_TRANSFER_WITH_SEED */
      if( FD_UNLIKELY( rem<16UL ) ) return -1;
      seed_len = FD_LOAD( ulong, base+8UL );
      base += 16UL; rem -= 16UL;
      if( FD_UNLIKELY( rem<seed_len ) ) return -1;
      if( seed_len && FD_UNLIKELY( !fd_utf8_verify( (char const *)base, seed_len ) ) ) return -1;
      base += seed_len; rem -= seed_len;
      if( FD_UNLIKELY( rem<32UL ) ) return -1;
      break;
    default:
      return -1;
  }
  *out_space = space;
  return 0;
}

/* Computes the total cost and a few related properties for the
   specified transaction.  On success, returns the cost, which is in
   [1020, FD_PACK_MAX_TXN_COST].

   Additionally:
   If opt_execution_cost is non-null, on success it will contain the
   execution cost (BPF execution cost + built-in execution cost).  This
   value is in [0, the returned value).
   If opt_fee is non-null, on success it will contain the priority fee,
   measured in lamports (i.e. the part of the fee that excludes the
   per-signature fee). This value is in [0, ULONG_MAX].
   If opt_precompile_sig_cnt is non-null, on success it will contain the
   total number of signatures in secp256k1, Ed25519, and secp256r1
   precompile instructions.  This value is in [0, 16].  Note that this
   does not do full parsing of the precompile instruction, and it may
   be malformed.
   If opt_loaded_accounts_data_cost is non-null, on success it will
   contain the total requested cost due to loaded accounts data.  This
   value is in [0, the returned value).
   If opt_allocated_data is non-null, on success it will contain a value
   that depends on FD_PACK_COST_USE_TRUE_ALLOC_BOUND (see above),
   relating to the amount of data (in bytes) this transaction can
   allocate.  This value is in [0, 20 MiB].

   On failure, returns 0 and leaves all optional outputs untouched. */
static inline ulong
fd_pack_compute_cost( fd_txn_t const * txn,
                      uchar    const * payload,
                      ulong          * opt_execution_cost,
                      ulong          * opt_fee,
                      ulong          * opt_precompile_sig_cnt,
                      ulong          * opt_loaded_accounts_data_cost,
                      ulong          * opt_allocated_data ) {

#define ROW(x) fd_pack_builtin_tbl + MAP_PERFECT_HASH_PP( x )
  fd_pack_builtin_prog_cost_t const * compute_budget_row     = ROW( COMPUTE_BUDGET_PROG_ID );
  fd_pack_builtin_prog_cost_t const * ed25519_precompile_row = ROW( ED25519_SV_PROG_ID     );
  fd_pack_builtin_prog_cost_t const * secp256k1_precomp_row  = ROW( KECCAK_SECP_PROG_ID    );
  fd_pack_builtin_prog_cost_t const * secp256r1_precomp_row  = ROW( SECP256R1_PROG_ID      );
  /* The three programs that are able to allocate more than 10 kB per
     account */
  fd_pack_builtin_prog_cost_t const * system_program_row     = ROW( SYS_PROG_ID             );
#if FD_PACK_COST_USE_TRUE_ALLOC_BOUND
  fd_pack_builtin_prog_cost_t const * upgradeable_loader_row = ROW( BPF_UPGRADEABLE_PROG_ID );
  fd_pack_builtin_prog_cost_t const * loader_v4_row          = ROW( LOADER_V4_PROG_ID       );
#endif /* FD_PACK_COST_USE_TRUE_ALLOC_BOUND */
#undef ROW

  /* We need to be mindful of overflow here, but it's not terrible.
     signature_cost < FD_TXN_ACCT_ADDR_MAX*720 + FD_TXN_INSTR_MAX * UCHAR_MAX * 6690,
     writable_cost  <= FD_TXN_ACCT_ADDR_MAX*300 */
  ulong signature_cnt = fd_txn_account_cnt( txn, FD_TXN_ACCT_CAT_SIGNER );
  ulong signature_cost = FD_PACK_COST_PER_SIGNATURE      * signature_cnt;
  ulong writable_cost  = FD_PACK_COST_PER_WRITABLE_ACCT  * fd_txn_account_cnt( txn, FD_TXN_ACCT_CAT_WRITABLE );

  ulong instr_data_sz      = 0UL; /* < FD_TPU_MTU */
  ulong non_builtin_cnt    = 0UL; /* <= FD_TXN_INSTR_MAX */
  ulong precompile_sig_cnt = 0UL; /* <= FD_TXN_INSTR_MAX * UCHAR_MAX */
  ulong allocated_data     = 0UL; /* in bytes */
  int   alloc_invalid      = 0;
  fd_acct_addr_t const * addr_base = fd_txn_get_acct_addrs( txn, payload );

  fd_compute_budget_program_state_t cbp[1];
  fd_compute_budget_program_init( cbp );

  for( ulong i=0UL; i<txn->instr_cnt; i++ ) {
    ulong data_sz = txn->instr[i].data_sz;
    instr_data_sz += data_sz;

    ulong prog_id_idx = (ulong)txn->instr[i].program_id;
    fd_acct_addr_t const * prog_id = addr_base + prog_id_idx;

    /* Lookup prog_id in hash table */

    fd_pack_builtin_prog_cost_t null_row[1] = {{{ 0 }, 0UL }};
    fd_pack_builtin_prog_cost_t const * in_tbl = fd_pack_builtin_query( prog_id, null_row );
    non_builtin_cnt += !in_tbl->cost_per_instr; /* null row has 0 cost */

    /* If the transaction is not a V1 transaction, parse the compute budget instruction.
       Compute budget instructions are silently ignored for V1 transactions. */
    if( FD_UNLIKELY( txn->transaction_version!=FD_TXN_V1 && in_tbl==compute_budget_row ) ) {
      if( FD_UNLIKELY( 0==fd_compute_budget_program_parse( payload+txn->instr[i].data_off, data_sz, cbp ) ) )
        return 0UL;
    } else if( FD_UNLIKELY( (in_tbl==ed25519_precompile_row) ) ) {
      /* First byte is # of signatures.  Branchless tail reading here is
         probably okay, but this seems safer. */
      ulong ed25519_signature_cnt = (data_sz>0) ? (ulong)payload[ txn->instr[i].data_off ] : 0UL;
      if( FD_UNLIKELY( data_sz<2UL+14UL*ed25519_signature_cnt ) ) return 0UL;
      precompile_sig_cnt += ed25519_signature_cnt;
      signature_cost += ed25519_signature_cnt * FD_PACK_COST_PER_ED25519_SIGNATURE;
    } else if( FD_UNLIKELY( (in_tbl==secp256k1_precomp_row) ) ) {
      ulong secp256k1_signature_cnt = (data_sz>0) ? (ulong)payload[ txn->instr[i].data_off ] : 0UL;
      if( FD_UNLIKELY( data_sz<1UL+11UL*secp256k1_signature_cnt ) ) return 0UL;
      precompile_sig_cnt += secp256k1_signature_cnt;
      signature_cost += secp256k1_signature_cnt * FD_PACK_COST_PER_SECP256K1_SIGNATURE;
    } else if( FD_UNLIKELY( (in_tbl==secp256r1_precomp_row) ) ) {
      ulong secp256r1_signature_cnt = (data_sz>0) ? (ulong)payload[ txn->instr[i].data_off ] : 0UL;
      if( FD_UNLIKELY( data_sz<2UL+14UL*secp256r1_signature_cnt ) ) return 0UL;
      precompile_sig_cnt += secp256r1_signature_cnt;
      signature_cost += secp256r1_signature_cnt * FD_PACK_COST_PER_SECP256R1_SIGNATURE;
    }
    /* BPF programs can allocate 10kB per account per instruction.
       The vote program (see below) and the address lookup table program
       (up to 56+32*256 bytes) do allocate, and several native programs
       can reduce the size of an account, but the only ones that can
       possibly allocate more than 10kB per account are below.
       Additionally, none of the above programs allocate at all.

       The vote program may allocate FD_VOTE_STATE_V3_SZ or V4, which
       are both 3762 bytes.  It is caught by the general case and
       overestimated at 10kB per account, which is fine.

       Note: This complexity here is pretty gross, but we need a better
       bound for allocated_data than 20 MiB, and this seems to be the best
       way. */
#define MAX_ALLOC_PER_ACCT (10UL*1024UL*1024UL) /* MAX_PERMITTED_DATA_LENGTH */
#define MAX_ALLOC          (20UL*1024UL*1024UL) /* MAX_PERMITTED_ACCOUNTS_DATA_ALLOCATIONS_PER_TRANSACTION */
#define DEFAULT_ALLOC      (10UL*1024UL)        /* == MAX_PERMITTED_DATA_INCREASE */
    else if( FD_UNLIKELY( in_tbl==system_program_row ) ) {
      /* Stop accumulating on the first undecodable or >10 MiB System
         instruction so earlier zero-fills stay charged while the
         failing instruction and unreachable suffix charge 0. */
      if( FD_LIKELY( !alloc_invalid ) ) {
        ulong space = 0UL;
        if( FD_UNLIKELY( fd_pack_system_instr_alloc( payload + txn->instr[i].data_off, data_sz, &space ) ||
                         space>MAX_ALLOC_PER_ACCT ) ) {
          alloc_invalid = 1;
        } else {
          allocated_data += space;
        }
      }
#if FD_PACK_COST_USE_TRUE_ALLOC_BOUND
    } else if( FD_UNLIKELY( in_tbl==upgradeable_loader_row ) ) {
      if( FD_LIKELY( !alloc_invalid ) ) {
        ulong discriminant = ULONG_MAX;
        uchar const * base = payload + txn->instr[i].data_off;
        if( FD_UNLIKELY( data_sz<8UL ) ) continue;
        discriminant = FD_LOAD( uint, base );
        base += sizeof(uint);     data_sz -= sizeof(uint);
        switch( discriminant ) {
          case 6UL: /* fd_bpf_upgradeable_loader_program_instruction_enum_extend_program */
          case 9UL: /* fd_bpf_upgradeable_loader_program_instruction_enum_extend_program_checked */
            allocated_data += fd_ulong_min( MAX_ALLOC, FD_LOAD( uint, base ) );
            break;
          default:
            allocated_data += DEFAULT_ALLOC; /* Some other instructions may alloc a tiny bit */
            break;
        }
      }
    } else if( FD_UNLIKELY( in_tbl==loader_v4_row ) ) {
      if( FD_LIKELY( !alloc_invalid ) ) {
        ulong discriminant = ULONG_MAX;
        uchar const * base = payload + txn->instr[i].data_off;
        if( FD_UNLIKELY( data_sz<8UL ) ) continue;
        discriminant = FD_LOAD( uint, base );
        base += sizeof(uint);     data_sz -= sizeof(uint);
        switch( discriminant ) {
          case 2UL: /* fd_loader_v4_program_instruction_enum_set_program_length */
            allocated_data += fd_ulong_min( MAX_ALLOC, FD_LOAD( uint, base ) );
            break;
          default:
            break;
        }
      }
    } else {
      /* This could be the writable accounts only, but this bound is
         much cheaper, and good enough. */
      if( FD_LIKELY( !alloc_invalid ) ) allocated_data += DEFAULT_ALLOC * txn->instr[i].acct_cnt;
#endif /* FD_PACK_COST_USE_TRUE_ALLOC_BOUND */
    }
  }

  /* Firedancer's block packer limits the total amount of precompile
     signatures in a transaction to 16. Anything beyond this is likely
     spam. */
  if( FD_UNLIKELY( precompile_sig_cnt>16UL ) ) return 0UL;

  /* E.g. a transaction can alloc a 10MB account, close it, and repeat
     many times.  According to the spec, this would count as a 20 MiB
     allocation. See
     https://github.com/anza-xyz/agave/blob/v4.5.0/cost-model/src/cost_model.rs#L298-L299
   */
  allocated_data = fd_ulong_min( allocated_data, MAX_ALLOC );
#undef MAX_ALLOC_PER_ACCT
#undef MAX_ALLOC
#undef DEFAULT_ALLOC

  ulong instr_data_cost = instr_data_sz / FD_PACK_INV_COST_PER_INSTR_DATA_BYTE; /* < FD_TPU_MTU/FD_PACK_INV_COST_PER_INSTR_DATA_BYTE == 1024 */

  ulong fee[1];
  uint execution_cost[1];
  ulong loaded_account_data_cost[1];

  /* V1 transactions use the config mask, and silently ignore compute
     budget program instructions. */
  if( txn->transaction_version==FD_TXN_V1 ) {
    ulong v1_priority_fee, v1_cu_limit, v1_loaded, v1_heap;
    uint v1_config_mask = fd_uint_load_4( payload+4 );
    fd_txn_parse_v1_config( v1_config_mask, payload+txn->v1_txn_config_values_off,
                            &v1_priority_fee, &v1_cu_limit, &v1_loaded, &v1_heap );
    *fee            = v1_priority_fee;
    *execution_cost = (uint)fd_ulong_min( v1_cu_limit, FD_COMPUTE_BUDGET_MAX_CU_LIMIT );
    v1_loaded       = fd_ulong_min( v1_loaded, FD_COMPUTE_BUDGET_MAX_LOADED_DATA_SZ );

    /* V1 transactions which request a loaded accounts data size limit
       of 0, or do not explicitly set this limit, are not thrown out.

       As of define_ltds_fee_only_semantics, which is activated on
       all networks, the loaded accounts data size for fee-only
       transactions that fail due to exceeding the requested loaded
       accounts data size limit is the requested loaded accounts data
       size limit.
       This means that advance nonce transactions that request a loaded
       accounts data size limit of 0 are still packed and the nonce
       still advances.
       https://github.com/anza-xyz/agave/blob/v4.5.0/core/src/banking_stage/qos_service.rs#L69-L73

       V1 transactions which request a loaded account data
       size limit which is not a multiple of 32 KiB have the loaded
       account data cost rounded up to the nearest 32 KiB. This matches
       Agave's cost tracker behaviour.
       https://github.com/anza-xyz/agave/blob/v4.5.0/cost-model/src/cost_model.rs#L185-L200 */
    *loaded_account_data_cost = FD_COMPUTE_BUDGET_HEAP_COST *
        ( ( v1_loaded + FD_COMPUTE_BUDGET_ACCOUNT_DATA_COST_PAGE_SIZE - 1UL )
          / FD_COMPUTE_BUDGET_ACCOUNT_DATA_COST_PAGE_SIZE );
  } else {
    fd_compute_budget_program_finalize( cbp, txn->instr_cnt, txn->instr_cnt-non_builtin_cnt, fee, execution_cost, loaded_account_data_cost );
  }

  fd_ulong_store_if( !!opt_execution_cost,            opt_execution_cost,            (ulong)(*execution_cost)      );
  fd_ulong_store_if( !!opt_fee,                       opt_fee,                       *fee                          );
  fd_ulong_store_if( !!opt_precompile_sig_cnt,        opt_precompile_sig_cnt,        precompile_sig_cnt            );
  fd_ulong_store_if( !!opt_loaded_accounts_data_cost, opt_loaded_accounts_data_cost, *loaded_account_data_cost     );
  fd_ulong_store_if( !!opt_allocated_data,            opt_allocated_data,            allocated_data                );

#if DETAILED_LOGGING
  FD_BASE58_ENCODE_64_BYTES( (const uchar *)fd_txn_get_signatures(txn, payload), signature_cstr );
  FD_LOG_NOTICE(( "TXN signature[%s] signature_cost[%lu]  writable_cost[%lu]  instr_data_cost[%lu]  non_builtin_cnt[%lu]  loaded_account_data_cost[%lu]  precompile_sig_cnt[%lu]  fee[%lu]",
  signature_cstr, signature_cost, writable_cost, instr_data_cost, non_builtin_cnt, *loaded_account_data_cost, precompile_sig_cnt, *fee));
#endif

  /* <= FD_PACK_MAX_COST, so no overflow concerns */
  ulong total_cost = signature_cost + writable_cost + (ulong)(*execution_cost) + instr_data_cost + *loaded_account_data_cost;

  return total_cost;
}
#undef MAP_PERFECT_HASH_PP
#undef PERFECT_HASH

#endif /* HEADER_fd_src_disco_pack_fd_pack_cost_h */
