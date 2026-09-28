#include "../../ballet/fd_ballet.h"
#include "fd_pack.h"
#include "fd_pack_cost.h"
#include "fd_pack_est.h"
#include "fd_compute_budget_program.h"
#include "../../ballet/txn/fd_txn.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/base64/fd_base64.h"
#include "../../disco/metrics/fd_metrics.h"
#include <math.h>

#if FD_USING_GCC && __GNUC__ >= 15
#pragma GCC diagnostic ignored "-Wunterminated-string-initialization"
#endif

FD_IMPORT_BINARY( sample_vote, "src/disco/pack/sample_vote.bin" );

#define FD_PACK_TEST_MAX_COST_PER_BLOCK 48000000
#define FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT 12000000

#define MAX_TEST_TXNS (1024UL)
#define MAX_DATA_PER_BLOCK (5UL*1024UL*1024UL)
fd_txn_p_t txnp_scratch[ MAX_TEST_TXNS ];

/* Dense packing of txnp_scratch for performance */
#define DUMMY_PAYLOAD_MAX_SZ (FD_TXN_ACCT_ADDR_SZ * 256UL + 64UL)
uchar txn_scratch[ MAX_TEST_TXNS ][ FD_TXN_MAX_SZ ];
uchar payload_scratch[ MAX_TEST_TXNS ][ DUMMY_PAYLOAD_MAX_SZ ];
ulong payload_sz[ MAX_TEST_TXNS ];

#define PACK_SCRATCH_SZ (400UL*1024UL*1024UL)
uchar pack_scratch[ PACK_SCRATCH_SZ ] __attribute__((aligned(128)));
uchar pack_verify_scratch[ PACK_SCRATCH_SZ ] __attribute__((aligned(128)));

uchar metrics_scratch[ FD_METRICS_FOOTPRINT( 0 ) ] __attribute__((aligned(FD_METRICS_ALIGN)));

const char SIGNATURE_SUFFIX[ FD_TXN_SIGNATURE_SZ - sizeof(ulong) - sizeof(uint) ] = ": this is the fake signature of transaction number ";
const char WORK_PROGRAM_ID[ FD_TXN_ACCT_ADDR_SZ ] = "Work Program Id Consumes 1<<j CU";

fd_rng_t _rng[1];
fd_rng_t * rng;
int extra_verify;

/* Stands in for the resolv tile: what pack's insert expects precomputed */
fd_pack_est_ctx_t est_ctx[1];
static inline void est( fd_txn_e_t * e ) { fd_pack_est_txn( est_ctx, TXN(e->txnp), e->txnp->payload, fd_txn_e_alt( e ), &e->txnp->pack_est ); }
static inline void est_bundle( fd_txn_e_t * const * b, ulong cnt ) { for( ulong i=0UL; i<cnt; i++ ) est( b[ i ] ); }

#define SET_NAME aset
#include "../../util/tmpl/fd_smallset.c"

#define ALL (FD_PACK_SCHEDULE_BUNDLE | FD_PACK_SCHEDULE_TXN)

struct pack_outcome {
  ulong microblock_cnt;
  aset_t  r_accts_in_use[ FD_PACK_MAX_EXECLE_TILES ];
  aset_t  w_accts_in_use[ FD_PACK_MAX_EXECLE_TILES ];
  fd_txn_e_t results[1024];
};
typedef struct pack_outcome pack_outcome_t;

pack_outcome_t outcome;


static fd_pack_t *
init_all( ulong pack_depth,
          ulong bank_tile_cnt,
          ulong max_txn_per_microblock,
          pack_outcome_t * outcome     ) {
  fd_pack_limits_t limits[1] = { {
    .max_cost_per_block           = FD_PACK_TEST_MAX_COST_PER_BLOCK,
    .max_write_cost_per_acct      = FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT,
    .max_data_bytes_per_block     = MAX_DATA_PER_BLOCK,
    .max_txn_per_microblock       = max_txn_per_microblock,
    .max_microblocks_per_block    = MAX_TEST_TXNS,
    .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
    .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS_V0,
  } };
  ulong footprint = fd_pack_footprint( pack_depth, 1UL, bank_tile_cnt, limits );

  if( footprint>PACK_SCRATCH_SZ ) FD_LOG_ERR(( "Test required %lu bytes, but scratch was only %lu", footprint, PACK_SCRATCH_SZ ));
#if DETAILED_STATUS_MESSAGES
  else                         FD_LOG_NOTICE(( "Test required %lu bytes of %lu available bytes",    footprint, PACK_SCRATCH_SZ ));
#endif

  fd_pack_t * pack = fd_pack_join( fd_pack_new( pack_scratch, pack_depth, 1UL, bank_tile_cnt, limits, rng ) );
  fd_pack_set_rotation_end_ns( pack, LONG_MAX );

  outcome->microblock_cnt = 0UL;
  for( ulong i=0UL; i<FD_PACK_MAX_EXECLE_TILES; i++ ) {
    outcome->r_accts_in_use[ i ] = aset_null( );
    outcome->w_accts_in_use[ i ] = aset_null( );
  }

  return pack;
}


/* Makes enough of a transaction to schedule that reads one account for
   each character in reads and writes one account for each character in
   writes.  The characters before the nul-terminator in reads and writes
   should be in [0x30, 0x70), basically numbers and uppercase letters.
   Adds a unique signer.  A computeBudgetInstruction will be included
   with compute requested cus and another instruction will be added
   requesting loaded_data_sz bytes of accounts data.  Fee will be set to
   5^priority, so that even with a large stall, it should still schedule
   in decreasing priority order.  priority should be in (0, 13.5].
   Stores the created transaction in txn_scratch[ i ] and
   payload_scratch[ i ].  If priority_fees is non-null, it will contain
   the priority fee in lamports. If pack_cost_estimate is non-null, it
   will contain the cost estimate used by pack when packing blocks. */
static void
make_transaction1( fd_txn_p_t * txnp,
                   ulong        i,
                   uint         compute,
                   uint         loaded_data_sz,
                   double       priority,
                   char const * writes,
                   char const * reads,
                   ulong *      priority_fees,
                   ulong *      pack_cost_estimate ) {
  uchar * p = txnp->payload;
  uchar * p_base = p;
  fd_txn_t * t = TXN( txnp );

  *(p++) = (uchar)1;
  fd_memcpy( p,                                   &i,               sizeof(ulong)                                    );
  fd_memcpy( p+sizeof(ulong),                     SIGNATURE_SUFFIX, FD_TXN_SIGNATURE_SZ - sizeof(ulong)-sizeof(uint) );
  fd_memcpy( p+FD_TXN_SIGNATURE_SZ-sizeof(ulong), &compute,         sizeof(uint)                                     );
  p += FD_TXN_SIGNATURE_SZ;
  t->transaction_version = FD_TXN_VLEGACY;
  t->signature_cnt = 1;
  t->signature_off = 1;
  t->message_off = FD_TXN_SIGNATURE_SZ+1UL;
  t->readonly_signed_cnt = 0;
  ulong programs_to_include = 2UL; /* 1 for compute budget, 1 for "work" program */
  t->readonly_unsigned_cnt = (uchar)(strlen( reads ) + programs_to_include);
  t->acct_addr_cnt = (ushort)(1UL + strlen( reads ) + programs_to_include + strlen( writes ));

  t->acct_addr_off = FD_TXN_SIGNATURE_SZ+1UL;

  /* Add the signer */
  *p = 's' + 0x80; fd_memcpy( p+1, &i, sizeof(ulong) ); memset( p+9, 'S', FD_TXN_ACCT_ADDR_SZ-9 ); p += FD_TXN_ACCT_ADDR_SZ;
  /* Add the writable accounts */
  for( ulong i = 0UL; writes[i] != '\0'; i++ ) {
    memset( p, writes[i], FD_TXN_ACCT_ADDR_SZ );
    p += FD_TXN_ACCT_ADDR_SZ;
  }
  /* Add the compute budget */
  fd_memcpy( p, FD_COMPUTE_BUDGET_PROGRAM_ID, FD_TXN_ACCT_ADDR_SZ ); p += FD_TXN_ACCT_ADDR_SZ;
  /* Add the work program */
  fd_memcpy( p, WORK_PROGRAM_ID, FD_TXN_ACCT_ADDR_SZ ); p += FD_TXN_ACCT_ADDR_SZ;
  /* Add the readonly accounts */
  for( ulong i = 0UL; reads[i] != '\0'; i++ ) {
    memset( p, reads[i], FD_TXN_ACCT_ADDR_SZ );
    p += FD_TXN_ACCT_ADDR_SZ;
  }

  t->recent_blockhash_off = 0;
  t->addr_table_lookup_cnt = 0;
  t->addr_table_adtl_writable_cnt = 0;
  t->addr_table_adtl_cnt = 0;
  t->instr_cnt = (ushort)(3UL + (ulong)fd_uint_popcnt( compute ));

  uchar prog_start = (uchar)(1UL+strlen( writes ));

  t->instr[ 0 ].program_id = prog_start;
  t->instr[ 0 ].acct_cnt = 0;
  t->instr[ 0 ].data_sz = 5;
  t->instr[ 0 ].acct_off = (ushort)(p - p_base);
  t->instr[ 0 ].data_off = (ushort)(p - p_base);

  /* Write instruction data */
  *p = 2; fd_memcpy( p+1, &compute, sizeof(uint) );
  p += 5UL;

  t->instr[ 1 ].program_id = prog_start;
  t->instr[ 1 ].acct_cnt = 0;
  t->instr[ 1 ].data_sz = 9;
  t->instr[ 1 ].acct_off = (ushort)(p - p_base);
  t->instr[ 1 ].data_off = (ushort)(p - p_base);

  /* 3 corresponds to SetComputeUnitPrice */
  ulong rewards_per_cu = (ulong) (pow( 5.0, priority )*10000.0 / (double)compute);
  *p = 3; fd_memcpy( p+1, &rewards_per_cu, sizeof(ulong) );
  p += 9UL;

  t->instr[ 2 ].program_id = prog_start;
  t->instr[ 2 ].acct_cnt = 0;
  t->instr[ 2 ].data_sz = 5;
  t->instr[ 2 ].acct_off = (ushort)(p - p_base);
  t->instr[ 2 ].data_off = (ushort)(p - p_base);

  /* 4 corresponds to SetLoadedAccountsDataSizeLimit */
  *p = 4; fd_memcpy( p+1, &loaded_data_sz, sizeof(uint) );
  p += 5UL;

  ulong j = 3UL;
  for( uint i = 0U; i<32U; i++ ) {
    if( compute & (1U << i) ) {
      *p = (uchar)i;
      t->instr[ j ].program_id = (uchar)(prog_start + 1);
      t->instr[ j ].acct_cnt = 0;
      t->instr[ j ].data_sz = 1;
      t->instr[ j ].acct_off = (ushort)(p - p_base);
      t->instr[ j ].data_off = (ushort)(p - p_base);
      j++;
      p++;
    }
  }

  txnp->payload_sz = (ushort)(p-p_base);
  fd_ulong_store_if( !!priority_fees, priority_fees, (rewards_per_cu * compute + 999999UL)/1000000UL );
  fd_ulong_store_if( !!pack_cost_estimate, pack_cost_estimate, fd_pack_compute_cost( TXN( txnp ), txnp->payload, NULL, NULL, NULL, NULL, NULL ) );
}

static void
make_transaction( ulong        i,
                  uint         compute,
                  uint         loaded_data_sz,
                  double       priority,
                  char const * writes,
                  char const * reads,
                  ulong *      priority_fees,
                  ulong *      pack_cost_estimate ) {
  make_transaction1( &txnp_scratch[ i ], i, compute, loaded_data_sz, priority, writes, reads, priority_fees, pack_cost_estimate );
}

static void
make_vote_transaction1( fd_txn_p_t * txnp,
                        ulong        i ) {
  uchar * p = txnp->payload;
  fd_memcpy( p, sample_vote, sample_vote_sz );
  txnp->payload_sz = (ushort)sample_vote_sz;

  /* Make signature and the two writable accounts unique */
  p[ 0x01+(i%8) ] = (uchar)(p[ 0x01+(i%8) ] + 1UL + (i/8));
  p[ 0x45+(i%8) ] = (uchar)(p[ 0x45+(i%8) ] + 1UL + (i/8));
  p[ 0x65+(i%8) ] = (uchar)(p[ 0x65+(i%8) ] + 1UL + (i/8));
  FD_TEST( fd_txn_parse( p, sample_vote_sz, TXN( txnp ), NULL ) );
}

static void
make_vote_transaction( ulong i ) {
  make_vote_transaction1( &txnp_scratch[ i ], i );
}

/* Makes enough of a durable nonce transaction to be scheduleable.
   nonce_acct_idx and nonce_auth_idx are in [0, 8).  Account 0 is a
   writable signer, 1 is a readonly signer, 2 through 5 are writable
   non-signers, and 6 and 7 are readonly non-signers.  The
   recent blockhash is a 32-byte repetition of the specified character.
   i and priority are as in make_transaction. */
static void
make_nonce_transaction1( fd_txn_p_t * txnp,
                         ulong        i,
                         double       priority,
                         uchar        nonce_acct_idx,
                         uchar        nonce_auth_idx,
                         char         recent_blockhash ) {
  uchar * p = txnp->payload;
  uchar * p_base = p;
  fd_txn_t * t = TXN( txnp );

  uint loaded_data_sz = 10000U;
  uint compute        = 10001U;

  *(p++) = (uchar)2;
  fd_memcpy( p,                                   &i,               sizeof(ulong)                                    );
  fd_memcpy( p+sizeof(ulong),                     SIGNATURE_SUFFIX, FD_TXN_SIGNATURE_SZ - sizeof(ulong)-sizeof(uint) );
  fd_memcpy( p+FD_TXN_SIGNATURE_SZ-sizeof(ulong), &compute,         sizeof(uint)                                     );
  p += FD_TXN_SIGNATURE_SZ;

  fd_memset( p, 'b', 64UL );
  p += FD_TXN_SIGNATURE_SZ;

  t->transaction_version = FD_TXN_VLEGACY;
  t->signature_cnt = 2;
  t->signature_off = 1;
  t->message_off = 2*FD_TXN_SIGNATURE_SZ+1UL;
  t->readonly_signed_cnt = 1;
  t->readonly_unsigned_cnt = 5; /* 2 + compute budget, system program, recent blockhashes */
  t->acct_addr_cnt = 11;


  /* Add the recent blockhash */
  t->recent_blockhash_off = (ushort)(p - p_base);
  fd_memset( p, recent_blockhash, 32UL );         p += 32UL;

  t->acct_addr_off = (ushort)(p - p_base);
  for( ulong i=0UL; i<8UL; i++ ) { fd_memset( p, (char)('c' + i), FD_TXN_ACCT_ADDR_SZ ); p+=FD_TXN_ACCT_ADDR_SZ; }

  static uchar const recent_blockhashes_sysvar[FD_TXN_ACCT_ADDR_SZ] = { SYSVAR_RECENT_BLKHASH_ID };

  fd_memcpy( p, FD_COMPUTE_BUDGET_PROGRAM_ID, FD_TXN_ACCT_ADDR_SZ ); p += FD_TXN_ACCT_ADDR_SZ;
  fd_memset( p, '\0',                         FD_TXN_ACCT_ADDR_SZ ); p += FD_TXN_ACCT_ADDR_SZ; /* system program */
  fd_memcpy( p, recent_blockhashes_sysvar,    FD_TXN_ACCT_ADDR_SZ ); p += FD_TXN_ACCT_ADDR_SZ;

  t->addr_table_lookup_cnt = 0;
  t->addr_table_adtl_writable_cnt = 0;
  t->addr_table_adtl_cnt = 0;
  t->instr_cnt = 4;

  uchar budget_prog_idx = 8;
  uchar system_prog_idx = 9;

  t->instr[ 0 ].program_id = system_prog_idx;
  t->instr[ 0 ].acct_cnt = 3;
  t->instr[ 0 ].data_sz = 4;
  t->instr[ 0 ].acct_off = (ushort)(p - p_base);
  *(p++) = nonce_acct_idx;
  *(p++) = 10;
  *(p++) = nonce_auth_idx;
  t->instr[ 0 ].data_off = (ushort)(p - p_base);
  FD_STORE( uint, p, 0x4U );  p += sizeof(uint);

  uchar * ptrs[3];
  for( ulong i=0UL; i<3UL; i++ ) {
    ushort data_sz = fd_ushort_if( i==1UL, 9, 5 );
    t->instr[ 1UL+i ].program_id = budget_prog_idx;
    t->instr[ 1UL+i ].acct_cnt = 0;
    t->instr[ 1UL+i ].data_sz = data_sz;
    t->instr[ 1UL+i ].acct_off = (ushort)(p - p_base);
    t->instr[ 1UL+i ].data_off = (ushort)(p - p_base);
    ptrs[i] = p;
    p += data_sz;
  }

  ulong rewards_per_cu = (ulong) (pow( 5.0, priority )*10000.0 / (double)compute);

  *(ptrs[0]) = 2; fd_memcpy( ptrs[0]+1, &compute,        sizeof(uint)  );
  *(ptrs[1]) = 3; fd_memcpy( ptrs[1]+1, &rewards_per_cu, sizeof(ulong) );
  *(ptrs[2]) = 4; fd_memcpy( ptrs[2]+1, &loaded_data_sz, sizeof(uint)  );

  txnp->payload_sz = (ushort)(p-p_base);
}

static void
make_nonce_transaction( ulong        i,
                        double       priority,
                        uchar        nonce_acct_idx,
                        uchar        nonce_auth_idx,
                        char         recent_blockhash ) {
  make_nonce_transaction1( &txnp_scratch[ i ], i, priority, nonce_acct_idx, nonce_auth_idx, recent_blockhash );
}

static void
make_system_transaction( ulong        i,
                         double       priority,
                         char const * instr_data,
                         char const * writes,
                         char const * reads ) {
  make_transaction1( &txnp_scratch[ i ], i, 4096UL, 1000UL, priority, writes, reads, NULL, NULL );
  uchar * payload = txnp_scratch[ i ].payload;
  fd_txn_t * txn = TXN( txnp_scratch+i );
  memset( payload + txn->acct_addr_off + 32UL*(2UL+strlen(writes)), '\0', 32UL ); /* replace work program with system program */
  FD_TEST( txn->instr_cnt==4UL );
  long decode = fd_base64_decode( payload + txn->instr[3].data_off, instr_data, strlen(instr_data) );
  FD_TEST( decode>0L );
  txn->instr[3].data_sz = (ushort)decode;
}

static int
insert1( fd_txn_p_t * txnp,
         ulong        i,
         fd_pack_t *  pack ) {
  fd_txn_e_t * slot = fd_pack_insert_txn_init( pack );
  memcpy( slot->txnp, txnp, sizeof(fd_txn_p_t) );
  est( slot );
  ulong _deleted;
  return fd_pack_insert_txn_fini( pack, slot, i, &_deleted );
}

static int
insert( ulong       i,
        fd_pack_t * pack ) {
  return insert1( &txnp_scratch[ i ], i, pack );
}

/* Tries the express lane for txnp_scratch[ i ] on bank_tile.  Returns 1
   if dispatched to out, else 0 with the transaction inserted normally
   (result in *opt_result). */
static int
express( ulong        i,
         ulong        bank_tile,
         fd_txn_e_t * out,
         int *        opt_result,
         fd_pack_t *  pack ) {
  fd_txn_e_t * slot = fd_pack_insert_txn_init( pack );
  memcpy( slot->txnp, &txnp_scratch[ i ], sizeof(fd_txn_p_t) );
  est( slot );
  if( fd_pack_insert_txn_fini_express( pack, slot, i, bank_tile, out ) ) return 1;
  ulong _deleted;
  int result = fd_pack_insert_txn_fini( pack, slot, i, &_deleted );
  if( opt_result ) *opt_result = result;
  return 0;
}

static void
schedule_validate_microblock( fd_pack_t * pack,
                              ulong total_cus,
                              ulong min_txns,
                              ulong min_rewards,
                              ulong bank_tile,
                              pack_outcome_t * outcome ) {

  ulong pre_txn_cnt  = fd_pack_avail_txn_cnt( pack );
  fd_pack_microblock_complete( pack, bank_tile );
  ulong txn_cnt = fd_pack_schedule_next_microblock( pack, total_cus, bank_tile, ALL, outcome->results );
  ulong post_txn_cnt = fd_pack_avail_txn_cnt( pack );

#if DETAILED_STATUS_MESSAGES
  FD_LOG_NOTICE(( "Scheduling microblock. %lu avail -> %lu avail. %lu scheduled", pre_txn_cnt, post_txn_cnt, txn_cnt ));
#endif

  FD_TEST( txn_cnt >= min_txns );
  FD_TEST( pre_txn_cnt-post_txn_cnt == txn_cnt );

  ulong total_rewards = 0UL;

  aset_t  read_accts = aset_null( );
  aset_t write_accts = aset_null( );

  for( ulong i=0UL; i<txn_cnt; i++ ) {
    fd_txn_p_t * txnp = outcome->results[i].txnp;
    fd_txn_t   * txn  = TXN(txnp);

    fd_compute_budget_program_state_t cbp;
    fd_compute_budget_program_init( &cbp );

    ulong rewards = 0UL;
    uint compute = 0U;
    ulong requested_loaded_accounts_data_cost = 0UL;
    uchar const * addresses = txnp->payload + txn->acct_addr_off;
    ulong non_builtin_cnt = 0UL;
    for( ulong i=0UL; i<txn->instr_cnt; i++ ) {
      if( !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, FD_COMPUTE_BUDGET_PROGRAM_ID, FD_TXN_ACCT_ADDR_SZ ) ) {
        FD_TEST( fd_compute_budget_program_parse( txnp->payload + txn->instr[ i ].data_off, txn->instr[ i ].data_sz, &cbp ) );
      }

      int is_builtin =
            !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ VOTE_PROG_ID },            FD_TXN_ACCT_ADDR_SZ )
        ||  !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ SYS_PROG_ID },             FD_TXN_ACCT_ADDR_SZ )
        ||  !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ COMPUTE_BUDGET_PROG_ID },  FD_TXN_ACCT_ADDR_SZ )
        ||  !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ BPF_UPGRADEABLE_PROG_ID }, FD_TXN_ACCT_ADDR_SZ )
        ||  !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ BPF_LOADER_1_PROG_ID },    FD_TXN_ACCT_ADDR_SZ )
        ||  !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ BPF_LOADER_2_PROG_ID },    FD_TXN_ACCT_ADDR_SZ )
        ||  !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ LOADER_V4_PROG_ID },       FD_TXN_ACCT_ADDR_SZ )
        ||  !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ KECCAK_SECP_PROG_ID },     FD_TXN_ACCT_ADDR_SZ )
        ||  !memcmp( addresses+FD_TXN_ACCT_ADDR_SZ*txn->instr[ i ].program_id, (uchar[]){ ED25519_SV_PROG_ID },      FD_TXN_ACCT_ADDR_SZ );
      non_builtin_cnt += !is_builtin;
    }
    fd_compute_budget_program_finalize( &cbp, txn->instr_cnt, txn->instr_cnt-non_builtin_cnt, &rewards, &compute, &requested_loaded_accounts_data_cost );

    total_rewards += rewards;

    fd_acct_addr_t const * acct = fd_txn_get_acct_addrs( txn, txnp->payload );
    for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_WRITABLE_NONSIGNER_IMM );
        iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
      ulong j=fd_txn_acct_iter_idx( iter );
      uchar b0 = acct[j].b[0]; uchar b1 = acct[j].b[1];
      if( (0x30UL<=b0) & (b0<0x70UL) & (b0==b1) ) {
        FD_TEST( !aset_test( write_accts, (ulong)b0-0x30 ) );
        write_accts = aset_insert( write_accts, (ulong)b0-0x30UL );
      }
    }
    for( fd_txn_acct_iter_t iter=fd_txn_acct_iter_init( txn, FD_TXN_ACCT_CAT_READONLY_NONSIGNER_IMM );
        iter!=fd_txn_acct_iter_end(); iter=fd_txn_acct_iter_next( iter ) ) {
      ulong j=fd_txn_acct_iter_idx( iter );
      uchar b0 = acct[j].b[0]; uchar b1 = acct[j].b[1];
      if( (0x30UL<=b0) & (b0<0x70UL) & (b0==b1) )
        read_accts = aset_insert( read_accts, (ulong)b0-0x30UL );
    }
  }

  FD_TEST( total_rewards >= min_rewards );

  FD_TEST( aset_is_null( aset_intersect( read_accts, write_accts ) ) );

  /* Check for conflict with microblocks on other bank tiles */
  for( ulong i=0UL; i<fd_pack_bank_tile_cnt( pack ); i++ ) {
    if( i==bank_tile ) continue;

    FD_TEST( aset_is_null( aset_intersect( write_accts, outcome->r_accts_in_use[ i ] ) ) );
    FD_TEST( aset_is_null( aset_intersect( write_accts, outcome->w_accts_in_use[ i ] ) ) );
    FD_TEST( aset_is_null( aset_intersect( read_accts,  outcome->w_accts_in_use[ i ] ) ) );
  }
  outcome->r_accts_in_use[ bank_tile ] =  read_accts;
  outcome->w_accts_in_use[ bank_tile ] = write_accts;

  outcome->microblock_cnt++;
  if( extra_verify ) FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
}

void test0( void ) {
  FD_LOG_NOTICE(( "TEST 0" ));
  fd_pack_t * pack = init_all( 128UL, 3UL, 128UL, &outcome );
  ulong i = 0UL;
  ulong reward;
  ulong cost_estimate;
  ulong total_rewards = 0UL;
  ulong total_cost_estimate = 0UL;
  make_transaction( i,  500U, 500U, 11.0, "A",    "B", &reward, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate; total_rewards += reward;
  make_transaction( i,  500U, 500U, 10.0, "C",    "D", &reward, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate; total_rewards += reward;
  make_transaction( i,  800U, 500U, 10.0, "EFGH", "D", &reward, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate; total_rewards += reward;
  schedule_validate_microblock( pack, total_cost_estimate, 3UL, total_rewards, 0UL, &outcome );

  make_transaction( i,  500U, 500U, 10.0, "D", "I", &reward, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate; total_rewards += reward;
  schedule_validate_microblock( pack, total_cost_estimate, 0UL, 0UL, 1UL, &outcome ); /* Can't schedule because conflict*/
  schedule_validate_microblock( pack, total_cost_estimate, 0UL, 0UL, 2UL, &outcome ); /* conflict continues ... */
  schedule_validate_microblock( pack, total_cost_estimate, 1UL, 0UL, 0UL, &outcome ); /* conflict gone.*/
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
}

/* The original two that broke my first algorithm */
void test1( void ) {
  FD_LOG_NOTICE(( "TEST 1" ));
  fd_pack_t * pack = init_all( 128UL, 1UL, 128UL, &outcome );
  ulong i = 0;
  ulong cost_estimate;
  ulong total_cost_estimate = 0UL;
  ulong reward1, reward2;
  make_transaction( i,  500U, 500U, 11.0, "A", "B", &reward1, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i,  500U, 500U, 10.0, "B", "A", &reward2, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  schedule_validate_microblock( pack, total_cost_estimate, 1UL, reward1, 0UL, &outcome );
  schedule_validate_microblock( pack, total_cost_estimate, 1UL, reward2, 0UL, &outcome );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
}

void test2( void ) {
  FD_LOG_NOTICE(( "TEST 2" ));
  fd_pack_t * pack = init_all( 128UL, 1UL, 128UL, &outcome );
  ulong i = 0;
  double j = 13.0;
  ulong cost_estimate;
  ulong total_cost_estimate = 0UL;
  ulong r0, r1, r2, r3;
  make_transaction( i,  500U, 500U, j--, "B", "A", &r0, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i,  500U, 500U, j--, "C", "B", &r1, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i,  500U, 500U, j--, "D", "C", &r2, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i,  500U, 500U, j--, "A", "D", &r3, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  schedule_validate_microblock( pack, total_cost_estimate, 2UL, r0+r2, 0UL, &outcome );
  schedule_validate_microblock( pack, total_cost_estimate, 2UL, r1+r3, 0UL, &outcome );

  /* A smart scheduler that allows read bypass could schedule the first 3 at
     the same time then #4 after they all finish. */
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
}

void test_vote( void ) {
  FD_LOG_NOTICE(( "TEST VOTE" ));
  fd_pack_t * pack = init_all( 128UL, 1UL, 4UL, &outcome );
  ulong i = 0;
  make_vote_transaction( i );
  ulong pack_cost_estimate = 4UL * fd_pack_compute_cost( TXN( &txnp_scratch[ i ] ), txnp_scratch[ i ].payload, NULL, NULL, NULL, NULL, NULL );

  make_vote_transaction( i ); insert( i++, pack );
  make_vote_transaction( i ); insert( i++, pack );
  make_vote_transaction( i ); insert( i++, pack );
  make_vote_transaction( i ); insert( i++, pack );

  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 4UL );
  /* Votes are scheduled like any other transaction */
  schedule_validate_microblock( pack, pack_cost_estimate, 4UL, 0UL, 0UL, &outcome );
  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 0UL );

  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
}

static fd_ed25519_sig_t const *
txnp_get_signatures( fd_txn_p_t const * txnp ) {
  return fd_txn_get_signatures( TXN( txnp ), txnp->payload );
}

static void
test_delete( void ) {
  ulong i = 0UL;
  FD_LOG_NOTICE(( "TEST DELETE" ));
  fd_pack_t * pack = init_all( 10240UL, 4UL, 128UL, &outcome );
  ulong cost_estimate;
  ulong total_cost_estimate = 0UL;

  make_transaction( i, 800U, 500U, 12.0, "A", "B", NULL, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i, 700U, 500U, 11.0, "C", "D", NULL, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i, 600U, 500U, 10.0, "E", "F", NULL, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i, 500U, 500U,  9.0, "G", "H", NULL, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i, 400U, 500U,  8.0, "I", "J", NULL, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i, 300U, 500U,  7.0, "K", "L", NULL, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;

  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 6UL );

  fd_ed25519_sig_t const * sig0 = txnp_get_signatures( &txnp_scratch[0] );
  fd_ed25519_sig_t const * sig2 = txnp_get_signatures( &txnp_scratch[2] );
  fd_ed25519_sig_t const * sig4 = txnp_get_signatures( &txnp_scratch[4] );

  /* the prefetch stages, on present and (after the delete) absent
     signatures, change nothing */
  fd_pack_delete_prefetch( pack, sig0, 0 ); fd_pack_delete_prefetch( pack, sig2, 0 ); fd_pack_delete_prefetch( pack, sig4, 0 );
  fd_pack_delete_prefetch( pack, sig0, 1 ); fd_pack_delete_prefetch( pack, sig2, 1 ); fd_pack_delete_prefetch( pack, sig4, 1 );
  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 6UL );
  FD_TEST( fd_pack_delete_transaction( pack, sig0 ) );  fd_pack_delete_prefetch( pack, sig0, 0 ); fd_pack_delete_prefetch( pack, sig0, 1 ); FD_TEST( !fd_pack_delete_transaction( pack, sig0 ) );
  FD_TEST( fd_pack_delete_transaction( pack, sig2 ) );  FD_TEST( !fd_pack_delete_transaction( pack, sig2 ) );
  FD_TEST( fd_pack_delete_transaction( pack, sig4 ) );  FD_TEST( !fd_pack_delete_transaction( pack, sig4 ) );

  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 3UL );

  schedule_validate_microblock( pack, total_cost_estimate, 3UL, 0UL, 0UL, &outcome );

  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 0UL );

  fd_ed25519_sig_t const * sig1 = txnp_get_signatures( &txnp_scratch[1] );
  fd_ed25519_sig_t const * sig3 = txnp_get_signatures( &txnp_scratch[3] );
  fd_ed25519_sig_t const * sig5 = txnp_get_signatures( &txnp_scratch[5] );

  /* transactions 1,3,5 were scheduled so now deleting them fails */
  FD_TEST( !fd_pack_delete_transaction( pack, sig1 ) );
  FD_TEST( !fd_pack_delete_transaction( pack, sig3 ) );
  FD_TEST( !fd_pack_delete_transaction( pack, sig5 ) );

  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 0UL );

  i=0UL;
  ulong r0, r2;
  ulong cost0, cost1, cost5;
  make_transaction( i, 800U, 500U, 12.0, "A", "B", &r0,   &cost0 );  insert( i++, pack ); total_cost_estimate += cost0;
  make_transaction( i, 700U, 500U, 11.0, "A", "D", NULL, &cost1 );  insert( i++, pack ); total_cost_estimate += cost1;
  make_transaction( i, 600U, 500U, 10.0, "A", "F", &r2,   &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i, 500U, 500U,  9.0, "A", "H", NULL, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i, 400U, 500U,  8.0, "A", "J", NULL, &cost_estimate );  insert( i++, pack ); total_cost_estimate += cost_estimate;
  make_transaction( i, 300U, 500U,  7.0, "A", "L", NULL, &cost5 );  insert( i++, pack ); total_cost_estimate += cost5;

  /* They all conflict now */

  schedule_validate_microblock( pack, total_cost_estimate, 1UL, r0, 1UL, &outcome );
  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 5UL );

  total_cost_estimate -= cost0 + cost1 + cost5;
  FD_TEST( !fd_pack_delete_transaction( pack, sig0 ) );
  FD_TEST(  fd_pack_delete_transaction( pack, sig1 ) );
  FD_TEST(  fd_pack_delete_transaction( pack, sig5 ) );
  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 3UL );

  /* wait the gap */
  schedule_validate_microblock( pack, total_cost_estimate, 0UL, 0, 2UL, &outcome );
  schedule_validate_microblock( pack, total_cost_estimate, 0UL, 0, 3UL, &outcome );
  schedule_validate_microblock( pack, total_cost_estimate, 0UL, 0, 0UL, &outcome );

  schedule_validate_microblock( pack, total_cost_estimate, 1UL, r2, 1UL, &outcome );
  FD_TEST(  fd_pack_delete_transaction( pack, sig3 ) );
  FD_TEST(  fd_pack_delete_transaction( pack, sig4 ) );
  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 0UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
}

static void
test_expiration( void ) {
  ulong i = 0UL;
  FD_LOG_NOTICE(( "TEST EXPIRATION" ));
  fd_pack_t * pack = init_all( 10240UL, 4UL, 128UL, &outcome );

  make_transaction( i, 800U, 500U, 12.0, "A", "B", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 700U, 500U, 11.0, "C", "D", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 600U, 500U, 10.0, "E", "F", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 500U, 500U,  9.0, "G", "H", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 400U, 500U,  8.0, "I", "J", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 300U, 500U,  7.0, "K", "L", NULL, NULL ); insert( i++, pack );

  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 6UL );

  FD_TEST( fd_pack_expire_before( pack, 2UL ) == 2UL ); /* expire 0, 1 */

  fd_ed25519_sig_t const * sig1 = txnp_get_signatures( &txnp_scratch[1] );
  /* transaction 1 was expired, so now deleting it fails */
  FD_TEST( !fd_pack_delete_transaction( pack, sig1 ) );

  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 4UL );

  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 4UL, 0UL, 0UL, &outcome );

  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 0UL );

  FD_TEST( fd_pack_expire_before( pack, 10UL ) == 0UL );

  /* These 4 get rejected because they are expired */
  make_transaction( i, 800U, 500U, 12.0, "A", "B", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 700U, 500U, 11.0, "C", "D", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 600U, 500U, 10.0, "E", "F", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 500U, 500U,  9.0, "G", "H", NULL, NULL ); insert( i++, pack );
  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 0UL );

  make_transaction( i, 500U, 500U,  9.0, "A", "H", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 400U, 500U,  8.0, "A", "J", NULL, NULL ); insert( i++, pack );
  make_transaction( i, 300U, 500U,  7.0, "A", "L", NULL, NULL ); insert( i++, pack );
  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 3UL );

  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );
  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, 0UL, 1UL, &outcome );
  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 2UL );
  /* Even though txn 10 is expired, it was already scheduled, so account
     A is still in use. */
  FD_TEST( fd_pack_expire_before( pack, 12UL ) == 1UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 1UL );
  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, 0UL, 1UL, &outcome );
  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );

  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 0UL );

  /* Insert enough to cause them to go in the penalty treap */
  for( ulong j=0UL; j<200UL; j++ ) {
    make_transaction( i, 800U, 500U, 12.0, "A", "B", NULL, NULL ); insert( i++, pack );
  }
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  FD_TEST( fd_pack_expire_before( pack, i-100UL ) == 100UL );
  for( ulong i=100UL; i<200UL; i++ ) {
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );
    if( i%16UL==0UL ) FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  }
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
}

static void
performance_test2( void ) {
  FD_LOG_NOTICE(( "TEST INDEPENDENT PERFORMANCE" ));

  fd_pack_limits_t limits[ 1 ] = { {
      .max_cost_per_block           = 1000000000,
      .max_write_cost_per_acct      = FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT,
      .max_data_bytes_per_block     = ULONG_MAX/2UL,
      .max_txn_per_microblock       = MAX_TXN_PER_MICROBLOCK,
      .max_microblocks_per_block    = 10000000UL,
      .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
      .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS_V0,
  } };
  /* Make 1024 transaction with different fee payers, no instructions,
     no other accounts. */
  for( ulong i=0UL; i<MAX_TEST_TXNS; i++ ) {
    uchar    * p      = payload_scratch[ i ];
    uchar    * p_base = p;
    fd_txn_t * t      = (fd_txn_t*) txn_scratch[ i ];

    *(p++) = (uchar)1;
    fd_memcpy( p,               &i,               sizeof(ulong)                                    );
    fd_memcpy( p+sizeof(ulong), SIGNATURE_SUFFIX, FD_TXN_SIGNATURE_SZ - sizeof(ulong)-sizeof(uint) );

    /* Just enough of a transaction to satisfy pack */
    p += FD_TXN_SIGNATURE_SZ;
    t->transaction_version   = FD_TXN_VLEGACY;
    t->signature_cnt         = 1;
    t->signature_off         = 1;
    t->message_off           = FD_TXN_SIGNATURE_SZ+1UL;
    t->readonly_signed_cnt   = 0;
    t->readonly_unsigned_cnt = 0;
    t->acct_addr_cnt         = 1;
    t->acct_addr_off         = FD_TXN_SIGNATURE_SZ+1UL;

    t->recent_blockhash_off         = 0;
    t->addr_table_lookup_cnt        = 0;
    t->addr_table_adtl_writable_cnt = 0;
    t->addr_table_adtl_cnt          = 0;
    t->instr_cnt                    = 0;

    /* Add the signer */
    *p = 's' + 0x80; fd_memcpy( p+1, &i, sizeof(ulong) ); memset( p+9, 'S', 32-9 ); p += FD_TXN_ACCT_ADDR_SZ;

    payload_sz[ i ] = (ulong)(p-p_base);
  }
  FD_TEST( fd_pack_footprint( 1024UL, 0UL, 4UL, limits )<PACK_SCRATCH_SZ );
#define INNER_ROUNDS (FD_PACK_TEST_MAX_COST_PER_BLOCK/(1020UL * 1024UL))
#define OUTER_ROUNDS 88
  long elapsed = 0L;

  fd_pack_t * pack = fd_pack_join( fd_pack_new( pack_scratch, 1024UL, 0UL, 4UL, limits, rng ) );

  for( ulong outer=0UL; outer<OUTER_ROUNDS; outer++ ) {
    elapsed -= fd_log_wallclock();
    for( ulong j=0UL; j<INNER_ROUNDS; j++ ) {
      for( ulong i=0UL; i<1024UL; i++ ) {
        fd_txn_e_t * slot      = fd_pack_insert_txn_init( pack );
        fd_txn_t *   txn       = (fd_txn_t *)txn_scratch[ i ];
        slot->txnp->payload_sz = (ushort)payload_sz[ i ];
        fd_memcpy( slot->txnp->payload, payload_scratch[ i ], payload_sz[ i ]                                                );
        fd_memcpy( TXN(slot->txnp),     txn,                  fd_txn_footprint( txn->instr_cnt, txn->addr_table_lookup_cnt ) );
        est( slot );
        ulong _deleted;
        fd_pack_insert_txn_fini( pack, slot, 0UL, &_deleted );
      }
      ulong scheduled = 0UL;
      for( ulong i=0UL; i<1024UL/MAX_TXN_PER_MICROBLOCK+1UL; i++ ) {
        scheduled += fd_pack_schedule_next_microblock( pack, MAX_TXN_PER_MICROBLOCK*26000UL, i&3UL, ALL, outcome.results );
        fd_pack_microblock_complete( pack, i&3UL );
      }
      FD_TEST( scheduled==1024UL );
    }
    elapsed += fd_log_wallclock();
    fd_pack_end_block( pack );
  }

  ulong txns = OUTER_ROUNDS*INNER_ROUNDS*1024UL;
  FD_LOG_NOTICE(( "Inserted and scheduled %lu minimal transactions in %li ns. %f ns/txn", txns, elapsed,
                                                                                          (double)elapsed/(double)txns ));
#undef OUTER_ROUNDS
#undef INNER_ROUNDS
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
}

void performance_test( int extra_bench ) {
  FD_LOG_NOTICE(( "TEST PERFORMANCE" ));
  ulong tx1_cost, tx2_cost;
  make_transaction( 0, 700U, 500U, 12.0, "ABC", "DEF",    NULL, &tx1_cost ); /* Total cost 11634 */
  make_transaction( 1, 500U, 500U, 12.0, "GHJ", "KLMNOP", NULL, &tx2_cost ); /* Total cost 11434 */

  /* Move txnp to dense array */
  memcpy( txn_scratch[ 0 ], TXN( &txnp_scratch[ 0 ] ), FD_TXN_MAX_SZ );
  memcpy( txn_scratch[ 1 ], TXN( &txnp_scratch[ 1 ] ), FD_TXN_MAX_SZ );
  memcpy( payload_scratch[ 0 ], txnp_scratch[ 0 ].payload, txnp_scratch[ 0 ].payload_sz );
  memcpy( payload_scratch[ 1 ], txnp_scratch[ 1 ].payload, txnp_scratch[ 1 ].payload_sz );
  payload_sz[ 0 ] = txnp_scratch[ 0 ].payload_sz;
  payload_sz[ 1 ] = txnp_scratch[ 1 ].payload_sz;

  fd_wksp_t * wksp = fd_wksp_new_anonymous( FD_SHMEM_GIGANTIC_PAGE_SZ, 1UL, fd_log_cpu_id(), "test_pack", 0UL );

  /* Above 8192, we start running into MAX_WRITE_COST_PER_ACCT.
     Obviously, calling end_block fixes that, but it muddies the
     performance measurements. */
  ulong max_heap_sz = fd_ulong_if( (!!wksp) & extra_bench, 8192UL, 2048UL );
  ulong linear_inc  = fd_ulong_if( extra_bench, 256UL, 9999999UL );

  FD_LOG_NOTICE(( "All columns in units ns/txn except depth and End block (ns/call)" ));
  FD_LOG_NOTICE(( "Depth\tPreinsert\tInsert\tEnd block\tSchedule\tSkip fast\tSkip normal 1\tSkip normal 2" ));

#define ITER_CNT 10UL
#define WARMUP    2UL
  for( ulong heap_sz=16UL; heap_sz<=max_heap_sz; heap_sz = fd_ulong_min( heap_sz*2UL, heap_sz+linear_inc ) ) {
    fd_pack_limits_t limits[ 1 ] = { {
        .max_cost_per_block           = FD_PACK_TEST_MAX_COST_PER_BLOCK,
        .max_write_cost_per_acct      = FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT,
        .max_data_bytes_per_block     = ULONG_MAX/2UL,
        .max_txn_per_microblock       = 3UL,
        .max_microblocks_per_block    = heap_sz,
        .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
        .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS_V0,
    } };

    ulong footprint = fd_pack_footprint( heap_sz, 0UL, 1UL, limits );
    void * _mem;
    if( FD_LIKELY( wksp ) ) _mem = fd_wksp_alloc_laddr( wksp, fd_pack_align(), footprint, 4UL );
    else                    { FD_TEST( footprint<PACK_SCRATCH_SZ ); _mem = pack_scratch; }

    long preinsert = 0L;
    long insert    = 0L;
    long end_block = 0L;
    long skip0     = 0L;
    long skip1     = 0L;
    long skip2     = 0L;
    long schedule  = 0L;

    for( ulong iter=0UL; iter<ITER_CNT; iter++ ) {
      fd_pack_t * pack = fd_pack_join( fd_pack_new( _mem, heap_sz, 0UL, 1UL, limits, rng ) );

      FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );

      if( FD_LIKELY( iter>=WARMUP ) ) preinsert -= fd_log_wallclock( );
      for( ulong j=0UL; j<heap_sz; j++ ) {
        memcpy( payload_scratch[j&1]+1UL, &j, sizeof(ulong) );
        fd_txn_e_t * slot       = fd_pack_insert_txn_init( pack );
        fd_txn_t *   txn        = (fd_txn_t*) txn_scratch[ j&1 ];
        slot->txnp->payload_sz  = (ushort)payload_sz[ j&1 ];
        fd_memcpy( slot->txnp->payload, payload_scratch[ j&1 ], payload_sz[ j&1 ]                                              );
        fd_memcpy( TXN(slot->txnp),     txn,                    fd_txn_footprint( txn->instr_cnt, txn->addr_table_lookup_cnt ) );
        fd_pack_insert_txn_cancel( pack, slot );
      }
      if( FD_LIKELY( iter>=WARMUP ) ) preinsert += fd_log_wallclock( );

      if( FD_LIKELY( iter>=WARMUP ) ) insert    -= fd_log_wallclock( );
      for( ulong j=0UL; j<heap_sz; j++ ) {
        memcpy( payload_scratch[j&1]+1UL, &j, sizeof(ulong) );
        fd_txn_e_t * slot       = fd_pack_insert_txn_init( pack );
        fd_txn_t *   txn        = (fd_txn_t*) txn_scratch[ j&1 ];
        slot->txnp->payload_sz  = (ushort)payload_sz[ j&1 ];
        fd_memcpy( slot->txnp->payload, payload_scratch[ j&1 ], payload_sz[ j&1 ]                                              );
        fd_memcpy( TXN(slot->txnp),     txn,                    fd_txn_footprint( txn->instr_cnt, txn->addr_table_lookup_cnt ) );
        est( slot );

        ulong _deleted;
        fd_pack_insert_txn_fini( pack, slot, 0UL, &_deleted );
      }
      if( FD_LIKELY( iter>=WARMUP ) ) insert   += fd_log_wallclock( );

      FD_TEST( fd_pack_avail_txn_cnt( pack )==heap_sz );

      if( FD_LIKELY( iter>=WARMUP ) ) end_block -= fd_log_wallclock( );
      for( ulong j=0UL; j<5UL; j++ ) {
        fd_pack_end_block( pack );
      }
      if( FD_LIKELY( iter>=WARMUP ) ) end_block += fd_log_wallclock( );

      if( FD_LIKELY( iter>=WARMUP ) ) skip0     -= fd_log_wallclock( );
      for( ulong j=0UL; j<heap_sz/2UL; j++ ) {
        /* With a cap of tx2_cost-1 CUs, nothing fits, but we scan the whole heap
           each time to figure that out. */
        fd_pack_schedule_next_microblock( pack, tx2_cost - 1UL, 0UL, ALL, outcome.results );
        fd_pack_microblock_complete( pack, 0UL );
      }
      if( FD_LIKELY( iter>=WARMUP ) ) skip0     += fd_log_wallclock( );
      FD_TEST( fd_pack_avail_txn_cnt( pack )==heap_sz );

      fd_pack_end_block( pack );

      if( FD_LIKELY( iter>=WARMUP ) ) schedule  -= fd_log_wallclock( );
      for( ulong j=0UL; j<heap_sz; j++ ) {
        /* With a cap of tx1_cost CUs, we schedule 1 transaction and then
           immediately break. */
        FD_TEST( 1UL==fd_pack_schedule_next_microblock( pack, tx1_cost, 0UL, ALL, outcome.results ));
        fd_pack_microblock_complete( pack, 0UL );
      }
      if( FD_LIKELY( iter>=WARMUP ) ) schedule += fd_log_wallclock( );
      FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );

      fd_pack_end_block( pack );

      /* Fill the heap back up */
      for( ulong j=0UL; j<heap_sz; j++ ) {
        memcpy( payload_scratch[j&1]+1UL, &j, sizeof(ulong) );
        fd_txn_e_t * slot       = fd_pack_insert_txn_init( pack );
        fd_txn_t *   txn        = (fd_txn_t*) txn_scratch[ j&1 ];
        slot->txnp->payload_sz  = (ushort)payload_sz[ j&1 ];
        fd_memcpy( slot->txnp->payload, payload_scratch[ j&1 ], payload_sz[ j&1 ]                                              );
        fd_memcpy( TXN(slot->txnp),     txn,                    fd_txn_footprint( txn->instr_cnt, txn->addr_table_lookup_cnt ) );
        est( slot );

        ulong _deleted;
        fd_pack_insert_txn_fini( pack, slot, 0UL, &_deleted );
      }

      FD_TEST( fd_pack_avail_txn_cnt( pack )==heap_sz );
      if( FD_LIKELY( iter>=WARMUP ) ) skip1  -= fd_log_wallclock( );
      for( ulong j=0UL; j<heap_sz/2UL; j++ ) {
        /* With a cap of tx1_cost+tx2_cost+1 CUs, we schedule a copy of
           transaction 1, scan through all the duplicates of transaction
           1 (which conflict because of accounts), finally find an
           instance of transaction 2, schedule it, and then immediately
           break. */
        FD_TEST( 2UL==fd_pack_schedule_next_microblock( pack, tx1_cost+tx2_cost+1, 0UL, ALL, outcome.results ) );
        fd_pack_microblock_complete( pack, 0UL );
      }
      if( FD_LIKELY( iter>=WARMUP ) ) skip1 += fd_log_wallclock( );
      FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );

      fd_pack_end_block( pack );

      /* Fill the heap back up */
      for( ulong j=0UL; j<heap_sz; j++ ) {
        memcpy( payload_scratch[j&1]+1UL, &j, sizeof(ulong) );
        fd_txn_e_t * slot       = fd_pack_insert_txn_init( pack );
        fd_txn_t *   txn        = (fd_txn_t*) txn_scratch[ j&1 ];
        slot->txnp->payload_sz  = (ushort)payload_sz[ j&1 ];
        fd_memcpy( slot->txnp->payload, payload_scratch[ j&1 ], payload_sz[ j&1 ]                                              );
        fd_memcpy( TXN(slot->txnp),     txn,                    fd_txn_footprint( txn->instr_cnt, txn->addr_table_lookup_cnt ) );
        est( slot );

        ulong _deleted;
        fd_pack_insert_txn_fini( pack, slot, 0UL, &_deleted );
      }

      FD_TEST( fd_pack_avail_txn_cnt( pack )==heap_sz );
      if( FD_LIKELY( iter>=WARMUP ) ) skip2  -= fd_log_wallclock( );
      for( ulong j=0UL; j<heap_sz/2UL; j++ ) {
        /* With a huge CU cap, we schedule a copy of transaction 1,
           scan through all the duplicates of transaction 1 (which
           conflict because of accounts), finally find an instance of
           transaction 2, schedule it, then continue skipping through
           all the copies of transaction 2. */
        FD_TEST( 2UL==fd_pack_schedule_next_microblock( pack, 5000000UL, 0UL, ALL, outcome.results ) );
        fd_pack_microblock_complete( pack, 0UL );
      }
      if( FD_LIKELY( iter>=WARMUP ) ) skip2 += fd_log_wallclock( );
      FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
    }
    double denominator = (double)(heap_sz*(ITER_CNT-WARMUP));
    FD_LOG_NOTICE(( "%5lu\t%9.3f\t%6.3f\t%9.0f\t%8.3f\t%9.3f\t%13.3f\t%13.3f", heap_sz,
          (double)(preinsert         )/denominator,
          (double)(insert-preinsert  )/denominator,
          (double)(end_block         )/(double)5.0,
          (double)(schedule          )/denominator,
          (double)(skip0             )/(denominator*(double)(heap_sz    )/2.0),
          (double)(skip1-schedule    )/(denominator*(double)(heap_sz+2UL)/8.0),
          (double)(skip2-schedule    )/(denominator*(double)(heap_sz+2UL)/4.0) ));


    if( FD_LIKELY( wksp ) ) fd_wksp_free_laddr( _mem );
  }
  if( FD_LIKELY( wksp ) ) fd_wksp_delete_anon( wksp );
}

void performance_end_block( void ) {
  fd_wksp_t * wksp = fd_wksp_new_anonymous( FD_SHMEM_GIGANTIC_PAGE_SZ, 1UL, fd_log_cpu_id(), "test_pack", 0UL );

  if( FD_UNLIKELY( !wksp ) ) {
    FD_LOG_NOTICE(( "TEST END BLOCK PERFORMANCE skipped" ));
    return;
  }
  FD_LOG_NOTICE(( "TEST END BLOCK PERFORMANCE" ));

  fd_pack_limits_t limits[ 1 ] = { {
    .max_cost_per_block             = 13UL*FD_PACK_TEST_MAX_COST_PER_BLOCK,
      .max_write_cost_per_acct      = FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT,
      .max_data_bytes_per_block     = ULONG_MAX/2UL,
      .max_txn_per_microblock       = MAX_TXN_PER_MICROBLOCK,
      .max_microblocks_per_block    = 16384UL,
      .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
      .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS_V0,
  } };
  ulong footprint = fd_pack_footprint( 4096UL, 0UL, 8UL, limits );
  void * _mem = fd_wksp_alloc_laddr( wksp, fd_pack_align(), footprint, 4UL );

  make_transaction( 0UL, 800U, 500U, 4.0, "", "", NULL, NULL );
  memcpy( txn_scratch    [ 0UL ], TXN( &txnp_scratch[ 0UL ] ), FD_TXN_MAX_SZ );
  memcpy( payload_scratch[ 0UL ], txnp_scratch[ 0UL ].payload, txnp_scratch[ 0UL ].payload_sz );
  payload_sz[ 0UL ] = txnp_scratch[ 0UL ].payload_sz;

  FD_LOG_NOTICE(( "Writers\tTime (ms/call)" ));
  fd_pack_t * pack = fd_pack_join( fd_pack_new( _mem, 4096UL, 0UL, 8UL, limits, rng ) );
  for( ulong writers_cnt=1UL; writers_cnt<=16*1024UL; writers_cnt *= 2UL ) {
    long end_block = 0L;

    for( ulong iter=0UL; iter<ITER_CNT; iter++ ) {
      for( ulong i=0UL; i<writers_cnt; i++ ) {
        /* Make signature and signer unique */
        for( int k=0UL; k<4; k++ ) {
          payload_scratch[ 0UL ][ 0x01+k ] = (uchar)((i+iter*writers_cnt)>>(8*k));
          payload_scratch[ 0UL ][ 0x45+k ] = (uchar)((i+iter*writers_cnt)>>(8*k));
        }
        fd_txn_e_t * slot      = fd_pack_insert_txn_init( pack );
        fd_txn_t *   txn       = (fd_txn_t*) txn_scratch[ 0UL ];
        slot->txnp->payload_sz = (ushort)payload_sz[ 0UL ];
        fd_memcpy( slot->txnp->payload, payload_scratch[ 0UL ], payload_sz[ 0UL ]                                              );
        fd_memcpy( TXN(slot->txnp),     txn,                    fd_txn_footprint( txn->instr_cnt, txn->addr_table_lookup_cnt ) );
        est( slot );

        ulong _deleted;
        fd_pack_insert_txn_fini( pack, slot, 0UL, &_deleted );
      }
      while( fd_pack_avail_txn_cnt( pack )>0UL ) {
        FD_TEST( fd_pack_schedule_next_microblock( pack, 5000000UL, 0UL, ALL, outcome.results ) );
        fd_pack_microblock_complete( pack, 0UL );
      }

      if( FD_LIKELY( iter>=WARMUP ) ) end_block -= fd_log_wallclock( );
      fd_pack_end_block( pack );
      if( FD_LIKELY( iter>=WARMUP ) ) end_block += fd_log_wallclock( );
    }
    FD_LOG_NOTICE(( "%8lu\t%2.3f", writers_cnt, (double)end_block/(1000000.0 * (double)(ITER_CNT-WARMUP)) ));
  }

  fd_wksp_free_laddr( _mem );
  fd_wksp_delete_anon( wksp );
#undef WARMUP
#undef ITER_CNT
}

void performance_expire( void ) {
  fd_wksp_t * wksp = fd_wksp_new_anonymous( FD_SHMEM_GIGANTIC_PAGE_SZ, 2UL, fd_log_cpu_id(), "test_pack", 0UL );

  if( FD_UNLIKELY( !wksp ) ) {
    FD_LOG_NOTICE(( "TEST EXPIRE PERFORMANCE skipped" ));
    return;
  }
  FD_LOG_NOTICE(( "TEST EXPIRE PERFORMANCE" ));

  fd_pack_limits_t limits[ 1 ] = { {
    .max_cost_per_block             = 13UL*FD_PACK_TEST_MAX_COST_PER_BLOCK,
      .max_write_cost_per_acct      = FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT,
      .max_data_bytes_per_block     = ULONG_MAX/2UL,
      .max_txn_per_microblock       = MAX_TXN_PER_MICROBLOCK,
      .max_microblocks_per_block    = 16384UL,
      .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
      .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS_V0,
  } };
  ulong const depth = 65524UL;
  ulong footprint = fd_pack_footprint( depth, 0UL, 2UL, limits );
  FD_TEST( footprint<=2UL*FD_SHMEM_GIGANTIC_PAGE_SZ );
  void * _mem = fd_wksp_alloc_laddr( wksp, fd_pack_align(), footprint, 4UL );

  fd_txn_p_t base_txn[1];
  fd_memset( base_txn, 0, sizeof(base_txn) );
  fd_txn_t * t = TXN( base_txn );
  t->transaction_version = FD_TXN_V0;
  t->signature_cnt = 1;
  t->signature_off = 1;
  t->message_off = FD_TXN_SIGNATURE_SZ+1UL;
  t->readonly_signed_cnt = 0;
  t->readonly_unsigned_cnt = 0;
  t->acct_addr_cnt = 1;
  t->acct_addr_off = FD_TXN_SIGNATURE_SZ+1UL;
  t->addr_table_lookup_cnt = 1;
  t->addr_table_adtl_writable_cnt = 63;
  t->addr_table_adtl_cnt = 63;
  t->instr_cnt = 0;

  fd_memset( base_txn->payload, '\x01', 1UL+64UL+32UL );
  base_txn->payload_sz = 1UL+64UL+32UL;

  fd_pack_t * pack = fd_pack_join( fd_pack_new( _mem, depth, 0UL, 2UL, limits, rng ) );
  ulong k = 0UL;
  long insert_time = -fd_log_wallclock();
  for( ulong i=0UL; i<depth; i++ ) {
    fd_txn_e_t * slot      = fd_pack_insert_txn_init( pack );
    fd_txn_p_copy( slot->txnp, base_txn );
    /* Change signature */
    FD_STORE( ulong, slot->txnp->payload+1UL, k );    k += 6262324777788087467UL;
    for( ulong j=0UL; j<63UL; j++ ) {
      FD_STORE( ulong, fd_txn_e_alt( slot )[j].b+ 0UL, k ); k += 6262324777788087467UL;
      FD_STORE( ulong, fd_txn_e_alt( slot )[j].b+ 8UL, k ); k += 6262324777788087467UL;
      FD_STORE( ulong, fd_txn_e_alt( slot )[j].b+16UL, k ); k += 6262324777788087467UL;
      FD_STORE( ulong, fd_txn_e_alt( slot )[j].b+24UL, k ); k += 6262324777788087467UL;
    }
    ulong _del[1] = { 0UL };
    FD_TEST( FD_PACK_INSERT_ACCEPT_NONVOTE_ADD==fd_pack_insert_txn_fini( pack, slot, 10UL, _del ) );
    FD_TEST( *_del==0UL );
  }
  insert_time += fd_log_wallclock();
  FD_LOG_NOTICE(( "INSERT: %8li ns\t%2.3f ns/txn", insert_time, (double)insert_time/(double)depth ));
  long expire_time = -fd_log_wallclock();
  FD_TEST( depth==fd_pack_expire_before( pack, 11UL ) );
  expire_time += fd_log_wallclock();
  FD_LOG_NOTICE(( "EXPIRE: %8li ns\t%2.3f ns/txn", expire_time, (double)expire_time/(double)depth ));

  fd_wksp_free_laddr( _mem );
  fd_wksp_delete_anon( wksp );
}


void heap_overflow_test( void ) {
  FD_LOG_NOTICE(( "TEST HEAP OVERFLOW" ));
  fd_pack_t * pack = init_all( 1024UL, 1UL, 2UL, &outcome );
  /* Insert a bunch of low-paying transactions */
  for( ulong j=0UL; j<1024UL; j++ ) {
    fd_txn_e_t * slot = fd_pack_insert_txn_init( pack );
    make_transaction1( slot->txnp, j, 800U, 500U, 3.0, "ABC", "DEF", NULL, NULL );  /* 11733 cus */
    est( slot );
    ulong _deleted;
    fd_pack_insert_txn_fini( pack, slot, 0UL, &_deleted );
  }
  FD_TEST( fd_pack_avail_txn_cnt( pack )==1024UL );

  /* Now insert higher-paying transactions. They should mostly take the
     place of the low-paying transactions, but it's probabilistic since
     the transactions conflict a lot. */
  ulong r_hi;
  for( ulong j=0UL; j<1024UL; j++ ) {
    fd_txn_e_t * slot = fd_pack_insert_txn_init( pack );
    make_transaction1( slot->txnp, j, 500U, 500U, 10.0, "GHJ", "KLMNOP", &r_hi, NULL );  /* 11434 cus */
    est( slot );
    ulong _deleted;
    fd_pack_insert_txn_fini( pack, slot, 0UL, &_deleted );
  }

  FD_TEST( fd_pack_avail_txn_cnt( pack )==1024UL );

  for( ulong j=0UL; j<1024UL; j++ ) {
    /* 30000 cannot fit more than 1 transaction. */
    schedule_validate_microblock( pack, 12000, j<900UL?1UL:0UL, j<900UL?r_hi:0UL, 0UL, &outcome );
  }

  FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
}

static void
test_gap( void ) {
  FD_LOG_NOTICE(( "TEST GAP" ));

  for( ulong gap=1UL; gap<=FD_PACK_MAX_EXECLE_TILES; gap++ ) {
    fd_pack_t * pack = init_all( 1024UL, gap, 2UL, &outcome );
    ulong i=0UL;
    ulong reward1, reward2;
    make_transaction( i,  500U, 500U, 11.0, "A", "B", &reward1, NULL ); insert( i++, pack );  /* 11034 cus */
    make_transaction( i,  500U, 500U, 10.0, "B", "A", &reward2, NULL ); insert( i++, pack );
    FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

    /* 30000 in only enough to fit 1 transaction */
    schedule_validate_microblock( pack, 12000UL, 1UL, reward1, 0UL, &outcome );

    for( ulong j=1UL; j<gap; j++ ) schedule_validate_microblock( pack, 12000UL, 0UL, 0UL, j, &outcome );

    FD_TEST( fd_pack_avail_txn_cnt( pack )==1UL );

    schedule_validate_microblock( pack, 12000UL, 1UL, reward2, 0UL, &outcome );
    FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  }
}

static void
test_limits( void ) {
  FD_LOG_NOTICE(( "TEST LIMITS" ));

  fd_pack_rebate_sum_t _rebater[1];
  union{ fd_pack_rebate_t rebate[1]; uchar footprint[USHORT_MAX]; } report[1];
  fd_pack_rebate_sum_t * rebater = fd_pack_rebate_sum_join( fd_pack_rebate_sum_new( _rebater, 0x0123456789abcdefUL ) );
  fd_acct_addr_t const * rebate_alt[1] = { NULL };

  /* Test the max txn per microblock limit */
  for( ulong max=1UL; max<=15UL; max++ ) {
    fd_pack_t * pack = init_all( 1024UL, 1UL, max, &outcome );

    for( ulong i=0UL; i<max*2UL; i++ ) {
      /* The votes are all non-conflicting */
      make_vote_transaction( i );
      insert( i, pack );
    }
    FD_TEST( fd_pack_avail_txn_cnt( pack )==max*2UL );
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, max, 0UL, 0UL, &outcome );
    FD_TEST( fd_pack_avail_txn_cnt( pack )==max     );
  }


  /* All votes have the same cost estimate, which is determined by the
     cost model (i.e. fd_pack_compute_cost) */
  make_vote_transaction( 0UL );
  ulong const vote_cost = fd_pack_compute_cost( TXN( &txnp_scratch[ 0 ] ), txnp_scratch[ 0 ].payload, NULL, NULL, NULL, NULL, NULL );
  FD_TEST( vote_cost );

  /* Test the CU limit */
  if( 1 ) {
    fd_pack_t * pack = init_all( 1024UL, 1UL, 1024UL, &outcome );

    for( ulong i=0UL; i<1024UL; i++ ) {
      /* The votes are all non-conflicting */
      make_vote_transaction( i );
      insert( i, pack );
    }

    /* Test that as we gradually increase the CU limit, the correct number of votes get scheduled. */
    for( ulong cu_limit=0UL; cu_limit<17UL*vote_cost; cu_limit += vote_cost ) {
      schedule_validate_microblock( pack, cu_limit, cu_limit/vote_cost, 0UL, 0UL, &outcome );
    }
    /* sum_{x=0}^16 x = 136, so there should be 888 transactions left */
    FD_TEST( fd_pack_avail_txn_cnt( pack )==888UL );
  }


  /* Test the block writer limit */
  if( 1 ) {
    fd_pack_t * pack = init_all( 1024UL, 1UL, 1024UL, &outcome );
    /* The limit is based on cost units, which are determined by the cost model (i.e. fd_pack_compute_cost) */
    ulong j = 0UL;
    ulong total_cus;
    make_transaction( j, 20000UL, 500U, 11.0, "A", "B", NULL, &total_cus );  /* transaction cost estimate = total_cus*/
    insert( j++, pack );
    FD_TEST( 21334==total_cus );

    for( ; j<FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT/total_cus; j++ ) {
      make_transaction( j, 20000UL, 500U, 11.0, "A", "B", NULL, &total_cus );  /* transaction cost estimate = total_cus*/
      insert( j, pack );
      schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );
    }
    /* Consumed total_cus*FD_PACK_TEST_MAX_COST_PER_BLOCK/(4*total_cus)=11,966,340
       cost units, so this next one can't fit (due to
       FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT) */

    make_transaction( j, 20000UL, 500U, 11.0, "A", "B", NULL, NULL );
    insert( j++, pack );
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, 0UL, 0UL, &outcome );
    FD_TEST( fd_pack_avail_txn_cnt( pack )==1UL );

    outcome.results->txnp->execle_cu.rebated_cus = (uint)((total_cus + (total_cus*FD_PACK_TEST_MAX_COST_PER_BLOCK/(4*total_cus))) - FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT);
    fd_pack_rebate_sum_add_txn( rebater, outcome.results->txnp, rebate_alt, 1UL );
    fd_pack_rebate_sum_report( rebater, report->rebate );
    fd_pack_rebate_cus( pack, report->rebate );
    /* Now consumed CUs is 12M - total_cus, so it just fits. */
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );

    make_transaction( j, 20000UL, 500U, 11.0, "A", "B", NULL, NULL );
    insert( j++, pack );
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, 0UL, 0UL, &outcome );
    FD_TEST( fd_pack_avail_txn_cnt( pack )==1UL );

    fd_pack_end_block( pack );
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );
  }


  /* Test the total cost block limit */
  if( 1 ) {
    fd_pack_t * pack = init_all( 1024UL, 1UL, 512UL, &outcome );
    /* The limit is based on cost units, which are determined by the cost model (i.e. fd_pack_compute_cost). */
    ulong total_cus;
    make_transaction( 0UL, 20000UL, 500U, 11.0, "A", "B", NULL, &total_cus ); insert( 0UL, pack );
    const ulong almost_full_iter = (FD_PACK_TEST_MAX_COST_PER_BLOCK/( 8*total_cus ));

    ulong i = 1UL;
    for( ulong j=0UL; j<almost_full_iter; j++ ) {
      /* We do it in batches of 8 so that the writer cost limit doesn't dominate */
      make_transaction( i, 20000UL, 500U, 11.0, "A", "B", NULL, NULL );     insert( i++, pack );
      make_transaction( i, 20000UL, 500U, 11.0, "C", "D", NULL, NULL );     insert( i++, pack );
      make_transaction( i, 20000UL, 500U, 11.0, "E", "F", NULL, NULL );     insert( i++, pack );
      make_transaction( i, 20000UL, 500U, 11.0, "G", "H", NULL, NULL );     insert( i++, pack );
      make_transaction( i, 20000UL, 500U, 11.0, "J", "K", NULL, NULL );     insert( i++, pack );
      make_transaction( i, 20000UL, 500U, 11.0, "L", "M", NULL, NULL );     insert( i++, pack );
      make_transaction( i, 20000UL, 500U, 11.0, "N", "O", NULL, NULL );     insert( i++, pack );
      make_transaction( i, 20000UL, 500U, 11.0, "P", "Q", NULL, NULL );     insert( i++, pack );
      schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 8UL, 0UL, 0UL, &outcome );
      i = i%512UL;
    }

    /* We are at almost_full_iter*8*total_cus = 47988240
       The remaining 11760 will not be enough for any more txns */
    make_transaction( i, 20000UL, 500U, 11.0, "A", "B", NULL, NULL );     insert( i++, pack );
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, 0UL, 0UL, &outcome );
    FD_TEST( fd_pack_avail_txn_cnt( pack )==1UL );


    /* rebate just enough cus to have the total_cus needed for one more */
    outcome.results[ 0 ].txnp->execle_cu.rebated_cus = (uint)(total_cus - (FD_PACK_TEST_MAX_COST_PER_BLOCK - almost_full_iter*8UL*total_cus - 7UL*total_cus));
    fd_pack_rebate_sum_add_txn( rebater, outcome.results[0].txnp, rebate_alt, 1UL );
    fd_pack_rebate_sum_report( rebater, report->rebate );
    fd_pack_rebate_cus( pack, report->rebate );
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );

    fd_pack_end_block( pack );
    make_transaction( i, 20000UL, 500U, 11.0, "J", "K", NULL, NULL );     insert( i++, pack );
    make_transaction( i, 20000UL, 500U, 11.0, "L", "M", NULL, NULL );     insert( i++, pack );
    make_transaction( i, 20000UL, 500U, 11.0, "N", "P", NULL, NULL );     insert( i++, pack );
    make_transaction( i, 20000UL, 500U, 10.0, "Q", "R", NULL, NULL );     insert( i++, pack );
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 4UL, 0UL, 0UL, &outcome );
  }

  /* Test the data size limit */
  if( 1 ) {
    /* 1024 microblocks, each with 5 max size transactions */
    fd_pack_t * pack = init_all( 1024UL, 1UL, 5UL, &outcome );

    /* Iterates 844 times, consuming all but 3328 bytes */
    ulong i=0UL;
    ulong almost_full_iter = (MAX_DATA_PER_BLOCK/(48 + 5UL*1232UL));
    for( ulong j=0UL; j<almost_full_iter; j++ ) {
      make_transaction( i, 1000UL, 500U, 11.0, "A", "B", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );
      make_transaction( i, 1000UL, 500U, 11.0, "C", "D", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );
      make_transaction( i, 1000UL, 500U, 11.0, "E", "F", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );
      make_transaction( i, 1000UL, 500U, 11.0, "G", "H", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );
      make_transaction( i, 1000UL, 500U, 11.0, "I", "J", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );

      schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 5UL, 0UL, 0UL, &outcome );
      i = i%512UL;
    }

    /* 3328 - 48 = 3280 */
    make_transaction( i, 1000UL, 500U, 11.0, "K", "L", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );
    make_transaction( i, 1000UL, 500U, 11.0, "M", "N", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );
    make_transaction( i, 1000UL, 500U, 10.0, "O", "P", NULL, NULL );  txnp_scratch[i].payload_sz= 816UL;  insert( i++, pack );
    make_transaction( i, 1000UL, 500U, 10.0, "Q", "R", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );
    make_transaction( i, 1000UL, 500U, 10.0, "S", "T", NULL, NULL );  txnp_scratch[i].payload_sz=1232UL;  insert( i++, pack );

    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 3UL, 0UL, 0UL, &outcome );
    FD_TEST( fd_pack_avail_txn_cnt( pack )==2UL );

    fd_pack_end_block( pack );
    schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 2UL, 0UL, 0UL, &outcome );
  }

  /* Test the allocation limit */
  if( 1 ) {
    char const * const datas[4] = {
      "AAAAAHACFbsIAAAANTVSAAAAAAACqPaRToihsOIQFT73Y64rAMK5PRbBJNLAU3oQBIAAAA==", /* 0 */
      "AwAAACa0Yz/y+oYmxj4NRKREJprpozQELcshW5i6Pdh//H9QIAAAAAAAAAA4amJwNTZ5eUtpc2RMQW41dkZxQVBDS2pjMXF2bkNUOEAPFAYAAAAAvDgAAAAAAAANB1GoKC2mEwX+KZw3uZjlhHHbETUDcxD4vhBFpgr27g==", /* 3 */
      "CAAAALgfAAAAAAAA", /* 8 */
      "CQAAAIyrlX3Ihr01wcMuQ7GOvogr7CJGC1XbVlqurZGpdX+dBwAAAAAAAABzbHVtZG9nyAAAAAAAAAAGodgXkTdUKpg0N73+KnqyVX9TXIp4citopJ3AAAAAAA==", /* 9 */
    };
    char const * const writable[4] = { "A", "B", "C", "D" };
    /* ulong const alloc[4] = { 5387573UL, 14524UL, 8120UL, 200UL }; */
    fd_pack_t * pack = init_all( 1024UL, 1UL, 5UL, &outcome );
    for( ulong i=0UL; i<80UL; i++ ) {
      make_system_transaction( i, 10.0, datas[ i%4UL ], writable[ i%4UL ], "" );   insert( i, pack );
    }
    /* The limit is set to 100 MB, but each microblock can only use up
       to half of the remaining. */
    for( ulong i=0UL; i<17UL; i++ ) {
      schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 4UL, 0UL, 0UL, &outcome );
    }
    FD_TEST( fd_pack_avail_txn_cnt( pack )==80UL-17UL*4UL );

    /* 8,022,911 bytes of allocation remaining, which means about 4M
       actually available in the microblock.  Everything except the
       largest alloc fits easily. */
    for( ulong i=0UL; i<3UL; i++ ) {
      schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 3UL, 0UL, 0UL, &outcome );
    }
    FD_TEST( fd_pack_avail_txn_cnt( pack )==3UL );
  }
}

static inline void
test_reject_writes_to_sysvars( void ) {
  FD_LOG_NOTICE(( "TEST SYSVARS" ));
  fd_pack_t * pack = init_all( 1024UL, 1UL, 128UL, &outcome );
  /* list generated with:
        for x in ReservedAccountKeys::all_keys_iter() {
            println!("\"{:#?}\",", x);
        }
   */
#define N_ACCTS 31
  char const * sysvars[ N_ACCTS ] = {
    "AddressLookupTab1e1111111111111111111111111",
    "BPFLoader2111111111111111111111111111111111",
    "BPFLoader1111111111111111111111111111111111",
    "BPFLoaderUpgradeab1e11111111111111111111111",
    "ComputeBudget111111111111111111111111111111",
    "Config1111111111111111111111111111111111111",
    "Ed25519SigVerify111111111111111111111111111",
    "Feature111111111111111111111111111111111111",
    "LoaderV411111111111111111111111111111111111",
    "KeccakSecp256k11111111111111111111111111111",
    "Secp256r1SigVerify1111111111111111111111111",
    "StakeConfig11111111111111111111111111111111",
    "Stake11111111111111111111111111111111111111",
    "11111111111111111111111111111111",
    "Vote111111111111111111111111111111111111111",
    "ZkE1Gama1Proof11111111111111111111111111111",
    "ZkTokenProof1111111111111111111111111111111",
    "SysvarC1ock11111111111111111111111111111111",
    "SysvarEpochRewards1111111111111111111111111",
    "SysvarEpochSchedu1e111111111111111111111111",
    "SysvarFees111111111111111111111111111111111",
    "Sysvar1nstructions1111111111111111111111111",
    "SysvarLastRestartS1ot1111111111111111111111",
    "SysvarRecentB1ockHashes11111111111111111111",
    "SysvarRent111111111111111111111111111111111",
    "SysvarRewards111111111111111111111111111111",
    "SysvarS1otHashes111111111111111111111111111",
    "SysvarS1otHistory11111111111111111111111111",
    "SysvarStakeHistory1111111111111111111111111",
    "NativeLoader1111111111111111111111111111111",
    "Sysvar1111111111111111111111111111111111111"
  };
  for( ulong i=0UL; i<N_ACCTS; i++ ) {
    make_transaction( i, 1000001U, 500U, 11.0, "A", "B", NULL, NULL );
    /* Replace A with the sysvar */
    fd_base58_decode_32( sysvars[ i ], txnp_scratch[ i ].payload+97UL );
    txnp_scratch[ i ].payload[ 129UL ]++; /* so it no longer is the compute budget program */
    FD_TEST( insert( i, pack )==FD_PACK_INSERT_REJECT_WRITES_SYSVAR );
    FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
  }
#undef N_ACCTS
}

/* The scheduled transaction is copied out of the pool with
   non-temporal stores, which only move whole cache lines.  Cover a
   payload past the V0 limit, sizes that are not a multiple of 64, and
   an odd number of ALT accounts, on both scheduling paths. */

static fd_txn_e_t copy_out_expected[ 3 ];

static void
make_wide_transaction( ulong        i,
                       ulong        payload_sz,
                       ulong        alt_cnt,
                       char const * writes,
                       char const * reads ) {
  fd_txn_e_t * e = copy_out_expected + i;
  fd_memset( e, 0, sizeof(fd_txn_e_t) );
  make_transaction1( e->txnp, i, 500U, 500U, 11.0, writes, reads, NULL, NULL );
  fd_txn_t * txn = TXN( e->txnp );
  for( ulong b=e->txnp->payload_sz; b<payload_sz; b++ ) e->txnp->payload[ b ] = (uchar)(b*7UL+i);
  e->txnp->payload_sz        = (ushort)payload_sz;
  txn->transaction_version   = FD_TXN_V1;
  txn->addr_table_lookup_cnt = (uchar)!!alt_cnt;
  txn->addr_table_adtl_cnt   = (uchar)alt_cnt;
  for( ulong a=0UL; a<alt_cnt; a++ ) {
    fd_memset( fd_txn_e_alt( e )+a, (int)(64UL*i+a+1UL), sizeof(fd_acct_addr_t) );
    fd_txn_e_alt( e )[ a ].b[ 0 ] = 0xEE; /* disjoint from make_transaction1 accounts */
  }
}

static void
fill_slot( fd_txn_e_t * slot,
           ulong        i ) {
  fd_txn_e_t const * e = copy_out_expected + i;
  fd_memcpy( slot->txnp, e->txnp, sizeof(fd_txn_p_t) );
}

#define COPY_OUT_CANARY (0xa5)

static void
check_slot( fd_txn_e_t const * out,
            ulong              i ) {
  fd_txn_e_t const * e         = copy_out_expected + i;
  ulong              payload_sz = e->txnp->payload_sz;
  ulong              alt_cnt    = (ulong)TXN( e->txnp )->addr_table_adtl_cnt;

  FD_TEST( out->txnp->payload_sz==payload_sz );
  FD_TEST( !memcmp( out->txnp->payload, e->txnp->payload, payload_sz ) );
  FD_TEST( !memcmp( fd_txn_e_alt( out ), fd_txn_e_alt( e ), alt_cnt*sizeof(fd_acct_addr_t) ) );

  /* Nothing past the ALT tail may be written, or an implementation
     that rounds up to a whole cache line passes the comparisons above. */
  ulong end = payload_sz+alt_cnt*sizeof(fd_acct_addr_t);
  for( ulong b=end; b<fd_ulong_min( end+64UL, FD_TPU_MTU ); b++ ) FD_TEST( out->txnp->payload[ b ]==COPY_OUT_CANARY );
}

static void
test_copy_out( void ) {
  FD_LOG_NOTICE(( "TEST COPY OUT" ));

  /* ALTs follow the payload; the widest case is a V0 payload of
     FD_TXN_MTU_V0 whose ALTs fill the V0 account limit (5 immediates). */
  static ulong const alt_cnts[ 5 ] = { 0UL, 1UL, 2UL, 3UL, FD_TXN_ACCT_ADDR_MAX_V0-5UL };
  for( ulong payload_sz=1024UL; payload_sz<=FD_TPU_MTU; payload_sz+=311UL ) {
    for( ulong k=0UL; k<5UL; k++ ) {
      ulong alt_cnt = alt_cnts[ k ];
      ulong psz     = k==4UL ? FD_TXN_MTU_V0 : fd_ulong_min( payload_sz, FD_TPU_MTU-alt_cnt*sizeof(fd_acct_addr_t) );
      ulong _deleted;

      /* One transaction, copied by fd_pack_schedule_impl */
      fd_pack_t * pack = init_all( 1024UL, 1UL, 8UL, &outcome );

      make_wide_transaction( 0UL, psz, alt_cnt, "A", "B" );
      fd_txn_e_t * slot = fd_pack_insert_txn_init( pack );
      fill_slot( slot, 0UL );
      est( slot );
      FD_TEST( fd_pack_insert_txn_fini( pack, slot, 0UL, &_deleted )>=0 );

      fd_pack_microblock_complete( pack, 0UL );
      fd_memset( outcome.results, COPY_OUT_CANARY, sizeof(fd_txn_e_t) );
      FD_TEST( fd_pack_schedule_next_microblock( pack, 1000000UL, 0UL, FD_PACK_SCHEDULE_TXN, outcome.results )==1UL );
      check_slot( outcome.results, 0UL );
      fd_pack_delete( fd_pack_leave( pack ) );

      /* A three transaction bundle, copied by fd_pack_try_schedule_bundle */
      pack = init_all( 1024UL, 1UL, 8UL, &outcome );

      make_wide_transaction( 0UL, psz, alt_cnt, "A", "B" );
      make_wide_transaction( 1UL, psz, alt_cnt, "C", "D" );
      make_wide_transaction( 2UL, psz, alt_cnt, "E", "F" );

      fd_txn_e_t *        _bundle[ 3 ];
      fd_txn_e_t * const * bundle = fd_pack_insert_bundle_init( pack, _bundle, 3UL );
      for( ulong j=0UL; j<3UL; j++ ) fill_slot( bundle[ j ], j );
      est_bundle( bundle, 3UL );
      FD_TEST( fd_pack_insert_bundle_fini( pack, bundle, 3UL, 1000UL, 0, NULL, &_deleted )>=0 );

      /* The previous iteration left pack_scratch READY */
      FD_TEST( fd_pack_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_BUNDLE, outcome.results )==0UL );
      fd_pack_set_initializer_bundles_ready( pack );
      fd_memset( outcome.results, COPY_OUT_CANARY, 3UL*sizeof(fd_txn_e_t) );
      FD_TEST( fd_pack_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_BUNDLE, outcome.results )==3UL );
      for( ulong j=0UL; j<3UL; j++ ) check_slot( outcome.results+j, j );
      fd_pack_delete( fd_pack_leave( pack ) );
    }
  }
}

static inline void
test_reject( void ) {
  FD_LOG_NOTICE(( "TEST REJECT" ));
  fd_pack_t * pack = init_all( 1024UL, 1UL, 128UL, &outcome );
  ulong i = 0UL;

  make_transaction( i, 1000001U, 500U, 11.0, "A", "B", NULL, NULL );
  fd_txn_t * txn = TXN( &txnp_scratch[ i ] );
  fd_memset( txnp_scratch[ i ].payload + txn->instr[ 0 ].data_off, 0xFF, 4 );
  FD_TEST( insert( i, pack )==FD_PACK_INSERT_REJECT_ESTIMATION_FAIL );

  i++;
  make_transaction( i, 1000001U, 500U, 11.0, "ABC", "DEF", NULL, NULL ); /* 6 listed + fee payer + 2 programs */
  txn = TXN( &txnp_scratch[ i ] );
  txn->addr_table_lookup_cnt        = 1;
  txn->addr_table_adtl_writable_cnt = 20;
  txn->addr_table_adtl_cnt          = 56;
  FD_TEST( insert( i, pack )==FD_PACK_INSERT_REJECT_ACCOUNT_CNT );

  /* 62 listed + fee payer + 2 programs = 65 accounts, one over the
     legacy/V0 limit and the pre-activation V1 limit. */
  char const * sixty_two = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  FD_TEST( strlen( sixty_two )==62UL );
  i++;
  make_transaction( i, 1000001U, 500U, 11.0, sixty_two, "", NULL, NULL );
  txn = TXN( &txnp_scratch[ i ] );
  txn->transaction_version = FD_TXN_V1;
  FD_TEST( insert( i, pack )==FD_PACK_INSERT_REJECT_ACCOUNT_CNT );

  fd_pack_limits_t v1_limits[1];
  fd_pack_get_block_limits( pack, NULL, v1_limits );
  v1_limits->max_cost_per_block      = fd_ulong_max( v1_limits->max_cost_per_block,      FD_PACK_MAX_COST_PER_BLOCK_LOWER_BOUND      );
  v1_limits->max_write_cost_per_acct = fd_ulong_max( v1_limits->max_write_cost_per_acct, FD_PACK_MAX_WRITE_COST_PER_ACCT_LOWER_BOUND );
  v1_limits->max_v1_account_locks    = MAX_TX_ACCOUNT_LOCKS;
  fd_pack_set_block_limits( pack, v1_limits );

  i++;
  make_transaction( i, 1000001U, 500U, 11.0, sixty_two, "", NULL, NULL );
  txn = TXN( &txnp_scratch[ i ] );
  txn->transaction_version = FD_TXN_V1;
  FD_TEST( insert( i, pack )==FD_PACK_INSERT_ACCEPT_NONVOTE_ADD );

  i++;
  make_transaction( i, 1000001U, 500U, 11.0, sixty_two, "", NULL, NULL );
  FD_TEST( insert( i, pack )==FD_PACK_INSERT_REJECT_ACCOUNT_CNT );

  v1_limits->max_v1_account_locks = MAX_TX_ACCOUNT_LOCKS_V0;
  fd_pack_set_block_limits( pack, v1_limits );

  i++;
  make_transaction( i, 1000001U, 500U, 11.0, "A", "B", NULL, NULL );
  txn = TXN( &txnp_scratch[ i ] );
  txn->instr[ 0 ].acct_cnt = 255;
  FD_TEST( insert( i, pack )==FD_PACK_INSERT_ACCEPT_NONVOTE_ADD );

  i++;
  make_transaction( i, 1000001U, 500U, 11.0, "A", "A", NULL, NULL );
  FD_TEST( insert( i, pack )==FD_PACK_INSERT_REJECT_DUPLICATE_ACCT );

  fd_txn_e_t * _bundle[1];
  ulong _deleted;
  fd_txn_e_t * const * bundle = fd_pack_insert_bundle_init( pack, _bundle, 1UL );
  make_vote_transaction1( bundle[0]->txnp, 0UL );
  est_bundle( bundle, 1UL );
  int result = fd_pack_insert_bundle_fini( pack, bundle, 1UL, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONVOTE_ADD );


  for( ulong j=0UL; j<=i; j++ ) fd_memset( TXN( &txnp_scratch[ j ] ), (uchar)0, FD_TXN_MAX_SZ );
}

static inline void
test_reject_blocklist( void ) {
  FD_LOG_NOTICE(( "TEST REJECT BLOCKLIST" ));

  fd_pack_limits_t limits[1] = { {
    .max_cost_per_block           = FD_PACK_TEST_MAX_COST_PER_BLOCK,
    .max_write_cost_per_acct      = FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT,
    .max_data_bytes_per_block     = MAX_DATA_PER_BLOCK,
    .max_txn_per_microblock       = 128UL,
    .max_microblocks_per_block    = MAX_TEST_TXNS,
    .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
    .max_v1_account_locks         = MAX_TX_ACCOUNT_LOCKS_V0,
  } };
  fd_acct_addr_t blocklist[ FD_PACK_ACCT_BLOCKLIST_MAX+1UL ];

  fd_memset( blocklist+0, 'Z', 32UL );
  fd_memset( blocklist+1, 'Y', 32UL );

  fd_pack_t * pack = fd_pack_join( fd_pack_new( pack_scratch, 1024UL, 1UL, 1UL, limits, rng ) );
  FD_TEST( pack );
  FD_TEST( fd_pack_est_ctx_init( est_ctx, blocklist, 2UL, rng ) );

  ulong i = 0UL;
  make_transaction( i, 1000001U, 500U, 11.0, "A", "B", NULL, NULL );   FD_TEST( insert( i++, pack )==FD_PACK_INSERT_ACCEPT_NONVOTE_ADD    );
  make_transaction( i, 1000001U, 500U, 11.0, "Z", "B", NULL, NULL );   FD_TEST( insert( i++, pack )==FD_PACK_INSERT_REJECT_ACCT_BLOCKLIST );
  make_transaction( i, 1000001U, 500U, 11.0, "Z", "Y", NULL, NULL );   FD_TEST( insert( i++, pack )==FD_PACK_INSERT_REJECT_ACCT_BLOCKLIST );
  make_transaction( i, 1000001U, 500U, 11.0, "A", "Y", NULL, NULL );   FD_TEST( insert( i++, pack )==FD_PACK_INSERT_REJECT_ACCT_BLOCKLIST );
  make_transaction( i, 1000001U, 500U, 11.0, "Y", "Z", NULL, NULL );   FD_TEST( insert( i++, pack )==FD_PACK_INSERT_REJECT_ACCT_BLOCKLIST );
  make_transaction( i, 1000001U, 500U, 11.0, "YZ","A", NULL, NULL );   FD_TEST( insert( i++, pack )==FD_PACK_INSERT_REJECT_ACCT_BLOCKLIST );

  FD_TEST( fd_pack_est_ctx_init( est_ctx, blocklist, 1UL, rng ) );
  make_transaction( i, 1000001U, 500U, 11.0, "A", "Y", NULL, NULL );   FD_TEST( insert( i++, pack )==FD_PACK_INSERT_ACCEPT_NONVOTE_ADD    );

  fd_memset( blocklist+2, 'Y', 32UL );
  FD_TEST( !fd_pack_est_ctx_init( est_ctx, blocklist, 3UL, rng ) );

  for( ulong i=0UL; i<FD_PACK_ACCT_BLOCKLIST_MAX+1UL; i++ ) {
    fd_memset( blocklist+i, (char)('Z'-i), 32UL );
  }
  FD_TEST( fd_pack_est_ctx_init( est_ctx, blocklist, FD_PACK_ACCT_BLOCKLIST_MAX, rng ) );

  FD_TEST( !fd_pack_est_ctx_init( est_ctx, blocklist, FD_PACK_ACCT_BLOCKLIST_MAX+1UL, rng ) );

  FD_TEST( fd_pack_est_ctx_init( est_ctx, NULL, 0UL, rng ) );
}

static inline void
test_duplicate_sig( void ) {
  FD_LOG_NOTICE(( "TEST DUPLICATE SIGNATURE" ));
  fd_pack_t * pack = init_all( 1024UL, 1UL, 128UL, &outcome );
  ulong i = 0UL;

  make_transaction( i, 1000001U, 500U, 11.0, "A", "B", NULL, NULL );
  FD_TEST( insert( i, pack )>=0 );
  FD_TEST( insert( i, pack )>=0 );
  FD_TEST( insert( i, pack )>=0 );

  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 3UL );

  fd_ed25519_sig_t const * sig0 = txnp_get_signatures( &txnp_scratch[0] );

  FD_TEST( fd_pack_delete_transaction( pack, sig0 ) );  FD_TEST( !fd_pack_delete_transaction( pack, sig0 ) );
  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 0UL );

  FD_TEST( insert( i, pack )>=0 );
  txnp_scratch[1] = txnp_scratch[0];

  i++;
  FD_TEST( insert( i, pack )>=0 ); /* inserted with expires_at==1 */
  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 2UL );
  FD_TEST( 1UL==fd_pack_expire_before( pack, 1 ) );
  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 1UL );
  FD_TEST( fd_pack_delete_transaction( pack, sig0 ) );  FD_TEST( !fd_pack_delete_transaction( pack, sig0 ) );
  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 0UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
}

static inline void
test_nonce( void ) {
  FD_LOG_NOTICE(( "TEST DUPLICATE NONCE" ));
  fd_pack_t * pack = init_all( 1024UL, 1UL, 128UL, &outcome );
  ulong i = 0UL;

  fd_txn_p_t * p = txnp_scratch+i;

  make_nonce_transaction( i, 11.0, 4, 0, 'h' );   FD_TEST( insert1( p, 0UL, pack )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD     ); i++; p++;
  make_nonce_transaction( i, 10.0, 4, 0, 'h' );   FD_TEST( insert1( p, 0UL, pack )==FD_PACK_INSERT_REJECT_NONCE_PRIORITY        ); i++; p++;
  make_nonce_transaction( i, 14.0, 4, 0, 'h' );   FD_TEST( insert1( p, 0UL, pack )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_REPLACE ); i++; p++;

  make_nonce_transaction( i, 11.0, 5, 0, 'h' );   FD_TEST( insert1( p, 0UL, pack )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD     ); i++; p++;
  make_nonce_transaction( i, 11.0, 4, 1, 'h' );   FD_TEST( insert1( p, 0UL, pack )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD     ); i++; p++;

  make_nonce_transaction( i, 11.0, 4, 5, 'h' );   FD_TEST( insert1( p, 0UL, pack )==FD_PACK_INSERT_REJECT_INVALID_NONCE         ); i++; p++;

  make_nonce_transaction( i, 11.0, 4, 0, 'h' );   FD_TEST( insert1( p, 1UL, pack )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_REPLACE ); i++; p++;
  make_nonce_transaction( i, 14.0, 4, 0, 'h' );   FD_TEST( insert1( p, 0UL, pack )==FD_PACK_INSERT_REJECT_NONCE_PRIORITY        ); i++; p++;

  /* A readonly nonce account makes this an ordinary, expired txn. */
  fd_pack_expire_before( pack, 10UL );
  uchar readonly_nonce[] = { 1, 6, 7 };
  for( ulong j=0UL; j<sizeof(readonly_nonce); j++ ) {
    make_nonce_transaction( i, 11.0, readonly_nonce[j], 0, 'r' );
    FD_TEST( !fd_disco_tpu_is_durable_nonce( TXN( p ), p->payload ) );
    FD_TEST( insert1( p, 9UL, pack )==FD_PACK_INSERT_REJECT_EXPIRED ); i++; p++;
  }
  /* Only a static nonce account exempts a V0 transaction from expiry. */
  for( ulong use_alt=0UL; use_alt<2UL; use_alt++ ) {
    fd_txn_e_t * slot = fd_pack_insert_txn_init( pack );
    make_nonce_transaction1( slot->txnp, MAX_TEST_TXNS+use_alt, 11.0, 2, 0, 'v' );
    fd_txn_t * txn = TXN( slot->txnp );
    txn->transaction_version          = FD_TXN_V0;
    txn->addr_table_lookup_cnt        = 1;
    txn->addr_table_adtl_cnt           = 1;
    txn->addr_table_adtl_writable_cnt  = 1;
    fd_memset( fd_txn_e_alt( slot ), 'z', sizeof(fd_acct_addr_t) );
    if( use_alt ) slot->txnp->payload[ txn->instr[ 0 ].acct_off ] = (uchar)txn->acct_addr_cnt;
    FD_TEST( fd_disco_tpu_is_durable_nonce( txn, slot->txnp->payload )==!use_alt );
    est( slot );
    ulong deleted;
    int result = fd_pack_insert_txn_fini( pack, slot, 9UL, &deleted );
    FD_TEST( result==(use_alt ? FD_PACK_INSERT_REJECT_EXPIRED : FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD) );
  }

  /* Use a nonce key distinct from the transactions already in pack. */
  make_nonce_transaction( i, 11.0, 5, 1, 'r' );
  FD_TEST( fd_disco_tpu_is_durable_nonce( TXN( p ), p->payload ) );
  FD_TEST( insert1( p, 9UL, pack )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD ); i++; p++;
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
}

static void
test_bundle_nonce_conflict_detect( fd_pack_t * pack,
                                   ulong       txn_cnt,
                                   ulong       dup_idx_0,
                                   ulong       dup_idx_1 ) {
  FD_TEST(
      txn_cnt>1 &&
      dup_idx_0!=dup_idx_1 &&
      dup_idx_0<txn_cnt &&
      dup_idx_1<txn_cnt
  );
  fd_swap_if( dup_idx_0>dup_idx_1, dup_idx_0, dup_idx_1 );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );

  fd_txn_e_t * _bundle[ FD_PACK_MAX_TXN_PER_BUNDLE ];
  ulong _deleted;

  /* All transactions are nonce transactions */
  fd_txn_e_t * const * bundle = fd_pack_insert_bundle_init( pack, _bundle, txn_cnt );
  for( ulong i=0UL; i<txn_cnt; i++ ) make_nonce_transaction1( bundle[ i ]->txnp, i, 11.0, 4, 0, (char)( 'a'+i ) );
  make_nonce_transaction1( bundle[ dup_idx_0 ]->txnp, dup_idx_0, 11.0, 4, 0, 'D' );
  make_nonce_transaction1( bundle[ dup_idx_1 ]->txnp, dup_idx_1, 11.0, 4, 0, 'D' );
  est_bundle( bundle, txn_cnt );
  int result = fd_pack_insert_bundle_fini( pack, bundle, txn_cnt, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_REJECT_NONCE_CONFLICT );

  /* Try again, but other transactions are non-nonce */
  bundle = fd_pack_insert_bundle_init( pack, _bundle, txn_cnt );
  for( ulong i=0UL; i<txn_cnt; i++ ) make_transaction1( bundle[ i ]->txnp, i, 1000U, 100U, 12.0-(double)i, "A", "B", NULL, NULL );
  make_nonce_transaction1( bundle[ dup_idx_0 ]->txnp, dup_idx_0, 11.0, 4, 0, 'D' );
  make_nonce_transaction1( bundle[ dup_idx_1 ]->txnp, dup_idx_1, 11.0, 4, 0, 'D' );
  est_bundle( bundle, txn_cnt );
  result = fd_pack_insert_bundle_fini( pack, bundle, txn_cnt, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_REJECT_NONCE_CONFLICT );

  /* Rule out false positive */
  bundle = fd_pack_insert_bundle_init( pack, _bundle, txn_cnt );
  for( ulong i=0UL; i<txn_cnt; i++ ) make_transaction1( bundle[ i ]->txnp, i, 1000U, 100U, 12.0-(double)i, "A", "B", NULL, NULL );
  make_nonce_transaction1( bundle[ dup_idx_0 ]->txnp, dup_idx_0, 11.0, 4, 0, 'D' );
  make_nonce_transaction1( bundle[ dup_idx_1 ]->txnp, dup_idx_1, 11.0, 5, 0, 'D' ); /* different */
  fd_ed25519_sig_t sig; memcpy( &sig, txnp_get_signatures( bundle[ dup_idx_1 ]->txnp ), sizeof(fd_ed25519_sig_t) );
  est_bundle( bundle, txn_cnt );
  result = fd_pack_insert_bundle_fini( pack, bundle, txn_cnt, 1000UL, 0, NULL, &_deleted );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==txn_cnt );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD );
  FD_TEST( fd_pack_delete_transaction( pack, fd_type_pun( &sig ) )>=1 );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
}

static void
test_bundle_nonce( void ) {
  ulong const pack_depth = 32UL;
  fd_pack_t * pack = init_all( pack_depth, 1UL, 32UL, &outcome );
  fd_pack_set_initializer_bundles_ready( pack );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* First bundle */
  fd_txn_e_t * _bundle[3];
  ulong _deleted;
  fd_txn_e_t * const * bundle = fd_pack_insert_bundle_init( pack, _bundle, 3UL );
  make_nonce_transaction1( bundle[0]->txnp, 0UL, 11.0, 4, 0, 'a' );
  make_nonce_transaction1( bundle[1]->txnp, 1UL, 11.0, 5, 0, 'b' );
  make_nonce_transaction1( bundle[2]->txnp, 2UL, 11.0, 2, 0, 'c' );
  est_bundle( bundle, 3UL );
  int result = fd_pack_insert_bundle_fini( pack, bundle, 3UL, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD );
  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 3UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Cannot insert bundle with same nonce, even with higher prio */
  bundle = fd_pack_insert_bundle_init( pack, _bundle, 3UL );
  make_transaction1      ( bundle[0]->txnp, 0UL, 100U, 100U, 5.0, "A", "B", NULL, NULL );
  make_nonce_transaction1( bundle[1]->txnp, 1UL, 12.0, 5, 0, 'b' );
  make_transaction1      ( bundle[2]->txnp, 2UL, 100U, 100U, 4.0, "C", "D", NULL, NULL );
  est_bundle( bundle, 3UL );
  result = fd_pack_insert_bundle_fini( pack, bundle, 3UL, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_REJECT_NONCE_PRIORITY );

  /* Cannot insert transaction with same nonce, even with higher prio */
  fd_txn_e_t * txn = fd_pack_insert_txn_init( pack );
  make_nonce_transaction1( txn->txnp, 1UL, 12.0, 5, 0, 'b' );
  est( txn );
  result = fd_pack_insert_txn_fini( pack, txn, 1000UL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_REJECT_NONCE_PRIORITY );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==3UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Schedule transactions */
  ulong txn_cnt = fd_pack_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_BUNDLE, outcome.results );
  FD_TEST( txn_cnt == 3UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack ) == 0UL );
  for( ulong j = 0UL; j < 3UL; j++ ) {
    FD_TEST( outcome.results[j].txnp->flags & FD_TXN_P_FLAGS_BUNDLE );
    FD_TEST( outcome.results[j].txnp->flags & FD_TXN_P_FLAGS_DURABLE_NONCE );
  }
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
  fd_pack_microblock_complete( pack, 0UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Now, insert transaction (nonce free again) */
  txn = fd_pack_insert_txn_init( pack );
  make_nonce_transaction1( txn->txnp, 3UL, 10.0, 5, 0, 'b' );
  est( txn );
  result = fd_pack_insert_txn_fini( pack, txn, 1000UL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==1UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Displace nonce txns using a bundle */
  bundle = fd_pack_insert_bundle_init( pack, _bundle, 3UL );
  make_nonce_transaction1( bundle[0]->txnp, 0UL, 2.0, 5, 0, 'b' );
  make_transaction1      ( bundle[1]->txnp, 1UL, 100U, 100U, 5.0, "A", "B", NULL, NULL );
  make_nonce_transaction1( bundle[2]->txnp, 2UL, 2.0, 4, 0, 'c' );
  fd_ed25519_sig_t sig; memcpy( &sig, txnp_get_signatures( bundle[1]->txnp ), sizeof(fd_ed25519_sig_t) );
  est_bundle( bundle, 3UL );
  result = fd_pack_insert_bundle_fini( pack, bundle, 3UL, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_REPLACE );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==3UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Deleting one bundle txn should reap siblings too */
  FD_TEST( fd_pack_delete_transaction( pack, fd_type_pun( &sig ) )>=1 );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Reject duplicate nonce in bundle */
  bundle = fd_pack_insert_bundle_init( pack, _bundle, 3UL );
  make_nonce_transaction1( bundle[0]->txnp, 0UL, 2.0, 5, 0, 'b' );
  make_transaction1      ( bundle[1]->txnp, 1UL, 100U, 100U, 5.0, "A", "B", NULL, NULL );
  make_nonce_transaction1( bundle[2]->txnp, 2UL, 2.0, 5, 0, 'b' );
  est_bundle( bundle, 3UL );
  result = fd_pack_insert_bundle_fini( pack, bundle, 3UL, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_REJECT_NONCE_CONFLICT );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Displace nonce txns using a bundle */
  for( ulong j=0UL; j<pack_depth; j++ ) {
    fd_txn_e_t * txn = fd_pack_insert_txn_init( pack );
    make_nonce_transaction1( txn->txnp, j, 2.0, 4, 0, (char)( 'A'+j ) );
    ulong _deleted;
    est( txn );
    FD_TEST( fd_pack_insert_txn_fini( pack, txn, 1000UL+j, &_deleted )==
        fd_int_if( j==0UL, FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD, FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_REPLACE ) );
  }
  bundle = fd_pack_insert_bundle_init( pack, _bundle, 3UL );
  make_nonce_transaction1( bundle[0]->txnp, 0UL, 2.0, 4, 0, 'a' );
  make_nonce_transaction1( bundle[1]->txnp, 1UL, 2.0, 5, 0, 'b' );
  make_nonce_transaction1( bundle[2]->txnp, 2UL, 2.0, 3, 0, 'c' );
  est_bundle( bundle, 3UL );
  result = fd_pack_insert_bundle_fini( pack, bundle, 3UL, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_REPLACE );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==3UL );
  fd_pack_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_BUNDLE|FD_PACK_SCHEDULE_TXN, outcome.results );
  fd_pack_microblock_complete( pack, 0UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Test clear_all */
  bundle = fd_pack_insert_bundle_init( pack, _bundle, 3UL );
  make_nonce_transaction1( bundle[0]->txnp, 0UL, 11.0, 4, 0, 'a' );
  make_nonce_transaction1( bundle[1]->txnp, 1UL, 11.0, 5, 0, 'b' );
  make_nonce_transaction1( bundle[2]->txnp, 2UL, 11.0, 2, 0, 'c' );
  est_bundle( bundle, 3UL );
  result = fd_pack_insert_bundle_fini( pack, bundle, 3UL, 1000UL, 0, NULL, &_deleted );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==3UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  fd_pack_clear_all( pack );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Test custom nonce conflict-detection algorithm (generate every
     conflict possible), j,k indicate the conflicting indices. */
  for( ulong i=2UL; i<=FD_PACK_MAX_TXN_PER_BUNDLE; i++ ) {
    for( ulong j=0UL; j<i; j++ ) {
      for( ulong k=0UL; k<i; k++ ) {
        if( j==k ) continue;
        test_bundle_nonce_conflict_detect( pack, i, j, k );
      }
    }
  }
  fd_pack_delete( fd_pack_leave( pack ) );
}

/* The Jito tip accounts */
static char const * const TEST_TIP_ACCTS[ 8 ] = {
  "96gYZGLnJYVFmbjzopPSU6QiEV5fGqZNyN9nmNhvrZU5", "HFqU5x63VTqvQss8hp11i4wVV8bD44PvwucfZ2bU7gRe",
  "Cw8CFyM9FkoMi7K7Crf6HNQqf4uEMzpKw6QNghXLvLkY", "ADaUMid9yfUytqMBgopwjb2DTLSokTSzL1zt6iGPaS49",
  "DfXygSm4jCyNCybVYYK6DwvWqjKee8pbDmJGcLWNDXjh", "ADuUkR4vqLUMWXxW9gh6D6L8pMSawimctcNZ5pGwDcEt",
  "DttWaMuVvTiduZRnguLF7jNxTgiMBZ1hyAumKUiL2KRL", "3AVi9Tg9Uo68tJfuvoKvqKNWKkC5wPdSSdeBnizKZ6jT" };

/* Like make_transaction1, but with a System transfer of tip lamports
   to a tip account */
static void
make_tip_transaction1( fd_txn_p_t * txnp,
                       ulong        i,
                       uint         compute,
                       ulong        tip,
                       ulong        tip_acct_idx,
                       char const * writes ) {
  uchar *    p      = txnp->payload;
  uchar *    p_base = p;
  fd_txn_t * t      = TXN( txnp );
  ulong      w      = strlen( writes );

  *(p++) = (uchar)1;
  fd_memcpy( p,                                   &i,               sizeof(ulong)                                    );
  fd_memcpy( p+sizeof(ulong),                     SIGNATURE_SUFFIX, FD_TXN_SIGNATURE_SZ - sizeof(ulong)-sizeof(uint) );
  fd_memcpy( p+FD_TXN_SIGNATURE_SZ-sizeof(uint),  &compute,         sizeof(uint)                                     );
  p += FD_TXN_SIGNATURE_SZ;

  t->transaction_version   = FD_TXN_VLEGACY;
  t->signature_cnt         = 1;
  t->signature_off         = 1;
  t->message_off           = FD_TXN_SIGNATURE_SZ+1UL;
  t->readonly_signed_cnt   = 0;
  t->readonly_unsigned_cnt = 2;
  t->acct_addr_cnt         = (ushort)(1UL + w + 1UL + 2UL);
  t->acct_addr_off         = FD_TXN_SIGNATURE_SZ+1UL;

  *p = 's' + 0x80; fd_memcpy( p+1, &i, sizeof(ulong) ); memset( p+9, 'S', FD_TXN_ACCT_ADDR_SZ-9 ); p += FD_TXN_ACCT_ADDR_SZ;
  for( ulong k=0UL; k<w; k++ ) { memset( p, writes[ k ], FD_TXN_ACCT_ADDR_SZ ); p += FD_TXN_ACCT_ADDR_SZ; }
  FD_TEST( fd_base58_decode_32( TEST_TIP_ACCTS[ tip_acct_idx ], p ) );  p += FD_TXN_ACCT_ADDR_SZ;
  memset( p, 0, FD_TXN_ACCT_ADDR_SZ );                                  p += FD_TXN_ACCT_ADDR_SZ;
  fd_memcpy( p, FD_COMPUTE_BUDGET_PROGRAM_ID, FD_TXN_ACCT_ADDR_SZ );    p += FD_TXN_ACCT_ADDR_SZ;

  t->recent_blockhash_off         = 0;
  t->addr_table_lookup_cnt        = 0;
  t->addr_table_adtl_writable_cnt = 0;
  t->addr_table_adtl_cnt          = 0;
  t->instr_cnt                    = 2;

  uchar tip_idx = (uchar)(1UL+w);
  uchar sys_idx = (uchar)(2UL+w);
  uchar cb_idx  = (uchar)(3UL+w);

  t->instr[ 0 ].program_id = cb_idx;
  t->instr[ 0 ].acct_cnt   = 0;
  t->instr[ 0 ].data_sz    = 5;
  t->instr[ 0 ].acct_off   = (ushort)(p - p_base);
  t->instr[ 0 ].data_off   = (ushort)(p - p_base);
  *p = 2; fd_memcpy( p+1, &compute, sizeof(uint) ); p += 5UL;

  t->instr[ 1 ].program_id = sys_idx;
  t->instr[ 1 ].acct_cnt   = 2;
  t->instr[ 1 ].data_sz    = 12;
  t->instr[ 1 ].acct_off   = (ushort)(p - p_base);
  *(p++) = 0;
  *(p++) = tip_idx;
  t->instr[ 1 ].data_off   = (ushort)(p - p_base);
  FD_STORE( uint,  p,     2U  );
  FD_STORE( ulong, p+4UL, tip );
  p += 12UL;

  txnp->payload_sz = (ushort)(p-p_base);
}

static int
insert_tip_bundle( fd_pack_t *  pack,
                   ulong        i,
                   ulong        tip,
                   ulong        tip_acct_idx,
                   char const * writes,
                   ulong        expires_at ) {
  fd_txn_e_t * _bundle[ 1 ];
  fd_txn_e_t * const * bundle = fd_pack_insert_bundle_init( pack, _bundle, 1UL );
  make_tip_transaction1( bundle[ 0 ]->txnp, i, 10000U, tip, tip_acct_idx, writes );
  ulong deleted;
  est_bundle( bundle, 1UL );
  return fd_pack_insert_bundle_fini( pack, bundle, 1UL, expires_at, 0, NULL, &deleted );
}

static int
insert_tip_bundle2( fd_pack_t * pack,
                    ulong       i0,
                    ulong       tip0,
                    ulong       i1,
                    ulong       tip1,
                    ulong       expires_at ) {
  fd_txn_e_t * _bundle[ 2 ];
  fd_txn_e_t * const * bundle = fd_pack_insert_bundle_init( pack, _bundle, 2UL );
  make_tip_transaction1( bundle[ 0 ]->txnp, i0, 10000U, tip0, 6UL, "Y" );
  make_tip_transaction1( bundle[ 1 ]->txnp, i1, 10000U, tip1, 7UL, "Z" );
  ulong deleted;
  est_bundle( bundle, 2UL );
  return fd_pack_insert_bundle_fini( pack, bundle, 2UL, expires_at, 0, NULL, &deleted );
}

static ulong
result_id( fd_txn_e_t const * r ) {
  return FD_LOAD( ulong, r->txnp->payload+1UL );
}

/* Returns the id of the first txn of the scheduled bundle, or
   ULONG_MAX if nothing was scheduled */
static ulong
schedule_bundle_id( fd_pack_t * pack ) {
  ulong cnt = fd_pack_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_BUNDLE, outcome.results );
  if( !cnt ) return ULONG_MAX;
  fd_pack_microblock_complete( pack, 0UL );
  return result_id( outcome.results );
}

static ulong
pre_rotation_bundle_cnt( fd_pack_t const * pack ) {
  fd_pack_metrics_write( pack );
  return FD_MGAUGE_GET( PACK, PRE_ROTATION_BUNDLE_PENDING );
}

static void
test_pre_rotation_bundles( void ) {
  FD_LOG_NOTICE(( "TEST PRE-ROTATION BUNDLES" ));

  /* Normal bundles first, then pre-rotation bundles by tip */
  fd_pack_t * pack = init_all( 1024UL, 1UL, 8UL, &outcome );
  fd_pack_set_initializer_bundles_ready( pack );
  fd_pack_set_rotation_end_ns( pack, LONG_MIN );
  FD_TEST( insert_tip_bundle( pack, 0UL, 1000UL, 0UL, "A", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle( pack, 1UL, 9000UL, 1UL, "B", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle( pack, 2UL, 5000UL, 2UL, "C", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle( pack, 3UL, 9000UL, 3UL, "D", 1000UL )>=0 );
  fd_pack_set_rotation_end_ns( pack, LONG_MAX );
  FD_TEST( insert_tip_bundle( pack, 4UL,    1UL, 4UL, "E", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle( pack, 5UL,    2UL, 5UL, "F", 1000UL )>=0 );
  FD_TEST( pre_rotation_bundle_cnt( pack )==4UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==6UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  ulong sched0 = FD_MCNT_GET( PACK, PRE_ROTATION_BUNDLE_SCHEDULED );
  ulong expect[ 6 ] = { 4UL, 5UL, 1UL, 3UL, 2UL, 0UL };
  for( ulong k=0UL; k<6UL; k++ ) {
    FD_TEST( schedule_bundle_id( pack )==expect[ k ] );
    FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  }
  FD_TEST( schedule_bundle_id( pack )==ULONG_MAX );
  FD_TEST( pre_rotation_bundle_cnt( pack )==0UL );
  FD_TEST( FD_MCNT_GET( PACK, PRE_ROTATION_BUNDLE_SCHEDULED )==sched0+4UL );

  /* Once full, a new bundle has to out-tip the worst one */
  pack = init_all( 1024UL, 1UL, 8UL, &outcome );
  fd_pack_set_initializer_bundles_ready( pack );
  fd_pack_set_rotation_end_ns( pack, LONG_MIN );
  ulong inserted0 = FD_MCNT_GET( PACK, PRE_ROTATION_BUNDLE_INSERTED );
  ulong rejected0 = FD_MCNT_GET( PACK, PRE_ROTATION_BUNDLE_REJECTED );
  ulong evicted0  = FD_MCNT_GET( PACK, PRE_ROTATION_BUNDLE_EVICTED  );
  FD_TEST( insert_tip_bundle( pack, 10UL, 100UL, 0UL, "A", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle( pack, 11UL, 300UL, 1UL, "B", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle( pack, 12UL, 200UL, 2UL, "C", 1000UL )>=0 );
  for( ulong k=0UL; k<13UL; k++ ) FD_TEST( insert_tip_bundle( pack, 40UL+k, 1000UL+k, 3UL, "D", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle( pack, 13UL, 100UL, 3UL, "D", 1000UL )==FD_PACK_INSERT_REJECT_PRIORITY );
  FD_TEST( insert_tip_bundle( pack, 14UL,  50UL, 4UL, "E", 1000UL )==FD_PACK_INSERT_REJECT_PRIORITY );
  FD_TEST( insert_tip_bundle( pack, 15UL, 250UL, 5UL, "F", 1000UL )>=0 );
  FD_TEST( pre_rotation_bundle_cnt( pack )==16UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==16UL );
  FD_TEST( FD_MCNT_GET( PACK, PRE_ROTATION_BUNDLE_INSERTED )==inserted0+17UL );
  FD_TEST( FD_MCNT_GET( PACK, PRE_ROTATION_BUNDLE_REJECTED )==rejected0+ 2UL );
  FD_TEST( FD_MCNT_GET( PACK, PRE_ROTATION_BUNDLE_EVICTED  )==evicted0 + 1UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  for( ulong k=0UL; k<13UL; k++ ) FD_TEST( schedule_bundle_id( pack )==52UL-k );
  FD_TEST( schedule_bundle_id( pack )==11UL );
  FD_TEST( schedule_bundle_id( pack )==15UL );
  FD_TEST( schedule_bundle_id( pack )==12UL );
  FD_TEST( schedule_bundle_id( pack )==ULONG_MAX );

  /* Pre-rotation bundles wait for the initializer bundle */
  pack = init_all( 1024UL, 1UL, 8UL, &outcome );
  fd_pack_end_block( pack );
  fd_pack_set_rotation_end_ns( pack, LONG_MIN );
  FD_TEST( insert_tip_bundle( pack, 30UL, 5000UL, 0UL, "A", 1000UL )>=0 );
  FD_TEST( fd_pack_peek_bundle_meta( pack )!=NULL );
  FD_TEST( schedule_bundle_id( pack )==ULONG_MAX );
  {
    fd_txn_e_t * _ib[ 1 ];
    fd_txn_e_t * const * ib = fd_pack_insert_bundle_init( pack, _ib, 1UL );
    make_transaction1( ib[ 0 ]->txnp, 31UL, 1000U, 100U, 5.0, "I", "J", NULL, NULL );
    ulong deleted;
    est_bundle( ib, 1UL );
    FD_TEST( fd_pack_insert_bundle_fini( pack, ib, 1UL, 1000UL, 1, NULL, &deleted )>=0 );
  }
  FD_TEST( pre_rotation_bundle_cnt( pack )==1UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==2UL );
  FD_TEST( fd_pack_peek_bundle_meta( pack )==NULL );
  FD_TEST( schedule_bundle_id( pack )==31UL );
  FD_TEST( schedule_bundle_id( pack )==ULONG_MAX );
  fd_pack_set_initializer_bundles_ready( pack );
  FD_TEST( schedule_bundle_id( pack )==30UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Pre-rotation bundle based on total tip */
  pack = init_all( 1024UL, 1UL, 8UL, &outcome );
  fd_pack_set_initializer_bundles_ready( pack );
  fd_pack_set_rotation_end_ns( pack, LONG_MIN );
  FD_TEST( insert_tip_bundle ( pack, 40UL, 6000UL, 0UL, "A", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle2( pack, 41UL, 3000UL, 42UL, 4000UL, 1000UL )>=0 );
  FD_TEST( pre_rotation_bundle_cnt( pack )==2UL );
  FD_TEST( fd_pack_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_BUNDLE, outcome.results )==2UL );
  FD_TEST( result_id( outcome.results+0 )==41UL );
  FD_TEST( result_id( outcome.results+1 )==42UL );
  fd_pack_microblock_complete( pack, 0UL );
  FD_TEST( pre_rotation_bundle_cnt( pack )==1UL );
  FD_TEST( schedule_bundle_id( pack )==40UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Pre-rotation bundles respect account conflicts */
  pack = init_all( 1024UL, 2UL, 8UL, &outcome );
  fd_pack_set_initializer_bundles_ready( pack );
  fd_pack_set_rotation_end_ns( pack, LONG_MIN );
  FD_TEST( insert_tip_bundle( pack, 50UL, 9000UL, 0UL, "E", 1000UL )>=0 );
  fd_pack_set_rotation_end_ns( pack, LONG_MAX );
  make_transaction( 51UL, 1000U, 100U, 11.0, "A", "Z", NULL, NULL );
  FD_TEST( insert( 51UL, pack )>=0 );
  FD_TEST( fd_pack_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, FD_PACK_SCHEDULE_TXN, outcome.results )==1UL );
  FD_TEST( insert_tip_bundle( pack, 52UL, 1UL, 1UL, "A", 1000UL )>=0 );
  FD_TEST( fd_pack_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, FD_PACK_SCHEDULE_BUNDLE, outcome.results )==0UL );
  fd_pack_microblock_complete( pack, 0UL );
  FD_TEST( schedule_bundle_id( pack )==52UL );
  FD_TEST( schedule_bundle_id( pack )==50UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Ties broken by arrival time */
  pack = init_all( 1024UL, 1UL, 8UL, &outcome );
  fd_pack_set_initializer_bundles_ready( pack );
  fd_pack_set_rotation_end_ns( pack, 1000L );
  ulong deleted;
  long  arrival[ 3 ] = { 999L, 1000L, 5000L };
  for( ulong k=0UL; k<3UL; k++ ) {
    fd_txn_e_t * _b[ 1 ];
    fd_txn_e_t * const * b = fd_pack_insert_bundle_init( pack, _b, 1UL );
    make_tip_transaction1( b[ 0 ]->txnp, 60UL+k, 10000U, 100UL*(k+1UL), k, "A" );
    b[ 0 ]->txnp->scheduler_arrival_time_nanos = arrival[ k ];
    est_bundle( b, 1UL );
    FD_TEST( fd_pack_insert_bundle_fini( pack, b, 1UL, 1000UL, 0, NULL, &deleted )>=0 );
  }
  FD_TEST( pre_rotation_bundle_cnt( pack )==2UL );
  FD_TEST( schedule_bundle_id( pack )==60UL );
  FD_TEST( schedule_bundle_id( pack )==62UL );
  FD_TEST( schedule_bundle_id( pack )==61UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Reuse of a pre-rotation bundle's pool slot */
  pack = init_all( 1024UL, 1UL, 8UL, &outcome );
  fd_pack_set_initializer_bundles_ready( pack );
  fd_pack_set_rotation_end_ns( pack, LONG_MIN );
  FD_TEST( insert_tip_bundle( pack, 70UL, 5000UL, 0UL, "A", 1000UL )>=0 );
  FD_TEST( schedule_bundle_id( pack )==70UL );
  fd_pack_set_rotation_end_ns( pack, LONG_MAX );
  FD_TEST( insert_tip_bundle( pack, 71UL, 100UL, 1UL, "B", 1000UL )>=0 );
  FD_TEST( insert_tip_bundle( pack, 72UL, 100UL, 2UL, "C", 1000UL )>=0 );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  FD_TEST( schedule_bundle_id( pack )==71UL );
  FD_TEST( schedule_bundle_id( pack )==72UL );
}

static void
test_pre_rotation_bundle_lifecycle( void ) {
  FD_LOG_NOTICE(( "TEST PRE-ROTATION BUNDLE LIFECYCLE" ));

  fd_pack_t * pack = init_all( 1024UL, 1UL, 8UL, &outcome );
  fd_pack_set_initializer_bundles_ready( pack );
  fd_pack_set_rotation_end_ns( pack, LONG_MIN );
  FD_TEST( insert_tip_bundle2( pack, 60UL, 0UL, 61UL, 7000UL, 1000UL )>=0 );
  FD_TEST( insert_tip_bundle ( pack, 62UL, 1000UL, 0UL, "C", 5000UL )>=0 );
  FD_TEST( insert_tip_bundle2( pack, 63UL, 0UL, 64UL, 2000UL, 6000UL )>=0 );
  FD_TEST( pre_rotation_bundle_cnt( pack )==3UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Deleting one txn removes the whole bundle */
  make_tip_transaction1( &txnp_scratch[ 0 ], 61UL, 10000U, 7000UL, 7UL, "Z" );
  FD_TEST( fd_pack_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[ 0 ] ) )==2UL );
  FD_TEST( pre_rotation_bundle_cnt( pack )==2UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Expiration removes one txn at a time */
  FD_TEST( fd_pack_expire_before( pack, 5500UL )==1UL );
  FD_TEST( pre_rotation_bundle_cnt( pack )==1UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  FD_TEST( fd_pack_expire_before( pack, 7000UL )==2UL );
  FD_TEST( pre_rotation_bundle_cnt( pack )==0UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* clear_all drops pre-rotation bundles too */
  FD_TEST( insert_tip_bundle( pack, 65UL, 1000UL, 0UL, "A", 10000UL )>=0 );
  fd_pack_clear_all( pack );
  FD_TEST( pre_rotation_bundle_cnt( pack )==0UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  FD_TEST( insert_tip_bundle( pack, 66UL, 1000UL, 0UL, "A", 10000UL )>=0 );
  FD_TEST( pre_rotation_bundle_cnt( pack )==1UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* delete_worst can evict pre-rotation bundles */
  pack = init_all( 16UL, 1UL, 8UL, &outcome );
  fd_pack_set_initializer_bundles_ready( pack );
  fd_pack_set_rotation_end_ns( pack, LONG_MIN );
  for( ulong k=0UL; k<4UL; k++ ) {
    char writes[ 2 ] = { (char)('A'+k), '\0' };
    FD_TEST( insert_tip_bundle( pack, 70UL+k, 1UL+k, k, writes, 1000UL )>=0 );
  }
  fd_pack_set_rotation_end_ns( pack, LONG_MAX );
  for( ulong k=0UL; k<40UL; k++ ) {
    make_transaction( 80UL+k, 1000U, 100U, 11.0+(double)(k%5UL), "Q", "", NULL, NULL );
    insert( 80UL+k, pack );
    FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  }
  FD_TEST( pre_rotation_bundle_cnt( pack )<=4UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack )<=16UL );

  /* A normal txn can't take a pre-rotation bundle's nonce */
  pack = init_all( 32UL, 1UL, 32UL, &outcome );
  fd_pack_set_initializer_bundles_ready( pack );
  fd_pack_set_rotation_end_ns( pack, LONG_MIN );
  ulong deleted;
  fd_txn_e_t * _bundle[ 1 ];
  fd_txn_e_t * const * bundle = fd_pack_insert_bundle_init( pack, _bundle, 1UL );
  make_nonce_transaction1( bundle[ 0 ]->txnp, 120UL, 11.0, 5, 0, 'b' );
  est_bundle( bundle, 1UL );
  FD_TEST( fd_pack_insert_bundle_fini( pack, bundle, 1UL, 1000UL, 0, NULL, &deleted )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD );
  FD_TEST( pre_rotation_bundle_cnt( pack )==1UL );
  fd_txn_e_t * txn = fd_pack_insert_txn_init( pack );
  make_nonce_transaction1( txn->txnp, 121UL, 12.0, 5, 0, 'b' );
  est( txn );
  FD_TEST( fd_pack_insert_txn_fini( pack, txn, 2000UL, &deleted )==FD_PACK_INSERT_REJECT_NONCE_PRIORITY );
  FD_TEST( pre_rotation_bundle_cnt( pack )==1UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==1UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Normal bundles take nonces from pre-rotation bundles */
  pack = init_all( 32UL, 1UL, 32UL, &outcome );
  fd_pack_set_initializer_bundles_ready( pack );
  fd_pack_set_rotation_end_ns( pack, LONG_MIN );
  fd_txn_e_t * _held[ 2 ];
  fd_txn_e_t * const * held = fd_pack_insert_bundle_init( pack, _held, 2UL );
  make_nonce_transaction1( held[ 0 ]->txnp, 122UL, 11.0, 5, 0, 'b' );
  make_tip_transaction1  ( held[ 1 ]->txnp, 123UL, 10000U, 1000UL, 1UL, "C" );
  est_bundle( held, 2UL );
  FD_TEST( fd_pack_insert_bundle_fini( pack, held, 2UL, 1000UL, 0, NULL, &deleted )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD );
  FD_TEST( pre_rotation_bundle_cnt( pack )==1UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==2UL );
  fd_pack_set_rotation_end_ns( pack, LONG_MAX );
  bundle = fd_pack_insert_bundle_init( pack, _bundle, 1UL );
  make_nonce_transaction1( bundle[ 0 ]->txnp, 124UL, 11.0, 5, 0, 'b' );
  est_bundle( bundle, 1UL );
  FD_TEST( fd_pack_insert_bundle_fini( pack, bundle, 1UL, 1000UL, 0, NULL, &deleted )==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_REPLACE );
  FD_TEST( deleted==2UL );
  FD_TEST( pre_rotation_bundle_cnt( pack )==0UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==1UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  fd_pack_set_rotation_end_ns( pack, LONG_MIN );
  bundle = fd_pack_insert_bundle_init( pack, _bundle, 1UL );
  make_nonce_transaction1( bundle[ 0 ]->txnp, 125UL, 11.0, 5, 0, 'b' );
  est_bundle( bundle, 1UL );
  FD_TEST( fd_pack_insert_bundle_fini( pack, bundle, 1UL, 1000UL, 0, NULL, &deleted )==FD_PACK_INSERT_REJECT_NONCE_PRIORITY );
  FD_TEST( deleted==0UL );
  FD_TEST( pre_rotation_bundle_cnt( pack )==0UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==1UL );
  FD_TEST( schedule_bundle_id( pack )==124UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* A rejected bundle must not delete the nonce holder */
  pack = init_all( 1024UL, 1UL, 8UL, &outcome );
  fd_pack_set_initializer_bundles_ready( pack );
  fd_pack_set_rotation_end_ns( pack, LONG_MIN );
  for( ulong k=0UL; k<16UL; k++ ) FD_TEST( insert_tip_bundle( pack, 200UL+k, 9000UL, 0UL, "A", 1000UL )>=0 );
  txn = fd_pack_insert_txn_init( pack );
  make_nonce_transaction1( txn->txnp, 131UL, 11.0, 5, 0, 'b' );
  est( txn );
  FD_TEST( fd_pack_insert_txn_fini( pack, txn, 1000UL, &deleted )>=0 );
  fd_txn_e_t * _bundle2[ 2 ];
  fd_txn_e_t * const * bundle2 = fd_pack_insert_bundle_init( pack, _bundle2, 2UL );
  make_nonce_transaction1( bundle2[ 0 ]->txnp, 132UL, 12.0, 5, 0, 'b' );
  make_tip_transaction1  ( bundle2[ 1 ]->txnp, 133UL, 10000U, 1000UL, 1UL, "C" );
  est_bundle( bundle2, 2UL );
  FD_TEST( fd_pack_insert_bundle_fini( pack, bundle2, 2UL, 1000UL, 0, NULL, &deleted )==FD_PACK_INSERT_REJECT_PRIORITY );
  FD_TEST( deleted==0UL );
  FD_TEST( pre_rotation_bundle_cnt( pack )==16UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==17UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
}

static void
test_pre_rotation_bundle_size_limit( void ) {
  FD_LOG_NOTICE(( "TEST PRE-ROTATION BUNDLE SIZE LIMIT" ));

  /* Pre-rotation bundles also can't use more than half of pack */
  fd_pack_t * pack = init_all( 4UL, 1UL, 8UL, &outcome );
  fd_pack_set_initializer_bundles_ready( pack );
  fd_pack_set_rotation_end_ns( pack, LONG_MIN );
  fd_txn_e_t * _bundle[ FD_PACK_MAX_TXN_PER_BUNDLE ];
  fd_txn_e_t * const * bundle = fd_pack_insert_bundle_init( pack, _bundle, FD_PACK_MAX_TXN_PER_BUNDLE );
  for( ulong k=0UL; k<FD_PACK_MAX_TXN_PER_BUNDLE; k++ ) make_tip_transaction1( bundle[ k ]->txnp, k, 10000U, 1000UL, k, "A" );
  ulong deleted;
  est_bundle( bundle, FD_PACK_MAX_TXN_PER_BUNDLE );
  FD_TEST( fd_pack_insert_bundle_fini( pack, bundle, FD_PACK_MAX_TXN_PER_BUNDLE, 1000UL, 0, NULL, &deleted )==FD_PACK_INSERT_REJECT_PRIORITY );
  FD_TEST( insert_tip_bundle2( pack, 5UL, 1000UL, 6UL, 1000UL, 1000UL )>=0 );
  FD_TEST( pre_rotation_bundle_cnt( pack )==1UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
}

static void
test_next_auction( void ) {
  FD_LOG_NOTICE(( "TEST NEXT AUCTION" ));
  fd_pack_t * pack = init_all( 128UL, 1UL, 128UL, &outcome );
  ulong i = 0UL;
  make_transaction( i, 500U, 500U, 11.0, "A", "B", NULL, NULL ); FD_TEST( insert( i++, pack )>=0 ); /* eligible */
  fd_pack_auction_begin( pack );
  make_transaction( i, 500U, 500U, 12.0, "C", "D", NULL, NULL ); FD_TEST( insert( i++, pack )>=0 ); /* held */
  FD_TEST( fd_pack_next_auction_txn_cnt( pack )==1UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==2UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* We expect only the transaction that arrived before the auction
     started to be scheduled. */
  FD_TEST( 1UL==fd_pack_schedule_next_microblock( pack, 10000000UL, 0UL, ALL, outcome.results ) );
  fd_pack_microblock_complete( pack, 0UL );
  FD_TEST( 0UL==fd_pack_schedule_next_microblock( pack, 10000000UL, 0UL, ALL, outcome.results ) );
  fd_pack_microblock_complete( pack, 0UL );

  /* When we end the auction, the transaction that is held in
     next_auction can now be scheduled. */
  fd_pack_auction_end( pack );
  FD_TEST( fd_pack_next_auction_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  FD_TEST( 1UL==fd_pack_schedule_next_microblock( pack, 10000000UL, 0UL, ALL, outcome.results ) );
  fd_pack_microblock_complete( pack, 0UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Test that deletion and expiry of transactions held in next_auction
     work correctly. */
  fd_pack_auction_begin( pack );
  ulong i_g = i;
  make_transaction( i, 500U, 500U, 11.0, "G", "H", NULL, NULL );
  FD_TEST( insert( i, pack )>=0 );
  FD_TEST( insert( i, pack )>=0 );
  i++;
  make_transaction( i, 500U, 500U, 11.0, "I", "J", NULL, NULL ); FD_TEST( insert( i, pack )>=0 );
  FD_TEST( fd_pack_next_auction_txn_cnt( pack )==3UL );
  FD_TEST( 1UL==fd_pack_delete_transaction( pack, txnp_get_signatures( &txnp_scratch[ i ] ) ) );
  i++;
  FD_TEST( fd_pack_next_auction_txn_cnt( pack )==2UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  FD_TEST( 2UL==fd_pack_expire_before( pack, i_g+1UL ) );
  FD_TEST( fd_pack_next_auction_txn_cnt( pack )==0UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  fd_pack_auction_end( pack );
  fd_pack_delete( fd_pack_leave( pack ) );
}

/* BUNDLE_N in fd_pack.c */
#define BUNDLE_ORDINAL_LIMIT (311843UL)

/* Inserts a bundle of cnt transactions with ids starting at id, and
   returns the signature of the middle one. */
static fd_ed25519_sig_t const *
insert_ordinal_bundle( fd_pack_t * pack,
                       ulong       id,
                       ulong       cnt,
                       int         initializer ) {
  fd_txn_e_t * _bundle[ FD_PACK_MAX_TXN_PER_BUNDLE ];
  fd_txn_e_t * const * bundle = fd_pack_insert_bundle_init( pack, _bundle, cnt );
  for( ulong j=0UL; j<cnt; j++ ) make_transaction1( bundle[ j ]->txnp, id+j, (id+j)%2UL ? 1000U : 1400000U, 32U, 5.0, "", "", NULL, NULL );
  est_bundle( bundle, cnt );
  ulong deleted;
  FD_TEST( fd_pack_insert_bundle_fini( pack, bundle, cnt, 1000UL, initializer, NULL, &deleted )>=0 );
  return txnp_get_signatures( bundle[ cnt/2UL ]->txnp );
}

/* Crossing the limit on ordinals with bundles pending keeps them separate
   and in order.  Just restarting the ordinals would merge some of them. */
static void
test_bundle_ordinal_limit( void ) {
  FD_LOG_NOTICE(( "TEST BUNDLE ORDINAL LIMIT" ));

  fd_pack_t * pack = init_all( 64UL, 1UL, 8UL, &outcome );

  /* Ordinals 0 through 5, then the rest up to the two highest */
  insert_ordinal_bundle( pack, 3000UL, 3UL, 1 );
  for( ulong i=0UL; i<5UL; i++ ) insert_ordinal_bundle( pack, 1000UL+10UL*i, i+1UL, 0 );
  for( ulong i=6UL; i<BUNDLE_ORDINAL_LIMIT-1UL; i++ ) FD_TEST( fd_pack_delete_transaction( pack, insert_ordinal_bundle( pack, 9000UL, 1UL, 0 ) )==1UL );
  insert_ordinal_bundle( pack, 2000UL, 4UL, 0 );
  fd_ed25519_sig_t const * sig = insert_ordinal_bundle( pack, 2010UL, 5UL, 0 );

  /* Renumbers to 28 and below.  The initializer bundle keeps ordinal 0, so
     the next one replaces it, and deleting only takes the one bundle. */
  insert_ordinal_bundle( pack, 2020UL, 1UL, 0 );
  insert_ordinal_bundle( pack, 3100UL, 3UL, 1 );
  FD_TEST( fd_pack_delete_transaction( pack, sig )==5UL );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==23UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Replacing the initializer bundle renumbers again */
  for( ulong i=29UL; i<=BUNDLE_ORDINAL_LIMIT; i++ ) FD_TEST( fd_pack_delete_transaction( pack, insert_ordinal_bundle( pack, 9000UL, 1UL, 0 ) )==1UL );
  insert_ordinal_bundle( pack, 3200UL, 3UL, 1 );
  insert_ordinal_bundle( pack, 2030UL, 1UL, 0 );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  FD_TEST( schedule_bundle_id( pack )==3200UL );
  fd_pack_rebate_t rebate[ 1 ] = {{ .ib_result = 1 }};
  fd_pack_rebate_cus( pack, rebate );
  for( ulong i=0UL; i<5UL; i++ ) FD_TEST( schedule_bundle_id( pack )==1000UL+10UL*i );
  FD_TEST( schedule_bundle_id( pack )==2000UL );
  FD_TEST( schedule_bundle_id( pack )==2020UL );
  FD_TEST( schedule_bundle_id( pack )==2030UL );
  FD_TEST( !fd_pack_avail_txn_cnt( pack ) );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
}

static void
test_express( void ) {
  FD_LOG_NOTICE(( "TEST EXPRESS" ));
  fd_pack_rebate_sum_t _rebater[1];
  union{ fd_pack_rebate_t rebate[1]; uchar footprint[USHORT_MAX]; } report[1];
  fd_pack_rebate_sum_t * rebater = fd_pack_rebate_sum_join( fd_pack_rebate_sum_new( _rebater, 0x0123456789abcdefUL ) );
  fd_acct_addr_t const * rebate_alt[1] = { NULL };
  fd_pack_limits_usage_t usage[1];

  fd_pack_t * pack = init_all( 1024UL, 2UL, 1UL, &outcome );
  ulong i = 0UL;
  ulong cost;
  int result;

  /* Empty pool: dispatched straight to out, with a scheduled microblock's accounting */
  make_transaction( i, 500U, 500U, 11.0, "A", "B", NULL, &cost );
  FD_TEST( express( i, 0UL, outcome.results, NULL, pack ) );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
  FD_TEST( outcome.results->txnp->payload_sz==txnp_scratch[ i ].payload_sz );
  FD_TEST( !memcmp( outcome.results->txnp->payload, txnp_scratch[ i ].payload, txnp_scratch[ i ].payload_sz ) );
  FD_TEST( outcome.results->txnp->pack_cu.non_execution_cus+outcome.results->txnp->pack_cu.requested_exec_plus_acct_data_cus==cost );
  FD_TEST( !(outcome.results->txnp->flags & (FD_TXN_P_FLAGS_BUNDLE|FD_TXN_P_FLAGS_DURABLE_NONCE)) );
  fd_pack_get_block_limits( pack, usage, NULL );
  FD_TEST( usage->block_cost==cost );
  FD_TEST( usage->microblocks==1UL );
  FD_TEST( usage->block_data_bytes==txnp_scratch[ i ].payload_sz+48UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  i++;

  /* Writes A, write-locked by bank 0's microblock: declined, pooled */
  make_transaction( i, 500U, 500U, 10.0, "A", "C", NULL, NULL );
  FD_TEST( !express( i++, 1UL, outcome.results+1, &result, pack ) );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONVOTE_ADD );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==1UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* No conflict, but something is pending now: declined, pooled */
  make_transaction( i, 500U, 500U, 9.0, "D", "B", NULL, NULL );
  FD_TEST( !express( i++, 1UL, outcome.results+1, &result, pack ) );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONVOTE_ADD );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==2UL );

  /* The pool path schedules around bank 0's express microblock */
  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 1UL, &outcome );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==1UL );
  FD_TEST( fd_pack_microblock_complete( pack, 0UL ) );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
  FD_TEST( fd_pack_microblock_complete( pack, 0UL ) );
  FD_TEST( fd_pack_microblock_complete( pack, 1UL ) );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Reading an account write-locked by an outstanding microblock: declined */
  make_transaction( i, 500U, 500U, 11.0, "E", "F", NULL, NULL );
  FD_TEST( express( i++, 0UL, outcome.results, NULL, pack ) );
  make_transaction( i, 500U, 500U, 11.0, "G", "E", NULL, NULL );
  FD_TEST( !express( i++, 1UL, outcome.results+1, &result, pack ) );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONVOTE_ADD );
  FD_TEST( 0UL==fd_pack_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, ALL, outcome.results+1 ) );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==1UL );
  FD_TEST( fd_pack_microblock_complete( pack, 0UL ) );
  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );
  FD_TEST( fd_pack_microblock_complete( pack, 0UL ) );

  /* Sharing a read lock is fine */
  make_transaction( i, 500U, 500U, 11.0, "E", "F", NULL, NULL );
  FD_TEST( express( i++, 0UL, outcome.results, NULL, pack ) );
  make_transaction( i, 500U, 500U, 11.0, "G", "F", NULL, NULL );
  FD_TEST( express( i++, 1UL, outcome.results+1, NULL, pack ) );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  FD_TEST( fd_pack_microblock_complete( pack, 0UL ) );
  FD_TEST( fd_pack_microblock_complete( pack, 1UL ) );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Durable nonce transactions take the pool path */
  make_nonce_transaction( i, 10.0, 4, 0, 'a' );
  FD_TEST( !express( i++, 0UL, outcome.results, &result, pack ) );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONCE_NONVOTE_ADD );
  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );
  FD_TEST( fd_pack_microblock_complete( pack, 0UL ) );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
  fd_pack_end_block( pack );

  /* Rejects fall through to the pool path's reject */
  make_transaction( i, 500U, 500U, 11.0, "H", "", NULL, NULL );
  memcpy( txnp_scratch[ i ].payload+TXN( txnp_scratch+i )->acct_addr_off+FD_TXN_ACCT_ADDR_SZ, (uchar[]){ SYSVAR_CLOCK_ID }, FD_TXN_ACCT_ADDR_SZ );
  FD_TEST( !express( i++, 0UL, outcome.results, &result, pack ) );
  FD_TEST( result==FD_PACK_INSERT_REJECT_WRITES_SYSVAR );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );

  /* Per-account write cost limit: express fills A to the cap, then declines */
  ulong total_cus;
  make_transaction( i, 20000UL, 500U, 11.0, "A", "B", NULL, &total_cus );
  FD_TEST( 21334==total_cus );
  ulong cap = FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT/total_cus;
  for( ulong j=0UL; j<cap; j++ ) {
    make_transaction( i, 20000UL, 500U, 11.0, "A", "B", NULL, NULL );
    FD_TEST( express( i, 0UL, outcome.results, NULL, pack ) );
    FD_TEST( fd_pack_microblock_complete( pack, 0UL ) );
    i = (i+1UL)%MAX_TEST_TXNS;
  }
  fd_pack_get_block_limits( pack, usage, NULL );
  FD_TEST( usage->block_cost==cap*total_cus );
  make_transaction( i, 20000UL, 500U, 11.0, "A", "B", NULL, NULL );
  FD_TEST( !express( i, 0UL, outcome.results, &result, pack ) );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONVOTE_ADD );
  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, 0UL, 0UL, &outcome );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==1UL );
  /* Rebating an express microblock's writer makes room, as in test_limits */
  outcome.results->txnp->execle_cu.rebated_cus = (uint)((total_cus + cap*total_cus) - FD_PACK_TEST_MAX_WRITE_COST_PER_ACCT);
  fd_pack_rebate_sum_add_txn( rebater, outcome.results->txnp, rebate_alt, 1UL );
  fd_pack_rebate_sum_report( rebater, report->rebate );
  fd_pack_rebate_cus( pack, report->rebate );
  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );
  FD_TEST( fd_pack_microblock_complete( pack, 0UL ) );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  fd_pack_end_block( pack );

  /* Block cost limit; big transactions, writes spread so the per-account cap stays clear */
  char const * const writes[8] = { "J", "K", "L", "M", "N", "O", "P", "Q" };
  ulong big_cus;
  make_transaction( i, 1000000U, 500U, 11.0, "J", "B", NULL, &big_cus );
  ulong fit = FD_PACK_TEST_MAX_COST_PER_BLOCK/big_cus;
  for( ulong j=0UL; j<fit; j++ ) {
    make_transaction( i, 1000000U, 500U, 11.0, writes[ j%8UL ], "B", NULL, NULL );
    FD_TEST( express( i++, 0UL, outcome.results, NULL, pack ) );
    FD_TEST( fd_pack_microblock_complete( pack, 0UL ) );
  }
  fd_pack_get_block_limits( pack, usage, NULL );
  FD_TEST( usage->block_cost==fit*big_cus );
  make_transaction( i, 1000000U, 500U, 11.0, "R", "B", NULL, NULL );
  FD_TEST( !express( i, 0UL, outcome.results, &result, pack ) );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONVOTE_ADD );
  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, 0UL, 0UL, &outcome );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==1UL );
  fd_pack_end_block( pack );
  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );
  FD_TEST( fd_pack_microblock_complete( pack, 0UL ) );
  fd_pack_end_block( pack );

  /* Microblock count limit (cost limits at the lowest settable values) */
  fd_pack_limits_t limits[1] = { {
    .max_cost_per_block        = FD_PACK_MAX_COST_PER_BLOCK_LOWER_BOUND,
    .max_write_cost_per_acct   = FD_PACK_MAX_WRITE_COST_PER_ACCT_LOWER_BOUND,
    .max_data_bytes_per_block  = MAX_DATA_PER_BLOCK,
    .max_txn_per_microblock    = 1UL,
    .max_microblocks_per_block = 3UL,
    .max_allocated_data_per_block = FD_PACK_MAX_ALLOCATED_DATA_PER_BLOCK,
    .max_v1_account_locks      = MAX_TX_ACCOUNT_LOCKS_V0,
  } };
  fd_pack_set_block_limits( pack, limits );
  for( ulong j=0UL; j<3UL; j++ ) {
    make_transaction( i, 500U, 500U, 11.0, writes[ j ], "B", NULL, NULL );
    FD_TEST( express( i++, 0UL, outcome.results, NULL, pack ) );
    FD_TEST( fd_pack_microblock_complete( pack, 0UL ) );
  }
  make_transaction( i, 500U, 500U, 11.0, "R", "B", NULL, NULL );
  FD_TEST( !express( i, 0UL, outcome.results, &result, pack ) );
  FD_TEST( result==FD_PACK_INSERT_ACCEPT_NONVOTE_ADD );
  FD_TEST( 0UL==fd_pack_schedule_next_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 0UL, ALL, outcome.results ) );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==1UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  fd_pack_end_block( pack );
  schedule_validate_microblock( pack, FD_PACK_TEST_MAX_COST_PER_BLOCK, 1UL, 0UL, 0UL, &outcome );
  FD_TEST( fd_pack_avail_txn_cnt( pack )==0UL );
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
  fd_pack_delete( fd_pack_leave( pack ) );
}

/* A randomized workload of inserts, express dispatches, schedules,
   completions, rebates, expirations, deletes and block ends, with
   every outcome folded into one hash.  The hash pins which transaction
   goes to which bank in which order and with what accounting, so a
   change to the schedule or express paths that keeps behaviour must
   keep it, and one that changes behaviour must update it. */
#define TRACE_STEPS (40000UL)
#define TRACE_BANKS (4UL)
#define TRACE_SIGS  (256UL)

static void
test_schedule_trace( ulong max_txn_per_microblock,
                     ulong expected ) {
  FD_LOG_NOTICE(( "TEST SCHEDULE TRACE (%lu per microblock)", max_txn_per_microblock ));
  fd_rng_t   _trng[1];
  fd_rng_t * trng = fd_rng_join( fd_rng_new( _trng, 0x5EEDU, 0UL ) );
  fd_pack_rebate_sum_t _rebater[1];
  union{ fd_pack_rebate_t rebate[1]; uchar footprint[USHORT_MAX]; } report[1];
  fd_pack_rebate_sum_t * rebater = fd_pack_rebate_sum_join( fd_pack_rebate_sum_new( _rebater, 0x0123456789abcdefUL ) );
  fd_acct_addr_t const * rebate_alt[1] = { NULL };

  /* Pack's own randomness comes from the global rng; make it fixed */
  fd_rng_t * saved_rng = rng;
  rng = trng;
  fd_pack_t * pack = init_all( 256UL, TRACE_BANKS, max_txn_per_microblock, &outcome );
  rng = saved_rng;

  ulong hash = 0UL;
# define TRACE( v ) do { hash = fd_ulong_hash( hash ^ (ulong)(v) ); } while( 0 )

  fd_txn_e_t * results[ TRACE_BANKS ];
  ulong        result_cnt[ TRACE_BANKS ];
  for( ulong b=0UL; b<TRACE_BANKS; b++ ) { results[ b ] = outcome.results + b*FD_PACK_MAX_TXN_PER_BUNDLE; result_cnt[ b ] = 0UL; }
  FD_STATIC_ASSERT( TRACE_BANKS*FD_PACK_MAX_TXN_PER_BUNDLE<=1024UL, results );
  uchar sigs[ TRACE_SIGS ][ FD_TXN_SIGNATURE_SZ ];

  ulong outstanding = 0UL; /* bank b has a microblock out */
  ulong next_i      = 0UL;
  ulong express_cnt = 0UL;
  ulong sched_cnt   = 0UL;
  char  writes[ 4 ], reads[ 4 ];

  for( ulong step=0UL; step<TRACE_STEPS; step++ ) {
    ulong expires_at = step/16UL;
    /* Arrivals come in bursts that fill the pool and lulls that drain it */
    uint  r = fd_rng_uint_roll( trng, 100U );
    if( r<(((step/2000UL)&1UL) ? 12U : 55U) ) { /* a transaction arrives */
      ulong i   = next_i++;
      ulong idx = i%MAX_TEST_TXNS;
      if( FD_UNLIKELY( !fd_rng_uint_roll( trng, 8U ) ) ) make_vote_transaction( idx );
      else {
        ulong wcnt = 1UL+fd_rng_uint_roll( trng, 3U );
        ulong rcnt =     fd_rng_uint_roll( trng, 3U );
        for( ulong k=0UL; k<wcnt; k++ ) writes[ k ] = (char)('0'+fd_rng_uint_roll( trng, 16U ));
        for( ulong k=0UL; k<rcnt; k++ ) reads [ k ] = (char)('0'+8U+fd_rng_uint_roll( trng, 16U ));
        writes[ wcnt ] = '\0'; reads[ rcnt ] = '\0';
        double priority = 1.0 + (double)fd_rng_uint_roll( trng, 12U ) + (double)fd_rng_uint_roll( trng, 100U )/100.0;
        uint   compute  = (1U+fd_rng_uint_roll( trng, 50U ))*1000U;
        make_transaction( idx, compute, 500U, priority, writes, reads, NULL, NULL );
      }
      memcpy( sigs[ i%TRACE_SIGS ], txnp_scratch[ idx ].payload+1UL, FD_TXN_SIGNATURE_SZ );

      fd_txn_e_t * slot = fd_pack_insert_txn_init( pack );
      memcpy( slot->txnp, &txnp_scratch[ idx ], sizeof(fd_txn_p_t) );
      est( slot );
      int express = 0;
      if( (outstanding!=fd_ulong_mask_lsb( TRACE_BANKS )) & !!fd_rng_uint_roll( trng, 2U ) ) {
        ulong b = (ulong)fd_ulong_find_lsb( ~outstanding & fd_ulong_mask_lsb( TRACE_BANKS ) );
        express = fd_pack_insert_txn_fini_express( pack, slot, expires_at, b, results[ b ] );
        if( express ) { outstanding |= 1UL<<b; result_cnt[ b ] = 1UL; express_cnt++; TRACE( 0x10UL|b ); TRACE( i ); }
      }
      if( !express ) {
        ulong deleted;
        int result = fd_pack_insert_txn_fini( pack, slot, expires_at, &deleted );
        TRACE( 0x20UL ); TRACE( (ulong)(long)result ); TRACE( deleted );
      }
    } else if( (r=fd_rng_uint_roll( trng, 100U ))<45U ) { /* schedule to an idle bank */
      if( outstanding==fd_ulong_mask_lsb( TRACE_BANKS ) ) continue;
      ulong b = (ulong)fd_ulong_find_lsb( ~outstanding & fd_ulong_mask_lsb( TRACE_BANKS ) );
      ulong total_cus     = fd_rng_uint_roll( trng, 4U ) ? FD_PACK_TEST_MAX_COST_PER_BLOCK : 30000UL;
      ulong cnt = fd_pack_schedule_next_microblock( pack, total_cus, b, ALL, results[ b ] );
      TRACE( 0x30UL|b ); TRACE( cnt );
      for( ulong k=0UL; k<cnt; k++ ) {
        fd_txn_p_t const * txnp = results[ b ][ k ].txnp;
        TRACE( fd_ulong_load_8( txnp->payload+1UL ) ); TRACE( txnp->payload_sz ); TRACE( txnp->flags );
        TRACE( txnp->pack_cu.requested_exec_plus_acct_data_cus ); TRACE( txnp->pack_cu.non_execution_cus );
      }
      if( cnt ) { outstanding |= 1UL<<b; result_cnt[ b ] = cnt; sched_cnt += cnt; }
    } else if( r<85U ) { /* a bank finishes, sometimes with a rebate */
      if( !outstanding ) continue;
      ulong b = (ulong)fd_ulong_find_lsb( outstanding );
      if( !fd_rng_uint_roll( trng, 3U ) ) {
        for( ulong k=0UL; k<result_cnt[ b ]; k++ ) {
          fd_txn_p_t * txnp = results[ b ][ k ].txnp;
          txnp->flags |= FD_TXN_P_FLAGS_EXECUTE_SUCCESS;
          txnp->execle_cu.rebated_cus = fd_rng_uint_roll( trng, txnp->pack_cu.requested_exec_plus_acct_data_cus+1U );
          fd_pack_rebate_sum_add_txn( rebater, txnp, rebate_alt, 1UL );
          fd_pack_rebate_sum_report( rebater, report->rebate );
          fd_pack_rebate_cus( pack, report->rebate );
          TRACE( 0x40UL ); TRACE( report->rebate->total_cost_rebate );
        }
      }
      TRACE( 0x50UL|b ); TRACE( (ulong)fd_pack_microblock_complete( pack, b ) );
      outstanding &= ~(1UL<<b);
    } else if( r<91U ) { /* expire */
      TRACE( 0x60UL ); TRACE( fd_pack_expire_before( pack, fd_ulong_max( expires_at, 40UL )-40UL ) );
    } else if( r<95U ) { /* delete a recent transaction */
      if( !next_i ) continue;
      ulong i = next_i-1UL-fd_ulong_min( fd_rng_uint_roll( trng, (uint)TRACE_SIGS ), next_i-1UL );
      TRACE( 0x70UL ); TRACE( fd_pack_delete_transaction( pack, (fd_ed25519_sig_t const *)sigs[ i%TRACE_SIGS ] ) );
    } else { /* end of block */
      fd_pack_end_block( pack );
      TRACE( 0x80UL );
      for( ulong b=0UL; b<TRACE_BANKS; b++ ) if( (outstanding>>b) & 1UL ) TRACE( (ulong)fd_pack_microblock_complete( pack, b ) );
      outstanding = 0UL;
    }
    TRACE( fd_pack_avail_txn_cnt( pack ) );
  }
  FD_TEST( !fd_pack_verify( pack, pack_verify_scratch ) );
# undef TRACE

  FD_LOG_NOTICE(( "%lu transactions, %lu express, %lu scheduled, trace hash 0x%016lx", next_i, express_cnt, sched_cnt, hash ));
  FD_TEST( hash==expected );
  fd_pack_delete( fd_pack_leave( pack ) );
  fd_rng_delete( fd_rng_leave( trng ) );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  rng = fd_rng_join( fd_rng_new( _rng, 0U, 0UL ) );
  fd_metrics_register( (ulong *)fd_metrics_new( metrics_scratch, 0UL ) );
  FD_TEST( fd_pack_est_ctx_init( est_ctx, NULL, 0UL, rng ) );

  int extra_benchmark = fd_env_strip_cmdline_contains( &argc, &argv, "--extra-bench" );
  extra_verify = fd_env_strip_cmdline_contains( &argc, &argv, "--extra-verify" );

  test0();
  test1();
  test2();
  test_vote();
  heap_overflow_test();
  test_delete();
  test_expiration();
  test_gap();
  test_limits();
  test_reject_writes_to_sysvars();
  test_copy_out();
  test_reject();
  test_reject_blocklist();
  test_duplicate_sig();
  test_nonce();
  test_bundle_nonce();
  test_pre_rotation_bundles();
  test_pre_rotation_bundle_lifecycle();
  test_pre_rotation_bundle_size_limit();
  test_bundle_ordinal_limit();
  test_next_auction();
  test_express();
  test_schedule_trace( 1UL, 0xd7a9aecf0e589cecUL );
  test_schedule_trace( 4UL, 0xf07be3f1669c0cbfUL );
  if( extra_benchmark ) {
    performance_test( extra_benchmark );
    performance_test2();
    performance_end_block();
    performance_expire();
  }

  fd_rng_delete( fd_rng_leave( rng ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
