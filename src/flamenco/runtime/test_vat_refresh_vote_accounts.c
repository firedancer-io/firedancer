/* Test post-VAT (SIMD-0357) epoch-boundary behavior.  The runtime always
   filters to eligible V4+BLS vote accounts and uses vote stakes for
   historical stake and commission calculations. */

#define _GNU_SOURCE
#include "fd_runtime.h"
#include "fd_runtime_stack_tmpl.h"
#include "fd_bank.h"
#include "fd_system_ids.h"
#include "program/fd_vote_program.h"
#include "program/vote/fd_vote_codec_tmpl.h"
#include "program/vote/fd_vote_state_versioned.h"
#include "sysvar/fd_sysvar_rent.h"
#include "sysvar/fd_sysvar_epoch_schedule.h"
#include "sysvar/fd_sysvar_stake_history.h"
#include "sysvar/fd_sysvar_clock.h"
#include "../accdb/fd_accdb.h"
#include "../accdb/fd_accdb_shmem.h"
#include "../accdb/fd_accdb_cache.h"
#include "../features/fd_features.h"
#include "../stakes/fd_stake_types.h"
#include "../stakes/fd_vote_stakes.h"
#include "../stakes/fd_stakes.h"
#include "../rewards/fd_epoch_inflation_account.h"

#include <sys/mman.h>
#include <unistd.h>
#include <errno.h>

#define SENTINEL ((fd_accdb_fork_id_t){ .val = USHORT_MAX })

/* Tiny runtime stack: 2 RAM accumulator entries (rest spill to a memfd)
   and a 1-delegation points window. */
static int tiny_stack = 0;

static fd_validator_location_t const LOC_FRA = { 4051542, 618526, 4870645 };
static fd_validator_location_t const no_loc  = {0};
static fd_validator_location_t const * voter0_location = &LOC_FRA;

#define TEST_SLOTS_PER_EPOCH (12UL)
#define TEST_VAT_EPOCH       (3UL)

#define GENESIS_CREATION_TIME (1700000000L)

#define VOTE_ACCOUNT_LAMPORTS (100000000000UL) /* covers rent and VAT */
#define BASE_STAKE            (1000000000UL)
#define WHALE_STAKE           (5UL*BASE_STAKE)

/* Voter layout:
     0,1 -> V4 + BLS, BASE_STAKE   (VAT-eligible)
     2   -> V4 no BLS, WHALE_STAKE (VAT-filtered) */
#define NUM_VOTERS       (3UL)
#define NUM_VAT_ELIGIBLE (2UL)

struct test_env {
  fd_wksp_t *          wksp;
  ulong                tag;
  fd_banks_t *         banks;
  fd_bank_t *          bank;
  fd_accdb_t *         accdb;
  void *               accdb_shmem;
  void *               accdb_join;
  int                  accdb_fd;
  int                  stake_accum_fd;
  fd_runtime_stack_t * runtime_stack;
};
typedef struct test_env test_env_t;

static fd_pubkey_t vote_key ( ulong i ) { return (fd_pubkey_t){ .ul[0] = 0x100UL + i }; }
static fd_pubkey_t stake_key( ulong i ) { return (fd_pubkey_t){ .ul[0] = 0x200UL + i }; }

/* Which voters carry a BLS pubkey (VAT-eligible).  Default: the first
   NUM_VAT_ELIGIBLE.  bls_mask lets a test override per-voter (bit i set
   -> voter i has a BLS pubkey), so the "whale" can be made VAT-eligible
   for the invalidate/revalidate scenario. */
static int  bls_mask_override = 0;   /* 0 -> use default rule */
static uint bls_mask_bits     = 0u;

static int    voter_has_bls( ulong i ) { return bls_mask_override ? !!( bls_mask_bits & (1u<<i) ) : ( i<NUM_VAT_ELIGIBLE ); }

/* SIMD-0123 fields the fixture builder writes into voter 0's account;
   the defaults unless a test sets them. */
static ushort voter0_block_revenue_bps = FD_VOTE_DEFAULT_BLOCK_REVENUE_COMMISSION_BPS;
static ulong  voter0_pending_rewards   = 0UL;
static int    voter0_is_v5             = 0;
static ushort voter_commission( ulong i ) { return (ushort)(100U*(i+1U)); }

/* Per-voter base stake (whale dominates).  Each voter's delegated stake
   for a given epoch is this base plus a distinct per-epoch bump, so the
   stake snapshot referenced by each consumer (t-1 for vote stakes /
   total_epoch_stake) is unique per epoch and any mix-up between
   snapshots is observable.

   The bump is deliberately small relative to the stakes so it never
   reorders the whale below the small voters. */
static ulong  voter_base_stake( ulong i ) { return ( i==NUM_VOTERS-1UL ) ? WHALE_STAKE : BASE_STAKE; }
#define STAKE_EPOCH_BUMP (1000000UL) /* 0.001 SOL per epoch, << BASE_STAKE */
static ulong  stake_for_epoch( ulong i, ulong epoch ) { return voter_base_stake( i ) + epoch*STAKE_EPOCH_BUMP; }

/* Genesis stake used to seed the root vote-stakes sets before the first
   boundary.  Treated as "epoch 0" stake. */
static ulong  voter_stake( ulong i ) { return stake_for_epoch( i, 0UL ); }

/* ---------------------------------------------------------------- */
/* sysvar / bank setup                                              */
/* ---------------------------------------------------------------- */

static void
init_rent_sysvar( test_env_t * env ) {
  fd_rent_t rent = { .lamports_per_uint8_year = 3480UL, .exemption_threshold = 2.0, .burn_percent = 50 };
  env->bank->f.rent = rent;
  fd_sysvar_rent_write( env->bank, env->accdb, NULL, &rent );
}

static void
init_epoch_schedule_sysvar( test_env_t * env ) {
  fd_epoch_schedule_t epoch_schedule = {
    .slots_per_epoch             = TEST_SLOTS_PER_EPOCH,
    .leader_schedule_slot_offset = TEST_SLOTS_PER_EPOCH,
    .warmup                      = 0,
    .first_normal_epoch          = 0UL,
    .first_normal_slot           = 0UL
  };
  env->bank->f.epoch_schedule = epoch_schedule;
  fd_sysvar_epoch_schedule_write( env->bank, env->accdb, NULL, &epoch_schedule );
}

static void
init_epoch_inflation_account( test_env_t * env ) {
  fd_epoch_inflation_account_state_t state = { .current = {
    .slots_per_epoch = TEST_SLOTS_PER_EPOCH,
    .epoch           = fd_slot_to_epoch( &env->bank->f.epoch_schedule, env->bank->f.slot, NULL ) } };
  fd_epoch_inflation_account_write( env->bank, env->accdb, NULL, &state );
}

static void
init_blockhash_queue( test_env_t * env ) {
  fd_blockhash_queues_t * bhqs = fd_bank_blockhash_queues( env->bank );
  fd_blockhash_queues_reset( bhqs );
  env->bank->blockhash_queues_fork_id = fd_blockhash_queues_init( bhqs );
  fd_hash_t dummy_hash = {0};
  fd_memset( dummy_hash.uc, 0xAB, FD_HASH_FOOTPRINT );
  fd_blockhash_queues_insert( bhqs, env->bank->blockhash_queues_fork_id, &dummy_hash, 0UL );
}

/* ---------------------------------------------------------------- */
/* account helpers                                                  */
/* ---------------------------------------------------------------- */

/* Mint (or overwrite) a V4 vote account.  has_bls controls whether a
   BLS pubkey is present (VAT eligibility). */
static void
put_vote_account_v4( test_env_t *        env,
                     fd_pubkey_t const * vote_account,
                     fd_pubkey_t const * node_pubkey,
                     ushort              commission_bps,
                     ulong               lamports,
                     int                 has_bls ) {
  uchar vote_state_data[ FD_VOTE_STATE_V4_SZ ] = {0};

  fd_vote_state_versioned_t versioned[1];
  FD_TEST( fd_vote_state_versioned_new( versioned, fd_vote_state_versioned_enum_v4 ) );

  fd_vote_state_v4_t * vs = &versioned->v4;
  vs->node_pubkey                      = *node_pubkey;
  vs->authorized_withdrawer            = *node_pubkey;
  vs->inflation_rewards_collector      = *vote_account;
  vs->block_revenue_collector          = *node_pubkey;
  vs->inflation_rewards_commission_bps = commission_bps;
  if( fd_pubkey_eq( vote_account, &(fd_pubkey_t){ .ul[0] = 0x100UL } ) ) { /* voter 0 */
    vs->block_revenue_commission_bps = voter0_block_revenue_bps;
    vs->pending_delegator_rewards    = voter0_pending_rewards;
  }
  vs->has_bls_pubkey_compressed        = (uchar)( !!has_bls );
  if( has_bls ) fd_memset( vs->bls_pubkey_compressed, 0xBB, FD_BLS_PUBKEY_COMPRESSED_SZ );

  fd_vote_authorized_voter_t * voter = fd_vote_authorized_voters_pool_ele_acquire( vs->authorized_voters.pool );
  fd_memset( voter, 0, sizeof(fd_vote_authorized_voter_t) );
  voter->epoch  = 0UL;
  voter->pubkey = *node_pubkey;
  voter->prio   = node_pubkey->uc[0];
  fd_vote_authorized_voters_treap_ele_insert( vs->authorized_voters.treap, voter, vs->authorized_voters.pool );

  int v5 = voter0_is_v5 && fd_pubkey_eq( vote_account, &(fd_pubkey_t){ .ul[ 0 ] = 0x100UL } );
  if( v5 ) {
    FD_TEST( !fd_vsv_try_convert_to_v5( versioned, env->bank->f.epoch ) );
    versioned->v5.location = LOC_FRA;
  }

  FD_TEST( !fd_vote_state_versioned_serialize( versioned, vote_state_data, sizeof(vote_state_data) ) );
  if( v5 ) fd_vote_account_v5( vote_state_data )->location = *voter0_location;

  fd_acc_t acc = fd_accdb_write_one( env->accdb, env->bank->accdb_fork_id, vote_account->uc );
  acc.lamports   = lamports;
  acc.executable = 0;
  fd_memcpy( acc.owner, fd_solana_vote_program_id.key, sizeof(fd_pubkey_t) );
  acc.data_len   = fd_ulong_if( v5, FD_VOTE_STATE_V5_SZ, sizeof(vote_state_data) );
  fd_memcpy( acc.data, vote_state_data, acc.data_len );
  acc.commit     = 1;
  fd_accdb_unwrite_one( env->accdb, &acc );
}

static void
add_delegated_stake_account( test_env_t *        env,
                             fd_pubkey_t const * stake_account,
                             fd_pubkey_t const * vote_account,
                             ulong               stake ) {
  fd_acc_t acc = fd_accdb_write_one( env->accdb, env->bank->accdb_fork_id, stake_account->uc );
  acc.lamports   = stake + VOTE_ACCOUNT_LAMPORTS;
  acc.executable = 0;
  fd_memcpy( acc.owner, fd_solana_stake_program_id.key, sizeof(fd_pubkey_t) );
  acc.data_len   = FD_STAKE_STATE_SZ;
  FD_STORE( fd_stake_state_t, acc.data, ((fd_stake_state_t) {
    .stake_type = FD_STAKE_STATE_STAKE,
    .stake = {
      .meta = { .staker = *stake_account, .withdrawer = *stake_account },
      .stake = {
        .delegation = {
          .voter_pubkey         = *vote_account,
          .stake                = stake,
          .activation_epoch     = 0UL,
          .deactivation_epoch   = (ulong)-1,
          .warmup_cooldown_rate = 0.25
        }
      }
    }
  }) );
  acc.commit     = 1;
  fd_accdb_unwrite_one( env->accdb, &acc );
}

static void
add_bank_stake_delegation_entry( test_env_t *        env,
                                 fd_pubkey_t const * stake_account,
                                 fd_pubkey_t const * vote_account,
                                 ulong               stake ) {
  fd_stake_delegations_t * stake_delegations = fd_bank_stake_delegations_modify( env->bank );
  fd_stake_delegations_fork_update( stake_delegations,
                                    env->bank->stake_delegations_fork_id, 0UL,
                                    stake_account, vote_account,
                                    stake, 0UL, ULONG_MAX, 0UL,
                                    stake + VOTE_ACCOUNT_LAMPORTS,
                                    (uint)FD_STAKE_STATE_SZ );
}

static void
add_feature_account( test_env_t * env, fd_feature_id_t const * id, ulong activation_slot ) {
  fd_feature_t feature = { .is_active = 1, .activation_slot = activation_slot };
  uchar feature_data[ sizeof(fd_feature_t) ];
  fd_memcpy( feature_data, &feature, sizeof(feature) );
  fd_acc_t acc = fd_accdb_write_one( env->accdb, env->bank->accdb_fork_id, id->id.uc );
  acc.lamports   = 1UL;
  acc.executable = 0;
  fd_memcpy( acc.owner, fd_solana_feature_program_id.key, sizeof(fd_pubkey_t) );
  acc.data_len   = sizeof(feature_data);
  fd_memcpy( acc.data, feature_data, sizeof(feature_data) );
  acc.commit     = 1;
  fd_accdb_unwrite_one( env->accdb, &acc );
}

static void
enable_feature( test_env_t * env, ulong byte_offset, ulong activation_slot ) {
  for( fd_feature_id_t const * id = fd_feature_iter_init(); !fd_feature_iter_done( id ); id = fd_feature_iter_next( id ) ) {
    if( id->index == (byte_offset>>3) ) { add_feature_account( env, id, activation_slot ); return; }
  }
  FD_LOG_ERR(( "feature id not found" ));
}

static void
enable_feature_pending( test_env_t * env, ulong byte_offset ) {
  for( fd_feature_id_t const * id = fd_feature_iter_init(); !fd_feature_iter_done( id ); id = fd_feature_iter_next( id ) ) {
    if( id->index != (byte_offset>>3) ) continue;
    fd_feature_t feature = { .is_active = 0, .activation_slot = 0UL };
    fd_acc_t acc = fd_accdb_write_one( env->accdb, env->bank->accdb_fork_id, id->id.uc );
    acc.lamports   = 1UL;
    acc.executable = 0;
    fd_memcpy( acc.owner, fd_solana_feature_program_id.key, sizeof(fd_pubkey_t) );
    acc.data_len   = sizeof(fd_feature_t);
    fd_memcpy( acc.data, &feature, sizeof(fd_feature_t) );
    acc.commit     = 1;
    fd_accdb_unwrite_one( env->accdb, &acc );
    return;
  }
  FD_LOG_ERR(( "feature id not found" ));
}

/* Prep state for the upcoming epoch `for_epoch`, written into the
   current (still un-rooted) slot so the next boundary refresh sees it:
     - rewrite each voter's vote account, and
     - set each voter's delegated stake (account + cache) to the
       per-epoch value.  This becomes the t-1 effective stake for the
       boundary into for_epoch. */
static void
prep_votes( test_env_t * env, ulong for_epoch ) {
  for( ulong i=0UL; i<NUM_VOTERS; i++ ) {
    fd_pubkey_t v = vote_key( i );
    fd_pubkey_t s = stake_key( i );
    ulong       stake = stake_for_epoch( i, for_epoch );
    put_vote_account_v4( env, &v, &v, voter_commission( i ), VOTE_ACCOUNT_LAMPORTS,
                         voter_has_bls( i ) );
    add_delegated_stake_account    ( env, &s, &v, stake );
    add_bank_stake_delegation_entry( env, &s, &v, stake );
  }
}

/* Flip a vote account's owner to the system program, which makes it fail
   fd_vsv_is_correct_size_owner_and_init() exactly as if the account had
   been closed and recreated as a non-vote account.  This invalidates it
   in vote stakes.  Setting `valid` restores the vote-program owner. */
static void
set_vote_account_owner_valid( test_env_t * env, ulong i, int valid ) {
  fd_pubkey_t v = vote_key( i );
  /* Open the existing account; write_one returns its current fields, so
     lamports/data are preserved and we only overwrite the owner. */
  fd_acc_t acc = fd_accdb_write_one( env->accdb, env->bank->accdb_fork_id, v.uc );
  fd_memcpy( acc.owner,
             valid ? fd_solana_vote_program_id.key : fd_solana_system_program_id.key,
             sizeof(fd_pubkey_t) );
  acc.commit = 1;
  fd_accdb_unwrite_one( env->accdb, &acc );
}

/* Replace voter i's vote account with a system-owned account of the
   max account size, as if it had been closed and recreated. */
static void
recreate_vote_account_oversized( test_env_t * env, ulong i ) {
  fd_pubkey_t v = vote_key( i );
  fd_acc_t acc = fd_accdb_write_one( env->accdb, env->bank->accdb_fork_id, v.uc );
  fd_memcpy( acc.owner, fd_solana_system_program_id.key, sizeof(fd_pubkey_t) );
  acc.data_len = FD_RUNTIME_ACC_SZ_MAX;
  fd_memset( acc.data, 0, FD_RUNTIME_ACC_SZ_MAX );
  acc.commit   = 1;
  fd_accdb_unwrite_one( env->accdb, &acc );
}

/* ---------------------------------------------------------------- */
/* env lifecycle                                                    */
/* ---------------------------------------------------------------- */

/* The new accdb dispatches advance_root/purge work to a background
   thread (T2) and attach_child spins (wait_cmd) until that work
   completes.  This test is single-threaded, so pump the background work
   on the calling thread after each command-issuing op. */
static void
drain_background( fd_accdb_t * accdb ) {
  int charge_busy = 0;
  fd_accdb_background( accdb, &charge_busy );
}

static test_env_t *
test_env_create( test_env_t * env, fd_wksp_t * wksp ) {
  fd_memset( env, 0, sizeof(test_env_t) );
  env->wksp = wksp;
  env->tag  = 1UL;

  ulong const max_total_banks = 8UL;

  /* accdb sizing -- kept small; this is a unit test. */
  ulong const accdb_max_accounts   = 1024UL;
  ulong const accdb_max_live_slots = 16UL;
  ulong const accdb_writes_per_slot = 256UL;
  ulong const accdb_partition_cnt  = 8UL;
  ulong const accdb_partition_sz   = 1UL<<26UL; /* 64 MiB */
  ulong const accdb_cache_footprint   = 256UL<<20UL; /* 256 MiB, no evictions */
  ulong const accdb_cache_min_reserved = 16UL;        /* fd_accdb_cache_min_reserved( 0 ) needs a >2 GiB cache */
  ulong const accdb_joiner_cnt     = 1UL;

  ulong accdb_shmem_sz = fd_accdb_shmem_footprint( accdb_max_accounts, accdb_max_live_slots,
                                                   accdb_writes_per_slot, accdb_partition_cnt,
                                                   accdb_cache_footprint, accdb_cache_min_reserved,
                                                   accdb_joiner_cnt, 0UL, 0UL );
  ulong accdb_join_sz  = fd_accdb_footprint( accdb_max_live_slots, 1 );

  env->accdb_shmem = fd_wksp_alloc_laddr( wksp, fd_accdb_shmem_align(), accdb_shmem_sz, env->tag );
  FD_TEST( env->accdb_shmem );
  env->accdb_join  = fd_wksp_alloc_laddr( wksp, fd_accdb_align(), accdb_join_sz, env->tag );
  FD_TEST( env->accdb_join );

  env->accdb_fd = memfd_create( "vat_test", 0 );
  if( FD_UNLIKELY( env->accdb_fd<0 ) ) FD_LOG_ERR(( "memfd_create failed (%i-%s)", errno, fd_io_strerror( errno ) ));

  fd_accdb_shmem_t * shmem = fd_accdb_shmem_join(
      fd_accdb_shmem_new( env->accdb_shmem, accdb_max_accounts, accdb_max_live_slots,
                          accdb_writes_per_slot, accdb_partition_cnt, accdb_partition_sz,
                          accdb_cache_footprint, accdb_cache_min_reserved, 0, 42UL, accdb_joiner_cnt, 0UL, 0UL ) );
  FD_TEST( shmem );
  env->accdb = fd_accdb_join( fd_accdb_new( env->accdb_join, shmem, env->accdb_fd, -1, 0UL, NULL, NULL, 0UL, 1, -1, -1, NULL ) );
  FD_TEST( env->accdb );

  void * banks_mem = fd_wksp_alloc_laddr( wksp, fd_banks_align(), fd_banks_footprint( max_total_banks, 8UL, 2048UL, 2048UL, 2048UL ), env->tag );
  FD_TEST( banks_mem );
  env->banks = fd_banks_join( fd_banks_new( banks_mem, FD_STAKE_DELEGATIONS_FD, max_total_banks, 8UL, 2048UL, 2048UL, 32768UL, 2048UL, 0, 8888UL ) );
  FD_TEST( env->banks );

  env->bank = fd_banks_init_bank( env->banks );
  FD_TEST( env->bank );
  env->bank->f.slot                    = 1UL;
  env->bank->f.epoch                   = 1UL;
  env->bank->f.genesis_creation_time   = (ulong)GENESIS_CREATION_TIME;
  env->bank->f.slot_params             = FD_SLOT_PARAMS_400MS;
  env->bank->f.slot_params_default     = FD_SLOT_PARAMS_400MS;
  env->bank->f.ticks_per_slot          = 64UL;
  /* Covers the accounts written below outside capitalization tracking */
  env->bank->f.capitalization          = 1UL<<62;

  ulong accum_ram  = tiny_stack ? 2UL : 2048UL;
  ulong points_win = tiny_stack ? 1UL : 2048UL;
  env->stake_accum_fd = tiny_stack ? memfd_create( "vat_stake_accum", 0 ) : -1;
  if( tiny_stack ) FD_TEST( env->stake_accum_fd>=0 );
  env->runtime_stack = fd_wksp_alloc_laddr( wksp, fd_runtime_stack_align(), fd_runtime_stack_footprint( 2048UL, accum_ram, points_win ), env->tag );
  FD_TEST( env->runtime_stack );
  FD_TEST( fd_runtime_stack_join( fd_runtime_stack_new( env->runtime_stack, 2048UL, accum_ram, points_win, env->stake_accum_fd, 64UL, 999UL ) ) );

  env->bank->accdb_fork_id = fd_accdb_attach_child( env->accdb, SENTINEL );

  init_rent_sysvar( env );
  init_epoch_schedule_sysvar( env );
  init_epoch_inflation_account( env );
  fd_sysvar_stake_history_init( env->bank, env->accdb, NULL );
  fd_sysvar_clock_init( env->bank, env->accdb, NULL );
  init_blockhash_queue( env );

  fd_vote_stakes_t * vote_stakes = fd_bank_vote_stakes( env->bank );
  fd_vote_stakes_reset( vote_stakes );
  env->bank->vote_stakes_fork_id = fd_vote_stakes_init( vote_stakes, env->bank->f.epoch );
  ushort fork_id = env->bank->vote_stakes_fork_id;

  fd_stake_delegations_t * stake_delegations = fd_bank_stake_delegations_modify( env->bank );
  env->bank->stake_delegations_fork_id = fd_stake_delegations_new_fork( stake_delegations, USHORT_MAX );

  for( ulong i=0UL; i<NUM_VOTERS; i++ ) {
    fd_pubkey_t v = vote_key( i );
    fd_pubkey_t s = stake_key( i );
    ushort      commission = voter_commission( i );
    ulong       stake      = voter_stake( i );
    put_vote_account_v4( env, &v, &v, commission, VOTE_ACCOUNT_LAMPORTS,
                         voter_has_bls( i ) );
    if( voter_has_bls( i ) ) {
      /* Match the 0xBB key pattern put_vote_account_v4 writes into the
         account data. */
      uchar bls[ FD_BLS_PUBKEY_COMPRESSED_SZ ];
      fd_memset( bls, 0xBB, sizeof(bls) );
      fd_vote_stakes_snap_insert_t_1( vote_stakes, fork_id, &v, &v, stake, commission, bls, FD_VOTE_DEFAULT_BLOCK_REVENUE_COMMISSION_BPS, 0UL, NULL, NULL, &no_loc );
      fd_vote_stakes_snap_insert_t_2( vote_stakes, fork_id, &v, &v, stake, commission, bls, FD_VOTE_DEFAULT_BLOCK_REVENUE_COMMISSION_BPS, 0UL, NULL, NULL, &no_loc );
      fd_vote_stakes_update_state( vote_stakes, fork_id, &v, 1 );
    }
    add_delegated_stake_account     ( env, &s, &v, stake );
    add_bank_stake_delegation_entry ( env, &s, &v, stake );
  }

  fd_features_t features = {0};
  fd_features_disable_all( &features );
  env->bank->f.features = features;

  enable_feature( env, offsetof( fd_features_t, delay_commission_updates ),        0UL );
  enable_feature( env, offsetof( fd_features_t, commission_rate_in_basis_points ), 0UL );

  /* The fork created by attach_child(SENTINEL) is already the root; it
     must not be advance_root'd (its parent is the sentinel, not a prior
     root).  Genesis state is written directly onto it above. */
  return env;
}

static void
test_env_destroy( test_env_t * env ) {
  fd_wksp_free_laddr( env->runtime_stack );
  fd_wksp_free_laddr( env->banks );
  fd_wksp_free_laddr( env->accdb_join );
  fd_wksp_free_laddr( env->accdb_shmem );
  if( FD_LIKELY( env->accdb_fd>=0 ) ) close( env->accdb_fd );
  if( env->stake_accum_fd>=0 ) close( env->stake_accum_fd );
  fd_memset( env, 0, sizeof(test_env_t) );
}

/* ---------------------------------------------------------------- */
/* epoch stepping + inspection                                      */
/* ---------------------------------------------------------------- */

/* Optional owner-flip applied inside step_slot (in the same un-rooted
   xid as prep_votes) when flip_i>=0. */
static long flip_i_pending     = -1L;
static int  flip_valid_pending = 0;

/* Optional oversized recreation applied inside step_slot, after the
   vote prep, when recreate_i_pending>=0. */
static long recreate_i_pending = -1L;

/* Advance one slot.  If prep_epoch!=0, (re)write the voters' state for
   that epoch into this slot's (still un-rooted) xid so it is visible to
   the next slot's epoch-boundary refresh.  Any pending owner
   flip is applied in the same xid, after the vote prep. */
static void
step_slot( test_env_t * env, ulong prep_epoch ) {
  fd_bank_t * parent_bank = env->bank;
  ulong parent_slot       = parent_bank->f.slot;
  ulong slot              = parent_slot + 1UL;

  FD_TEST( parent_bank->state==FD_BANK_STATE_FROZEN );
  ulong new_bank_idx = fd_banks_new_bank( env->banks, parent_bank->idx, 0L, 0 )->idx;
  fd_bank_t * new_bank = fd_banks_clone_from_parent( env->banks, new_bank_idx );
  FD_TEST( new_bank );

  new_bank->f.slot        = slot;
  new_bank->f.parent_slot = parent_slot;
  new_bank->f.epoch       = fd_slot_to_epoch( &new_bank->f.epoch_schedule, slot, NULL );

  new_bank->accdb_fork_id = fd_accdb_attach_child( env->accdb, parent_bank->accdb_fork_id );

  env->bank = new_bank;

  int is_epoch_boundary = 0;
  fd_runtime_block_execute_prepare( env->banks, env->bank, env->accdb, env->runtime_stack, NULL, &is_epoch_boundary );

  if( prep_epoch ) prep_votes( env, prep_epoch );
  if( flip_i_pending>=0L ) {
    set_vote_account_owner_valid( env, (ulong)flip_i_pending, flip_valid_pending );
    flip_i_pending = -1L;
  }
  if( recreate_i_pending>=0L ) {
    recreate_vote_account_oversized( env, (ulong)recreate_i_pending );
    recreate_i_pending = -1L;
  }

  fd_banks_mark_bank_frozen( new_bank );
  uchar              stake_history_data[ FD_SYSVAR_STAKE_HISTORY_BINCODE_SZ ];
  fd_stake_history_t stake_history_[1];
  fd_stake_history_t const * stake_history = fd_sysvar_stake_history_read( env->accdb, new_bank->accdb_fork_id, stake_history_data, stake_history_ );
  fd_accdb_advance_root( env->accdb, new_bank->accdb_fork_id );
  drain_background( env->accdb );
  fd_banks_advance_root( env->banks, new_bank_idx, stake_history );
}

static ulong
vote_stakes_t1_cnt( fd_bank_t * bank ) {
  return fd_vote_stakes_cnt_t_1( fd_bank_vote_stakes( bank ), bank->vote_stakes_fork_id );
}

/* Advance to the first slot of epoch E.  Voters' state is primed for E
   at the last slot of E-1 so that the boundary refresh sees it. */
static void
advance_into_epoch( test_env_t * env, ulong epoch ) {
  ulong boundary = epoch*TEST_SLOTS_PER_EPOCH;          /* first slot of E   */
  while( env->bank->f.slot < boundary-2UL ) step_slot( env, 0UL );
  step_slot( env, epoch );   /* last slot of E-1: prep votes for E */
  step_slot( env, 0UL );     /* boundary slot of E (refresh seeds t-2 vote stakes) */
  FD_TEST( env->bank->f.epoch==epoch );
  FD_TEST( env->bank->f.slot==boundary );
}

/* Like advance_into_epoch, but additionally flips voter `flip_i`'s
   validity (vote-program owner) at the last slot of E-1, before the
   epoch-E boundary refresh runs.  This models a vote account being
   closed/recreated as a non-vote account (set_valid=0) or restored
   (set_valid=1) right before the boundary. */
static void
advance_into_epoch_flip( test_env_t * env, ulong epoch, ulong flip_i, int set_valid ) {
  ulong boundary = epoch*TEST_SLOTS_PER_EPOCH;
  while( env->bank->f.slot < boundary-2UL ) step_slot( env, 0UL );

  /* Last slot of E-1: prep votes for E and (in the same un-rooted xid,
     after the vote prep) flip the chosen voter's owner. */
  flip_i_pending     = (long)flip_i;
  flip_valid_pending = set_valid;
  step_slot( env, epoch );

  step_slot( env, 0UL );     /* boundary slot of E (refresh sees the flip) */
  FD_TEST( env->bank->f.epoch==epoch );
  FD_TEST( env->bank->f.slot==boundary );
}

/* ---------------------------------------------------------------- */
/* tests                                                            */
/* ---------------------------------------------------------------- */

/* Sum of the VAT-eligible t-1 effective stakes. */
static ulong
expected_total_epoch_stake( ulong epoch ) {
  ulong sum = 0UL;
  for( ulong i=0UL; i<NUM_VOTERS; i++ )
    if( voter_has_bls( i ) ) sum += stake_for_epoch( i, epoch );
  return sum;
}

static void
test_vat_path_unconditional( fd_wksp_t * wksp ) {
  test_env_t env[1];
  test_env_create( env, wksp );

  /* The runtime only supports post-VAT banks. */
  ulong const epoch = TEST_VAT_EPOCH-1UL;
  voter0_block_revenue_bps = 2500U;
  voter0_pending_rewards   = 777UL;
  advance_into_epoch( env, epoch );
  voter0_block_revenue_bps = FD_VOTE_DEFAULT_BLOCK_REVENUE_COMMISSION_BPS;
  voter0_pending_rewards   = 0UL;
  FD_TEST( vote_stakes_t1_cnt( env->bank )==NUM_VAT_ELIGIBLE );
  for( ulong i=0UL; i<NUM_VOTERS; i++ ) {
    fd_pubkey_t v = vote_key( i );
    fd_vote_stakes_ele_t q[1];
    int found = fd_vote_stakes_query_t_1( fd_bank_vote_stakes( env->bank ), env->bank->vote_stakes_fork_id, &v, q );
    FD_TEST( found==voter_has_bls( i ) );
    if( found ) FD_TEST( q->stake==stake_for_epoch( i, epoch ) );
    if( found ) {
      /* The boundary refresh carries the SIMD-0123 fields of the
         account image into the t-1 entry. */
      ushort block_bps = q->block_revenue_commission_bps;
      ulong  pending   = q->pending_delegator_rewards;
      fd_acc_t ro = fd_accdb_read_one( env->accdb, env->bank->accdb_fork_id, v.uc );
      ushort acc_bps; ulong acc_pending;
      FD_TEST( !fd_vote_account_block_revenue_commission_bps( ro.data, ro.data_len, &acc_bps ) );
      FD_TEST( !fd_vote_account_pending_delegator_rewards( ro.data, ro.data_len, &acc_pending ) );
      fd_accdb_unread_one( env->accdb, &ro );
      FD_TEST( block_bps==acc_bps && pending==acc_pending );
      if( i==0UL ) FD_TEST( block_bps==2500U && pending==777UL );
    }
  }
  FD_TEST( env->bank->f.total_epoch_stake==expected_total_epoch_stake( epoch ) );

  test_env_destroy( env );
}

static void
test_vat_path_v5_voter( fd_wksp_t * wksp ) {
  voter0_is_v5 = 1;
  test_env_t env[1];
  test_env_create( env, wksp );

  ulong const epoch = TEST_VAT_EPOCH-1UL;
  voter0_block_revenue_bps = 2500U;
  voter0_pending_rewards   = 777UL;
  advance_into_epoch( env, epoch );
  voter0_block_revenue_bps = FD_VOTE_DEFAULT_BLOCK_REVENUE_COMMISSION_BPS;
  voter0_pending_rewards   = 0UL;

  fd_pubkey_t v = vote_key( 0UL );
  fd_acc_t ro = fd_accdb_read_one( env->accdb, env->bank->accdb_fork_id, v.uc );
  FD_TEST( FD_LOAD( uint, ro.data )==fd_vote_state_versioned_enum_v5 && ro.data_len==FD_VOTE_STATE_V5_SZ );
  ulong burn = fd_slot_params_at_slot( env->bank, env->bank->f.slot ).vat_to_burn_per_epoch;
  ulong min5 = fd_rent_exempt_minimum_balance( &env->bank->f.rent, FD_VOTE_STATE_V5_SZ ) + burn;
  FD_TEST(  fd_stakes_vote_account_is_admissible( env->bank, min5,     ro.owner, ro.data, ro.data_len ) );
  FD_TEST( !fd_stakes_vote_account_is_admissible( env->bank, min5-1UL, ro.owner, ro.data, ro.data_len ) );
  fd_accdb_unread_one( env->accdb, &ro );

  fd_pubkey_t v1 = vote_key( 1UL );
  ro = fd_accdb_read_one( env->accdb, env->bank->accdb_fork_id, v1.uc );
  FD_TEST( FD_LOAD( uint, ro.data )==fd_vote_state_versioned_enum_v4 && ro.data_len==FD_VOTE_STATE_V4_SZ );
  ulong min4 = fd_rent_exempt_minimum_balance( &env->bank->f.rent, FD_VOTE_STATE_V4_SZ ) + burn;
  FD_TEST( min4>min5 );
  FD_TEST(  fd_stakes_vote_account_is_admissible( env->bank, min4,     ro.owner, ro.data, ro.data_len ) );
  FD_TEST( !fd_stakes_vote_account_is_admissible( env->bank, min4-1UL, ro.owner, ro.data, ro.data_len ) );
  fd_accdb_unread_one( env->accdb, &ro );

  FD_TEST( vote_stakes_t1_cnt( env->bank )==NUM_VAT_ELIGIBLE );
  fd_vote_stakes_ele_t q[1];
  FD_TEST( fd_vote_stakes_query_t_1( fd_bank_vote_stakes( env->bank ), env->bank->vote_stakes_fork_id, &v, q ) );
  FD_TEST( q->stake==stake_for_epoch( 0UL, epoch ) );
  FD_TEST( q->commission==voter_commission( 0UL ) );
  FD_TEST( q->block_revenue_commission_bps==2500U && q->pending_delegator_rewards==777UL );
  FD_TEST( q->bls_key[ 0 ]==0xBB );
  FD_TEST( env->bank->f.total_epoch_stake==expected_total_epoch_stake( epoch ) );

  test_env_destroy( env );
  voter0_is_v5 = 0;
}

static void
test_enforce_registration_from_genesis( fd_wksp_t * wksp ) {
  voter0_is_v5 = 1;
  test_env_t env[1];
  test_env_create( env, wksp );
  enable_feature( env, offsetof( fd_features_t, enforce_validator_location_registration ), 0UL );

  ulong const epoch = TEST_VAT_EPOCH-1UL;
  advance_into_epoch( env, epoch );

  FD_TEST( vote_stakes_t1_cnt( env->bank )==1UL );
  for( ulong i=0UL; i<NUM_VOTERS; i++ ) {
    fd_pubkey_t v = vote_key( i );
    FD_TEST( fd_vote_stakes_query_t_1( fd_bank_vote_stakes( env->bank ), env->bank->vote_stakes_fork_id, &v, NULL )==( i==0UL ) );
  }
  FD_TEST( env->bank->f.total_epoch_stake==stake_for_epoch( 0UL, epoch ) );

  test_env_destroy( env );
  voter0_is_v5 = 0;
}

static void
test_enforce_registration_activates_at_boundary( fd_wksp_t * wksp ) {
  voter0_is_v5 = 1;
  test_env_t env[1];
  test_env_create( env, wksp );

  fd_pubkey_t v0 = vote_key( 0UL );
  fd_pubkey_t v1 = vote_key( 1UL );

  advance_into_epoch( env, 1UL );
  FD_TEST( !FD_FEATURE_ACTIVE_BANK( env->bank, enforce_validator_location_registration ) );
  FD_TEST( vote_stakes_t1_cnt( env->bank )==NUM_VAT_ELIGIBLE );
  FD_TEST( fd_vote_stakes_query_t_1( fd_bank_vote_stakes( env->bank ), env->bank->vote_stakes_fork_id, &v1, NULL ) );

  enable_feature_pending( env, offsetof( fd_features_t, enforce_validator_location_registration ) );
  advance_into_epoch( env, 2UL );

  FD_TEST( FD_FEATURE_ACTIVE_BANK( env->bank, enforce_validator_location_registration ) );
  FD_TEST( env->bank->f.features.enforce_validator_location_registration==2UL*TEST_SLOTS_PER_EPOCH );
  FD_TEST( vote_stakes_t1_cnt( env->bank )==1UL );
  FD_TEST(  fd_vote_stakes_query_t_1( fd_bank_vote_stakes( env->bank ), env->bank->vote_stakes_fork_id, &v0, NULL ) );
  FD_TEST( !fd_vote_stakes_query_t_1( fd_bank_vote_stakes( env->bank ), env->bank->vote_stakes_fork_id, &v1, NULL ) );
  FD_TEST(  fd_vote_stakes_query_t_2( fd_bank_vote_stakes( env->bank ), env->bank->vote_stakes_fork_id, &v1, NULL ) );
  FD_TEST( env->bank->f.total_epoch_stake==stake_for_epoch( 0UL, 2UL ) );

  test_env_destroy( env );
  voter0_is_v5 = 0;
}

static void
test_enforce_registration_v5_invalid_location( fd_wksp_t * wksp ) {
  static fd_validator_location_t const in_bounds_invalid = { 6000000, 0, 0 };
  voter0_is_v5    = 1;
  voter0_location = &in_bounds_invalid;
  test_env_t env[1];
  test_env_create( env, wksp );

  fd_pubkey_t v0 = vote_key( 0UL );
  fd_acc_t ro = fd_accdb_read_one( env->accdb, env->bank->accdb_fork_id, v0.uc );
  FD_TEST( FD_LOAD( uint, ro.data )==fd_vote_state_versioned_enum_v5 && FD_LOAD( int, ro.data+132 )==6000000 );
  FD_TEST(  fd_stakes_vote_account_is_admissible( env->bank, ro.lamports, ro.owner, ro.data, ro.data_len ) );
  FD_FEATURE_SET_ACTIVE( &env->bank->f.features, enforce_validator_location_registration, 0UL );
  FD_TEST( !fd_stakes_vote_account_is_admissible( env->bank, ro.lamports, ro.owner, ro.data, ro.data_len ) );
  fd_accdb_unread_one( env->accdb, &ro );

  test_env_destroy( env );
  voter0_location = &LOC_FRA;
  voter0_is_v5    = 0;
}

static int
loc_eq( fd_validator_location_t a,
        fd_validator_location_t b ) {
  return a.x==b.x && a.y==b.y && a.z==b.z;
}

static void
test_location_captured( fd_wksp_t * wksp ) {
  voter0_is_v5 = 1;
  test_env_t env[1];
  test_env_create( env, wksp );
  advance_into_epoch( env, TEST_VAT_EPOCH-1UL );

  fd_vote_stakes_t * vote_stakes = fd_bank_vote_stakes( env->bank );
  ushort             fork_id     = env->bank->vote_stakes_fork_id;
  fd_pubkey_t v0 = vote_key( 0UL );
  fd_pubkey_t v1 = vote_key( 1UL );
  fd_vote_stakes_ele_t q[1];
  FD_TEST( fd_vote_stakes_query_t_1( vote_stakes, fork_id, &v0, q ) && loc_eq( q->location, LOC_FRA ) );
  FD_TEST( fd_vote_stakes_query_t_1( vote_stakes, fork_id, &v1, q ) && loc_eq( q->location, no_loc  ) );
  FD_TEST( fd_vote_stakes_query_t_2( vote_stakes, fork_id, &v0, q ) && loc_eq( q->location, LOC_FRA ) );

  fd_vote_stake_weight_t weights[ NUM_VOTERS ];
  ulong cnt = fd_stake_weights_by_node( vote_stakes, fork_id, FD_VOTE_STAKES_ITER_T_1, weights );
  FD_TEST( cnt==NUM_VAT_ELIGIBLE );
  ulong seen = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    if( fd_pubkey_eq( &weights[ i ].vote_key, &v0 ) ) { FD_TEST( loc_eq( weights[ i ].location, LOC_FRA ) ); seen++; }
    else                                                FD_TEST( loc_eq( weights[ i ].location, no_loc  ) );
  }
  FD_TEST( seen==1UL );

  test_env_destroy( env );
  voter0_is_v5 = 0;
}

static void
test_geo_leader_schedule_gate( fd_wksp_t * wksp ) {
  test_env_t env[1];
  test_env_create( env, wksp );
  fd_bank_t * bank = env->bank;
  ulong const spe  = TEST_SLOTS_PER_EPOCH;

  bank->f.features.geo_aware_leader_schedule = FD_FEATURE_DISABLED;
  FD_TEST( !fd_epoch_leaders_use_geo_aware( &bank->f.features, &bank->f.epoch_schedule, 0UL   ) );
  FD_TEST( !fd_epoch_leaders_use_geo_aware( &bank->f.features, &bank->f.epoch_schedule, 100UL ) );

  bank->f.features.geo_aware_leader_schedule = 0UL;
  FD_TEST( !fd_epoch_leaders_use_geo_aware( &bank->f.features, &bank->f.epoch_schedule, 0UL ) );
  FD_TEST(  fd_epoch_leaders_use_geo_aware( &bank->f.features, &bank->f.epoch_schedule, 1UL ) );

  bank->f.features.geo_aware_leader_schedule = 3UL*spe+5UL;
  FD_TEST( !fd_epoch_leaders_use_geo_aware( &bank->f.features, &bank->f.epoch_schedule, 3UL ) );
  FD_TEST(  fd_epoch_leaders_use_geo_aware( &bank->f.features, &bank->f.epoch_schedule, 4UL ) );
  FD_TEST(  fd_epoch_leaders_use_geo_aware( &bank->f.features, &bank->f.epoch_schedule, 9UL ) );

  bank->f.features.geo_aware_leader_schedule = 4UL*spe-1UL;
  FD_TEST( !fd_epoch_leaders_use_geo_aware( &bank->f.features, &bank->f.epoch_schedule, 3UL ) );
  FD_TEST(  fd_epoch_leaders_use_geo_aware( &bank->f.features, &bank->f.epoch_schedule, 4UL ) );

  bank->f.features.geo_aware_leader_schedule = 3UL*spe;
  FD_TEST( !fd_epoch_leaders_use_geo_aware( &bank->f.features, &bank->f.epoch_schedule, 3UL ) );
  FD_TEST(  fd_epoch_leaders_use_geo_aware( &bank->f.features, &bank->f.epoch_schedule, 4UL ) );

  test_env_destroy( env );
}

static void
test_geo_schedule_enforced_set( fd_wksp_t * wksp ) {
  voter0_is_v5 = 1;
  test_env_t env[1];
  test_env_create( env, wksp );
  enable_feature( env, offsetof( fd_features_t, enforce_validator_location_registration ), 0UL );
  enable_feature_pending( env, offsetof( fd_features_t, geo_aware_leader_schedule ) );
  advance_into_epoch( env, 2UL );

  FD_TEST( env->bank->f.features.geo_aware_leader_schedule==TEST_SLOTS_PER_EPOCH );
  FD_TEST( fd_epoch_leaders_use_geo_aware( &env->bank->f.features, &env->bank->f.epoch_schedule, 2UL ) );
  fd_epoch_leaders_t const * leaders = fd_bank_epoch_leaders_query( env->bank, 2UL );
  FD_TEST( leaders && leaders->pub_cnt==1UL );
  fd_pubkey_t v0 = vote_key( 0UL );
  for( ulong i=0UL; i<leaders->sched_cnt; i++ ) FD_TEST( fd_pubkey_eq( leaders->vote_keys+leaders->sched[ i ], &v0 ) );

  test_env_destroy( env );
  voter0_is_v5 = 0;
}

/* Whether the whale is in this fork's t-2 vote stakes and valid. */
static int
whale_valid_in_t_2( test_env_t * env ) {
  fd_pubkey_t          v = vote_key( NUM_VOTERS-1UL );
  fd_vote_stakes_ele_t q[1];
  return fd_vote_stakes_query_t_2( fd_bank_vote_stakes( env->bank ), env->bank->vote_stakes_fork_id, &v, q ) && q->is_valid;
}

/* Invalidate then revalidate a vote account across epochs, while VAT is
   active.

   All three voters (including the whale) carry a BLS pubkey, so the
   whale survives VAT filtering and lives in the t-2 vote-stakes set
   from vat_epoch+1 on.

   The vote-stakes sets are a two-epoch pipeline (t-1 built this epoch,
   promoted to t-2 next epoch).  A vote account that stops parsing is
   marked invalid in the live t-2 set (not evicted), and -- because the
   invalid account is not re-inserted into t-1 -- the exclusion then
   propagates as t-1 is promoted to t-2.  Recreating the account makes it
   eligible for t-1 again, and it re-enters t-2 one epoch later.  So:

     vat+1: whale valid                       -> in t-2, valid
     vat+2: whale invalidated before boundary -> in t-2, invalid
     vat+3: whale valid again, but absent from t-2 (pipeline)
     vat+4: whale back in t-2                 -> in t-2, valid */
static void
test_vat_invalidate_revalidate( fd_wksp_t * wksp ) {
  /* All voters BLS-eligible (set before genesis seeding) so the whale is
     retained under VAT and lives in t-2 vote stakes. */
  bls_mask_override = 1;
  bls_mask_bits     = (1u<<NUM_VOTERS)-1u;

  test_env_t env[1];
  test_env_create( env, wksp ); /* vat_epoch = 3 */

  ulong const whale = NUM_VOTERS-1UL;

  /* vat+1: first epoch with filtered t-2 vote stakes.  Whale present
     and valid. */
  advance_into_epoch( env, TEST_VAT_EPOCH+1UL );
  FD_TEST( vote_stakes_t1_cnt( env->bank )==NUM_VOTERS );
  FD_TEST( whale_valid_in_t_2( env )==1 );

  /* vat+2: whale closed/recreated as a non-vote account right before the
     boundary.  Its t-2 vote-stakes entry is marked invalid (still
     present). */
  advance_into_epoch_flip( env, TEST_VAT_EPOCH+2UL, whale, 0 /*invalid*/ );
  FD_TEST( whale_valid_in_t_2( env )==0 );

  /* vat+3: whale restored to a valid vote account, but it has been
     flushed out of the t-2 snapshot by the pipeline. */
  advance_into_epoch_flip( env, TEST_VAT_EPOCH+3UL, whale, 1 /*valid*/ );
  FD_TEST( whale_valid_in_t_2( env )==0 );

  /* vat+4: whale has re-entered t-2 and is valid. */
  advance_into_epoch( env, TEST_VAT_EPOCH+4UL );
  FD_TEST( whale_valid_in_t_2( env )==1 );

  bls_mask_override = 0;
  test_env_destroy( env );
  FD_LOG_NOTICE(( "test_vat_invalidate_revalidate: ok" ));
}

/* accounts_acquired returns how many accounts this joiner has acquired
   from the cache class holding accounts of data_sz bytes. */
static ulong
accounts_acquired( test_env_t * env, ulong data_sz ) {
  fd_accdb_metrics_t const * m = fd_accdb_metrics( env->accdb );
  ulong c = fd_accdb_cache_class( data_sz );
  return m->accounts_acquired_per_class[ c ] + m->writable_accounts_acquired_per_class[ c ];
}

/* A vote account that stays in the t-2 and t-3 sets after it is closed
   and recreated as an account of the max size is rejected by the
   boundary refresh and by the pending delegator rewards sweep without
   its data being loaded. */
static void
test_recreated_oversized_not_loaded( fd_wksp_t * wksp ) {
  bls_mask_override = 1;
  bls_mask_bits     = (1u<<NUM_VOTERS)-1u;

  test_env_t env[1];
  test_env_create( env, wksp );
  enable_feature( env, offsetof( fd_features_t, block_revenue_sharing ), 0UL );

  ulong const          whale = NUM_VOTERS-1UL;
  fd_pubkey_t          v     = vote_key( whale );
  fd_vote_stakes_ele_t q[1];

  advance_into_epoch( env, TEST_VAT_EPOCH+1UL );
  FD_TEST( whale_valid_in_t_2( env )==1 );

  /* The whale is recreated at the last slot of each of the next two
     epochs.  At the first boundary it is in t-2 and t-3, so the
     refresh and the sweep both visit it. */
  ulong boundary = (TEST_VAT_EPOCH+2UL)*TEST_SLOTS_PER_EPOCH;
  while( env->bank->f.slot<boundary-2UL ) step_slot( env, 0UL );
  recreate_i_pending = (long)whale;
  step_slot( env, TEST_VAT_EPOCH+2UL );
  ulong acquired_pre = accounts_acquired( env, FD_RUNTIME_ACC_SZ_MAX );
  step_slot( env, 0UL );
  FD_TEST( env->bank->f.slot==boundary );
  FD_TEST( fd_vote_stakes_query_t_2( fd_bank_vote_stakes( env->bank ), env->bank->vote_stakes_fork_id, &v, q ) && !q->is_valid );
  FD_TEST( fd_vote_stakes_query_t_3( fd_bank_vote_stakes( env->bank ), env->bank->vote_stakes_fork_id, &v, q ) );
  FD_TEST( accounts_acquired( env, FD_RUNTIME_ACC_SZ_MAX )==acquired_pre );

  /* At the second boundary it is in t-3 alone, so only the sweep
     visits it. */
  boundary += TEST_SLOTS_PER_EPOCH;
  while( env->bank->f.slot<boundary-2UL ) step_slot( env, 0UL );
  recreate_i_pending = (long)whale;
  step_slot( env, TEST_VAT_EPOCH+3UL );
  acquired_pre = accounts_acquired( env, FD_RUNTIME_ACC_SZ_MAX );
  step_slot( env, 0UL );
  FD_TEST( env->bank->f.slot==boundary );
  FD_TEST( !fd_vote_stakes_query_t_2( fd_bank_vote_stakes( env->bank ), env->bank->vote_stakes_fork_id, &v, q ) );
  FD_TEST( fd_vote_stakes_query_t_3( fd_bank_vote_stakes( env->bank ), env->bank->vote_stakes_fork_id, &v, q ) );
  FD_TEST( accounts_acquired( env, FD_RUNTIME_ACC_SZ_MAX )==acquired_pre );

  bls_mask_override = 0;
  test_env_destroy( env );
  FD_LOG_NOTICE(( "test_recreated_oversized_not_loaded: ok" ));
}

static void
test_runtime_stack_stake_accum_map_sizing( fd_wksp_t * wksp ) {
  ulong const max_vote_accounts        = 4UL;
  ulong const max_staked_vote_accounts = 256UL;
  ulong const max_stake_accounts       = 1UL;
  ulong const footprint = fd_runtime_stack_footprint( max_vote_accounts,
                                                      max_staked_vote_accounts,
                                                      max_stake_accounts );
  void * mem = fd_wksp_alloc_laddr( wksp, fd_runtime_stack_align(), footprint, 1234UL );
  FD_TEST( mem );
  fd_runtime_stack_t * stack = fd_runtime_stack_join(
      fd_runtime_stack_new( mem,
                            max_vote_accounts,
                            max_staked_vote_accounts,
                            max_stake_accounts,
                            -1,
                            0UL,
                            999UL ) );
  FD_TEST( stack );
  FD_TEST( fd_stake_accum_map_chain_cnt( stack->stakes.stake_accum_map )==
           fd_stake_accum_map_chain_cnt_est( max_staked_vote_accounts ) );
  /* bpf_migration covers stake_accum then stake_results, which are
     disjoint, all inside the footprint. */
  ulong mig = (ulong)stack->bpf_migration;
  ulong res = (ulong)stack->stakes.stake_results;
  FD_TEST( mig==(ulong)stack->stakes.stake_accum );
  FD_TEST( res>=mig+max_staked_vote_accounts*sizeof(fd_stake_accum_t) );
  FD_TEST( fd_ulong_is_aligned( res, alignof(fd_calculated_stake_result_t) ) );
  FD_TEST( fd_ulong_is_aligned( mig, alignof(fd_runtime_stack_bpf_migration_t) ) );
  FD_TEST( res+max_stake_accounts*sizeof(fd_calculated_stake_result_t)<=(ulong)mem+footprint );
  FD_TEST( mig+sizeof(fd_runtime_stack_bpf_migration_t)<=(ulong)mem+footprint );
  /* Mainnet sizing pays the migration staging once, not on top of either array. */
  FD_TEST( fd_runtime_stack_footprint( FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS, FD_RUNTIME_STAKE_ACCUM_RAM_MAX, FD_RUNTIME_STAKE_POINTS_WINDOW )<
           sizeof(fd_runtime_stack_bpf_migration_t)+sizeof(fd_calculated_stake_result_t)*FD_RUNTIME_STAKE_POINTS_WINDOW );
  fd_wksp_free_laddr( mem );

  /* 4 RAM entries, the rest in the spill table: same sums either way,
     and reset makes spilled entries invisible without touching disk. */
  int fd = memfd_create( "stake_accum_spill", 0 );
  FD_TEST( fd>=0 );
  mem = fd_wksp_alloc_laddr( wksp, fd_runtime_stack_align(), fd_runtime_stack_footprint( 4UL, 4UL, 1UL ), 1234UL );
  FD_TEST( mem );
  stack = fd_runtime_stack_join( fd_runtime_stack_new( mem, 4UL, 4UL, 1UL, fd, 300UL, 999UL ) );
  FD_TEST( stack );
  for( ulong round=0UL; round<2UL; round++ ) {
    fd_runtime_stack_stake_accum_reset( stack );
    ulong key_cnt = round ? 9UL : 300UL;
    for( ulong rep=0UL; rep<3UL; rep++ ) {
      for( ulong i=0UL; i<key_cnt; i++ ) {
        fd_pubkey_t k = { .ul = { i, 0UL, 0UL, i*0x9e3779b97f4a7c15UL } };
        fd_runtime_stack_stake_accum_add( stack, &k, i+1UL, 2UL*i );
      }
    }
    FD_TEST( stack->stakes.stake_accum_cnt==4UL );
    FD_TEST( stack->stakes.stake_accum_spill_cnt==key_cnt-4UL );
    for( ulong i=0UL; i<key_cnt+5UL; i++ ) {
      fd_pubkey_t k = { .ul = { i, 0UL, 0UL, i*0x9e3779b97f4a7c15UL } };
      fd_stake_accum_t         scratch[1];
      fd_stake_accum_t const * e = fd_runtime_stack_stake_accum_query( stack, &k, scratch );
      if( i>=key_cnt ) { FD_TEST( !e ); continue; }
      FD_TEST( e && fd_pubkey_eq( &e->pubkey, &k ) );
      FD_TEST( e->stake==3UL*(i+1UL) && e->reward_stake==6UL*i );
    }
    fd_stake_accum_t batch[ 5 ];
    fd_runtime_stack_stake_accum_spill_read( stack, 0UL, batch, 5UL );
    for( ulong j=0UL; j<5UL; j++ ) FD_TEST( batch[j].pubkey.ul[0]==4UL+j );
  }
  fd_wksp_free_laddr( mem );
  close( fd );
}

/* VAT boundary paths with a tiny runtime stack: 1 of 3 voters spills
   and 2 of 3 delegations miss the points window. */
static void
test_vat_tiny_runtime_stack( fd_wksp_t * wksp ) {
  tiny_stack = 1;
  test_vat_path_unconditional( wksp );
  test_vat_invalidate_revalidate( wksp );
  tiny_stack = 0;
  FD_LOG_NOTICE(( "test_vat_tiny_runtime_stack: ok" ));
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );

  ulong cpu_idx = fd_tile_cpu_id( fd_tile_idx() );
  if( cpu_idx > fd_shmem_cpu_cnt() ) cpu_idx = 0UL;

  char const * _page_sz = fd_env_strip_cmdline_cstr ( &argc, &argv, "--page-sz",  NULL, "gigantic" );
  ulong        page_cnt = fd_env_strip_cmdline_ulong( &argc, &argv, "--page-cnt", NULL, 1UL );
  ulong        numa_idx = fd_env_strip_cmdline_ulong( &argc, &argv, "--numa-idx", NULL, fd_shmem_numa_idx( cpu_idx ) );
  ulong        page_sz  = fd_cstr_to_shmem_page_sz( _page_sz );
  if( FD_UNLIKELY( !page_sz ) ) FD_LOG_ERR(( "unsupported --page-sz" ));

  fd_wksp_t * wksp = fd_wksp_new_anonymous( page_sz, page_cnt, fd_shmem_cpu_idx( numa_idx ), "wksp", 0UL );
  FD_TEST( wksp );

  test_runtime_stack_stake_accum_map_sizing( wksp );
  test_vat_path_unconditional( wksp );
  test_vat_path_v5_voter( wksp );
  test_enforce_registration_from_genesis( wksp );
  test_enforce_registration_activates_at_boundary( wksp );
  test_enforce_registration_v5_invalid_location( wksp );
  test_location_captured( wksp );
  test_vat_invalidate_revalidate( wksp );
  test_recreated_oversized_not_loaded( wksp );
  test_geo_leader_schedule_gate( wksp );
  test_geo_schedule_enforced_set( wksp );
  test_vat_tiny_runtime_stack( wksp );

  fd_wksp_delete_anonymous( wksp );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
