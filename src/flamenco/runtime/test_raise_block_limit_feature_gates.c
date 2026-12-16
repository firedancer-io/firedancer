#include "tests/fd_svm_mini.h"
#include "fd_cost_tracker.h"
#include "fd_slot_params.h"
#include "fd_system_ids.h"
#include "../features/fd_features.h"

#define TEST_SLOTS_PER_EPOCH (3UL)

static fd_feature_id_t const *
find_feature_id( ulong feature_offset ) {
  for( fd_feature_id_t const * id = fd_feature_iter_init();
       !fd_feature_iter_done( id );
       id = fd_feature_iter_next( id ) ) {
    if( id->index==(feature_offset>>3) ) return id;
  }
  return NULL;
}

static void
add_feature( fd_svm_mini_t * mini,
             ulong           feature_offset,
             int             is_active ) {
  fd_feature_id_t const * id = find_feature_id( feature_offset );
  FD_TEST( id );

  fd_feature_t feature = { .is_active = (uchar)is_active, .activation_slot = 0UL };
  fd_acc_t acc = {0};
  fd_memcpy( acc.pubkey, id->id.uc, 32UL );
  fd_memcpy( acc.owner, fd_solana_feature_program_id.uc, 32UL );
  acc.lamports = 1UL;
  acc.data_len = sizeof(fd_feature_t);
  acc.data     = (uchar *)&feature;
  fd_svm_mini_put_account_rooted( mini, &acc );
}

#define ADD_ACTIVE(  mini, name ) add_feature( (mini), offsetof( fd_features_t, name ), 1 )
#define ADD_PENDING( mini, name ) add_feature( (mini), offsetof( fd_features_t, name ), 0 )

static ulong
reset_test_env( fd_svm_mini_t * mini ) {
  fd_svm_mini_params_t params[1];
  fd_svm_mini_params_default( params );
  params->slots_per_epoch       = TEST_SLOTS_PER_EPOCH;
  params->init_feature_accounts = 0;
  return fd_svm_mini_reset( mini, params );
}

struct test_limits {
  ulong ns_per_slot;
  ulong block;
  ulong account;
  ulong data;
};
typedef struct test_limits test_limits_t;

static test_limits_t const limits_400ms = { 400000000UL, 100000000UL, 40000000UL, 100000000UL };
static test_limits_t const limits_250ms = { 250000000UL,  62500000UL, 25000000UL,  62500000UL };
static test_limits_t const limits_200ms = { 200000000UL,  50000000UL, 20000000UL,  50000000UL };

static test_limits_t
with_block( test_limits_t limits,
            ulong         block ) {
  limits.block = block;
  return limits;
}

static ulong
advance_slot( fd_svm_mini_t * mini,
              ulong           bank_idx,
              test_limits_t   limits ) {
  ulong slot = fd_svm_mini_bank( mini, bank_idx )->f.slot+1UL;
  bank_idx = fd_svm_mini_attach_child( mini, bank_idx, slot );

  fd_bank_t * bank = fd_svm_mini_bank( mini, bank_idx );
  FD_TEST( bank );
  FD_TEST( bank->f.slot_params.ns_per_slot                       ==limits.ns_per_slot );
  FD_TEST( bank->f.slot_params.max_block_units                   ==limits.block       );
  FD_TEST( bank->f.slot_params.max_writable_account_units        ==limits.account     );
  FD_TEST( bank->f.slot_params.max_block_accounts_data_size_delta==limits.data        );

  fd_cost_tracker_t const * cost_tracker = fd_cost_tracker_store_peek( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id );
  FD_TEST( cost_tracker->block_cost_limit  ==limits.block   );
  FD_TEST( cost_tracker->account_cost_limit==limits.account );
  FD_TEST( cost_tracker->data_size_limit   ==limits.data    );

  fd_svm_mini_freeze( mini, bank_idx );
  fd_svm_mini_advance_root( mini, bank_idx );
  return bank_idx;
}

static ulong
advance_epoch( fd_svm_mini_t * mini,
               ulong           bank_idx,
               test_limits_t   limits ) {
  do bank_idx = advance_slot( mini, bank_idx, limits );
  while( (fd_svm_mini_bank( mini, bank_idx )->f.slot%TEST_SLOTS_PER_EPOCH)!=(TEST_SLOTS_PER_EPOCH-1UL) );
  return bank_idx;
}

static void
test_staged_activation( fd_svm_mini_t * mini ) {
  ulong bank_idx = reset_test_env( mini );
  ADD_ACTIVE( mini, reduce_slot_time_to_200ms );
  bank_idx = advance_epoch( mini, bank_idx, limits_400ms );
  bank_idx = advance_epoch( mini, bank_idx, limits_200ms );

  ADD_PENDING( mini, raise_block_limit_200ms_60m );
  bank_idx = advance_slot( mini, bank_idx, with_block( limits_200ms, 60000000UL ) );
  FD_TEST( fd_svm_mini_bank( mini, bank_idx )->f.features.raise_block_limit_200ms_60m==fd_svm_mini_bank( mini, bank_idx )->f.slot );
  bank_idx = advance_epoch( mini, bank_idx, with_block( limits_200ms, 60000000UL ) );

  ADD_PENDING( mini, raise_block_limit_200ms_80m );
  bank_idx = advance_epoch( mini, bank_idx, with_block( limits_200ms, 80000000UL ) );

  ADD_PENDING( mini, raise_block_limit_200ms_70m );
  bank_idx = advance_epoch( mini, bank_idx, with_block( limits_200ms, 80000000UL ) );

  ADD_PENDING( mini, raise_block_limit_200ms_90m  );
  ADD_PENDING( mini, raise_block_limit_200ms_100m );
  advance_epoch( mini, bank_idx, with_block( limits_200ms, 100000000UL ) );
}

static void
test_requires_200ms( fd_svm_mini_t * mini ) {
  ulong bank_idx = reset_test_env( mini );
  ADD_ACTIVE(  mini, reduce_slot_time_to_250ms   );
  ADD_PENDING( mini, raise_block_limit_200ms_60m );
  bank_idx = advance_epoch( mini, bank_idx, limits_400ms );
  bank_idx = advance_epoch( mini, bank_idx, limits_250ms );

  ADD_PENDING( mini, reduce_slot_time_to_200ms );
  bank_idx = advance_epoch( mini, bank_idx, with_block( limits_250ms, 60000000UL ) );
  advance_epoch( mini, bank_idx, with_block( limits_200ms, 60000000UL ) );
}

int
main( int     argc,
      char ** argv ) {
  fd_svm_mini_limits_t limits[1];
  fd_svm_mini_limits_default( limits );
  fd_svm_mini_t * mini = fd_svm_test_boot( &argc, &argv, limits );

  test_staged_activation( mini );
  test_requires_200ms( mini );

  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( mini );
  return 0;
}
