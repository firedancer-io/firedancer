#include "fd_cost_tracker.h"
#include "fd_slot_params.h"
#include "../features/fd_features.h"
#include "fd_runtime.h"
#include <string.h>

/* SIMD-525: verify fd_cost_tracker_init applies the per-regime
   slot-params limits and sets the per-regime data-size limit. */
static void
test_cost_tracker_init_reconciliation( fd_cost_tracker_t * ct ) {
  ulong const   SLOT = 10UL;
  fd_features_t f;
  fd_features_disable_all( &f );

  /* 400ms: 100M / 40M / 100M. */
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_400MS, SLOT );
  FD_TEST( ct->block_cost_limit  ==100000000UL );
  FD_TEST( ct->account_cost_limit==40000000UL  );
  FD_TEST( ct->data_size_limit   ==100000000UL );

  /* 350ms: 87.5M / 35M / 87.5M. */
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_350MS, SLOT );
  FD_TEST( ct->block_cost_limit  ==87500000UL );
  FD_TEST( ct->account_cost_limit==35000000UL );
  FD_TEST( ct->data_size_limit   ==87500000UL );

  /* 300ms: 75M / 30M / 75M. */
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_300MS, SLOT );
  FD_TEST( ct->block_cost_limit  ==75000000UL );
  FD_TEST( ct->account_cost_limit==30000000UL );
  FD_TEST( ct->data_size_limit   ==75000000UL );

  /* 250ms: 62.5M / 25M / 62.5M. */
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_250MS, SLOT );
  FD_TEST( ct->block_cost_limit  ==62500000UL );
  FD_TEST( ct->account_cost_limit==25000000UL );
  FD_TEST( ct->data_size_limit   ==62500000UL );

  /* 200ms: 50M / 20M / 50M. */
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_200MS, SLOT );
  FD_TEST( ct->block_cost_limit  ==50000000UL );
  FD_TEST( ct->account_cost_limit==20000000UL );
  FD_TEST( ct->data_size_limit   ==50000000UL );
}

/* SIMD-0698: the largest active stage sets the block limit, the
   account and data size limits keep their slot params values. */
static void
test_cost_tracker_simd_0698( fd_cost_tracker_t * ct ) {
  ulong const   SLOT = 10UL;
  fd_features_t f;

  fd_features_disable_all( &f );
  FD_FEATURE_SET_ACTIVE( &f, raise_block_limit_to_60m, 0UL );
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_200MS, SLOT );
  FD_TEST( ct->block_cost_limit  ==60000000UL );
  FD_TEST( ct->account_cost_limit==20000000UL );
  FD_TEST( ct->data_size_limit   ==50000000UL );

  /* Not yet active at SLOT */
  FD_FEATURE_SET_ACTIVE( &f, raise_block_limit_to_70m, SLOT+1UL );
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_200MS, SLOT );
  FD_TEST( ct->block_cost_limit==60000000UL );

  FD_FEATURE_SET_ACTIVE( &f, raise_block_limit_to_70m, SLOT );
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_200MS, SLOT );
  FD_TEST( ct->block_cost_limit==70000000UL );

  /* Largest stage wins regardless of activation order */
  fd_features_disable_all( &f );
  FD_FEATURE_SET_ACTIVE( &f, raise_block_limit_to_100m, 0UL );
  FD_FEATURE_SET_ACTIVE( &f, raise_block_limit_to_90m,  5UL );
  FD_FEATURE_SET_ACTIVE( &f, raise_block_limit_to_80m,  0UL );
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_200MS, SLOT );
  FD_TEST( ct->block_cost_limit  ==100000000UL );
  FD_TEST( ct->account_cost_limit==20000000UL  );
  FD_TEST( ct->data_size_limit   ==50000000UL  );

  fd_features_disable_all( &f );
  FD_FEATURE_SET_ACTIVE( &f, raise_block_limit_to_90m, 0UL );
  FD_FEATURE_SET_ACTIVE( &f, raise_block_limit_to_80m, 0UL );
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_200MS, SLOT );
  FD_TEST( ct->block_cost_limit==90000000UL );

  /* Stages set an absolute limit, also on slower slots */
  fd_features_disable_all( &f );
  FD_FEATURE_SET_ACTIVE( &f, raise_block_limit_to_60m, 0UL );
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_400MS, SLOT );
  FD_TEST( ct->block_cost_limit  ==60000000UL  );
  FD_TEST( ct->account_cost_limit==40000000UL  );
  FD_TEST( ct->data_size_limit   ==100000000UL );
}

static void
test_cost_tracker_block_limit( fd_cost_tracker_t * ct ) {
  ulong const slot = 10UL;
  fd_features_t f;
  static fd_txn_out_t txn_out = {0};

  fd_features_disable_all( &f );
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_400MS, slot );

  FD_TEST( ct->block_cost == 0UL );
  FD_TEST( ct->block_cost_limit == 100000000UL );

  /* Multiple txns required because max add is 40M. Transaction 1: 40M */
  txn_out.details.txn_cost.transaction.programs_execution_cost = 40000000U;
  int err = fd_cost_tracker_try_add_cost( ct, &txn_out );
  FD_TEST( err == FD_COST_TRACKER_SUCCESS );
  FD_TEST( ct->block_cost == 40000000UL );

  /* Transaction 2: another 40M */
  err = fd_cost_tracker_try_add_cost( ct, &txn_out );
  FD_TEST( err == FD_COST_TRACKER_SUCCESS );
  FD_TEST( ct->block_cost == 80000000UL );

  /* Transaction 3: 20M, bringing the block exactly to 100M */
  txn_out.details.txn_cost.transaction.programs_execution_cost = 20000000U;
  err = fd_cost_tracker_try_add_cost( ct, &txn_out );
  FD_TEST( err == FD_COST_TRACKER_SUCCESS );
  FD_TEST( ct->block_cost == 100000000UL );

  /* Transaction 4: 1 more CU should exceed the block limit */
  txn_out.details.txn_cost.transaction.programs_execution_cost = 1U;
  err = fd_cost_tracker_try_add_cost( ct, &txn_out );
  FD_TEST( err == FD_COST_TRACKER_ERROR_WOULD_EXCEED_BLOCK_MAX_LIMIT );
  FD_TEST( ct->block_cost == 100000000UL );
}

static void
test_cost_tracker_account_limit( fd_cost_tracker_t * ct ) {
  ulong const slot = 10UL;
  fd_features_t f;
  static fd_txn_out_t txn_out = {0};

  fd_features_enable_all( &f );
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_400MS, slot );

  ct->block_cost_limit  = 10000UL;
  ct->account_cost_limit = 1000UL;
  ct->data_size_limit  = 10000UL;

  /* Cost below account limit succeeds. */
  txn_out.details.txn_cost.transaction.loaded_accounts_data_size_cost = 600U;
  int err = fd_cost_tracker_try_add_cost( ct, &txn_out );
  FD_TEST( err == FD_COST_TRACKER_SUCCESS );
  FD_TEST( ct->block_cost == 600UL );

  /* Cost above account limit fails */
  txn_out.details.txn_cost.transaction.loaded_accounts_data_size_cost = 1001U;
  err = fd_cost_tracker_try_add_cost( ct, &txn_out );
  FD_TEST( err == FD_COST_TRACKER_ERROR_WOULD_EXCEED_ACCOUNT_MAX_LIMIT );
  FD_TEST( ct->block_cost == 600UL );
}

static void
test_cost_tracker_txn_cost_sum( fd_cost_tracker_t * ct ) {
  ulong const slot = 10UL;
  fd_features_t f;
  static fd_txn_out_t txn_out = {0};

  fd_features_enable_all( &f );
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_400MS, slot );

  ct->account_cost_limit = 1000UL;
  txn_out.details.txn_cost.transaction.signature_cost = 600U;
  txn_out.details.txn_cost.transaction.data_bytes_cost = 500U;

  int err = fd_cost_tracker_try_add_cost( ct, &txn_out );
  FD_TEST( err == FD_COST_TRACKER_ERROR_WOULD_EXCEED_ACCOUNT_MAX_LIMIT );
  FD_TEST( ct->block_cost == 0UL );
}

static void
test_cost_tracker_data_size_limit( fd_cost_tracker_t * ct ) {
  ulong const slot = 10UL;
  fd_features_t f;
  static fd_txn_out_t txn_out = {0};

  fd_features_enable_all( &f );
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_400MS, slot );
  txn_out.details.txn_cost.transaction.allocated_accounts_data_size = ct->data_size_limit;

  int err = fd_cost_tracker_try_add_cost( ct, &txn_out );
  FD_TEST( err == FD_COST_TRACKER_SUCCESS );
  FD_TEST( ct->allocated_accounts_data_size == ct->data_size_limit );

  txn_out.details.txn_cost.transaction.allocated_accounts_data_size = ct->data_size_limit + 1UL;
  err = fd_cost_tracker_try_add_cost( ct, &txn_out );
  FD_TEST( err == FD_COST_TRACKER_ERROR_WOULD_EXCEED_ACCOUNT_DATA_BLOCK_LIMIT );
  FD_TEST( ct->allocated_accounts_data_size == ct->data_size_limit );
}

static void
test_cost_tracker_rejection_non_mutating( fd_cost_tracker_t * ct ) {
  ulong const slot = 10UL;
  fd_features_t f;
  static fd_txn_out_t txn_out = {0};

  fd_features_enable_all( &f );
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_400MS, slot );
  FD_TEST( ct->block_cost == 0UL );

  ct->block_cost_limit = 1000UL;
  ulong block_cost = ct->block_cost;
  ulong allocated_accounts_data_size = ct->allocated_accounts_data_size;

  txn_out.details.txn_cost.transaction.programs_execution_cost = 1001U;
  int err = fd_cost_tracker_try_add_cost( ct, &txn_out );
  FD_TEST( err == FD_COST_TRACKER_ERROR_WOULD_EXCEED_BLOCK_MAX_LIMIT );
  FD_TEST( ct->block_cost == block_cost );
  FD_TEST( ct->allocated_accounts_data_size == allocated_accounts_data_size );
}

static void
test_cost_tracker_multiple_accounts( fd_cost_tracker_t * ct ) {
  ulong const slot = 10UL;
  fd_features_t f;
  static fd_txn_out_t txn_out = {0};

  fd_features_enable_all( &f );
  fd_cost_tracker_init( ct, &f, &FD_SLOT_PARAMS_400MS, slot );

  /* Set up two writable accounts */
  ct->account_cost_limit = 1000UL;
  txn_out.accounts.cnt = 2UL;
  txn_out.accounts.is_writable[0] = 1U;
  txn_out.accounts.is_writable[1] = 1U;

  memset( txn_out.accounts.keys, 0, sizeof( txn_out.accounts.keys ));
  txn_out.accounts.keys[1].uc[1] = 1U;

  /* Setting up the txn costs */
  txn_out.details.txn_cost.transaction.programs_execution_cost = 600U;
  int err = fd_cost_tracker_try_add_cost( ct, &txn_out );
  FD_TEST( ct->block_cost == 600UL );
  FD_TEST( err == FD_COST_TRACKER_SUCCESS );
  txn_out.details.txn_cost.transaction.programs_execution_cost = 500U;
  txn_out.accounts.is_writable[0] = 1U;
  txn_out.accounts.is_writable[1] = 0U;
  err = fd_cost_tracker_try_add_cost( ct, &txn_out );
  FD_TEST( err == FD_COST_TRACKER_ERROR_WOULD_EXCEED_ACCOUNT_MAX_LIMIT );
  FD_TEST( ct->block_cost == 600UL );
}

int main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );

  char const * name     = fd_env_strip_cmdline_cstr ( &argc, &argv, "--wksp",      NULL, NULL            );
  char const * _page_sz = fd_env_strip_cmdline_cstr ( &argc, &argv, "--page-sz",   NULL, "gigantic"      );
  ulong        page_cnt = fd_env_strip_cmdline_ulong( &argc, &argv, "--page-cnt",  NULL, 1UL             );
  ulong        near_cpu = fd_env_strip_cmdline_ulong( &argc, &argv, "--near-cpu",  NULL, fd_log_cpu_id() );
  ulong        wksp_tag = fd_env_strip_cmdline_ulong( &argc, &argv, "--wksp-tag",  NULL, 1234UL          );

  fd_wksp_t * wksp;
  if( name ) {
    FD_LOG_NOTICE(( "Attaching to --wksp %s", name ));
    wksp = fd_wksp_attach( name );
  } else {
    FD_LOG_NOTICE(( "--wksp not specified, using an anonymous local workspace, --page-sz %s, --page-cnt %lu, --near-cpu %lu",
                    _page_sz, page_cnt, near_cpu ));
    wksp = fd_wksp_new_anonymous( fd_cstr_to_shmem_page_sz( _page_sz ), page_cnt, near_cpu, "wksp", 0UL );
  }

  void * cost_tracker_mem = fd_wksp_alloc_laddr( wksp, fd_cost_tracker_align(), fd_cost_tracker_footprint(), wksp_tag );
  FD_TEST( cost_tracker_mem );

  FD_TEST( fd_cost_tracker_align()>=alignof(fd_cost_tracker_t) );
  FD_TEST( fd_cost_tracker_align()<=FD_COST_TRACKER_ALIGN );

  FD_TEST( fd_cost_tracker_footprint()<=FD_COST_TRACKER_FOOTPRINT );

  FD_TEST( !fd_cost_tracker_new( NULL, 0, 999UL ) );
  void * new_cost_tracker_mem = fd_cost_tracker_new( cost_tracker_mem, 0, 999UL );

  FD_TEST( !fd_cost_tracker_join( NULL ) );
  void * junk_mem = fd_wksp_alloc_laddr( wksp, 1UL, 1UL, 999UL );
  FD_TEST( junk_mem );
  FD_TEST( !fd_cost_tracker_join( junk_mem ) );

  fd_cost_tracker_t * cost_tracker = fd_cost_tracker_join( new_cost_tracker_mem );
  FD_TEST( cost_tracker );
  FD_LOG_NOTICE(( "fd_cost_tracker_footprint: %lu", fd_cost_tracker_footprint() ));

  test_cost_tracker_init_reconciliation( cost_tracker );
  test_cost_tracker_simd_0698( cost_tracker );
  test_cost_tracker_block_limit( cost_tracker );
  test_cost_tracker_account_limit( cost_tracker );
  test_cost_tracker_txn_cost_sum( cost_tracker );
  test_cost_tracker_data_size_limit( cost_tracker );
  test_cost_tracker_rejection_non_mutating( cost_tracker );
  test_cost_tracker_multiple_accounts( cost_tracker );

  /* TODO: Add more sophisticated tests for the cost tracker. */
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
