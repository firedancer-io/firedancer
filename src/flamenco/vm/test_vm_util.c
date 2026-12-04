#include "test_vm_util.h"
#include "../runtime/fd_bank.h"
#include "../runtime/fd_runtime.h"

static fd_banks_t test_vm_banks[1] __attribute__((aligned(FD_BANKS_ALIGN)));
static uchar      test_vm_features_mem[ 8192UL ] __attribute__((aligned(FD_FEATURES_STORE_ALIGN)));

/* Generates a minimal instruction context to supply to fd_vm_t.
   For now, we just need to setup feature flags. */
void
test_vm_minimal_exec_instr_ctx( fd_exec_instr_ctx_t * instr_ctx,
                                fd_runtime_t *        runtime,
                                fd_bank_t *           bank,
                                fd_txn_out_t *        txn_out ) {
  memset( instr_ctx, 0, sizeof(fd_exec_instr_ctx_t) );

  FD_TEST( fd_features_store_footprint( 2UL, 1UL )<=sizeof(test_vm_features_mem) );
  fd_features_store_t * feat_store = fd_features_store_join( fd_features_store_new( test_vm_features_mem, 2UL, 1UL ) );
  FD_TEST( feat_store );
  test_vm_banks->features_offset = (ulong)feat_store - (ulong)test_vm_banks;
  bank->banks_data_offset        = (ulong)bank       - (ulong)test_vm_banks;
  bank->features_fork_id         = fd_features_store_init_root( feat_store );

  /* Setup feature flags */
  fd_features_t * f = fd_features_store_root( feat_store );
  fd_features_disable_all( f );
  fd_features_set( f, fd_feature_id_query( TEST_VM_REJECT_CALLX_R10_FEATURE_PREFIX ), 0UL );

  bank->f.slot = 1UL;

  instr_ctx->txn_out = txn_out;
  instr_ctx->bank    = bank;
  instr_ctx->runtime = runtime;
}

void
test_vm_clear_txn_ctx_err( fd_txn_out_t * txn_out ) {
  txn_out->err.exec_err      = 0;
  txn_out->err.exec_err_kind = FD_EXECUTOR_ERR_KIND_NONE;
  return;
}
