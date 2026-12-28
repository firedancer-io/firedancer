/* test_leader_info: sol_get_leaders (SIMD-0558) run from sBPF bytecode on
   banks prepared by the runtime, across epoch boundaries and forks. */

#include "fd_svm_mini.h"
#include "../fd_bank.h"
#include "../fd_runtime_helpers.h"
#include "../../leaders/fd_leaders.h"
#include "../../stakes/fd_stakes.h"
#include "../../vm/fd_vm_private.h"
#include "../../../ballet/murmur3/fd_murmur3.h"
#include "../../../ballet/sbpf/fd_sbpf_opcodes.h"

#define SLOTS_PER_EPOCH (16UL)
#define VALIDATOR_CNT   (4UL)

static uchar expected_mem[ FD_EPOCH_LEADERS_FOOTPRINT( VALIDATOR_CNT, SLOTS_PER_EPOCH ) ]
  __attribute__((aligned(FD_EPOCH_LEADERS_ALIGN)));

/* expected_leader derives the leader of slot from the bank's t-2 stakes,
   without using the schedule cached in fd_banks_t. */

static fd_leader_info_t
expected_leader( fd_bank_t * bank,
                 ulong       slot ) {
  static fd_vote_stake_weight_t weights[ MAX_STAKE_WEIGHTS ];
  ulong cnt   = fd_stake_weights_by_node( fd_bank_vote_stakes( bank ), bank->vote_stakes_fork_id, FD_VOTE_STAKES_ITER_T_2, weights );
  FD_TEST( cnt==VALIDATOR_CNT );
  ulong epoch = slot/SLOTS_PER_EPOCH;
  fd_epoch_leaders_t * leaders = fd_epoch_leaders_join( fd_epoch_leaders_new(
      expected_mem, epoch, epoch*SLOTS_PER_EPOCH, SLOTS_PER_EPOCH, cnt, weights, 0 ) );
  FD_TEST( leaders );
  return (fd_leader_info_t){
    .identity = *fd_epoch_leaders_get     ( leaders, slot ),
    .vote     = *fd_epoch_leaders_get_vote( leaders, slot )
  };
}

/* call_get_leaders runs a program that calls sol_get_leaders( heap, 2 )
   and returns the VM error. */

static int
call_get_leaders( fd_svm_mini_t *    mini,
                  fd_bank_t *        bank,
                  ulong              sbpf_version,
                  fd_leader_info_t * out,
                  ulong *            r0 ) {
  static fd_txn_out_t txn_out[1];
  fd_exec_instr_ctx_t instr_ctx[1] = {{ .bank = bank, .runtime = mini->runtime, .txn_out = txn_out }};
  mini->runtime->log.log_collector = mini->log_collector;

  uint  key    = fd_murmur3_32( "sol_get_leaders", 15UL, 0U );
  ulong prog[] = {
    fd_vm_instr( FD_SBPF_OP_CALL_IMM, 0UL, 0UL, 0, key ),
    fd_vm_instr( FD_SBPF_OP_EXIT,     0UL, 0UL, 0, 0U  ),
  };
  fd_vm_t * vm = mini->vm;
  FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 200UL,
                       (uchar *)prog, sizeof(prog), prog, 2UL, 0UL, sizeof(prog),
                       0UL, NULL, sbpf_version, NULL, mini->sha256, NULL, 0U, NULL, 0, 0,
                       (ulong[ FD_VM_REG_CNT ]){ 0UL, FD_VM_MEM_MAP_HEAP_REGION_START, 2UL } ) );
  FD_TEST( fd_vm_validate( vm )==FD_VM_SUCCESS );
  memset( vm->heap, 0, 2UL*sizeof(fd_leader_info_t) );
  int err = fd_vm_exec_notrace( vm );
  if( !err ) FD_TEST( vm->cu==200UL-110UL-2UL ); /* syscall, two instructions */
  memcpy( out, vm->heap, 2UL*sizeof(fd_leader_info_t) );
  *r0 = vm->reg[0];
  return err;
}

static void
check_leader( fd_svm_mini_t *          mini,
              fd_bank_t *              bank,
              fd_leader_info_t const * expected ) {
  static fd_leader_info_t const zero = {0};
  fd_leader_info_t out[2];
  ulong            r0;
  bank->f.features.enable_get_leaders_syscall = 0UL;
  for( ulong v=FD_SBPF_V0; v<=FD_SBPF_V3; v++ ) {
    FD_TEST( call_get_leaders( mini, bank, v, out, &r0 )==FD_VM_SUCCESS );
    FD_TEST( r0==1UL );
    FD_TEST( !memcmp( out,   expected, sizeof(fd_leader_info_t) ) );
    FD_TEST( !memcmp( out+1, &zero,    sizeof(fd_leader_info_t) ) );
  }
}

static ulong
reset( fd_svm_mini_t * mini,
       ulong           root_slot ) {
  fd_svm_mini_params_t params[1];
  fd_svm_mini_params_default( params );
  params->root_slot          = root_slot;
  params->slots_per_epoch    = SLOTS_PER_EPOCH;
  params->mock_validator_cnt = VALIDATOR_CNT;
  ulong root_idx = fd_svm_mini_reset( mini, params );
  /* svm_mini derives the root's schedule from unsorted stakes.  Derive it
     like snapshot boot does. */
  fd_runtime_update_leaders( fd_svm_mini_bank( mini, root_idx ), mini->runtime_stack );
  return root_idx;
}

/* Every slot of three epochs, including each first and last slot */

static void
test_epochs( fd_svm_mini_t * mini ) {
  ulong parent_idx = reset( mini, 1UL );
  ulong change_cnt = 0UL;
  fd_leader_info_t prev = {0};
  for( ulong slot=2UL; slot<3UL*SLOTS_PER_EPOCH; slot++ ) {
    ulong            bank_idx = fd_svm_mini_attach_child( mini, parent_idx, slot );
    fd_bank_t *      bank     = fd_svm_mini_bank( mini, bank_idx );
    fd_leader_info_t expected = expected_leader( bank, slot );
    check_leader( mini, bank, &expected );
    change_cnt += (ulong)!!memcmp( &prev, &expected, sizeof(fd_leader_info_t) );
    prev = expected;
    fd_svm_mini_freeze( mini, bank_idx );
    fd_svm_mini_advance_root( mini, bank_idx );
    parent_idx = bank_idx;
  }
  FD_TEST( change_cnt>2UL );
  FD_LOG_NOTICE(( "pass: test_epochs" ));
}

/* The last slot of an epoch and, on another fork that skips over it,
   the start of the next epoch */

static void
test_epoch_boundary_forks( fd_svm_mini_t * mini ) {
  ulong root_idx = reset( mini, SLOTS_PER_EPOCH-2UL );
  ulong last     = SLOTS_PER_EPOCH-1UL;
  for( ulong next=SLOTS_PER_EPOCH; next<2UL*SLOTS_PER_EPOCH; next+=5UL ) {
    ulong            a_idx = fd_svm_mini_attach_child( mini, root_idx, last );
    fd_bank_t *      a     = fd_svm_mini_bank( mini, a_idx );
    fd_leader_info_t a_exp = expected_leader( a, last );

    ulong            b_idx = fd_svm_mini_attach_child( mini, root_idx, next );
    fd_bank_t *      b     = fd_svm_mini_bank( mini, b_idx );
    fd_leader_info_t b_exp = expected_leader( b, next );

    check_leader( mini, b, &b_exp );
    check_leader( mini, a, &a_exp );

    fd_banks_mark_bank_frozen( a ); fd_svm_mini_cancel_fork( mini, a_idx );
    fd_banks_mark_bank_frozen( b ); fd_svm_mini_cancel_fork( mini, b_idx );
  }
  FD_LOG_NOTICE(( "pass: test_epoch_boundary_forks" ));
}

/* Vote accounts sharing an identity are told apart.  Once a bank is
   prepared, the schedule is no longer read. */

static void
test_shared_identity( fd_svm_mini_t * mini ) {
  ulong       root_idx = reset( mini, 1UL );
  fd_bank_t * root     = fd_svm_mini_bank( mini, root_idx );

  fd_pubkey_t const identity = { .ul = { 7UL } };
  fd_vote_stake_weight_t weights[2] = {
    { .vote_key = { .ul = { 2UL } }, .id_key = identity, .stake = 100UL },
    { .vote_key = { .ul = { 1UL } }, .id_key = identity, .stake = 100UL },
  };
  void * leaders_mem = fd_bank_epoch_leaders_modify( root, 0UL );

  ulong seen[3] = {0};
  for( ulong slot=2UL; slot<SLOTS_PER_EPOCH; slot++ ) {
    fd_epoch_leaders_t * leaders = fd_epoch_leaders_join( fd_epoch_leaders_new(
        leaders_mem, 0UL, 0UL, SLOTS_PER_EPOCH, 2UL, weights, 0 ) );
    FD_TEST( leaders );
    fd_leader_info_t expected = { .identity = identity, .vote = *fd_epoch_leaders_get_vote( leaders, slot ) };
    seen[ expected.vote.ul[0] ]++;

    ulong bank_idx = fd_svm_mini_attach_child( mini, root_idx, slot );
    memset( leaders_mem, 0xff, sizeof(fd_epoch_leaders_t) );
    check_leader( mini, fd_svm_mini_bank( mini, bank_idx ), &expected );

    fd_banks_mark_bank_frozen( fd_svm_mini_bank( mini, bank_idx ) );
    fd_svm_mini_cancel_fork( mini, bank_idx );
  }
  FD_TEST( seen[1] && seen[2] );
  FD_LOG_NOTICE(( "pass: test_shared_identity" ));
}

/* The syscall does not exist before the feature's activation slot */

static void
test_feature_gate( fd_svm_mini_t * mini ) {
  ulong            root_idx = reset( mini, 1UL );
  ulong            bank_idx = fd_svm_mini_attach_child( mini, root_idx, 2UL );
  fd_bank_t *      bank     = fd_svm_mini_bank( mini, bank_idx );
  fd_leader_info_t out[2];
  ulong            r0;
  for( ulong v=FD_SBPF_V0; v<=FD_SBPF_V3; v++ ) {
    bank->f.features.enable_get_leaders_syscall = FD_FEATURE_DISABLED;
    FD_TEST( call_get_leaders( mini, bank, v, out, &r0 )==FD_VM_ERR_EBPF_UNSUPPORTED_INSTRUCTION );
    bank->f.features.enable_get_leaders_syscall = 3UL;
    FD_TEST( call_get_leaders( mini, bank, v, out, &r0 )==FD_VM_ERR_EBPF_UNSUPPORTED_INSTRUCTION );
    bank->f.features.enable_get_leaders_syscall = 2UL;
    FD_TEST( call_get_leaders( mini, bank, v, out, &r0 )==FD_VM_SUCCESS );
  }
  FD_LOG_NOTICE(( "pass: test_feature_gate" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_svm_mini_limits_t limits[1];
  fd_svm_mini_limits_default( limits );
  fd_svm_mini_t * mini = fd_svm_test_boot( &argc, &argv, limits );

  test_epochs( mini );
  test_epoch_boundary_forks( mini );
  test_shared_identity( mini );
  test_feature_gate( mini );

  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( mini );
  return 0;
}
