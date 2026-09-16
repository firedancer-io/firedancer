#include "fd_vm_syscall.h"
#include "../test_vm_util.h"
#include "../../runtime/fd_bank.h"
#include "../../runtime/fd_runtime_helpers.h"
#include "../../runtime/fd_runtime_stack_tmpl.h"
#include "../../../ballet/murmur3/fd_murmur3.h"
#include "../../features/fd_features.h"

#include <stdlib.h> // ARM64: malloc(3), free(3)

static inline void set_memory_region( uchar * mem, ulong sz ) { for( ulong i=0UL; i<sz; i++ ) mem[i] = (uchar)(i & 0xffUL); }

static void
test_vm_syscall_sysvar_errors( fd_vm_t * vm ) {
  fd_sbpf_syscall_func_t getters[] = {
    fd_vm_syscall_sol_get_clock_sysvar,
    fd_vm_syscall_sol_get_epoch_schedule_sysvar,
    fd_vm_syscall_sol_get_rent_sysvar,
    fd_vm_syscall_sol_get_last_restart_slot_sysvar,
    fd_vm_syscall_sol_get_epoch_rewards_sysvar,
    fd_vm_syscall_sol_get_leader,
  };
  for( ulong i=0UL; i<sizeof(getters)/sizeof(getters[0]); i++ ) {
    test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );
    FD_TEST( getters[i]( vm, FD_VM_MEM_MAP_INPUT_REGION_START, 0UL, 0UL, 0UL, 0UL )==FD_VM_SYSCALL_ERR_INVALID_POINTER );
    FD_TEST( vm->instr_ctx->txn_out->err.exec_err_kind==FD_EXECUTOR_ERR_KIND_SYSCALL );
    FD_TEST( vm->instr_ctx->txn_out->err.exec_err==FD_VM_SYSCALL_ERR_INVALID_POINTER );
  }
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );
  FD_TEST( fd_vm_syscall_sol_get_sysvar( vm, FD_VM_MEM_MAP_HEAP_REGION_START,
                                      FD_VM_MEM_MAP_INPUT_REGION_START, 0UL, 8UL, 0UL )==FD_VM_SYSCALL_ERR_INVALID_POINTER );
  FD_TEST( vm->instr_ctx->txn_out->err.exec_err_kind==FD_EXECUTOR_ERR_KIND_SYSCALL );
  FD_TEST( vm->instr_ctx->txn_out->err.exec_err==FD_VM_SYSCALL_ERR_INVALID_POINTER );

  fd_sysvar_cache_t cache[1];
  FD_TEST( fd_sysvar_cache_new( cache ) );
  fd_sysvar_cache_t const * saved_cache = vm->instr_ctx->sysvar_cache;
  vm->instr_ctx->sysvar_cache = cache;
  fd_sbpf_syscall_func_t optional_getters[] = {
    fd_vm_syscall_sol_get_epoch_schedule_sysvar,
    fd_vm_syscall_sol_get_last_restart_slot_sysvar,
    fd_vm_syscall_sol_get_epoch_rewards_sysvar,
  };
  for( ulong i=0UL; i<sizeof(optional_getters)/sizeof(optional_getters[0]); i++ ) {
    test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );
    FD_TEST( optional_getters[i]( vm, FD_VM_MEM_MAP_HEAP_REGION_START, 0UL, 0UL, 0UL, 0UL )==FD_VM_SYSCALL_ERR_INSTR_ERR );
    FD_TEST( vm->instr_ctx->txn_out->err.exec_err_kind==FD_EXECUTOR_ERR_KIND_INSTR );
    FD_TEST( vm->instr_ctx->txn_out->err.exec_err==FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_SYSVAR );
  }
  vm->instr_ctx->sysvar_cache = saved_cache;
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );
}

static void
test_vm_syscall_sol_memset( char const * test_case_name,
                            fd_vm_t *    vm,
                            ulong        dst_vaddr,
                            ulong        dst_haddr,
                            ulong        val,
                            ulong        sz,
                            ulong        expected_ret,
                            int          expected_err ) {
  set_memory_region( vm->heap, vm->heap_max );

  vm->reg[0] = 0UL;
  int   err = fd_vm_syscall_sol_memset( vm, dst_vaddr, val, sz, 0, 0 );
  ulong ret = vm->reg[0];
  FD_TEST( ret==expected_ret );
  FD_TEST( err==expected_err );

  if( !ret && !err ) {
    char expected_block[sz];
    memset( expected_block, (int)val, sz);
    FD_TEST( !memcmp( (void *)dst_haddr, expected_block, sz ) );
  }

  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );
  FD_LOG_NOTICE(( "Passed test program (%s)", test_case_name ));
}

static void
test_vm_syscall_sol_memcpy( char const * test_case_name,
                            fd_vm_t *    vm,
                            ulong        src_vaddr,
                            ulong        dst_vaddr,
                            ulong        src_haddr,
                            ulong        dst_haddr,
                            ulong        sz,
                            ulong        expected_ret,
                            int          expected_err ) {
  set_memory_region( vm->heap, vm->heap_max );

  vm->reg[0] = 0UL;
  int   err = fd_vm_syscall_sol_memcpy( vm, dst_vaddr, src_vaddr, sz, 0, 0 );
  ulong ret = vm->reg[0];
  FD_TEST( ret==expected_ret );
  FD_TEST( err==expected_err );

  if( !ret && !err ) FD_TEST( !memcmp( (void *)dst_haddr, (void *)src_haddr, sz ) );

  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out  );
  FD_LOG_NOTICE(( "Passed test program (%s)", test_case_name ));
}

/* sol_memcmp searches by 256B blocks, then 8B words, then bytes.  Walk the
   first difference across every position of sizes that straddle each of those
   boundaries, against a byte loop reference. */

static void
test_vm_syscall_sol_memcmp_search( fd_vm_t * vm ) {
  ulong const OFF0 = 0UL, OFF1 = 2048UL, OFFR = 4096UL;
  uchar * m0 = vm->heap + OFF0;
  uchar * m1 = vm->heap + OFF1;
  int *   r  = (int *)( vm->heap + OFFR );

  static ulong const szs[] = { 0UL,1UL,7UL,8UL,9UL,255UL,256UL,257UL,263UL,264UL,265UL,511UL,512UL,513UL,520UL };

  for( ulong si=0UL; si<sizeof(szs)/sizeof(szs[0]); si++ ) {
    ulong sz = szs[si];

    /* pos==sz means "no difference" */
    for( ulong pos=0UL; pos<=sz; pos++ ) {
      for( ulong i=0UL; i<sz; i++ ) m0[i] = m1[i] = (uchar)( i*7UL+1UL );
      if( pos<sz ) m1[pos] = (uchar)( m0[pos] ^ 0x80U );

      int want = 0;
      for( ulong i=0UL; i<sz; i++ ) if( m0[i]!=m1[i] ) { want = (int)m0[i] - (int)m1[i]; break; }

      *r = -12345;
      vm->reg[0] = 1UL;
      int   err = fd_vm_syscall_sol_memcmp( vm,
                    FD_VM_MEM_MAP_HEAP_REGION_START + OFF0,
                    FD_VM_MEM_MAP_HEAP_REGION_START + OFF1, sz,
                    FD_VM_MEM_MAP_HEAP_REGION_START + OFFR, 0UL );
      FD_TEST( err==FD_VM_SUCCESS );
      FD_TEST( vm->reg[0]==0UL );
      FD_TEST( *r ==want      );
    }
  }

  FD_LOG_NOTICE(( "Passed test program (test_vm_syscall_sol_memcmp: block/word/byte search)" ));
}

/* A slice compared against itself is equal at every size, including the sizes
   where the block, word and byte searches take over. */

static void
test_vm_syscall_sol_memcmp_alias( fd_vm_t * vm ) {
  ulong const OFF = 0UL, OFFR = 4096UL;
  uchar * m = vm->heap + OFF;
  int *   r = (int *)( vm->heap + OFFR );

  static ulong const szs[] = { 0UL,1UL,7UL,8UL,9UL,255UL,256UL,257UL,264UL,512UL,2500UL };

  for( ulong si=0UL; si<sizeof(szs)/sizeof(szs[0]); si++ ) {
    ulong sz = szs[si];

    /* Nonzero contents, so a comparison that reads nothing at all still has to
       produce 0 for the right reason. */
    for( ulong i=0UL; i<sz; i++ ) m[i] = (uchar)( i*7UL+1UL );

    *r = -12345;
    vm->reg[0] = 1UL;
    int   err = fd_vm_syscall_sol_memcmp( vm,
                  FD_VM_MEM_MAP_HEAP_REGION_START + OFF,
                  FD_VM_MEM_MAP_HEAP_REGION_START + OFF, sz,
                  FD_VM_MEM_MAP_HEAP_REGION_START + OFFR, 0UL );
    FD_TEST( err==FD_VM_SUCCESS );
    FD_TEST( vm->reg[0]==0UL    );
    FD_TEST( *r ==0             );
  }

  FD_LOG_NOTICE(( "Passed test program (test_vm_syscall_sol_memcmp: aliased slices)" ));
}

static void
test_vm_syscall_sol_memcmp( char const * test_case_name,
                            fd_vm_t *    vm,
                            ulong        vaddr_1,
                            ulong        vaddr_2,
                            ulong        vm_cmp_result_addr,
                            ulong        haddr_1,
                            ulong        haddr_2,
                            ulong        host_cmp_result_addr,
                            ulong        sz,
                            ulong        expected_ret,
                            int          expected_err ) {
  vm->reg[0] = 0UL;
  int   err = fd_vm_syscall_sol_memcmp( vm, vaddr_1, vaddr_2, sz, vm_cmp_result_addr, 0 );
  ulong ret = vm->reg[0];
  FD_TEST( ret==expected_ret );
  FD_TEST( err==expected_err );

  if( !ret && !err ) FD_TEST( memcmp( (void *)haddr_1, (void *)haddr_2, sz )==*(int *)(host_cmp_result_addr) );

  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );
  FD_LOG_NOTICE(( "Passed test program (%s)", test_case_name ));
}

static void
test_vm_syscall_sol_memmove( char const * test_case_name,
                             fd_vm_t *    vm,
                             ulong        src_vaddr,
                             ulong        dst_vaddr,
                             ulong        src_haddr,
                             ulong        dst_haddr,
                             ulong        sz,
                             ulong        expected_ret,
                             int          expected_err ) {
  set_memory_region( vm->heap, vm->heap_max );

  void * temp = malloc( sz ); /* FIXME: So gross */
  FD_TEST( temp );
  memcpy( temp, (void *)src_haddr, sz );

  vm->reg[0] = 0UL;
  int   err = fd_vm_syscall_sol_memmove( vm, dst_vaddr, src_vaddr, sz, 0, 0 );
  ulong ret = vm->reg[0];
  FD_TEST( ret==expected_ret );
  FD_TEST( err==expected_err );
  if( !ret && !err ) FD_TEST( !memcmp( (void *)dst_haddr, temp, sz ) );

  free( temp );

  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );
  FD_LOG_NOTICE(( "Passed test program (%s)", test_case_name ));
}

static void
test_vm_syscall_sol_log( char const *            test_case_name,
                         fd_vm_t *               vm,
                         ulong                   msg_vaddr,
                         ulong                   msg_len,
                         ulong                   expected_ret,
                         int                     expected_err,
                         uchar *                 expected_log,
                         ulong                   expected_log_sz ) {
  fd_log_collector_t * log = vm->instr_ctx->runtime->log.log_collector;
  ulong log_vec_len = fd_log_collector_debug_len( log );

  vm->reg[0] = 0UL;
  int   err = fd_vm_syscall_sol_log( vm, msg_vaddr, msg_len, 0, 0, 0 );
  ulong ret = vm->reg[0];
  FD_TEST( ret==expected_ret );
  FD_TEST( err==expected_err );
  if( !ret && !err ) {
    FD_TEST( fd_log_collector_debug_len( log )==log_vec_len+1 );
    uchar const * msg; ulong msg_sz;
    fd_log_collector_debug_get( log, log_vec_len, &msg, &msg_sz );
    FD_TEST( msg_sz==expected_log_sz && !memcmp( msg, expected_log, msg_sz ) );
  }
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );
  FD_LOG_NOTICE(( "Passed test program (%s)", test_case_name ));
}

static void
test_vm_syscall_sol_log_64( char const *            test_case_name,
                            fd_vm_t *               vm,
                            ulong                   r1,
                            ulong                   r2,
                            ulong                   r3,
                            ulong                   r4,
                            ulong                   r5,
                            ulong                   expected_ret,
                            int                     expected_err,
                            uchar *                 expected_log,
                            ulong                   expected_log_sz ) {
  fd_log_collector_t * log = vm->instr_ctx->runtime->log.log_collector;
  ulong log_vec_len = fd_log_collector_debug_len( log );

  vm->reg[0] = 0UL;
  int   err = fd_vm_syscall_sol_log_64( vm, r1, r2, r3, r4, r5 );
  ulong ret = vm->reg[0];
  FD_TEST( ret==expected_ret );
  FD_TEST( err==expected_err );
  if( !ret && !err ) {
    FD_TEST( fd_log_collector_debug_len( log )==log_vec_len+1 );
    uchar const * msg; ulong msg_sz;
    fd_log_collector_debug_get( log, log_vec_len, &msg, &msg_sz );
    FD_TEST( msg_sz==expected_log_sz && !memcmp( msg, expected_log, msg_sz ) );
  }
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );
  FD_LOG_NOTICE(( "Passed test program (%s)", test_case_name ));
}

static void
test_vm_syscall_sol_log_data( char const *            test_case_name,
                              fd_vm_t *               vm,
                              ulong                   data_vaddr,
                              ulong                   data_len,
                              ulong                   expected_ret,
                              int                     expected_err,
                              uchar *                 expected_log,
                              ulong                   expected_log_sz ) {
  fd_log_collector_t * log = vm->instr_ctx->runtime->log.log_collector;
  ulong log_vec_len = fd_log_collector_debug_len( log );

  vm->reg[0] = 0UL;
  int   err = fd_vm_syscall_sol_log_data( vm, data_vaddr, data_len, 0, 0, 0 );
  ulong ret = vm->reg[0];
  FD_TEST( ret==expected_ret );
  FD_TEST( err==expected_err );
  if( !ret && !err ) {
    FD_TEST( fd_log_collector_debug_len( log )==log_vec_len+1 );
    uchar const * msg; ulong msg_sz;
    fd_log_collector_debug_get( log, log_vec_len, &msg, &msg_sz );
    FD_TEST( msg_sz==expected_log_sz && !memcmp( msg, expected_log, msg_sz ) );
  }

  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );
  FD_LOG_NOTICE(( "Passed test program (%s)", test_case_name ));
}

static void
test_vm_syscall_sol_get_leader( fd_vm_t *   vm,
                                fd_wksp_t * wksp,
                                ulong       wksp_tag ) {
  ulong const expected_cu = FD_VM_SYSVAR_BASE_COST + FD_VM_MEM_OP_BASE_COST;
  FD_TEST( expected_cu==110UL );

  /* Test insufficient compute budget: cost is 110 CU, nothing written */
  vm->cu = expected_cu - 1UL;
  vm->reg[0] = 12345UL;
  memset( vm->heap, 0xaa, 128UL );
  int err = fd_vm_syscall_sol_get_leader( vm, FD_VM_MEM_MAP_HEAP_REGION_START, 0, 0, 0, 0 );
  FD_TEST( err==FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED );
  FD_TEST( vm->cu==0UL );
  FD_TEST( vm->reg[0]==12345UL );
  for( ulong i=0UL; i<128UL; i++ ) FD_TEST( vm->heap[i]==0xaa );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

  /* Test exact CU budget (110 CU) with mock bank (no banks_data_offset -> all zeros) */
  vm->cu = expected_cu;
  vm->reg[0] = 12345UL;
  set_memory_region( vm->heap, vm->heap_max );
  err = fd_vm_syscall_sol_get_leader( vm, FD_VM_MEM_MAP_HEAP_REGION_START, 0, 0, 0, 0 );
  FD_TEST( err==FD_VM_SUCCESS );
  FD_TEST( vm->reg[0]==0UL );
  FD_TEST( vm->cu==0UL );
  uchar zeros[128] = {0};
  FD_TEST( !memcmp( vm->heap, zeros, 128UL ) );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

  /* Test unaligned destination succeeds (LeaderInfo alignment is 1) */
  vm->cu = 1000UL;
  vm->reg[0] = 12345UL;
  memset( vm->heap, 0x55, 256UL );
  err = fd_vm_syscall_sol_get_leader( vm, FD_VM_MEM_MAP_HEAP_REGION_START + 1UL, 0, 0, 0, 0 );
  FD_TEST( err==FD_VM_SUCCESS );
  FD_TEST( vm->reg[0]==0UL );
  FD_TEST( vm->cu==1000UL - expected_cu );
  FD_TEST( vm->heap[0]==0x55 );
  FD_TEST( !memcmp( vm->heap + 1UL, zeros, 128UL ) );
  FD_TEST( vm->heap[129]==0x55 );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

  /* Test deprecated loader: fails with UNALIGNED_POINTER before input-region / segfault checks */
  vm->is_deprecated = 1;
  vm->cu = 1000UL;
  err = fd_vm_syscall_sol_get_leader( vm, FD_VM_MEM_MAP_INPUT_REGION_START, 0, 0, 0, 0 );
  FD_TEST( err==FD_VM_SYSCALL_ERR_UNALIGNED_POINTER );
  FD_TEST( vm->cu==1000UL - expected_cu );
  vm->is_deprecated = 0;
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

  /* Test input region destination is rejected unconditionally
     and before memory translation */
  vm->cu = 1000UL;
  err = fd_vm_syscall_sol_get_leader( vm, FD_VM_MEM_MAP_INPUT_REGION_START, 0, 0, 0, 0 );
  FD_TEST( err==FD_VM_SYSCALL_ERR_INVALID_POINTER );
  FD_TEST( vm->cu==1000UL - expected_cu );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

  vm->cu = 1000UL;
  err = fd_vm_syscall_sol_get_leader( vm, FD_VM_MEM_MAP_INPUT_REGION_START + 0x10000000UL, 0, 0, 0, 0 );
  FD_TEST( err==FD_VM_SYSCALL_ERR_INVALID_POINTER );
  FD_TEST( vm->cu==1000UL - expected_cu );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

  /* Test address 0, unmapped address, read-only region, and out-of-bounds range -> SEGFAULT */
  vm->cu = 1000UL;
  err = fd_vm_syscall_sol_get_leader( vm, 0UL, 0, 0, 0, 0 );
  FD_TEST( err==FD_VM_SYSCALL_ERR_SEGFAULT );
  FD_TEST( vm->cu==1000UL - expected_cu );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

  vm->cu = 1000UL;
  err = fd_vm_syscall_sol_get_leader( vm, 0x1000UL, 0, 0, 0, 0 );
  FD_TEST( err==FD_VM_SYSCALL_ERR_SEGFAULT );
  FD_TEST( vm->cu==1000UL - expected_cu );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

  vm->cu = 1000UL;
  err = fd_vm_syscall_sol_get_leader( vm, FD_VM_MEM_MAP_PROGRAM_REGION_START, 0, 0, 0, 0 );
  FD_TEST( err==FD_VM_SYSCALL_ERR_SEGFAULT );
  FD_TEST( vm->cu==1000UL - expected_cu );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

  vm->cu = 1000UL;
  err = fd_vm_syscall_sol_get_leader( vm, FD_VM_MEM_MAP_HEAP_REGION_START + vm->heap_max - 64UL, 0, 0, 0, 0 );
  FD_TEST( err==FD_VM_SYSCALL_ERR_SEGFAULT );
  FD_TEST( vm->cu==1000UL - expected_cu );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

  /* Test populated leader schedules via fd_runtime_populate_leader_info:
     mid-epoch, rotation boundary, epoch boundary with root still in E-1
     (so E+1 is not in fd_banks_t and E-1 must remain intact), executor
     isolation from epoch_leaders mutation/pointers, geo-aware epoch
     boundary, and clone zeroing. */
  ulong banks_fp = fd_banks_footprint( 4UL, 4UL, 16UL, 16UL );
  void * banks_mem = fd_wksp_alloc_laddr( wksp, fd_banks_align(), banks_fp, wksp_tag );
  FD_TEST( banks_mem );
  fd_banks_t * banks = fd_banks_join( fd_banks_new( banks_mem, FD_STAKE_DELEGATIONS_FD, 4UL, 4UL, 16UL, 128UL, 16UL, 0, 8888UL ) );
  FD_TEST( banks );

  ulong rstack_fp = fd_runtime_stack_footprint( 16UL, 16UL, 16UL );
  void * rstack_mem = fd_wksp_alloc_laddr( wksp, fd_runtime_stack_align(), rstack_fp, wksp_tag );
  FD_TEST( rstack_mem );
  fd_runtime_stack_t * runtime_stack = fd_runtime_stack_join( fd_runtime_stack_new( rstack_mem, 16UL, 16UL, 16UL, 999UL ) );
  FD_TEST( runtime_stack );

  fd_bank_t * bank = fd_banks_init_bank( banks );
  FD_TEST( bank );
  fd_features_disable_all( &bank->f.features );
  bank->f.epoch_schedule = (fd_epoch_schedule_t){
    .slots_per_epoch             = 32UL,
    .leader_schedule_slot_offset = 32UL,
    .warmup                      = 0,
    .first_normal_epoch          = 0UL,
    .first_normal_slot           = 0UL,
  };
  bank->f.epoch = 2UL;

  /* Epoch 1 (slots 32..63) occupies slot 1 of fd_banks_t's 2-slot ring
     (simulating root still in epoch 1 while replaying epoch 2).
     Epoch 2 (slots 64..95) occupies slot 0: three vote accounts across
     two identities (two distinct vote accounts share id_a). */
  fd_pubkey_t id_ep1, id_a, id_b, id_ep3;
  fd_pubkey_t vote_ep1, vote_a1, vote_a2, vote_b, vote_ep3;
  memset( id_ep1.uc,   0x09, 32UL );
  memset( vote_ep1.uc, 0x0a, 32UL );
  memset( id_a.uc,     0x11, 32UL );
  memset( vote_a1.uc,  0x21, 32UL );
  memset( vote_a2.uc,  0x22, 32UL );
  memset( id_b.uc,     0x33, 32UL );
  memset( vote_b.uc,   0x44, 32UL );
  memset( id_ep3.uc,   0x55, 32UL );
  memset( vote_ep3.uc, 0x66, 32UL );

  fd_vote_stake_weight_t ep1_weights[1] = {
    { .vote_key = vote_ep1, .id_key = id_ep1, .stake = 400UL },
  };
  fd_vote_stake_weight_t ep2_weights[3] = {
    { .vote_key = vote_b,  .id_key = id_b, .stake = 300UL },
    { .vote_key = vote_a1, .id_key = id_a, .stake = 200UL },
    { .vote_key = vote_a2, .id_key = id_a, .stake = 100UL },
  };

  /* Place epoch 1 into slot (3 % 2 == 1) so epoch 3 is absent from banks */
  fd_epoch_leaders_t const * ep1 = fd_epoch_leaders_join( fd_epoch_leaders_new(
      fd_bank_epoch_leaders_modify( bank, 3UL ), 1UL, 32UL, 32UL, 1UL, ep1_weights, 0 ) );
  FD_TEST( ep1 && ep1->epoch==1UL );
  fd_epoch_leaders_t const * ep2 = fd_epoch_leaders_join( fd_epoch_leaders_new(
      fd_bank_epoch_leaders_modify( bank, 2UL ), 2UL, 64UL, 32UL, 3UL, ep2_weights, 0 ) );
  FD_TEST( ep2 && ep2->epoch==2UL );

  /* Populate bank's t-1 vote stakes (which determine epoch 3 leaders) */
  fd_vote_stakes_t * vote_stakes = fd_bank_vote_stakes( bank );
  fd_vote_stakes_reset( vote_stakes );
  bank->vote_stakes_fork_id = fd_vote_stakes_init( vote_stakes, 2UL );
  uchar const no_bls[ FD_BLS_PUBKEY_COMPRESSED_SZ ] = {0};
  fd_validator_location_t const no_loc = {0};
  fd_vote_stakes_snap_insert_t_1( vote_stakes, bank->vote_stakes_fork_id, &vote_ep3, &id_ep3, 500UL, 0U, no_bls,
                                  FD_VOTE_DEFAULT_BLOCK_REVENUE_COMMISSION_BPS, 0UL, NULL, NULL, &no_loc );

  fd_exec_instr_ctx_t * instr_ctx = (fd_exec_instr_ctx_t *)vm->instr_ctx;
  fd_bank_t * saved_bank = instr_ctx->bank;
  instr_ctx->bank = bank;

  /* Check every mid-epoch slot (64..94) and verify at least one rotation
     boundary transitions between distinct leaders/votes. */
  int saw_distinct_next = 0;
  for( ulong s=64UL; s<95UL; s++ ) {
    bank->f.slot = s;
    fd_runtime_populate_leader_info( bank, runtime_stack );
    vm->cu       = 1000UL;
    vm->reg[0]   = 12345UL;
    memset( vm->heap, 0xcc, 128UL );

    err = fd_vm_syscall_sol_get_leader( vm, FD_VM_MEM_MAP_HEAP_REGION_START, 0, 0, 0, 0 );
    FD_TEST( err==FD_VM_SUCCESS );
    FD_TEST( vm->reg[0]==0UL );
    FD_TEST( vm->cu==1000UL - expected_cu );

    fd_pubkey_t const * exp_id        = fd_epoch_leaders_get     ( ep2, s       );
    fd_pubkey_t const * exp_vote      = fd_epoch_leaders_get_vote( ep2, s       );
    fd_pubkey_t const * exp_next_id   = fd_epoch_leaders_get     ( ep2, s + 1UL );
    fd_pubkey_t const * exp_next_vote = fd_epoch_leaders_get_vote( ep2, s + 1UL );
    FD_TEST( exp_id && exp_vote && exp_next_id && exp_next_vote );

    /* Verify exact SIMD-0558 #[repr(C)] field layout:
       [0..32)   leader_identity
       [32..64)  leader_vote
       [64..96)  next_leader_identity
       [96..128) next_leader_vote */
    FD_TEST( !memcmp( vm->heap +  0UL, exp_id->uc,        32UL ) );
    FD_TEST( !memcmp( vm->heap + 32UL, exp_vote->uc,      32UL ) );
    FD_TEST( !memcmp( vm->heap + 64UL, exp_next_id->uc,   32UL ) );
    FD_TEST( !memcmp( vm->heap + 96UL, exp_next_vote->uc, 32UL ) );

    if( memcmp( exp_id->uc, exp_next_id->uc, 32UL ) && memcmp( exp_vote->uc, exp_next_vote->uc, 32UL ) ) {
      saw_distinct_next = 1;
    }
    test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );
  }
  FD_TEST( saw_distinct_next );

  /* Last slot of epoch 2 (slot 95): next leader must come from epoch 3
     (slot 96) via t-1 stakes, without overwriting epoch 1 in banks. */
  bank->f.slot = 95UL;
  fd_runtime_populate_leader_info( bank, runtime_stack );

  /* Epoch 1 schedule in banks must remain intact for older banks. */
  fd_epoch_leaders_t const * still_ep1 = fd_bank_epoch_leaders_query( bank, 3UL );
  FD_TEST( still_ep1->epoch==1UL );
  FD_TEST( !memcmp( fd_epoch_leaders_get( still_ep1, 32UL )->uc, id_ep1.uc, 32UL ) );

  fd_pubkey_t last_id   = *fd_epoch_leaders_get     ( ep2, 95UL );
  fd_pubkey_t last_vote = *fd_epoch_leaders_get_vote( ep2, 95UL );
  FD_TEST( memcmp( last_id.uc,   id_ep3.uc,   32UL )!=0 );
  FD_TEST( memcmp( last_vote.uc, vote_ep3.uc, 32UL )!=0 );

  vm->cu     = 1000UL;
  vm->reg[0] = 12345UL;
  memset( vm->heap, 0xdd, 128UL );
  err = fd_vm_syscall_sol_get_leader( vm, FD_VM_MEM_MAP_HEAP_REGION_START, 0, 0, 0, 0 );
  FD_TEST( err==FD_VM_SUCCESS );
  FD_TEST( vm->reg[0]==0UL );
  FD_TEST( vm->cu==1000UL - expected_cu );

  FD_TEST( !memcmp( vm->heap +  0UL, last_id.uc,   32UL ) );
  FD_TEST( !memcmp( vm->heap + 32UL, last_vote.uc, 32UL ) );
  FD_TEST( !memcmp( vm->heap + 64UL, id_ep3.uc,    32UL ) );
  FD_TEST( !memcmp( vm->heap + 96UL, vote_ep3.uc,  32UL ) );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

  /* Poison both epoch_leaders slots (simulating invalid cross-process
     pointers or concurrent regeneration scratch bytes): sol_get_leader
     must remain completely unaffected because it reads bank->f.leader_info. */
  memset( fd_bank_epoch_leaders_modify( bank, 2UL ), 0xde, banks->epoch_leaders_footprint );
  memset( fd_bank_epoch_leaders_modify( bank, 3UL ), 0xad, banks->epoch_leaders_footprint );

  vm->cu     = 1000UL;
  vm->reg[0] = 12345UL;
  memset( vm->heap, 0xee, 128UL );
  err = fd_vm_syscall_sol_get_leader( vm, FD_VM_MEM_MAP_HEAP_REGION_START, 0, 0, 0, 0 );
  FD_TEST( err==FD_VM_SUCCESS );
  FD_TEST( vm->reg[0]==0UL );
  FD_TEST( vm->cu==1000UL - expected_cu );
  FD_TEST( !memcmp( vm->heap +  0UL, last_id.uc,   32UL ) );
  FD_TEST( !memcmp( vm->heap + 32UL, last_vote.uc, 32UL ) );
  FD_TEST( !memcmp( vm->heap + 64UL, id_ep3.uc,    32UL ) );
  FD_TEST( !memcmp( vm->heap + 96UL, vote_ep3.uc,  32UL ) );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

  /* Verify geo-aware next-epoch leader resolution on the last slot of
     epoch 2 matches a full geo-aware epoch 3 schedule. */
  ep2 = fd_epoch_leaders_join( fd_epoch_leaders_new(
      fd_bank_epoch_leaders_modify( bank, 2UL ), 2UL, 64UL, 32UL, 3UL, ep2_weights, 0 ) );
  FD_TEST( ep2 );
  bank->f.features.geo_aware_leader_schedule = 32UL; /* epoch 1 < epoch 3 */

  fd_validator_location_t const loc0 = {  4051542,   618526, 4870645 }; /* FRA */
  fd_validator_location_t const loc1 = {  1333729, -4654333, 4138065 }; /* NYC */
  fd_validator_location_t const loc2 = { -3955214,  3355452, 3699409 }; /* TYO */
  fd_vote_stakes_reset( vote_stakes );
  bank->vote_stakes_fork_id = fd_vote_stakes_init( vote_stakes, 2UL );
  fd_vote_stakes_snap_insert_t_1( vote_stakes, bank->vote_stakes_fork_id, &vote_b,   &id_b,   300UL, 0U, no_bls,
                                  FD_VOTE_DEFAULT_BLOCK_REVENUE_COMMISSION_BPS, 0UL, NULL, NULL, &loc0 );
  fd_vote_stakes_snap_insert_t_1( vote_stakes, bank->vote_stakes_fork_id, &vote_a1,  &id_a,   200UL, 0U, no_bls,
                                  FD_VOTE_DEFAULT_BLOCK_REVENUE_COMMISSION_BPS, 0UL, NULL, NULL, &loc1 );
  fd_vote_stakes_snap_insert_t_1( vote_stakes, bank->vote_stakes_fork_id, &vote_ep3, &id_ep3, 100UL, 0U, no_bls,
                                  FD_VOTE_DEFAULT_BLOCK_REVENUE_COMMISSION_BPS, 0UL, NULL, NULL, &loc2 );

  fd_vote_stake_weight_t geo_weights[3] = {
    { .vote_key = vote_b,   .id_key = id_b,   .stake = 300UL, .location = loc0 },
    { .vote_key = vote_a1,  .id_key = id_a,   .stake = 200UL, .location = loc1 },
    { .vote_key = vote_ep3, .id_key = id_ep3, .stake = 100UL, .location = loc2 },
  };
  uchar ref_geo_mem[ FD_ULONG_ALIGN_UP( FD_EPOCH_LEADERS_FOOTPRINT( 3UL, 32UL ), FD_EPOCH_LEADERS_ALIGN ) ]
        __attribute__((aligned(FD_EPOCH_LEADERS_ALIGN)));
  fd_epoch_leaders_t * ref_geo = fd_epoch_leaders_join( fd_epoch_leaders_new(
      ref_geo_mem, 3UL, 96UL, 32UL, 3UL, geo_weights, 1 ) );
  FD_TEST( ref_geo );

  bank->f.slot = 95UL;
  fd_runtime_populate_leader_info( bank, runtime_stack );
  vm->cu     = 1000UL;
  vm->reg[0] = 12345UL;
  memset( vm->heap, 0xff, 128UL );
  err = fd_vm_syscall_sol_get_leader( vm, FD_VM_MEM_MAP_HEAP_REGION_START, 0, 0, 0, 0 );
  FD_TEST( err==FD_VM_SUCCESS );
  FD_TEST( vm->reg[0]==0UL );
  FD_TEST( !memcmp( vm->heap +  0UL, last_id.uc,                                     32UL ) );
  FD_TEST( !memcmp( vm->heap + 32UL, last_vote.uc,                                   32UL ) );
  FD_TEST( !memcmp( vm->heap + 64UL, fd_epoch_leaders_get     ( ref_geo, 96UL )->uc, 32UL ) );
  FD_TEST( !memcmp( vm->heap + 96UL, fd_epoch_leaders_get_vote( ref_geo, 96UL )->uc, 32UL ) );
  fd_epoch_leaders_delete( fd_epoch_leaders_leave( ref_geo ) );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

  /* Cloning a bank must clear leader_info so a child never inherits stale
     parent leader info before fd_runtime_block_execute_prepare runs. */
  fd_bank_t * child = fd_banks_new_bank( banks, bank->idx, 0L, 0 );
  FD_TEST( child );
  child = fd_banks_clone_from_parent( banks, child->idx );
  FD_TEST( child );
  FD_TEST( !memcmp( &child->f.leader_info, zeros, sizeof(fd_leader_info_t) ) );

  instr_ctx->bank = saved_bank;
  fd_wksp_free_laddr( rstack_mem );
  fd_wksp_free_laddr( banks_mem );

  FD_LOG_NOTICE(( "Passed test_vm_syscall_sol_get_leader" ));
}

/* Every table entry sits in its hash slot under murmur3_32(name) and
   the loader's table agrees with the VM's. */

static void
test_syscall_tbl( void ) {
  ulong cnt = 0UL;
# define X( key, name, func, gate ) cnt++;
  FD_SBPF_SYSCALLS( X )
# undef X

  ulong used = 0UL;
  for( ulong slot=0UL; slot<FD_SBPF_SYSCALL_SLOT_CNT; slot++ ) {
    fd_vm_syscall_t const * e = fd_vm_syscall_tbl+slot;
    FD_TEST( e->key ==fd_sbpf_syscall_tbl[ slot ].key  );
    FD_TEST( e->gate==fd_sbpf_syscall_tbl[ slot ].gate );
    if( !e->gate ) {
      FD_TEST( !fd_vm_syscall_query( e->key, FD_SBPF_SYSCALL_ALL ) );
      continue;
    }
    FD_TEST( fd_uint_is_pow2( e->gate ) && (e->gate & FD_SBPF_SYSCALL_ALL) );
    FD_TEST( e->func );
    FD_TEST( e->key==fd_murmur3_32( e->name, strlen( e->name ), 0U ) );
    FD_TEST( FD_SBPF_SYSCALL_SLOT( e->key )==slot );
    FD_TEST( fd_vm_syscall_query ( e->key, e->gate )==e );
    FD_TEST( fd_sbpf_syscall_test( e->key, e->gate ) );
    FD_TEST( !fd_vm_syscall_query ( e->key, FD_SBPF_SYSCALL_ALL & ~e->gate ) );
    FD_TEST( !fd_sbpf_syscall_test( e->key, FD_SBPF_SYSCALL_ALL & ~e->gate ) );
    used++;
  }
  FD_TEST( used==cnt );
}

/* Feature-gated syscalls must stay unavailable at slot 0 when their
   feature is disabled (slot 0 is a valid feature_slot). */

static void
test_syscall_set( void ) {
  uint sha512_key     = fd_murmur3_32( "sol_sha512",      10UL, 0U );
  uint alloc_free_key = fd_murmur3_32( "sol_alloc_free_", 15UL, 0U );
  uint multi3_key     = fd_murmur3_32( "sol_multi3",      10UL, 0U );
  uint get_leader_key = fd_murmur3_32( "sol_get_leader",  14UL, 0U );
  FD_TEST( multi3_key==0xdb0f6d13U );
  FD_TEST( get_leader_key==0x5ac11466U );

  fd_features_t features[1];
  fd_features_disable_all( features );
  FD_TEST( fd_vm_syscall_set( 0UL, features, 0 )==(FD_SBPF_SYSCALL_BASE|FD_SBPF_SYSCALL_NODEPLOY) );
  FD_TEST( !fd_vm_syscall_query( sha512_key,     fd_vm_syscall_set( 0UL, features, 0 ) ) );
  FD_TEST( !fd_vm_syscall_query( multi3_key,     fd_vm_syscall_set( 0UL, features, 0 ) ) );
  FD_TEST( !fd_vm_syscall_query( multi3_key,     fd_vm_syscall_set( 0UL, features, 1 ) ) );
  FD_TEST( !fd_vm_syscall_query( get_leader_key, fd_vm_syscall_set( 0UL, features, 0 ) ) );
  FD_TEST( !fd_vm_syscall_query( get_leader_key, fd_vm_syscall_set( 0UL, features, 1 ) ) );

  features->enable_sha512_syscall = 0UL;
  FD_TEST( fd_vm_syscall_query( sha512_key, fd_vm_syscall_set( 0UL, features, 0 ) ) );
  FD_TEST( !fd_vm_syscall_query( multi3_key,     fd_vm_syscall_set( 0UL, features, 0 ) ) );
  FD_TEST( !fd_vm_syscall_query( get_leader_key, fd_vm_syscall_set( 0UL, features, 0 ) ) );

  features->enable_sol_multi3 = 0UL;
  FD_TEST( fd_vm_syscall_query( multi3_key, fd_vm_syscall_set( 0UL, features, 0 ) ) );
  FD_TEST( fd_vm_syscall_query( multi3_key, fd_vm_syscall_set( 0UL, features, 1 ) ) );
  FD_TEST( !fd_vm_syscall_query( get_leader_key, fd_vm_syscall_set( 0UL, features, 0 ) ) );

  features->enable_get_leader_syscall = 0UL;
  FD_TEST( fd_vm_syscall_query( get_leader_key, fd_vm_syscall_set( 0UL, features, 0 ) ) );
  FD_TEST( fd_vm_syscall_query( get_leader_key, fd_vm_syscall_set( 0UL, features, 1 ) ) );

  FD_TEST( fd_vm_syscall_set( 0UL, NULL, 0 )==FD_SBPF_SYSCALL_ALL );
  FD_TEST(  fd_vm_syscall_query( alloc_free_key, fd_vm_syscall_set( 0UL, NULL, 0 ) ) );
  FD_TEST( !fd_vm_syscall_query( alloc_free_key, fd_vm_syscall_set( 0UL, NULL, 1 ) ) );
  FD_TEST(  fd_vm_syscall_query( multi3_key,     fd_vm_syscall_set( 0UL, NULL, 0 ) ) );
  FD_TEST(  fd_vm_syscall_query( multi3_key,     fd_vm_syscall_set( 0UL, NULL, 1 ) ) );
  FD_TEST(  fd_vm_syscall_query( get_leader_key, fd_vm_syscall_set( 0UL, NULL, 0 ) ) );
  FD_TEST(  fd_vm_syscall_query( get_leader_key, fd_vm_syscall_set( 0UL, NULL, 1 ) ) );
}

static void
test_vm_syscall_sol_multi3( fd_vm_t * vm ) {
  ulong orig_cu = vm->cu;
  ulong orig_reg[ FD_VM_REG_CNT ];
  fd_memcpy( orig_reg, vm->reg, sizeof(orig_reg) );

  static struct {
    ulong a_lo, a_hi;
    ulong b_lo, b_hi;
    ulong exp_lo, exp_hi;
  } const vectors[] = {
    /* Zero */
    { 0UL,                  0UL,                  0UL,                  0UL,                  0UL,                  0UL                  },
    { 0UL,                  0UL,                  ULONG_MAX,            ULONG_MAX,            0UL,                  0UL                  },
    { ULONG_MAX,            ULONG_MAX,            0UL,                  0UL,                  0UL,                  0UL                  },
    /* One */
    { 1UL,                  0UL,                  1UL,                  0UL,                  1UL,                  0UL                  },
    { 1UL,                  0UL,                  ULONG_MAX,            ULONG_MAX,            ULONG_MAX,            ULONG_MAX            },
    { ULONG_MAX,            ULONG_MAX,            1UL,                  0UL,                  ULONG_MAX,            ULONG_MAX            },
    /* u64::MAX */
    { ULONG_MAX,            0UL,                  ULONG_MAX,            0UL,                  1UL,                  0xfffffffffffffffeUL },
    { ULONG_MAX,            0UL,                  2UL,                  0UL,                  0xfffffffffffffffeUL, 1UL                  },
    /* 2^64 and 2^127 */
    { 0UL,                  1UL,                  0UL,                  1UL,                  0UL,                  0UL                  },
    { 0UL,                  0x8000000000000000UL, 1UL,                  0UL,                  0UL,                  0x8000000000000000UL },
    { 0UL,                  0x8000000000000000UL, 2UL,                  0UL,                  0UL,                  0UL                  },
    { 0UL,                  0x8000000000000000UL, 3UL,                  0UL,                  0UL,                  0x8000000000000000UL },
    { 0UL,                  0x8000000000000000UL, 0UL,                  0x8000000000000000UL, 0UL,                  0UL                  },
    /* u128::MAX */
    { ULONG_MAX,            ULONG_MAX,            2UL,                  0UL,                  0xfffffffffffffffeUL, ULONG_MAX            },
    { ULONG_MAX,            ULONG_MAX,            ULONG_MAX,            ULONG_MAX,            1UL,                  0UL                  },
    /* Cross-limb without and with overflow */
    { 0x0123456789abcdefUL, 0x0000000000000005UL, 0xfedcba9876543210UL, 0x0000000000000003UL, 0x2236d88fe5618cf0UL, 0xfedb6f319a203b5fUL },
    { 0xfedcba9876543210UL, 0x0000000000000003UL, 0x0123456789abcdefUL, 0x0000000000000005UL, 0x2236d88fe5618cf0UL, 0xfedb6f319a203b5fUL },
    { 0x1111111111111111UL, 0x2222222222222222UL, 0x3333333333333333UL, 0x4444444444444444UL, 0x2fc962fc962fc963UL, 0xa2b3c4d5e6f8091aUL },
  };

  for( ulong i=0UL; i<sizeof(vectors)/sizeof(vectors[0]); i++ ) {
    ulong saved_cu = 12345UL;
    vm->cu     = saved_cu;
    vm->reg[0] = 0xdeadbeefcafebabeUL;
    vm->reg[1] = vectors[i].a_lo;
    vm->reg[2] = vectors[i].a_hi;
    vm->reg[3] = vectors[i].b_lo;
    vm->reg[4] = vectors[i].b_hi;
    vm->reg[5] = 0x5555555555555555UL;
    vm->reg[6] = 0x6666666666666666UL;
    vm->reg[7] = 0x7777777777777777UL;
    vm->reg[8] = 0x8888888888888888UL;
    vm->reg[9] = 0x9999999999999999UL;
    ulong saved_r10 = vm->reg[10];

    int err = fd_vm_syscall_sol_multi3( vm, vm->reg[1], vm->reg[2], vm->reg[3], vm->reg[4], vm->reg[5] );
    FD_TEST( err==FD_VM_SUCCESS );
    FD_TEST( vm->reg[0]==vectors[i].exp_lo );
    FD_TEST( vm->reg[2]==vectors[i].exp_hi );
    /* All other registers and CU must remain unchanged */
    FD_TEST( vm->reg[1]==vectors[i].a_lo );
    FD_TEST( vm->reg[3]==vectors[i].b_lo );
    FD_TEST( vm->reg[4]==vectors[i].b_hi );
    FD_TEST( vm->reg[5]==0x5555555555555555UL );
    FD_TEST( vm->reg[6]==0x6666666666666666UL );
    FD_TEST( vm->reg[7]==0x7777777777777777UL );
    FD_TEST( vm->reg[8]==0x8888888888888888UL );
    FD_TEST( vm->reg[9]==0x9999999999999999UL );
    FD_TEST( vm->reg[10]==saved_r10 );
    FD_TEST( vm->cu==saved_cu );
  }
  vm->cu = orig_cu;
  fd_memcpy( vm->reg, orig_reg, sizeof(orig_reg) );
  FD_LOG_NOTICE(( "Passed test program (test_vm_syscall_sol_multi3)" ));
}

#define TEST_VM_U8_SLICE( _vaddr, _sz ) ((fd_vm_haddr_query_t){ .vaddr = (_vaddr), .align = FD_VM_ALIGN_RUST_U8,  .sz = (_sz), .is_slice = 1 })
#define TEST_VM_U64( _vaddr )           ((fd_vm_haddr_query_t){ .vaddr = (_vaddr), .align = FD_VM_ALIGN_RUST_U64, .sz = 8UL,   .is_slice = 0 })

static int
test_vm_translate_mut_helper( fd_vm_t *             vm,
                              fd_vm_haddr_query_t * query0,
                              fd_vm_haddr_query_t * query1,
                              fd_vm_haddr_query_t * query2 ) {
  fd_vm_haddr_query_t * queries[] = { query0, query1, query2 };
  FD_VM_TRANSLATE_MUT( vm, queries );
  return FD_VM_SUCCESS;
}

static void
test_vm_translate_mut( char const *        test_case_name,
                       fd_vm_t *           vm,
                       fd_vm_haddr_query_t query0,
                       fd_vm_haddr_query_t query1,
                       fd_vm_haddr_query_t query2,
                       int                 expected_err,
                       int                 expected_exec_err,
                       ulong               expected_segv_vaddr ) {
  vm->segv_vaddr = ULONG_MAX;
  int err = test_vm_translate_mut_helper( vm, &query0, &query1, &query2 );
  FD_TEST( err==expected_err );
  FD_TEST( vm->instr_ctx->txn_out->err.exec_err==expected_exec_err );
  FD_TEST( vm->segv_vaddr==expected_segv_vaddr );

  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );
  FD_LOG_NOTICE(( "Passed test program (%s)", test_case_name ));
}

int
main( int     argc,
      char ** argv ) {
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

  fd_runtime_t * runtime = fd_wksp_alloc_laddr( wksp, alignof(fd_runtime_t), sizeof(fd_runtime_t), wksp_tag );
  FD_TEST( runtime );

  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0U, 0UL ) );

  fd_sha256_t _sha[1];
  fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );

  fd_vm_t _vm[1];
  fd_vm_t * vm = fd_vm_join( fd_vm_new( _vm ) );
  FD_TEST( vm );

  ulong const rodata_sz = 500UL;
  uchar rodata[ rodata_sz ];
  set_memory_region( rodata, rodata_sz );

  /* Setup multi region input region. */
  ulong const input_sz = 1000UL;
  uchar input[ input_sz ];
  ulong const mem_regions_cnt = 4UL;
  fd_vm_input_region_t input_mem_regions[ mem_regions_cnt ];
  set_memory_region( input, input_sz );

  input_mem_regions[0] = (fd_vm_input_region_t){ .haddr = (ulong)input,         .region_sz = 100UL, .address_space_reserved = 100UL, .is_writable = 1, .vaddr_offset = 0UL };
  input_mem_regions[1] = (fd_vm_input_region_t){ .haddr = (ulong)input + 100UL, .region_sz = 1UL,   .address_space_reserved = 1UL,   .is_writable = 1, .vaddr_offset = 100UL };
  input_mem_regions[2] = (fd_vm_input_region_t){ .haddr = (ulong)input + 101UL, .region_sz = 400UL, .address_space_reserved = 400UL, .is_writable = 1, .vaddr_offset = 101UL };
  input_mem_regions[3] = (fd_vm_input_region_t){ .haddr = (ulong)input + 501UL, .region_sz = 499UL, .address_space_reserved = 499UL, .is_writable = 1, .vaddr_offset = 501UL };

  static fd_exec_instr_ctx_t instr_ctx[1];
  static fd_bank_t           bank[1];
  static fd_txn_out_t        txn_out[1];
  static fd_log_collector_t  log_collector[1];
  runtime->log.log_collector = log_collector;
  test_vm_minimal_exec_instr_ctx( instr_ctx, runtime, bank, txn_out );

  int vm_ok = !!fd_vm_init(
      /* vm                                     */ vm,
      /* instr_ctx                              */ instr_ctx,
      /* heap_max                               */ FD_VM_HEAP_DEFAULT,
      /* entry_cu                               */ FD_VM_COMPUTE_UNIT_LIMIT,
      /* rodata                                 */ rodata,
      /* rodata_sz                              */ rodata_sz,
      /* text                                   */ NULL,
      /* text_cnt                               */ 0UL,
      /* text_off                               */ 0UL,
      /* text_sz                                */ 0UL,
      /* entry_pc                               */ 0UL,
      /* calldests                              */ NULL,
      /* sbpf_version                           */ TEST_VM_DEFAULT_SBPF_VERSION,
      /* trace                                  */ NULL,
      /* sha                                    */ sha,
      /* mem_regions                            */ input_mem_regions,
      /* mem_regions_cnt                        */ (uint)mem_regions_cnt,
      /* mem_regions_accs                       */ NULL,
      /* is_deprecated                          */ 0,
      /* dump_syscall_to_pb                     */ 0,
      /* reg                                    */ (ulong[ FD_VM_REG_CNT ]){ 0 }
  );
  FD_TEST( vm_ok );
  fd_vm_mem_init_full( vm );

  test_vm_syscall_sysvar_errors( vm );
  test_vm_syscall_sol_multi3( vm );


  test_vm_syscall_sol_memset( "test_vm_syscall_sol_memset: memset at the heap region without offset",
                              vm,
                              FD_VM_MEM_MAP_HEAP_REGION_START,
                              (ulong)&vm->heap[0],
                              0UL,
                              100UL,
                              0UL, FD_VM_SUCCESS );

  test_vm_syscall_sol_memset( "test_vm_syscall_sol_memset: memset at the heap region with offset",
                              vm,
                              FD_VM_MEM_MAP_HEAP_REGION_START + 10UL,
                              (ulong)&vm->heap[10],
                              0UL,
                              100UL,
                              0UL, FD_VM_SUCCESS );

  // test we cannot memset at the rodata region
  test_vm_syscall_sol_memset( "test_vm_syscall_sol_memset: memset at the rodata region",
                              vm,
                              FD_VM_MEM_MAP_PROGRAM_REGION_START,
                              0UL,
                              0UL,
                              100UL,
                              0UL, FD_VM_SYSCALL_ERR_SEGFAULT );

  test_vm_syscall_sol_memset( "test_vm_syscall_sol_memset: memset across multiple input mem regions",
                              vm,
                              FD_VM_MEM_MAP_INPUT_REGION_START,
                              (ulong)&input,
                              1UL,
                              1000UL,
                              0UL, FD_VM_SYSCALL_ERR_SEGFAULT );

  test_vm_syscall_sol_memset( "test_vm_syscall_sol_memset: memset across multiple input mem regions 2",
                              vm,
                              FD_VM_MEM_MAP_INPUT_REGION_START,
                              (ulong)&input + 50UL,
                              1UL,
                              800UL,
                              0UL, FD_VM_SYSCALL_ERR_SEGFAULT );

  input_mem_regions[2].is_writable=0;
  test_vm_syscall_sol_memset( "test_vm_syscall_sol_memset: memset across multiple input mem regions invalid write",
                              vm,
                              FD_VM_MEM_MAP_INPUT_REGION_START,
                              (ulong)&input + 50UL,
                              1UL,
                              800UL,
                              0UL, FD_VM_SYSCALL_ERR_SEGFAULT );
  input_mem_regions[2].is_writable=1;



  test_vm_syscall_sol_memcpy( "test_vm_syscall_sol_memcpy: memcpy at the heap region",
                              vm,
                              FD_VM_MEM_MAP_HEAP_REGION_START,
                              FD_VM_MEM_MAP_HEAP_REGION_START + 100UL,
                              (ulong)&vm->heap[0],
                              (ulong)&vm->heap[100],
                              100UL,
                              0UL, FD_VM_SUCCESS );

  // test we can copy from ready only region to heap region
  test_vm_syscall_sol_memcpy( "test_vm_syscall_sol_memcpy: memcpy from read only region to heap region",
                              vm,
                              FD_VM_MEM_MAP_PROGRAM_REGION_START,
                              FD_VM_MEM_MAP_HEAP_REGION_START,
                              (ulong)&vm->rodata[0],
                              (ulong)&vm->heap[0],
                              100UL,
                              0UL, FD_VM_SUCCESS );

  // test we cannot copy from heap region to read only region
  test_vm_syscall_sol_memcpy( "test_vm_syscall_sol_memcpy: memcpy from heap region to read only region",
                              vm,
                              FD_VM_MEM_MAP_HEAP_REGION_START,
                              FD_VM_MEM_MAP_PROGRAM_REGION_START,
                              (ulong)&vm->heap[0],
                              (ulong)&vm->rodata[0],
                              100UL,
                              0UL, FD_VM_SYSCALL_ERR_SEGFAULT );

  // test we cannot copy more than the available size from the read-only region
  test_vm_syscall_sol_memcpy( "test_vm_syscall_sol_memcpy: memcpy from read only region to heap region",
                              vm,
                              FD_VM_MEM_MAP_PROGRAM_REGION_START,
                              FD_VM_MEM_MAP_HEAP_REGION_START,
                              (ulong)&vm->rodata[0],
                              (ulong)&vm->heap[0],
                              rodata_sz + 1UL,
                              0UL, FD_VM_SYSCALL_ERR_SEGFAULT );

  // test we cannot copy overlapping regions in heap where src is before dst
  test_vm_syscall_sol_memcpy( "test_vm_syscall_sol_memcpy: memcpy overlapping regions in heap - src before dst",
                              vm,
                              FD_VM_MEM_MAP_HEAP_REGION_START,
                              FD_VM_MEM_MAP_HEAP_REGION_START + 10UL,
                              (ulong)&vm->heap[0],
                              (ulong)&vm->heap[10],
                              100UL,
                              0UL, FD_VM_SYSCALL_ERR_COPY_OVERLAPPING );

  // test we cannot copy overlapping regions in heap where src is after dst
  test_vm_syscall_sol_memcpy( "test_vm_syscall_sol_memcpy: memcpy overlapping regions in heap - src after dst",
                              vm,
                              FD_VM_MEM_MAP_HEAP_REGION_START + 10UL,
                              FD_VM_MEM_MAP_HEAP_REGION_START,
                              (ulong)&vm->heap[10],
                              (ulong)&vm->heap[0],
                              100UL,
                              0UL, FD_VM_SYSCALL_ERR_COPY_OVERLAPPING );

  test_vm_syscall_sol_memcpy( "test_vm_syscall_sol_memcpy: memcpy in input (single region)",
                                vm,
                                FD_VM_MEM_MAP_INPUT_REGION_START + 10UL,
                                FD_VM_MEM_MAP_INPUT_REGION_START + 800UL,
                                vm->input_mem_regions[0].haddr + 10UL,
                                vm->input_mem_regions[0].haddr + 800UL,
                                50UL,
                                0UL, FD_VM_SUCCESS );

  test_vm_syscall_sol_memcpy( "test_vm_syscall_sol_memcpy: memcpy in input overlapping vaddr",
                                vm,
                                FD_VM_MEM_MAP_INPUT_REGION_START + 80UL,
                                FD_VM_MEM_MAP_INPUT_REGION_START + 120UL,
                                vm->input_mem_regions[0].haddr + 80UL,
                                vm->input_mem_regions[0].haddr + 120UL,
                                50UL,
                                0UL, FD_VM_SYSCALL_ERR_COPY_OVERLAPPING );

  test_vm_syscall_sol_memcpy( "test_vm_syscall_sol_memcpy: memcpy in input multiple regions",
                                vm,
                                FD_VM_MEM_MAP_INPUT_REGION_START + 50UL,
                                FD_VM_MEM_MAP_INPUT_REGION_START + 450UL,
                                vm->input_mem_regions[0].haddr + 50UL,
                                vm->input_mem_regions[0].haddr + 450UL,
                                100UL,
                                0UL, FD_VM_SYSCALL_ERR_SEGFAULT );

  test_vm_syscall_sol_memcpy( "test_vm_syscall_sol_memcpy: memcpy in input overlapping vaddr multiple regions",
                                vm,
                                FD_VM_MEM_MAP_INPUT_REGION_START + 50UL,
                                FD_VM_MEM_MAP_INPUT_REGION_START + 450UL,
                                vm->input_mem_regions[0].haddr + 50UL,
                                vm->input_mem_regions[0].haddr + 450UL,
                                500UL,
                                0UL, FD_VM_SYSCALL_ERR_COPY_OVERLAPPING );



  // test we can memmove from heap region to heap region
  test_vm_syscall_sol_memmove( "test_vm_syscall_sol_memmove: memmove from heap region to heap region",
                               vm,
                               FD_VM_MEM_MAP_HEAP_REGION_START,
                               FD_VM_MEM_MAP_HEAP_REGION_START + 100UL,
                               (ulong)&vm->heap[0],
                               (ulong)&vm->heap[100],
                               100UL,
                               0UL, FD_VM_SUCCESS );

  // test we can memmove overlapping regions in heap
  test_vm_syscall_sol_memmove( "test_vm_syscall_sol_memmove: memmove overlapping regions in heap",
                               vm,
                               FD_VM_MEM_MAP_HEAP_REGION_START,
                               FD_VM_MEM_MAP_HEAP_REGION_START + 10UL,
                               (ulong)&vm->heap[0],
                               (ulong)&vm->heap[10],
                               100UL,
                               0UL, FD_VM_SUCCESS );

  // test we can memmove from read only region to heap region
  test_vm_syscall_sol_memmove( "test_vm_syscall_sol_memmove: memmove from read only region to heap region",
                               vm,
                               FD_VM_MEM_MAP_PROGRAM_REGION_START,
                               FD_VM_MEM_MAP_HEAP_REGION_START,
                               (ulong)&vm->rodata[0],
                               (ulong)&vm->heap[0],
                               100UL,
                               0UL, FD_VM_SUCCESS );

  // test we cannot memmove from heap region to read only region
  test_vm_syscall_sol_memmove( "test_vm_syscall_sol_memmove: memmove from heap region to read only region",
                               vm,
                               FD_VM_MEM_MAP_HEAP_REGION_START,
                               FD_VM_MEM_MAP_PROGRAM_REGION_START,
                               (ulong)&vm->heap[0],
                               (ulong)&vm->rodata[0],
                               100UL,
                               0UL, FD_VM_SYSCALL_ERR_SEGFAULT );


  test_vm_syscall_sol_memmove( "test_vm_syscall_sol_memmove: memmove in input (single region)",
                              vm,
                              FD_VM_MEM_MAP_INPUT_REGION_START + 10UL,
                              FD_VM_MEM_MAP_INPUT_REGION_START + 800UL,
                              vm->input_mem_regions[0].haddr + 10UL,
                              vm->input_mem_regions[0].haddr + 800UL,
                              50UL,
                              0UL, FD_VM_SUCCESS );

  test_vm_syscall_sol_memmove( "test_vm_syscall_sol_memmove: memmove in input overlapping vaddr",
                              vm,
                              FD_VM_MEM_MAP_INPUT_REGION_START + 20UL,
                              FD_VM_MEM_MAP_INPUT_REGION_START + 30UL,
                              vm->input_mem_regions[0].haddr + 20UL,
                              vm->input_mem_regions[0].haddr + 30UL,
                              50UL,
                              0UL, FD_VM_SUCCESS );

  test_vm_syscall_sol_memmove( "test_vm_syscall_sol_memmove: memmove in input multiple regions",
                              vm,
                              FD_VM_MEM_MAP_INPUT_REGION_START + 50UL,
                              FD_VM_MEM_MAP_INPUT_REGION_START + 450UL,
                              vm->input_mem_regions[0].haddr + 50UL,
                              vm->input_mem_regions[0].haddr + 450UL,
                              100UL,
                              0UL, FD_VM_SYSCALL_ERR_SEGFAULT );

  test_vm_syscall_sol_memmove( "test_vm_syscall_sol_memmove: memmove in input overlapping vaddr multiple regions",
                                vm,
                                FD_VM_MEM_MAP_INPUT_REGION_START + 50UL,
                                FD_VM_MEM_MAP_INPUT_REGION_START + 450UL,
                                vm->input_mem_regions[0].haddr + 50UL,
                                vm->input_mem_regions[0].haddr + 450UL,
                                500UL,
                                0UL, FD_VM_SYSCALL_ERR_SEGFAULT );

  test_vm_translate_mut( "test_vm_translate_mut: non-overlapping writable queries",
                         vm,
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START,         32UL  ),
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START + 64UL,  29UL  ),
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START + 128UL, 170UL ),
                         FD_VM_SUCCESS, FD_VM_SUCCESS, ULONG_MAX );

  test_vm_translate_mut( "test_vm_translate_mut: overlapping queries",
                         vm,
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START,         32UL  ),
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START + 16UL,  29UL  ),
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START + 128UL, 170UL ),
                         FD_VM_SYSCALL_ERR_COPY_OVERLAPPING, FD_VM_SYSCALL_ERR_COPY_OVERLAPPING, ULONG_MAX );

  test_vm_translate_mut( "test_vm_translate_mut: access violation on a later query",
                         vm,
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START,         32UL  ),
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START + 16UL,  29UL  ),
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_PROGRAM_REGION_START,      170UL ),
                         FD_VM_SYSCALL_ERR_SEGFAULT, FD_VM_ERR_EBPF_ACCESS_VIOLATION, FD_VM_MEM_MAP_PROGRAM_REGION_START );

  test_vm_translate_mut( "test_vm_translate_mut: access violation on an earlier query",
                         vm,
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_PROGRAM_REGION_START,      32UL  ),
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START,         29UL  ),
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START + 64UL,  170UL ),
                         FD_VM_SYSCALL_ERR_SEGFAULT, FD_VM_ERR_EBPF_ACCESS_VIOLATION, FD_VM_MEM_MAP_PROGRAM_REGION_START );

  test_vm_translate_mut( "test_vm_translate_mut: unaligned query",
                         vm,
                         TEST_VM_U64(      FD_VM_MEM_MAP_HEAP_REGION_START + 1UL          ),
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START + 64UL,  29UL  ),
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START + 128UL, 170UL ),
                         FD_VM_SYSCALL_ERR_SEGFAULT, FD_VM_SYSCALL_ERR_UNALIGNED_POINTER, ULONG_MAX );

  test_vm_translate_mut( "test_vm_translate_mut: access violation on a later query",
                         vm,
                         TEST_VM_U64(      FD_VM_MEM_MAP_HEAP_REGION_START + 1UL          ),
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START + 64UL,  29UL  ),
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_PROGRAM_REGION_START,      170UL ),
                         FD_VM_SYSCALL_ERR_SEGFAULT, FD_VM_ERR_EBPF_ACCESS_VIOLATION, FD_VM_MEM_MAP_PROGRAM_REGION_START );

  test_vm_translate_mut( "test_vm_translate_mut: unaligned query beats an overlap",
                         vm,
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START,         32UL  ),
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START + 16UL,  29UL  ),
                         TEST_VM_U64(      FD_VM_MEM_MAP_HEAP_REGION_START + 129UL        ),
                         FD_VM_SYSCALL_ERR_SEGFAULT, FD_VM_SYSCALL_ERR_UNALIGNED_POINTER, ULONG_MAX );

  test_vm_translate_mut( "test_vm_translate_mut: empty slices are not touched",
                         vm,
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START,         32UL  ),
                         TEST_VM_U8_SLICE( (ulong)FD_VM_HIGH_REGION<<FD_VM_MEM_MAP_REGION_VIRT_ADDR_BITS, 0UL ),
                         TEST_VM_U8_SLICE( FD_VM_MEM_MAP_HEAP_REGION_START + 64UL,  170UL ),
                         FD_VM_SUCCESS, FD_VM_SUCCESS, ULONG_MAX );

  test_vm_syscall_sol_memcmp_search( vm );
  test_vm_syscall_sol_memcmp_alias( vm );

  // test for memcmp at the heap region
  test_vm_syscall_sol_memcmp( "test_vm_syscall_sol_memcmp: memcmp at the heap region",
                              vm,
                              FD_VM_MEM_MAP_HEAP_REGION_START,
                              FD_VM_MEM_MAP_HEAP_REGION_START + 100UL,
                              FD_VM_MEM_MAP_HEAP_REGION_START + 200UL,
                              (ulong)&vm->heap[0],
                              (ulong)&vm->heap[100],
                              (ulong)&vm->heap[200],
                              100UL,
                              0UL, FD_VM_SUCCESS );

  // test for memcmp at the read only region
  test_vm_syscall_sol_memcmp( "test_vm_syscall_sol_memcmp: memcmp at the read only region",
                              vm,
                              FD_VM_MEM_MAP_PROGRAM_REGION_START,
                              FD_VM_MEM_MAP_PROGRAM_REGION_START + 100UL,
                              FD_VM_MEM_MAP_HEAP_REGION_START,
                              (ulong)&vm->rodata[0],
                              (ulong)&vm->rodata[100],
                              (ulong)&vm->heap[0],
                              100UL,
                              0UL, FD_VM_SUCCESS );

  // test we cannot write memcmp results to read only region
  test_vm_syscall_sol_memcmp( "test_vm_syscall_sol_memcmp: memcmp write result to the read only region",
                              vm,
                              FD_VM_MEM_MAP_PROGRAM_REGION_START,
                              FD_VM_MEM_MAP_PROGRAM_REGION_START + 100UL,
                              FD_VM_MEM_MAP_PROGRAM_REGION_START + 200UL,
                              (ulong)&vm->rodata[0],
                              (ulong)&vm->rodata[100],
                              (ulong)&vm->rodata[200],
                              100UL,
                              0UL, FD_VM_SYSCALL_ERR_SEGFAULT );

  memset( (void*)input_mem_regions[0].haddr, 0xFF, 400UL );
  test_vm_syscall_sol_memcmp( "test_vm_syscall_sol_memcmp: memcmp input region equal",
                              vm,
                              FD_VM_MEM_MAP_INPUT_REGION_START,
                              FD_VM_MEM_MAP_INPUT_REGION_START + 48UL,
                              FD_VM_MEM_MAP_INPUT_REGION_START + 160UL,
                              input_mem_regions[0].haddr,
                              input_mem_regions[0].haddr + 48UL,
                              input_mem_regions[0].haddr + 160UL,
                              30UL,
                              0UL, FD_VM_SUCCESS );

  memset( (void*)input_mem_regions[0].haddr, 0xEE, 50UL );
  test_vm_syscall_sol_memcmp( "test_vm_syscall_sol_memcmp: memcmp input region not equal",
                              vm,
                              FD_VM_MEM_MAP_INPUT_REGION_START,
                              FD_VM_MEM_MAP_INPUT_REGION_START + 48UL,
                              FD_VM_MEM_MAP_INPUT_REGION_START + 160UL,
                              input_mem_regions[0].haddr,
                              input_mem_regions[0].haddr + 48UL,
                              input_mem_regions[0].haddr + 160UL,
                              30UL,
                              0UL, FD_VM_SUCCESS );

  uchar expected_log[ FD_VM_LOG_MAX ];
  ulong expected_log_sz = 0UL;

# define APPEND(msg,sz) do {                                                             \
    ulong _cpy_sz = fd_ulong_min( (sz), FD_VM_LOG_MAX - expected_log_sz );               \
    if( FD_LIKELY( _cpy_sz ) ) memcpy( expected_log + expected_log_sz, (msg), _cpy_sz ); \
    expected_log_sz += _cpy_sz;                                                          \
  } while(0)

  fd_log_collector_init( vm->instr_ctx->runtime->log.log_collector, 1 );

  expected_log_sz = 0UL;
  APPEND( "Program log: hello world", 24UL );
  memcpy( &vm->heap[0], "hello world", 11 );
  // test for collecting logs at the heap region
  test_vm_syscall_sol_log( "test_vm_syscall_sol_log: log at the heap region",
                           vm,
                           FD_VM_MEM_MAP_HEAP_REGION_START,
                           11UL,
                           0,
                           0,
                           expected_log, expected_log_sz );

  // test for collecting logs at the read only region
  expected_log_sz = 0UL;
  APPEND( "Program log: ", 13UL );
  APPEND( &vm->rodata[0], 100UL );
  test_vm_syscall_sol_log( "test_vm_syscall_sol_log: log at the read only region",
                           vm,
                           FD_VM_MEM_MAP_PROGRAM_REGION_START,
                           100UL,
                           0,
                           0,
                           expected_log, expected_log_sz );

  // test for writing logs that exceed the remaining space
  expected_log_sz = 0UL;
  APPEND( "Program log: ", 13UL );
  fd_memset( &vm->heap[0], 'x', FD_VM_LOG_MAX+1 );
  APPEND( &vm->heap[0], FD_VM_LOG_MAX );
  test_vm_syscall_sol_log( "test_vm_syscall_sol_log: log that exceeds the limit",
                           vm,
                           FD_VM_MEM_MAP_HEAP_REGION_START,
                           FD_VM_LOG_MAX + 1UL,
                           0,
                           0,
                           (uchar *)"Log truncated", 13 );

  // test for collecting log_64 at the heap region

  fd_log_collector_init( vm->instr_ctx->runtime->log.log_collector, 1 );

  expected_log_sz = 0UL;

  ulong r0 = fd_rng_ulong(rng);
  ulong r1 = fd_rng_ulong(rng);
  ulong r2 = fd_rng_ulong(rng);
  ulong r3 = fd_rng_ulong(rng);
  ulong r4 = fd_rng_ulong(rng);
  char  msg[1024];
  ulong msg_len = (ulong)sprintf( msg, "Program log: 0x%lx, 0x%lx, 0x%lx, 0x%lx, 0x%lx", r0, r1, r2, r3, r4 );

  APPEND( msg, msg_len );
  test_vm_syscall_sol_log_64( "test_vm_syscall_sol_log_64: log_64 at the heap region",
                              vm,
                              r0, r1, r2, r3, r4,
                              0UL, FD_VM_SUCCESS, expected_log, expected_log_sz );

  // test for collecting log_data at the heap region

  fd_log_collector_init( vm->instr_ctx->runtime->log.log_collector, 1 );

  expected_log_sz = 0UL;

  fd_vm_vec_t log_vec = { .addr = FD_VM_MEM_MAP_HEAP_REGION_START + 100, .len = 5UL };
  ulong data_chunk_num = 5UL;
  memcpy( &vm->heap[100], "abcde", 5 );
  for( ulong i=0UL; i<data_chunk_num; i++ ) memcpy( &vm->heap[0] + i*sizeof(fd_vm_vec_t), &log_vec, sizeof(log_vec) );
  APPEND( "Program data: YWJjZGU= YWJjZGU= YWJjZGU= YWJjZGU= YWJjZGU=", 58UL );
  test_vm_syscall_sol_log_data( "test_vm_syscall_sol_log_data: log_data at the heap region",
                                vm,
                                FD_VM_MEM_MAP_HEAP_REGION_START,
                                data_chunk_num,
                                0UL, FD_VM_SUCCESS, expected_log, expected_log_sz );

  /* With logs disabled, log_data must still charge CUs and fault on
     bad memory, but record nothing */

  fd_log_collector_t * log = vm->instr_ctx->runtime->log.log_collector;
  fd_log_collector_init( log, 0 );

  vm->reg[0] = 0UL;
  FD_TEST( fd_vm_syscall_sol_log_data( vm, FD_VM_MEM_MAP_HEAP_REGION_START, data_chunk_num, 0, 0, 0 )==FD_VM_SUCCESS );
  FD_TEST( vm->reg[0]==0UL );
  FD_TEST( fd_log_collector_debug_len( log )==0UL );
  FD_TEST( log->buf_sz==0UL );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

  fd_vm_vec_t oob_vec = { .addr = FD_VM_MEM_MAP_HEAP_REGION_START + vm->heap_max, .len = 5UL };
  memcpy( &vm->heap[0] + sizeof(fd_vm_vec_t), &oob_vec, sizeof(oob_vec) );
  FD_TEST( fd_vm_syscall_sol_log_data( vm, FD_VM_MEM_MAP_HEAP_REGION_START, data_chunk_num, 0, 0, 0 )==FD_VM_SYSCALL_ERR_SEGFAULT );
  FD_TEST( log->buf_sz==0UL );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

  FD_TEST( fd_vm_syscall_sol_log_data( vm, FD_VM_MEM_MAP_HEAP_REGION_START + vm->heap_max, 1UL, 0, 0, 0 )==FD_VM_SYSCALL_ERR_SEGFAULT );
  FD_TEST( log->buf_sz==0UL );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

# undef APPEND

  test_vm_syscall_sol_get_leader( vm, wksp, wksp_tag );

  fd_vm_delete    ( fd_vm_leave    ( vm  ) );
  fd_sha256_delete( fd_sha256_leave( sha ) );
  fd_rng_delete   ( fd_rng_leave   ( rng ) );

  test_syscall_tbl();
  test_syscall_set();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
