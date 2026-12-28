#include "fd_vm_syscall.h"
#include "../test_vm_util.h"
#include "../../runtime/fd_bank.h"
#include "../../../ballet/murmur3/fd_murmur3.h"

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
test_vm_syscall_sol_get_leaders( fd_vm_t * vm ) {
  ulong const heap_va   = FD_VM_MEM_MAP_HEAP_REGION_START;
  ulong const input_va  = FD_VM_MEM_MAP_INPUT_REGION_START;
  ulong const info_sz   = sizeof(fd_leader_info_t);
  ulong const cost      = 110UL; /* quoted by SIMD-0558 */
  ulong const r0        = 12345UL;

  fd_bank_t *      bank       = vm->instr_ctx->bank;
  fd_leader_info_t saved_info = bank->f.leader_info;
  uchar            saved_depr = vm->is_deprecated;
  ulong            saved_cu   = vm->cu;
  memset( bank->f.leader_info.identity.uc, 0x11, 32UL );
  memset( bank->f.leader_info.vote.uc,     0x22, 32UL );

  uchar expected[ 64 ];
  memset( expected,      0x11, 32UL );
  memset( expected+32UL, 0x22, 32UL );

  /* exec_err_kind is 0 (FD_EXECUTOR_ERR_KIND_NONE) on success */
# define SYSCALL FD_EXECUTOR_ERR_KIND_SYSCALL
# define EBPF    FD_EXECUTOR_ERR_KIND_EBPF
# define INSTR   FD_EXECUTOR_ERR_KIND_INSTR
  struct {
    ulong va; ulong max_len; ulong cu; uchar deprecated; int err; int err_kind;
  } const cases[] = {
    /* The count is returned regardless of max_len, never more than one
       entry is written, and a huge max_len does not overflow */
    { heap_va,     0UL,       cost, 0, FD_VM_SUCCESS, 0 },
    { heap_va,     1UL,       cost, 0, FD_VM_SUCCESS, 0 },
    { heap_va,     2UL,       cost, 0, FD_VM_SUCCESS, 0 },
    { heap_va,     1UL<<58,   cost, 0, FD_VM_SUCCESS, 0 },
    { heap_va,     ULONG_MAX, cost, 0, FD_VM_SUCCESS, 0 },
    /* No alignment requirement */
    { heap_va+1UL, 1UL,       cost, 0, FD_VM_SUCCESS, 0 },
    /* Only the bytes written need to be mapped */
    { heap_va+vm->heap_max-info_sz, ULONG_MAX, cost, 0, FD_VM_SUCCESS, 0 },

    /* CUs are consumed before anything else is checked */
    { heap_va,  1UL, cost-1UL, 0, FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED, INSTR },
    { heap_va,  0UL, cost-1UL, 0, FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED, INSTR },
    { input_va, 1UL, cost-1UL, 1, FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED, INSTR },

    /* The deprecated loader is rejected before the address is checked */
    { heap_va,  1UL, 1000UL, 1, FD_VM_SYSCALL_ERR_UNALIGNED_POINTER, SYSCALL },
    { input_va, 1UL, 1000UL, 1, FD_VM_SYSCALL_ERR_UNALIGNED_POINTER, SYSCALL },
    { 0UL,      0UL, 1000UL, 1, FD_VM_SYSCALL_ERR_UNALIGNED_POINTER, SYSCALL },

    /* The input region is rejected even if nothing would be written */
    { input_va,  0UL, 1000UL, 0, FD_VM_SYSCALL_ERR_INVALID_POINTER, SYSCALL },
    { input_va,  1UL, 1000UL, 0, FD_VM_SYSCALL_ERR_INVALID_POINTER, SYSCALL },
    { ULONG_MAX, 1UL, 1000UL, 0, FD_VM_SYSCALL_ERR_INVALID_POINTER, SYSCALL },

    /* Null, unmapped, read-only, off the end of a region, and just below
       the input region.  None of these are accessed if max_len is 0. */
    { 0UL,                                 1UL, 1000UL, 0, FD_VM_SYSCALL_ERR_SEGFAULT, EBPF },
    { 0x1000UL,                            1UL, 1000UL, 0, FD_VM_SYSCALL_ERR_SEGFAULT, EBPF },
    { FD_VM_MEM_MAP_PROGRAM_REGION_START,  1UL, 1000UL, 0, FD_VM_SYSCALL_ERR_SEGFAULT, EBPF },
    { heap_va+vm->heap_max-info_sz+1UL,    1UL, 1000UL, 0, FD_VM_SYSCALL_ERR_SEGFAULT, EBPF },
    { input_va-1UL,                        1UL, 1000UL, 0, FD_VM_SYSCALL_ERR_SEGFAULT, EBPF },
    { 0UL,                                 0UL, 1000UL, 0, FD_VM_SUCCESS, 0 },
    { 0x1000UL,                            0UL, 1000UL, 0, FD_VM_SUCCESS, 0 },
    { FD_VM_MEM_MAP_PROGRAM_REGION_START,  0UL, 1000UL, 0, FD_VM_SUCCESS, 0 },
    { heap_va+vm->heap_max-info_sz+1UL,    0UL, 1000UL, 0, FD_VM_SUCCESS, 0 },
    { input_va-1UL,                        0UL, 1000UL, 0, FD_VM_SUCCESS, 0 },
  };
# undef SYSCALL
# undef EBPF
# undef INSTR

  for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
    test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );
    memset( vm->heap, 0xaa, vm->heap_max );
    vm->cu            = cases[i].cu;
    vm->reg[0]        = r0;
    vm->is_deprecated = cases[i].deprecated;

    int err = fd_vm_syscall_sol_get_leaders( vm, cases[i].va, cases[i].max_len, 0UL, 0UL, 0UL );
    int ok  = err==FD_VM_SUCCESS;
    if( FD_UNLIKELY( err!=cases[i].err ) ) FD_LOG_ERR(( "case %lu: expected %i got %i", i, cases[i].err, err ));
    FD_TEST( vm->instr_ctx->txn_out->err.exec_err_kind==cases[i].err_kind );
    FD_TEST( vm->cu==fd_ulong_sat_sub( cases[i].cu, cost ) );
    FD_TEST( vm->reg[0]==fd_ulong_if( ok, 1UL, r0 ) );

    /* Everything outside of the one entry is untouched */
    ulong off = ( ok && cases[i].max_len ) ? cases[i].va-heap_va : ULONG_MAX;
    if( off!=ULONG_MAX ) {
      FD_TEST( !memcmp( vm->heap+off, expected, info_sz ) );
      memset( vm->heap+off, 0xaa, info_sz );
    }
    for( ulong j=0UL; j<vm->heap_max; j++ ) FD_TEST( vm->heap[j]==0xaa );
  }

  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );
  bank->f.leader_info = saved_info;
  vm->is_deprecated   = saved_depr;
  vm->cu              = saved_cu;
  FD_LOG_NOTICE(( "Passed test_vm_syscall_sol_get_leaders" ));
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
  uint get_leaders_key = fd_murmur3_32( "sol_get_leaders", 15UL, 0U );
  FD_TEST( multi3_key==0xdb0f6d13U );
  FD_TEST( get_leaders_key==0x9c98d679U );

  fd_features_t features[1];
  fd_features_disable_all( features );
  FD_TEST( fd_vm_syscall_set( 0UL, features, 0 )==(FD_SBPF_SYSCALL_BASE|FD_SBPF_SYSCALL_NODEPLOY) );
  FD_TEST( !fd_vm_syscall_query( sha512_key, fd_vm_syscall_set( 0UL, features, 0 ) ) );
  FD_TEST( !fd_vm_syscall_query( multi3_key, fd_vm_syscall_set( 0UL, features, 0 ) ) );
  FD_TEST( !fd_vm_syscall_query( multi3_key, fd_vm_syscall_set( 0UL, features, 1 ) ) );

  features->enable_sha512_syscall = 0UL;
  FD_TEST( fd_vm_syscall_query( sha512_key, fd_vm_syscall_set( 0UL, features, 0 ) ) );
  FD_TEST( !fd_vm_syscall_query( multi3_key, fd_vm_syscall_set( 0UL, features, 0 ) ) );

  features->enable_sol_multi3 = 0UL;
  FD_TEST( fd_vm_syscall_query( multi3_key, fd_vm_syscall_set( 0UL, features, 0 ) ) );
  FD_TEST( fd_vm_syscall_query( multi3_key, fd_vm_syscall_set( 0UL, features, 1 ) ) );

  /* Available from the activation slot on, also when deploying */
  FD_TEST( !fd_vm_syscall_query( get_leaders_key, fd_vm_syscall_set( 0UL, features, 0 ) ) );
  features->enable_get_leaders_syscall = 32UL;
  for( int is_deploy=0; is_deploy<2; is_deploy++ ) {
    FD_TEST( !fd_vm_syscall_query( get_leaders_key, fd_vm_syscall_set( 31UL, features, is_deploy ) ) );
    FD_TEST(  fd_vm_syscall_query( get_leaders_key, fd_vm_syscall_set( 32UL, features, is_deploy ) ) );
  }

  uint cpi_v2_key = fd_murmur3_32( "sol_invoke_signed_v2", 20UL, 0U );
  FD_TEST( !fd_vm_syscall_query( cpi_v2_key, fd_vm_syscall_set( 0UL, features, 0 ) ) );
  features->invoke_signed_v2 = 0UL;
  FD_TEST( fd_vm_syscall_query( cpi_v2_key, fd_vm_syscall_set( 0UL, features, 0 ) ) );
  FD_TEST( fd_vm_syscall_query( cpi_v2_key, fd_vm_syscall_set( 0UL, features, 1 ) ) );

  FD_TEST( fd_vm_syscall_set( 0UL, NULL, 0 )==FD_SBPF_SYSCALL_ALL );
  FD_TEST(  fd_vm_syscall_query( alloc_free_key, fd_vm_syscall_set( 0UL, NULL, 0 ) ) );
  FD_TEST( !fd_vm_syscall_query( alloc_free_key, fd_vm_syscall_set( 0UL, NULL, 1 ) ) );
  FD_TEST(  fd_vm_syscall_query( multi3_key,     fd_vm_syscall_set( 0UL, NULL, 0 ) ) );
  FD_TEST(  fd_vm_syscall_query( multi3_key,     fd_vm_syscall_set( 0UL, NULL, 1 ) ) );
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

static void
test_vm_syscall_sol_alloc_free_cu( fd_vm_t * vm ) {
  fd_features_t * features     = &vm->instr_ctx->bank->f.features;
  ulong           orig_cu      = vm->cu;
  ulong           orig_heap_sz = vm->heap_sz;
  ulong           orig_r0      = vm->reg[0];

  FD_TEST( !FD_FEATURE_ACTIVE_BANK( vm->instr_ctx->bank, reject_unregistered_static_syscalls ) );

  vm->cu      = FD_VM_COMPUTE_UNIT_LIMIT;
  vm->heap_sz = 0UL;
  FD_TEST( fd_vm_syscall_sol_alloc_free( vm, 8UL, 0UL, 0UL, 0UL, 0UL )==FD_VM_SUCCESS );
  FD_TEST( vm->reg[0]==FD_VM_MEM_MAP_HEAP_REGION_START );
  FD_TEST( vm->cu==FD_VM_COMPUTE_UNIT_LIMIT );

  FD_FEATURE_SET_ACTIVE( features, reject_unregistered_static_syscalls, 0UL );

  vm->cu = FD_VM_COMPUTE_UNIT_LIMIT;
  FD_TEST( fd_vm_syscall_sol_alloc_free( vm, 8UL, 0UL, 0UL, 0UL, 0UL )==FD_VM_SUCCESS );
  FD_TEST( vm->reg[0]==FD_VM_MEM_MAP_HEAP_REGION_START+8UL );
  FD_TEST( vm->cu==FD_VM_COMPUTE_UNIT_LIMIT-FD_VM_SYSCALL_BASE_COST );

  vm->cu = FD_VM_COMPUTE_UNIT_LIMIT;
  FD_TEST( fd_vm_syscall_sol_alloc_free( vm, 0UL, FD_VM_MEM_MAP_HEAP_REGION_START, 0UL, 0UL, 0UL )==FD_VM_SUCCESS );
  FD_TEST( vm->reg[0]==0UL );
  FD_TEST( vm->cu==FD_VM_COMPUTE_UNIT_LIMIT-FD_VM_SYSCALL_BASE_COST );

  vm->cu = FD_VM_SYSCALL_BASE_COST;
  FD_TEST( fd_vm_syscall_sol_alloc_free( vm, 8UL, 0UL, 0UL, 0UL, 0UL )==FD_VM_SUCCESS );
  FD_TEST( vm->cu==0UL );

  ulong heap_sz = vm->heap_sz;
  vm->cu = FD_VM_SYSCALL_BASE_COST-1UL;
  FD_TEST( fd_vm_syscall_sol_alloc_free( vm, 8UL, 0UL, 0UL, 0UL, 0UL )==FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED );
  FD_TEST( vm->cu==0UL );
  FD_TEST( vm->heap_sz==heap_sz );
  test_vm_clear_txn_ctx_err( vm->instr_ctx->txn_out );

  FD_FEATURE_SET_ACTIVE( features, reject_unregistered_static_syscalls, FD_FEATURE_DISABLED );
  vm->cu      = orig_cu;
  vm->heap_sz = orig_heap_sz;
  vm->reg[0]  = orig_r0;
  FD_LOG_NOTICE(( "Passed test program (test_vm_syscall_sol_alloc_free_cu)" ));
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
  test_vm_syscall_sol_get_leaders( vm );
  test_vm_syscall_sol_alloc_free_cu( vm );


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

  fd_vm_delete    ( fd_vm_leave    ( vm  ) );
  fd_sha256_delete( fd_sha256_leave( sha ) );
  fd_rng_delete   ( fd_rng_leave   ( rng ) );

  test_syscall_tbl();
  test_syscall_set();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
