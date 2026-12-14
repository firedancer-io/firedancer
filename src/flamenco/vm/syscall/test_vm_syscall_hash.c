#include "fd_vm_syscall.h"
#include "../test_vm_util.h"
#include "../../runtime/fd_bank.h"

#include "../../../ballet/sha512/fd_sha512.h"
#include "../../../ballet/keccak256/fd_keccak256.h"

/* Generic test harness for all hash syscalls (sha256, keccak256, sha512).
   They all share the same interface and CU model; only the hash algo and
   output size differ.  sol_keccak_p1600 is tested on its own below. */

typedef struct {
  char const *           name;
  fd_sbpf_syscall_func_t syscall_fn;
  ulong                  hash_sz;
  uchar                  expected_empty[64];
  uchar                  expected_abc[64];
} hash_test_spec_t;

static void
test_hash_empty( fd_vm_t * vm, hash_test_spec_t const * spec ) {
  ulong result_offset = 0UL;
  memset( vm->heap + result_offset, 0xcc, spec->hash_sz );

  int err = spec->syscall_fn( vm, 0UL, 0UL,
      FD_VM_MEM_MAP_HEAP_REGION_START + result_offset,
      0UL, 0UL );

  FD_TEST( err==FD_VM_SUCCESS );
  FD_TEST( vm->reg[0]==0UL );
  FD_TEST( !memcmp( vm->heap + result_offset, spec->expected_empty, spec->hash_sz ) );
  FD_LOG_NOTICE(( "Passed: %s empty input", spec->name ));
}

static void
test_hash_abc( fd_vm_t * vm, hash_test_spec_t const * spec ) {
  ulong data_offset   = 256UL;
  ulong vec_offset    = 128UL;
  ulong result_offset = 0UL;

  memcpy( vm->heap + data_offset, "abc", 3 );

  fd_vm_vec_t vec = {
    .addr = FD_VM_MEM_MAP_HEAP_REGION_START + data_offset,
    .len  = 3UL
  };
  memcpy( vm->heap + vec_offset, &vec, sizeof(fd_vm_vec_t) );

  memset( vm->heap + result_offset, 0xcc, spec->hash_sz );

  int err = spec->syscall_fn( vm,
      FD_VM_MEM_MAP_HEAP_REGION_START + vec_offset,
      1UL,
      FD_VM_MEM_MAP_HEAP_REGION_START + result_offset,
      0UL, 0UL );

  FD_TEST( err==FD_VM_SUCCESS );
  FD_TEST( vm->reg[0]==0UL );
  FD_TEST( !memcmp( vm->heap + result_offset, spec->expected_abc, spec->hash_sz ) );
  FD_LOG_NOTICE(( "Passed: %s \"abc\"", spec->name ));
}

static void
test_hash_two_slices( fd_vm_t * vm, hash_test_spec_t const * spec ) {
  /* Hash "abc"+"def" via two slices, then verify by hashing "abc"+"def"
     as a single 1-slice call. */
  ulong data_offset1  = 256UL;
  ulong data_offset2  = 320UL;
  ulong vec_offset    = 128UL;
  ulong result_offset = 0UL;

  memcpy( vm->heap + data_offset1, "abc", 3 );
  memcpy( vm->heap + data_offset2, "def", 3 );

  fd_vm_vec_t vecs[2] = {
    { .addr = FD_VM_MEM_MAP_HEAP_REGION_START + data_offset1, .len = 3UL },
    { .addr = FD_VM_MEM_MAP_HEAP_REGION_START + data_offset2, .len = 3UL }
  };
  memcpy( vm->heap + vec_offset, vecs, sizeof(vecs) );

  memset( vm->heap + result_offset, 0xcc, spec->hash_sz );

  int err = spec->syscall_fn( vm,
      FD_VM_MEM_MAP_HEAP_REGION_START + vec_offset,
      2UL,
      FD_VM_MEM_MAP_HEAP_REGION_START + result_offset,
      0UL, 0UL );

  FD_TEST( err==FD_VM_SUCCESS );
  FD_TEST( vm->reg[0]==0UL );

  /* Now hash "abcdef" as a single slice and compare */
  ulong data_offset_full = 384UL;
  ulong vec_offset2      = 448UL;
  ulong result_offset2   = 512UL;

  memcpy( vm->heap + data_offset_full, "abcdef", 6 );

  fd_vm_vec_t vec_full = {
    .addr = FD_VM_MEM_MAP_HEAP_REGION_START + data_offset_full,
    .len  = 6UL
  };
  memcpy( vm->heap + vec_offset2, &vec_full, sizeof(fd_vm_vec_t) );

  memset( vm->heap + result_offset2, 0xcc, spec->hash_sz );

  int err2 = spec->syscall_fn( vm,
      FD_VM_MEM_MAP_HEAP_REGION_START + vec_offset2,
      1UL,
      FD_VM_MEM_MAP_HEAP_REGION_START + result_offset2,
      0UL, 0UL );

  FD_TEST( err2==FD_VM_SUCCESS );
  FD_TEST( vm->reg[0]==0UL );
  FD_TEST( !memcmp( vm->heap + result_offset, vm->heap + result_offset2, spec->hash_sz ) );
  FD_LOG_NOTICE(( "Passed: %s two slices", spec->name ));
}

static void
test_hash_too_many_slices( fd_vm_t * vm, hash_test_spec_t const * spec ) {
  ulong result_offset = 0UL;
  memset( vm->heap + result_offset, 0xcc, spec->hash_sz );

  int err = spec->syscall_fn( vm,
      0UL,
      FD_VM_SHA256_MAX_SLICES + 1UL,
      FD_VM_MEM_MAP_HEAP_REGION_START + result_offset,
      0UL, 0UL );

  FD_TEST( err==FD_VM_SYSCALL_ERR_TOO_MANY_SLICES );
  FD_LOG_NOTICE(( "Passed: %s too many slices", spec->name ));
}

static void
test_hash_all( fd_vm_t * vm, hash_test_spec_t const * spec ) {
  /* Reset CU budget before each hash function's test suite */
  vm->cu = FD_VM_COMPUTE_UNIT_LIMIT;
  test_hash_empty(           vm, spec );
  vm->cu = FD_VM_COMPUTE_UNIT_LIMIT;
  test_hash_abc(             vm, spec );
  vm->cu = FD_VM_COMPUTE_UNIT_LIMIT;
  test_hash_two_slices(      vm, spec );
  vm->cu = FD_VM_COMPUTE_UNIT_LIMIT;
  test_hash_too_many_slices( vm, spec );
  /* Clear error fields so the next hash function doesn't trip
     the FD_VM_TEST_ERR_OVERWRITE handholding assertion. */
  vm->instr_ctx->txn_out->err.exec_err      = 0;
  vm->instr_ctx->txn_out->err.exec_err_kind = 0;
}

/* Keccak-p[1600,12] and Keccak-p[1600,24] of the all-zero state. */

static ulong const p1600_zero_12[25] = {
  0x8e5e5438b9a78617UL, 0xd9cd6a50f259d01eUL, 0x87b8e7c652a91f35UL, 0x1093e067cde4e0c5UL,
  0xb033ab90f2d95a45UL, 0xe0a72f72a8dd1a45UL, 0xc53780aa14672f9cUL, 0x3edd47f50051071dUL,
  0xb3a31d310c178accUL, 0x79b586a59257aaa0UL, 0xbc4a7c3db3b1f99bUL, 0x68874063e68a6793UL,
  0x5c6c03332e0e2566UL, 0x9caa1202b9f030daUL, 0x5f3b9a782bcf7a9fUL, 0xe536c1e061ae7923UL,
  0x6de9b618b73c87ecUL, 0x2abed1f170918ac2UL, 0x6aabbd53daed24b7UL, 0xbfc1416a2c2ee15aUL,
  0xc6cfe036b90952afUL, 0x45503617dc7060d7UL, 0x625611b2c29f7ae4UL, 0xd43671db2c30647aUL,
  0xcffd0d76222ca01cUL
};

static ulong const p1600_zero_24[25] = {
  0xf1258f7940e1dde7UL, 0x84d5ccf933c0478aUL, 0xd598261ea65aa9eeUL, 0xbd1547306f80494dUL,
  0x8b284e056253d057UL, 0xff97a42d7f8e6fd4UL, 0x90fee5a0a44647c4UL, 0x8c5bda0cd6192e76UL,
  0xad30a6f71b19059cUL, 0x30935ab7d08ffc64UL, 0xeb5aa93f2317d635UL, 0xa9a6e6260d712103UL,
  0x81a57c16dbcf555fUL, 0x43b831cd0347c826UL, 0x01f22f1a11a5569fUL, 0x05e5635a21d9ae61UL,
  0x64befef28cc970f2UL, 0x613670957bc46611UL, 0xb87c5a554fd00ecbUL, 0x8c3ee88a1ccf32c8UL,
  0x940c7922ae3a2614UL, 0x1841f924a2c509e4UL, 0x16f53526e70465c2UL, 0x75f644e97f30a13bUL,
  0xeaf1ff7b5ceca249UL
};

/* p1600_call invokes sol_keccak_p1600 with cu compute units available
   and returns its error code.  The recorded error is checked against
   the return value and cleared. */

static int
p1600_call( fd_vm_t * vm,
            ulong     state_addr,
            ulong     rounds,
            ulong     cu ) {
  vm->cu     = cu;
  vm->reg[0] = 0xccccUL;
  int err = fd_vm_syscall_sol_keccak_p1600( vm, state_addr, rounds, 0UL, 0UL, 0UL );
  if( err==FD_VM_SUCCESS ) {
    FD_TEST( vm->reg[0]==0UL );
    FD_TEST( !vm->instr_ctx->txn_out->err.exec_err );
  } else {
    FD_TEST( vm->reg[0]==0xccccUL );
    FD_TEST( vm->instr_ctx->txn_out->err.exec_err );
  }
  vm->instr_ctx->txn_out->err.exec_err      = 0;
  vm->instr_ctx->txn_out->err.exec_err_kind = 0;
  return err;
}

static void
test_keccak_p1600( fd_vm_t * vm ) {
  ulong const heap  = FD_VM_MEM_MAP_HEAP_REGION_START;
  ulong const cu    = FD_VM_COMPUTE_UNIT_LIMIT;
  ulong const cost[2]   = { 70UL, 130UL };
  ulong const rounds[2] = { 12UL,  24UL };
  ulong ptn[ 25 ];
  for( ulong i=0UL; i<200UL; i++ ) ((uchar *)ptn)[ i ] = (uchar)i;

  FD_TEST( FD_VM_KECCAK_P1600_BASE_COST+12UL*FD_VM_KECCAK_P1600_ROUND_COST==cost[0] );
  FD_TEST( FD_VM_KECCAK_P1600_BASE_COST+24UL*FD_VM_KECCAK_P1600_ROUND_COST==cost[1] );

  /* Known answers, in place, bytes around the state untouched */

  for( ulong k=0UL; k<2UL; k++ ) {
    ulong const * zero = k ? p1600_zero_24 : p1600_zero_12;
    memset( vm->heap, 0xcc, 512UL );
    memset( vm->heap+64UL, 0, 200UL );
    FD_TEST( p1600_call( vm, heap+64UL, rounds[k], cu )==FD_VM_SUCCESS );
    FD_TEST( vm->cu==cu-cost[k] );
    FD_TEST( !memcmp( vm->heap+64UL, zero, 200UL ) );
    for( ulong i=0UL;   i< 64UL; i++ ) FD_TEST( vm->heap[i]==0xcc );
    for( ulong i=264UL; i<512UL; i++ ) FD_TEST( vm->heap[i]==0xcc );

    ulong expected[ 25 ]; memcpy( expected, ptn, sizeof(expected) );
    fd_keccak256_p1600( expected, rounds[k] );
    memcpy( vm->heap+64UL, ptn, 200UL );
    FD_TEST( p1600_call( vm, heap+64UL, rounds[k], cu )==FD_VM_SUCCESS );
    FD_TEST( !memcmp( vm->heap+64UL, expected, 200UL ) );
  }

  /* The last 200 bytes of the heap are a valid state, one word further
     is not */

  memset( vm->heap+FD_VM_HEAP_DEFAULT-208UL, 0, 208UL );
  FD_TEST( p1600_call( vm, heap+FD_VM_HEAP_DEFAULT-200UL, 12UL, cu )==FD_VM_SUCCESS );
  FD_TEST( !memcmp( vm->heap+FD_VM_HEAP_DEFAULT-200UL, p1600_zero_12, 200UL ) );
  for( ulong i=0UL; i<8UL; i++ ) FD_TEST( !vm->heap[ FD_VM_HEAP_DEFAULT-208UL+i ] );
  FD_TEST( p1600_call( vm, heap+FD_VM_HEAP_DEFAULT-192UL, 12UL, cu )==FD_VM_SYSCALL_ERR_SEGFAULT );
  FD_TEST( vm->cu==cu-70UL );

  /* rounds is neither 12 nor 24: nothing is charged */

  static ulong const bad_rounds[] = { 0UL, 1UL, 11UL, 13UL, 23UL, 25UL, 36UL, 48UL, 12UL|(1UL<<32), 24UL|(1UL<<63), ULONG_MAX };
  memcpy( vm->heap+64UL, ptn, 200UL );
  for( ulong i=0UL; i<sizeof(bad_rounds)/sizeof(bad_rounds[0]); i++ ) {
    FD_TEST( p1600_call( vm, heap+64UL, bad_rounds[i], cu )==FD_VM_SYSCALL_ERR_INVALID_ATTRIBUTE );
    FD_TEST( vm->cu==cu );
    FD_TEST( p1600_call( vm, heap+64UL, bad_rounds[i], 0UL )==FD_VM_SYSCALL_ERR_INVALID_ATTRIBUTE ); /* before the budget */
    FD_TEST( p1600_call( vm, heap+65UL, bad_rounds[i], cu  )==FD_VM_SYSCALL_ERR_INVALID_ATTRIBUTE ); /* before the alignment */
    FD_TEST( p1600_call( vm, 0UL,       bad_rounds[i], cu  )==FD_VM_SYSCALL_ERR_INVALID_ATTRIBUTE ); /* before the address */
  }
  FD_TEST( !memcmp( vm->heap+64UL, ptn, 200UL ) );

  /* Compute budget: the exact cost is enough, one less is not */

  for( ulong k=0UL; k<2UL; k++ ) {
    memcpy( vm->heap+64UL, ptn, 200UL );
    FD_TEST( p1600_call( vm, heap+64UL, rounds[k], cost[k]-1UL )==FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED );
    FD_TEST( vm->cu==0UL );
    FD_TEST( p1600_call( vm, heap+64UL, rounds[k], 0UL         )==FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED );
    FD_TEST( p1600_call( vm, heap+65UL, rounds[k], cost[k]-1UL )==FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED ); /* before the alignment */
    FD_TEST( p1600_call( vm, 0UL,       rounds[k], cost[k]-1UL )==FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED ); /* before the address */
    FD_TEST( !memcmp( vm->heap+64UL, ptn, 200UL ) );
    FD_TEST( p1600_call( vm, heap+64UL, rounds[k], cost[k]     )==FD_VM_SUCCESS );
    FD_TEST( vm->cu==0UL );
  }

  /* state is not aligned to 8: charged, state untouched */

  memcpy( vm->heap+64UL, ptn, 200UL );
  for( ulong off=1UL; off<8UL; off++ ) {
    FD_TEST( p1600_call( vm, heap+64UL+off, 24UL, cu )==FD_VM_SYSCALL_ERR_UNALIGNED_POINTER );
    FD_TEST( vm->cu==cu-130UL );
    FD_TEST( p1600_call( vm, off,           12UL, cu )==FD_VM_SYSCALL_ERR_UNALIGNED_POINTER ); /* before the address */
    FD_TEST( p1600_call( vm, ULONG_MAX-off+1UL, 12UL, cu )==FD_VM_SYSCALL_ERR_UNALIGNED_POINTER );
  }
  FD_TEST( !memcmp( vm->heap+64UL, ptn, 200UL ) );

  /* The same holds when the VM does not check alignment on translation */

  uchar is_deprecated = vm->is_deprecated;
  vm->is_deprecated = 1;
  FD_TEST( p1600_call( vm, heap+65UL, 12UL, cu )==FD_VM_SYSCALL_ERR_UNALIGNED_POINTER );
  FD_TEST( p1600_call( vm, heap+64UL, 12UL, cu )==FD_VM_SUCCESS );
  vm->is_deprecated = is_deprecated;

  /* Invalid address: unmapped, read-only, past the end of a region,
     wrapping around the address space */

  static ulong const bad_addr[] = {
    0UL,
    8UL,
    FD_VM_MEM_MAP_PROGRAM_REGION_START,                 /* rodata is 64 bytes, read-only */
    FD_VM_MEM_MAP_HEAP_REGION_START-8UL,
    FD_VM_MEM_MAP_HEAP_REGION_START+FD_VM_HEAP_DEFAULT-192UL,
    FD_VM_MEM_MAP_HEAP_REGION_START+FD_VM_HEAP_DEFAULT-8UL,
    FD_VM_MEM_MAP_HEAP_REGION_START+FD_VM_HEAP_DEFAULT,
    FD_VM_MEM_MAP_INPUT_REGION_START,                   /* no input region */
    ULONG_MAX-199UL,
    ULONG_MAX-7UL
  };
  for( ulong i=0UL; i<sizeof(bad_addr)/sizeof(bad_addr[0]); i++ ) {
    for( ulong k=0UL; k<2UL; k++ ) {
      FD_TEST( p1600_call( vm, bad_addr[i], rounds[k], cu )==FD_VM_SYSCALL_ERR_SEGFAULT );
      FD_TEST( vm->cu==cu-cost[k] );
    }
  }

  FD_LOG_NOTICE(( "Passed: keccak_p1600" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  char const * _page_sz = fd_env_strip_cmdline_cstr ( &argc, &argv, "--page-sz",  NULL, "gigantic"      );
  ulong        page_cnt = fd_env_strip_cmdline_ulong( &argc, &argv, "--page-cnt", NULL, 1UL             );
  ulong        near_cpu = fd_env_strip_cmdline_ulong( &argc, &argv, "--near-cpu", NULL, fd_log_cpu_id() );
  ulong        wksp_tag = fd_env_strip_cmdline_ulong( &argc, &argv, "--wksp-tag", NULL, 1234UL          );

  fd_wksp_t * wksp = fd_wksp_new_anonymous( fd_cstr_to_shmem_page_sz( _page_sz ), page_cnt, near_cpu, "wksp", 0UL );
  FD_TEST( wksp );

  fd_runtime_t * runtime = fd_wksp_alloc_laddr( wksp, alignof(fd_runtime_t), sizeof(fd_runtime_t), wksp_tag );
  FD_TEST( runtime );

  fd_sha256_t _sha[1];
  fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );

  fd_vm_t _vm[1];
  fd_vm_t * vm = fd_vm_join( fd_vm_new( _vm ) );
  FD_TEST( vm );

  ulong const rodata_sz = 64UL;
  uchar rodata[ rodata_sz ];
  memset( rodata, 0, rodata_sz );

  static fd_exec_instr_ctx_t instr_ctx[1];
  static fd_bank_t           bank[1];
  static fd_txn_out_t        txn_out[1];
  static fd_log_collector_t  log_collector[1];
  runtime->log.log_collector = log_collector;
  test_vm_minimal_exec_instr_ctx( instr_ctx, runtime, bank, txn_out );

  /* Activate feature-gated syscalls */
  FD_FEATURE_SET_ACTIVE( &bank->f.features, enable_sha512_syscall,       0UL );
  FD_FEATURE_SET_ACTIVE( &bank->f.features, enable_keccak_p1600_syscall, 0UL );

  int vm_ok = !!fd_vm_init(
      vm, instr_ctx, FD_VM_HEAP_DEFAULT, FD_VM_COMPUTE_UNIT_LIMIT,
      rodata, rodata_sz, NULL, 0UL, 0UL, 0UL, 0UL, NULL,
      TEST_VM_DEFAULT_SBPF_VERSION, NULL, sha,
      NULL, 0U, NULL, 0,
      0, (ulong[ FD_VM_REG_CNT ]){ 0 } );
  FD_TEST( vm_ok );

  /* Test specs: {name, fn, hash_sz, expected_empty, expected_abc} */

  hash_test_spec_t const specs[] = {
    { .name       = "sha256",
      .syscall_fn = fd_vm_syscall_sol_sha256,
      .hash_sz    = 32UL,
      .expected_empty = {
        0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,
        0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55 },
      .expected_abc = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad },
    },
    { .name       = "keccak256",
      .syscall_fn = fd_vm_syscall_sol_keccak256,
      .hash_sz    = 32UL,
      .expected_empty = {
        0xc5,0xd2,0x46,0x01,0x86,0xf7,0x23,0x3c,0x92,0x7e,0x7d,0xb2,0xdc,0xc7,0x03,0xc0,
        0xe5,0x00,0xb6,0x53,0xca,0x82,0x27,0x3b,0x7b,0xfa,0xd8,0x04,0x5d,0x85,0xa4,0x70 },
      .expected_abc = {
        0x4e,0x03,0x65,0x7a,0xea,0x45,0xa9,0x4f,0xc7,0xd4,0x7b,0xa8,0x26,0xc8,0xd6,0x67,
        0xc0,0xd1,0xe6,0xe3,0x3a,0x64,0xa0,0x36,0xec,0x44,0xf5,0x8f,0xa1,0x2d,0x6c,0x45 },
    },
    { .name       = "sha512",
      .syscall_fn = fd_vm_syscall_sol_sha512,
      .hash_sz    = 64UL,
      .expected_empty = {
        0xcf,0x83,0xe1,0x35,0x7e,0xef,0xb8,0xbd,0xf1,0x54,0x28,0x50,0xd6,0x6d,0x80,0x07,
        0xd6,0x20,0xe4,0x05,0x0b,0x57,0x15,0xdc,0x83,0xf4,0xa9,0x21,0xd3,0x6c,0xe9,0xce,
        0x47,0xd0,0xd1,0x3c,0x5d,0x85,0xf2,0xb0,0xff,0x83,0x18,0xd2,0x87,0x7e,0xec,0x2f,
        0x63,0xb9,0x31,0xbd,0x47,0x41,0x7a,0x81,0xa5,0x38,0x32,0x7a,0xf9,0x27,0xda,0x3e },
      .expected_abc = {
        0xdd,0xaf,0x35,0xa1,0x93,0x61,0x7a,0xba,0xcc,0x41,0x73,0x49,0xae,0x20,0x41,0x31,
        0x12,0xe6,0xfa,0x4e,0x89,0xa9,0x7e,0xa2,0x0a,0x9e,0xee,0xe6,0x4b,0x55,0xd3,0x9a,
        0x21,0x92,0x99,0x2a,0x27,0x4f,0xc1,0xa8,0x36,0xba,0x3c,0x23,0xa3,0xfe,0xeb,0xbd,
        0x45,0x4d,0x44,0x23,0x64,0x3c,0xe8,0x0e,0x2a,0x9a,0xc9,0x4f,0xa5,0x4c,0xa4,0x9f },
    },
  };

  ulong spec_cnt = sizeof(specs) / sizeof(specs[0]);
  for( ulong i=0UL; i<spec_cnt; i++ ) {
    FD_LOG_NOTICE(( "--- Testing %s ---", specs[i].name ));
    test_hash_all( vm, &specs[i] );
  }

  FD_LOG_NOTICE(( "--- Testing keccak_p1600 ---" ));
  test_keccak_p1600( vm );

  fd_vm_delete    ( fd_vm_leave    ( vm  ) );
  fd_sha256_delete( fd_sha256_leave( sha ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
