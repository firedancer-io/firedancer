#include "fd_recomp.h"
#include "fd_recomp_ir.h"
#include "fd_recomp_idiv.h"
#include "../fd_vm_private.h"
#include "../syscall/fd_vm_syscall.h"
#include "../../../ballet/sbpf/fd_sbpf_opcodes.h"
#include "../../../ballet/murmur3/fd_murmur3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Helper: run identical sBPFv3 program through fd_vm_exec (interpreter)
   and fd_recomp_exec (RECOMP JIT), asserting bit-exact VM state equality. */

typedef struct diff_cfg {
  ulong const * text;
  ulong         text_cnt;
  uchar const * rodata;
  ulong         rodata_sz;
  uchar const * input_init;
  ulong         input_sz;
  uchar         input_writable;
  ulong         entry_pc;
  ulong         cu;
  ulong         heap_max;
  ulong         init_reg[ FD_VM_REG_CNT ];
  uint          syscall_set;
  int           skip_validate;
  int           strict_ooc_pc; /* 0 allows OOC pc/ic tolerance per SVM spec */
} diff_cfg_t;

static fd_vm_t * g_vm_interp;
static fd_vm_t * g_vm_recomp;
static fd_sha256_t g_sha[1];

static int
run_diff_case( fd_recomp_t *         recomp,
               char const *       name,
               diff_cfg_t const * cfg,
               int                expect_valid_err_check,
               int                expected_err ) {
  static uchar in_a[ 8192 ] __attribute__((aligned(16)));
  static uchar in_b[ 8192 ] __attribute__((aligned(16)));
  FD_TEST( cfg->input_sz <= sizeof(in_a) );

  if( cfg->input_sz && cfg->input_init ) {
    memcpy( in_a, cfg->input_init, cfg->input_sz );
    memcpy( in_b, cfg->input_init, cfg->input_sz );
  } else {
    memset( in_a, 0, cfg->input_sz );
    memset( in_b, 0, cfg->input_sz );
  }

  fd_vm_input_region_t reg_a[1] = {{
    .vaddr_offset           = 0UL,
    .haddr                  = (ulong)in_a,
    .region_sz              = (uint)cfg->input_sz,
    .address_space_reserved = cfg->input_sz,
    .is_writable            = cfg->input_writable,
    .acc_region_meta_idx    = ULONG_MAX,
  }};
  fd_vm_input_region_t reg_b[1] = {{
    .vaddr_offset           = 0UL,
    .haddr                  = (ulong)in_b,
    .region_sz              = (uint)cfg->input_sz,
    .address_space_reserved = cfg->input_sz,
    .is_writable            = cfg->input_writable,
    .acc_region_meta_idx    = ULONG_MAX,
  }};

  ulong heap_max = cfg->heap_max ? cfg->heap_max : FD_VM_HEAP_DEFAULT;
  uchar const * rodata = cfg->rodata ? cfg->rodata : (uchar const *)cfg->text;
  ulong rodata_sz = cfg->rodata ? cfg->rodata_sz : (cfg->text_cnt * 8UL);

  /* Dirty stack & heap identically so lazy-zeroing bugs show up! */
  memset( g_vm_interp->stack, 0xA5, sizeof(g_vm_interp->stack) );
  memset( g_vm_interp->heap,  0x5A, sizeof(g_vm_interp->heap)  );
  memset( g_vm_recomp->stack,    0xA5, sizeof(g_vm_recomp->stack)    );
  memset( g_vm_recomp->heap,     0x5A, sizeof(g_vm_recomp->heap)     );

  FD_TEST( fd_vm_init( g_vm_interp, NULL, heap_max, cfg->cu,
                       rodata, rodata_sz, cfg->text, cfg->text_cnt, 0UL, cfg->text_cnt * 8UL,
                       cfg->entry_pc, NULL, FD_SBPF_V3, NULL, g_sha,
                       cfg->input_sz ? reg_a : NULL, cfg->input_sz ? 1U : 0U,
                       NULL, 0, 0, cfg->init_reg ) );
  FD_TEST( fd_vm_init( g_vm_recomp, NULL, heap_max, cfg->cu,
                       rodata, rodata_sz, cfg->text, cfg->text_cnt, 0UL, cfg->text_cnt * 8UL,
                       cfg->entry_pc, NULL, FD_SBPF_V3, NULL, g_sha,
                       cfg->input_sz ? reg_b : NULL, cfg->input_sz ? 1U : 0U,
                       NULL, 0, 0, cfg->init_reg ) );
  g_vm_interp->syscall_set = cfg->syscall_set;
  g_vm_recomp->syscall_set    = cfg->syscall_set;

  if( !cfg->skip_validate ) {
    int v = fd_vm_validate( g_vm_interp );
    if( v != FD_VM_SUCCESS ) {
      FD_LOG_ERR(( "[%s] test program failed fd_vm_validate: %d (%s)", name, v, fd_vm_strerror( v ) ));
    }
  }

  fd_recomp_flush( recomp );
  int err_a = fd_vm_exec( g_vm_interp );
  int err_b = fd_recomp_exec( recomp, g_vm_recomp );

  if( err_a != err_b ) {
    FD_LOG_ERR(( "[%s] err mismatch: interp=%d recomp=%d pc=(%lu,%lu) cu=(%lu,%lu)",
                 name, err_a, err_b,
                 g_vm_interp->pc, g_vm_recomp->pc, g_vm_interp->cu, g_vm_recomp->cu ));
  }
  if( expect_valid_err_check && err_a != expected_err ) {
    FD_LOG_ERR(( "[%s] unexpected err: got=%d expected=%d", name, err_a, expected_err ));
  }

  if( g_vm_interp->cu != g_vm_recomp->cu ) {
    FD_LOG_ERR(( "[%s] cu mismatch: interp=%lu recomp=%lu (err=%d)", name, g_vm_interp->cu, g_vm_recomp->cu, err_a ));
  }

  /* On non-OOC (or strict_ooc_pc), require exact pc, ic, frame_cnt, regs, and memory! */
  if( err_a != FD_VM_ERR_EBPF_EXCEEDED_MAX_INSTRUCTIONS || cfg->strict_ooc_pc ) {
    if( g_vm_interp->pc != g_vm_recomp->pc ) {
      FD_LOG_ERR(( "[%s] pc mismatch: interp=%lu recomp=%lu (err=%d)", name, g_vm_interp->pc, g_vm_recomp->pc, err_a ));
    }
    if( g_vm_interp->ic != g_vm_recomp->ic ) {
      FD_LOG_ERR(( "[%s] ic mismatch: interp=%lu recomp=%lu (err=%d)", name, g_vm_interp->ic, g_vm_recomp->ic, err_a ));
    }
    if( g_vm_interp->frame_cnt != g_vm_recomp->frame_cnt ) {
      FD_LOG_ERR(( "[%s] frame_cnt mismatch: interp=%lu recomp=%lu", name, g_vm_interp->frame_cnt, g_vm_recomp->frame_cnt ));
    }
    for( ulong r = 0UL; r < FD_VM_REG_CNT; r++ ) {
      if( g_vm_interp->reg[r] != g_vm_recomp->reg[r] ) {
        FD_LOG_ERR(( "[%s] r%lu mismatch: interp=0x%016lx recomp=0x%016lx (err=%d pc=%lu)",
                     name, r, g_vm_interp->reg[r], g_vm_recomp->reg[r], err_a, g_vm_interp->pc ));
      }
    }
    /* Compare initialized portion of stack & heap & input */
    ulong sc = fd_ulong_min( g_vm_interp->stack_clean, g_vm_recomp->stack_clean );
    if( sc && memcmp( g_vm_interp->stack, g_vm_recomp->stack, sc ) != 0 ) {
      FD_LOG_ERR(( "[%s] stack content mismatch (clean=%lu)", name, sc ));
    }
    /* Any extra cleaned bytes in one VM must be 0 */
    for( ulong i = sc; i < g_vm_interp->stack_clean; i++ ) {
      if( g_vm_interp->stack[i] != 0 ) FD_LOG_ERR(( "[%s] interp stack[%lu] nonzero (%u)", name, i, g_vm_interp->stack[i] ));
    }
    for( ulong i = sc; i < g_vm_recomp->stack_clean; i++ ) {
      if( g_vm_recomp->stack[i] != 0 ) FD_LOG_ERR(( "[%s] recomp stack[%lu] nonzero (%u)", name, i, g_vm_recomp->stack[i] ));
    }

    ulong hc = fd_ulong_min( g_vm_interp->heap_clean, g_vm_recomp->heap_clean );
    if( hc && memcmp( g_vm_interp->heap, g_vm_recomp->heap, hc ) != 0 ) {
      FD_LOG_ERR(( "[%s] heap content mismatch (clean=%lu)", name, hc ));
    }
    if( cfg->input_sz && memcmp( in_a, in_b, cfg->input_sz ) != 0 ) {
      FD_LOG_ERR(( "[%s] input content mismatch", name ));
    }
    if( err_a == FD_VM_ERR_EBPF_ACCESS_VIOLATION || err_a == FD_VM_ERR_EBPF_STACK_ACCESS_VIOLATION ) {
      FD_TEST( g_vm_interp->segv_vaddr       == g_vm_recomp->segv_vaddr );
      FD_TEST( g_vm_interp->segv_access_type == g_vm_recomp->segv_access_type );
      FD_TEST( g_vm_interp->segv_access_len  == g_vm_recomp->segv_access_len );
    }
  }
  return err_a;
}

/* --- 1. Granlund-Montgomery constant division tests --- */

static void
test_idiv_magic( void ) {
  uint32_t const divs32[] = {
    3U, 5U, 6U, 7U, 9U, 10U, 11U, 12U, 13U, 15U, 17U, 25U, 100U, 125U,
    641U, 1000U, 65535U, 65537U, 6700417U, 0x7fffffffU, 0x80000001U, 0xffffffffU
  };
  uint32_t const nums32[] = {
    0U, 1U, 2U, 3U, 6U, 7U, 9U, 10U, 100U, 640U, 641U, 642U, 0x7fffffffU,
    0x80000000U, 0x80000001U, 0xfffffffeU, 0xffffffffU
  };
  for( ulong i = 0; i < sizeof(divs32)/sizeof(divs32[0]); i++ ) {
    fd_recomp_udiv32_magic_t m = fd_recomp_udiv32_magic_compute( divs32[i] );
    for( ulong j = 0; j < sizeof(nums32)/sizeof(nums32[0]); j++ ) {
      uint32_t got = fd_recomp_udiv32_magic_apply( nums32[j], m );
      uint32_t exp = nums32[j] / divs32[i];
      FD_TEST( got == exp );
    }
    uint32_t x = 0x12345678U;
    for( int k = 0; k < 2000; k++ ) {
      x = x * 1664525U + 1013904223U;
      FD_TEST( fd_recomp_udiv32_magic_apply( x, m ) == x / divs32[i] );
    }
  }

  uint64_t const divs64[] = {
    3ULL, 5ULL, 6ULL, 7ULL, 9ULL, 10ULL, 11ULL, 12ULL, 17ULL, 100ULL, 641ULL,
    274177ULL, 67280421310721ULL, 0x7fffffffULL, 0x80000001ULL,
    0x7fffffffffffffffULL, 0x8000000000000001ULL, 0xfffffffffffffffeULL, 0xffffffffffffffffULL
  };
  uint64_t const nums64[] = {
    0ULL, 1ULL, 2ULL, 3ULL, 7ULL, 10ULL, 0x7fffffffULL, 0xffffffffULL,
    0x100000000ULL, 0x7fffffffffffffffULL, 0x8000000000000000ULL,
    0xfffffffffffffffeULL, 0xffffffffffffffffULL
  };
  for( ulong i = 0; i < sizeof(divs64)/sizeof(divs64[0]); i++ ) {
    fd_recomp_udiv64_magic_t m = fd_recomp_udiv64_magic_compute( divs64[i] );
    for( ulong j = 0; j < sizeof(nums64)/sizeof(nums64[0]); j++ ) {
      uint64_t got = fd_recomp_udiv64_magic_apply( nums64[j], m );
      uint64_t exp = nums64[j] / divs64[i];
      FD_TEST( got == exp );
    }
    uint64_t x = 0x9E3779B97F4A7C15ULL;
    for( int k = 0; k < 2000; k++ ) {
      x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
      uint64_t n = x * 0x2545F4914F6CDD1DULL;
      FD_TEST( fd_recomp_udiv64_magic_apply( n, m ) == n / divs64[i] );
    }
  }
  FD_LOG_NOTICE(( "test_idiv_magic: PASS" ));
}

/* --- 2. Targeted sBPFv3 opcode & edge-case tests --- */

static void
test_sbpfv3_opcodes( fd_recomp_t * recomp ) {
  /* ALU32 sign-extension vs zero-extension subtleties */
  {
    ulong prog[] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1, 0, 0, 0x7fffffffU ),
      fd_vm_instr( FD_SBPF_OP_ADD_IMM,   1, 0, 0, 1U ),           /* 0x80000000 -> sext 0xffffffff80000000! */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 2, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_NEG,       2, 0, 0, 0U ),           /* zero-ext 0x0000000080000000! */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 3, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ARSH_IMM,  3, 0, 0, 4U ),           /* zero-ext 0x00000000f8000000! */
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 4, 0, 0, 0xffffffffU ),  /* -1 (64b) */
      fd_vm_instr( FD_SBPF_OP_MOV_REG,   5, 4, 0, 0U ),           /* zero-ext 0x00000000ffffffff! */
      fd_vm_instr( FD_SBPF_OP_SUB_IMM,   4, 0, 0, 0x7fffffffU ),  /* sext */
      fd_vm_instr( FD_SBPF_OP_MUL_IMM,   6, 0, 0, 0x80000001U ),
      fd_vm_instr( FD_SBPF_OP_MOV_IMM,   7, 0, 0, 0xdeadbeefU ),  /* zero-ext! */
      fd_vm_instr( FD_SBPF_OP_DIV64_IMM, 1, 0, 0, 0xffffffffU ),  /* simm = UINT64_MAX! */
      fd_vm_instr( FD_SBPF_OP_MOD64_IMM, 4, 0, 0, 0xfffffff9U ),  /* simm = -7 as u64! */
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_XOR64_REG, 0, 2, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_XOR64_REG, 0, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_XOR64_REG, 0, 4, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_XOR64_REG, 0, 5, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    };
    diff_cfg_t cfg = { .text = prog, .text_cnt = sizeof(prog)/8, .cu = 1000UL,
                       .init_reg = { 0x1122334455667788UL, 0, 0, 0, 0, 0, 3UL } };
    run_diff_case( recomp, "alu32_sext_zext_div64imm", &cfg, 1, FD_VM_SUCCESS );
  }

  /* LDDW (2-word 1-CU) + END_LE + END_BE */
  {
    ulong prog[] = {
      fd_vm_instr( FD_SBPF_OP_LDDW,   1, 0, 0, 0x89abcdefU ),
      fd_vm_instr( 0x00,              0, 0, 0, 0x01234567U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 2, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_END_BE, 2, 0, 0, 64U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 3, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_END_BE, 3, 0, 0, 32U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 4, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_END_BE, 4, 0, 0, 16U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 5, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_END_LE, 5, 0, 0, 32U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_END_LE, 6, 0, 0, 16U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 7, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_END_LE, 7, 0, 0, 64U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 0, 2, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,   0, 0, 0, 0U ),
    };
    diff_cfg_t cfg = { .text = prog, .text_cnt = sizeof(prog)/8, .cu = 1000UL };
    run_diff_case( recomp, "lddw_end_le_be", &cfg, 1, FD_VM_SUCCESS );
  }

  /* Variable shifts with every aliasing combo (dst==r3, src==r3, dst==src) */
  {
    ulong prog[] = {
      fd_vm_instr( FD_SBPF_OP_LSH64_REG,  3, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_RSH64_REG,  1, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ARSH64_REG, 3, 2, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_LSH_REG,    3, 4, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_RSH_REG,    4, 5, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ARSH_REG,   5, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG,  0, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,       0, 0, 0, 0U ),
    };
    diff_cfg_t cfg = { .text = prog, .text_cnt = sizeof(prog)/8, .cu = 1000UL,
                       .init_reg = { 0, 0xf000000012345678UL, 5UL, 0x8000000000000003UL, 7UL, 0x80000005UL } };
    run_diff_case( recomp, "var_shifts_r3_alias", &cfg, 1, FD_VM_SUCCESS );
  }

  /* DIV/MOD register aliasing (r0/r2, r2/r0, r0/r0, r2/r2, div-by-zero mid-TB) */
  {
    ulong prog[] = {
      fd_vm_instr( FD_SBPF_OP_DIV64_REG, 0, 2, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOD64_REG, 2, 0, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_DIV_REG,   0, 0, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOD_REG,   2, 2, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_DIV64_IMM, 1, 0, 0, 7U ),
      fd_vm_instr( FD_SBPF_OP_MOD64_IMM, 3, 0, 0, 10U ),
      fd_vm_instr( FD_SBPF_OP_DIV_IMM,   4, 0, 0, 13U ),
      fd_vm_instr( FD_SBPF_OP_MOD_IMM,   5, 0, 0, 17U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    };
    diff_cfg_t cfg = { .text = prog, .text_cnt = sizeof(prog)/8, .cu = 1000UL,
                       .init_reg = { 123456789012345ULL, 999999999999ULL, 37ULL, 8888888888ULL, 0xdeadbeefU, 0xcafebabeU } };
    run_diff_case( recomp, "div_mod_alias_and_magic", &cfg, 1, FD_VM_SUCCESS );
  }

  /* Mid-TB division by zero (verify exact fault pc, ic, cu, regs!) */
  {
    ulong prog[] = {
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 42U ),
      fd_vm_instr( FD_SBPF_OP_DIV64_REG, 1, 2, 0, 0U ), /* r2 == 0 -> fault at pc=1, insns=2 */
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 99U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    };
    diff_cfg_t cfg = { .text = prog, .text_cnt = sizeof(prog)/8, .cu = 100UL, .init_reg = { 0, 10, 0 } };
    run_diff_case( recomp, "div_zero_mid_tb", &cfg, 1, FD_VM_ERR_EBPF_DIVIDE_BY_ZERO );
    /* Also test when CU == 1 < fault_insns (2): must turn into EXCEEDED_MAX_INSTRUCTIONS! */
    cfg.cu = 1UL;
    cfg.strict_ooc_pc = 1;
    run_diff_case( recomp, "div_zero_ooc_priority", &cfg, 1, FD_VM_ERR_EBPF_EXCEEDED_MAX_INSTRUCTIONS );
  }

  /* All 22 JMP32 opcodes with high-32-bit noise */
  {
    uchar const jmp32_ops[] = {
      0x16, 0x1e, 0x26, 0x2e, 0x36, 0x3e, 0x46, 0x4e, 0x56, 0x5e, 0x66,
      0x6e, 0x76, 0x7e, 0xa6, 0xae, 0xb6, 0xbe, 0xc6, 0xce, 0xd6, 0xde
    };
    ulong const vals[] = {
      0xdeadbeef00000000UL, 0x1111111100000001UL, 0x222222227fffffffUL,
      0x3333333380000000UL, 0x44444444ffffffffUL
    };
    for( ulong oi = 0; oi < sizeof(jmp32_ops); oi++ ) {
      for( ulong a = 0; a < 5; a++ ) {
        for( ulong b = 0; b < 5; b++ ) {
          ulong prog[4] = {
            fd_vm_instr( jmp32_ops[oi], 1, 2, 1, (uint)vals[b] ),
            fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 10U ),
            fd_vm_instr( FD_SBPF_OP_EXIT, 0, 0, 0, 0U ),
            fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 20U ),
          };
          ulong prog2[5] = { prog[0], prog[1], prog[2], prog[3], fd_vm_instr( FD_SBPF_OP_EXIT, 0, 0, 0, 0U ) };
          diff_cfg_t cfg = { .text = prog2, .text_cnt = 5, .cu = 100UL, .init_reg = { 0, vals[a], vals[b] } };
          run_diff_case( recomp, "jmp32_matrix", &cfg, 1, FD_VM_SUCCESS );
        }
      }
    }
  }

  /* Memory regions: rodata (region 0), stack fast-path & r1=r10+delta promotion,
     heap lazy growth, input read/write, and all access violation faults! */
  {
    static uchar const rodata_bytes[64] __attribute__((aligned(8))) = {
      0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
      0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02
    };
    uchar input_bytes[64];
    for( int i = 0; i < 64; i++ ) input_bytes[i] = (uchar)(i * 3 + 7);

    ulong prog[] = {
      /* Read rodata at vaddr 0 (region 0 in sBPFv3!) */
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1, 0, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_LDXDW,     2, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_LDXW,      3, 1, 8, 0U ),
      fd_vm_instr( FD_SBPF_OP_LDXH,      4, 1, 12, 0U ),
      fd_vm_instr( FD_SBPF_OP_LDXB,      5, 1, 14, 0U ),
      /* Store to stack via [r10 - 16] (direct STACK_FAST) */
      fd_vm_instr( FD_SBPF_OP_STXDW,    10, 2, -16, 0U ),
      fd_vm_instr( FD_SBPF_OP_STW,      10, 0, -20, 0x12345678U ),
      fd_vm_instr( FD_SBPF_OP_STH,      10, 0, -22, 0xabcdU ),
      fd_vm_instr( FD_SBPF_OP_STB,      10, 0, -23, 0xefU ),
      /* Store/load via derived stack pointer r6 = r10 - 64 (promoted to STACK_FAST!) */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 6, 10, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 6, 0, 0, (uint)-64 ),
      fd_vm_instr( FD_SBPF_OP_STXB,      6, 1, 0, 0U ), /* test 8-bit store of rsi (r1)! */
      fd_vm_instr( FD_SBPF_OP_STXDW,     6, 2, 8, 0U ),
      fd_vm_instr( FD_SBPF_OP_LDXDW,     7, 6, 8, 0U ),
      /* Heap lazy growth & read/write (region 3: 0x300000000) */
      fd_vm_instr( FD_SBPF_OP_LDDW,      8, 0, 0, 0x00004000U ),
      fd_vm_instr( 0x00,                 0, 0, 0, 0x00000003U ),
      fd_vm_instr( FD_SBPF_OP_LDXDW,     9, 8, 0, 0U ), /* must read 0 (lazy-zeroed)! */
      fd_vm_instr( FD_SBPF_OP_STXDW,     8, 7, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_LDXDW,     9, 8, 0, 0U ),
      /* Input read/write (region 4: 0x400000000) */
      fd_vm_instr( FD_SBPF_OP_LDDW,      8, 0, 0, 0x00000000U ),
      fd_vm_instr( 0x00,                 0, 0, 0, 0x00000004U ),
      fd_vm_instr( FD_SBPF_OP_LDXDW,     0, 8, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_STXDW,     8, 9, 8, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0, 9, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0, 4, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0, 5, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    };
    diff_cfg_t cfg = {
      .text = prog, .text_cnt = sizeof(prog)/8,
      .rodata = rodata_bytes, .rodata_sz = sizeof(rodata_bytes),
      .input_init = input_bytes, .input_sz = sizeof(input_bytes), .input_writable = 1,
      .cu = 1000UL, .skip_validate = 1 /* rodata != text buffer in this synthetic test */
    };
    run_diff_case( recomp, "memory_all_regions", &cfg, 1, FD_VM_SUCCESS );

    /* Write to read-only rodata -> ACCESS_VIOLATION */
    ulong prog_ro_wr[] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1, 0, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_STW,       1, 0, 0, 0x42U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    };
    cfg.text = prog_ro_wr; cfg.text_cnt = 3;
    run_diff_case( recomp, "memory_rodata_write_fault", &cfg, 1, FD_VM_ERR_EBPF_ACCESS_VIOLATION );

    /* Read from region 1 (unmapped in v3!) -> ACCESS_VIOLATION */
    ulong prog_r1[] = {
      fd_vm_instr( FD_SBPF_OP_LDDW, 1, 0, 0, 0U ),
      fd_vm_instr( 0x00,            0, 0, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_LDXB, 0, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT, 0, 0, 0, 0U ),
    };
    cfg.text = prog_r1; cfg.text_cnt = 4;
    run_diff_case( recomp, "memory_region1_unmapped_v3", &cfg, 1, FD_VM_ERR_EBPF_ACCESS_VIOLATION );

    /* Stack OOB -> STACK_ACCESS_VIOLATION */
    ulong prog_stk_oob[] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1, 10, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1,  0, 0, (uint)(FD_VM_STACK_MAX - FD_VM_STACK_FRAME_SZ) ),
      fd_vm_instr( FD_SBPF_OP_LDXDW,     0,  1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0,  0, 0, 0U ),
    };
    cfg.text = prog_stk_oob; cfg.text_cnt = 4;
    run_diff_case( recomp, "memory_stack_oob_v3", &cfg, 1, FD_VM_ERR_EBPF_STACK_ACCESS_VIOLATION );
  }

  /* Regression test for CBMC-discovered d == s1 == r3 (RCX) variable shift aliasing
     triggered by copy propagation (mov r3, r1; shl/shr/sar r3, r3)! */
  {
    ulong prog[] = {
      /* r3 = r1 (copy), r4 = r3 (save), then r3 <<= r3 (after copy-prop: dst=r3, src0=r1, src1=r3!) */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG,  3, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_LSH64_REG,  3, 2, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG,  4, 3, 0, 0U ),
      /* Force dst=r3, src0=r1, src1=r3 via copy-prop: mov r3, r1; lsh64 r3, r3 */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG,  5, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG,  3, 5, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_LSH64_REG,  3, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG,  6, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG,  3, 2, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_RSH64_REG,  3, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG,  7, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG,  3, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ARSH64_REG, 3, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG,  8, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG,  3, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_LSH_REG,    3, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_XOR64_REG,  0, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_XOR64_REG,  0, 4, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_XOR64_REG,  0, 6, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_XOR64_REG,  0, 7, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_XOR64_REG,  0, 8, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,       0, 0, 0, 0U ),
    };
    diff_cfg_t cfg = { .text = prog, .text_cnt = sizeof(prog)/8, .cu = 10000UL,
                       .init_reg = { 0x1122334455667788UL, 0x8000000000000005UL, 0x123456789ABCDEF3UL, 7UL } };
    run_diff_case( recomp, "r3_rcx_shift_aliasing", &cfg, 1, FD_VM_SUCCESS );
  }

  /* CALL_LOCAL (recursive fib(12)), CALL_REG (dst reg), CALL_DEPTH_EXCEEDED, CALL_OUTSIDE_TEXT */
  {
    /* fib(r1): if r1 <= 1 return r1; else return fib(r1-1) + fib(r1-2) */
    ulong prog[] = {
      /* pc 0: entry: call fib (pc 2 -> imm = 2 - 0 - 1 = 1) */
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0, 1, 0, 1U ),
      /* pc 1: exit */
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
      /* pc 2: fib(r1): */
      fd_vm_instr( FD_SBPF_OP_JGT_IMM,   1, 0, 2, 1U ),   /* if r1 > 1 goto pc 5 */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 0, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
      /* pc 5: save r1 in r6 (callee-saved!), compute fib(r1-1) */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_SUB64_IMM, 1, 0, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0, 1, 0, (uint)-6 ), /* pc 7 + (-6) + 1 = 2 */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 7, 0, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1, 6, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_SUB64_IMM, 1, 0, 0, 2U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0, 1, 0, (uint)-10 ), /* pc 11 + (-10) + 1 = 2 */
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0, 7, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    };
    diff_cfg_t cfg = { .text = prog, .text_cnt = sizeof(prog)/8, .cu = 100000UL, .init_reg = { 0, 12 } };
    run_diff_case( recomp, "recursive_fib12", &cfg, 1, FD_VM_SUCCESS );
    FD_TEST( g_vm_recomp->reg[0] == 144UL );
  }

  /* CALL_DEPTH_EXCEEDED (infinite recursion) */
  {
    ulong prog[] = {
      fd_vm_instr( FD_SBPF_OP_CALL_IMM, 0, 1, 0, (uint)-1 ), /* calls pc 0 */
      fd_vm_instr( FD_SBPF_OP_EXIT,     0, 0, 0, 0U ),
    };
    diff_cfg_t cfg = { .text = prog, .text_cnt = 2, .cu = 10000UL };
    run_diff_case( recomp, "call_depth_exceeded", &cfg, 1, FD_VM_ERR_EBPF_CALL_DEPTH_EXCEEDED );
  }

  /* CALL_REG (SIMD-0377: dst reg holds target vaddr) + CALL_OUTSIDE_TEXT */
  {
    ulong prog[] = {
      /* pc 0: r3 = 0x100000000 + 3*8 (points to pc 3) */
      fd_vm_instr( FD_SBPF_OP_LDDW,      3, 0, 0, 24U ),
      fd_vm_instr( 0x00,                 0, 0, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_CALL_REG,  3, 0, 0, 0U ), /* calls pc 3! */
      /* pc 3: unreachable if pc 2 returns to pc 3... wait: make pc 2 jump to pc 4! */
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
      /* pc 4: helper */
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 777U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    };
    prog[0] = fd_vm_instr( FD_SBPF_OP_LDDW, 3, 0, 0, 32U ); /* 4 * 8 */
    diff_cfg_t cfg = { .text = prog, .text_cnt = sizeof(prog)/8, .cu = 1000UL };
    run_diff_case( recomp, "call_reg_v3_dst", &cfg, 1, FD_VM_SUCCESS );
    FD_TEST( g_vm_recomp->reg[0] == 777UL );

    /* Out of bounds call_reg -> CALL_OUTSIDE_TEXT_SEGMENT */
    prog[0] = fd_vm_instr( FD_SBPF_OP_LDDW, 3, 0, 0, 800U );
    run_diff_case( recomp, "call_reg_outside_text", &cfg, 1, FD_VM_ERR_EBPF_CALL_OUTSIDE_TEXT_SEGMENT );
  }

  /* Static Syscalls (sol_memset_, sol_memcpy_, sol_memcmp_) */
  {
    uint h_memset = fd_murmur3_32( "sol_memset_", 11UL, 0U );
    uint h_memcpy = fd_murmur3_32( "sol_memcpy_", 11UL, 0U );
    uint h_memcmp = fd_murmur3_32( "sol_memcmp_", 11UL, 0U );
    ulong prog[] = {
      /* sol_memset_(stack-64, 0x33, 16) */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1, 10, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1,  0, 0, (uint)-64 ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2,  0, 0, 0x33U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3,  0, 0, 16U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0,  0, 0, h_memset ),
      /* sol_memcpy_(stack-32, stack-64, 16) */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1, 10, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1,  0, 0, (uint)-32 ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 2, 10, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 2,  0, 0, (uint)-64 ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3,  0, 0, 16U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0,  0, 0, h_memcpy ),
      /* sol_memcmp_(stack-32, stack-64, 16, stack-8) */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1, 10, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1,  0, 0, (uint)-32 ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 2, 10, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 2,  0, 0, (uint)-64 ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3,  0, 0, 16U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 4, 10, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 4,  0, 0, (uint)-8 ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0,  0, 0, h_memcmp ),
      fd_vm_instr( FD_SBPF_OP_LDXW,      0, 10, -8, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0,  0,  0, 0U ),
    };
    diff_cfg_t cfg = { .text = prog, .text_cnt = sizeof(prog)/8, .cu = 10000UL,
                       .syscall_set = FD_SBPF_SYSCALL_ALL };
    run_diff_case( recomp, "static_syscalls_mem", &cfg, 1, FD_VM_SUCCESS );
    FD_TEST( g_vm_recomp->reg[0] == 0UL );
  }

  /* Execution overrun */
  {
    ulong prog[] = {
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 2U ),
    };
    diff_cfg_t cfg = { .text = prog, .text_cnt = 2, .cu = 100UL };
    run_diff_case( recomp, "execution_overrun", &cfg, 1, FD_VM_ERR_EBPF_EXECUTION_OVERRUN );
  }

  FD_LOG_NOTICE(( "test_sbpfv3_opcodes: PASS" ));
}

/* --- 3. Differential random sBPFv3 program fuzzer --- */

static uint64_t fuzz_rng_state = 0xCAFEBABEDEADBEEFULL;
static inline uint64_t
fuzz_next( void ) {
  uint64_t x = fuzz_rng_state;
  x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
  fuzz_rng_state = x;
  return x * 0x2545F4914F6CDD1DULL;
}

static void
test_diff_fuzz( fd_recomp_t * recomp, uint iters ) {
  static uchar const alu_ops[] = {
    0x04, 0x0c, 0x14, 0x1c, 0x24, 0x2c, 0x34, 0x3c, 0x44, 0x4c, 0x54, 0x5c,
    0x64, 0x6c, 0x74, 0x7c, 0x84, 0x94, 0x9c, 0xa4, 0xac, 0xb4, 0xbc, 0xc4, 0xcc,
    0x07, 0x0f, 0x17, 0x1f, 0x27, 0x2f, 0x37, 0x3f, 0x47, 0x4f, 0x57, 0x5f,
    0x67, 0x6f, 0x77, 0x7f, 0x87, 0x97, 0x9f, 0xa7, 0xaf, 0xb7, 0xbf, 0xc7, 0xcf,
    0xd4, 0xdc
  };
  static uchar const jmp_ops[] = {
    0x05,
    0x15, 0x1d, 0x25, 0x2d, 0x35, 0x3d, 0x45, 0x4d, 0x55, 0x5d,
    0x65, 0x6d, 0x75, 0x7d, 0xa5, 0xad, 0xb5, 0xbd, 0xc5, 0xcd, 0xd5, 0xdd,
    0x16, 0x1e, 0x26, 0x2e, 0x36, 0x3e, 0x46, 0x4e, 0x56, 0x5e,
    0x66, 0x6e, 0x76, 0x7e, 0xa6, 0xae, 0xb6, 0xbe, 0xc6, 0xce, 0xd6, 0xde
  };
  static uchar const mem_ld[]  = { 0x71, 0x69, 0x61, 0x79 };
  static uchar const mem_st[]  = { 0x73, 0x6b, 0x63, 0x7b };
  static uchar const mem_sti[] = { 0x72, 0x6a, 0x62, 0x7a };

  ulong prog[ 64 ];
  uchar input_buf[ 128 ];

  for( uint it = 0; it < iters; it++ ) {
    ulong len = 6UL + (fuzz_next() % 48UL);
    for( ulong i = 0; i < sizeof(input_buf); i++ ) input_buf[i] = (uchar)fuzz_next();

    /* Track LDDW second words so jumps never target them */
    uchar is_addl[ 64 ];
    memset( is_addl, 0, sizeof(is_addl) );

    for( ulong pc = 0; pc + 1UL < len; pc++ ) {
      uint64_t r = fuzz_next();
      uint kind  = (uint)(r % 100U);
      uint dst   = (uint)((r >> 8)  % 10U); /* 0..9 */
      uint src   = (uint)((r >> 16) % 11U); /* 0..10 */
      uint imm   = (uint)(r >> 32);

      if( kind < 55U ) {
        /* ALU */
        uchar op = alu_ops[ (r >> 24) % sizeof(alu_ops) ];
        if( op == 0x34 || op == 0x94 || op == 0x37 || op == 0x97 ) {
          if( imm == 0U ) imm = 3U;
        } else if( op == 0x64 || op == 0x74 || op == 0xc4 ) {
          imm &= 31U;
        } else if( op == 0x67 || op == 0x77 || op == 0xc7 ) {
          imm &= 63U;
        } else if( op == 0xd4 || op == 0xdc ) {
          uint const ws[3] = { 16U, 32U, 64U };
          imm = ws[ imm % 3U ];
        }
        prog[ pc ] = fd_vm_instr( op, dst, src, 0, imm );
      } else if( kind < 63U && pc + 2UL < len ) {
        /* LDDW */
        prog[ pc ]     = fd_vm_instr( FD_SBPF_OP_LDDW, dst, 0, 0, imm );
        prog[ pc + 1 ] = fd_vm_instr( 0x00, 0, 0, 0, (uint)fuzz_next() );
        is_addl[ pc + 1 ] = 1;
        pc++;
      } else if( kind < 80U ) {
        /* Stack / general memory load or store */
        uint sz_i = (uint)((r >> 24) & 3U);
        int  sub  = (int)((r >> 26) % 3U);
        short off = (short)(-((int)(fuzz_next() % 128U) + 8));
        if( sub == 0 ) {
          uint base = (fuzz_next() & 3U) ? 10U : src;
          prog[ pc ] = fd_vm_instr( mem_ld[sz_i], dst, base, off, 0U );
        } else if( sub == 1 ) {
          uint base = (fuzz_next() & 3U) ? 10U : dst;
          prog[ pc ] = fd_vm_instr( mem_st[sz_i], base, src, off, 0U );
        } else {
          uint base = (fuzz_next() & 3U) ? 10U : dst;
          prog[ pc ] = fd_vm_instr( mem_sti[sz_i], base, 0, off, imm );
        }
      } else if( kind < 95U ) {
        /* Forward jump (keeps loops bounded, plus occasional short backward loop) */
        uchar op = jmp_ops[ (r >> 24) % sizeof(jmp_ops) ];
        ulong rem = len - 1UL - pc;
        short off = (short)(fuzz_next() % rem);
        if( (fuzz_next() & 7U) == 0U && pc >= 2UL ) {
          /* Occasional short backward jump to test TB chaining & loops */
          off = (short)(-(int)(1UL + (fuzz_next() % fd_ulong_min(pc, 4UL))));
        }
        prog[ pc ] = fd_vm_instr( op, dst, src, off, imm );
      } else {
        /* Local call to valid forward target */
        ulong tgt = pc + 1UL + (fuzz_next() % (len - 1UL - pc));
        int rel = (int)((long)tgt - (long)pc - 1L);
        prog[ pc ] = fd_vm_instr( FD_SBPF_OP_CALL_IMM, 0, 1, 0, (uint)rel );
      }
    }
    prog[ len - 1UL ] = fd_vm_instr( FD_SBPF_OP_EXIT, 0, 0, 0, 0U );

    /* Fix any jump landing on LDDW's second word */
    for( ulong pc = 0; pc < len; pc++ ) {
      uchar op = (uchar)(prog[pc] & 0xFFUL);
      uchar cls = op & 7U;
      if( (cls == 5U || cls == 6U) && op != 0x85 && op != 0x8d && op != 0x95 ) {
        short off = (short)(ushort)(prog[pc] >> 16);
        long dst_pc = (long)pc + 1L + (long)off;
        if( dst_pc < 0 || dst_pc >= (long)len || is_addl[ dst_pc ] ) {
          prog[pc] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 1U );
        }
      }
    }

    diff_cfg_t cfg = {
      .text = prog, .text_cnt = len,
      .input_init = input_buf, .input_sz = sizeof(input_buf), .input_writable = (uchar)(it & 1U),
      .cu = 50UL + (fuzz_next() % 500UL),
    };
    for( ulong r = 0; r < 10; r++ ) cfg.init_reg[r] = fuzz_next();
    /* Occasionally seed r1/r2 with valid stack/heap/input vaddrs */
    cfg.init_reg[1] = FD_VM_MEM_MAP_INPUT_REGION_START + 16UL;
    cfg.init_reg[2] = FD_VM_MEM_MAP_HEAP_REGION_START + 32UL;

    run_diff_case( recomp, "diff_fuzz", &cfg, 0, 0 );
  }
  FD_LOG_NOTICE(( "test_diff_fuzz (%u random programs): PASS", iters ));
}

/* --- 3b. Realistic multi-function sBPFv3 workload (in-place bubble sort on stack + checksum) --- */

static void
test_realistic_sbpfv3_sort( fd_recomp_t * recomp ) {
  /* Sort 16 uint64_t values stored on the stack frame [r10 - 128 .. r10 - 8]
     using a helper swap function via CALL_LOCAL and derived stack pointers,
     then return a weighted checksum in r0. */
  ulong prog[] = {
    /* pc 0..3: initialize 16 stack elements at [r10 - 128 + i*8] using LCG */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1,  0,   0, 0U ),          /* i = 0 */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2,  0,   0, 0x1234567U ),  /* seed */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 3, 10,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 3,  0,   0, (uint)-128 ),  /* ptr = r10 - 128 */
    /* init_loop (pc 4): */
    fd_vm_instr( FD_SBPF_OP_MUL64_IMM, 2,  0,   0, 1664525U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 2,  0,   0, 1013904223U ),
    fd_vm_instr( FD_SBPF_OP_AND64_IMM, 2,  0,   0, 0xffffU ),
    fd_vm_instr( FD_SBPF_OP_STXDW,     3,  2,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 3,  0,   0, 8U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1,  0,   0, 1U ),
    fd_vm_instr( FD_SBPF_OP_JLT_IMM,   1,  0,  -7, 16U ),
    /* Bubble sort: outer i = 15..1, inner j = 0..i-1 (pc 11) */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 6,  0,   0, 15U ),         /* r6 = i */
    /* outer (pc 12): */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 7,  0,   0, 0U ),          /* r7 = j */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 8, 10,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 8,  0,   0, (uint)-128 ),  /* r8 = &a[j] */
    /* inner (pc 15): */
    fd_vm_instr( FD_SBPF_OP_LDXDW,     1,  8,   0, 0U ),          /* a[j] */
    fd_vm_instr( FD_SBPF_OP_LDXDW,     2,  8,   8, 0U ),          /* a[j+1] */
    fd_vm_instr( FD_SBPF_OP_JLE_REG,   1,  2,   2, 0U ),          /* if a[j] <= a[j+1] skip swap */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1,  8,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0,  1,   0, 12U ),         /* call swap(r1) at pc 32 */
    /* pc 20: */
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 8,  0,   0, 8U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 7,  0,   0, 1U ),
    fd_vm_instr( FD_SBPF_OP_JLT_REG,   7,  6,  -8, 0U ),
    fd_vm_instr( FD_SBPF_OP_SUB64_IMM, 6,  0,   0, 1U ),
    fd_vm_instr( FD_SBPF_OP_JNE_IMM,   6,  0, -13, 0U ),
    /* Checksum sorted array (pc 25) */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0,  0,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1,  0,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 3, 10,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 3,  0,   0, (uint)-128 ),
    /* pc 29: */
    fd_vm_instr( FD_SBPF_OP_LDXDW,     2,  3,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_MUL64_IMM, 0,  0,   0, 31U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0,  2,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 3,  0,   0, 8U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1,  0,   0, 1U ),
    fd_vm_instr( FD_SBPF_OP_JLT_IMM,   1,  0,  -6, 16U ),
    fd_vm_instr( FD_SBPF_OP_EXIT,      0,  0,   0, 0U ),
    /* pc 36: swap(r1 = &a[j]) -> wait: fix call target! pc 19 + 1 + 16 = 36 */
    fd_vm_instr( FD_SBPF_OP_LDXDW,     2,  1,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     3,  1,   8, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,     1,  3,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,     1,  2,   8, 0U ),
    fd_vm_instr( FD_SBPF_OP_EXIT,      0,  0,   0, 0U ),
  };
  prog[ 19 ] = fd_vm_instr( FD_SBPF_OP_CALL_IMM, 0, 1, 0, 16U ); /* 19 + 1 + 16 = 36 */

  diff_cfg_t cfg = { .text = prog, .text_cnt = sizeof(prog)/8, .cu = 100000UL };
  run_diff_case( recomp, "realistic_sbpfv3_sort", &cfg, 1, FD_VM_SUCCESS );
  FD_LOG_NOTICE(( "test_realistic_sbpfv3_sort: PASS (checksum=0x%lx, ic=%lu)",
                  g_vm_recomp->reg[0], g_vm_recomp->ic ));
}

/* --- 4. Performance Benchmark Suite: Interpreter vs RECOMP JIT --- */

static void
bench_one( fd_recomp_t * recomp, char const * name, ulong const * prog, ulong cnt,
           ulong cu, ulong const init_reg[ FD_VM_REG_CNT ], uchar const * input, ulong input_sz,
           uint warmup_runs, uint bench_runs ) {
  static uchar in_a[ 4096 ] __attribute__((aligned(16)));
  static uchar in_b[ 4096 ] __attribute__((aligned(16)));
  if( input && input_sz ) { memcpy( in_a, input, input_sz ); memcpy( in_b, input, input_sz ); }

  fd_vm_input_region_t reg_a[1] = {{ .haddr = (ulong)in_a, .region_sz = (uint)input_sz, .address_space_reserved = input_sz, .is_writable = 1, .acc_region_meta_idx = ULONG_MAX }};
  fd_vm_input_region_t reg_b[1] = {{ .haddr = (ulong)in_b, .region_sz = (uint)input_sz, .address_space_reserved = input_sz, .is_writable = 1, .acc_region_meta_idx = ULONG_MAX }};

  /* Correctness check first */
  diff_cfg_t cfg = { .text = prog, .text_cnt = cnt, .input_init = input, .input_sz = input_sz,
                     .input_writable = 1, .cu = cu };
  if( init_reg ) memcpy( cfg.init_reg, init_reg, sizeof(cfg.init_reg) );
  run_diff_case( recomp, name, &cfg, 1, FD_VM_SUCCESS );
  ulong expected_r0 = g_vm_interp->reg[0];
  ulong ic_executed = g_vm_interp->ic;

  /* Cold RECOMP run (includes on-the-fly translation + optimization + codegen + chaining) */
  fd_recomp_flush( recomp );
  FD_TEST( fd_vm_init( g_vm_recomp, NULL, FD_VM_HEAP_DEFAULT, cu,
                       (uchar const *)prog, cnt*8, prog, cnt, 0, cnt*8, 0, NULL, FD_SBPF_V3, NULL, g_sha,
                       input_sz ? reg_b : NULL, input_sz ? 1U : 0U, NULL, 0, 0, cfg.init_reg ) );
  long t_cold0 = fd_log_wallclock();
  FD_TEST( fd_recomp_exec( recomp, g_vm_recomp ) == FD_VM_SUCCESS );
  long t_cold_ns = fd_log_wallclock() - t_cold0;
  FD_TEST( g_vm_recomp->reg[0] == expected_r0 );

  /* Benchmark interpreter */
  for( uint w = 0; w < warmup_runs; w++ ) {
    fd_vm_init( g_vm_interp, NULL, FD_VM_HEAP_DEFAULT, cu,
                (uchar const *)prog, cnt*8, prog, cnt, 0, cnt*8, 0, NULL, FD_SBPF_V3, NULL, g_sha,
                input_sz ? reg_a : NULL, input_sz ? 1U : 0U, NULL, 0, 0, cfg.init_reg );
    FD_TEST( fd_vm_exec( g_vm_interp ) == FD_VM_SUCCESS );
  }
  long t0 = fd_log_wallclock();
  for( uint r = 0; r < bench_runs; r++ ) {
    fd_vm_init( g_vm_interp, NULL, FD_VM_HEAP_DEFAULT, cu,
                (uchar const *)prog, cnt*8, prog, cnt, 0, cnt*8, 0, NULL, FD_SBPF_V3, NULL, g_sha,
                input_sz ? reg_a : NULL, input_sz ? 1U : 0U, NULL, 0, 0, cfg.init_reg );
    FD_TEST( fd_vm_exec( g_vm_interp ) == FD_VM_SUCCESS );
  }
  double interp_ns = (double)(fd_log_wallclock() - t0) / (double)bench_runs;

  /* Benchmark warm RECOMP JIT */
  for( uint w = 0; w < warmup_runs; w++ ) {
    fd_vm_init( g_vm_recomp, NULL, FD_VM_HEAP_DEFAULT, cu,
                (uchar const *)prog, cnt*8, prog, cnt, 0, cnt*8, 0, NULL, FD_SBPF_V3, NULL, g_sha,
                input_sz ? reg_b : NULL, input_sz ? 1U : 0U, NULL, 0, 0, cfg.init_reg );
    FD_TEST( fd_recomp_exec( recomp, g_vm_recomp ) == FD_VM_SUCCESS );
  }
  t0 = fd_log_wallclock();
  for( uint r = 0; r < bench_runs; r++ ) {
    fd_vm_init( g_vm_recomp, NULL, FD_VM_HEAP_DEFAULT, cu,
                (uchar const *)prog, cnt*8, prog, cnt, 0, cnt*8, 0, NULL, FD_SBPF_V3, NULL, g_sha,
                input_sz ? reg_b : NULL, input_sz ? 1U : 0U, NULL, 0, 0, cfg.init_reg );
    FD_TEST( fd_recomp_exec( recomp, g_vm_recomp ) == FD_VM_SUCCESS );
  }
  double recomp_ns = (double)(fd_log_wallclock() - t0) / (double)bench_runs;

  double speedup = interp_ns / recomp_ns;
  double cold_speedup = interp_ns / (double)t_cold_ns;
  FD_LOG_NOTICE(( "BENCH %-20s | ic=%7lu | interp=%9.1f us | recomp_warm=%8.1f us (%5.2fx) | recomp_cold=%8.1f us (%5.2fx)",
                  name, ic_executed, interp_ns/1e3, recomp_ns/1e3, speedup, (double)t_cold_ns/1e3, cold_speedup ));
}

static void
run_benchmarks( fd_recomp_t * recomp ) {
  /* 1. ALU64 tight loop (~500k instructions) */
  {
    ulong prog[] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1, 0, 0, 50000U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 3U ),
      /* loop (pc 3): 10 insns/iter */
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_XOR64_IMM, 0, 0, 0, 0x5a5a5a5aU ),
      fd_vm_instr( FD_SBPF_OP_MUL64_IMM, 0, 0, 0, 0x1000193U ),
      fd_vm_instr( FD_SBPF_OP_RSH64_IMM, 3, 0, 0, 7U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 2, 0, 0, 17U ),
      fd_vm_instr( FD_SBPF_OP_XOR64_REG, 0, 2, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_SUB64_IMM, 1, 0, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_JNE_IMM,   1, 0, -9, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    };
    bench_one( recomp, "alu64_loop", prog, sizeof(prog)/8, 1400000UL, NULL, NULL, 0, 3, 20 );
  }

  /* 2. ALU32 tight loop (uses JMP32!) */
  {
    ulong prog[] = {
      fd_vm_instr( FD_SBPF_OP_MOV_IMM,   0, 0, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_MOV_IMM,   1, 0, 0, 50000U ),
      fd_vm_instr( FD_SBPF_OP_ADD_REG,   0, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_XOR_IMM,   0, 0, 0, 0x1337U ),
      fd_vm_instr( FD_SBPF_OP_MUL_IMM,   0, 0, 0, 2654435761U ),
      fd_vm_instr( FD_SBPF_OP_RSH_IMM,   0, 0, 0, 5U ),
      fd_vm_instr( FD_SBPF_OP_SUB_IMM,   1, 0, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_JNE32_IMM, 1, 0, -6, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    };
    bench_one( recomp, "alu32_jmp32_loop", prog, sizeof(prog)/8, 1400000UL, NULL, NULL, 0, 3, 20 );
  }

  /* 3. Constant division/modulo loop (showcases Granlund-Montgomery!) */
  {
    ulong prog[] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1, 0, 0, 50000U ),
      /* loop (pc 2) */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 2, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_DIV64_IMM, 2, 0, 0, 10U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 3, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOD64_IMM, 3, 0, 0, 7U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0, 2, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_SUB64_IMM, 1, 0, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_JNE_IMM,   1, 0, -8, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    };
    bench_one( recomp, "const_div_mod", prog, sizeof(prog)/8, 1400000UL, NULL, NULL, 0, 3, 20 );
  }

  /* 4. Stack-heavy loop (showcases direct r10 & derived r1=r10-delta STACK_FAST!) */
  {
    ulong prog[] = {
      fd_vm_instr( FD_SBPF_OP_STDW,     10, 0, -8,  1U ),
      fd_vm_instr( FD_SBPF_OP_STDW,     10, 0, -16, 2U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1, 0, 0, 50000U ),
      /* loop (pc 3) */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 4, 10, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 4,  0, 0, (uint)-16 ),
      fd_vm_instr( FD_SBPF_OP_LDXDW,     2,  4, 0, 0U ),  /* promoted to STACK_FAST! */
      fd_vm_instr( FD_SBPF_OP_LDXDW,     3, 10, -8, 0U ), /* direct STACK_FAST! */
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 2,  3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_STXDW,    10,  2, -8, 0U ),
      fd_vm_instr( FD_SBPF_OP_STXDW,     4,  3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_SUB64_IMM, 1,  0, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_JNE_IMM,   1,  0, -9, 0U ),
      fd_vm_instr( FD_SBPF_OP_LDXDW,     0, 10, -8, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0,  0, 0, 0U ),
    };
    bench_one( recomp, "stack_heavy_loop", prog, sizeof(prog)/8, 1400000UL, NULL, NULL, 0, 3, 20 );
  }

  /* 5. FNV-1a hash over 4096-byte input buffer (inline 5-slot TLB!) */
  {
    uchar buf[4096];
    for( int i = 0; i < 4096; i++ ) buf[i] = (uchar)(i * 37 + 13);
    ulong prog[] = {
      fd_vm_instr( FD_SBPF_OP_LDDW,      0, 0, 0, 0x84222325U ),
      fd_vm_instr( 0x00,                 0, 0, 0, 0xcbf29ce4U ),
      fd_vm_instr( FD_SBPF_OP_LDDW,      1, 0, 0, 0U ),
      fd_vm_instr( 0x00,                 0, 0, 0, 4U ), /* input region start */
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 4096U ),
      fd_vm_instr( FD_SBPF_OP_LDDW,      4, 0, 0, 0x000001b3U ),
      fd_vm_instr( 0x00,                 0, 0, 0, 0x00000100U ),
      /* loop (pc 7): read byte, xor, mul, repeat 4096*20 = 81920 bytes */
      fd_vm_instr( FD_SBPF_OP_LDXB,      3, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_XOR64_REG, 0, 3, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MUL64_REG, 0, 4, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_SUB64_IMM, 2, 0, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_JNE_IMM,   2, 0, -6, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    };
    bench_one( recomp, "fnv1a_input_4kb", prog, sizeof(prog)/8, 1400000UL, NULL, buf, sizeof(buf), 5, 50 );
  }

  /* 6. Recursive fib(22) (CALL_LOCAL + EXIT + inline jmp_cache!) */
  {
    ulong prog[] = {
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0, 1, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_JGT_IMM,   1, 0, 2, 1U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 0, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_SUB64_IMM, 1, 0, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0, 1, 0, (uint)-6 ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 7, 0, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1, 6, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_SUB64_IMM, 1, 0, 0, 2U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0, 1, 0, (uint)-10 ),
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0, 7, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    };
    ulong init_reg[ FD_VM_REG_CNT ] = { 0, 22 };
    bench_one( recomp, "recursive_fib22", prog, sizeof(prog)/8, 1400000UL, init_reg, NULL, 0, 3, 15 );
  }

  /* 7. Indirect CALL_REG loop (showcases inline jmp_cache on CALL_REG & EXIT!) */
  {
    ulong prog[] = {
      fd_vm_instr( FD_SBPF_OP_LDDW,      3, 0, 0, 64U ), /* target = pc 8 */
      fd_vm_instr( 0x00,                 0, 0, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1, 0, 0, 40000U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U ),
      /* loop (pc 4) */
      fd_vm_instr( FD_SBPF_OP_CALL_REG,  3, 0, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_SUB64_IMM, 1, 0, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_JNE_IMM,   1, 0, -3, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
      /* callee (pc 8) */
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0, 1, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    };
    bench_one( recomp, "call_reg_40k", prog, sizeof(prog)/8, 1400000UL, NULL, NULL, 0, 3, 20 );
  }
}

static void
test_prog_invalidation( fd_recomp_t * recomp ) {
  /* Reused buffer with identical first (pc=0), middle (pc=4 = 8>>1), and last (pc=7)
     instructions, mutating only interior instructions (pc=1 and callee pc=6). */
  ulong prog[ 8 ] = {
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 10U ),  /* pc 0 (first) */
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 100U ), /* pc 1 (interior - mutated!) */
    fd_vm_instr( FD_SBPF_OP_LDDW,      3, 0, 0, 48U ),  /* pc 2 (CALL_REG target = pc 6) */
    fd_vm_instr( 0x00,                 0, 0, 0, 1U ),   /* pc 3 */
    fd_vm_instr( FD_SBPF_OP_CALL_REG,  3, 0, 0, 0U ),   /* pc 4 (middle = 8>>1, exercises jmp_cache) */
    fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),   /* pc 5 (return from top-level) */
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 7U ),   /* pc 6 (callee - mutated!) */
    fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),   /* pc 7 (last, return from callee) */
  };

  ulong init_reg[ 11 ] = { 0 };

  /* 1. Content-hash mode (prog_rev == 0): mutating interior instructions must
        invalidate cached TBs and jmp_cache entries even with identical
        first/middle/last instructions at the exact same address. */
  FD_TEST( fd_vm_init( g_vm_recomp, NULL, FD_VM_HEAP_DEFAULT, 10000UL,
                       (uchar const *)prog, sizeof(prog), prog, 8UL, 0UL, sizeof(prog),
                       0UL, NULL, FD_SBPF_V3, NULL, g_sha, NULL, 0U, NULL, 0, 0, init_reg ) );
  FD_TEST( fd_recomp_exec( recomp, g_vm_recomp ) == FD_VM_SUCCESS );
  FD_TEST( g_vm_recomp->reg[0] == 117UL );

  prog[ 1 ] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 200U );
  prog[ 6 ] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 9U );
  FD_TEST( fd_vm_init( g_vm_recomp, NULL, FD_VM_HEAP_DEFAULT, 10000UL,
                       (uchar const *)prog, sizeof(prog), prog, 8UL, 0UL, sizeof(prog),
                       0UL, NULL, FD_SBPF_V3, NULL, g_sha, NULL, 0U, NULL, 0, 0, init_reg ) );
  FD_TEST( fd_recomp_exec( recomp, g_vm_recomp ) == FD_VM_SUCCESS );
  FD_TEST( g_vm_recomp->reg[0] == 219UL );

  /* 2. Revision-keyed mode (prog_rev != 0, as used by progcache): bumping
        generation at the same address must never execute stale TBs or jmp_cache. */
  ulong rev1 = (42UL << 32) | 1UL;
  ulong rev2 = (42UL << 32) | 2UL;

  prog[ 1 ] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 300U );
  prog[ 6 ] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 11U );
  FD_TEST( fd_vm_init( g_vm_recomp, NULL, FD_VM_HEAP_DEFAULT, 10000UL,
                       (uchar const *)prog, sizeof(prog), prog, 8UL, 0UL, sizeof(prog),
                       0UL, NULL, FD_SBPF_V3, NULL, g_sha, NULL, 0U, NULL, 0, 0, init_reg ) );
  FD_TEST( fd_recomp_exec_rev( recomp, g_vm_recomp, rev1 ) == FD_VM_SUCCESS );
  FD_TEST( g_vm_recomp->reg[0] == 321UL );

  prog[ 1 ] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 400U );
  prog[ 6 ] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 13U );
  FD_TEST( fd_vm_init( g_vm_recomp, NULL, FD_VM_HEAP_DEFAULT, 10000UL,
                       (uchar const *)prog, sizeof(prog), prog, 8UL, 0UL, sizeof(prog),
                       0UL, NULL, FD_SBPF_V3, NULL, g_sha, NULL, 0U, NULL, 0, 0, init_reg ) );
  FD_TEST( fd_recomp_exec_rev( recomp, g_vm_recomp, rev2 ) == FD_VM_SUCCESS );
  FD_TEST( g_vm_recomp->reg[0] == 423UL );

  FD_LOG_NOTICE(( "test_prog_invalidation: PASS" ));
}

/* Regression test: exact interpreter dispatch-cutoff parity when remaining CU
   is below a TB's instruction count (direct entry, memory stores past cutoff,
   chained TB entry, and cu=0). */
static void
test_cu_cutoff_parity( fd_recomp_t * recomp ) {
  /* Case 1: cu=1 with 5 MOVs to distinct regs + EXIT (exact Copilot repro!) */
  {
    ulong prog[6] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1, 0, 0, 0x1111U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 0x2222U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 0x3333U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 4, 0, 0, 0x4444U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 5, 0, 0, 0x5555U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    };
    for( ulong cu = 0UL; cu <= 6UL; cu++ ) {
      diff_cfg_t cfg = { .text = prog, .text_cnt = 6UL, .cu = cu };
      int err = run_diff_case( recomp, "cu_cutoff_movs", &cfg, 0, 0 );
      if( cu == 1UL ) {
        FD_TEST( err == FD_VM_ERR_EBPF_EXCEEDED_MAX_INSTRUCTIONS );
        FD_TEST( g_vm_recomp->pc == 3UL && g_vm_recomp->ic == 0UL && g_vm_recomp->cu == 0UL );
        FD_TEST( g_vm_recomp->reg[1] == 0x1111UL && g_vm_recomp->reg[2] == 0x2222UL &&
                 g_vm_recomp->reg[3] == 0x3333UL && g_vm_recomp->reg[4] == 0UL &&
                 g_vm_recomp->reg[5] == 0UL );
      }
    }
  }

  /* Case 2: cu=1 with 5 stack stores past cutoff + EXIT (no extra stores!) */
  {
    ulong prog[7] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1,  0, 0,    0xAAAAU ),
      fd_vm_instr( FD_SBPF_OP_STXDW,     10, 1, -8,   0U ),
      fd_vm_instr( FD_SBPF_OP_STXDW,     10, 1, -16,  0U ),
      fd_vm_instr( FD_SBPF_OP_STXDW,     10, 1, -24,  0U ),
      fd_vm_instr( FD_SBPF_OP_STXDW,     10, 1, -32,  0U ),
      fd_vm_instr( FD_SBPF_OP_STXDW,     10, 1, -40,  0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0,  0, 0,    0U ),
    };
    for( ulong cu = 0UL; cu <= 7UL; cu++ ) {
      diff_cfg_t cfg = { .text = prog, .text_cnt = 7UL, .cu = cu };
      (void)run_diff_case( recomp, "cu_cutoff_stores", &cfg, 0, 0 );
    }
  }

  /* Case 3: Chained TB entry exhausting CU mid-TB2 (run warm first so TB1->TB2
     is already direct-chained on the subsequent CU-exhaustion runs!). */
  {
    ulong prog[9] = {
      /* TB1 (3 insns): r0=1; r6=2; ja +0 (chains into TB2 at pc=3!) */
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 6, 0, 0, 2U ),
      fd_vm_instr( FD_SBPF_OP_JA,        0, 0, 0, 0U ),
      /* TB2 (6 insns): 5 MOVs + EXIT */
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1, 0, 0, 0x1111U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 0x2222U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 0x3333U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 4, 0, 0, 0x4444U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 5, 0, 0, 0x5555U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    };
    diff_cfg_t warm = { .text = prog, .text_cnt = 9UL, .cu = 100UL };
    FD_TEST( run_diff_case( recomp, "cu_cutoff_chain_warm", &warm, 0, 0 ) == FD_VM_SUCCESS );
    for( ulong cu = 0UL; cu <= 10UL; cu++ ) {
      diff_cfg_t cfg = { .text = prog, .text_cnt = 9UL, .cu = cu };
      (void)run_diff_case( recomp, "cu_cutoff_chain", &cfg, 0, 0 );
    }
  }

  FD_LOG_NOTICE(( "test_cu_cutoff_parity: PASS" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  fd_sha256_join( fd_sha256_new( g_sha ) );
  g_vm_interp = fd_vm_join( fd_vm_new( aligned_alloc( fd_vm_align(), fd_vm_footprint() ) ) );
  g_vm_recomp    = fd_vm_join( fd_vm_new( aligned_alloc( fd_vm_align(), fd_vm_footprint() ) ) );
  FD_TEST( g_vm_interp && g_vm_recomp );

  fd_recomp_t * recomp = fd_recomp_new( 0UL );
  FD_TEST( recomp );

  test_idiv_magic();
  test_sbpfv3_opcodes( recomp );
  test_prog_invalidation( recomp );
  test_cu_cutoff_parity( recomp );
  test_realistic_sbpfv3_sort( recomp );
  test_diff_fuzz( recomp, 10000U );
  run_benchmarks( recomp );

  fd_recomp_stats_t st;
  fd_recomp_stats_query( recomp, &st );
  FD_LOG_NOTICE(( "RECOMP stats: tbs=%lu chains=%lu entries=%lu flushes=%lu code=%lu B",
                  st.tb_compiled_cnt, st.tb_chain_cnt, st.trampoline_entry_cnt,
                  st.cache_flush_cnt, st.code_bytes_used ));

  fd_recomp_delete( recomp );
  free( fd_vm_delete( fd_vm_leave( g_vm_interp ) ) );
  free( fd_vm_delete( fd_vm_leave( g_vm_recomp ) ) );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
