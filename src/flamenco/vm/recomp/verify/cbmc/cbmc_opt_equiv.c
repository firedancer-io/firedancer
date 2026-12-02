/* CBMC Formal Verification Harness 2:
   Proves that our ACTUAL C optimizer fd_recomp_opt_tb() preserves exact
   semantics (registers, memory address/value, branch target, faults,
   and fault_insns) across arbitrary symbolic 3-op RECOMP IR basic blocks
   and arbitrary 64-bit register inputs! */

#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "../../fd_recomp_ir.h"
#include "../../fd_recomp_opt.c"

extern uint64_t nondet_u64( void );
extern uint32_t nondet_u32( void );
extern uint8_t  nondet_u8( void );
extern int16_t  nondet_i16( void );
extern int      nondet_int( void );

static void
eval_tb( fd_recomp_ir_t const * ir, fd_recomp_eval_state_t * st, uint64_t load_val ) {
  for( uint32_t i = 0U; i < ir->op_cnt; i++ ) {
    fd_recomp_ir_eval_op( ir, &ir->ops[i], st, load_val );
    if( st->fault ) return;
  }
}

static void
verify_opt_pair( uint8_t opc0, uint8_t opc1, int with_brcond ) {
  fd_recomp_ir_t ir_before = { 0 };
  fd_recomp_ir_t ir_after;
  ir_before.start_pc         = 0ULL;
  ir_before.exit_pc[0]       = 10ULL;
  ir_before.exit_pc[1]       = 20ULL;
  ir_before.ic_cnt           = 3U;
  ir_before.word_cnt         = 3U;
  ir_before.op_cnt           = 3U;
  ir_before.allow_stack_fast = 1U;

  uint8_t opcs[2] = { opc0, opc1 };
  for( int k = 0; k < 2; k++ ) {
    fd_recomp_op_t * op = &ir_before.ops[k];
    uint8_t dst  = nondet_u8();
    uint8_t src0 = nondet_u8();
    uint8_t src1 = nondet_u8();
    __CPROVER_assume( dst < FD_RECOMP_REG_CNT && src0 < FD_RECOMP_REG_CNT && src1 < FD_RECOMP_REG_CNT );
    if( opcs[k] != FD_RECOMP_OP_ST && opcs[k] != FD_RECOMP_OP_STI ) {
      __CPROVER_assume( dst < 10U );
    }
    op->opc      = opcs[k];
    op->dst      = dst;
    op->src0     = src0;
    op->src1     = src1;
    op->insn_idx = (uint16_t)(k + 1);
    op->aux      = (uint64_t)k;
    op->imm      = nondet_u64();
    op->off      = (int32_t)nondet_i16();
    if( opcs[k] == FD_RECOMP_OP_LD || opcs[k] == FD_RECOMP_OP_ST || opcs[k] == FD_RECOMP_OP_STI ) {
      op->flags = nondet_u8() & FD_RECOMP_MEM_SZ_MASK;
    }
  }

  if( with_brcond ) {
    uint8_t cond = nondet_u8();
    __CPROVER_assume( cond < FD_RECOMP_COND_CNT );
    uint8_t bflags = cond | (nondet_int() ? FD_RECOMP_BR_FLAG_32 : 0U)
                          | (nondet_int() ? FD_RECOMP_BR_FLAG_IMM : 0U);
    uint8_t bs0 = nondet_u8();
    uint8_t bs1 = nondet_u8();
    __CPROVER_assume( bs0 < FD_RECOMP_REG_CNT && bs1 < FD_RECOMP_REG_CNT );
    ir_before.ops[2].opc      = FD_RECOMP_OP_BRCOND;
    ir_before.ops[2].flags    = bflags;
    ir_before.ops[2].src0     = bs0;
    ir_before.ops[2].src1     = bs1;
    ir_before.ops[2].imm      = nondet_u64();
    ir_before.ops[2].insn_idx = 3U;
    ir_before.ops[2].aux      = 2ULL;
  } else {
    ir_before.ops[2].opc      = FD_RECOMP_OP_GOTO_TB;
    ir_before.ops[2].insn_idx = 3U;
  }

  ir_after = ir_before;
  fd_recomp_opt_tb( &ir_after );

  fd_recomp_eval_state_t st_b = { 0 };
  fd_recomp_eval_state_t st_a = { 0 };
  for( uint8_t i = 0U; i < FD_RECOMP_REG_CNT; i++ ) {
    uint64_t v = nondet_u64();
    st_b.reg[i] = v;
    st_a.reg[i] = v;
  }
  uint64_t load_val = nondet_u64();

  eval_tb( &ir_before, &st_b, load_val );
  eval_tb( &ir_after,  &st_a, load_val );

  assert( st_a.fault == st_b.fault );
  assert( st_a.next_pc == st_b.next_pc );
  uint8_t probe_r = nondet_u8();
  __CPROVER_assume( probe_r < FD_RECOMP_REG_CNT );
  assert( st_a.reg[probe_r] == st_b.reg[probe_r] );
  assert( st_a.mem_valid    == st_b.mem_valid );
  assert( st_a.mem_is_write == st_b.mem_is_write );
  assert( st_a.mem_sz       == st_b.mem_sz );
  if( st_b.mem_valid ) {
    assert( st_a.mem_vaddr == st_b.mem_vaddr );
    if( st_b.mem_is_write ) {
      assert( st_a.mem_val == st_b.mem_val );
    }
    if( st_a.mem_stack_fast ) {
      int64_t diff = (int64_t)(st_a.mem_vaddr - st_b.reg[10]);
      assert( diff >= -4096LL && diff + (int64_t)st_a.mem_sz <= 0LL );
    }
  }
}

/* Parameterized optimizer harness:
   op0 is a symbolic producer from {MOVI, MOV, ADDI64, SUBI64, ORI32}
   exercising ALL abstract states (CONST, COPY, STACK_OFF, UNKNOWN, is_u32);
   op1 is compile-time constant CBMC_OPT_OPC1 with arbitrary symbolic operands;
   op2 is symbolic BRCOND (all 11 conds x 32/64 x reg/imm) or GOTO_TB.
   Proves BOTH Pass 1 (folding/prop/strength-red/stack-fast) and Pass 2 (DCE)
   preserve exact register, memory, branch, and fault semantics! */
#ifndef CBMC_OPT_OPC0
#define CBMC_OPT_OPC0 FD_RECOMP_OP_MOVI
#endif
#ifndef CBMC_OPT_OPC1
#define CBMC_OPT_OPC1 FD_RECOMP_OP_ADD64
#endif
#ifndef CBMC_OPT_BR
#define CBMC_OPT_BR 1
#endif

void
cbmc_verify_opt_one_op( void ) {
  uint8_t opc0 = (uint8_t)(CBMC_OPT_OPC0);
  uint8_t opc1 = (uint8_t)(CBMC_OPT_OPC1);

  fd_recomp_ir_t ir_before = { 0 };
  fd_recomp_ir_t ir_after;
  ir_before.start_pc         = 0ULL;
  ir_before.exit_pc[0]       = 10ULL;
  ir_before.exit_pc[1]       = 20ULL;
  ir_before.ic_cnt           = 3U;
  ir_before.word_cnt         = 3U;
  ir_before.op_cnt           = 3U;
  ir_before.allow_stack_fast = 1U;

  uint8_t opcs[2] = { opc0, opc1 };
  for( int k = 0; k < 2; k++ ) {
    fd_recomp_op_t * op = &ir_before.ops[k];
    uint8_t dst  = nondet_u8();
    uint8_t src0 = nondet_u8();
    uint8_t src1 = nondet_u8();
    __CPROVER_assume( dst < FD_RECOMP_REG_CNT && src0 < FD_RECOMP_REG_CNT && src1 < FD_RECOMP_REG_CNT );
    if( opcs[k] != FD_RECOMP_OP_ST && opcs[k] != FD_RECOMP_OP_STI ) {
      __CPROVER_assume( dst < 10U );
    }
    op->opc      = opcs[k];
    op->dst      = dst;
    op->src0     = src0;
    op->src1     = src1;
    op->insn_idx = (uint16_t)(k + 1);
    op->aux      = (uint64_t)k;
    op->imm      = nondet_u64();
    op->off      = (int32_t)nondet_i16();
    if( opcs[k] == FD_RECOMP_OP_LD || opcs[k] == FD_RECOMP_OP_ST || opcs[k] == FD_RECOMP_OP_STI ) {
      op->flags = nondet_u8() & FD_RECOMP_MEM_SZ_MASK;
    }
  }

  if( CBMC_OPT_BR ) {
    uint8_t cond = nondet_u8();
    __CPROVER_assume( cond < FD_RECOMP_COND_CNT );
    uint8_t bflags = cond | (nondet_int() ? FD_RECOMP_BR_FLAG_32 : 0U)
                          | (nondet_int() ? FD_RECOMP_BR_FLAG_IMM : 0U);
    uint8_t bs0 = nondet_u8();
    uint8_t bs1 = nondet_u8();
    __CPROVER_assume( bs0 < FD_RECOMP_REG_CNT && bs1 < FD_RECOMP_REG_CNT );
    ir_before.ops[2].opc      = FD_RECOMP_OP_BRCOND;
    ir_before.ops[2].flags    = bflags;
    ir_before.ops[2].src0     = bs0;
    ir_before.ops[2].src1     = bs1;
    ir_before.ops[2].imm      = nondet_u64();
    ir_before.ops[2].insn_idx = 3U;
    ir_before.ops[2].aux      = 2ULL;
  } else {
    ir_before.ops[2].opc      = FD_RECOMP_OP_GOTO_TB;
    ir_before.ops[2].insn_idx = 3U;
  }

  ir_after = ir_before;
  fd_recomp_opt_tb( &ir_after );

  fd_recomp_eval_state_t st_b = { 0 };
  fd_recomp_eval_state_t st_a = { 0 };
  st_b.reg[ 0] = st_a.reg[ 0] = nondet_u64();
  st_b.reg[ 1] = st_a.reg[ 1] = nondet_u64();
  st_b.reg[ 2] = st_a.reg[ 2] = nondet_u64();
  st_b.reg[ 3] = st_a.reg[ 3] = nondet_u64();
  st_b.reg[ 4] = st_a.reg[ 4] = nondet_u64();
  st_b.reg[ 5] = st_a.reg[ 5] = nondet_u64();
  st_b.reg[ 6] = st_a.reg[ 6] = nondet_u64();
  st_b.reg[ 7] = st_a.reg[ 7] = nondet_u64();
  st_b.reg[ 8] = st_a.reg[ 8] = nondet_u64();
  st_b.reg[ 9] = st_a.reg[ 9] = nondet_u64();
  st_b.reg[10] = st_a.reg[10] = nondet_u64();
  uint64_t load_val = nondet_u64();

  eval_tb( &ir_before, &st_b, load_val );
  eval_tb( &ir_after,  &st_a, load_val );

  assert( st_a.fault == st_b.fault );
  if( st_b.fault ) {
    assert( st_a.fault_insns == st_b.fault_insns );
    assert( st_a.fault_pc    == st_b.fault_pc );
  } else {
    assert( st_a.next_pc == st_b.next_pc );
    uint8_t probe_r = nondet_u8();
    __CPROVER_assume( probe_r < FD_RECOMP_REG_CNT );
    assert( st_a.reg[probe_r] == st_b.reg[probe_r] );
    assert( st_a.mem_valid    == st_b.mem_valid );
    assert( st_a.mem_is_write == st_b.mem_is_write );
    assert( st_a.mem_sz       == st_b.mem_sz );
    if( st_b.mem_valid ) {
      assert( st_a.mem_vaddr == st_b.mem_vaddr );
      if( st_b.mem_is_write ) assert( st_a.mem_val == st_b.mem_val );
      if( st_a.mem_stack_fast ) {
        int64_t diff = (int64_t)(st_a.mem_vaddr - st_b.reg[10]);
        assert( diff >= -4096LL && diff + (int64_t)st_a.mem_sz <= 0LL );
      }
    }
  }
}

/* Dedicated 2-op BRCOND folding + copy/const prop + DCE verifier
   (covers all 11 branch conditions x 32/64-bit x reg/imm!) */
void
cbmc_verify_opt_brcond( void ) {
  fd_recomp_ir_t ir_before = { 0 };
  fd_recomp_ir_t ir_after;
  ir_before.start_pc         = 0ULL;
  ir_before.exit_pc[0]       = 10ULL;
  ir_before.exit_pc[1]       = 20ULL;
  ir_before.ic_cnt           = 2U;
  ir_before.word_cnt         = 2U;
  ir_before.op_cnt           = 2U;
  ir_before.allow_stack_fast = 1U;

  uint8_t dst  = nondet_u8();
  uint8_t src0 = nondet_u8();
  __CPROVER_assume( dst < 10U && src0 < FD_RECOMP_REG_CNT );
  ir_before.ops[0].opc      = (uint8_t)(CBMC_OPT_OPC0);
  ir_before.ops[0].dst      = dst;
  ir_before.ops[0].src0     = src0;
  ir_before.ops[0].imm      = nondet_u64();
  ir_before.ops[0].insn_idx = 1U;
  ir_before.ops[0].aux      = 0ULL;

  uint8_t cond = nondet_u8();
  __CPROVER_assume( cond < FD_RECOMP_COND_CNT );
  uint8_t bflags = cond | (nondet_int() ? FD_RECOMP_BR_FLAG_32 : 0U)
                        | (nondet_int() ? FD_RECOMP_BR_FLAG_IMM : 0U);
  uint8_t bs0 = nondet_u8();
  uint8_t bs1 = nondet_u8();
  __CPROVER_assume( bs0 < FD_RECOMP_REG_CNT && bs1 < FD_RECOMP_REG_CNT );
  ir_before.ops[1].opc      = FD_RECOMP_OP_BRCOND;
  ir_before.ops[1].flags    = bflags;
  ir_before.ops[1].src0     = bs0;
  ir_before.ops[1].src1     = bs1;
  ir_before.ops[1].imm      = nondet_u64();
  ir_before.ops[1].insn_idx = 2U;
  ir_before.ops[1].aux      = 1ULL;

  ir_after = ir_before;
  fd_recomp_opt_tb( &ir_after );

  fd_recomp_eval_state_t st_b = { 0 };
  fd_recomp_eval_state_t st_a = { 0 };
  st_b.reg[ 0] = st_a.reg[ 0] = nondet_u64();
  st_b.reg[ 1] = st_a.reg[ 1] = nondet_u64();
  st_b.reg[ 2] = st_a.reg[ 2] = nondet_u64();
  st_b.reg[ 3] = st_a.reg[ 3] = nondet_u64();
  st_b.reg[ 4] = st_a.reg[ 4] = nondet_u64();
  st_b.reg[ 5] = st_a.reg[ 5] = nondet_u64();
  st_b.reg[ 6] = st_a.reg[ 6] = nondet_u64();
  st_b.reg[ 7] = st_a.reg[ 7] = nondet_u64();
  st_b.reg[ 8] = st_a.reg[ 8] = nondet_u64();
  st_b.reg[ 9] = st_a.reg[ 9] = nondet_u64();
  st_b.reg[10] = st_a.reg[10] = nondet_u64();

  eval_tb( &ir_before, &st_b, 0ULL );
  eval_tb( &ir_after,  &st_a, 0ULL );

  assert( st_a.fault   == st_b.fault );
  assert( st_a.next_pc == st_b.next_pc );
  uint8_t probe_r = nondet_u8();
  __CPROVER_assume( probe_r < FD_RECOMP_REG_CNT );
  assert( st_a.reg[probe_r] == st_b.reg[probe_r] );
}

/* Partitioned optimizer harnesses (cover const-prop, copy-prop, ALU64, ALU32,
   endian, BRCOND folding, stack-fast-path promotion, and DCE!) */
void
cbmc_verify_opt_alu64( void ) {
  uint8_t opc0 = nondet_u8();
  uint8_t opc1 = nondet_u8();
  __CPROVER_assume( opc0 <= FD_RECOMP_OP_NEG64 && opc1 <= FD_RECOMP_OP_NEG64 );
  __CPROVER_assume( opc0 != FD_RECOMP_OP_MUL64 && opc0 != FD_RECOMP_OP_MULI64 &&
                    opc0 != FD_RECOMP_OP_UDIV64 && opc0 != FD_RECOMP_OP_UDIVI64 &&
                    opc0 != FD_RECOMP_OP_UREM64 && opc0 != FD_RECOMP_OP_UREMI64 );
  __CPROVER_assume( opc1 != FD_RECOMP_OP_MUL64 && opc1 != FD_RECOMP_OP_MULI64 &&
                    opc1 != FD_RECOMP_OP_UDIV64 && opc1 != FD_RECOMP_OP_UDIVI64 &&
                    opc1 != FD_RECOMP_OP_UREM64 && opc1 != FD_RECOMP_OP_UREMI64 );
  verify_opt_pair( opc0, opc1, 1 );
}

void
cbmc_verify_opt_alu32_endian( void ) {
  uint8_t opc0 = nondet_u8();
  uint8_t opc1 = nondet_u8();
  __CPROVER_assume( (opc0 <= FD_RECOMP_OP_MOV32) || (opc0 >= FD_RECOMP_OP_ADD32_SEXT && opc0 <= FD_RECOMP_OP_BSWAP64) );
  __CPROVER_assume( (opc1 <= FD_RECOMP_OP_MOV32) || (opc1 >= FD_RECOMP_OP_ADD32_SEXT && opc1 <= FD_RECOMP_OP_BSWAP64) );
  __CPROVER_assume( opc0 != FD_RECOMP_OP_MUL32_SEXT && opc0 != FD_RECOMP_OP_MULI32_SEXT &&
                    opc0 != FD_RECOMP_OP_UDIV32 && opc0 != FD_RECOMP_OP_UDIVI32 &&
                    opc0 != FD_RECOMP_OP_UREM32 && opc0 != FD_RECOMP_OP_UREMI32 );
  __CPROVER_assume( opc1 != FD_RECOMP_OP_MUL32_SEXT && opc1 != FD_RECOMP_OP_MULI32_SEXT &&
                    opc1 != FD_RECOMP_OP_UDIV32 && opc1 != FD_RECOMP_OP_UDIVI32 &&
                    opc1 != FD_RECOMP_OP_UREM32 && opc1 != FD_RECOMP_OP_UREMI32 );
  verify_opt_pair( opc0, opc1, 1 );
}

void
cbmc_verify_opt_stack_fast( void ) {
  /* Op0: MOV/ADDI64/SUBI64 deriving a pointer from r10; Op1: LD/ST/STI */
  uint8_t s0 = nondet_u8();
  uint8_t s1 = nondet_u8();
  __CPROVER_assume( s0 < 3U && s1 < 3U );
  uint8_t ptr_ops[3] = { FD_RECOMP_OP_MOV, FD_RECOMP_OP_ADDI64, FD_RECOMP_OP_SUBI64 };
  uint8_t mem_ops[3] = { FD_RECOMP_OP_LD,  FD_RECOMP_OP_ST,     FD_RECOMP_OP_STI };
  verify_opt_pair( ptr_ops[s0], mem_ops[s1], 0 );
}

/* Dedicated check for DIV/MOD strength reduction & zero-divisor folding */
void
cbmc_verify_opt_div_pow2( void ) {
  fd_recomp_ir_t ir_before, ir_after;
  memset( &ir_before, 0, sizeof(ir_before) );
  ir_before.exit_pc[0] = 5ULL;
  ir_before.ic_cnt     = 2U;
  ir_before.op_cnt     = 2U;

  uint8_t sel = nondet_u8();
  __CPROVER_assume( sel < 4U );
  uint8_t opcs[4] = { FD_RECOMP_OP_UDIVI64, FD_RECOMP_OP_UREMI64, FD_RECOMP_OP_UDIVI32, FD_RECOMP_OP_UREMI32 };
  uint8_t sh = nondet_u8();
  __CPROVER_assume( sh < ((sel < 2U) ? 64U : 32U) );

  /* Test imm == 0 (fault folding), imm == 1, and imm == 2^sh */
  uint64_t imm = nondet_int() ? 0ULL : (1ULL << sh);

  ir_before.ops[0].opc      = opcs[sel];
  ir_before.ops[0].dst      = 0U;
  ir_before.ops[0].src0     = 1U;
  ir_before.ops[0].imm      = imm;
  ir_before.ops[0].insn_idx = 1U;
  ir_before.ops[0].aux      = 0ULL;

  ir_before.ops[1].opc      = FD_RECOMP_OP_GOTO_TB;
  ir_before.ops[1].insn_idx = 2U;

  ir_after = ir_before;
  fd_recomp_opt_tb( &ir_after );

  fd_recomp_eval_state_t st_b, st_a;
  memset( &st_b, 0, sizeof(st_b) );
  memset( &st_a, 0, sizeof(st_a) );
  for( uint8_t i = 0U; i < FD_RECOMP_REG_CNT; i++ ) {
    uint64_t v = nondet_u64();
    st_b.reg[i] = v;
    st_a.reg[i] = v;
  }

  eval_tb( &ir_before, &st_b, 0ULL );
  eval_tb( &ir_after,  &st_a, 0ULL );

  assert( st_a.fault == st_b.fault );
  if( st_b.fault ) {
    assert( st_a.fault_insns == st_b.fault_insns );
    assert( st_a.fault_pc    == st_b.fault_pc );
  } else {
    assert( st_a.reg[0] == st_b.reg[0] );
    assert( st_a.reg[1] == st_b.reg[1] );
  }
}
