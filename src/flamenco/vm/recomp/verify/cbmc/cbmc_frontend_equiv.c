/* CBMC Formal Verification Harness 1:
   Proves bit-exact equivalence between sBPFv3 single-step semantics
   (matching src/flamenco/vm/fd_vm_interp_core.c for FD_SBPF_V3) and
   our ACTUAL C frontend fd_recomp_translate_tb() + fd_recomp_ir_eval_op()
   across ALL 256 opcodes and ALL 64-bit register / immediate values. */

#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "../../fd_recomp_ir.h"
#include "../../fd_recomp_frontend.c"

extern uint64_t nondet_u64( void );
extern uint32_t nondet_u32( void );
extern uint8_t  nondet_u8( void );
extern int      nondet_int( void );

/* Independent reference model of sBPFv3 single-instruction semantics
   (derived directly from src/flamenco/vm/fd_vm_interp_core.c). */
static void
ref_sbpfv3_step( uint64_t const text[2],
                 uint64_t       text_cnt,
                 uint64_t       pc,
                 uint64_t       mem_load_val,
                 fd_recomp_eval_state_t * st ) {
  uint64_t instr  = text[0];
  uint8_t  opcode = (uint8_t)(instr & 0xFFULL);
  uint8_t  dst    = (uint8_t)((instr >>  8) & 0x0FULL);
  uint8_t  src    = (uint8_t)((instr >> 12) & 0x0FULL);
  int16_t  off16  = (int16_t)(uint16_t)(instr >> 16);
  uint32_t imm32  = (uint32_t)(instr >> 32);
  uint64_t simm   = fd_recomp_sext32( imm32 );

  if( dst >= FD_RECOMP_REG_CNT || src >= FD_RECOMP_REG_CNT ) {
    st->fault = FD_RECOMP_FAULT_UNSUP_INSN;
    st->fault_insns = 1U;
    st->fault_pc = pc;
    return;
  }

  uint64_t * r = st->reg;
  st->next_pc = pc + 1ULL;

  switch( opcode ) {
  /* ALU32 */
  case 0x04: r[dst] = fd_recomp_sext32( (uint32_t)r[dst] + imm32 ); break;
  case 0x0c: r[dst] = fd_recomp_sext32( (uint32_t)r[dst] + (uint32_t)r[src] ); break;
  case 0x14: r[dst] = fd_recomp_sext32( (uint32_t)r[dst] - imm32 ); break;
  case 0x1c: r[dst] = fd_recomp_sext32( (uint32_t)r[dst] - (uint32_t)r[src] ); break;
#ifdef FD_RECOMP_EVAL_ASSERT_NO_MULDIV
  case 0x24: case 0x2c: case 0x34: case 0x3c:
    __CPROVER_assert( 0, "unexpected alu32 mul/div" );
    break;
#elif defined(FD_RECOMP_EVAL_ABSTRACT_MULDIV)
  case 0x24: r[dst] = fd_recomp_sext32( fd_recomp_abs_mul32( (uint32_t)r[dst], imm32 ) ); break;
  case 0x2c: r[dst] = fd_recomp_sext32( fd_recomp_abs_mul32( (uint32_t)r[dst], (uint32_t)r[src] ) ); break;
  case 0x34:
    if( imm32 == 0U ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = 1U; st->fault_pc = pc; return; }
    r[dst] = (uint64_t)fd_recomp_abs_div32( (uint32_t)r[dst], imm32 );
    break;
  case 0x3c:
    if( (uint32_t)r[src] == 0U ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = 1U; st->fault_pc = pc; return; }
    r[dst] = (uint64_t)fd_recomp_abs_div32( (uint32_t)r[dst], (uint32_t)r[src] );
    break;
#else
  case 0x24: r[dst] = fd_recomp_sext32( (uint32_t)r[dst] * imm32 ); break;
  case 0x2c: r[dst] = fd_recomp_sext32( (uint32_t)r[dst] * (uint32_t)r[src] ); break;
  case 0x34:
    if( imm32 == 0U ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = 1U; st->fault_pc = pc; return; }
    r[dst] = (uint64_t)((uint32_t)r[dst] / imm32);
    break;
  case 0x3c:
    if( (uint32_t)r[src] == 0U ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = 1U; st->fault_pc = pc; return; }
    r[dst] = (uint64_t)((uint32_t)r[dst] / (uint32_t)r[src]);
    break;
#endif
  case 0x44: r[dst] = (uint64_t)((uint32_t)r[dst] | imm32); break;
  case 0x4c: r[dst] = (uint64_t)((uint32_t)r[dst] | (uint32_t)r[src]); break;
  case 0x54: r[dst] = (uint64_t)((uint32_t)r[dst] & imm32); break;
  case 0x5c: r[dst] = (uint64_t)((uint32_t)r[dst] & (uint32_t)r[src]); break;
  case 0x64: r[dst] = (uint64_t)((uint32_t)r[dst] << (imm32 & 31U)); break;
  case 0x6c: r[dst] = (uint64_t)((uint32_t)r[dst] << ((uint32_t)r[src] & 31U)); break;
  case 0x74: r[dst] = (uint64_t)((uint32_t)r[dst] >> (imm32 & 31U)); break;
  case 0x7c: r[dst] = (uint64_t)((uint32_t)r[dst] >> ((uint32_t)r[src] & 31U)); break;
  case 0x84: r[dst] = (uint64_t)(uint32_t)(0U - (uint32_t)r[dst]); break;
#ifdef FD_RECOMP_EVAL_ASSERT_NO_MULDIV
  case 0x94: case 0x9c:
    __CPROVER_assert( 0, "unexpected alu32 mod" );
    break;
#elif defined(FD_RECOMP_EVAL_ABSTRACT_MULDIV)
  case 0x94:
    if( imm32 == 0U ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = 1U; st->fault_pc = pc; return; }
    r[dst] = (uint64_t)fd_recomp_abs_rem32( (uint32_t)r[dst], imm32 );
    break;
  case 0x9c:
    if( (uint32_t)r[src] == 0U ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = 1U; st->fault_pc = pc; return; }
    r[dst] = (uint64_t)fd_recomp_abs_rem32( (uint32_t)r[dst], (uint32_t)r[src] );
    break;
#else
  case 0x94:
    if( imm32 == 0U ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = 1U; st->fault_pc = pc; return; }
    r[dst] = (uint64_t)((uint32_t)r[dst] % imm32);
    break;
  case 0x9c:
    if( (uint32_t)r[src] == 0U ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = 1U; st->fault_pc = pc; return; }
    r[dst] = (uint64_t)((uint32_t)r[dst] % (uint32_t)r[src]);
    break;
#endif
  case 0xa4: r[dst] = (uint64_t)((uint32_t)r[dst] ^ imm32); break;
  case 0xac: r[dst] = (uint64_t)((uint32_t)r[dst] ^ (uint32_t)r[src]); break;
  case 0xb4: r[dst] = (uint64_t)imm32; break;
  case 0xbc: r[dst] = (uint64_t)(uint32_t)r[src]; break;
  case 0xc4: r[dst] = (uint64_t)fd_recomp_sar32( (uint32_t)r[dst], imm32 ); break;
  case 0xcc: r[dst] = (uint64_t)fd_recomp_sar32( (uint32_t)r[dst], (uint32_t)r[src] ); break;
  case 0xd4:
    if( imm32 == 16U )      r[dst] = (uint64_t)(uint16_t)r[dst];
    else if( imm32 == 32U ) r[dst] = (uint64_t)(uint32_t)r[dst];
    else if( imm32 == 64U ) { /* nop */ }
    else { st->fault = FD_RECOMP_FAULT_INVALID_INSN; st->fault_insns = 1U; st->fault_pc = pc; return; }
    break;
  case 0xdc:
    if( imm32 == 16U )      r[dst] = (uint64_t)fd_recomp_bswap16( (uint16_t)r[dst] );
    else if( imm32 == 32U ) r[dst] = (uint64_t)fd_recomp_bswap32( (uint32_t)r[dst] );
    else if( imm32 == 64U ) r[dst] = fd_recomp_bswap64( r[dst] );
    else { st->fault = FD_RECOMP_FAULT_INVALID_INSN; st->fault_insns = 1U; st->fault_pc = pc; return; }
    break;

  /* ALU64 */
  case 0x07: r[dst] = r[dst] + simm; break;
  case 0x0f: r[dst] = r[dst] + r[src]; break;
  case 0x17: r[dst] = r[dst] - simm; break;
  case 0x1f: r[dst] = r[dst] - r[src]; break;
#ifdef FD_RECOMP_EVAL_ASSERT_NO_MULDIV
  case 0x27: case 0x2f: case 0x37: case 0x3f:
    __CPROVER_assert( 0, "unexpected alu64 mul/div" );
    break;
#elif defined(FD_RECOMP_EVAL_ABSTRACT_MULDIV)
  case 0x27: r[dst] = fd_recomp_abs_mul64( r[dst], simm ); break;
  case 0x2f: r[dst] = fd_recomp_abs_mul64( r[dst], r[src] ); break;
  case 0x37:
    if( simm == 0ULL ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = 1U; st->fault_pc = pc; return; }
    r[dst] = fd_recomp_abs_div64( r[dst], simm );
    break;
  case 0x3f:
    if( r[src] == 0ULL ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = 1U; st->fault_pc = pc; return; }
    r[dst] = fd_recomp_abs_div64( r[dst], r[src] );
    break;
#else
  case 0x27: r[dst] = r[dst] * simm; break;
  case 0x2f: r[dst] = r[dst] * r[src]; break;
  case 0x37:
    if( simm == 0ULL ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = 1U; st->fault_pc = pc; return; }
    r[dst] = r[dst] / simm;
    break;
  case 0x3f:
    if( r[src] == 0ULL ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = 1U; st->fault_pc = pc; return; }
    r[dst] = r[dst] / r[src];
    break;
#endif
  case 0x47: r[dst] = r[dst] | simm; break;
  case 0x4f: r[dst] = r[dst] | r[src]; break;
  case 0x57: r[dst] = r[dst] & simm; break;
  case 0x5f: r[dst] = r[dst] & r[src]; break;
  case 0x67: r[dst] = r[dst] << (imm32 & 63U); break;
  case 0x6f: r[dst] = r[dst] << (r[src] & 63U); break;
  case 0x77: r[dst] = r[dst] >> (imm32 & 63U); break;
  case 0x7f: r[dst] = r[dst] >> (r[src] & 63U); break;
  case 0x87: r[dst] = 0ULL - r[dst]; break;
#ifdef FD_RECOMP_EVAL_ASSERT_NO_MULDIV
  case 0x97: case 0x9f:
    __CPROVER_assert( 0, "unexpected alu64 mod" );
    break;
#elif defined(FD_RECOMP_EVAL_ABSTRACT_MULDIV)
  case 0x97:
    if( simm == 0ULL ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = 1U; st->fault_pc = pc; return; }
    r[dst] = fd_recomp_abs_rem64( r[dst], simm );
    break;
  case 0x9f:
    if( r[src] == 0ULL ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = 1U; st->fault_pc = pc; return; }
    r[dst] = fd_recomp_abs_rem64( r[dst], r[src] );
    break;
#else
  case 0x97:
    if( simm == 0ULL ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = 1U; st->fault_pc = pc; return; }
    r[dst] = r[dst] % simm;
    break;
  case 0x9f:
    if( r[src] == 0ULL ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = 1U; st->fault_pc = pc; return; }
    r[dst] = r[dst] % r[src];
    break;
#endif
  case 0xa7: r[dst] = r[dst] ^ simm; break;
  case 0xaf: r[dst] = r[dst] ^ r[src]; break;
  case 0xb7: r[dst] = simm; break;
  case 0xbf: r[dst] = r[src]; break;
  case 0xc7: r[dst] = fd_recomp_sar64( r[dst], imm32 ); break;
  case 0xcf: r[dst] = fd_recomp_sar64( r[dst], (uint32_t)r[src] ); break;

  /* LDDW */
  case 0x18:
    if( pc + 1ULL >= text_cnt ) { st->fault = FD_RECOMP_FAULT_EXEC_OVERRUN; st->fault_insns = 1U; st->fault_pc = pc + 1ULL; return; }
    r[dst] = (uint64_t)imm32 | (text[1] & 0xFFFFFFFF00000000ULL);
    st->next_pc = pc + 2ULL;
    break;

  /* Memory Loads */
  case 0x71: case 0x69: case 0x61: case 0x79: {
    uint8_t sz = (opcode == 0x71) ? 1U : (opcode == 0x69) ? 2U : (opcode == 0x61) ? 4U : 8U;
    uint64_t mask = (sz == 8U) ? ~0ULL : ((1ULL << (sz * 8U)) - 1ULL);
    st->mem_valid    = 1U;
    st->mem_is_write = 0U;
    st->mem_sz       = sz;
    st->mem_vaddr    = r[src] + (uint64_t)(int64_t)off16;
    r[dst]           = mem_load_val & mask;
    break;
  }

  /* Memory Immediate Stores */
  case 0x72: case 0x6a: case 0x62: case 0x7a: {
    uint8_t sz = (opcode == 0x72) ? 1U : (opcode == 0x6a) ? 2U : (opcode == 0x62) ? 4U : 8U;
    uint64_t mask = (sz == 8U) ? ~0ULL : ((1ULL << (sz * 8U)) - 1ULL);
    uint64_t v    = (sz == 8U) ? simm : (uint64_t)imm32;
    st->mem_valid    = 1U;
    st->mem_is_write = 1U;
    st->mem_sz       = sz;
    st->mem_vaddr    = r[dst] + (uint64_t)(int64_t)off16;
    st->mem_val      = v & mask;
    break;
  }

  /* Memory Register Stores */
  case 0x73: case 0x6b: case 0x63: case 0x7b: {
    uint8_t sz = (opcode == 0x73) ? 1U : (opcode == 0x6b) ? 2U : (opcode == 0x63) ? 4U : 8U;
    uint64_t mask = (sz == 8U) ? ~0ULL : ((1ULL << (sz * 8U)) - 1ULL);
    st->mem_valid    = 1U;
    st->mem_is_write = 1U;
    st->mem_sz       = sz;
    st->mem_vaddr    = r[dst] + (uint64_t)(int64_t)off16;
    st->mem_val      = r[src] & mask;
    break;
  }

  /* Unconditional Jump */
  case 0x05:
    st->next_pc = (uint64_t)((int64_t)pc + 1LL + (int64_t)off16);
    break;

  /* Conditional JMP64 */
  case 0x15: case 0x1d: case 0x25: case 0x2d:
  case 0x35: case 0x3d: case 0x45: case 0x4d:
  case 0x55: case 0x5d: case 0x65: case 0x6d:
  case 0x75: case 0x7d: case 0xa5: case 0xad:
  case 0xb5: case 0xbd: case 0xc5: case 0xcd:
  case 0xd5: case 0xdd: {
    uint64_t a = r[dst];
    uint64_t b = (opcode & 8U) ? r[src] : simm;
    int taken = 0;
    switch( opcode >> 4 ) {
    case 0x1: taken = (a == b); break;
    case 0x2: taken = (a >  b); break;
    case 0x3: taken = (a >= b); break;
    case 0x4: taken = ((a & b) != 0ULL); break;
    case 0x5: taken = (a != b); break;
    case 0x6: taken = ((int64_t)a >  (int64_t)b); break;
    case 0x7: taken = ((int64_t)a >= (int64_t)b); break;
    case 0xa: taken = (a <  b); break;
    case 0xb: taken = (a <= b); break;
    case 0xc: taken = ((int64_t)a <  (int64_t)b); break;
    case 0xd: taken = ((int64_t)a <= (int64_t)b); break;
    }
    st->next_pc = taken ? (uint64_t)((int64_t)pc + 1LL + (int64_t)off16) : (pc + 1ULL);
    break;
  }

  /* Conditional JMP32 */
  case 0x16: case 0x1e: case 0x26: case 0x2e:
  case 0x36: case 0x3e: case 0x46: case 0x4e:
  case 0x56: case 0x5e: case 0x66: case 0x6e:
  case 0x76: case 0x7e: case 0xa6: case 0xae:
  case 0xb6: case 0xbe: case 0xc6: case 0xce:
  case 0xd6: case 0xde: {
    uint32_t a = (uint32_t)r[dst];
    uint32_t b = (opcode & 8U) ? (uint32_t)r[src] : imm32;
    int taken = 0;
    switch( opcode >> 4 ) {
    case 0x1: taken = (a == b); break;
    case 0x2: taken = (a >  b); break;
    case 0x3: taken = (a >= b); break;
    case 0x4: taken = ((a & b) != 0U); break;
    case 0x5: taken = (a != b); break;
    case 0x6: taken = ((int32_t)a >  (int32_t)b); break;
    case 0x7: taken = ((int32_t)a >= (int32_t)b); break;
    case 0xa: taken = (a <  b); break;
    case 0xb: taken = (a <= b); break;
    case 0xc: taken = ((int32_t)a <  (int32_t)b); break;
    case 0xd: taken = ((int32_t)a <= (int32_t)b); break;
    }
    st->next_pc = taken ? (uint64_t)((int64_t)pc + 1LL + (int64_t)off16) : (pc + 1ULL);
    break;
  }

  /* CALL_IMM (static syscalls), CALL_REG, EXIT */
  case 0x85:
    if( src == 1U ) {
      int64_t tgt = recomp_sat_add_i64( (int64_t)pc, recomp_sat_add_i64( (int64_t)(int32_t)imm32, 1LL ) );
      if( tgt < 0 || (uint64_t)tgt >= text_cnt ) {
        st->fault = FD_RECOMP_FAULT_UNSUP_INSN; st->fault_insns = 1U; st->fault_pc = pc; return;
      }
      st->next_pc = (uint64_t)tgt;
      st->term_opc = FD_RECOMP_OP_CALL_LOCAL;
    } else if( src == 0U ) {
      st->next_pc = pc + 1ULL;
      st->term_opc = FD_RECOMP_OP_CALL_SYSCALL;
    } else {
      st->fault = FD_RECOMP_FAULT_UNSUP_INSN; st->fault_insns = 1U; st->fault_pc = pc; return;
    }
    break;
  case 0x8d:
    st->term_opc = FD_RECOMP_OP_CALL_REG;
    break;
  case 0x95:
    st->term_opc = FD_RECOMP_OP_EXIT;
    break;

  default:
    st->fault = FD_RECOMP_FAULT_UNSUP_INSN;
    st->fault_insns = 1U;
    st->fault_pc = pc;
    return;
  }
}

static void
verify_frontend_for_class( uint8_t cls_lo, uint8_t cls_hi, int muldiv_mode ) {
  uint64_t instr0 = nondet_u64();
  uint64_t instr1 = nondet_u64();
  uint8_t  opc    = (uint8_t)(instr0 & 0xFFULL);
  uint8_t  cls    = opc & 7U;
  uint8_t  hi     = (uint8_t)(opc >> 4);
  int      is_md  = (hi == 0x2U || hi == 0x3U || hi == 0x9U);
  __CPROVER_assume( cls >= cls_lo && cls <= cls_hi );
  if( muldiv_mode == 1 )      __CPROVER_assume( !is_md );
  else if( muldiv_mode == 2 ) __CPROVER_assume(  is_md );

  /* Restrict to single-step comparison: put EXIT immediately after the tested instruction */
  uint64_t text[3];
  text[0] = instr0;
  if( opc == 0x18 ) {
    text[1] = instr1;
    text[2] = 0x95ULL; /* EXIT */
  } else {
    text[1] = 0x95ULL; /* EXIT */
    text[2] = 0x95ULL;
  }

  fd_recomp_ir_t ir;
  int allow_stack_fast = nondet_int() ? 1 : 0;
  fd_recomp_translate_tb( text, 3ULL, 0ULL, allow_stack_fast, &ir );

  /* Initial symbolic register state (unrolled for clean SSA) */
  fd_recomp_eval_state_t st_ref = { 0 };
  fd_recomp_eval_state_t st_recomp = { 0 };
  st_ref.reg[ 0] = st_recomp.reg[ 0] = nondet_u64();
  st_ref.reg[ 1] = st_recomp.reg[ 1] = nondet_u64();
  st_ref.reg[ 2] = st_recomp.reg[ 2] = nondet_u64();
  st_ref.reg[ 3] = st_recomp.reg[ 3] = nondet_u64();
  st_ref.reg[ 4] = st_recomp.reg[ 4] = nondet_u64();
  st_ref.reg[ 5] = st_recomp.reg[ 5] = nondet_u64();
  st_ref.reg[ 6] = st_recomp.reg[ 6] = nondet_u64();
  st_ref.reg[ 7] = st_recomp.reg[ 7] = nondet_u64();
  st_ref.reg[ 8] = st_recomp.reg[ 8] = nondet_u64();
  st_ref.reg[ 9] = st_recomp.reg[ 9] = nondet_u64();
  st_ref.reg[10] = st_recomp.reg[10] = nondet_u64();
  uint64_t init_r10 = st_ref.reg[10];
  uint64_t mem_load_val = nondet_u64();

  /* Run reference sBPFv3 step */
  ref_sbpfv3_step( text, 3ULL, 0ULL, mem_load_val, &st_ref );

  /* Run the FIRST translated RECOMP IR op (corresponding to text[0]) */
  assert( ir.op_cnt >= 1U );
  fd_recomp_ir_eval_op( &ir, &ir.ops[0], &st_recomp, mem_load_val );

  /* Verify exact equivalence (for ALL r in 0..10 via nondet probe_r)! */
  assert( st_recomp.fault == st_ref.fault );
  if( st_ref.fault ) {
    assert( st_recomp.fault_insns == st_ref.fault_insns );
    assert( st_recomp.fault_pc    == st_ref.fault_pc );
  } else {
    uint8_t probe_r = nondet_u8();
    __CPROVER_assume( probe_r < FD_RECOMP_REG_CNT );
    assert( st_recomp.reg[probe_r] == st_ref.reg[probe_r] );
    assert( st_recomp.mem_valid    == st_ref.mem_valid );
    assert( st_recomp.mem_is_write == st_ref.mem_is_write );
    assert( st_recomp.mem_sz       == st_ref.mem_sz );
    if( st_ref.mem_valid ) {
      assert( st_recomp.mem_vaddr == st_ref.mem_vaddr );
      if( st_ref.mem_is_write ) {
        assert( st_recomp.mem_val == st_ref.mem_val );
      }
      /* If STACK_FAST was set, verify the exact stack-frame bounds invariant! */
      if( st_recomp.mem_stack_fast ) {
        assert( allow_stack_fast );
        int32_t off = ir.ops[0].off;
        assert( off >= -4096 && off + (int32_t)st_recomp.mem_sz <= 0 );
        assert( st_recomp.mem_vaddr == init_r10 + (uint64_t)(int64_t)off );
      }
    }
    /* For jump/call/exit terminators, verify exact control flow! */
    if( fd_recomp_op_is_terminator( ir.ops[0].opc ) &&
        ir.ops[0].opc != FD_RECOMP_OP_EXIT &&
        ir.ops[0].opc != FD_RECOMP_OP_CALL_REG ) {
      assert( st_recomp.next_pc == st_ref.next_pc );
    }
    if( opc == 0x18 ) {
      /* LDDW must count as 1 CU (ic_cnt == 2 including trailing EXIT) */
      assert( ir.ic_cnt == 2U );
      assert( ir.word_cnt == 3U );
    }
  }
}

#ifndef CBMC_FE_OPC
#define CBMC_FE_OPC 0x07U
#endif

/* Single-opcode entry point (compile-time constant opcode for fast parallel
   exhaustive coverage of all 32 class-4 and 32 class-7 opcodes, including
   MUL/DIV/MOD under Z3). */
void
cbmc_verify_frontend_one_opcode( void ) {
  uint64_t instr0 = (nondet_u64() & ~0xFFULL) | (uint64_t)(uint8_t)(CBMC_FE_OPC);
  uint64_t instr1 = nondet_u64();
  uint8_t  opc    = (uint8_t)(CBMC_FE_OPC);

  uint64_t text[3];
  text[0] = instr0;
  text[1] = (opc == 0x18U) ? instr1 : 0x95ULL;
  text[2] = 0x95ULL;

  fd_recomp_ir_t ir;
  int allow_stack_fast = nondet_int() ? 1 : 0;
  fd_recomp_translate_tb( text, 3ULL, 0ULL, allow_stack_fast, &ir );

  fd_recomp_eval_state_t st_ref = { 0 };
  fd_recomp_eval_state_t st_recomp = { 0 };
  st_ref.reg[ 0] = st_recomp.reg[ 0] = nondet_u64();
  st_ref.reg[ 1] = st_recomp.reg[ 1] = nondet_u64();
  st_ref.reg[ 2] = st_recomp.reg[ 2] = nondet_u64();
  st_ref.reg[ 3] = st_recomp.reg[ 3] = nondet_u64();
  st_ref.reg[ 4] = st_recomp.reg[ 4] = nondet_u64();
  st_ref.reg[ 5] = st_recomp.reg[ 5] = nondet_u64();
  st_ref.reg[ 6] = st_recomp.reg[ 6] = nondet_u64();
  st_ref.reg[ 7] = st_recomp.reg[ 7] = nondet_u64();
  st_ref.reg[ 8] = st_recomp.reg[ 8] = nondet_u64();
  st_ref.reg[ 9] = st_recomp.reg[ 9] = nondet_u64();
  st_ref.reg[10] = st_recomp.reg[10] = nondet_u64();
  uint64_t init_r10 = st_ref.reg[10];
  uint64_t mem_load_val = nondet_u64();

  ref_sbpfv3_step( text, 3ULL, 0ULL, mem_load_val, &st_ref );
  assert( ir.op_cnt >= 1U );
  fd_recomp_ir_eval_op( &ir, &ir.ops[0], &st_recomp, mem_load_val );

  assert( st_recomp.fault == st_ref.fault );
  if( st_ref.fault ) {
    assert( st_recomp.fault_insns == st_ref.fault_insns );
    assert( st_recomp.fault_pc    == st_ref.fault_pc );
  } else {
    uint8_t probe_r = nondet_u8();
    __CPROVER_assume( probe_r < FD_RECOMP_REG_CNT );
    assert( st_recomp.reg[probe_r] == st_ref.reg[probe_r] );
    assert( st_recomp.mem_valid    == st_ref.mem_valid );
    assert( st_recomp.mem_is_write == st_ref.mem_is_write );
    assert( st_recomp.mem_sz       == st_ref.mem_sz );
    if( st_ref.mem_valid ) {
      assert( st_recomp.mem_vaddr == st_ref.mem_vaddr );
      if( st_ref.mem_is_write ) assert( st_recomp.mem_val == st_ref.mem_val );
      if( st_recomp.mem_stack_fast ) {
        assert( allow_stack_fast );
        int32_t off = ir.ops[0].off;
        assert( off >= -4096 && off + (int32_t)st_recomp.mem_sz <= 0 );
        assert( st_recomp.mem_vaddr == init_r10 + (uint64_t)(int64_t)off );
      }
    }
    if( fd_recomp_op_is_terminator( ir.ops[0].opc ) &&
        ir.ops[0].opc != FD_RECOMP_OP_EXIT &&
        ir.ops[0].opc != FD_RECOMP_OP_CALL_REG ) {
      assert( st_recomp.next_pc == st_ref.next_pc );
    }
  }
}

/* Exhaustive 6-way partition of ALL 256 sBPFv3 opcodes (cls 0..7): */
void cbmc_verify_frontend_mem_lddw    ( void ) { verify_frontend_for_class( 0U, 3U, 0 ); }
void cbmc_verify_frontend_alu32_simple( void ) { verify_frontend_for_class( 4U, 4U, 1 ); }
void cbmc_verify_frontend_alu32_muldiv( void ) { verify_frontend_for_class( 4U, 4U, 2 ); }
void cbmc_verify_frontend_jmp_call    ( void ) { verify_frontend_for_class( 5U, 6U, 0 ); }
void cbmc_verify_frontend_alu64_simple( void ) { verify_frontend_for_class( 7U, 7U, 1 ); }
void cbmc_verify_frontend_alu64_muldiv( void ) { verify_frontend_for_class( 7U, 7U, 2 ); }

/* ============================================================================
   sBPFv0 Exhaustive Frontend Equivalence (ALL 256 opcodes, is_v0 = 1)
   Covers V0-specific semantics in fd_recomp_translate_tb_ex():
     - JMP32 (class 6) rejected as FD_RECOMP_FAULT_UNSUP_INSN
     - CALL_IMM (0x85) resolved via v0_call_fn (0=syscall, 1=local, -1=fault)
     - CALL_REG (0x8d) post-push reg[imm&15] (flags=1) or OOB imm&15>=11 (flags=2)
     - All ALU32/ALU64/END/LDDW/MEM/JMP64/EXIT identical to interpreter
   ============================================================================ */

typedef struct {
  int      kind;
  uint64_t target_pc;
} cbmc_v0_call_ctx_t;

static int
cbmc_v0_resolve_call( void const * ctx, uint32_t imm, uint64_t * out_target_pc ) {
  (void)imm;
  cbmc_v0_call_ctx_t const * c = (cbmc_v0_call_ctx_t const *)ctx;
  if( c->kind == 1 ) *out_target_pc = c->target_pc;
  return c->kind;
}

static void
verify_frontend_v0_for_class( uint8_t cls_lo, uint8_t cls_hi, int muldiv_mode ) {
  uint64_t instr0 = nondet_u64();
  uint64_t instr1 = nondet_u64();
  uint8_t  opc    = (uint8_t)(instr0 & 0xFFULL);
  uint8_t  cls    = opc & 7U;
  uint8_t  hi     = (uint8_t)(opc >> 4);
  int      is_md  = (hi == 0x2U || hi == 0x3U || hi == 0x9U);
  __CPROVER_assume( cls >= cls_lo && cls <= cls_hi );
  if( muldiv_mode == 1 )      __CPROVER_assume( !is_md );
  else if( muldiv_mode == 2 ) __CPROVER_assume(  is_md );

  uint64_t text[3];
  text[0] = instr0;
  if( opc == 0x18 ) {
    text[1] = instr1;
    text[2] = 0x95ULL;
  } else {
    text[1] = 0x95ULL;
    text[2] = 0x95ULL;
  }

  /* Nondeterministic sBPFv0 call oracle: -1 (invalid), 0 (syscall), or 1 (local) */
  cbmc_v0_call_ctx_t v0_ctx;
  int ksel = nondet_int();
  v0_ctx.kind      = (ksel == 0) ? 0 : (ksel == 1) ? 1 : -1;
  v0_ctx.target_pc = nondet_u64();

  fd_recomp_ir_t ir;
  int allow_stack_fast = nondet_int() ? 1 : 0;
  fd_recomp_translate_tb_ex( text, 3ULL, 0ULL, allow_stack_fast,
                          1 /* is_v0 */, cbmc_v0_resolve_call, &v0_ctx, &ir );

  fd_recomp_eval_state_t st_ref = { 0 };
  fd_recomp_eval_state_t st_recomp = { 0 };
  st_ref.reg[ 0] = st_recomp.reg[ 0] = nondet_u64();
  st_ref.reg[ 1] = st_recomp.reg[ 1] = nondet_u64();
  st_ref.reg[ 2] = st_recomp.reg[ 2] = nondet_u64();
  st_ref.reg[ 3] = st_recomp.reg[ 3] = nondet_u64();
  st_ref.reg[ 4] = st_recomp.reg[ 4] = nondet_u64();
  st_ref.reg[ 5] = st_recomp.reg[ 5] = nondet_u64();
  st_ref.reg[ 6] = st_recomp.reg[ 6] = nondet_u64();
  st_ref.reg[ 7] = st_recomp.reg[ 7] = nondet_u64();
  st_ref.reg[ 8] = st_recomp.reg[ 8] = nondet_u64();
  st_ref.reg[ 9] = st_recomp.reg[ 9] = nondet_u64();
  st_ref.reg[10] = st_recomp.reg[10] = nondet_u64();
  uint64_t init_r10     = st_ref.reg[10];
  uint64_t mem_load_val = nondet_u64();

  uint8_t  dst   = (uint8_t)((instr0 >>  8) & 0x0FULL);
  uint8_t  src   = (uint8_t)((instr0 >> 12) & 0x0FULL);
  uint32_t imm32 = (uint32_t)(instr0 >> 32);

  /* Reference sBPFv0 step: differs from sBPFv3 ONLY on JMP32 (cls==6), CALL_IMM (0x85), CALL_REG (0x8d) */
  if( dst >= FD_RECOMP_REG_CNT || src >= FD_RECOMP_REG_CNT ) {
    st_ref.fault       = FD_RECOMP_FAULT_UNSUP_INSN;
    st_ref.fault_insns = 1U;
    st_ref.fault_pc    = 0ULL;
  } else if( cls == 6U ) {
    /* sBPFv0 has NO JMP32 instructions! */
    st_ref.fault       = FD_RECOMP_FAULT_UNSUP_INSN;
    st_ref.fault_insns = 1U;
    st_ref.fault_pc    = 0ULL;
  } else if( opc == 0x85U ) {
    if( v0_ctx.kind == 0 ) {
      st_ref.next_pc  = 1ULL;
      st_ref.term_opc = FD_RECOMP_OP_CALL_SYSCALL;
    } else if( v0_ctx.kind == 1 ) {
      st_ref.next_pc  = v0_ctx.target_pc;
      st_ref.term_opc = FD_RECOMP_OP_CALL_LOCAL;
    } else {
      st_ref.fault       = FD_RECOMP_FAULT_UNSUP_INSN;
      st_ref.fault_insns = 1U;
      st_ref.fault_pc    = 0ULL;
    }
  } else if( opc == 0x8dU ) {
    st_ref.term_opc = FD_RECOMP_OP_CALL_REG;
  } else {
    ref_sbpfv3_step( text, 3ULL, 0ULL, mem_load_val, &st_ref );
  }

  assert( ir.op_cnt >= 1U );
  fd_recomp_ir_eval_op( &ir, &ir.ops[0], &st_recomp, mem_load_val );

  assert( st_recomp.fault == st_ref.fault );
  if( st_ref.fault ) {
    assert( st_recomp.fault_insns == st_ref.fault_insns );
    assert( st_recomp.fault_pc    == st_ref.fault_pc );
  } else {
    uint8_t probe_r = nondet_u8();
    __CPROVER_assume( probe_r < FD_RECOMP_REG_CNT );
    assert( st_recomp.reg[probe_r] == st_ref.reg[probe_r] );
    assert( st_recomp.mem_valid    == st_ref.mem_valid );
    assert( st_recomp.mem_is_write == st_ref.mem_is_write );
    assert( st_recomp.mem_sz       == st_ref.mem_sz );
    if( st_ref.mem_valid ) {
      assert( st_recomp.mem_vaddr == st_ref.mem_vaddr );
      if( st_ref.mem_is_write ) assert( st_recomp.mem_val == st_ref.mem_val );
      if( st_recomp.mem_stack_fast ) {
        assert( allow_stack_fast );
        int32_t off = ir.ops[0].off;
        assert( off >= -4096 && off + (int32_t)st_recomp.mem_sz <= 0 );
        assert( st_recomp.mem_vaddr == init_r10 + (uint64_t)(int64_t)off );
      }
    }
    if( opc == 0x85U ) {
      assert( ir.ops[0].opc == st_ref.term_opc );
      if( v0_ctx.kind == 0 ) assert( ir.ops[0].imm == (uint64_t)imm32 );
    }
    if( opc == 0x8dU ) {
      uint8_t creg = (uint8_t)(imm32 & 15U);
      assert( ir.ops[0].opc == FD_RECOMP_OP_CALL_REG );
      if( creg < FD_RECOMP_REG_CNT ) {
        assert( ir.ops[0].src0  == creg );
        assert( ir.ops[0].flags == 1U );
      } else {
        assert( ir.ops[0].src0  == 0U );
        assert( ir.ops[0].flags == 2U );
      }
    }
    if( fd_recomp_op_is_terminator( ir.ops[0].opc ) &&
        ir.ops[0].opc != FD_RECOMP_OP_EXIT &&
        ir.ops[0].opc != FD_RECOMP_OP_CALL_REG ) {
      assert( st_recomp.next_pc == st_ref.next_pc );
    }
  }
}

void cbmc_verify_frontend_v0_mem_lddw( void ) { verify_frontend_v0_for_class( 0U, 3U, 0 ); }
void cbmc_verify_frontend_v0_jmp_call( void ) { verify_frontend_v0_for_class( 5U, 6U, 0 ); }
void cbmc_verify_frontend_v0_alu32_simple( void ) { verify_frontend_v0_for_class( 4U, 4U, 1 ); }
void cbmc_verify_frontend_v0_alu32_muldiv( void ) { verify_frontend_v0_for_class( 4U, 4U, 2 ); }
void cbmc_verify_frontend_v0_alu64_simple( void ) { verify_frontend_v0_for_class( 7U, 7U, 1 ); }
void cbmc_verify_frontend_v0_alu64_muldiv( void ) { verify_frontend_v0_for_class( 7U, 7U, 2 ); }
