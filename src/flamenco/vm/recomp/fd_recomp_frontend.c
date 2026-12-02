#include "fd_recomp_ir.h"

/* sBPFv3 -> RECOMP IR frontend.

   Translates one basic block (Translation Block / TB) starting at
   start_pc into a linear sequence of fd_recomp_op_t ending in a single
   terminator op.

   Exact sBPFv3 (SIMD-0178, SIMD-0189, SIMD-0377) opcode semantics
   matching src/flamenco/vm/fd_vm_interp_core.c &
   src/flamenco/vm/fd_vm_interp_jump_table.c. */

static inline int64_t
recomp_sat_add_i64( int64_t a, int64_t b ) {
  if( b > 0 && a > INT64_MAX - b ) return INT64_MAX;
  if( b < 0 && a < INT64_MIN - b ) return INT64_MIN;
  return a + b;
}

static inline fd_recomp_op_t *
ir_push( fd_recomp_ir_t * ir ) {
  /* Caller guarantees ir->op_cnt < FD_RECOMP_MAX_OPS */
  fd_recomp_op_t * op = &ir->ops[ ir->op_cnt++ ];
  *op = (fd_recomp_op_t){ 0 };
  return op;
}

static inline uint8_t
sbpf_jmp_cond_from_mode( uint8_t mode ) {
  switch( mode ) {
  case 0x1: return FD_RECOMP_COND_EQ;
  case 0x2: return FD_RECOMP_COND_GT;
  case 0x3: return FD_RECOMP_COND_GE;
  case 0x4: return FD_RECOMP_COND_SET;
  case 0x5: return FD_RECOMP_COND_NE;
  case 0x6: return FD_RECOMP_COND_SGT;
  case 0x7: return FD_RECOMP_COND_SGE;
  case 0xA: return FD_RECOMP_COND_LT;
  case 0xB: return FD_RECOMP_COND_LE;
  case 0xC: return FD_RECOMP_COND_SLT;
  case 0xD: return FD_RECOMP_COND_SLE;
  default:  return 0xFFU;
  }
}

static inline int
is_stack_fast_eligible( uint8_t base_reg, int32_t off, uint8_t log2_sz, int allow_stack_fast ) {
  if( !allow_stack_fast || base_reg != 10U ) return 0;
  int32_t sz = (int32_t)(1U << log2_sz);
  return (off >= -4096) && (off + sz <= 0);
}

void
fd_recomp_translate_tb_ex( uint64_t const *    text,
                        uint64_t            text_cnt,
                        uint64_t            start_pc,
                        int                 allow_stack_fast,
                        int                 is_v0,
                        fd_recomp_v0_call_fn_t v0_call_fn,
                        void const *        v0_call_ctx,
                        fd_recomp_ir_t *       ir ) {
  ir->start_pc         = start_pc;
  ir->exit_pc[0]       = UINT64_MAX;
  ir->exit_pc[1]       = UINT64_MAX;
  ir->ic_cnt           = 0U;
  ir->word_cnt         = 0U;
  ir->op_cnt           = 0U;
  ir->has_stack_fast   = 0U;
  ir->allow_stack_fast = (uint8_t)(allow_stack_fast != 0);

  uint64_t pc = start_pc;
  int r10_clean = (allow_stack_fast != 0);

  while( ir->ic_cnt < FD_RECOMP_MAX_TB_INSNS && ir->op_cnt + 2U < FD_RECOMP_MAX_OPS )
    FD_RECOMP_LOOP_ASSIGNS(
      pc,
      r10_clean,
      *ir )
    FD_RECOMP_LOOP_INVARIANT( ir->start_pc == start_pc )
    FD_RECOMP_LOOP_INVARIANT( ir->ic_cnt <= FD_RECOMP_MAX_TB_INSNS )
    FD_RECOMP_LOOP_INVARIANT( ir->op_cnt < FD_RECOMP_MAX_OPS - 1U )
    FD_RECOMP_LOOP_INVARIANT( pc >= start_pc )
    FD_RECOMP_LOOP_INVARIANT( pc - start_pc <= 2ULL * (uint64_t)ir->ic_cnt )
    FD_RECOMP_LOOP_INVARIANT( ir->allow_stack_fast == (uint8_t)(allow_stack_fast != 0) )
    FD_RECOMP_LOOP_INVARIANT( ir->has_stack_fast <= 1U )
    FD_RECOMP_LOOP_INVARIANT( allow_stack_fast != 0 || (!r10_clean && ir->has_stack_fast == 0U) )
    FD_RECOMP_LOOP_INVARIANT(
      !(fd_recomp_cbmc_witness < ir->op_cnt) ||
        (ir->ops[fd_recomp_cbmc_witness].dst  < FD_RECOMP_REG_CNT &&
         ir->ops[fd_recomp_cbmc_witness].src0 < FD_RECOMP_REG_CNT &&
         ir->ops[fd_recomp_cbmc_witness].src1 < FD_RECOMP_REG_CNT &&
         (!((ir->ops[fd_recomp_cbmc_witness].opc == FD_RECOMP_OP_LD ||
             ir->ops[fd_recomp_cbmc_witness].opc == FD_RECOMP_OP_ST ||
             ir->ops[fd_recomp_cbmc_witness].opc == FD_RECOMP_OP_STI) &&
            (ir->ops[fd_recomp_cbmc_witness].flags & FD_RECOMP_MEM_STACK_FAST)) ||
          (ir->allow_stack_fast != 0U && ir->has_stack_fast == 1U &&
           ir->ops[fd_recomp_cbmc_witness].off >= -4096 &&
           (int64_t)ir->ops[fd_recomp_cbmc_witness].off +
             (int64_t)(1U << (ir->ops[fd_recomp_cbmc_witness].flags & FD_RECOMP_MEM_SZ_MASK)) <= 0LL))) )
    FD_RECOMP_LOOP_DECREASES( FD_RECOMP_MAX_TB_INSNS - ir->ic_cnt )
  {
    if( pc >= text_cnt ) {
      /* Execution fell off the end of text[]: matches sigtext in
         fd_vm_interp_core.c, which charges ic_cnt + 1 instructions. */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc      = FD_RECOMP_OP_FAULT;
      op->flags    = FD_RECOMP_FAULT_EXEC_OVERRUN;
      op->insn_idx = (uint16_t)(ir->ic_cnt + 1U);
      op->imm      = pc;
      ir->word_cnt = (uint32_t)(pc - start_pc);
      return;
    }

    uint64_t instr  = text[ pc ];
    uint8_t  opcode = (uint8_t)(instr & 0xFFULL);
    uint8_t  dst    = (uint8_t)((instr >>  8) & 0x0FULL);
    uint8_t  src    = (uint8_t)((instr >> 12) & 0x0FULL);
    int16_t  off16  = (int16_t)(uint16_t)(instr >> 16);
    uint32_t imm32  = (uint32_t)(instr >> 32);
    uint64_t simm64 = fd_recomp_sext32( imm32 );

    uint16_t cur_insn = (uint16_t)(ir->ic_cnt + 1U);

    /* Guard register indices against unvalidated bytecode */
    if( dst >= FD_RECOMP_REG_CNT || src >= FD_RECOMP_REG_CNT ) {
      fd_recomp_op_t * op = ir_push( ir );
      op->opc      = FD_RECOMP_OP_FAULT;
      op->flags    = FD_RECOMP_FAULT_UNSUP_INSN;
      op->insn_idx = cur_insn;
      op->imm      = pc;
      ir->ic_cnt   = cur_insn;
      ir->word_cnt = (uint32_t)(pc - start_pc + 1ULL);
      return;
    }

    /* Check ALU32 / ALU64 / LDDW / MEM / JMP64 / JMP32 / CALL / EXIT */
    switch( opcode ) {

    /* --- ALU32 (sign-extending ADD/SUB/MUL, zero-extending others) --- */
    case 0x04: { /* ADD_IMM (sBPFv3: sign-extend 32->64) */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_ADDI32_SEXT; op->dst = dst; op->src0 = dst; op->imm = (uint64_t)imm32; op->insn_idx = cur_insn;
      break;
    }
    case 0x0c: { /* ADD_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_ADD32_SEXT; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0x14: { /* SUB_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_SUBI32_SEXT; op->dst = dst; op->src0 = dst; op->imm = (uint64_t)imm32; op->insn_idx = cur_insn;
      break;
    }
    case 0x1c: { /* SUB_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_SUB32_SEXT; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0x24: { /* MUL_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_MULI32_SEXT; op->dst = dst; op->src0 = dst; op->imm = (uint64_t)imm32; op->insn_idx = cur_insn;
      break;
    }
    case 0x2c: { /* MUL_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_MUL32_SEXT; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0x34: { /* DIV_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      if( imm32 == 0U ) {
        op->opc = FD_RECOMP_OP_FAULT; op->flags = FD_RECOMP_FAULT_DIV_ZERO; op->insn_idx = cur_insn; op->imm = pc;
        ir->ic_cnt = cur_insn; ir->word_cnt = (uint32_t)(pc - start_pc + 1ULL);
        return;
      }
      op->opc = FD_RECOMP_OP_UDIVI32; op->dst = dst; op->src0 = dst; op->imm = (uint64_t)imm32; op->insn_idx = cur_insn; op->aux = pc;
      break;
    }
    case 0x3c: { /* DIV_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_UDIV32; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn; op->aux = pc;
      break;
    }
    case 0x44: { /* OR_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_ORI32; op->dst = dst; op->src0 = dst; op->imm = (uint64_t)imm32; op->insn_idx = cur_insn;
      break;
    }
    case 0x4c: { /* OR_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_OR32; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0x54: { /* AND_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_ANDI32; op->dst = dst; op->src0 = dst; op->imm = (uint64_t)imm32; op->insn_idx = cur_insn;
      break;
    }
    case 0x5c: { /* AND_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_AND32; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0x64: { /* LSH_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_SHLI32; op->dst = dst; op->src0 = dst; op->imm = (uint64_t)(imm32 & 31U); op->insn_idx = cur_insn;
      break;
    }
    case 0x6c: { /* LSH_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_SHL32; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0x74: { /* RSH_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_SHRI32; op->dst = dst; op->src0 = dst; op->imm = (uint64_t)(imm32 & 31U); op->insn_idx = cur_insn;
      break;
    }
    case 0x7c: { /* RSH_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_SHR32; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0x84: { /* NEG32 (zero-extended in sBPFv3) */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_NEG32; op->dst = dst; op->src0 = dst; op->insn_idx = cur_insn;
      break;
    }
    case 0x94: { /* MOD_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      if( imm32 == 0U ) {
        op->opc = FD_RECOMP_OP_FAULT; op->flags = FD_RECOMP_FAULT_DIV_ZERO; op->insn_idx = cur_insn; op->imm = pc;
        ir->ic_cnt = cur_insn; ir->word_cnt = (uint32_t)(pc - start_pc + 1ULL);
        return;
      }
      op->opc = FD_RECOMP_OP_UREMI32; op->dst = dst; op->src0 = dst; op->imm = (uint64_t)imm32; op->insn_idx = cur_insn; op->aux = pc;
      break;
    }
    case 0x9c: { /* MOD_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_UREM32; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn; op->aux = pc;
      break;
    }
    case 0xa4: { /* XOR_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_XORI32; op->dst = dst; op->src0 = dst; op->imm = (uint64_t)imm32; op->insn_idx = cur_insn;
      break;
    }
    case 0xac: { /* XOR_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_XOR32; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0xb4: { /* MOV_IMM (zero-extended) */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_MOVI; op->dst = dst; op->imm = (uint64_t)imm32; op->insn_idx = cur_insn;
      break;
    }
    case 0xbc: { /* MOV_REG (zero-extended in sBPFv3) */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_MOV32; op->dst = dst; op->src0 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0xc4: { /* ARSH_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_SARI32; op->dst = dst; op->src0 = dst; op->imm = (uint64_t)(imm32 & 31U); op->insn_idx = cur_insn;
      break;
    }
    case 0xcc: { /* ARSH_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_SAR32; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0xd4: { /* END_LE */
      fd_recomp_op_t * op = ir_push( ir );
      op->dst = dst; op->src0 = dst; op->insn_idx = cur_insn;
      if( imm32 == 16U )      op->opc = FD_RECOMP_OP_EXT16U;
      else if( imm32 == 32U ) op->opc = FD_RECOMP_OP_EXT32U;
      else if( imm32 == 64U ) op->opc = FD_RECOMP_OP_NOP;
      else {
        op->opc = FD_RECOMP_OP_FAULT; op->flags = FD_RECOMP_FAULT_INVALID_INSN; op->imm = pc;
        ir->ic_cnt = cur_insn; ir->word_cnt = (uint32_t)(pc - start_pc + 1ULL);
        return;
      }
      break;
    }
    case 0xdc: { /* END_BE */
      fd_recomp_op_t * op = ir_push( ir );
      op->dst = dst; op->src0 = dst; op->insn_idx = cur_insn;
      if( imm32 == 16U )      op->opc = FD_RECOMP_OP_BSWAP16;
      else if( imm32 == 32U ) op->opc = FD_RECOMP_OP_BSWAP32;
      else if( imm32 == 64U ) op->opc = FD_RECOMP_OP_BSWAP64;
      else {
        op->opc = FD_RECOMP_OP_FAULT; op->flags = FD_RECOMP_FAULT_INVALID_INSN; op->imm = pc;
        ir->ic_cnt = cur_insn; ir->word_cnt = (uint32_t)(pc - start_pc + 1ULL);
        return;
      }
      break;
    }

    /* --- ALU64 --- */
    case 0x07: { /* ADD64_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_ADDI64; op->dst = dst; op->src0 = dst; op->imm = simm64; op->insn_idx = cur_insn;
      break;
    }
    case 0x0f: { /* ADD64_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_ADD64; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0x17: { /* SUB64_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_SUBI64; op->dst = dst; op->src0 = dst; op->imm = simm64; op->insn_idx = cur_insn;
      break;
    }
    case 0x1f: { /* SUB64_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_SUB64; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0x27: { /* MUL64_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_MULI64; op->dst = dst; op->src0 = dst; op->imm = simm64; op->insn_idx = cur_insn;
      break;
    }
    case 0x2f: { /* MUL64_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_MUL64; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0x37: { /* DIV64_IMM (unsigned 64-bit division by sign-extended imm!) */
      fd_recomp_op_t * op = ir_push( ir );
      if( simm64 == 0ULL ) {
        op->opc = FD_RECOMP_OP_FAULT; op->flags = FD_RECOMP_FAULT_DIV_ZERO; op->insn_idx = cur_insn; op->imm = pc;
        ir->ic_cnt = cur_insn; ir->word_cnt = (uint32_t)(pc - start_pc + 1ULL);
        return;
      }
      op->opc = FD_RECOMP_OP_UDIVI64; op->dst = dst; op->src0 = dst; op->imm = simm64; op->insn_idx = cur_insn; op->aux = pc;
      break;
    }
    case 0x3f: { /* DIV64_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_UDIV64; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn; op->aux = pc;
      break;
    }
    case 0x47: { /* OR64_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_ORI64; op->dst = dst; op->src0 = dst; op->imm = simm64; op->insn_idx = cur_insn;
      break;
    }
    case 0x4f: { /* OR64_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_OR64; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0x57: { /* AND64_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_ANDI64; op->dst = dst; op->src0 = dst; op->imm = simm64; op->insn_idx = cur_insn;
      break;
    }
    case 0x5f: { /* AND64_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_AND64; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0x67: { /* LSH64_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_SHLI64; op->dst = dst; op->src0 = dst; op->imm = (uint64_t)(imm32 & 63U); op->insn_idx = cur_insn;
      break;
    }
    case 0x6f: { /* LSH64_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_SHL64; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0x77: { /* RSH64_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_SHRI64; op->dst = dst; op->src0 = dst; op->imm = (uint64_t)(imm32 & 63U); op->insn_idx = cur_insn;
      break;
    }
    case 0x7f: { /* RSH64_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_SHR64; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0x87: { /* NEG64 */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_NEG64; op->dst = dst; op->src0 = dst; op->insn_idx = cur_insn;
      break;
    }
    case 0x97: { /* MOD64_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      if( simm64 == 0ULL ) {
        op->opc = FD_RECOMP_OP_FAULT; op->flags = FD_RECOMP_FAULT_DIV_ZERO; op->insn_idx = cur_insn; op->imm = pc;
        ir->ic_cnt = cur_insn; ir->word_cnt = (uint32_t)(pc - start_pc + 1ULL);
        return;
      }
      op->opc = FD_RECOMP_OP_UREMI64; op->dst = dst; op->src0 = dst; op->imm = simm64; op->insn_idx = cur_insn; op->aux = pc;
      break;
    }
    case 0x9f: { /* MOD64_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_UREM64; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn; op->aux = pc;
      break;
    }
    case 0xa7: { /* XOR64_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_XORI64; op->dst = dst; op->src0 = dst; op->imm = simm64; op->insn_idx = cur_insn;
      break;
    }
    case 0xaf: { /* XOR64_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_XOR64; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0xb7: { /* MOV64_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_MOVI; op->dst = dst; op->imm = simm64; op->insn_idx = cur_insn;
      break;
    }
    case 0xbf: { /* MOV64_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_MOV; op->dst = dst; op->src0 = src; op->insn_idx = cur_insn;
      break;
    }
    case 0xc7: { /* ARSH64_IMM */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_SARI64; op->dst = dst; op->src0 = dst; op->imm = (uint64_t)(imm32 & 63U); op->insn_idx = cur_insn;
      break;
    }
    case 0xcf: { /* ARSH64_REG */
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_SAR64; op->dst = dst; op->src0 = dst; op->src1 = src; op->insn_idx = cur_insn;
      break;
    }

    /* --- LDDW (2 words, 1 CU!) --- */
    case 0x18: {
      if( pc + 1ULL >= text_cnt ) {
        fd_recomp_op_t * op = ir_push( ir );
        op->opc = FD_RECOMP_OP_FAULT; op->flags = FD_RECOMP_FAULT_EXEC_OVERRUN; op->insn_idx = cur_insn; op->imm = pc + 1ULL;
        ir->ic_cnt = cur_insn; ir->word_cnt = (uint32_t)(pc - start_pc + 1ULL);
        return;
      }
      uint64_t val = (uint64_t)imm32 | (text[ pc + 1ULL ] & 0xFFFFFFFF00000000ULL);
      fd_recomp_op_t * op = ir_push( ir );
      op->opc = FD_RECOMP_OP_MOVI; op->dst = dst; op->imm = val; op->insn_idx = cur_insn;
      if( dst == 10U ) r10_clean = 0;
      pc += 2ULL;
      ir->ic_cnt = cur_insn;
      continue;
    }

    /* --- Memory Loads (LDXB, LDXH, LDXW, LDXDW) --- */
    case 0x71: /* LDXB  */
    case 0x69: /* LDXH  */
    case 0x61: /* LDXW  */
    case 0x79: /* LDXDW */ {
      uint8_t log2_sz = (opcode == 0x71) ? 0U : (opcode == 0x69) ? 1U : (opcode == 0x61) ? 2U : 3U;
      fd_recomp_op_t * op = ir_push( ir );
      op->opc      = FD_RECOMP_OP_LD;
      op->flags    = log2_sz;
      op->dst      = dst;
      op->src0     = src;
      op->off      = (int32_t)off16;
      op->insn_idx = cur_insn;
      op->aux      = pc;
      if( is_stack_fast_eligible( src, (int32_t)off16, log2_sz, r10_clean ) ) {
        op->flags |= FD_RECOMP_MEM_STACK_FAST;
        ir->has_stack_fast = 1U;
      }
      if( dst == 10U ) r10_clean = 0;
      break;
    }

    /* --- Memory Immediate Stores (STB, STH, STW, STDW) --- */
    case 0x72: /* STB  */
    case 0x6a: /* STH  */
    case 0x62: /* STW  */
    case 0x7a: /* STDW */ {
      uint8_t log2_sz = (opcode == 0x72) ? 0U : (opcode == 0x6a) ? 1U : (opcode == 0x62) ? 2U : 3U;
      fd_recomp_op_t * op = ir_push( ir );
      op->opc      = FD_RECOMP_OP_STI;
      op->flags    = log2_sz;
      op->dst      = dst;
      op->off      = (int32_t)off16;
      op->imm      = (log2_sz == 3U) ? simm64 : (uint64_t)imm32;
      op->insn_idx = cur_insn;
      op->aux      = pc;
      if( is_stack_fast_eligible( dst, (int32_t)off16, log2_sz, r10_clean ) ) {
        op->flags |= FD_RECOMP_MEM_STACK_FAST;
        ir->has_stack_fast = 1U;
      }
      break;
    }

    /* --- Memory Register Stores (STXB, STXH, STXW, STXDW) --- */
    case 0x73: /* STXB  */
    case 0x6b: /* STXH  */
    case 0x63: /* STXW  */
    case 0x7b: /* STXDW */ {
      uint8_t log2_sz = (opcode == 0x73) ? 0U : (opcode == 0x6b) ? 1U : (opcode == 0x63) ? 2U : 3U;
      fd_recomp_op_t * op = ir_push( ir );
      op->opc      = FD_RECOMP_OP_ST;
      op->flags    = log2_sz;
      op->dst      = dst;
      op->src0     = src;
      op->off      = (int32_t)off16;
      op->insn_idx = cur_insn;
      op->aux      = pc;
      if( is_stack_fast_eligible( dst, (int32_t)off16, log2_sz, r10_clean ) ) {
        op->flags |= FD_RECOMP_MEM_STACK_FAST;
        ir->has_stack_fast = 1U;
      }
      break;
    }

    /* --- Unconditional Jump (JA) --- */
    case 0x05: {
      uint64_t target_pc = (uint64_t)((int64_t)pc + 1LL + (int64_t)off16);
      fd_recomp_op_t * op = ir_push( ir );
      op->opc        = FD_RECOMP_OP_GOTO_TB;
      op->insn_idx   = cur_insn;
      op->imm        = pc;
      ir->exit_pc[0] = target_pc;
      ir->ic_cnt     = cur_insn;
      ir->word_cnt   = (uint32_t)(pc - start_pc + 1ULL);
      return;
    }

    /* --- Conditional Jumps (JMP64 & JMP32) --- */
    case 0x15: case 0x1d: case 0x25: case 0x2d:
    case 0x35: case 0x3d: case 0x45: case 0x4d:
    case 0x55: case 0x5d: case 0x65: case 0x6d:
    case 0x75: case 0x7d: case 0xa5: case 0xad:
    case 0xb5: case 0xbd: case 0xc5: case 0xcd:
    case 0xd5: case 0xdd:
    case 0x16: case 0x1e: case 0x26: case 0x2e:
    case 0x36: case 0x3e: case 0x46: case 0x4e:
    case 0x56: case 0x5e: case 0x66: case 0x6e:
    case 0x76: case 0x7e: case 0xa6: case 0xae:
    case 0xb6: case 0xbe: case 0xc6: case 0xce:
    case 0xd6: case 0xde: {
      int      is_32   = ((opcode & 0x07U) == 0x06U);
      if( is_32 && is_v0 ) {
        fd_recomp_op_t * op = ir_push( ir );
        op->opc      = FD_RECOMP_OP_FAULT;
        op->flags    = FD_RECOMP_FAULT_UNSUP_INSN;
        op->insn_idx = cur_insn;
        op->imm      = pc;
        ir->ic_cnt   = cur_insn;
        ir->word_cnt = (uint32_t)(pc - start_pc + 1ULL);
        return;
      }
      int      is_reg  = ((opcode & 0x08U) != 0U);
      uint8_t  mode    = (uint8_t)(opcode >> 4);
      uint8_t  cond    = sbpf_jmp_cond_from_mode( mode );
      uint64_t fall_pc = pc + 1ULL;
      uint64_t take_pc = (uint64_t)((int64_t)pc + 1LL + (int64_t)off16);

      fd_recomp_op_t * op = ir_push( ir );
      op->opc        = FD_RECOMP_OP_BRCOND;
      op->flags      = (uint8_t)(cond | (is_32 ? FD_RECOMP_BR_FLAG_32 : 0U) | (is_reg ? 0U : FD_RECOMP_BR_FLAG_IMM));
      op->src0       = dst;
      op->src1       = src;
      op->imm        = is_32 ? (uint64_t)imm32 : simm64;
      op->insn_idx   = cur_insn;
      op->aux        = pc;
      ir->exit_pc[0] = fall_pc;
      ir->exit_pc[1] = take_pc;
      ir->ic_cnt     = cur_insn;
      ir->word_cnt   = (uint32_t)(pc - start_pc + 1ULL);
      return;
    }

    /* --- CALL_IMM (dynamic syscall/pchash in sBPFv0; static syscalls in sBPFv3) --- */
    case 0x85: {
      fd_recomp_op_t * op = ir_push( ir );
      op->insn_idx = cur_insn;
      if( is_v0 ) {
        uint64_t target_pc = 0ULL;
        int kind = v0_call_fn ? v0_call_fn( v0_call_ctx, imm32, &target_pc ) : -1;
        if( kind == 0 ) {
          op->opc        = FD_RECOMP_OP_CALL_SYSCALL;
          op->imm        = (uint64_t)imm32;
          op->aux        = pc;
          ir->exit_pc[0] = pc + 1ULL;
        } else if( kind == 1 ) {
          op->opc        = FD_RECOMP_OP_CALL_LOCAL;
          op->imm        = pc;
          ir->exit_pc[0] = target_pc;
        } else {
          op->opc   = FD_RECOMP_OP_FAULT_BR;
          op->flags = FD_RECOMP_FAULT_UNSUP_INSN;
          op->imm   = pc;
        }
      } else if( src == 1U ) {
        int64_t target_l = recomp_sat_add_i64( (int64_t)pc, recomp_sat_add_i64( (int64_t)(int32_t)imm32, 1LL ) );
        if( target_l < 0 || (uint64_t)target_l >= text_cnt ) {
          op->opc   = FD_RECOMP_OP_FAULT_BR;
          op->flags = FD_RECOMP_FAULT_UNSUP_INSN;
          op->imm   = pc;
        } else {
          op->opc        = FD_RECOMP_OP_CALL_LOCAL;
          op->imm        = pc;
          ir->exit_pc[0] = (uint64_t)target_l;
        }
      } else if( src == 0U ) {
        op->opc        = FD_RECOMP_OP_CALL_SYSCALL;
        op->imm        = (uint64_t)imm32;
        op->aux        = pc;
        ir->exit_pc[0] = pc + 1ULL;
      } else {
        op->opc   = FD_RECOMP_OP_FAULT_BR;
        op->flags = FD_RECOMP_FAULT_UNSUP_INSN;
        op->imm   = pc;
      }
      ir->ic_cnt   = cur_insn;
      ir->word_cnt = (uint32_t)(pc - start_pc + 1ULL);
      return;
    }

    /* --- CALL_REG (sBPFv0: reg[imm&15] post-push; sBPFv3: reg[dst] pre-push) --- */
    case 0x8d: {
      fd_recomp_op_t * op = ir_push( ir );
      op->opc      = FD_RECOMP_OP_CALL_REG;
      if( is_v0 ) {
        uint8_t creg = (uint8_t)(imm32 & 15U);
        if( creg < FD_RECOMP_REG_CNT ) {
          op->src0  = creg;
          op->flags = 1U; /* V0: read src0 after shadow push */
        } else {
          op->src0  = 0U;
          op->flags = 2U; /* V0 reg[11..15]==0 -> sigtextbr after shadow push */
        }
      } else {
        op->src0  = dst;
        op->flags = 0U;
      }
      op->imm      = pc;
      op->insn_idx = cur_insn;
      ir->ic_cnt   = cur_insn;
      ir->word_cnt = (uint32_t)(pc - start_pc + 1ULL);
      return;
    }

    /* --- EXIT --- */
    case 0x95: {
      fd_recomp_op_t * op = ir_push( ir );
      op->opc      = FD_RECOMP_OP_EXIT;
      op->imm      = pc;
      op->insn_idx = cur_insn;
      ir->ic_cnt   = cur_insn;
      ir->word_cnt = (uint32_t)(pc - start_pc + 1ULL);
      return;
    }

    /* --- Unsupported opcode --- */
    default: {
      fd_recomp_op_t * op = ir_push( ir );
      op->opc      = FD_RECOMP_OP_FAULT;
      op->flags    = FD_RECOMP_FAULT_UNSUP_INSN;
      op->insn_idx = cur_insn;
      op->imm      = pc;
      ir->ic_cnt   = cur_insn;
      ir->word_cnt = (uint32_t)(pc - start_pc + 1ULL);
      return;
    }
    }

    if( dst == 10U && (opcode & 0x07U) != 0x02U && (opcode & 0x07U) != 0x03U ) {
      r10_clean = 0;
    }
    pc++;
    ir->ic_cnt = cur_insn;
  }

  /* TB hit max instruction limit without terminator: chain to continuation TB */
  fd_recomp_op_t * op = ir_push( ir );
  op->opc        = FD_RECOMP_OP_GOTO_TB;
  op->insn_idx   = (uint16_t)ir->ic_cnt;
  op->imm        = pc;
  ir->exit_pc[0] = pc;
  ir->word_cnt   = (uint32_t)(pc - start_pc);
}

void
fd_recomp_translate_tb( uint64_t const * text,
                     uint64_t         text_cnt,
                     uint64_t         start_pc,
                     int              allow_stack_fast,
                     fd_recomp_ir_t *    ir ) {
  fd_recomp_translate_tb_ex( text, text_cnt, start_pc, allow_stack_fast, 0, NULL, NULL, ir );
}
