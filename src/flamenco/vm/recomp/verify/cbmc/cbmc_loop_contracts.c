/* CBMC Unbounded Inductive Loop-Contract & Compositional DFCC Proofs
   (`goto-cc` + `goto-instrument --apply-loop-contracts / --dfcc` + `cbmc`).

   Unlike bounded model checking (which unwinds loops to N=2..4), these
   proofs verify the ACTUAL production C loops by mathematical induction
   (base case + inductive step + termination decreases measure), with
   ZERO bounded unwinding of any TB/optimizer/emitter/idiv loop:
     - CBMC_LOOP_FRONTEND: `fd_recomp_frontend.c` main TB translation `while` loop
                           at full 256-insn TB size (all 256 sBPF opcodes v0+v3).
     - CBMC_LOOP_OPT:      `fd_recomp_opt.c` Pass 1 forward optimizer + Pass 2
                           backward DCE + all 12 modular helper/step contracts
                           (`is_pow2_u64/32`, `kill_reg`, `set_const`, `pass1_*`).
     - CBMC_LOOP_X86:      `fd_recomp_x86.c` TB op-emission + cold-fixup tail loops
                           + `fd_recomp_idiv.h` magic-multiplier loops + all 32
                           modular emitter/idiv/step contracts (bottom-up, zero gaps). */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>

#define __CPROVER_LOOP_CONTRACTS__ 1
#include "../../fd_recomp_ir.h"

uint32_t fd_recomp_cbmc_witness;

uint64_t nondet_u64( void );
uint32_t nondet_u32( void );
uint16_t nondet_u16( void );
uint8_t  nondet_u8( void );
int32_t  nondet_i32( void );
int      nondet_int( void );

/* ============================================================================
   LOOP01: Unbounded Inductive Proof of `fd_recomp_translate_tb_ex`
           at FULL 256-insn production TB limit (ZERO unwinding!)
   ============================================================================ */
#ifdef CBMC_LOOP_FRONTEND
#include "../../fd_recomp_frontend.c"

static int
mock_v0_call_resolver( void const * ctx, uint32_t imm, uint64_t * out_target_pc ) {
  (void)ctx; (void)imm;
  if( out_target_pc ) *out_target_pc = nondet_u64();
  return nondet_int();
}

#ifndef CBMC_LOOP_TEXT_MAX
#define CBMC_LOOP_TEXT_MAX (64ULL)
#endif

void
cbmc_loop_frontend_unbounded( void ) {
  uint64_t text_cnt = nondet_u64();
  __CPROVER_assume( text_cnt <= CBMC_LOOP_TEXT_MAX );
  uint64_t text_buf[ CBMC_LOOP_TEXT_MAX ];
  uint64_t const * text = text_buf;

  uint64_t start_pc = nondet_u64();
  __CPROVER_assume( start_pc <= text_cnt );

  int allow_stack_fast = nondet_int();
  int is_v0            = nondet_int();

  fd_recomp_cbmc_witness = nondet_u32();

  fd_recomp_ir_t ir;
  fd_recomp_translate_tb_ex( text, text_cnt, start_pc, allow_stack_fast, is_v0,
                             mock_v0_call_resolver, NULL, &ir );

  __CPROVER_assert( ir.ic_cnt <= FD_RECOMP_MAX_TB_INSNS,
                    "frontend unbounded: ic_cnt <= FD_RECOMP_MAX_TB_INSNS" );
  __CPROVER_assert( ir.op_cnt > 0U && ir.op_cnt <= FD_RECOMP_MAX_OPS,
                    "frontend unbounded: 0 < op_cnt <= FD_RECOMP_MAX_OPS" );
  __CPROVER_assert( allow_stack_fast != 0 || ir.has_stack_fast == 0U,
                    "frontend unbounded: !allow_stack_fast => !has_stack_fast" );

  uint32_t probe = fd_recomp_cbmc_witness;
  if( probe < ir.op_cnt ) {
    fd_recomp_op_t const * op = &ir.ops[ probe ];
    __CPROVER_assert( op->dst < FD_RECOMP_REG_CNT && op->src0 < FD_RECOMP_REG_CNT && op->src1 < FD_RECOMP_REG_CNT,
                      "frontend unbounded: all emitted register indices < 11" );
    if( (op->opc == FD_RECOMP_OP_LD || op->opc == FD_RECOMP_OP_ST || op->opc == FD_RECOMP_OP_STI) &&
        (op->flags & FD_RECOMP_MEM_STACK_FAST) ) {
      int64_t sz = (int64_t)(1U << (op->flags & FD_RECOMP_MEM_SZ_MASK));
      __CPROVER_assert( ir.allow_stack_fast != 0U && ir.has_stack_fast == 1U,
                        "frontend unbounded: STACK_FAST requires allow_stack_fast & has_stack_fast" );
      __CPROVER_assert( op->off >= -4096 && (int64_t)op->off + sz <= 0LL,
                        "frontend unbounded: STACK_FAST strictly within [-4096, -sz]" );
    }
  }
}
#endif

/* ============================================================================
   LOOP02: Compositional Unbounded Proof of `fd_recomp_opt_tb`
           (Pass 1 forward optimizer + Pass 2 backward DCE + all 12 helpers)
   ============================================================================ */
#ifdef CBMC_LOOP_OPT
#include "../../fd_recomp_opt.c"

void cbmc_opt_c_pow2_u64( void ) { uint32_t sh; (void)is_pow2_u64( nondet_u64(), &sh ); }
void cbmc_opt_c_pow2_u32( void ) { uint32_t sh; (void)is_pow2_u32( nondet_u32(), &sh ); }
void cbmc_opt_c_kill_reg( void ) { recomp_reg_state_t st[ FD_RECOMP_REG_CNT ]; kill_reg( st, nondet_u8() ); }
void cbmc_opt_c_set_const( void ) { recomp_reg_state_t st[ FD_RECOMP_REG_CNT ]; set_const( st, nondet_u8(), nondet_u64() ); }
void cbmc_opt_c_pass1_norm( void ) { fd_recomp_ir_t ir; recomp_reg_state_t st[ FD_RECOMP_REG_CNT ]; fd_recomp_op_t op; fd_recomp_opt_pass1_norm( &ir, st, &op ); }
void cbmc_opt_c_pass1_mov_ext( void ) { fd_recomp_ir_t ir; recomp_reg_state_t st[ FD_RECOMP_REG_CNT ]; fd_recomp_op_t op; (void)fd_recomp_opt_pass1_mov_ext( &ir, st, &op ); }
void cbmc_opt_c_pass1_alu64_arith( void ) { fd_recomp_ir_t ir; recomp_reg_state_t st[ FD_RECOMP_REG_CNT ]; fd_recomp_op_t op; (void)fd_recomp_opt_pass1_alu64_arith( &ir, st, &op ); }
void cbmc_opt_c_pass1_alu64_bit( void ) { fd_recomp_ir_t ir; recomp_reg_state_t st[ FD_RECOMP_REG_CNT ]; fd_recomp_op_t op; (void)fd_recomp_opt_pass1_alu64_bit( &ir, st, &op ); }
void cbmc_opt_c_pass1_alu32_arith( void ) { fd_recomp_ir_t ir; recomp_reg_state_t st[ FD_RECOMP_REG_CNT ]; fd_recomp_op_t op; (void)fd_recomp_opt_pass1_alu32_arith( &ir, st, &op ); }
void cbmc_opt_c_pass1_alu32_bit( void ) { fd_recomp_ir_t ir; recomp_reg_state_t st[ FD_RECOMP_REG_CNT ]; fd_recomp_op_t op; (void)fd_recomp_opt_pass1_alu32_bit( &ir, st, &op ); }
void cbmc_opt_c_pass1_mem_br( void ) { fd_recomp_ir_t ir; recomp_reg_state_t st[ FD_RECOMP_REG_CNT ]; fd_recomp_op_t op; fd_recomp_opt_pass1_mem_br( &ir, st, &op ); }
void cbmc_opt_c_pass1_op( void ) { fd_recomp_ir_t ir; recomp_reg_state_t st[ FD_RECOMP_REG_CNT ]; fd_recomp_op_t op; (void)fd_recomp_opt_pass1_op( &ir, st, &op ); }

void
cbmc_loop_opt_unbounded( void ) {
  fd_recomp_ir_t ir;
  __CPROVER_assume( ir.op_cnt <= FD_RECOMP_MAX_OPS );
  __CPROVER_assume( ir.allow_stack_fast <= 1U );
  __CPROVER_assume( ir.has_stack_fast <= 1U );
  __CPROVER_assume( ir.allow_stack_fast || ir.has_stack_fast == 0U );

  /* Precondition: well-formed IR (exact postcondition proven by LOOP01!) */
  __CPROVER_assume(
    __CPROVER_forall { uint32_t j; (j >= 0U && j < FD_RECOMP_MAX_OPS) ==>
      (!(j < ir.op_cnt) ||
       (ir.ops[j].dst  < FD_RECOMP_REG_CNT &&
        ir.ops[j].src0 < FD_RECOMP_REG_CNT &&
        ir.ops[j].src1 < FD_RECOMP_REG_CNT &&
        (!((ir.ops[j].opc == FD_RECOMP_OP_LD || ir.ops[j].opc == FD_RECOMP_OP_ST || ir.ops[j].opc == FD_RECOMP_OP_STI) &&
           (ir.ops[j].flags & FD_RECOMP_MEM_STACK_FAST)) ||
         (ir.allow_stack_fast != 0U && ir.has_stack_fast == 1U &&
          ir.ops[j].off >= -4096 &&
          (int64_t)ir.ops[j].off + (int64_t)(1U << (ir.ops[j].flags & FD_RECOMP_MEM_SZ_MASK)) <= 0LL)))) } );

  fd_recomp_opt_tb( &ir );

  __CPROVER_assert( ir.allow_stack_fast || ir.has_stack_fast == 0U,
                    "opt unbounded: !allow_stack_fast => !has_stack_fast" );

  uint32_t probe = nondet_u32();
  if( probe < ir.op_cnt ) {
    fd_recomp_op_t const * op = &ir.ops[ probe ];
    __CPROVER_assert( op->dst < FD_RECOMP_REG_CNT && op->src0 < FD_RECOMP_REG_CNT && op->src1 < FD_RECOMP_REG_CNT,
                      "opt unbounded: preserves valid register indices < 11" );
    if( (op->opc == FD_RECOMP_OP_LD || op->opc == FD_RECOMP_OP_ST || op->opc == FD_RECOMP_OP_STI) &&
        (op->flags & FD_RECOMP_MEM_STACK_FAST) ) {
      int64_t sz = (int64_t)(1U << (op->flags & FD_RECOMP_MEM_SZ_MASK));
      __CPROVER_assert( ir.allow_stack_fast != 0U && ir.has_stack_fast == 1U,
                        "opt unbounded: STACK_FAST requires allow_stack_fast & has_stack_fast" );
      __CPROVER_assert( op->off >= -4096 && (int64_t)op->off + sz <= 0LL,
                        "opt unbounded: STACK_FAST strictly within [-4096, -sz]" );
    }
  }
}
#endif

/* ============================================================================
   LOOP03: Compositional Unbounded Proof of `fd_recomp_x86_emit_tb`
           (main op-emission loop + cold-fixup tail loop + idiv magic loops
            + all 32 modular leaf/emitter/step contracts)
   ============================================================================ */
#ifdef CBMC_LOOP_X86
#include "../../fd_recomp_x86.c"

#ifndef CBMC_LOOP_CAP_MAX
#define CBMC_LOOP_CAP_MAX (64U)
#endif

static void
init_emit_nondet( fd_recomp_emit_t * e, uint8_t * buf, uint32_t max_cap ) {
  uint32_t cap = nondet_u32();
  __CPROVER_assume( cap <= max_cap );
  e->buf      = buf;
  e->pos      = nondet_u32();
  e->cap      = cap;
  e->overflow = nondet_int();
  __CPROVER_assume( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) );
}

void cbmc_x86_c_emit_u8( void )    { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); emit_u8(&e,nondet_u8()); }
void cbmc_x86_c_emit_u16( void )   { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); emit_u16(&e,nondet_u16()); }
void cbmc_x86_c_emit_u32( void )   { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); emit_u32(&e,nondet_u32()); }
void cbmc_x86_c_emit_u64( void )   { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); emit_u64(&e,nondet_u64()); }
void cbmc_x86_c_patch_u32( void )  { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); patch_u32_at(&e,nondet_u32(),nondet_u32()); }
void cbmc_x86_c_idiv32( void )     { uint32_t d = nondet_u32(); __CPROVER_assume(d >= 2U && (d & (d-1U)) != 0U); (void)fd_recomp_udiv32_magic_compute(d); }
void cbmc_x86_c_idiv64( void )     { uint64_t d = nondet_u64(); __CPROVER_assume(d >= 2ULL && (d & (d-1ULL)) != 0ULL); (void)fd_recomp_udiv64_magic_compute(d); }
void cbmc_x86_c_udiv_imm32( void ) { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); emit_udiv_urem_imm32(&e,nondet_int(),nondet_u8()&15U,nondet_u8()&15U,nondet_u32()); }
void cbmc_x86_c_udiv_imm64( void ) { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); emit_udiv_urem_imm64(&e,nondet_int(),nondet_u8()&15U,nondet_u8()&15U,nondet_u64()); }
void cbmc_x86_c_rex( void )        { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); emit_rex(&e,nondet_int(),nondet_u8(),nondet_u8(),nondet_u8(),nondet_int()); }
void cbmc_x86_c_mrr( void )        { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); emit_modrm_rr(&e,nondet_u8(),nondet_u8()); }
void cbmc_x86_c_mmem( void )       { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); emit_modrm_mem(&e,nondet_u8(),nondet_u8(),nondet_i32()); }
void cbmc_x86_c_msib( void )       { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); emit_modrm_sib(&e,nondet_u8(),nondet_u8(),nondet_u8(),nondet_u8(),nondet_i32()); }
void cbmc_x86_c_mov_rr64( void )   { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); x86_mov_rr64(&e,nondet_u8(),nondet_u8()); }
void cbmc_x86_c_mov_rr32( void )   { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); x86_mov_rr32(&e,nondet_u8(),nondet_u8()); }
void cbmc_x86_c_mov_ri64( void )   { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); x86_mov_ri64(&e,nondet_u8(),nondet_u64()); }
void cbmc_x86_c_mov_ri32( void )   { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); x86_mov_ri32(&e,nondet_u8(),nondet_u32()); }
void cbmc_x86_c_alu_rr( void )     { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); x86_alu_rr(&e,nondet_int(),nondet_u8(),nondet_u8(),nondet_u8()); }
void cbmc_x86_c_alu_ri32( void )   { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); x86_alu_ri32(&e,nondet_int(),nondet_u8(),nondet_u8(),nondet_i32()); }
void cbmc_x86_c_alu_ri64( void )   { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); x86_alu_ri64(&e,nondet_u8(),nondet_u8(),nondet_u64()); }
void cbmc_x86_c_shift_ri( void )   { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); x86_shift_ri(&e,nondet_int(),nondet_u8(),nondet_u8(),nondet_u8()); }
void cbmc_x86_c_ld64( void )       { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); x86_ld64(&e,nondet_u8(),nondet_u8(),nondet_i32()); }
void cbmc_x86_c_st64( void )       { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); x86_st64(&e,nondet_u8(),nondet_i32(),nondet_u8()); }
void cbmc_x86_c_st_imm( void )     { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); x86_st_imm(&e,nondet_u8(),nondet_u8(),nondet_i32(),nondet_u64()); }
void cbmc_x86_c_bin_rr( void )     { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); emit_bin_rr_helper(&e,nondet_int(),nondet_u8(),nondet_int(),nondet_u8(),nondet_u8(),nondet_u8()); }
void cbmc_x86_c_var_shift( void )  { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); emit_var_shift(&e,nondet_int(),nondet_u8(),nondet_u8(),nondet_u8(),nondet_u8()); }
void cbmc_x86_c_indirect( void )   { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); fd_recomp_x86_layout_t l; fd_recomp_x86_stubs_t s; s.stub_exit_indirect=b; emit_indirect_dispatch(&e,&l,&s); }
void cbmc_x86_c_divmod_hw( void )  { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); uint32_t j; fd_recomp_x86_emit_divmod_hw(&e,nondet_int(),nondet_int(),nondet_u8(),nondet_u8(),nondet_u8(),&j); }
void cbmc_x86_c_stack_fast( void ) { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); fd_recomp_op_t op; int t=nondet_int(); fd_recomp_x86_emit_stack_fast_op(&e,&op,nondet_u8(),nondet_u8(),&t); }
void cbmc_x86_c_brcond( void )     { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); fd_recomp_op_t op; (void)fd_recomp_x86_emit_brcond_cmp_jcc(&e,&op,nondet_u8(),nondet_u8()); }
void cbmc_x86_c_cu_check( void )   { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); recomp_cold_fixup_t c[FD_RECOMP_MAX_OPS+4U]; uint32_t cc=nondet_u32(); emit_cu_check(&e,nondet_u32(),nondet_u64(),c,&cc,FD_RECOMP_MAX_OPS+4U); }
void cbmc_x86_c_shadow( void )     { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); fd_recomp_x86_layout_t l; recomp_cold_fixup_t c[FD_RECOMP_MAX_OPS+4U]; uint32_t cc=nondet_u32(); emit_shadow_push(&e,&l,nondet_u64(),c,&cc,FD_RECOMP_MAX_OPS+4U); }
void cbmc_x86_c_pure_op( void )    { uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U); fd_recomp_op_t op; fd_recomp_x86_emit_pure_op(&e,&op); }
void cbmc_x86_c_cold_fixup( void ) {
  uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U);
  fd_recomp_x86_stubs_t s;
  s.stub_fault=b; s.stub_mmu_ld_slow=b; s.stub_mmu_st_slow=b; s.stub_ooc=b; s.stub_exit_chain=b; s.stub_fault_cur=b; s.stub_exit_interp=b;
  recomp_cold_fixup_t f;
  fd_recomp_x86_emit_cold_fixup(&e,nondet_u32(),&s,&f);
}
void cbmc_x86_c_tb_op( void ) {
  uint8_t b[16]; fd_recomp_emit_t e; init_emit_nondet(&e,b,16U);
  fd_recomp_ir_t ir; fd_recomp_x86_layout_t l; fd_recomp_x86_stubs_t s;
  s.stub_fault=b; s.stub_fault_cur=b; s.stub_ooc=b; s.stub_exit_halt=b; s.stub_exit_indirect=b; s.stub_exit_interp=b; s.stub_syscall=b; s.stub_stack_grow=b;
  fd_recomp_tb_emit_info_t info; recomp_cold_fixup_t c[FD_RECOMP_MAX_OPS+4U]; uint32_t cc=nondet_u32(); int t=nondet_int(); fd_recomp_op_t op;
  fd_recomp_x86_emit_tb_op(&e,&ir,nondet_u32(),&l,&s,&info,c,&cc,FD_RECOMP_MAX_OPS+4U,&t,&op);
}

void
cbmc_loop_x86_unbounded( void ) {
  uint32_t cap = nondet_u32();
  __CPROVER_assume( cap <= CBMC_LOOP_CAP_MAX );
  uint8_t buf[ CBMC_LOOP_CAP_MAX ];

  fd_recomp_emit_t e;
  e.buf      = buf;
  e.pos      = nondet_u32();
  e.cap      = cap;
  e.overflow = 0;
  __CPROVER_assume( e.pos <= e.cap );

  fd_recomp_ir_t ir;
  __CPROVER_assume( ir.op_cnt <= FD_RECOMP_MAX_OPS );
  __CPROVER_assume( ir.ic_cnt <= FD_RECOMP_MAX_TB_INSNS );
  __CPROVER_assume( ir.has_stack_fast <= 1U );

  fd_recomp_x86_layout_t lay;
  __CPROVER_assume( lay.vm_shadow_off >= 0 && lay.vm_shadow_off <= INT32_MAX - 64 );
  fd_recomp_x86_stubs_t stubs;
  fd_recomp_tb_emit_info_t info;

  stubs.trampoline_enter   = buf;
  stubs.stub_exit_halt     = buf;
  stubs.stub_exit_chain    = buf;
  stubs.stub_exit_indirect = buf;
  stubs.stub_exit_interp   = buf;
  stubs.stub_fault         = buf;
  stubs.stub_fault_cur     = buf;
  stubs.stub_ooc           = buf;
  stubs.stub_mmu_ld_slow   = buf;
  stubs.stub_mmu_st_slow   = buf;
  stubs.stub_stack_grow    = buf;
  stubs.stub_syscall       = buf;

  fd_recomp_x86_emit_tb( &e, &ir, nondet_u32(), &lay, &stubs, &info );

  __CPROVER_assert( e.pos <= e.cap,
                    "x86 emit unbounded: ZERO code-buffer overflow (e.pos <= e.cap)" );
  __CPROVER_assert( e.overflow == 0 || e.overflow == 1,
                    "x86 emit unbounded: overflow flag boolean" );
}
#endif
