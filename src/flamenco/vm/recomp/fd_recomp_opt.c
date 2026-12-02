#include "fd_recomp_ir.h"

/* RECOMP IR Optimizer (two clean, formally verified passes):
   1. Forward pass: constant propagation/folding, copy propagation,
      algebraic identities, power-of-2 strength reduction, constant
      branch folding, and r10+delta stack-fast-path promotion.
   2. Backward pass: exact-fault-preserving dead code elimination. */

enum {
  RECOMP_VAL_UNKNOWN = 0,
  RECOMP_VAL_CONST,
  RECOMP_VAL_COPY,
  RECOMP_VAL_STACK_OFF
};

typedef struct recomp_reg_state {
  uint8_t  kind;
  uint8_t  is_u32;   /* 1 if upper 32 bits are proven zero */
  uint8_t  copy_src; /* valid when kind == RECOMP_VAL_COPY */
  int64_t  val;      /* constant (cast to u64) or stack delta from r10 */
} recomp_reg_state_t;

static inline int
is_pow2_u64( uint64_t x, uint32_t * out_shift )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( out_shift, sizeof(uint32_t) ) )
  FD_RECOMP_FN_ASSIGNS( *out_shift )
  FD_RECOMP_FN_ENSURES( __CPROVER_return_value == 0 ||
                        (__CPROVER_return_value == 1 && *out_shift < 64U) )
{
  if( x == 0ULL || (x & (x - 1ULL)) != 0ULL ) return 0;
  uint32_t s = 0U;
  while( (x >> s) > 1ULL )
    FD_RECOMP_LOOP_ASSIGNS( s )
    FD_RECOMP_LOOP_INVARIANT( s < 64U && (x >> s) >= 1ULL )
    FD_RECOMP_LOOP_DECREASES( 64U - s )
  {
    s++;
  }
  *out_shift = s;
  return 1;
}

static inline int
is_pow2_u32( uint32_t x, uint32_t * out_shift )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( out_shift, sizeof(uint32_t) ) )
  FD_RECOMP_FN_ASSIGNS( *out_shift )
  FD_RECOMP_FN_ENSURES( __CPROVER_return_value == 0 ||
                        (__CPROVER_return_value == 1 && *out_shift < 32U) )
{
  if( x == 0U || (x & (x - 1U)) != 0U ) return 0;
  uint32_t s = 0U;
  while( (x >> s) > 1U )
    FD_RECOMP_LOOP_ASSIGNS( s )
    FD_RECOMP_LOOP_INVARIANT( s < 32U && (x >> s) >= 1U )
    FD_RECOMP_LOOP_DECREASES( 32U - s )
  {
    s++;
  }
  *out_shift = s;
  return 1;
}

static inline int
op_can_fault_precise( fd_recomp_op_t const * op ) {
  switch( op->opc ) {
  case FD_RECOMP_OP_UDIV64:
  case FD_RECOMP_OP_UREM64:
  case FD_RECOMP_OP_UDIV32:
  case FD_RECOMP_OP_UREM32:
    return 1;
  case FD_RECOMP_OP_UDIVI64:
  case FD_RECOMP_OP_UREMI64:
    return op->imm == 0ULL;
  case FD_RECOMP_OP_UDIVI32:
  case FD_RECOMP_OP_UREMI32:
    return (uint32_t)op->imm == 0U;
  case FD_RECOMP_OP_LD:
  case FD_RECOMP_OP_ST:
  case FD_RECOMP_OP_STI:
    return (op->flags & FD_RECOMP_MEM_STACK_FAST) == 0U;
  case FD_RECOMP_OP_CALL_LOCAL:
  case FD_RECOMP_OP_CALL_SYSCALL:
  case FD_RECOMP_OP_CALL_REG:
  case FD_RECOMP_OP_EXIT:
  case FD_RECOMP_OP_FAULT:
  case FD_RECOMP_OP_FAULT_BR:
    return 1;
  default:
    return 0;
  }
}

#ifdef __CPROVER_LOOP_CONTRACTS__
#define RECOMP_ST_PRESERVES_NO_SF_ONE(st, hist, idx) \
  ((st)[idx].kind != RECOMP_VAL_STACK_OFF || hist((st)[idx].kind) == RECOMP_VAL_STACK_OFF)
#define RECOMP_ST_PRESERVES_NO_SF(st, hist) \
  (RECOMP_ST_PRESERVES_NO_SF_ONE(st, hist, 0)  && RECOMP_ST_PRESERVES_NO_SF_ONE(st, hist, 1)  && \
   RECOMP_ST_PRESERVES_NO_SF_ONE(st, hist, 2)  && RECOMP_ST_PRESERVES_NO_SF_ONE(st, hist, 3)  && \
   RECOMP_ST_PRESERVES_NO_SF_ONE(st, hist, 4)  && RECOMP_ST_PRESERVES_NO_SF_ONE(st, hist, 5)  && \
   RECOMP_ST_PRESERVES_NO_SF_ONE(st, hist, 6)  && RECOMP_ST_PRESERVES_NO_SF_ONE(st, hist, 7)  && \
   RECOMP_ST_PRESERVES_NO_SF_ONE(st, hist, 8)  && RECOMP_ST_PRESERVES_NO_SF_ONE(st, hist, 9)  && \
   RECOMP_ST_PRESERVES_NO_SF_ONE(st, hist, 10))
#endif

static inline void
kill_reg( recomp_reg_state_t st[ FD_RECOMP_REG_CNT ], uint8_t reg )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( st, FD_RECOMP_REG_CNT * sizeof(recomp_reg_state_t) ) )
  FD_RECOMP_FN_REQUIRES( reg < FD_RECOMP_REG_CNT )
  FD_RECOMP_FN_REQUIRES(
    __CPROVER_forall { uint32_t r; (r >= 0U && r < FD_RECOMP_REG_CNT) ==>
      (st[r].kind <= RECOMP_VAL_STACK_OFF &&
       (st[r].kind != RECOMP_VAL_COPY || st[r].copy_src < FD_RECOMP_REG_CNT) &&
       (st[r].kind != RECOMP_VAL_STACK_OFF || (st[r].val >= -2097152LL && st[r].val <= 2097152LL))) } )
  FD_RECOMP_FN_ASSIGNS( __CPROVER_object_upto( st, FD_RECOMP_REG_CNT * sizeof(recomp_reg_state_t) ) )
  FD_RECOMP_FN_ENSURES(
    __CPROVER_forall { uint32_t r; (r >= 0U && r < FD_RECOMP_REG_CNT) ==>
      (st[r].kind <= RECOMP_VAL_STACK_OFF &&
       (st[r].kind != RECOMP_VAL_COPY || st[r].copy_src < FD_RECOMP_REG_CNT) &&
       (st[r].kind != RECOMP_VAL_STACK_OFF || (st[r].val >= -2097152LL && st[r].val <= 2097152LL))) } )
  FD_RECOMP_FN_ENSURES( RECOMP_ST_PRESERVES_NO_SF( st, __CPROVER_old ) )
{
  for( uint8_t k = 0U; k < FD_RECOMP_REG_CNT; k++ )
    FD_RECOMP_LOOP_ASSIGNS( k, __CPROVER_object_upto( st, FD_RECOMP_REG_CNT * sizeof(recomp_reg_state_t) ) )
    FD_RECOMP_LOOP_INVARIANT( k <= FD_RECOMP_REG_CNT )
    FD_RECOMP_LOOP_INVARIANT(
      __CPROVER_forall { uint32_t r; (r >= 0U && r < FD_RECOMP_REG_CNT) ==>
        (st[r].kind <= RECOMP_VAL_STACK_OFF &&
         (st[r].kind != RECOMP_VAL_COPY || st[r].copy_src < FD_RECOMP_REG_CNT) &&
         (st[r].kind != RECOMP_VAL_STACK_OFF || (st[r].val >= -2097152LL && st[r].val <= 2097152LL))) } )
    FD_RECOMP_LOOP_INVARIANT( RECOMP_ST_PRESERVES_NO_SF( st, __CPROVER_loop_entry ) )
    FD_RECOMP_LOOP_DECREASES( FD_RECOMP_REG_CNT - k )
  {
    if( st[ k ].kind == RECOMP_VAL_COPY && st[ k ].copy_src == reg ) {
      st[ k ].kind = RECOMP_VAL_UNKNOWN;
    }
    if( reg == 10U && st[ k ].kind == RECOMP_VAL_STACK_OFF ) {
      st[ k ].kind = RECOMP_VAL_UNKNOWN;
    }
  }
  st[ reg ].kind   = RECOMP_VAL_UNKNOWN;
  st[ reg ].is_u32 = 0U;
}

static inline void
set_const( recomp_reg_state_t st[ FD_RECOMP_REG_CNT ], uint8_t reg, uint64_t c )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( st, FD_RECOMP_REG_CNT * sizeof(recomp_reg_state_t) ) )
  FD_RECOMP_FN_REQUIRES( reg < FD_RECOMP_REG_CNT )
  FD_RECOMP_FN_REQUIRES(
    __CPROVER_forall { uint32_t r; (r >= 0U && r < FD_RECOMP_REG_CNT) ==>
      (st[r].kind <= RECOMP_VAL_STACK_OFF &&
       (st[r].kind != RECOMP_VAL_COPY || st[r].copy_src < FD_RECOMP_REG_CNT) &&
       (st[r].kind != RECOMP_VAL_STACK_OFF || (st[r].val >= -2097152LL && st[r].val <= 2097152LL))) } )
  FD_RECOMP_FN_ASSIGNS( __CPROVER_object_upto( st, FD_RECOMP_REG_CNT * sizeof(recomp_reg_state_t) ) )
  FD_RECOMP_FN_ENSURES(
    __CPROVER_forall { uint32_t r; (r >= 0U && r < FD_RECOMP_REG_CNT) ==>
      (st[r].kind <= RECOMP_VAL_STACK_OFF &&
       (st[r].kind != RECOMP_VAL_COPY || st[r].copy_src < FD_RECOMP_REG_CNT) &&
       (st[r].kind != RECOMP_VAL_STACK_OFF || (st[r].val >= -2097152LL && st[r].val <= 2097152LL))) } )
  FD_RECOMP_FN_ENSURES( RECOMP_ST_PRESERVES_NO_SF( st, __CPROVER_old ) )
{
  kill_reg( st, reg );
  st[ reg ].kind   = RECOMP_VAL_CONST;
  st[ reg ].val    = (int64_t)c;
  st[ reg ].is_u32 = (uint8_t)(c <= 0xFFFFFFFFULL);
}

static inline uint8_t
resolve_copy( recomp_reg_state_t const st[ FD_RECOMP_REG_CNT ], uint8_t r ) {
  if( r < FD_RECOMP_REG_CNT && st[ r ].kind == RECOMP_VAL_COPY ) {
    return st[ r ].copy_src;
  }
  return r;
}

static inline void
make_nop( fd_recomp_op_t * op ) {
  op->opc = FD_RECOMP_OP_NOP;
}

static inline void
make_movi( fd_recomp_op_t * op, uint8_t dst, uint64_t val ) {
  op->opc = FD_RECOMP_OP_MOVI;
  op->dst = dst;
  op->imm = val;
}

static inline void
make_mov_or_nop( fd_recomp_op_t * op, uint8_t dst, uint8_t src ) {
  if( dst == src ) {
    op->opc = FD_RECOMP_OP_NOP;
  } else {
    op->opc  = FD_RECOMP_OP_MOV;
    op->dst  = dst;
    op->src0 = src;
  }
}

static inline void
make_mov32_or_nop( fd_recomp_op_t * op, recomp_reg_state_t const st[ FD_RECOMP_REG_CNT ], uint8_t dst, uint8_t src ) {
  if( dst == src && st[ src ].is_u32 ) {
    op->opc = FD_RECOMP_OP_NOP;
  } else {
    op->opc  = FD_RECOMP_OP_MOV32;
    op->dst  = dst;
    op->src0 = src;
  }
}

/* Pass 2: Backward Dead Code Elimination (preserves exact fault state!) */
static void
fd_recomp_opt_pass2_dce( fd_recomp_ir_t * ir ) {
  uint32_t const all_regs = (1U << FD_RECOMP_REG_CNT) - 1U;
  uint32_t live = all_regs;

  for( uint32_t k = ir->op_cnt; k > 0U; k-- )
    FD_RECOMP_LOOP_ASSIGNS( k, live, ir->ops )
    FD_RECOMP_LOOP_INVARIANT( k <= ir->op_cnt )
    FD_RECOMP_LOOP_INVARIANT( (live & ~all_regs) == 0U )
    FD_RECOMP_LOOP_INVARIANT(
      __CPROVER_forall { uint32_t j; (j >= 0U && j < FD_RECOMP_MAX_OPS) ==>
        (!(j < ir->op_cnt) ||
         (ir->ops[j].dst  < FD_RECOMP_REG_CNT &&
          ir->ops[j].src0 < FD_RECOMP_REG_CNT &&
          ir->ops[j].src1 < FD_RECOMP_REG_CNT &&
          (!((ir->ops[j].opc == FD_RECOMP_OP_LD || ir->ops[j].opc == FD_RECOMP_OP_ST || ir->ops[j].opc == FD_RECOMP_OP_STI) &&
             (ir->ops[j].flags & FD_RECOMP_MEM_STACK_FAST)) ||
           (ir->allow_stack_fast != 0U && ir->has_stack_fast == 1U &&
            ir->ops[j].off >= -4096 &&
            (int64_t)ir->ops[j].off + (int64_t)(1U << (ir->ops[j].flags & FD_RECOMP_MEM_SZ_MASK)) <= 0LL)))) } )
    FD_RECOMP_LOOP_DECREASES( k )
  {
    fd_recomp_op_t * op = &ir->ops[ k - 1U ];
    if( op->opc == FD_RECOMP_OP_NOP ) continue;

    if( op_can_fault_precise( op ) ) {
      /* Must keep faulting op, and ALL registers must hold exact values
         in case this op faults! */
      live = all_regs;
      continue;
    }

    if( fd_recomp_op_writes_dst( op->opc ) && (live & (1U << op->dst)) == 0U ) {
      /* Pure op whose destination is dead before any read, fault, or exit */
      op->opc = FD_RECOMP_OP_NOP;
      continue;
    }

    if( fd_recomp_op_writes_dst( op->opc ) ) {
      live &= ~(1U << op->dst);
    }
    live |= fd_recomp_op_read_mask( op );
  }
}

static void
fd_recomp_opt_pass1( fd_recomp_ir_t * ir );

void
fd_recomp_opt_tb( fd_recomp_ir_t * ir ) {
  fd_recomp_opt_pass1( ir );
  fd_recomp_opt_pass2_dce( ir );
}

#ifdef __CPROVER_LOOP_CONTRACTS__
#define FD_RECOMP_OPT_STEP_CONTRACT(ir, st, op) \
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( (ir), sizeof(fd_recomp_ir_t) ) ) \
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( (st), FD_RECOMP_REG_CNT * sizeof(recomp_reg_state_t) ) ) \
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( (op), sizeof(fd_recomp_op_t) ) ) \
  FD_RECOMP_FN_REQUIRES( (ir)->allow_stack_fast <= 1U && (ir)->has_stack_fast <= 1U ) \
  FD_RECOMP_FN_REQUIRES( (ir)->allow_stack_fast || (ir)->has_stack_fast == 0U ) \
  FD_RECOMP_FN_REQUIRES( \
    (op)->dst  < FD_RECOMP_REG_CNT && \
    (op)->src0 < FD_RECOMP_REG_CNT && \
    (op)->src1 < FD_RECOMP_REG_CNT && \
    (!(((op)->opc == FD_RECOMP_OP_LD || (op)->opc == FD_RECOMP_OP_ST || (op)->opc == FD_RECOMP_OP_STI) && \
       ((op)->flags & FD_RECOMP_MEM_STACK_FAST)) || \
     ((ir)->allow_stack_fast != 0U && (ir)->has_stack_fast == 1U && \
      (op)->off >= -4096 && \
      (int64_t)(op)->off + (int64_t)(1U << ((op)->flags & FD_RECOMP_MEM_SZ_MASK)) <= 0LL)) ) \
  FD_RECOMP_FN_REQUIRES( \
    __CPROVER_forall { uint32_t r; (r >= 0U && r < FD_RECOMP_REG_CNT) ==> \
      ((st)[r].kind <= RECOMP_VAL_STACK_OFF && \
       ((st)[r].kind != RECOMP_VAL_COPY || (st)[r].copy_src < FD_RECOMP_REG_CNT) && \
       ((st)[r].kind != RECOMP_VAL_STACK_OFF || \
        ((ir)->allow_stack_fast && (st)[r].val >= -2097152LL && (st)[r].val <= 2097152LL))) } ) \
  FD_RECOMP_FN_ASSIGNS( \
    *(op), \
    (ir)->has_stack_fast, \
    (ir)->exit_pc[0], \
    (ir)->exit_pc[1], \
    __CPROVER_object_upto( (st), FD_RECOMP_REG_CNT * sizeof(recomp_reg_state_t) ) ) \
  FD_RECOMP_FN_ENSURES( (ir)->has_stack_fast <= 1U ) \
  FD_RECOMP_FN_ENSURES( (ir)->allow_stack_fast || (ir)->has_stack_fast == 0U ) \
  FD_RECOMP_FN_ENSURES( __CPROVER_old((ir)->has_stack_fast) == 0U || (ir)->has_stack_fast == 1U ) \
  FD_RECOMP_FN_ENSURES( \
    (op)->dst  < FD_RECOMP_REG_CNT && \
    (op)->src0 < FD_RECOMP_REG_CNT && \
    (op)->src1 < FD_RECOMP_REG_CNT && \
    (!(((op)->opc == FD_RECOMP_OP_LD || (op)->opc == FD_RECOMP_OP_ST || (op)->opc == FD_RECOMP_OP_STI) && \
       ((op)->flags & FD_RECOMP_MEM_STACK_FAST)) || \
     ((ir)->allow_stack_fast != 0U && (ir)->has_stack_fast == 1U && \
      (op)->off >= -4096 && \
      (int64_t)(op)->off + (int64_t)(1U << ((op)->flags & FD_RECOMP_MEM_SZ_MASK)) <= 0LL)) ) \
  FD_RECOMP_FN_ENSURES( \
    __CPROVER_forall { uint32_t r; (r >= 0U && r < FD_RECOMP_REG_CNT) ==> \
      ((st)[r].kind <= RECOMP_VAL_STACK_OFF && \
       ((st)[r].kind != RECOMP_VAL_COPY || (st)[r].copy_src < FD_RECOMP_REG_CNT) && \
       ((st)[r].kind != RECOMP_VAL_STACK_OFF || \
        ((ir)->allow_stack_fast && (st)[r].val >= -2097152LL && (st)[r].val <= 2097152LL))) } )
#else
#define FD_RECOMP_OPT_STEP_CONTRACT(ir, st, op)
#endif

static void
fd_recomp_opt_pass1_norm( fd_recomp_ir_t *   ir,
                          recomp_reg_state_t st[ FD_RECOMP_REG_CNT ],
                          fd_recomp_op_t *   op )
  FD_RECOMP_OPT_STEP_CONTRACT( ir, st, op );

static int
fd_recomp_opt_pass1_mov_ext( fd_recomp_ir_t *   ir,
                             recomp_reg_state_t st[ FD_RECOMP_REG_CNT ],
                             fd_recomp_op_t *   op )
  FD_RECOMP_OPT_STEP_CONTRACT( ir, st, op );

static int
fd_recomp_opt_pass1_alu64_arith( fd_recomp_ir_t *   ir,
                                 recomp_reg_state_t st[ FD_RECOMP_REG_CNT ],
                                 fd_recomp_op_t *   op )
  FD_RECOMP_OPT_STEP_CONTRACT( ir, st, op );

static int
fd_recomp_opt_pass1_alu64_bit( fd_recomp_ir_t *   ir,
                               recomp_reg_state_t st[ FD_RECOMP_REG_CNT ],
                               fd_recomp_op_t *   op )
  FD_RECOMP_OPT_STEP_CONTRACT( ir, st, op );

static int
fd_recomp_opt_pass1_alu32_arith( fd_recomp_ir_t *   ir,
                                 recomp_reg_state_t st[ FD_RECOMP_REG_CNT ],
                                 fd_recomp_op_t *   op )
  FD_RECOMP_OPT_STEP_CONTRACT( ir, st, op );

static int
fd_recomp_opt_pass1_alu32_bit( fd_recomp_ir_t *   ir,
                               recomp_reg_state_t st[ FD_RECOMP_REG_CNT ],
                               fd_recomp_op_t *   op )
  FD_RECOMP_OPT_STEP_CONTRACT( ir, st, op );

static void
fd_recomp_opt_pass1_mem_br( fd_recomp_ir_t *   ir,
                            recomp_reg_state_t st[ FD_RECOMP_REG_CNT ],
                            fd_recomp_op_t *   op )
  FD_RECOMP_OPT_STEP_CONTRACT( ir, st, op );

static int
fd_recomp_opt_pass1_op( fd_recomp_ir_t *   ir,
                        recomp_reg_state_t st[ FD_RECOMP_REG_CNT ],
                        fd_recomp_op_t *   op )
  FD_RECOMP_OPT_STEP_CONTRACT( ir, st, op );

static void
fd_recomp_opt_pass1( fd_recomp_ir_t * ir ) {
  recomp_reg_state_t st[ FD_RECOMP_REG_CNT ];
  for( uint8_t r = 0U; r < FD_RECOMP_REG_CNT; r++ ) {
    st[ r ].kind     = RECOMP_VAL_UNKNOWN;
    st[ r ].is_u32   = 0U;
    st[ r ].copy_src = 0U;
    st[ r ].val      = 0;
  }
  if( ir->allow_stack_fast ) {
    st[ 10 ].kind = RECOMP_VAL_STACK_OFF;
    st[ 10 ].val  = 0;
  }

  /* Pass 1: Forward constant/copy propagation, algebraic & strength
     reduction, and stack-fast-path promotion. */
  uint32_t n = ir->op_cnt;
  for( uint32_t i = 0U; i < n; i++ )
    FD_RECOMP_LOOP_ASSIGNS( i, st, ir->op_cnt, ir->has_stack_fast, ir->exit_pc[0], ir->exit_pc[1], ir->ops )
    FD_RECOMP_LOOP_INVARIANT( i <= n && ir->op_cnt == n )
    FD_RECOMP_LOOP_INVARIANT( ir->has_stack_fast <= 1U )
    FD_RECOMP_LOOP_INVARIANT( ir->allow_stack_fast || ir->has_stack_fast == 0U )
    FD_RECOMP_LOOP_INVARIANT(
      __CPROVER_forall { uint32_t r; (r >= 0U && r < FD_RECOMP_REG_CNT) ==>
        (st[r].kind <= RECOMP_VAL_STACK_OFF &&
         (st[r].kind != RECOMP_VAL_COPY || st[r].copy_src < FD_RECOMP_REG_CNT) &&
         (st[r].kind != RECOMP_VAL_STACK_OFF ||
          (ir->allow_stack_fast && st[r].val >= -2097152LL && st[r].val <= 2097152LL))) } )
    FD_RECOMP_LOOP_INVARIANT(
      __CPROVER_forall { uint32_t j; (j >= 0U && j < FD_RECOMP_MAX_OPS) ==>
        (!(j < n) ||
         (ir->ops[j].dst  < FD_RECOMP_REG_CNT &&
          ir->ops[j].src0 < FD_RECOMP_REG_CNT &&
          ir->ops[j].src1 < FD_RECOMP_REG_CNT &&
          (!((ir->ops[j].opc == FD_RECOMP_OP_LD || ir->ops[j].opc == FD_RECOMP_OP_ST || ir->ops[j].opc == FD_RECOMP_OP_STI) &&
             (ir->ops[j].flags & FD_RECOMP_MEM_STACK_FAST)) ||
           (ir->allow_stack_fast != 0U && ir->has_stack_fast == 1U &&
            ir->ops[j].off >= -4096 &&
            (int64_t)ir->ops[j].off + (int64_t)(1U << (ir->ops[j].flags & FD_RECOMP_MEM_SZ_MASK)) <= 0LL)))) } )
    FD_RECOMP_LOOP_DECREASES( n - i )
  {
    if( fd_recomp_opt_pass1_op( ir, st, &ir->ops[ i ] ) ) {
      ir->op_cnt = i + 1U;
      return;
    }
  }
}

static int
fd_recomp_opt_pass1_op( fd_recomp_ir_t *   ir,
                        recomp_reg_state_t st[ FD_RECOMP_REG_CNT ],
                        fd_recomp_op_t *   op ) {
  fd_recomp_opt_pass1_norm( ir, st, op );
  uint8_t opc = op->opc;
  if( opc <= FD_RECOMP_OP_MOV32 || (opc >= FD_RECOMP_OP_EXT16U && opc <= FD_RECOMP_OP_BSWAP64) ) {
    return fd_recomp_opt_pass1_mov_ext( ir, st, op );
  }
  if( opc == FD_RECOMP_OP_ADDI64 || opc == FD_RECOMP_OP_SUBI64 ||
      opc == FD_RECOMP_OP_MULI64 || opc == FD_RECOMP_OP_UDIVI64 || opc == FD_RECOMP_OP_UREMI64 ) {
    return fd_recomp_opt_pass1_alu64_arith( ir, st, op );
  }
  if( opc == FD_RECOMP_OP_ORI64  || opc == FD_RECOMP_OP_ANDI64 || opc == FD_RECOMP_OP_XORI64 ||
      opc == FD_RECOMP_OP_SHLI64 || opc == FD_RECOMP_OP_SHRI64 || opc == FD_RECOMP_OP_SARI64 ||
      opc == FD_RECOMP_OP_NEG64  || opc == FD_RECOMP_OP_SUB64  || opc == FD_RECOMP_OP_XOR64  ||
      opc == FD_RECOMP_OP_AND64  || opc == FD_RECOMP_OP_OR64 ) {
    return fd_recomp_opt_pass1_alu64_bit( ir, st, op );
  }
  if( opc == FD_RECOMP_OP_ADDI32_SEXT || opc == FD_RECOMP_OP_SUBI32_SEXT ||
      opc == FD_RECOMP_OP_MULI32_SEXT || opc == FD_RECOMP_OP_SUB32_SEXT  ||
      opc == FD_RECOMP_OP_XOR32       || opc == FD_RECOMP_OP_AND32       || opc == FD_RECOMP_OP_OR32 ||
      opc == FD_RECOMP_OP_UDIVI32     || opc == FD_RECOMP_OP_UREMI32 ) {
    return fd_recomp_opt_pass1_alu32_arith( ir, st, op );
  }
  if( opc == FD_RECOMP_OP_ORI32  || opc == FD_RECOMP_OP_XORI32 || opc == FD_RECOMP_OP_ANDI32 ||
      opc == FD_RECOMP_OP_SHLI32 || opc == FD_RECOMP_OP_SHRI32 || opc == FD_RECOMP_OP_SARI32 ||
      opc == FD_RECOMP_OP_NEG32 ) {
    return fd_recomp_opt_pass1_alu32_bit( ir, st, op );
  }
  fd_recomp_opt_pass1_mem_br( ir, st, op );
  return 0;
}

static void
fd_recomp_opt_pass1_norm( fd_recomp_ir_t *   ir,
                          recomp_reg_state_t st[ FD_RECOMP_REG_CNT ],
                          fd_recomp_op_t *   op ) {
    (void)ir;
    /* Normalize copy sources */
    switch( op->opc ) {
    case FD_RECOMP_OP_MOV:
    case FD_RECOMP_OP_MOV32:
    case FD_RECOMP_OP_ADDI64:
    case FD_RECOMP_OP_SUBI64:
    case FD_RECOMP_OP_MULI64:
    case FD_RECOMP_OP_UDIVI64:
    case FD_RECOMP_OP_UREMI64:
    case FD_RECOMP_OP_ORI64:
    case FD_RECOMP_OP_ANDI64:
    case FD_RECOMP_OP_XORI64:
    case FD_RECOMP_OP_SHLI64:
    case FD_RECOMP_OP_SHRI64:
    case FD_RECOMP_OP_SARI64:
    case FD_RECOMP_OP_NEG64:
    case FD_RECOMP_OP_ADDI32_SEXT:
    case FD_RECOMP_OP_SUBI32_SEXT:
    case FD_RECOMP_OP_MULI32_SEXT:
    case FD_RECOMP_OP_UDIVI32:
    case FD_RECOMP_OP_UREMI32:
    case FD_RECOMP_OP_ORI32:
    case FD_RECOMP_OP_ANDI32:
    case FD_RECOMP_OP_XORI32:
    case FD_RECOMP_OP_SHLI32:
    case FD_RECOMP_OP_SHRI32:
    case FD_RECOMP_OP_SARI32:
    case FD_RECOMP_OP_NEG32:
    case FD_RECOMP_OP_EXT16U:
    case FD_RECOMP_OP_EXT32U:
    case FD_RECOMP_OP_BSWAP16:
    case FD_RECOMP_OP_BSWAP32:
    case FD_RECOMP_OP_BSWAP64:
    case FD_RECOMP_OP_LD:
      op->src0 = resolve_copy( st, op->src0 );
      break;
    case FD_RECOMP_OP_ADD64:
    case FD_RECOMP_OP_SUB64:
    case FD_RECOMP_OP_MUL64:
    case FD_RECOMP_OP_UDIV64:
    case FD_RECOMP_OP_UREM64:
    case FD_RECOMP_OP_OR64:
    case FD_RECOMP_OP_AND64:
    case FD_RECOMP_OP_XOR64:
    case FD_RECOMP_OP_SHL64:
    case FD_RECOMP_OP_SHR64:
    case FD_RECOMP_OP_SAR64:
    case FD_RECOMP_OP_ADD32_SEXT:
    case FD_RECOMP_OP_SUB32_SEXT:
    case FD_RECOMP_OP_MUL32_SEXT:
    case FD_RECOMP_OP_UDIV32:
    case FD_RECOMP_OP_UREM32:
    case FD_RECOMP_OP_OR32:
    case FD_RECOMP_OP_AND32:
    case FD_RECOMP_OP_XOR32:
    case FD_RECOMP_OP_SHL32:
    case FD_RECOMP_OP_SHR32:
    case FD_RECOMP_OP_SAR32:
      op->src0 = resolve_copy( st, op->src0 );
      op->src1 = resolve_copy( st, op->src1 );
      break;
    case FD_RECOMP_OP_ST:
      op->dst  = resolve_copy( st, op->dst );
      op->src0 = resolve_copy( st, op->src0 );
      break;
    case FD_RECOMP_OP_STI:
      op->dst = resolve_copy( st, op->dst );
      break;
    case FD_RECOMP_OP_BRCOND:
      op->src0 = resolve_copy( st, op->src0 );
      if( !(op->flags & FD_RECOMP_BR_FLAG_IMM) ) {
        op->src1 = resolve_copy( st, op->src1 );
      }
      break;
    default:
      break;
    }

    /* Convert reg-reg ops with a known constant operand into imm ops */
    switch( op->opc ) {
    case FD_RECOMP_OP_ADD64:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_ADDI64; op->imm = (uint64_t)st[ op->src1 ].val; }
      else if( st[ op->src0 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_ADDI64; op->imm = (uint64_t)st[ op->src0 ].val; op->src0 = op->src1; }
      break;
    case FD_RECOMP_OP_SUB64:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_SUBI64; op->imm = (uint64_t)st[ op->src1 ].val; }
      break;
    case FD_RECOMP_OP_MUL64:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_MULI64; op->imm = (uint64_t)st[ op->src1 ].val; }
      else if( st[ op->src0 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_MULI64; op->imm = (uint64_t)st[ op->src0 ].val; op->src0 = op->src1; }
      break;
    case FD_RECOMP_OP_UDIV64:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_UDIVI64; op->imm = (uint64_t)st[ op->src1 ].val; }
      break;
    case FD_RECOMP_OP_UREM64:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_UREMI64; op->imm = (uint64_t)st[ op->src1 ].val; }
      break;
    case FD_RECOMP_OP_OR64:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_ORI64; op->imm = (uint64_t)st[ op->src1 ].val; }
      else if( st[ op->src0 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_ORI64; op->imm = (uint64_t)st[ op->src0 ].val; op->src0 = op->src1; }
      break;
    case FD_RECOMP_OP_AND64:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_ANDI64; op->imm = (uint64_t)st[ op->src1 ].val; }
      else if( st[ op->src0 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_ANDI64; op->imm = (uint64_t)st[ op->src0 ].val; op->src0 = op->src1; }
      break;
    case FD_RECOMP_OP_XOR64:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_XORI64; op->imm = (uint64_t)st[ op->src1 ].val; }
      else if( st[ op->src0 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_XORI64; op->imm = (uint64_t)st[ op->src0 ].val; op->src0 = op->src1; }
      break;
    case FD_RECOMP_OP_SHL64:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_SHLI64; op->imm = (uint64_t)st[ op->src1 ].val & 63ULL; }
      break;
    case FD_RECOMP_OP_SHR64:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_SHRI64; op->imm = (uint64_t)st[ op->src1 ].val & 63ULL; }
      break;
    case FD_RECOMP_OP_SAR64:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_SARI64; op->imm = (uint64_t)st[ op->src1 ].val & 63ULL; }
      break;
    case FD_RECOMP_OP_ADD32_SEXT:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_ADDI32_SEXT; op->imm = (uint64_t)(uint32_t)st[ op->src1 ].val; }
      else if( st[ op->src0 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_ADDI32_SEXT; op->imm = (uint64_t)(uint32_t)st[ op->src0 ].val; op->src0 = op->src1; }
      break;
    case FD_RECOMP_OP_SUB32_SEXT:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_SUBI32_SEXT; op->imm = (uint64_t)(uint32_t)st[ op->src1 ].val; }
      break;
    case FD_RECOMP_OP_MUL32_SEXT:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_MULI32_SEXT; op->imm = (uint64_t)(uint32_t)st[ op->src1 ].val; }
      else if( st[ op->src0 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_MULI32_SEXT; op->imm = (uint64_t)(uint32_t)st[ op->src0 ].val; op->src0 = op->src1; }
      break;
    case FD_RECOMP_OP_UDIV32:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_UDIVI32; op->imm = (uint64_t)(uint32_t)st[ op->src1 ].val; }
      break;
    case FD_RECOMP_OP_UREM32:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_UREMI32; op->imm = (uint64_t)(uint32_t)st[ op->src1 ].val; }
      break;
    case FD_RECOMP_OP_OR32:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_ORI32; op->imm = (uint64_t)(uint32_t)st[ op->src1 ].val; }
      else if( st[ op->src0 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_ORI32; op->imm = (uint64_t)(uint32_t)st[ op->src0 ].val; op->src0 = op->src1; }
      break;
    case FD_RECOMP_OP_AND32:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_ANDI32; op->imm = (uint64_t)(uint32_t)st[ op->src1 ].val; }
      else if( st[ op->src0 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_ANDI32; op->imm = (uint64_t)(uint32_t)st[ op->src0 ].val; op->src0 = op->src1; }
      break;
    case FD_RECOMP_OP_XOR32:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_XORI32; op->imm = (uint64_t)(uint32_t)st[ op->src1 ].val; }
      else if( st[ op->src0 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_XORI32; op->imm = (uint64_t)(uint32_t)st[ op->src0 ].val; op->src0 = op->src1; }
      break;
    case FD_RECOMP_OP_SHL32:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_SHLI32; op->imm = (uint64_t)(uint32_t)st[ op->src1 ].val & 31ULL; }
      break;
    case FD_RECOMP_OP_SHR32:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_SHRI32; op->imm = (uint64_t)(uint32_t)st[ op->src1 ].val & 31ULL; }
      break;
    case FD_RECOMP_OP_SAR32:
      if( st[ op->src1 ].kind == RECOMP_VAL_CONST ) { op->opc = FD_RECOMP_OP_SARI32; op->imm = (uint64_t)(uint32_t)st[ op->src1 ].val & 31ULL; }
      break;
    case FD_RECOMP_OP_ST:
      if( st[ op->src0 ].kind == RECOMP_VAL_CONST ) {
        op->opc = FD_RECOMP_OP_STI;
        op->imm = (uint64_t)st[ op->src0 ].val;
      }
      break;
    default:
      break;
    }
}

static int
fd_recomp_opt_pass1_mov_ext( fd_recomp_ir_t *   ir,
                             recomp_reg_state_t st[ FD_RECOMP_REG_CNT ],
                             fd_recomp_op_t *   op ) {
    (void)ir;
    /* Fold constants, algebraic identities, strength reductions, and track state */
    switch( op->opc ) {
    case FD_RECOMP_OP_NOP:
      return 0;

    case FD_RECOMP_OP_MOVI:
      if( st[ op->dst ].kind == RECOMP_VAL_CONST && (uint64_t)st[ op->dst ].val == op->imm ) {
        make_nop( op );
      } else {
        set_const( st, op->dst, op->imm );
      }
      break;

    case FD_RECOMP_OP_MOV: {
      uint8_t s = op->src0;
      uint8_t d = op->dst;
      if( s == d ) {
        make_nop( op );
      } else if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)st[ s ].val;
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( st[ s ].kind == RECOMP_VAL_STACK_OFF ) {
        int64_t delta = st[ s ].val;
        kill_reg( st, d );
        st[ d ].kind = RECOMP_VAL_STACK_OFF;
        st[ d ].val  = delta;
      } else {
        uint8_t is_u32 = st[ s ].is_u32;
        kill_reg( st, d );
        st[ d ].kind     = RECOMP_VAL_COPY;
        st[ d ].copy_src = s;
        st[ d ].is_u32   = is_u32;
      }
      break;
    }

    case FD_RECOMP_OP_MOV32:
    case FD_RECOMP_OP_EXT32U: {
      uint8_t s = op->src0;
      uint8_t d = op->dst;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)(uint32_t)st[ s ].val;
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( d == s && st[ s ].is_u32 ) {
        make_nop( op );
      } else {
        kill_reg( st, d );
        st[ d ].is_u32 = 1U;
      }
      break;
    }

    case FD_RECOMP_OP_EXT16U: {
      uint8_t s = op->src0;
      uint8_t d = op->dst;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)(uint16_t)st[ s ].val;
        make_movi( op, d, c );
        set_const( st, d, c );
      } else {
        kill_reg( st, d );
        st[ d ].is_u32 = 1U;
      }
      break;
    }

    case FD_RECOMP_OP_BSWAP16: {
      uint8_t s = op->src0;
      uint8_t d = op->dst;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)fd_recomp_bswap16( (uint16_t)st[ s ].val );
        make_movi( op, d, c );
        set_const( st, d, c );
      } else {
        kill_reg( st, d );
        st[ d ].is_u32 = 1U;
      }
      break;
    }

    case FD_RECOMP_OP_BSWAP32: {
      uint8_t s = op->src0;
      uint8_t d = op->dst;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)fd_recomp_bswap32( (uint32_t)st[ s ].val );
        make_movi( op, d, c );
        set_const( st, d, c );
      } else {
        kill_reg( st, d );
        st[ d ].is_u32 = 1U;
      }
      break;
    }

    case FD_RECOMP_OP_BSWAP64: {
      uint8_t s = op->src0;
      uint8_t d = op->dst;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = fd_recomp_bswap64( (uint64_t)st[ s ].val );
        make_movi( op, d, c );
        set_const( st, d, c );
      } else {
        kill_reg( st, d );
      }
      return 0;
    }

    default:
      return -1;
    }
    return 0;
}

static int
fd_recomp_opt_pass1_alu64_arith( fd_recomp_ir_t *   ir,
                                 recomp_reg_state_t st[ FD_RECOMP_REG_CNT ],
                                 fd_recomp_op_t *   op ) {
    (void)ir;
    switch( op->opc ) {
    case FD_RECOMP_OP_ADDI64: {
      uint8_t  s = op->src0;
      uint8_t  d = op->dst;
      uint64_t imm = op->imm;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)st[ s ].val + imm;
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( imm == 0ULL ) {
        make_mov_or_nop( op, d, s );
        if( d != s ) {
          recomp_reg_state_t prev = st[ s ];
          kill_reg( st, d );
          if( prev.kind == RECOMP_VAL_STACK_OFF ) { st[ d ].kind = RECOMP_VAL_STACK_OFF; st[ d ].val = prev.val; }
          else { st[ d ].kind = RECOMP_VAL_COPY; st[ d ].copy_src = s; st[ d ].is_u32 = prev.is_u32; }
        }
      } else if( st[ s ].kind == RECOMP_VAL_STACK_OFF &&
                 (int64_t)imm >= -1048576LL && (int64_t)imm <= 1048576LL &&
                 st[ s ].val >= -1048576LL && st[ s ].val <= 1048576LL ) {
        int64_t nd = st[ s ].val + (int64_t)imm;
        kill_reg( st, d );
        st[ d ].kind = RECOMP_VAL_STACK_OFF;
        st[ d ].val  = nd;
      } else {
        kill_reg( st, d );
      }
      break;
    }

    case FD_RECOMP_OP_SUBI64: {
      uint8_t  s = op->src0;
      uint8_t  d = op->dst;
      uint64_t imm = op->imm;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)st[ s ].val - imm;
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( imm == 0ULL ) {
        make_mov_or_nop( op, d, s );
        if( d != s ) {
          recomp_reg_state_t prev = st[ s ];
          kill_reg( st, d );
          if( prev.kind == RECOMP_VAL_STACK_OFF ) { st[ d ].kind = RECOMP_VAL_STACK_OFF; st[ d ].val = prev.val; }
          else { st[ d ].kind = RECOMP_VAL_COPY; st[ d ].copy_src = s; st[ d ].is_u32 = prev.is_u32; }
        }
      } else if( st[ s ].kind == RECOMP_VAL_STACK_OFF &&
                 (int64_t)imm >= -1048576LL && (int64_t)imm <= 1048576LL &&
                 st[ s ].val >= -1048576LL && st[ s ].val <= 1048576LL ) {
        int64_t nd = st[ s ].val - (int64_t)imm;
        kill_reg( st, d );
        st[ d ].kind = RECOMP_VAL_STACK_OFF;
        st[ d ].val  = nd;
      } else {
        kill_reg( st, d );
      }
      break;
    }

#ifdef FD_RECOMP_EVAL_ASSERT_NO_MULDIV
    case FD_RECOMP_OP_MULI64:
    case FD_RECOMP_OP_UDIVI64:
    case FD_RECOMP_OP_UREMI64:
      __CPROVER_assert( 0, "unexpected 64-bit mul/div/rem in opt" );
      break;
#else
    case FD_RECOMP_OP_MULI64: {
      uint8_t  s = op->src0;
      uint8_t  d = op->dst;
      uint64_t imm = op->imm;
      uint32_t sh;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)st[ s ].val * imm;
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( imm == 0ULL ) {
        make_movi( op, d, 0ULL );
        set_const( st, d, 0ULL );
      } else if( imm == 1ULL ) {
        make_mov_or_nop( op, d, s );
        if( d != s ) { uint8_t u = st[ s ].is_u32; kill_reg( st, d ); st[ d ].kind = RECOMP_VAL_COPY; st[ d ].copy_src = s; st[ d ].is_u32 = u; }
      } else if( is_pow2_u64( imm, &sh ) ) {
        op->opc = FD_RECOMP_OP_SHLI64;
        op->imm = (uint64_t)sh;
        kill_reg( st, d );
      } else {
        kill_reg( st, d );
      }
      break;
    }

    case FD_RECOMP_OP_UDIVI64: {
      uint8_t  s = op->src0;
      uint8_t  d = op->dst;
      uint64_t imm = op->imm;
      uint32_t sh;
      if( imm == 0ULL ) {
        op->opc = FD_RECOMP_OP_FAULT; op->flags = FD_RECOMP_FAULT_DIV_ZERO; op->imm = op->aux;
        return 1;
      } else if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)st[ s ].val / imm;
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( imm == 1ULL ) {
        make_mov_or_nop( op, d, s );
        if( d != s ) { uint8_t u = st[ s ].is_u32; kill_reg( st, d ); st[ d ].kind = RECOMP_VAL_COPY; st[ d ].copy_src = s; st[ d ].is_u32 = u; }
      } else if( is_pow2_u64( imm, &sh ) ) {
        op->opc = FD_RECOMP_OP_SHRI64;
        op->imm = (uint64_t)sh;
        kill_reg( st, d );
        if( sh >= 32U ) st[ d ].is_u32 = 1U;
      } else {
        kill_reg( st, d );
      }
      break;
    }

    case FD_RECOMP_OP_UREMI64: {
      uint8_t  s = op->src0;
      uint8_t  d = op->dst;
      uint64_t imm = op->imm;
      uint32_t sh;
      if( imm == 0ULL ) {
        op->opc = FD_RECOMP_OP_FAULT; op->flags = FD_RECOMP_FAULT_DIV_ZERO; op->imm = op->aux;
        return 1;
      } else if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)st[ s ].val % imm;
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( imm == 1ULL ) {
        make_movi( op, d, 0ULL );
        set_const( st, d, 0ULL );
      } else if( is_pow2_u64( imm, &sh ) ) {
        op->opc = FD_RECOMP_OP_ANDI64;
        op->imm = imm - 1ULL;
        kill_reg( st, d );
        if( (imm - 1ULL) <= 0xFFFFFFFFULL ) st[ d ].is_u32 = 1U;
      } else {
        kill_reg( st, d );
        if( imm <= 0x100000000ULL ) st[ d ].is_u32 = 1U;
      }
      break;
    }
#endif
    default:
      return -1;
    }
    return 0;
}

static int
fd_recomp_opt_pass1_alu64_bit( fd_recomp_ir_t *   ir,
                               recomp_reg_state_t st[ FD_RECOMP_REG_CNT ],
                               fd_recomp_op_t *   op ) {
    (void)ir;
    switch( op->opc ) {
    case FD_RECOMP_OP_ORI64: {
      uint8_t  s = op->src0;
      uint8_t  d = op->dst;
      uint64_t imm = op->imm;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)st[ s ].val | imm;
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( imm == 0ULL ) {
        make_mov_or_nop( op, d, s );
        if( d != s ) { uint8_t u = st[ s ].is_u32; kill_reg( st, d ); st[ d ].kind = RECOMP_VAL_COPY; st[ d ].copy_src = s; st[ d ].is_u32 = u; }
      } else if( imm == ~0ULL ) {
        make_movi( op, d, ~0ULL );
        set_const( st, d, ~0ULL );
      } else {
        uint8_t u = (uint8_t)(st[ s ].is_u32 && imm <= 0xFFFFFFFFULL);
        kill_reg( st, d );
        st[ d ].is_u32 = u;
      }
      break;
    }

    case FD_RECOMP_OP_ANDI64: {
      uint8_t  s = op->src0;
      uint8_t  d = op->dst;
      uint64_t imm = op->imm;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)st[ s ].val & imm;
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( imm == 0ULL ) {
        make_movi( op, d, 0ULL );
        set_const( st, d, 0ULL );
      } else if( imm == ~0ULL ) {
        make_mov_or_nop( op, d, s );
        if( d != s ) { uint8_t u = st[ s ].is_u32; kill_reg( st, d ); st[ d ].kind = RECOMP_VAL_COPY; st[ d ].copy_src = s; st[ d ].is_u32 = u; }
      } else {
        uint8_t u = (uint8_t)(st[ s ].is_u32 || imm <= 0xFFFFFFFFULL);
        kill_reg( st, d );
        st[ d ].is_u32 = u;
      }
      break;
    }

    case FD_RECOMP_OP_XORI64: {
      uint8_t  s = op->src0;
      uint8_t  d = op->dst;
      uint64_t imm = op->imm;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)st[ s ].val ^ imm;
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( imm == 0ULL ) {
        make_mov_or_nop( op, d, s );
        if( d != s ) { uint8_t u = st[ s ].is_u32; kill_reg( st, d ); st[ d ].kind = RECOMP_VAL_COPY; st[ d ].copy_src = s; st[ d ].is_u32 = u; }
      } else {
        uint8_t u = (uint8_t)(st[ s ].is_u32 && imm <= 0xFFFFFFFFULL);
        kill_reg( st, d );
        st[ d ].is_u32 = u;
      }
      break;
    }

    case FD_RECOMP_OP_SHLI64:
    case FD_RECOMP_OP_SHRI64:
    case FD_RECOMP_OP_SARI64: {
      uint8_t  s  = op->src0;
      uint8_t  d  = op->dst;
      uint32_t sh = (uint32_t)op->imm & 63U;
      op->imm     = (uint64_t)sh;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t v = (uint64_t)st[ s ].val;
        uint64_t c = (op->opc == FD_RECOMP_OP_SHLI64) ? (v << sh)
                   : (op->opc == FD_RECOMP_OP_SHRI64) ? (v >> sh)
                   : fd_recomp_sar64( v, sh );
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( sh == 0U ) {
        make_mov_or_nop( op, d, s );
        if( d != s ) { uint8_t u = st[ s ].is_u32; kill_reg( st, d ); st[ d ].kind = RECOMP_VAL_COPY; st[ d ].copy_src = s; st[ d ].is_u32 = u; }
      } else {
        uint8_t u = (uint8_t)(op->opc == FD_RECOMP_OP_SHRI64 && (st[ s ].is_u32 || sh >= 32U));
        kill_reg( st, d );
        st[ d ].is_u32 = u;
      }
      break;
    }

    case FD_RECOMP_OP_NEG64: {
      uint8_t s = op->src0;
      uint8_t d = op->dst;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = 0ULL - (uint64_t)st[ s ].val;
        make_movi( op, d, c );
        set_const( st, d, c );
      } else {
        kill_reg( st, d );
      }
      break;
    }

    case FD_RECOMP_OP_SUB64:
    case FD_RECOMP_OP_XOR64: {
      if( op->src0 == op->src1 ) {
        make_movi( op, op->dst, 0ULL );
        set_const( st, op->dst, 0ULL );
      } else {
        kill_reg( st, op->dst );
      }
      break;
    }

    case FD_RECOMP_OP_AND64:
    case FD_RECOMP_OP_OR64: {
      if( op->src0 == op->src1 ) {
        uint8_t s = op->src0;
        uint8_t d = op->dst;
        make_mov_or_nop( op, d, s );
        if( d != s ) { uint8_t u = st[ s ].is_u32; kill_reg( st, d ); st[ d ].kind = RECOMP_VAL_COPY; st[ d ].copy_src = s; st[ d ].is_u32 = u; }
      } else {
        uint8_t u = (op->opc == FD_RECOMP_OP_AND64) ? (uint8_t)(st[ op->src0 ].is_u32 || st[ op->src1 ].is_u32)
                                                 : (uint8_t)(st[ op->src0 ].is_u32 && st[ op->src1 ].is_u32);
        kill_reg( st, op->dst );
        st[ op->dst ].is_u32 = u;
      }
      break;
    }
    default:
      return -1;
    }
    return 0;
}

static int
fd_recomp_opt_pass1_alu32_arith( fd_recomp_ir_t *   ir,
                                 recomp_reg_state_t st[ FD_RECOMP_REG_CNT ],
                                 fd_recomp_op_t *   op ) {
    (void)ir;
    switch( op->opc ) {
    /* --- 32-bit ALU --- */
    case FD_RECOMP_OP_ADDI32_SEXT: {
      uint8_t  s = op->src0;
      uint8_t  d = op->dst;
      uint32_t imm = (uint32_t)op->imm;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = fd_recomp_sext32( (uint32_t)st[ s ].val + imm );
        make_movi( op, d, c );
        set_const( st, d, c );
      } else {
        kill_reg( st, d );
      }
      break;
    }

    case FD_RECOMP_OP_SUBI32_SEXT: {
      uint8_t  s = op->src0;
      uint8_t  d = op->dst;
      uint32_t imm = (uint32_t)op->imm;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = fd_recomp_sext32( (uint32_t)st[ s ].val - imm );
        make_movi( op, d, c );
        set_const( st, d, c );
      } else {
        kill_reg( st, d );
      }
      break;
    }

#ifdef FD_RECOMP_EVAL_ASSERT_NO_MULDIV
    case FD_RECOMP_OP_MULI32_SEXT:
      __CPROVER_assert( 0, "unexpected 32-bit mul in opt" );
      break;
#else
    case FD_RECOMP_OP_MULI32_SEXT: {
      uint8_t  s = op->src0;
      uint8_t  d = op->dst;
      uint32_t imm = (uint32_t)op->imm;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = fd_recomp_sext32( (uint32_t)st[ s ].val * imm );
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( imm == 0U ) {
        make_movi( op, d, 0ULL );
        set_const( st, d, 0ULL );
      } else {
        kill_reg( st, d );
      }
      break;
    }
#endif

    case FD_RECOMP_OP_SUB32_SEXT:
    case FD_RECOMP_OP_XOR32: {
      if( op->src0 == op->src1 ) {
        make_movi( op, op->dst, 0ULL );
        set_const( st, op->dst, 0ULL );
      } else {
        uint8_t u = (uint8_t)(op->opc == FD_RECOMP_OP_XOR32);
        kill_reg( st, op->dst );
        st[ op->dst ].is_u32 = u;
      }
      break;
    }

    case FD_RECOMP_OP_AND32:
    case FD_RECOMP_OP_OR32: {
      if( op->src0 == op->src1 ) {
        make_mov32_or_nop( op, st, op->dst, op->src0 );
      }
      kill_reg( st, op->dst );
      st[ op->dst ].is_u32 = 1U;
      break;
    }

#ifdef FD_RECOMP_EVAL_ASSERT_NO_MULDIV
    case FD_RECOMP_OP_UDIVI32:
    case FD_RECOMP_OP_UREMI32:
      __CPROVER_assert( 0, "unexpected 32-bit div/rem in opt" );
      break;
#else
    case FD_RECOMP_OP_UDIVI32: {
      uint8_t  s = op->src0;
      uint8_t  d = op->dst;
      uint32_t imm = (uint32_t)op->imm;
      uint32_t sh;
      if( imm == 0U ) {
        op->opc = FD_RECOMP_OP_FAULT; op->flags = FD_RECOMP_FAULT_DIV_ZERO; op->imm = op->aux;
        return 1;
      } else if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)((uint32_t)st[ s ].val / imm);
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( imm == 1U ) {
        make_mov32_or_nop( op, st, d, s );
        if( op->opc != FD_RECOMP_OP_NOP ) { kill_reg( st, d ); st[ d ].is_u32 = 1U; }
      } else if( is_pow2_u32( imm, &sh ) ) {
        op->opc = FD_RECOMP_OP_SHRI32;
        op->imm = (uint64_t)sh;
        kill_reg( st, d );
        st[ d ].is_u32 = 1U;
      } else {
        kill_reg( st, d );
        st[ d ].is_u32 = 1U;
      }
      break;
    }

    case FD_RECOMP_OP_UREMI32: {
      uint8_t  s = op->src0;
      uint8_t  d = op->dst;
      uint32_t imm = (uint32_t)op->imm;
      uint32_t sh;
      if( imm == 0U ) {
        op->opc = FD_RECOMP_OP_FAULT; op->flags = FD_RECOMP_FAULT_DIV_ZERO; op->imm = op->aux;
        return 1;
      } else if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)((uint32_t)st[ s ].val % imm);
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( imm == 1U ) {
        make_movi( op, d, 0ULL );
        set_const( st, d, 0ULL );
      } else if( is_pow2_u32( imm, &sh ) ) {
        op->opc = FD_RECOMP_OP_ANDI32;
        op->imm = (uint64_t)(imm - 1U);
        kill_reg( st, d );
        st[ d ].is_u32 = 1U;
      } else {
        kill_reg( st, d );
        st[ d ].is_u32 = 1U;
      }
      break;
    }
#endif
    default:
      return -1;
    }
    return 0;
}

static int
fd_recomp_opt_pass1_alu32_bit( fd_recomp_ir_t *   ir,
                               recomp_reg_state_t st[ FD_RECOMP_REG_CNT ],
                               fd_recomp_op_t *   op ) {
    (void)ir;
    switch( op->opc ) {
    case FD_RECOMP_OP_ORI32:
    case FD_RECOMP_OP_XORI32: {
      uint8_t  s = op->src0;
      uint8_t  d = op->dst;
      uint32_t imm = (uint32_t)op->imm;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint32_t v = (uint32_t)st[ s ].val;
        uint64_t c = (op->opc == FD_RECOMP_OP_ORI32) ? (uint64_t)(v | imm) : (uint64_t)(v ^ imm);
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( imm == 0U ) {
        make_mov32_or_nop( op, st, d, s );
        if( op->opc != FD_RECOMP_OP_NOP ) { kill_reg( st, d ); st[ d ].is_u32 = 1U; }
      } else if( op->opc == FD_RECOMP_OP_ORI32 && imm == 0xFFFFFFFFU ) {
        make_movi( op, d, 0xFFFFFFFFULL );
        set_const( st, d, 0xFFFFFFFFULL );
      } else {
        kill_reg( st, d );
        st[ d ].is_u32 = 1U;
      }
      break;
    }

    case FD_RECOMP_OP_ANDI32: {
      uint8_t  s = op->src0;
      uint8_t  d = op->dst;
      uint32_t imm = (uint32_t)op->imm;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)((uint32_t)st[ s ].val & imm);
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( imm == 0U ) {
        make_movi( op, d, 0ULL );
        set_const( st, d, 0ULL );
      } else if( imm == 0xFFFFFFFFU ) {
        make_mov32_or_nop( op, st, d, s );
        if( op->opc != FD_RECOMP_OP_NOP ) { kill_reg( st, d ); st[ d ].is_u32 = 1U; }
      } else {
        kill_reg( st, d );
        st[ d ].is_u32 = 1U;
      }
      break;
    }

    case FD_RECOMP_OP_SHLI32:
    case FD_RECOMP_OP_SHRI32:
    case FD_RECOMP_OP_SARI32: {
      uint8_t  s  = op->src0;
      uint8_t  d  = op->dst;
      uint32_t sh = (uint32_t)op->imm & 31U;
      op->imm     = (uint64_t)sh;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint32_t v = (uint32_t)st[ s ].val;
        uint64_t c = (op->opc == FD_RECOMP_OP_SHLI32) ? (uint64_t)(uint32_t)(v << sh)
                   : (op->opc == FD_RECOMP_OP_SHRI32) ? (uint64_t)(uint32_t)(v >> sh)
                   : (uint64_t)fd_recomp_sar32( v, sh );
        make_movi( op, d, c );
        set_const( st, d, c );
      } else if( sh == 0U ) {
        make_mov32_or_nop( op, st, d, s );
        if( op->opc != FD_RECOMP_OP_NOP ) { kill_reg( st, d ); st[ d ].is_u32 = 1U; }
      } else {
        kill_reg( st, d );
        st[ d ].is_u32 = 1U;
      }
      break;
    }

    case FD_RECOMP_OP_NEG32: {
      uint8_t s = op->src0;
      uint8_t d = op->dst;
      if( st[ s ].kind == RECOMP_VAL_CONST ) {
        uint64_t c = (uint64_t)(uint32_t)(0U - (uint32_t)st[ s ].val);
        make_movi( op, d, c );
        set_const( st, d, c );
      } else {
        kill_reg( st, d );
        st[ d ].is_u32 = 1U;
      }
      break;
    }
    default:
      return -1;
    }
    return 0;
}

static void
fd_recomp_opt_pass1_mem_br( fd_recomp_ir_t *   ir,
                            recomp_reg_state_t st[ FD_RECOMP_REG_CNT ],
                            fd_recomp_op_t *   op ) {
    switch( op->opc ) {
    /* --- Memory ops: promote r10+delta accesses to STACK_FAST! --- */
    case FD_RECOMP_OP_LD: {
      if( ir->allow_stack_fast && !(op->flags & FD_RECOMP_MEM_STACK_FAST) &&
          st[ op->src0 ].kind == RECOMP_VAL_STACK_OFF ) {
        int64_t total_off = st[ op->src0 ].val + (int64_t)op->off;
        int64_t sz        = (int64_t)(1U << (op->flags & FD_RECOMP_MEM_SZ_MASK));
        if( total_off >= -4096LL && total_off + sz <= 0LL ) {
          op->src0   = 10U;
          op->off    = (int32_t)total_off;
          op->flags |= FD_RECOMP_MEM_STACK_FAST;
          ir->has_stack_fast = 1U;
        }
      }
      uint8_t log2_sz = op->flags & FD_RECOMP_MEM_SZ_MASK;
      kill_reg( st, op->dst );
      if( log2_sz <= 2U ) st[ op->dst ].is_u32 = 1U;
      break;
    }

    case FD_RECOMP_OP_ST:
    case FD_RECOMP_OP_STI: {
      if( ir->allow_stack_fast && !(op->flags & FD_RECOMP_MEM_STACK_FAST) &&
          st[ op->dst ].kind == RECOMP_VAL_STACK_OFF ) {
        int64_t total_off = st[ op->dst ].val + (int64_t)op->off;
        int64_t sz        = (int64_t)(1U << (op->flags & FD_RECOMP_MEM_SZ_MASK));
        if( total_off >= -4096LL && total_off + sz <= 0LL ) {
          op->dst    = 10U;
          op->off    = (int32_t)total_off;
          op->flags |= FD_RECOMP_MEM_STACK_FAST;
          ir->has_stack_fast = 1U;
        }
      }
      break;
    }

    /* --- Conditional branch folding --- */
    case FD_RECOMP_OP_BRCOND: {
      int has_lhs = (st[ op->src0 ].kind == RECOMP_VAL_CONST);
      int is_imm  = ((op->flags & FD_RECOMP_BR_FLAG_IMM) != 0U);
      if( !is_imm && st[ op->src1 ].kind == RECOMP_VAL_CONST ) {
        op->flags |= FD_RECOMP_BR_FLAG_IMM;
        op->imm    = (op->flags & FD_RECOMP_BR_FLAG_32)
                   ? (uint64_t)(uint32_t)st[ op->src1 ].val
                   : (uint64_t)st[ op->src1 ].val;
        is_imm = 1;
      }
      if( has_lhs && is_imm ) {
        int taken = fd_recomp_eval_cond( op->flags, (uint64_t)st[ op->src0 ].val, op->imm );
        op->opc        = FD_RECOMP_OP_GOTO_TB;
        op->imm        = op->aux;
        ir->exit_pc[0] = taken ? ir->exit_pc[1] : ir->exit_pc[0];
        ir->exit_pc[1] = UINT64_MAX;
      } else if( !is_imm && op->src0 == op->src1 ) {
        uint8_t c = op->flags & FD_RECOMP_BR_COND_MASK;
        if( c == FD_RECOMP_COND_EQ || c == FD_RECOMP_COND_GE || c == FD_RECOMP_COND_LE ||
            c == FD_RECOMP_COND_SGE || c == FD_RECOMP_COND_SLE ) {
          op->opc        = FD_RECOMP_OP_GOTO_TB;
          op->imm        = op->aux;
          ir->exit_pc[0] = ir->exit_pc[1];
          ir->exit_pc[1] = UINT64_MAX;
        } else if( c == FD_RECOMP_COND_NE || c == FD_RECOMP_COND_GT || c == FD_RECOMP_COND_LT ||
                   c == FD_RECOMP_COND_SGT || c == FD_RECOMP_COND_SLT ) {
          op->opc        = FD_RECOMP_OP_GOTO_TB;
          op->imm        = op->aux;
          ir->exit_pc[1] = UINT64_MAX;
        }
      }
      break;
    }

    default:
      if( fd_recomp_op_writes_dst( op->opc ) ) {
        kill_reg( st, op->dst );
        if( op->opc == FD_RECOMP_OP_UDIV32 || op->opc == FD_RECOMP_OP_UREM32 ||
            op->opc == FD_RECOMP_OP_SHL32  || op->opc == FD_RECOMP_OP_SHR32  ||
            op->opc == FD_RECOMP_OP_SAR32 ) {
          st[ op->dst ].is_u32 = 1U;
        }
      }
      break;
    }
}
