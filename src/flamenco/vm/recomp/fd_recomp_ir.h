#ifndef HEADER_fd_src_flamenco_vm_recomp_fd_recomp_ir_h
#define HEADER_fd_src_flamenco_vm_recomp_fd_recomp_ir_h

/* Compact Intermediate Representation for the sBPF JIT recompiler.

   Verification-friendly design:
   - Pure C99/C11 with no Firedancer runtime dependencies so CBMC can
     verify fd_recomp_frontend.c, fd_recomp_opt.c, and fd_recomp_x86.c directly.
   - Fixed-capacity arrays (zero dynamic allocation during translation).
   - Explicit 32-bit sign/zero-extension semantics matching sBPFv3
     (SIMD-0178, SIMD-0189, SIMD-0377).
   - Executable reference IR interpreter (fd_recomp_ir_eval) enabling
     step-by-step formal equivalence proofs between:
       sBPFv3 <-> RECOMP IR <-> Optimized RECOMP IR <-> x86_64 machine code. */

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define FD_RECOMP_REG_CNT      (11U)
#ifndef FD_RECOMP_MAX_TB_INSNS
#define FD_RECOMP_MAX_TB_INSNS (256U)
#endif
#ifndef FD_RECOMP_MAX_OPS
#define FD_RECOMP_MAX_OPS      (512U)
#endif

/* Optional CBMC unbounded inductive loop-contract annotations.
   Expand to empty in all normal compiler builds (zero runtime overhead)
   and in bounded CBMC runs; active only under
   `goto-cc -D__CPROVER_LOOP_CONTRACTS__` + `goto-instrument --apply-loop-contracts`. */
#ifdef __CPROVER_LOOP_CONTRACTS__
extern uint32_t fd_recomp_cbmc_witness;
#  define FD_RECOMP_LOOP_ASSIGNS(...)   __CPROVER_assigns(__VA_ARGS__)
#  define FD_RECOMP_LOOP_INVARIANT(...) __CPROVER_loop_invariant(__VA_ARGS__)
#  define FD_RECOMP_LOOP_DECREASES(...) __CPROVER_decreases(__VA_ARGS__)
#  define FD_RECOMP_FN_REQUIRES(...)    __CPROVER_requires(__VA_ARGS__)
#  define FD_RECOMP_FN_ASSIGNS(...)     __CPROVER_assigns(__VA_ARGS__)
#  define FD_RECOMP_FN_ENSURES(...)     __CPROVER_ensures(__VA_ARGS__)
#else
#  define FD_RECOMP_LOOP_ASSIGNS(...)
#  define FD_RECOMP_LOOP_INVARIANT(...)
#  define FD_RECOMP_LOOP_DECREASES(...)
#  define FD_RECOMP_FN_REQUIRES(...)
#  define FD_RECOMP_FN_ASSIGNS(...)
#  define FD_RECOMP_FN_ENSURES(...)
#endif

/* RECOMP IR opcodes */
enum {
  FD_RECOMP_OP_NOP = 0,

  /* Constants and register moves */
  FD_RECOMP_OP_MOVI,         /* dst = imm */
  FD_RECOMP_OP_MOV,          /* dst = src0 */
  FD_RECOMP_OP_MOV32,        /* dst = (u64)(u32)src0 */

  /* 64-bit ALU (register-register and register-immediate) */
  FD_RECOMP_OP_ADD64,        /* dst = src0 + src1 */
  FD_RECOMP_OP_ADDI64,       /* dst = src0 + imm */
  FD_RECOMP_OP_SUB64,        /* dst = src0 - src1 */
  FD_RECOMP_OP_SUBI64,       /* dst = src0 - imm */
  FD_RECOMP_OP_MUL64,        /* dst = src0 * src1 */
  FD_RECOMP_OP_MULI64,       /* dst = src0 * imm */
  FD_RECOMP_OP_UDIV64,       /* if src1==0 fault(DIV_ZERO); dst = src0 / src1 */
  FD_RECOMP_OP_UDIVI64,      /* if imm==0  fault(DIV_ZERO); dst = src0 / imm  */
  FD_RECOMP_OP_UREM64,       /* if src1==0 fault(DIV_ZERO); dst = src0 % src1 */
  FD_RECOMP_OP_UREMI64,      /* if imm==0  fault(DIV_ZERO); dst = src0 % imm  */
  FD_RECOMP_OP_OR64,         /* dst = src0 | src1 */
  FD_RECOMP_OP_ORI64,        /* dst = src0 | imm */
  FD_RECOMP_OP_AND64,        /* dst = src0 & src1 */
  FD_RECOMP_OP_ANDI64,       /* dst = src0 & imm */
  FD_RECOMP_OP_XOR64,        /* dst = src0 ^ src1 */
  FD_RECOMP_OP_XORI64,       /* dst = src0 ^ imm */
  FD_RECOMP_OP_SHL64,        /* dst = src0 << (src1 & 63) */
  FD_RECOMP_OP_SHLI64,       /* dst = src0 << (imm & 63) */
  FD_RECOMP_OP_SHR64,        /* dst = src0 >> (src1 & 63) */
  FD_RECOMP_OP_SHRI64,       /* dst = src0 >> (imm & 63) */
  FD_RECOMP_OP_SAR64,        /* dst = (u64)((i64)src0 >> (src1 & 63)) */
  FD_RECOMP_OP_SARI64,       /* dst = (u64)((i64)src0 >> (imm & 63)) */
  FD_RECOMP_OP_NEG64,        /* dst = -src0 */

  /* 32-bit ALU with explicit sBPFv3 extension semantics:
     ADD32/SUB32/MUL32 sign-extend 32->64; all others zero-extend 32->64. */
  FD_RECOMP_OP_ADD32_SEXT,   /* dst = (u64)(i64)(i32)((u32)src0 + (u32)src1) */
  FD_RECOMP_OP_ADDI32_SEXT,  /* dst = (u64)(i64)(i32)((u32)src0 + (u32)imm) */
  FD_RECOMP_OP_SUB32_SEXT,   /* dst = (u64)(i64)(i32)((u32)src0 - (u32)src1) */
  FD_RECOMP_OP_SUBI32_SEXT,  /* dst = (u64)(i64)(i32)((u32)src0 - (u32)imm) */
  FD_RECOMP_OP_MUL32_SEXT,   /* dst = (u64)(i64)(i32)((u32)src0 * (u32)src1) */
  FD_RECOMP_OP_MULI32_SEXT,  /* dst = (u64)(i64)(i32)((u32)src0 * (u32)imm) */
  FD_RECOMP_OP_UDIV32,       /* if (u32)src1==0 fault; dst = (u64)((u32)src0 / (u32)src1) */
  FD_RECOMP_OP_UDIVI32,      /* if (u32)imm==0  fault; dst = (u64)((u32)src0 / (u32)imm)  */
  FD_RECOMP_OP_UREM32,       /* if (u32)src1==0 fault; dst = (u64)((u32)src0 % (u32)src1) */
  FD_RECOMP_OP_UREMI32,      /* if (u32)imm==0  fault; dst = (u64)((u32)src0 % (u32)imm)  */
  FD_RECOMP_OP_OR32,         /* dst = (u64)((u32)src0 | (u32)src1) */
  FD_RECOMP_OP_ORI32,        /* dst = (u64)((u32)src0 | (u32)imm) */
  FD_RECOMP_OP_AND32,        /* dst = (u64)((u32)src0 & (u32)src1) */
  FD_RECOMP_OP_ANDI32,       /* dst = (u64)((u32)src0 & (u32)imm) */
  FD_RECOMP_OP_XOR32,        /* dst = (u64)((u32)src0 ^ (u32)src1) */
  FD_RECOMP_OP_XORI32,       /* dst = (u64)((u32)src0 ^ (u32)imm) */
  FD_RECOMP_OP_SHL32,        /* dst = (u64)((u32)src0 << ((u32)src1 & 31)) */
  FD_RECOMP_OP_SHLI32,       /* dst = (u64)((u32)src0 << ((u32)imm & 31)) */
  FD_RECOMP_OP_SHR32,        /* dst = (u64)((u32)src0 >> ((u32)src1 & 31)) */
  FD_RECOMP_OP_SHRI32,       /* dst = (u64)((u32)src0 >> ((u32)imm & 31)) */
  FD_RECOMP_OP_SAR32,        /* dst = (u64)(u32)((i32)src0 >> ((u32)src1 & 31)) */
  FD_RECOMP_OP_SARI32,       /* dst = (u64)(u32)((i32)src0 >> ((u32)imm & 31)) */
  FD_RECOMP_OP_NEG32,        /* dst = (u64)(u32)(-(u32)src0) */

  /* Endian / width conversions */
  FD_RECOMP_OP_EXT16U,       /* dst = (u64)(u16)src0 */
  FD_RECOMP_OP_EXT32U,       /* dst = (u64)(u32)src0 */
  FD_RECOMP_OP_BSWAP16,      /* dst = (u64)bswap16((u16)src0) */
  FD_RECOMP_OP_BSWAP32,      /* dst = (u64)bswap32((u32)src0) */
  FD_RECOMP_OP_BSWAP64,      /* dst = bswap64(src0) */

  /* Memory operations (flags: bits 0..1 = log2(sz), bit 2 = STACK_FAST) */
  FD_RECOMP_OP_LD,           /* dst = mem[src0 + off] (sz = 1<<log2_sz) */
  FD_RECOMP_OP_ST,           /* mem[dst + off] = src0 */
  FD_RECOMP_OP_STI,          /* mem[dst + off] = imm  */

  /* TB Terminators (always the final op of a TB) */
  FD_RECOMP_OP_GOTO_TB,      /* unconditional branch to ir->exit_pc[0] */
  FD_RECOMP_OP_BRCOND,       /* conditional branch: true->exit_pc[1], false->exit_pc[0] */
  FD_RECOMP_OP_CALL_LOCAL,   /* push shadow frame (pc=imm), r10+=4096, goto exit_pc[0] */
  FD_RECOMP_OP_CALL_SYSCALL, /* invoke static syscall (hash=imm, pc=aux), goto exit_pc[0] */
  FD_RECOMP_OP_CALL_REG,     /* push shadow frame (pc=imm), indirect call to vaddr in src0 */
  FD_RECOMP_OP_EXIT,         /* pop shadow frame or halt (pc=imm) */
  FD_RECOMP_OP_FAULT,        /* mid-TB fault (err=flags, pc=imm, insns=insn_idx) */
  FD_RECOMP_OP_FAULT_BR,     /* branch-billed fault (err=flags, pc=imm): bills full TB CU first */

  FD_RECOMP_OP_CNT
};

/* Branch condition codes (stored in op.flags bits 0..3 for BRCOND) */
enum {
  FD_RECOMP_COND_EQ  = 0,
  FD_RECOMP_COND_GT  = 1,  /* unsigned >  */
  FD_RECOMP_COND_GE  = 2,  /* unsigned >= */
  FD_RECOMP_COND_SET = 3,  /* (a & b) != 0 */
  FD_RECOMP_COND_NE  = 4,
  FD_RECOMP_COND_SGT = 5,  /* signed >  */
  FD_RECOMP_COND_SGE = 6,  /* signed >= */
  FD_RECOMP_COND_LT  = 7,  /* unsigned <  */
  FD_RECOMP_COND_LE  = 8,  /* unsigned <= */
  FD_RECOMP_COND_SLT = 9,  /* signed <  */
  FD_RECOMP_COND_SLE = 10, /* signed <= */
  FD_RECOMP_COND_CNT = 11
};

#define FD_RECOMP_BR_COND_MASK  (0x0FU)
#define FD_RECOMP_BR_FLAG_32    (0x10U) /* JMP32 comparison */
#define FD_RECOMP_BR_FLAG_IMM   (0x20U) /* compare against imm instead of src1 */

/* Memory flags (stored in op.flags for LD/ST/STI) */
#define FD_RECOMP_MEM_SZ_MASK   (0x03U) /* 0=1B, 1=2B, 2=4B, 3=8B */
#define FD_RECOMP_MEM_STACK_FAST (0x04U) /* proven in-frame r10-relative access: [-4096, -sz] */

/* Fault codes carried in op.flags for FAULT / FAULT_BR (compact positive ids
   mapped to FD_VM_ERR_EBPF_* at runtime) */
enum {
  FD_RECOMP_FAULT_NONE = 0,
  FD_RECOMP_FAULT_DIV_ZERO,
  FD_RECOMP_FAULT_INVALID_INSN,
  FD_RECOMP_FAULT_UNSUP_INSN,
  FD_RECOMP_FAULT_EXEC_OVERRUN,
  FD_RECOMP_FAULT_CALL_DEPTH,
  FD_RECOMP_FAULT_CALL_OUTSIDE_TEXT,
  FD_RECOMP_FAULT_EXCEEDED_CU,
  FD_RECOMP_FAULT_ACCESS_VIOLATION,
  FD_RECOMP_FAULT_SYSCALL
};

typedef struct fd_recomp_op {
  uint8_t  opc;
  uint8_t  flags;
  uint8_t  dst;
  uint8_t  src0;
  uint8_t  src1;
  uint8_t  _pad;
  uint16_t insn_idx; /* 1-based instruction index within TB (for exact fault CU) */
  int32_t  off;      /* signed offset for LD/ST/STI (int32 so base+delta folding never truncates) */
  uint64_t imm;      /* immediate operand or fault/call pc */
  uint64_t aux;      /* guest pc for mid-TB fault or syscall pc */
} fd_recomp_op_t;

typedef struct fd_recomp_ir {
  uint64_t    start_pc;
  uint64_t    exit_pc[2];      /* static target PCs (UINT64_MAX if dynamic/none) */
  uint32_t    ic_cnt;          /* total sBPF instruction count (CUs) in TB */
  uint32_t    word_cnt;        /* total 8-byte text words covered by TB */
  uint32_t    op_cnt;          /* number of ops in ops[] */
  uint8_t     has_stack_fast;  /* 1 if any op has FD_RECOMP_MEM_STACK_FAST */
  uint8_t     allow_stack_fast;/* 1 if canonical r10 stack fast-path is permitted */
  fd_recomp_op_t ops[ FD_RECOMP_MAX_OPS ];
} fd_recomp_ir_t;

/* Pure helper predicates for IR analysis and verification */

static inline int
fd_recomp_op_is_terminator( uint8_t opc ) {
  return opc >= FD_RECOMP_OP_GOTO_TB && opc <= FD_RECOMP_OP_FAULT_BR;
}

static inline int
fd_recomp_op_can_fault( uint8_t opc ) {
  switch( opc ) {
  case FD_RECOMP_OP_UDIV64:
  case FD_RECOMP_OP_UDIVI64:
  case FD_RECOMP_OP_UREM64:
  case FD_RECOMP_OP_UREMI64:
  case FD_RECOMP_OP_UDIV32:
  case FD_RECOMP_OP_UDIVI32:
  case FD_RECOMP_OP_UREM32:
  case FD_RECOMP_OP_UREMI32:
  case FD_RECOMP_OP_LD:
  case FD_RECOMP_OP_ST:
  case FD_RECOMP_OP_STI:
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

static inline int
fd_recomp_op_writes_dst( uint8_t opc ) {
  switch( opc ) {
  case FD_RECOMP_OP_NOP:
  case FD_RECOMP_OP_ST:
  case FD_RECOMP_OP_STI:
  case FD_RECOMP_OP_GOTO_TB:
  case FD_RECOMP_OP_BRCOND:
  case FD_RECOMP_OP_CALL_LOCAL:
  case FD_RECOMP_OP_CALL_SYSCALL:
  case FD_RECOMP_OP_CALL_REG:
  case FD_RECOMP_OP_EXIT:
  case FD_RECOMP_OP_FAULT:
  case FD_RECOMP_OP_FAULT_BR:
    return 0;
  default:
    return 1;
  }
}

static inline uint32_t
fd_recomp_op_read_mask( fd_recomp_op_t const * op ) {
  uint32_t m = 0U;
  switch( op->opc ) {
  case FD_RECOMP_OP_NOP:
  case FD_RECOMP_OP_MOVI:
  case FD_RECOMP_OP_GOTO_TB:
  case FD_RECOMP_OP_FAULT:
  case FD_RECOMP_OP_FAULT_BR:
    break;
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
    m |= (1U << op->src0);
    break;
  case FD_RECOMP_OP_STI:
    m |= (1U << op->dst);
    break;
  case FD_RECOMP_OP_ST:
    m |= (1U << op->dst) | (1U << op->src0);
    break;
  case FD_RECOMP_OP_BRCOND:
    m |= (1U << op->src0);
    if( !(op->flags & FD_RECOMP_BR_FLAG_IMM) ) m |= (1U << op->src1);
    break;
  case FD_RECOMP_OP_CALL_LOCAL:
  case FD_RECOMP_OP_CALL_SYSCALL:
  case FD_RECOMP_OP_CALL_REG:
  case FD_RECOMP_OP_EXIT:
    m = (1U << FD_RECOMP_REG_CNT) - 1U; /* all guest regs live across calls/exits */
    break;
  default:
    /* Binary reg-reg ALU */
    m |= (1U << op->src0) | (1U << op->src1);
    break;
  }
  return m;
}

/* Bijective SplitMix64 finalizer for jmp_cache / heat program keys.
   Preserves injectivity and maps non-zero -> non-zero (0 = empty sentinel). */
static inline uint64_t
fd_recomp_mix64_bijective( uint64_t x ) {
  x ^= x >> 30;
  x *= 0xBF58476D1CE4E5B9ULL;
  x ^= x >> 27;
  x *= 0x94D049BB133111EBULL;
  x ^= x >> 31;
  return x;
}

/* Pack revision-based prog_sig: bit 63 = allow_stack_fast, bit 62 = 1 (rev tag). */
static inline uint64_t
fd_recomp_prog_sig_rev( uint64_t prog_rev, int allow_stack_fast ) {
  return (prog_rev & 0x3FFFFFFFFFFFFFFFULL)
       | (1ULL << 62)
       | (allow_stack_fast ? (1ULL << 63) : 0ULL);
}

/* Pack content-hash prog_sig: bit 63 = allow_stack_fast, bit 62 = 0 (content tag), non-zero. */
static inline uint64_t
fd_recomp_prog_sig_from_hash( uint64_t raw_hash, int allow_stack_fast ) {
  uint64_t h = raw_hash & 0x3FFFFFFFFFFFFFFFULL;
  if( !h ) h = 1ULL;
  return h | (allow_stack_fast ? (1ULL << 63) : 0ULL);
}

/* Exact sBPFv3 branch condition evaluator (used by both IR interpreter and optimizer) */

static inline int
fd_recomp_eval_cond( uint8_t flags, uint64_t lhs, uint64_t rhs ) {
  uint8_t cond = flags & FD_RECOMP_BR_COND_MASK;
  if( flags & FD_RECOMP_BR_FLAG_32 ) {
    uint32_t a = (uint32_t)lhs;
    uint32_t b = (uint32_t)rhs;
    switch( cond ) {
    case FD_RECOMP_COND_EQ:  return a == b;
    case FD_RECOMP_COND_GT:  return a >  b;
    case FD_RECOMP_COND_GE:  return a >= b;
    case FD_RECOMP_COND_SET: return (a & b) != 0U;
    case FD_RECOMP_COND_NE:  return a != b;
    case FD_RECOMP_COND_SGT: return (int32_t)a >  (int32_t)b;
    case FD_RECOMP_COND_SGE: return (int32_t)a >= (int32_t)b;
    case FD_RECOMP_COND_LT:  return a <  b;
    case FD_RECOMP_COND_LE:  return a <= b;
    case FD_RECOMP_COND_SLT: return (int32_t)a <  (int32_t)b;
    case FD_RECOMP_COND_SLE: return (int32_t)a <= (int32_t)b;
    default:              return 0;
    }
  } else {
    switch( cond ) {
    case FD_RECOMP_COND_EQ:  return lhs == rhs;
    case FD_RECOMP_COND_GT:  return lhs >  rhs;
    case FD_RECOMP_COND_GE:  return lhs >= rhs;
    case FD_RECOMP_COND_SET: return (lhs & rhs) != 0ULL;
    case FD_RECOMP_COND_NE:  return lhs != rhs;
    case FD_RECOMP_COND_SGT: return (int64_t)lhs >  (int64_t)rhs;
    case FD_RECOMP_COND_SGE: return (int64_t)lhs >= (int64_t)rhs;
    case FD_RECOMP_COND_LT:  return lhs <  rhs;
    case FD_RECOMP_COND_LE:  return lhs <= rhs;
    case FD_RECOMP_COND_SLT: return (int64_t)lhs <  (int64_t)rhs;
    case FD_RECOMP_COND_SLE: return (int64_t)lhs <= (int64_t)rhs;
    default:              return 0;
    }
  }
}

/* Portable byte-swap helpers (no UB, CBMC-friendly) */

static inline uint16_t
fd_recomp_bswap16( uint16_t x ) {
  return (uint16_t)((uint16_t)(x << 8) | (uint16_t)(x >> 8));
}

static inline uint32_t
fd_recomp_bswap32( uint32_t x ) {
  return ((x & 0x000000FFU) << 24) |
         ((x & 0x0000FF00U) <<  8) |
         ((x & 0x00FF0000U) >>  8) |
         ((x & 0xFF000000U) >> 24);
}

static inline uint64_t
fd_recomp_bswap64( uint64_t x ) {
  return ((uint64_t)fd_recomp_bswap32( (uint32_t)x ) << 32) |
          (uint64_t)fd_recomp_bswap32( (uint32_t)(x >> 32) );
}

/* Arithmetic right shift without signed-shift implementation-defined UB */

static inline uint32_t
fd_recomp_sar32( uint32_t x, uint32_t sh ) {
  sh &= 31U;
  if( sh == 0U ) return x;
  uint32_t sign = x >> 31;
  return (x >> sh) | (sign ? (~0U << (32U - sh)) : 0U);
}

static inline uint64_t
fd_recomp_sar64( uint64_t x, uint32_t sh ) {
  sh &= 63U;
  if( sh == 0U ) return x;
  uint64_t sign = x >> 63;
  return (x >> sh) | (sign ? (~0ULL << (64U - sh)) : 0ULL);
}

/* Sign-extend 32-bit unsigned bit pattern to 64-bit unsigned */

static inline uint64_t
fd_recomp_sext32( uint32_t x ) {
  return (x & 0x80000000U) ? (0xFFFFFFFF00000000ULL | (uint64_t)x) : (uint64_t)x;
}

/* Frontend & Optimizer entrypoints */

/* Callback used by sBPFv0 CALL_IMM (0x85) resolution:
   returns  0 -> syscall (imm is syscall hash)
            1 -> valid local call (*out_target_pc set)
           -1 -> invalid call target (FD_RECOMP_FAULT_UNSUP_INSN / sigillbr) */
typedef int (* fd_recomp_v0_call_fn_t)( void const * ctx,
                                     uint32_t     imm,
                                     uint64_t *   out_target_pc );

void
fd_recomp_translate_tb_ex( uint64_t const *    text,
                        uint64_t            text_cnt,
                        uint64_t            start_pc,
                        int                 allow_stack_fast,
                        int                 is_v0,
                        fd_recomp_v0_call_fn_t v0_call_fn,
                        void const *        v0_call_ctx,
                        fd_recomp_ir_t *       ir );

void
fd_recomp_translate_tb( uint64_t const * text,
                     uint64_t         text_cnt,
                     uint64_t         start_pc,
                     int              allow_stack_fast,
                     fd_recomp_ir_t *    ir );

void
fd_recomp_opt_tb( fd_recomp_ir_t * ir );

/* Reference pure-ALU/branch IR step evaluator (for CBMC & unit verification) */

typedef struct fd_recomp_eval_state {
  uint64_t reg[ FD_RECOMP_REG_CNT ];
  uint64_t next_pc;
  uint8_t  fault;       /* FD_RECOMP_FAULT_* */
  uint16_t fault_insns;
  uint64_t fault_pc;
  uint8_t  term_opc;    /* terminating opcode executed */
  /* Last memory op observed (for symbolic memory-op verification) */
  uint8_t  mem_valid;
  uint8_t  mem_is_write;
  uint8_t  mem_sz;
  uint8_t  mem_stack_fast;
  uint64_t mem_vaddr;
  uint64_t mem_val;
} fd_recomp_eval_state_t;

#ifdef FD_RECOMP_EVAL_ABSTRACT_MULDIV
/* Ackermann-faithful congruence oracles for CBMC frontend/backend encoding proofs:
   mul is commutative and bijective in each arg at 0; div & rem are non-commutative
   bijections in each arg, preserving exact div-by-zero fault semantics.
   Real unabstracted arithmetic identities are proved separately in cbmc_idiv_magic.c,
   cbmc_opt_equiv.c (div_pow2), and Lean 4 (OptProof.lean, FrontendProof.lean). */
static inline uint64_t fd_recomp_abs_mul64( uint64_t a, uint64_t b ) {
  return (a + b) ^ (((a & b) << 1) | ((a & b) >> 63)) ^ 0x9E3779B97F4A7C15ULL;
}
static inline uint32_t fd_recomp_abs_mul32( uint32_t a, uint32_t b ) {
  return (a + b) ^ (((a & b) << 1) | ((a & b) >> 31)) ^ 0x9E3779B9U;
}
static inline uint64_t fd_recomp_abs_div64( uint64_t a, uint64_t b ) {
  return (a ^ 0x123456789ABCDEF0ULL) - ((b << 7) | (b >> 57));
}
static inline uint32_t fd_recomp_abs_div32( uint32_t a, uint32_t b ) {
  return (a ^ 0x12345678U) - ((b << 7) | (b >> 25));
}
static inline uint64_t fd_recomp_abs_rem64( uint64_t a, uint64_t b ) {
  return ((a << 13) | (a >> 51)) ^ (b + 0xFEDCBA9876543210ULL);
}
static inline uint32_t fd_recomp_abs_rem32( uint32_t a, uint32_t b ) {
  return ((a << 13) | (a >> 19)) ^ (b + 0xFEDCBA98U);
}
#endif

static inline void
fd_recomp_ir_eval_op( fd_recomp_ir_t const *   ir,
                   fd_recomp_op_t const *   op,
                   fd_recomp_eval_state_t * st,
                   uint64_t              mem_load_val ) {
  if( st->fault ) return;
  uint64_t * r = st->reg;
  switch( op->opc ) {
  case FD_RECOMP_OP_NOP: break;
  case FD_RECOMP_OP_MOVI:  r[ op->dst ] = op->imm; break;
  case FD_RECOMP_OP_MOV:   r[ op->dst ] = r[ op->src0 ]; break;
  case FD_RECOMP_OP_MOV32: r[ op->dst ] = (uint64_t)(uint32_t)r[ op->src0 ]; break;

  case FD_RECOMP_OP_ADD64:  r[ op->dst ] = r[ op->src0 ] + r[ op->src1 ]; break;
  case FD_RECOMP_OP_ADDI64: r[ op->dst ] = r[ op->src0 ] + op->imm; break;
  case FD_RECOMP_OP_SUB64:  r[ op->dst ] = r[ op->src0 ] - r[ op->src1 ]; break;
  case FD_RECOMP_OP_SUBI64: r[ op->dst ] = r[ op->src0 ] - op->imm; break;
#ifdef FD_RECOMP_EVAL_ASSERT_NO_MULDIV
  case FD_RECOMP_OP_MUL64:
  case FD_RECOMP_OP_MULI64:
  case FD_RECOMP_OP_UDIV64:
  case FD_RECOMP_OP_UDIVI64:
  case FD_RECOMP_OP_UREM64:
  case FD_RECOMP_OP_UREMI64:
    __CPROVER_assert( 0, "unexpected 64-bit mul/div/rem op" );
    break;
#elif defined(FD_RECOMP_EVAL_ABSTRACT_MULDIV)
  case FD_RECOMP_OP_MUL64:  r[ op->dst ] = fd_recomp_abs_mul64( r[ op->src0 ], r[ op->src1 ] ); break;
  case FD_RECOMP_OP_MULI64: r[ op->dst ] = fd_recomp_abs_mul64( r[ op->src0 ], op->imm ); break;
  case FD_RECOMP_OP_UDIV64:
    if( r[ op->src1 ] == 0ULL ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = op->insn_idx; st->fault_pc = op->aux; return; }
    r[ op->dst ] = fd_recomp_abs_div64( r[ op->src0 ], r[ op->src1 ] );
    break;
  case FD_RECOMP_OP_UDIVI64:
    if( op->imm == 0ULL ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = op->insn_idx; st->fault_pc = op->aux; return; }
    r[ op->dst ] = fd_recomp_abs_div64( r[ op->src0 ], op->imm );
    break;
  case FD_RECOMP_OP_UREM64:
    if( r[ op->src1 ] == 0ULL ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = op->insn_idx; st->fault_pc = op->aux; return; }
    r[ op->dst ] = fd_recomp_abs_rem64( r[ op->src0 ], r[ op->src1 ] );
    break;
  case FD_RECOMP_OP_UREMI64:
    if( op->imm == 0ULL ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = op->insn_idx; st->fault_pc = op->aux; return; }
    r[ op->dst ] = fd_recomp_abs_rem64( r[ op->src0 ], op->imm );
    break;
#else
  case FD_RECOMP_OP_MUL64:  r[ op->dst ] = r[ op->src0 ] * r[ op->src1 ]; break;
  case FD_RECOMP_OP_MULI64: r[ op->dst ] = r[ op->src0 ] * op->imm; break;
  case FD_RECOMP_OP_UDIV64:
    if( r[ op->src1 ] == 0ULL ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = op->insn_idx; st->fault_pc = op->aux; return; }
    r[ op->dst ] = r[ op->src0 ] / r[ op->src1 ];
    break;
  case FD_RECOMP_OP_UDIVI64:
    if( op->imm == 0ULL ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = op->insn_idx; st->fault_pc = op->aux; return; }
    r[ op->dst ] = r[ op->src0 ] / op->imm;
    break;
  case FD_RECOMP_OP_UREM64:
    if( r[ op->src1 ] == 0ULL ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = op->insn_idx; st->fault_pc = op->aux; return; }
    r[ op->dst ] = r[ op->src0 ] % r[ op->src1 ];
    break;
  case FD_RECOMP_OP_UREMI64:
    if( op->imm == 0ULL ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = op->insn_idx; st->fault_pc = op->aux; return; }
    r[ op->dst ] = r[ op->src0 ] % op->imm;
    break;
#endif
  case FD_RECOMP_OP_OR64:   r[ op->dst ] = r[ op->src0 ] | r[ op->src1 ]; break;
  case FD_RECOMP_OP_ORI64:  r[ op->dst ] = r[ op->src0 ] | op->imm; break;
  case FD_RECOMP_OP_AND64:  r[ op->dst ] = r[ op->src0 ] & r[ op->src1 ]; break;
  case FD_RECOMP_OP_ANDI64: r[ op->dst ] = r[ op->src0 ] & op->imm; break;
  case FD_RECOMP_OP_XOR64:  r[ op->dst ] = r[ op->src0 ] ^ r[ op->src1 ]; break;
  case FD_RECOMP_OP_XORI64: r[ op->dst ] = r[ op->src0 ] ^ op->imm; break;
  case FD_RECOMP_OP_SHL64:  r[ op->dst ] = r[ op->src0 ] << (r[ op->src1 ] & 63U); break;
  case FD_RECOMP_OP_SHLI64: r[ op->dst ] = r[ op->src0 ] << (op->imm & 63U); break;
  case FD_RECOMP_OP_SHR64:  r[ op->dst ] = r[ op->src0 ] >> (r[ op->src1 ] & 63U); break;
  case FD_RECOMP_OP_SHRI64: r[ op->dst ] = r[ op->src0 ] >> (op->imm & 63U); break;
  case FD_RECOMP_OP_SAR64:  r[ op->dst ] = fd_recomp_sar64( r[ op->src0 ], (uint32_t)r[ op->src1 ] ); break;
  case FD_RECOMP_OP_SARI64: r[ op->dst ] = fd_recomp_sar64( r[ op->src0 ], (uint32_t)op->imm ); break;
  case FD_RECOMP_OP_NEG64:  r[ op->dst ] = (uint64_t)(0ULL - r[ op->src0 ]); break;

  case FD_RECOMP_OP_ADD32_SEXT:  r[ op->dst ] = fd_recomp_sext32( (uint32_t)r[ op->src0 ] + (uint32_t)r[ op->src1 ] ); break;
  case FD_RECOMP_OP_ADDI32_SEXT: r[ op->dst ] = fd_recomp_sext32( (uint32_t)r[ op->src0 ] + (uint32_t)op->imm ); break;
  case FD_RECOMP_OP_SUB32_SEXT:  r[ op->dst ] = fd_recomp_sext32( (uint32_t)r[ op->src0 ] - (uint32_t)r[ op->src1 ] ); break;
  case FD_RECOMP_OP_SUBI32_SEXT: r[ op->dst ] = fd_recomp_sext32( (uint32_t)r[ op->src0 ] - (uint32_t)op->imm ); break;
#ifdef FD_RECOMP_EVAL_ASSERT_NO_MULDIV
  case FD_RECOMP_OP_MUL32_SEXT:
  case FD_RECOMP_OP_MULI32_SEXT:
  case FD_RECOMP_OP_UDIV32:
  case FD_RECOMP_OP_UDIVI32:
  case FD_RECOMP_OP_UREM32:
  case FD_RECOMP_OP_UREMI32:
    __CPROVER_assert( 0, "unexpected 32-bit mul/div/rem op" );
    break;
#elif defined(FD_RECOMP_EVAL_ABSTRACT_MULDIV)
  case FD_RECOMP_OP_MUL32_SEXT:  r[ op->dst ] = fd_recomp_sext32( fd_recomp_abs_mul32( (uint32_t)r[ op->src0 ], (uint32_t)r[ op->src1 ] ) ); break;
  case FD_RECOMP_OP_MULI32_SEXT: r[ op->dst ] = fd_recomp_sext32( fd_recomp_abs_mul32( (uint32_t)r[ op->src0 ], (uint32_t)op->imm ) ); break;
  case FD_RECOMP_OP_UDIV32:
    if( (uint32_t)r[ op->src1 ] == 0U ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = op->insn_idx; st->fault_pc = op->aux; return; }
    r[ op->dst ] = (uint64_t)fd_recomp_abs_div32( (uint32_t)r[ op->src0 ], (uint32_t)r[ op->src1 ] );
    break;
  case FD_RECOMP_OP_UDIVI32:
    if( (uint32_t)op->imm == 0U ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = op->insn_idx; st->fault_pc = op->aux; return; }
    r[ op->dst ] = (uint64_t)fd_recomp_abs_div32( (uint32_t)r[ op->src0 ], (uint32_t)op->imm );
    break;
  case FD_RECOMP_OP_UREM32:
    if( (uint32_t)r[ op->src1 ] == 0U ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = op->insn_idx; st->fault_pc = op->aux; return; }
    r[ op->dst ] = (uint64_t)fd_recomp_abs_rem32( (uint32_t)r[ op->src0 ], (uint32_t)r[ op->src1 ] );
    break;
  case FD_RECOMP_OP_UREMI32:
    if( (uint32_t)op->imm == 0U ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = op->insn_idx; st->fault_pc = op->aux; return; }
    r[ op->dst ] = (uint64_t)fd_recomp_abs_rem32( (uint32_t)r[ op->src0 ], (uint32_t)op->imm );
    break;
#else
  case FD_RECOMP_OP_MUL32_SEXT:  r[ op->dst ] = fd_recomp_sext32( (uint32_t)r[ op->src0 ] * (uint32_t)r[ op->src1 ] ); break;
  case FD_RECOMP_OP_MULI32_SEXT: r[ op->dst ] = fd_recomp_sext32( (uint32_t)r[ op->src0 ] * (uint32_t)op->imm ); break;
  case FD_RECOMP_OP_UDIV32:
    if( (uint32_t)r[ op->src1 ] == 0U ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = op->insn_idx; st->fault_pc = op->aux; return; }
    r[ op->dst ] = (uint64_t)((uint32_t)r[ op->src0 ] / (uint32_t)r[ op->src1 ]);
    break;
  case FD_RECOMP_OP_UDIVI32:
    if( (uint32_t)op->imm == 0U ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = op->insn_idx; st->fault_pc = op->aux; return; }
    r[ op->dst ] = (uint64_t)((uint32_t)r[ op->src0 ] / (uint32_t)op->imm);
    break;
  case FD_RECOMP_OP_UREM32:
    if( (uint32_t)r[ op->src1 ] == 0U ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = op->insn_idx; st->fault_pc = op->aux; return; }
    r[ op->dst ] = (uint64_t)((uint32_t)r[ op->src0 ] % (uint32_t)r[ op->src1 ]);
    break;
  case FD_RECOMP_OP_UREMI32:
    if( (uint32_t)op->imm == 0U ) { st->fault = FD_RECOMP_FAULT_DIV_ZERO; st->fault_insns = op->insn_idx; st->fault_pc = op->aux; return; }
    r[ op->dst ] = (uint64_t)((uint32_t)r[ op->src0 ] % (uint32_t)op->imm);
    break;
#endif
  case FD_RECOMP_OP_OR32:   r[ op->dst ] = (uint64_t)((uint32_t)r[ op->src0 ] | (uint32_t)r[ op->src1 ]); break;
  case FD_RECOMP_OP_ORI32:  r[ op->dst ] = (uint64_t)((uint32_t)r[ op->src0 ] | (uint32_t)op->imm); break;
  case FD_RECOMP_OP_AND32:  r[ op->dst ] = (uint64_t)((uint32_t)r[ op->src0 ] & (uint32_t)r[ op->src1 ]); break;
  case FD_RECOMP_OP_ANDI32: r[ op->dst ] = (uint64_t)((uint32_t)r[ op->src0 ] & (uint32_t)op->imm); break;
  case FD_RECOMP_OP_XOR32:  r[ op->dst ] = (uint64_t)((uint32_t)r[ op->src0 ] ^ (uint32_t)r[ op->src1 ]); break;
  case FD_RECOMP_OP_XORI32: r[ op->dst ] = (uint64_t)((uint32_t)r[ op->src0 ] ^ (uint32_t)op->imm); break;
  case FD_RECOMP_OP_SHL32:  r[ op->dst ] = (uint64_t)((uint32_t)r[ op->src0 ] << ((uint32_t)r[ op->src1 ] & 31U)); break;
  case FD_RECOMP_OP_SHLI32: r[ op->dst ] = (uint64_t)((uint32_t)r[ op->src0 ] << ((uint32_t)op->imm & 31U)); break;
  case FD_RECOMP_OP_SHR32:  r[ op->dst ] = (uint64_t)((uint32_t)r[ op->src0 ] >> ((uint32_t)r[ op->src1 ] & 31U)); break;
  case FD_RECOMP_OP_SHRI32: r[ op->dst ] = (uint64_t)((uint32_t)r[ op->src0 ] >> ((uint32_t)op->imm & 31U)); break;
  case FD_RECOMP_OP_SAR32:  r[ op->dst ] = (uint64_t)fd_recomp_sar32( (uint32_t)r[ op->src0 ], (uint32_t)r[ op->src1 ] ); break;
  case FD_RECOMP_OP_SARI32: r[ op->dst ] = (uint64_t)fd_recomp_sar32( (uint32_t)r[ op->src0 ], (uint32_t)op->imm ); break;
  case FD_RECOMP_OP_NEG32:  r[ op->dst ] = (uint64_t)(uint32_t)(0U - (uint32_t)r[ op->src0 ]); break;

  case FD_RECOMP_OP_EXT16U:  r[ op->dst ] = (uint64_t)(uint16_t)r[ op->src0 ]; break;
  case FD_RECOMP_OP_EXT32U:  r[ op->dst ] = (uint64_t)(uint32_t)r[ op->src0 ]; break;
  case FD_RECOMP_OP_BSWAP16: r[ op->dst ] = (uint64_t)fd_recomp_bswap16( (uint16_t)r[ op->src0 ] ); break;
  case FD_RECOMP_OP_BSWAP32: r[ op->dst ] = (uint64_t)fd_recomp_bswap32( (uint32_t)r[ op->src0 ] ); break;
  case FD_RECOMP_OP_BSWAP64: r[ op->dst ] = fd_recomp_bswap64( r[ op->src0 ] ); break;

  case FD_RECOMP_OP_LD: {
    uint8_t sz = (uint8_t)(1U << (op->flags & FD_RECOMP_MEM_SZ_MASK));
    st->mem_valid      = 1U;
    st->mem_is_write   = 0U;
    st->mem_sz         = sz;
    st->mem_stack_fast = (uint8_t)((op->flags & FD_RECOMP_MEM_STACK_FAST) != 0U);
    st->mem_vaddr      = r[ op->src0 ] + (uint64_t)(int64_t)op->off;
    uint64_t mask      = (sz == 8U) ? ~0ULL : ((1ULL << (sz * 8U)) - 1ULL);
    r[ op->dst ]       = mem_load_val & mask;
    break;
  }
  case FD_RECOMP_OP_ST: {
    uint8_t sz = (uint8_t)(1U << (op->flags & FD_RECOMP_MEM_SZ_MASK));
    st->mem_valid      = 1U;
    st->mem_is_write   = 1U;
    st->mem_sz         = sz;
    st->mem_stack_fast = (uint8_t)((op->flags & FD_RECOMP_MEM_STACK_FAST) != 0U);
    st->mem_vaddr      = r[ op->dst ] + (uint64_t)(int64_t)op->off;
    uint64_t mask      = (sz == 8U) ? ~0ULL : ((1ULL << (sz * 8U)) - 1ULL);
    st->mem_val        = r[ op->src0 ] & mask;
    break;
  }
  case FD_RECOMP_OP_STI: {
    uint8_t sz = (uint8_t)(1U << (op->flags & FD_RECOMP_MEM_SZ_MASK));
    st->mem_valid      = 1U;
    st->mem_is_write   = 1U;
    st->mem_sz         = sz;
    st->mem_stack_fast = (uint8_t)((op->flags & FD_RECOMP_MEM_STACK_FAST) != 0U);
    st->mem_vaddr      = r[ op->dst ] + (uint64_t)(int64_t)op->off;
    uint64_t mask      = (sz == 8U) ? ~0ULL : ((1ULL << (sz * 8U)) - 1ULL);
    st->mem_val        = op->imm & mask;
    break;
  }

  case FD_RECOMP_OP_GOTO_TB:
    st->term_opc = op->opc;
    st->next_pc  = ir->exit_pc[0];
    break;
  case FD_RECOMP_OP_BRCOND: {
    uint64_t rhs = (op->flags & FD_RECOMP_BR_FLAG_IMM) ? op->imm : r[ op->src1 ];
    int taken    = fd_recomp_eval_cond( op->flags, r[ op->src0 ], rhs );
    st->term_opc = op->opc;
    st->next_pc  = taken ? ir->exit_pc[1] : ir->exit_pc[0];
    break;
  }
  case FD_RECOMP_OP_CALL_LOCAL:
  case FD_RECOMP_OP_CALL_SYSCALL:
  case FD_RECOMP_OP_CALL_REG:
  case FD_RECOMP_OP_EXIT:
    st->term_opc = op->opc;
    st->next_pc  = ir->exit_pc[0];
    break;
  case FD_RECOMP_OP_FAULT:
  case FD_RECOMP_OP_FAULT_BR:
    st->term_opc    = op->opc;
    st->fault       = op->flags;
    st->fault_insns = op->insn_idx;
    st->fault_pc    = op->imm;
    break;
  default:
    st->fault = FD_RECOMP_FAULT_UNSUP_INSN;
    break;
  }
}

#endif /* HEADER_fd_src_flamenco_vm_recomp_fd_recomp_ir_h */
