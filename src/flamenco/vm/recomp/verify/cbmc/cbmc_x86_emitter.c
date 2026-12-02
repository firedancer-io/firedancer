/* CBMC Formal Verification Harness 4:
   Independent x86_64 machine-code binary decoder & architectural CPU
   semantics verifier for our ACTUAL C backend fd_recomp_x86_emit_pure_op()
   and memory operand encoders!

   Proves that the ACTUAL raw x86_64 bytes emitted by fd_recomp_x86.c
   decode cleanly, never overflow, preserve vm/cu/rsp, and produce
   bit-exact identical results in all 11 guest registers r0..r10 as
   fd_recomp_ir_eval_op() for ALL 64-bit inputs and ALL guest register
   combinations (including r3/rcx shift aliasing and r12/r13 encoding)! */

#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "../../fd_recomp_x86.h"
#include "../../fd_recomp_x86.c"

extern uint64_t nondet_u64( void );
extern uint8_t  nondet_u8( void );
extern int32_t  nondet_i32( void );

typedef struct x86_cpu {
  uint64_t gpr[16];
} x86_cpu_t;

static inline uint32_t
rd_u32( uint8_t const * p ) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t
rd_u64( uint8_t const * p ) {
  return (uint64_t)rd_u32( p ) | ((uint64_t)rd_u32( p + 4 ) << 32);
}

static uint64_t
eval_alu( uint8_t ext, int w, uint64_t a, uint64_t b ) {
  if( w ) {
    switch( ext ) {
    case 0: return a + b;
    case 1: return a | b;
    case 4: return a & b;
    case 5: return a - b;
    case 6: return a ^ b;
    default: assert( 0 ); return 0;
    }
  } else {
    uint32_t a32 = (uint32_t)a, b32 = (uint32_t)b;
    switch( ext ) {
    case 0: return (uint64_t)(a32 + b32);
    case 1: return (uint64_t)(a32 | b32);
    case 4: return (uint64_t)(a32 & b32);
    case 5: return (uint64_t)(a32 - b32);
    case 6: return (uint64_t)(a32 ^ b32);
    default: assert( 0 ); return 0;
    }
  }
}

static uint64_t
eval_shift( uint8_t ext, int w, uint64_t a, uint8_t cnt ) {
  if( w ) {
    cnt &= 63U;
    switch( ext ) {
    case 4: return a << cnt;
    case 5: return a >> cnt;
    case 7: return fd_recomp_sar64( a, cnt );
    default: assert( 0 ); return 0;
    }
  } else {
    cnt &= 31U;
    uint32_t a32 = (uint32_t)a;
    switch( ext ) {
    case 4: return (uint64_t)(uint32_t)(a32 << cnt);
    case 5: return (uint64_t)(uint32_t)(a32 >> cnt);
    case 7: return (uint64_t)fd_recomp_sar32( a32, cnt );
    default: assert( 0 ); return 0;
    }
  }
}

/* Decode and execute ONE x86_64 instruction from buf[pos..len).
   Returns new pos.  Asserts valid encoding on every byte!
   When allow_mul == 0, asserting against IMUL/MUL opcodes lets CBMC prove
   no multiplier is emitted and avoid bit-blasting dead 64/128-bit multipliers. */
static uint32_t
x86_decode_exec_one( uint8_t const * buf, uint32_t pos, uint32_t len, x86_cpu_t * cpu, int allow_mul ) {
  assert( pos < len );
  int has_66 = 0;
  if( buf[pos] == 0x66U ) { has_66 = 1; pos++; assert( pos < len ); }

  int rex_w = 0, rex_r = 0, rex_x = 0, rex_b = 0;
  if( (buf[pos] & 0xF0U) == 0x40U ) {
    uint8_t rex = buf[pos++];
    rex_w = (rex >> 3) & 1;
    rex_r = (rex >> 2) & 1;
    rex_x = (rex >> 1) & 1;
    rex_b = (rex >> 0) & 1;
    assert( pos < len );
  }

  uint8_t op = buf[pos++];

  /* MOV r32/r64, imm32/imm64 (B8+r) */
  if( (op & 0xF8U) == 0xB8U ) {
    uint8_t rd = (uint8_t)((rex_b << 3) | (op & 7U));
    if( rex_w ) {
      assert( pos + 8U <= len );
      cpu->gpr[rd] = rd_u64( buf + pos );
      return pos + 8U;
    } else {
      assert( pos + 4U <= len );
      cpu->gpr[rd] = (uint64_t)rd_u32( buf + pos );
      return pos + 4U;
    }
  }

  /* 0F two-byte opcodes */
  if( op == 0x0FU ) {
    assert( pos < len );
    uint8_t op2 = buf[pos++];
    /* BSWAP (0F C8+r) */
    if( (op2 & 0xF8U) == 0xC8U ) {
      uint8_t rd = (uint8_t)((rex_b << 3) | (op2 & 7U));
      if( rex_w ) cpu->gpr[rd] = fd_recomp_bswap64( cpu->gpr[rd] );
      else        cpu->gpr[rd] = (uint64_t)fd_recomp_bswap32( (uint32_t)cpu->gpr[rd] );
      return pos;
    }
    /* IMUL r, r (0F AF /r) */
    if( op2 == 0xAFU ) {
      assert( allow_mul );
      assert( pos < len );
      uint8_t modrm = buf[pos++];
      assert( (modrm >> 6) == 3U );
      uint8_t reg = (uint8_t)((rex_r << 3) | ((modrm >> 3) & 7U));
      uint8_t rm  = (uint8_t)((rex_b << 3) | (modrm & 7U));
      if( allow_mul ) {
#ifdef FD_RECOMP_EVAL_ABSTRACT_MULDIV
        if( rex_w ) cpu->gpr[reg] = fd_recomp_abs_mul64( cpu->gpr[reg], cpu->gpr[rm] );
        else        cpu->gpr[reg] = (uint64_t)fd_recomp_abs_mul32( (uint32_t)cpu->gpr[reg], (uint32_t)cpu->gpr[rm] );
#else
        if( rex_w ) cpu->gpr[reg] = cpu->gpr[reg] * cpu->gpr[rm];
        else        cpu->gpr[reg] = (uint64_t)((uint32_t)cpu->gpr[reg] * (uint32_t)cpu->gpr[rm]);
#endif
      }
      return pos;
    }
    /* MOVZX r32, r16 (0F B7 /r) */
    if( op2 == 0xB7U ) {
      assert( pos < len );
      uint8_t modrm = buf[pos++];
      assert( (modrm >> 6) == 3U );
      uint8_t reg = (uint8_t)((rex_r << 3) | ((modrm >> 3) & 7U));
      uint8_t rm  = (uint8_t)((rex_b << 3) | (modrm & 7U));
      cpu->gpr[reg] = (uint64_t)(uint16_t)cpu->gpr[rm];
      return pos;
    }
    assert( 0 );
    return pos;
  }

  /* MOV r/m, r (89 /r) */
  if( op == 0x89U ) {
    assert( pos < len );
    uint8_t modrm = buf[pos++];
    uint8_t mod = modrm >> 6;
    uint8_t reg = (uint8_t)((rex_r << 3) | ((modrm >> 3) & 7U));
    uint8_t rm  = (uint8_t)((rex_b << 3) | (modrm & 7U));
    assert( mod == 3U );
    cpu->gpr[rm] = rex_w ? cpu->gpr[reg] : (uint64_t)(uint32_t)cpu->gpr[reg];
    return pos;
  }

  /* MOV r64, sign-ext imm32 (C7 /0 imm32) */
  if( op == 0xC7U ) {
    assert( pos < len );
    uint8_t modrm = buf[pos++];
    assert( (modrm >> 6) == 3U && ((modrm >> 3) & 7U) == 0U );
    uint8_t rm = (uint8_t)((rex_b << 3) | (modrm & 7U));
    assert( pos + 4U <= len );
    uint32_t imm = rd_u32( buf + pos ); pos += 4U;
    cpu->gpr[rm] = rex_w ? fd_recomp_sext32( imm ) : (uint64_t)imm;
    return pos;
  }

  /* MOVSXD r64, r32 (63 /r) */
  if( op == 0x63U ) {
    assert( rex_w && pos < len );
    uint8_t modrm = buf[pos++];
    assert( (modrm >> 6) == 3U );
    uint8_t reg = (uint8_t)((rex_r << 3) | ((modrm >> 3) & 7U));
    uint8_t rm  = (uint8_t)((rex_b << 3) | (modrm & 7U));
    cpu->gpr[reg] = fd_recomp_sext32( (uint32_t)cpu->gpr[rm] );
    return pos;
  }

  /* LEA r64, [base + disp] or [base + index*scale + disp] (8D /r) */
  if( op == 0x8DU ) {
    assert( rex_w && pos < len );
    uint8_t modrm = buf[pos++];
    uint8_t mod = modrm >> 6;
    assert( mod != 3U );
    uint8_t reg = (uint8_t)((rex_r << 3) | ((modrm >> 3) & 7U));
    uint8_t rm_lo = modrm & 7U;
    uint64_t addr = 0ULL;
    if( rm_lo == 4U ) {
      assert( pos < len );
      uint8_t sib = buf[pos++];
      uint8_t sc   = sib >> 6;
      uint8_t idx  = (uint8_t)((rex_x << 3) | ((sib >> 3) & 7U));
      uint8_t base = (uint8_t)((rex_b << 3) | (sib & 7U));
      addr = cpu->gpr[base];
      if( idx != X86_RSP ) addr += cpu->gpr[idx] << sc;
    } else {
      uint8_t base = (uint8_t)((rex_b << 3) | rm_lo);
      /* Verify rbp/r13 never emitted with mod==0 (which would be RIP-relative!) */
      assert( !(mod == 0U && (base & 7U) == 5U) );
      addr = cpu->gpr[base];
    }
    int32_t disp = 0;
    if( mod == 1U ) { assert( pos < len ); disp = (int32_t)(int8_t)buf[pos++]; }
    else if( mod == 2U ) { assert( pos + 4U <= len ); disp = (int32_t)rd_u32( buf + pos ); pos += 4U; }
    cpu->gpr[reg] = addr + (uint64_t)(int64_t)disp;
    return pos;
  }

  /* Standard ALU r, r: 01(ADD), 09(OR), 21(AND), 29(SUB), 31(XOR) */
  if( op == 0x01U || op == 0x09U || op == 0x21U || op == 0x29U || op == 0x31U ) {
    assert( pos < len );
    uint8_t modrm = buf[pos++];
    assert( (modrm >> 6) == 3U );
    uint8_t reg = (uint8_t)((rex_r << 3) | ((modrm >> 3) & 7U));
    uint8_t rm  = (uint8_t)((rex_b << 3) | (modrm & 7U));
    cpu->gpr[rm] = eval_alu( op >> 3, rex_w, cpu->gpr[rm], cpu->gpr[reg] );
    return pos;
  }

  /* Standard ALU r, imm8/imm32 (83 /ext imm8, 81 /ext imm32) */
  if( op == 0x83U || op == 0x81U ) {
    assert( pos < len );
    uint8_t modrm = buf[pos++];
    assert( (modrm >> 6) == 3U );
    uint8_t ext = (modrm >> 3) & 7U;
    uint8_t rm  = (uint8_t)((rex_b << 3) | (modrm & 7U));
    uint64_t imm;
    if( op == 0x83U ) { assert( pos < len ); imm = (uint64_t)(int64_t)(int8_t)buf[pos++]; }
    else              { assert( pos + 4U <= len ); imm = fd_recomp_sext32( rd_u32( buf + pos ) ); pos += 4U; }
    cpu->gpr[rm] = eval_alu( ext, rex_w, cpu->gpr[rm], imm );
    return pos;
  }

  /* IMUL r, r, imm8/imm32 (6B /r imm8, 69 /r imm32) */
  if( op == 0x6BU || op == 0x69U ) {
    assert( allow_mul );
    assert( pos < len );
    uint8_t modrm = buf[pos++];
    assert( (modrm >> 6) == 3U );
    uint8_t reg = (uint8_t)((rex_r << 3) | ((modrm >> 3) & 7U));
    uint8_t rm  = (uint8_t)((rex_b << 3) | (modrm & 7U));
    uint64_t imm;
    if( op == 0x6BU ) { assert( pos < len ); imm = (uint64_t)(int64_t)(int8_t)buf[pos++]; }
    else              { assert( pos + 4U <= len ); imm = fd_recomp_sext32( rd_u32( buf + pos ) ); pos += 4U; }
    if( allow_mul ) {
#ifdef FD_RECOMP_EVAL_ABSTRACT_MULDIV
      if( rex_w ) cpu->gpr[reg] = fd_recomp_abs_mul64( cpu->gpr[rm], imm );
      else        cpu->gpr[reg] = (uint64_t)fd_recomp_abs_mul32( (uint32_t)cpu->gpr[rm], (uint32_t)imm );
#else
      if( rex_w ) cpu->gpr[reg] = cpu->gpr[rm] * imm;
      else        cpu->gpr[reg] = (uint64_t)((uint32_t)cpu->gpr[rm] * (uint32_t)imm);
#endif
    }
    return pos;
  }

  /* Shifts & ROL16: C1 /ext imm8, D1 /ext (1), D3 /ext (CL) */
  if( op == 0xC1U || op == 0xD1U || op == 0xD3U ) {
    assert( pos < len );
    uint8_t modrm = buf[pos++];
    assert( (modrm >> 6) == 3U );
    uint8_t ext = (modrm >> 3) & 7U;
    uint8_t rm  = (uint8_t)((rex_b << 3) | (modrm & 7U));
    uint8_t cnt;
    if( op == 0xC1U ) { assert( pos < len ); cnt = buf[pos++]; }
    else if( op == 0xD1U ) cnt = 1U;
    else cnt = (uint8_t)cpu->gpr[X86_RCX];

    if( has_66 && ext == 0U ) {
      /* ROL r16, imm8 (preserves upper 48 bits!) */
      uint16_t lo = (uint16_t)cpu->gpr[rm];
      uint8_t  c  = cnt & 15U;
      uint16_t r16 = c ? (uint16_t)((uint16_t)(lo << c) | (uint16_t)(lo >> (16U - c))) : lo;
      cpu->gpr[rm] = (cpu->gpr[rm] & ~0xFFFFULL) | (uint64_t)r16;
      return pos;
    }
    cpu->gpr[rm] = eval_shift( ext, rex_w, cpu->gpr[rm], cnt );
    return pos;
  }

  /* Group 3: F7 /3 (NEG), F7 /4 (MUL) */
  if( op == 0xF7U ) {
    assert( pos < len );
    uint8_t modrm = buf[pos++];
    assert( (modrm >> 6) == 3U );
    uint8_t ext = (modrm >> 3) & 7U;
    uint8_t rm  = (uint8_t)((rex_b << 3) | (modrm & 7U));
    if( ext == 3U ) {
      if( rex_w ) cpu->gpr[rm] = 0ULL - cpu->gpr[rm];
      else        cpu->gpr[rm] = (uint64_t)(uint32_t)(0U - (uint32_t)cpu->gpr[rm]);
      return pos;
    }
    if( ext == 4U ) {
      assert( allow_mul && rex_w );
      if( allow_mul ) {
        unsigned __int128 prod = (unsigned __int128)cpu->gpr[X86_RAX] * (unsigned __int128)cpu->gpr[rm];
        cpu->gpr[X86_RAX] = (uint64_t)prod;
        cpu->gpr[X86_RDX] = (uint64_t)(prod >> 64);
      }
      return pos;
    }
    assert( 0 );
    return pos;
  }

  assert( 0 );
  return pos;
}

static void
verify_x86_op_range( uint8_t opc, int max_steps, int allow_mul ) {
  fd_recomp_op_t op = { 0 };
  uint8_t dst  = nondet_u8();
  uint8_t src0 = nondet_u8();
  uint8_t src1 = nondet_u8();
  __CPROVER_assume( dst < FD_RECOMP_REG_CNT && src0 < FD_RECOMP_REG_CNT && src1 < FD_RECOMP_REG_CNT );

  op.opc  = opc;
  op.dst  = dst;
  op.src0 = src0;
  op.src1 = src1;
  op.imm  = nondet_u64();

  uint8_t code[ 24 ];
  fd_recomp_emit_t e = { .buf = code, .pos = 0U, .cap = sizeof(code), .overflow = 0 };
  fd_recomp_x86_emit_pure_op( &e, &op );
  assert( !e.overflow );

  fd_recomp_ir_t dummy_ir = { 0 };
  fd_recomp_eval_state_t st_ir = { 0 };
  x86_cpu_t cpu = { 0 };

  for( uint8_t i = 0U; i < FD_RECOMP_REG_CNT; i++ ) {
    uint64_t v = nondet_u64();
    st_ir.reg[i] = v;
    cpu.gpr[ fd_recomp_x86_reg_map[i] ] = v;
  }
  uint64_t vm_ptr = nondet_u64();
  uint64_t cu_val = nondet_u64();
  uint64_t sp_val = nondet_u64();
  cpu.gpr[ X86_REG_VM ] = vm_ptr;
  cpu.gpr[ X86_REG_CU ] = cu_val;
  cpu.gpr[ X86_RSP ]    = sp_val;

  fd_recomp_ir_eval_op( &dummy_ir, &op, &st_ir, 0ULL );

  uint32_t pc = 0U;
  for( int step = 0; step < max_steps && pc < e.pos; step++ ) {
    pc = x86_decode_exec_one( code, pc, e.pos, &cpu, allow_mul );
  }
  assert( pc == e.pos );

  uint8_t probe_r = nondet_u8();
  __CPROVER_assume( probe_r < FD_RECOMP_REG_CNT );
  assert( cpu.gpr[ fd_recomp_x86_reg_map[probe_r] ] == st_ir.reg[probe_r] );
  assert( cpu.gpr[ X86_REG_VM ] == vm_ptr );
  assert( cpu.gpr[ X86_REG_CU ] == cu_val );
  assert( cpu.gpr[ X86_RSP ]    == sp_val );
}

#ifndef CBMC_X86_OPC
#define CBMC_X86_OPC FD_RECOMP_OP_ADD64
#endif
#ifndef CBMC_X86_STEPS
#define CBMC_X86_STEPS 4
#endif
#ifndef CBMC_X86_MUL
#define CBMC_X86_MUL 0
#endif

void cbmc_verify_x86_one_op( void ) {
  verify_x86_op_range( (uint8_t)(CBMC_X86_OPC), CBMC_X86_STEPS, CBMC_X86_MUL );
}

void cbmc_verify_x86_alu64( void ) {
  uint8_t sel = nondet_u8();
  switch( sel ) {
  case  0: verify_x86_op_range( FD_RECOMP_OP_MOVI,   2, 0 ); break;
  case  1: verify_x86_op_range( FD_RECOMP_OP_MOV,    2, 0 ); break;
  case  2: verify_x86_op_range( FD_RECOMP_OP_MOV32,  2, 0 ); break;
  case  3: verify_x86_op_range( FD_RECOMP_OP_ADD64,  2, 0 ); break;
  case  4: verify_x86_op_range( FD_RECOMP_OP_ADDI64, 3, 0 ); break;
  case  5: verify_x86_op_range( FD_RECOMP_OP_SUB64,  3, 0 ); break;
  case  6: verify_x86_op_range( FD_RECOMP_OP_SUBI64, 3, 0 ); break;
  case  7: verify_x86_op_range( FD_RECOMP_OP_OR64,   2, 0 ); break;
  case  8: verify_x86_op_range( FD_RECOMP_OP_ORI64,  3, 0 ); break;
  case  9: verify_x86_op_range( FD_RECOMP_OP_AND64,  2, 0 ); break;
  case 10: verify_x86_op_range( FD_RECOMP_OP_ANDI64, 3, 0 ); break;
  case 11: verify_x86_op_range( FD_RECOMP_OP_XOR64,  2, 0 ); break;
  case 12: verify_x86_op_range( FD_RECOMP_OP_XORI64, 3, 0 ); break;
  case 13: verify_x86_op_range( FD_RECOMP_OP_SHLI64, 2, 0 ); break;
  case 14: verify_x86_op_range( FD_RECOMP_OP_SHRI64, 2, 0 ); break;
  case 15: verify_x86_op_range( FD_RECOMP_OP_SARI64, 2, 0 ); break;
  case 16: verify_x86_op_range( FD_RECOMP_OP_NEG64,  2, 0 ); break;
  default: break;
  }
}

void cbmc_verify_x86_alu32( void ) {
  uint8_t sel = nondet_u8();
  switch( sel ) {
  case  0: verify_x86_op_range( FD_RECOMP_OP_ADD32_SEXT,  3, 0 ); break;
  case  1: verify_x86_op_range( FD_RECOMP_OP_ADDI32_SEXT, 3, 0 ); break;
  case  2: verify_x86_op_range( FD_RECOMP_OP_SUB32_SEXT,  4, 0 ); break;
  case  3: verify_x86_op_range( FD_RECOMP_OP_SUBI32_SEXT, 3, 0 ); break;
  case  4: verify_x86_op_range( FD_RECOMP_OP_OR32,        2, 0 ); break;
  case  5: verify_x86_op_range( FD_RECOMP_OP_ORI32,       2, 0 ); break;
  case  6: verify_x86_op_range( FD_RECOMP_OP_AND32,       2, 0 ); break;
  case  7: verify_x86_op_range( FD_RECOMP_OP_ANDI32,      2, 0 ); break;
  case  8: verify_x86_op_range( FD_RECOMP_OP_XOR32,       2, 0 ); break;
  case  9: verify_x86_op_range( FD_RECOMP_OP_XORI32,      2, 0 ); break;
  case 10: verify_x86_op_range( FD_RECOMP_OP_SHLI32,      2, 0 ); break;
  case 11: verify_x86_op_range( FD_RECOMP_OP_SHRI32,      2, 0 ); break;
  case 12: verify_x86_op_range( FD_RECOMP_OP_SARI32,      2, 0 ); break;
  case 13: verify_x86_op_range( FD_RECOMP_OP_NEG32,       2, 0 ); break;
  default: break;
  }
}

void cbmc_verify_x86_shifts( void ) {
  uint8_t sel = nondet_u8();
  switch( sel ) {
  case 0: verify_x86_op_range( FD_RECOMP_OP_SHL64, 6, 0 ); break;
  case 1: verify_x86_op_range( FD_RECOMP_OP_SHR64, 6, 0 ); break;
  case 2: verify_x86_op_range( FD_RECOMP_OP_SAR64, 6, 0 ); break;
  case 3: verify_x86_op_range( FD_RECOMP_OP_SHL32, 6, 0 ); break;
  case 4: verify_x86_op_range( FD_RECOMP_OP_SHR32, 6, 0 ); break;
  case 5: verify_x86_op_range( FD_RECOMP_OP_SAR32, 6, 0 ); break;
  default: break;
  }
}

void cbmc_verify_x86_endian( void ) {
  uint8_t sel = nondet_u8();
  switch( sel ) {
  case 0: verify_x86_op_range( FD_RECOMP_OP_EXT16U,  2, 0 ); break;
  case 1: verify_x86_op_range( FD_RECOMP_OP_EXT32U,  2, 0 ); break;
  case 2: verify_x86_op_range( FD_RECOMP_OP_BSWAP16, 3, 0 ); break;
  case 3: verify_x86_op_range( FD_RECOMP_OP_BSWAP32, 2, 0 ); break;
  case 4: verify_x86_op_range( FD_RECOMP_OP_BSWAP64, 2, 0 ); break;
  default: break;
  }
}

void cbmc_verify_x86_mul( void ) {
  uint8_t sel = nondet_u8();
  switch( sel ) {
  case 0: verify_x86_op_range( FD_RECOMP_OP_MUL64,       3, 1 ); break;
  case 1: verify_x86_op_range( FD_RECOMP_OP_MULI64,      3, 1 ); break;
  case 2: verify_x86_op_range( FD_RECOMP_OP_MUL32_SEXT,  4, 1 ); break;
  case 3: verify_x86_op_range( FD_RECOMP_OP_MULI32_SEXT, 4, 1 ); break;
  default: break;
  }
}

/* Verify ModRM/SIB/disp encoding for ALL 16 x86_64 registers (specifically
   rsp/r12 SIB byte, rbp/r13 disp8=0, and 8-bit store REX for sil/dil/bpl/spl!) */
void
cbmc_verify_x86_mem_encoding( void ) {
  uint8_t base = nondet_u8();
  uint8_t reg  = nondet_u8();
  __CPROVER_assume( base < 16U && reg < 16U );
  int32_t disp = nondet_i32();

  /* 1. Verify LEA [base + disp] decodes to exact base + disp for ALL 16 bases */
  uint8_t code[ 16 ];
  fd_recomp_emit_t e = { .buf = code, .pos = 0U, .cap = sizeof(code), .overflow = 0 };
  x86_lea_disp( &e, reg, base, disp );
  assert( !e.overflow );

  x86_cpu_t cpu;
  memset( &cpu, 0, sizeof(cpu) );
  uint64_t bval = nondet_u64();
  cpu.gpr[ base ] = bval;
  uint32_t end = x86_decode_exec_one( code, 0U, e.pos, &cpu, 0 );
  assert( end == e.pos );
  assert( cpu.gpr[ reg ] == bval + (uint64_t)(int64_t)disp );

  /* 2. Verify x86_st8 emits REX whenever src >= 4 (so sil/dil/bpl/spl are never ah/ch/dh/bh!) */
  e.pos = 0U; e.overflow = 0;
  x86_st8( &e, base, disp, reg );
  assert( !e.overflow );
  if( reg >= 4U ) {
    assert( (code[0] & 0xF0U) == 0x40U ); /* REX prefix MUST be present! */
    assert( ((code[0] >> 2) & 1U) == ((reg >> 3) & 1U) );
    assert( (code[0] & 1U)        == ((base >> 3) & 1U) );
  }
}
