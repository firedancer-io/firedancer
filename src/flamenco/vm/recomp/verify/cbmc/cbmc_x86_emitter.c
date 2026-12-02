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

#ifdef FD_RECOMP_EVAL_ABSTRACT_MULDIV
static inline uint64_t fd_recomp_abs_mulhi64( uint64_t a, uint64_t b ) {
  return ((a ^ b) + ((a & b) << 3)) ^ 0x517CC1B727220A95ULL;
}
#endif

typedef struct x86_cpu {
  uint64_t gpr[16];
  uint8_t  zf, cf, sf, of;
  uint8_t  branch_taken;
  uint32_t branch_target;
  uint64_t stk_base;
  uint64_t stk_frame_haddr;
  uint64_t stk_scratch0;
  uint64_t stk_scratch1;
  uint64_t ram_base;
  uint8_t  ram[16];
} x86_cpu_t;

static inline uint16_t
rd_u16( uint8_t const * p ) {
  return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t
rd_u32( uint8_t const * p ) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t
rd_u64( uint8_t const * p ) {
  return (uint64_t)rd_u32( p ) | ((uint64_t)rd_u32( p + 4 ) << 32);
}

static void
set_flags_sub( x86_cpu_t * cpu, int w, uint64_t a, uint64_t b ) {
  if( w ) {
    uint64_t r = a - b;
    cpu->zf = (r == 0ULL);
    cpu->cf = (a < b);
    cpu->sf = (uint8_t)(r >> 63);
    cpu->of = (uint8_t)((((a ^ b) & (a ^ r)) >> 63) & 1ULL);
  } else {
    uint32_t a32 = (uint32_t)a, b32 = (uint32_t)b;
    uint32_t r32 = a32 - b32;
    cpu->zf = (r32 == 0U);
    cpu->cf = (a32 < b32);
    cpu->sf = (uint8_t)(r32 >> 31);
    cpu->of = (uint8_t)((((a32 ^ b32) & (a32 ^ r32)) >> 31) & 1U);
  }
}

static void
set_flags_test( x86_cpu_t * cpu, int w, uint64_t a, uint64_t b ) {
  if( w ) {
    uint64_t r = a & b;
    cpu->zf = (r == 0ULL);
    cpu->cf = 0U;
    cpu->sf = (uint8_t)(r >> 63);
    cpu->of = 0U;
  } else {
    uint32_t r32 = (uint32_t)a & (uint32_t)b;
    cpu->zf = (r32 == 0U);
    cpu->cf = 0U;
    cpu->sf = (uint8_t)(r32 >> 31);
    cpu->of = 0U;
  }
}

static uint8_t
eval_x86_cc( uint8_t cc, x86_cpu_t const * cpu ) {
  switch( cc ) {
  case X86_CC_B:  return cpu->cf;
  case X86_CC_AE: return !cpu->cf;
  case X86_CC_E:  return cpu->zf;
  case X86_CC_NE: return !cpu->zf;
  case X86_CC_BE: return (cpu->cf || cpu->zf);
  case X86_CC_A:  return (!cpu->cf && !cpu->zf);
  case X86_CC_L:  return (cpu->sf != cpu->of);
  case X86_CC_GE: return (cpu->sf == cpu->of);
  case X86_CC_LE: return (cpu->zf || (cpu->sf != cpu->of));
  case X86_CC_G:  return (!cpu->zf && (cpu->sf == cpu->of));
  default: assert( 0 ); return 0U;
  }
}

static uint64_t
cpu_mem_read( x86_cpu_t const * cpu, uint64_t addr, uint8_t sz, int allow_ram ) {
  if( addr == cpu->stk_base + (uint64_t)FD_RECOMP_STK_FRAME_HADDR && sz == 8U ) return cpu->stk_frame_haddr;
  if( addr == cpu->stk_base + (uint64_t)FD_RECOMP_STK_SCRATCH0 ) {
    if( sz == 8U ) return cpu->stk_scratch0;
    if( sz == 4U ) return (uint64_t)(uint32_t)cpu->stk_scratch0;
  }
  if( addr == cpu->stk_base + (uint64_t)FD_RECOMP_STK_SCRATCH1 && sz == 8U ) return cpu->stk_scratch1;
  if( allow_ram && addr >= cpu->ram_base && addr - cpu->ram_base + sz <= 16ULL ) {
    uint64_t off = addr - cpu->ram_base;
    if( sz == 1U ) return (uint64_t)cpu->ram[off];
    if( sz == 2U ) return (uint64_t)cpu->ram[off] | ((uint64_t)cpu->ram[off+1U] << 8);
    if( sz == 4U ) return (uint64_t)rd_u32( cpu->ram + off );
    if( sz == 8U ) return rd_u64( cpu->ram + off );
  }
  assert( 0 );
  return 0ULL;
}

static void
cpu_mem_write( x86_cpu_t * cpu, uint64_t addr, uint8_t sz, uint64_t v, int allow_ram ) {
  if( addr == cpu->stk_base + (uint64_t)FD_RECOMP_STK_FRAME_HADDR && sz == 8U ) { cpu->stk_frame_haddr = v; return; }
  if( addr == cpu->stk_base + (uint64_t)FD_RECOMP_STK_SCRATCH0 && sz == 8U )    { cpu->stk_scratch0    = v; return; }
  if( addr == cpu->stk_base + (uint64_t)FD_RECOMP_STK_SCRATCH1 && sz == 8U )    { cpu->stk_scratch1    = v; return; }
  if( allow_ram && addr >= cpu->ram_base && addr - cpu->ram_base + sz <= 16ULL ) {
    uint64_t off = addr - cpu->ram_base;
    if( sz >= 1U ) cpu->ram[off + 0U] = (uint8_t)(v >>  0);
    if( sz >= 2U ) cpu->ram[off + 1U] = (uint8_t)(v >>  8);
    if( sz >= 4U ) {
      cpu->ram[off + 2U] = (uint8_t)(v >> 16);
      cpu->ram[off + 3U] = (uint8_t)(v >> 24);
    }
    if( sz == 8U ) {
      cpu->ram[off + 4U] = (uint8_t)(v >> 32);
      cpu->ram[off + 5U] = (uint8_t)(v >> 40);
      cpu->ram[off + 6U] = (uint8_t)(v >> 48);
      cpu->ram[off + 7U] = (uint8_t)(v >> 56);
    }
    return;
  }
  assert( 0 );
}

static uint64_t
decode_mem_addr( uint8_t const * buf, uint32_t * ppos, uint32_t len,
                 uint8_t modrm, int rex_x, int rex_b, x86_cpu_t const * cpu ) {
  uint32_t pos = *ppos;
  uint8_t mod = modrm >> 6;
  assert( mod != 3U );
  uint8_t rm_lo = modrm & 7U;
  uint64_t addr = 0ULL;
  if( rm_lo == 4U ) {
    assert( pos < len );
    uint8_t sib  = buf[pos++];
    uint8_t sc   = sib >> 6;
    uint8_t idx  = (uint8_t)((rex_x << 3) | ((sib >> 3) & 7U));
    uint8_t base = (uint8_t)((rex_b << 3) | (sib & 7U));
    addr = cpu->gpr[base];
    if( idx != X86_RSP ) addr += cpu->gpr[idx] << sc;
  } else {
    uint8_t base = (uint8_t)((rex_b << 3) | rm_lo);
    assert( !(mod == 0U && (base & 7U) == 5U) );
    addr = cpu->gpr[base];
  }
  int32_t disp = 0;
  if( mod == 1U )      { assert( pos < len );      disp = (int32_t)(int8_t)buf[pos++]; }
  else if( mod == 2U ) { assert( pos + 4U <= len ); disp = (int32_t)rd_u32( buf + pos ); pos += 4U; }
  *ppos = pos;
  return addr + (uint64_t)(int64_t)disp;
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
   Constant mode flags (allow_mul, allow_div, allow_mem) let CBMC prune
   unused multipliers/dividers/RAM logic for fast pure-op proofs. */
static uint32_t
x86_decode_exec_one_ex( uint8_t const * buf, uint32_t pos, uint32_t len, x86_cpu_t * cpu,
                        int allow_mul, int allow_div, int allow_mem ) {
  assert( pos < len );
  cpu->branch_taken = 0U;
  int has_66 = 0;
  if( buf[pos] == 0x66U ) { has_66 = 1; pos++; assert( pos < len ); }

  int has_rex = 0;
  int rex_w = 0, rex_r = 0, rex_x = 0, rex_b = 0;
  if( (buf[pos] & 0xF0U) == 0x40U ) {
    uint8_t rex = buf[pos++];
    has_rex = 1;
    rex_w = (rex >> 3) & 1;
    rex_r = (rex >> 2) & 1;
    rex_x = (rex >> 1) & 1;
    rex_b = (rex >> 0) & 1;
    assert( pos < len );
  }

  uint8_t op = buf[pos++];

  /* JMP rel32 (E9 cd) */
  if( op == 0xE9U ) {
    assert( pos + 4U <= len );
    int32_t rel = (int32_t)rd_u32( buf + pos ); pos += 4U;
    cpu->branch_taken  = 1U;
    cpu->branch_target = (uint32_t)((int64_t)pos + (int64_t)rel);
    return pos;
  }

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
    /* Jcc rel32 (0F 82..8F) */
    if( op2 >= 0x82U && op2 <= 0x8FU ) {
      assert( pos + 4U <= len );
      int32_t rel = (int32_t)rd_u32( buf + pos ); pos += 4U;
      if( eval_x86_cc( op2, cpu ) ) {
        cpu->branch_taken  = 1U;
        cpu->branch_target = (uint32_t)((int64_t)pos + (int64_t)rel);
      }
      return pos;
    }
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
    /* MOVZX r32, m8 (0F B6 /r) */
    if( op2 == 0xB6U ) {
      assert( allow_mem >= 2 && pos < len );
      uint8_t modrm = buf[pos++];
      uint8_t reg = (uint8_t)((rex_r << 3) | ((modrm >> 3) & 7U));
      uint64_t addr = decode_mem_addr( buf, &pos, len, modrm, rex_x, rex_b, cpu );
      if( allow_mem >= 2 ) cpu->gpr[reg] = cpu_mem_read( cpu, addr, 1U, 1 );
      return pos;
    }
    /* MOVZX r32, r16 / m16 (0F B7 /r) */
    if( op2 == 0xB7U ) {
      assert( pos < len );
      uint8_t modrm = buf[pos++];
      uint8_t reg = (uint8_t)((rex_r << 3) | ((modrm >> 3) & 7U));
      if( (modrm >> 6) == 3U ) {
        uint8_t rm = (uint8_t)((rex_b << 3) | (modrm & 7U));
        cpu->gpr[reg] = (uint64_t)(uint16_t)cpu->gpr[rm];
      } else {
        assert( allow_mem >= 2 );
        uint64_t addr = decode_mem_addr( buf, &pos, len, modrm, rex_x, rex_b, cpu );
        if( allow_mem >= 2 ) cpu->gpr[reg] = cpu_mem_read( cpu, addr, 2U, 1 );
      }
      return pos;
    }
    assert( 0 );
    return pos;
  }

  /* MOV r32/r64, [mem] (8B /r) */
  if( op == 0x8BU ) {
    assert( allow_mem && pos < len );
    uint8_t modrm = buf[pos++];
    uint8_t reg = (uint8_t)((rex_r << 3) | ((modrm >> 3) & 7U));
    uint64_t addr = decode_mem_addr( buf, &pos, len, modrm, rex_x, rex_b, cpu );
    if( allow_mem ) cpu->gpr[reg] = cpu_mem_read( cpu, addr, rex_w ? 8U : 4U, allow_mem >= 2 );
    return pos;
  }

  /* MOV [mem], r8 (88 /r) */
  if( op == 0x88U ) {
    assert( allow_mem >= 2 && pos < len );
    uint8_t modrm = buf[pos++];
    uint8_t reg = (uint8_t)((rex_r << 3) | ((modrm >> 3) & 7U));
    /* Intel SDM: regs 4..7 (spl/bpl/sil/dil) REQUIRE REX prefix (else ah..bh)! */
    if( reg >= 4U ) assert( has_rex );
    uint64_t addr = decode_mem_addr( buf, &pos, len, modrm, rex_x, rex_b, cpu );
    if( allow_mem >= 2 ) cpu_mem_write( cpu, addr, 1U, cpu->gpr[reg], 1 );
    return pos;
  }

  /* MOV r/m, r (89 /r) -- register or memory store (16/32/64b) */
  if( op == 0x89U ) {
    assert( pos < len );
    uint8_t modrm = buf[pos++];
    uint8_t mod = modrm >> 6;
    uint8_t reg = (uint8_t)((rex_r << 3) | ((modrm >> 3) & 7U));
    if( mod == 3U ) {
      uint8_t rm = (uint8_t)((rex_b << 3) | (modrm & 7U));
      cpu->gpr[rm] = rex_w ? cpu->gpr[reg] : (uint64_t)(uint32_t)cpu->gpr[reg];
    } else {
      assert( allow_mem );
      uint64_t addr = decode_mem_addr( buf, &pos, len, modrm, rex_x, rex_b, cpu );
      uint8_t sz = has_66 ? 2U : (rex_w ? 8U : 4U);
      if( allow_mem ) cpu_mem_write( cpu, addr, sz, cpu->gpr[reg], allow_mem >= 2 );
    }
    return pos;
  }

  /* MOV byte [mem], imm8 (C6 /0) */
  if( op == 0xC6U ) {
    assert( allow_mem >= 2 && pos < len );
    uint8_t modrm = buf[pos++];
    assert( ((modrm >> 3) & 7U) == 0U );
    uint64_t addr = decode_mem_addr( buf, &pos, len, modrm, rex_x, rex_b, cpu );
    assert( pos < len );
    uint8_t imm = buf[pos++];
    if( allow_mem >= 2 ) cpu_mem_write( cpu, addr, 1U, (uint64_t)imm, 1 );
    return pos;
  }

  /* MOV r64/[mem], imm16/imm32/sext32 (C7 /0) */
  if( op == 0xC7U ) {
    assert( pos < len );
    uint8_t modrm = buf[pos++];
    assert( ((modrm >> 3) & 7U) == 0U );
    if( (modrm >> 6) == 3U ) {
      uint8_t rm = (uint8_t)((rex_b << 3) | (modrm & 7U));
      assert( pos + 4U <= len );
      uint32_t imm = rd_u32( buf + pos ); pos += 4U;
      cpu->gpr[rm] = rex_w ? fd_recomp_sext32( imm ) : (uint64_t)imm;
    } else {
      assert( allow_mem >= 2 );
      uint64_t addr = decode_mem_addr( buf, &pos, len, modrm, rex_x, rex_b, cpu );
      if( has_66 ) {
        assert( pos + 2U <= len );
        uint16_t imm16 = rd_u16( buf + pos ); pos += 2U;
        if( allow_mem >= 2 ) cpu_mem_write( cpu, addr, 2U, (uint64_t)imm16, 1 );
      } else {
        assert( pos + 4U <= len );
        uint32_t imm32 = rd_u32( buf + pos ); pos += 4U;
        if( allow_mem >= 2 ) cpu_mem_write( cpu, addr, rex_w ? 8U : 4U, rex_w ? fd_recomp_sext32( imm32 ) : (uint64_t)imm32, 1 );
      }
    }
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
    uint8_t reg = (uint8_t)((rex_r << 3) | ((modrm >> 3) & 7U));
    cpu->gpr[reg] = decode_mem_addr( buf, &pos, len, modrm, rex_x, rex_b, cpu );
    return pos;
  }

  /* TEST r/m, r (85 /r) */
  if( op == 0x85U ) {
    assert( pos < len );
    uint8_t modrm = buf[pos++];
    assert( (modrm >> 6) == 3U );
    uint8_t reg = (uint8_t)((rex_r << 3) | ((modrm >> 3) & 7U));
    uint8_t rm  = (uint8_t)((rex_b << 3) | (modrm & 7U));
    set_flags_test( cpu, rex_w, cpu->gpr[rm], cpu->gpr[reg] );
    return pos;
  }

  /* Standard ALU r, r: 01(ADD), 09(OR), 21(AND), 29(SUB), 31(XOR), 39(CMP) */
  if( op == 0x01U || op == 0x09U || op == 0x21U || op == 0x29U || op == 0x31U || op == 0x39U ) {
    assert( pos < len );
    uint8_t modrm = buf[pos++];
    assert( (modrm >> 6) == 3U );
    uint8_t reg = (uint8_t)((rex_r << 3) | ((modrm >> 3) & 7U));
    uint8_t rm  = (uint8_t)((rex_b << 3) | (modrm & 7U));
    uint8_t ext = op >> 3;
    if( ext == 7U ) {
      set_flags_sub( cpu, rex_w, cpu->gpr[rm], cpu->gpr[reg] );
    } else {
      if( ext == 5U ) set_flags_sub( cpu, rex_w, cpu->gpr[rm], cpu->gpr[reg] );
      cpu->gpr[rm] = eval_alu( ext, rex_w, cpu->gpr[rm], cpu->gpr[reg] );
    }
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
    if( ext == 7U ) {
      set_flags_sub( cpu, rex_w, cpu->gpr[rm], imm );
    } else {
      if( ext == 5U ) set_flags_sub( cpu, rex_w, cpu->gpr[rm], imm );
      cpu->gpr[rm] = eval_alu( ext, rex_w, cpu->gpr[rm], imm );
    }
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

  /* Group 3: F7 /0 (TEST imm32), F7 /3 (NEG), F7 /4 (MUL), F7 /6 (DIV) */
  if( op == 0xF7U ) {
    assert( pos < len );
    uint8_t modrm = buf[pos++];
    assert( (modrm >> 6) == 3U );
    uint8_t ext = (modrm >> 3) & 7U;
    uint8_t rm  = (uint8_t)((rex_b << 3) | (modrm & 7U));
    if( ext == 0U ) {
      assert( pos + 4U <= len );
      uint32_t imm = rd_u32( buf + pos ); pos += 4U;
      set_flags_test( cpu, rex_w, cpu->gpr[rm], rex_w ? fd_recomp_sext32( imm ) : (uint64_t)imm );
      return pos;
    }
    if( ext == 3U ) {
      if( rex_w ) cpu->gpr[rm] = 0ULL - cpu->gpr[rm];
      else        cpu->gpr[rm] = (uint64_t)(uint32_t)(0U - (uint32_t)cpu->gpr[rm]);
      return pos;
    }
    if( ext == 4U ) {
      assert( allow_mul );
      if( allow_mul ) {
        if( rex_w ) {
#ifdef FD_RECOMP_EVAL_ABSTRACT_MULDIV
          uint64_t a = cpu->gpr[X86_RAX], b = cpu->gpr[rm];
          cpu->gpr[X86_RAX] = fd_recomp_abs_mul64( a, b );
          cpu->gpr[X86_RDX] = fd_recomp_abs_mulhi64( a, b );
#else
          unsigned __int128 prod = (unsigned __int128)cpu->gpr[X86_RAX] * (unsigned __int128)cpu->gpr[rm];
          cpu->gpr[X86_RAX] = (uint64_t)prod;
          cpu->gpr[X86_RDX] = (uint64_t)(prod >> 64);
#endif
        } else {
          uint64_t prod = (uint64_t)(uint32_t)cpu->gpr[X86_RAX] * (uint64_t)(uint32_t)cpu->gpr[rm];
          cpu->gpr[X86_RAX] = (uint64_t)(uint32_t)prod;
          cpu->gpr[X86_RDX] = (uint64_t)(uint32_t)(prod >> 32);
        }
      }
      return pos;
    }
    if( ext == 6U ) {
      assert( allow_div );
      if( allow_div ) {
        if( rex_w ) {
          uint64_t d = cpu->gpr[rm];
          assert( d != 0ULL );
          assert( cpu->gpr[X86_RDX] == 0ULL );
#ifdef FD_RECOMP_EVAL_ABSTRACT_MULDIV
          uint64_t n = cpu->gpr[X86_RAX];
          cpu->gpr[X86_RAX] = fd_recomp_abs_div64( n, d );
          cpu->gpr[X86_RDX] = fd_recomp_abs_rem64( n, d );
#else
          uint64_t n = cpu->gpr[X86_RAX];
          cpu->gpr[X86_RAX] = n / d;
          cpu->gpr[X86_RDX] = n % d;
#endif
        } else {
          uint32_t d = (uint32_t)cpu->gpr[rm];
          assert( d != 0U );
          assert( (uint32_t)cpu->gpr[X86_RDX] == 0U );
#ifdef FD_RECOMP_EVAL_ABSTRACT_MULDIV
          uint32_t n = (uint32_t)cpu->gpr[X86_RAX];
          cpu->gpr[X86_RAX] = (uint64_t)fd_recomp_abs_div32( n, d );
          cpu->gpr[X86_RDX] = (uint64_t)fd_recomp_abs_rem32( n, d );
#else
          uint32_t n = (uint32_t)cpu->gpr[X86_RAX];
          cpu->gpr[X86_RAX] = (uint64_t)(n / d);
          cpu->gpr[X86_RDX] = (uint64_t)(n % d);
#endif
        }
      }
      return pos;
    }
    assert( 0 );
    return pos;
  }

  assert( 0 );
  return pos;
}

static uint32_t
x86_decode_exec_one( uint8_t const * buf, uint32_t pos, uint32_t len, x86_cpu_t * cpu, int allow_mul ) {
  return x86_decode_exec_one_ex( buf, pos, len, cpu, allow_mul, 0, 0 );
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

/* ============================================================================
   Extended C Backend Byte-Level Proofs:
     1. BRCOND + CU check via fd_recomp_x86_emit_tb() (all 11 conds x 32/64 x reg/imm)
     2. Hardware UDIV/UREM (32/64) via fd_recomp_x86_emit_tb() (div0 check + RAX/RDX spill)
     3. Constant-divisor UDIVI/UREMI (32 & 64) emitted bytes (Granlund-Montgomery + Cavagnino)
     4. STACK_FAST LD/ST/STI (1/2/4/8B) via fd_recomp_x86_emit_tb() against byte RAM
     5. fd_recomp_x86_patch_rel32() displacement & overflow bounds
   ============================================================================ */

/* 1a. emit_cu_check() direct byte-level verification (sub rbp, ic_cnt; jb ooc_cold) */
void
cbmc_verify_x86_cu_check( void ) {
  uint32_t ic_cnt = nondet_u8();
  __CPROVER_assume( ic_cnt >= 1U && ic_cnt <= 64U );

  uint8_t code[ 20 ];
  fd_recomp_emit_t e = { .buf = code, .pos = 0U, .cap = sizeof(code), .overflow = 0 };
  recomp_cold_fixup_t cold[ 2 ];
  uint32_t cold_cnt = 0U;
  emit_cu_check( &e, ic_cnt, 42ULL, cold, &cold_cnt, 2U );
  assert( !e.overflow && cold_cnt == 1U );

  x86_cpu_t cpu = { 0 };
  uint64_t cu_val = nondet_u64();
  cpu.gpr[ X86_REG_CU ] = cu_val;

  uint32_t pc = 0U;
  pc = x86_decode_exec_one_ex( code, pc, e.pos, &cpu, 0, 0, 0 ); /* sub rbp, ic_cnt */
  assert( cpu.gpr[ X86_REG_CU ] == cu_val - (uint64_t)ic_cnt );
  pc = x86_decode_exec_one_ex( code, pc, e.pos, &cpu, 0, 0, 0 ); /* jb ooc_cold */
  assert( pc == e.pos );
  assert( cpu.branch_taken == (uint8_t)(cu_val < (uint64_t)ic_cnt) );
}

/* 1b. BRCOND compare + Jcc via ACTUAL fd_recomp_x86_emit_brcond_cmp_jcc() */
#ifndef CBMC_BR_IS32
#define CBMC_BR_IS32 0
#endif
#ifndef CBMC_BR_ISIMM
#define CBMC_BR_ISIMM 0
#endif

void
cbmc_verify_x86_brcond( void ) {
  uint8_t cond  = nondet_u8();
  uint8_t is32  = (uint8_t)(CBMC_BR_IS32);
  uint8_t isimm = (uint8_t)(CBMC_BR_ISIMM);
  uint8_t s0 = nondet_u8();
  uint8_t s1 = nondet_u8();
  __CPROVER_assume( cond <= FD_RECOMP_COND_SLE );
  __CPROVER_assume( s0 < FD_RECOMP_REG_CNT && s1 < FD_RECOMP_REG_CNT );

  fd_recomp_ir_t ir = { 0 };
  ir.op_cnt = 1U;
  ir.exit_pc[0] = 10ULL;
  ir.exit_pc[1] = 20ULL;
  ir.ops[0].opc   = FD_RECOMP_OP_BRCOND;
  ir.ops[0].flags = cond | (is32 ? FD_RECOMP_BR_FLAG_32 : 0U) | (isimm ? FD_RECOMP_BR_FLAG_IMM : 0U);
  ir.ops[0].src0  = s0;
  ir.ops[0].src1  = s1;
  ir.ops[0].imm   = nondet_u64();

  uint8_t code[ 28 ];
  fd_recomp_emit_t e = { .buf = code, .pos = 0U, .cap = sizeof(code), .overflow = 0 };
  uint32_t jcc_off = fd_recomp_x86_emit_brcond_cmp_jcc( &e, &ir.ops[0],
                                                     fd_recomp_x86_reg_map[s0],
                                                     fd_recomp_x86_reg_map[s1] );
  assert( !e.overflow && jcc_off + 4U == e.pos );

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

  fd_recomp_ir_eval_op( &ir, &ir.ops[0], &st_ir, 0ULL );
  int expect_taken = (st_ir.next_pc == ir.exit_pc[1]);

  uint32_t pc = 0U;
  for( int step = 0; step < 3 && pc < e.pos; step++ ) {
    pc = x86_decode_exec_one_ex( code, pc, e.pos, &cpu, 0, 0, 0 );
  }
  assert( pc == e.pos );
  assert( cpu.branch_taken == (uint8_t)expect_taken );

  uint8_t probe_r = nondet_u8();
  __CPROVER_assume( probe_r < FD_RECOMP_REG_CNT );
  assert( cpu.gpr[ fd_recomp_x86_reg_map[probe_r] ] == st_ir.reg[probe_r] );
  assert( cpu.gpr[ X86_REG_VM ] == vm_ptr );
  assert( cpu.gpr[ X86_REG_CU ] == cu_val );
  assert( cpu.gpr[ X86_RSP ]    == sp_val );
}

/* 2. Hardware UDIV/UREM (32/64) via ACTUAL fd_recomp_x86_emit_divmod_hw():
      verifies div-by-zero jump + RAX/RDX scratch spill/restore + aliasing! */
#ifndef CBMC_DIVHW_OPC
#define CBMC_DIVHW_OPC FD_RECOMP_OP_UDIV64
#endif

void
cbmc_verify_x86_divmod_hw( void ) {
  uint8_t opc = (uint8_t)(CBMC_DIVHW_OPC);
  int is_64  = (opc == FD_RECOMP_OP_UDIV64 || opc == FD_RECOMP_OP_UREM64);
  int is_rem = (opc == FD_RECOMP_OP_UREM64 || opc == FD_RECOMP_OP_UREM32);
  uint8_t d  = nondet_u8();
  uint8_t s0 = nondet_u8();
  uint8_t s1 = nondet_u8();
  __CPROVER_assume( d < FD_RECOMP_REG_CNT && s0 < FD_RECOMP_REG_CNT && s1 < FD_RECOMP_REG_CNT );

  fd_recomp_ir_t ir = { 0 };
  ir.op_cnt = 1U;
  ir.ops[0].opc  = opc;
  ir.ops[0].dst  = d;
  ir.ops[0].src0 = s0;
  ir.ops[0].src1 = s1;

  uint8_t code[ 56 ];
  fd_recomp_emit_t e = { .buf = code, .pos = 0U, .cap = sizeof(code), .overflow = 0 };
  uint32_t jz_div0 = 0U;
  fd_recomp_x86_emit_divmod_hw( &e, is_64, is_rem,
                             fd_recomp_x86_reg_map[d],
                             fd_recomp_x86_reg_map[s0],
                             fd_recomp_x86_reg_map[s1],
                             &jz_div0 );
  assert( !e.overflow && jz_div0 + 4U <= e.pos );

  fd_recomp_eval_state_t st_ir = { 0 };
  x86_cpu_t cpu = { 0 };
  for( uint8_t i = 0U; i < FD_RECOMP_REG_CNT; i++ ) {
    uint64_t v = nondet_u64();
    st_ir.reg[i] = v;
    cpu.gpr[ fd_recomp_x86_reg_map[i] ] = v;
  }
  uint64_t vm_ptr = nondet_u64();
  uint64_t cu_val = nondet_u64();
  uint64_t sp_val = 0x10000ULL;
  cpu.gpr[ X86_REG_VM ] = vm_ptr;
  cpu.gpr[ X86_REG_CU ] = cu_val;
  cpu.gpr[ X86_RSP ]    = sp_val;
  cpu.stk_base          = sp_val;

  fd_recomp_ir_eval_op( &ir, &ir.ops[0], &st_ir, 0ULL );

  /* Step 1..2: test s1, s1; jz div0_cold */
  uint32_t pc = 0U;
  pc = x86_decode_exec_one_ex( code, pc, e.pos, &cpu, 0, 1, 1 ); /* test */
  pc = x86_decode_exec_one_ex( code, pc, e.pos, &cpu, 0, 1, 1 ); /* jz div0_cold */
  if( st_ir.fault == FD_RECOMP_FAULT_DIV_ZERO ) {
    assert( cpu.branch_taken == 1U );
    return;
  }
  assert( cpu.branch_taken == 0U );

  /* Step 3..12: up to 10 hot instructions of hardware UDIV/UREM body (9 when s0==r0/RAX elides mov!) */
  for( int step = 0; step < 10 && pc < e.pos; step++ ) {
    pc = x86_decode_exec_one_ex( code, pc, e.pos, &cpu, 0, 1, 1 );
  }
  assert( pc == e.pos );

  uint8_t probe_r = nondet_u8();
  __CPROVER_assume( probe_r < FD_RECOMP_REG_CNT );
  assert( cpu.gpr[ fd_recomp_x86_reg_map[probe_r] ] == st_ir.reg[probe_r] );
  assert( cpu.gpr[ X86_REG_VM ] == vm_ptr );
  assert( cpu.gpr[ X86_REG_CU ] == cu_val );
  assert( cpu.gpr[ X86_RSP ]    == sp_val );
}

/* 3. Constant-divisor UDIVI32 / UREMI32 byte-level emitter (Granlund-Montgomery + Cavagnino)
      Proves the ACTUAL emitted x86_64 bytes compute the exact GM/Cavagnino formula
      (proven == n/imm & n%imm in DIV01 & Lean) across ALL 11x11 guest register pairs! */
#ifndef CBMC_DIV32_IMM
#define CBMC_DIV32_IMM 7U
#endif
#ifndef CBMC_DIV_IS_REM
#define CBMC_DIV_IS_REM 0
#endif

void
cbmc_verify_x86_divmod_imm32( void ) {
  uint32_t imm   = (uint32_t)(CBMC_DIV32_IMM);
  uint8_t is_rem = (uint8_t)(CBMC_DIV_IS_REM);
  uint8_t d  = nondet_u8();
  uint8_t s0 = nondet_u8();
  __CPROVER_assume( d < FD_RECOMP_REG_CNT && s0 < FD_RECOMP_REG_CNT );

  uint8_t code[ 64 ];
  fd_recomp_emit_t e = { .buf = code, .pos = 0U, .cap = sizeof(code), .overflow = 0 };
  emit_udiv_urem_imm32( &e, is_rem, fd_recomp_x86_reg_map[d], fd_recomp_x86_reg_map[s0], imm );
  assert( !e.overflow );

  x86_cpu_t cpu = { 0 };
  uint64_t ref_reg[ FD_RECOMP_REG_CNT ];
  for( uint8_t i = 0U; i < FD_RECOMP_REG_CNT; i++ ) {
    uint64_t v = nondet_u64();
    ref_reg[i] = v;
    cpu.gpr[ fd_recomp_x86_reg_map[i] ] = v;
  }
  uint32_t n32 = (uint32_t)ref_reg[ s0 ];
  fd_recomp_udiv32_magic_t m = fd_recomp_udiv32_magic_compute( imm );
#ifdef FD_RECOMP_EVAL_ABSTRACT_MULDIV
  uint32_t t = (uint32_t)(fd_recomp_abs_mul64( (uint64_t)(uint32_t)m.mul, (uint64_t)n32 ) >> 32);
  uint32_t q = m.add ? ((((n32 - t) >> 1) + t) >> m.shift) : (t >> m.shift);
  ref_reg[ d ] = is_rem ? (uint64_t)(n32 - fd_recomp_abs_mul32( q, imm )) : (uint64_t)q;
#else
  (void)m;
  ref_reg[ d ] = is_rem ? (uint64_t)(n32 % imm) : (uint64_t)(n32 / imm);
#endif

  uint64_t vm_ptr = nondet_u64();
  uint64_t cu_val = nondet_u64();
  uint64_t sp_val = 0x10000ULL;
  cpu.gpr[ X86_REG_VM ] = vm_ptr;
  cpu.gpr[ X86_REG_CU ] = cu_val;
  cpu.gpr[ X86_RSP ]    = sp_val;
  cpu.stk_base          = sp_val;

  uint32_t pc = 0U;
  for( int step = 0; step < 14 && pc < e.pos; step++ ) {
    pc = x86_decode_exec_one_ex( code, pc, e.pos, &cpu, 1, 0, 1 );
  }
  assert( pc == e.pos );

  uint8_t probe_r = nondet_u8();
  __CPROVER_assume( probe_r < FD_RECOMP_REG_CNT );
  assert( cpu.gpr[ fd_recomp_x86_reg_map[probe_r] ] == ref_reg[probe_r] );
  assert( cpu.gpr[ X86_REG_VM ] == vm_ptr );
  assert( cpu.gpr[ X86_REG_CU ] == cu_val );
  assert( cpu.gpr[ X86_RSP ]    == sp_val );
}

/* 4. Constant-divisor UDIVI64 / UREMI64 byte-level emitter (Granlund-Montgomery + Cavagnino)
      Proves the ACTUAL emitted x86_64 bytes compute the exact GM/Cavagnino formula
      (proven == n/imm & n%imm in DIV02 & Lean) across ALL 11x11 guest register pairs
      including RAX/RDX spill & restore! */
#ifndef CBMC_DIV64_IMM
#define CBMC_DIV64_IMM 7ULL
#endif

void
cbmc_verify_x86_divmod_imm64( void ) {
  uint64_t imm   = (uint64_t)(CBMC_DIV64_IMM);
  uint8_t is_rem = (uint8_t)(CBMC_DIV_IS_REM);
  uint8_t d  = nondet_u8();
  uint8_t s0 = nondet_u8();
  __CPROVER_assume( d < FD_RECOMP_REG_CNT && s0 < FD_RECOMP_REG_CNT );

  uint8_t code[ 96 ];
  fd_recomp_emit_t e = { .buf = code, .pos = 0U, .cap = sizeof(code), .overflow = 0 };
  emit_udiv_urem_imm64( &e, is_rem, fd_recomp_x86_reg_map[d], fd_recomp_x86_reg_map[s0], imm );
  assert( !e.overflow );

  x86_cpu_t cpu = { 0 };
  uint64_t ref_reg[ FD_RECOMP_REG_CNT ];
  for( uint8_t i = 0U; i < FD_RECOMP_REG_CNT; i++ ) {
    uint64_t v = nondet_u64();
    ref_reg[i] = v;
    cpu.gpr[ fd_recomp_x86_reg_map[i] ] = v;
  }
  uint64_t n64 = ref_reg[ s0 ];
  fd_recomp_udiv64_magic_t m = fd_recomp_udiv64_magic_compute( imm );
#ifdef FD_RECOMP_EVAL_ABSTRACT_MULDIV
  uint64_t t = fd_recomp_abs_mulhi64( n64, m.mul );
  uint64_t q = m.add ? ((((n64 - t) >> 1) + t) >> m.shift) : (t >> m.shift);
  ref_reg[ d ] = is_rem ? (n64 - fd_recomp_abs_mul64( q, imm )) : q;
#else
  (void)m;
  ref_reg[ d ] = is_rem ? (n64 % imm) : (n64 / imm);
#endif

  uint64_t vm_ptr = nondet_u64();
  uint64_t cu_val = nondet_u64();
  uint64_t sp_val = 0x10000ULL;
  cpu.gpr[ X86_REG_VM ] = vm_ptr;
  cpu.gpr[ X86_REG_CU ] = cu_val;
  cpu.gpr[ X86_RSP ]    = sp_val;
  cpu.stk_base          = sp_val;

  uint32_t pc = 0U;
  for( int step = 0; step < 18 && pc < e.pos; step++ ) {
    pc = x86_decode_exec_one_ex( code, pc, e.pos, &cpu, 1, 0, 1 );
  }
  assert( pc == e.pos );

  uint8_t probe_r = nondet_u8();
  __CPROVER_assume( probe_r < FD_RECOMP_REG_CNT );
  assert( cpu.gpr[ fd_recomp_x86_reg_map[probe_r] ] == ref_reg[probe_r] );
  assert( cpu.gpr[ X86_REG_VM ] == vm_ptr );
  assert( cpu.gpr[ X86_REG_CU ] == cu_val );
  assert( cpu.gpr[ X86_RSP ]    == sp_val );
}

/* 5. STACK_FAST LD/ST/STI (1/2/4/8B) via ACTUAL fd_recomp_x86_emit_stack_fast_op() */
#ifndef CBMC_SF_KIND
#define CBMC_SF_KIND 0
#endif

void
cbmc_verify_x86_stack_fast( void ) {
  uint8_t kind    = (uint8_t)(CBMC_SF_KIND);
  uint8_t log2_sz = nondet_u8() & 3U;
  uint8_t sz      = (uint8_t)(1U << log2_sz);
  uint8_t r_reg   = nondet_u8();
  int32_t off     = nondet_i32();
  __CPROVER_assume( r_reg < FD_RECOMP_REG_CNT );
  /* Offset inside the 16-byte top window [-16, -sz] (exercises all 4 sizes & alignments!) */
  __CPROVER_assume( off >= -16 && off <= -(int32_t)sz );

  fd_recomp_op_t op = { 0 };
  op.opc   = (kind == 0U) ? FD_RECOMP_OP_LD : (kind == 1U) ? FD_RECOMP_OP_ST : FD_RECOMP_OP_STI;
  op.flags = (uint8_t)(FD_RECOMP_MEM_STACK_FAST | log2_sz);
  op.dst   = (kind == 0U) ? r_reg : 10U;
  op.src0  = (kind == 1U) ? r_reg : 10U;
  op.off   = off;
  op.imm   = nondet_u64();

  uint8_t code[ 28 ];
  fd_recomp_emit_t e = { .buf = code, .pos = 0U, .cap = sizeof(code), .overflow = 0 };
  int tmp0_has_frame_haddr = 0;
  fd_recomp_x86_emit_stack_fast_op( &e, &op,
                                 fd_recomp_x86_reg_map[ op.dst  ],
                                 fd_recomp_x86_reg_map[ op.src0 ],
                                 &tmp0_has_frame_haddr );
  assert( !e.overflow && tmp0_has_frame_haddr == 1 );

  x86_cpu_t cpu = { 0 };
  uint64_t ref_reg[ FD_RECOMP_REG_CNT ];
  for( uint8_t i = 0U; i < FD_RECOMP_REG_CNT; i++ ) {
    uint64_t v = nondet_u64();
    ref_reg[i] = v;
    cpu.gpr[ fd_recomp_x86_reg_map[i] ] = v;
  }
  uint64_t vm_ptr = nondet_u64();
  uint64_t cu_val = nondet_u64();
  uint64_t sp_val = 0x10000ULL;
  uint64_t frame_top = 0x20010ULL; /* frame_haddr; [frame_top - 16, frame_top) maps to cpu.ram[0..16) */
  cpu.gpr[ X86_REG_VM ] = vm_ptr;
  cpu.gpr[ X86_REG_CU ] = cu_val;
  cpu.gpr[ X86_RSP ]    = sp_val;
  cpu.stk_base          = sp_val;
  cpu.stk_frame_haddr   = frame_top;
  cpu.ram_base          = frame_top - 16ULL;

  uint8_t ref_ram[ 16 ];
  for( uint32_t i = 0U; i < 16U; i++ ) {
    uint8_t b = nondet_u8();
    cpu.ram[i] = b;
    ref_ram[i] = b;
  }

  /* Execute emitted x86_64 bytes (ld64 TMP0, [RSP+16]; then ld/st/sti [TMP0+off]) */
  uint32_t pc = 0U;
  for( int step = 0; step < 3 && pc < e.pos; step++ ) {
    pc = x86_decode_exec_one_ex( code, pc, e.pos, &cpu, 0, 0, 2 );
  }
  assert( pc == e.pos );

  uint32_t roff = (uint32_t)(16 + off);
  if( kind == 0U ) {
    uint64_t expected = 0ULL;
    for( uint8_t i = 0U; i < sz; i++ ) expected |= ((uint64_t)ref_ram[ roff + i ]) << (8U * i);
    ref_reg[ r_reg ] = expected;
  } else {
    uint64_t val = (kind == 1U) ? ref_reg[ r_reg ] : op.imm;
    for( uint8_t i = 0U; i < sz; i++ ) ref_ram[ roff + i ] = (uint8_t)(val >> (8U * i));
  }

  uint8_t probe_r = nondet_u8();
  __CPROVER_assume( probe_r < FD_RECOMP_REG_CNT );
  assert( cpu.gpr[ fd_recomp_x86_reg_map[probe_r] ] == ref_reg[probe_r] );

  uint8_t probe_b = nondet_u8();
  __CPROVER_assume( probe_b < 16U );
  assert( cpu.ram[probe_b] == ref_ram[probe_b] );
  assert( cpu.gpr[ X86_REG_TMP0 ] == frame_top );
  assert( cpu.gpr[ X86_REG_VM ]   == vm_ptr );
  assert( cpu.gpr[ X86_REG_CU ]   == cu_val );
  assert( cpu.gpr[ X86_RSP ]      == sp_val );
}

/* 6. Direct verification of fd_recomp_x86_patch_rel32() in fd_recomp_x86.h */
void
cbmc_verify_x86_patch_rel32( void ) {
  uint8_t buf[ 128 ];
  memset( buf, 0, sizeof(buf) );
  uint32_t jmp_off = nondet_u8();
  uint32_t tgt_off = nondet_u8();
  __CPROVER_assume( jmp_off + 5U <= sizeof(buf) && tgt_off < sizeof(buf) );

  buf[ jmp_off ] = 0xE9U; /* jmp rel32 */
  int rc = fd_recomp_x86_patch_rel32( buf + jmp_off + 1U, buf + tgt_off );
  assert( rc == 0 );

  x86_cpu_t cpu = { 0 };
  uint32_t next = x86_decode_exec_one_ex( buf, jmp_off, (uint32_t)sizeof(buf), &cpu, 0, 0, 0 );
  assert( next == jmp_off + 5U );
  assert( cpu.branch_taken == 1U );
  assert( cpu.branch_target == tgt_off );
}
