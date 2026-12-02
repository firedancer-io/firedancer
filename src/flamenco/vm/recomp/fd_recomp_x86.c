#include "fd_recomp_x86.h"

/* Self-contained, verification-friendly x86_64 machine code emitter
   and RECOMP IR -> x86_64 backend. */

/* --- Low-level byte emission helpers --- */

#ifdef __CPROVER_LOOP_CONTRACTS__
#define FD_RECOMP_EMIT_CONTRACT(e) \
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( (e), sizeof(fd_recomp_emit_t) ) ) \
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( (e)->buf, (e)->cap ) ) \
  FD_RECOMP_FN_REQUIRES( (e)->pos <= (e)->cap && ((e)->overflow == 0 || (e)->overflow == 1) ) \
  FD_RECOMP_FN_ASSIGNS( (e)->pos, (e)->overflow, __CPROVER_object_upto( (e)->buf, (e)->cap ) ) \
  FD_RECOMP_FN_ENSURES( (e)->pos <= (e)->cap && ((e)->overflow == 0 || (e)->overflow == 1) )
#else
#define FD_RECOMP_EMIT_CONTRACT(e)
#endif

static inline void
emit_u8( fd_recomp_emit_t * e, uint8_t b )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  if( e->pos < e->cap ) {
    e->buf[ e->pos++ ] = b;
  } else {
    e->overflow = 1;
  }
}

static inline void
emit_u16( fd_recomp_emit_t * e, uint16_t v )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e, sizeof(fd_recomp_emit_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e->buf, e->cap ) )
  FD_RECOMP_FN_REQUIRES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_ASSIGNS( e->pos, e->overflow, __CPROVER_object_upto( e->buf, e->cap ) )
  FD_RECOMP_FN_ENSURES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
{
  emit_u8( e, (uint8_t)(v & 0xFFU) );
  emit_u8( e, (uint8_t)((v >> 8) & 0xFFU) );
}

static inline void
emit_u32( fd_recomp_emit_t * e, uint32_t v )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e, sizeof(fd_recomp_emit_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e->buf, e->cap ) )
  FD_RECOMP_FN_REQUIRES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_ASSIGNS( e->pos, e->overflow, __CPROVER_object_upto( e->buf, e->cap ) )
  FD_RECOMP_FN_ENSURES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
{
  emit_u8( e, (uint8_t)(v & 0xFFU) );
  emit_u8( e, (uint8_t)((v >>  8) & 0xFFU) );
  emit_u8( e, (uint8_t)((v >> 16) & 0xFFU) );
  emit_u8( e, (uint8_t)((v >> 24) & 0xFFU) );
}

static inline void
emit_u64( fd_recomp_emit_t * e, uint64_t v )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e, sizeof(fd_recomp_emit_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e->buf, e->cap ) )
  FD_RECOMP_FN_REQUIRES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_ASSIGNS( e->pos, e->overflow, __CPROVER_object_upto( e->buf, e->cap ) )
  FD_RECOMP_FN_ENSURES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
{
  emit_u32( e, (uint32_t)(v & 0xFFFFFFFFULL) );
  emit_u32( e, (uint32_t)(v >> 32) );
}

static inline void
patch_u32_at( fd_recomp_emit_t * e, uint32_t off, uint32_t v )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e, sizeof(fd_recomp_emit_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e->buf, e->cap ) )
  FD_RECOMP_FN_REQUIRES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_ASSIGNS( e->overflow, __CPROVER_object_upto( e->buf, e->cap ) )
  FD_RECOMP_FN_ENSURES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
{
  if( off <= e->cap && e->cap - off >= 4U ) {
    e->buf[ off + 0U ] = (uint8_t)(v & 0xFFU);
    e->buf[ off + 1U ] = (uint8_t)((v >>  8) & 0xFFU);
    e->buf[ off + 2U ] = (uint8_t)((v >> 16) & 0xFFU);
    e->buf[ off + 3U ] = (uint8_t)((v >> 24) & 0xFFU);
  } else {
    e->overflow = 1;
  }
}

static inline int
fits_i8( int64_t v ) {
  return v >= -128LL && v <= 127LL;
}

static inline int
fits_i32_u64( uint64_t v ) {
  return (uint64_t)(int64_t)(int32_t)v == v;
}

static inline uint8_t
rex_byte( int w, int r, int x, int b ) {
  return (uint8_t)(0x40U | (w ? 8U : 0U) | (r ? 4U : 0U) | (x ? 2U : 0U) | (b ? 1U : 0U));
}

static inline void
emit_rex( fd_recomp_emit_t * e, int w, uint8_t reg, uint8_t index, uint8_t rm, int force )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  uint8_t rex = rex_byte( w, (reg >> 3) & 1, (index >> 3) & 1, (rm >> 3) & 1 );
  if( force || rex != 0x40U ) emit_u8( e, rex );
}

static inline void
emit_modrm_rr( fd_recomp_emit_t * e, uint8_t reg, uint8_t rm )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  emit_u8( e, (uint8_t)(0xC0U | ((reg & 7U) << 3) | (rm & 7U)) );
}

/* ModRM (+ SIB for rsp/r12, + disp8/disp32 for rbp/r13 or nonzero disp) */
static inline void
emit_modrm_mem( fd_recomp_emit_t * e, uint8_t reg, uint8_t base, int32_t disp )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  uint8_t base_lo = base & 7U;
  uint8_t reg_lo  = reg & 7U;
  uint8_t mod;
  if( disp == 0 && base_lo != 5U ) {
    mod = 0U;
  } else if( fits_i8( (int64_t)disp ) ) {
    mod = 1U;
  } else {
    mod = 2U;
  }
  emit_u8( e, (uint8_t)((mod << 6) | (reg_lo << 3) | base_lo) );
  if( base_lo == 4U ) {
    emit_u8( e, 0x24U ); /* SIB: scale=0, index=4(none), base=4 */
  }
  if( mod == 1U ) {
    emit_u8( e, (uint8_t)(int8_t)disp );
  } else if( mod == 2U ) {
    emit_u32( e, (uint32_t)disp );
  }
}

/* ModRM + SIB for [base + index*(1<<scale_log2) + disp]; index != RSP(4) */
static inline void
emit_modrm_sib( fd_recomp_emit_t * e, uint8_t reg, uint8_t base, uint8_t index, uint8_t scale_log2, int32_t disp )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  uint8_t base_lo  = base & 7U;
  uint8_t index_lo = index & 7U;
  uint8_t reg_lo   = reg & 7U;
  uint8_t mod;
  if( disp == 0 && base_lo != 5U ) {
    mod = 0U;
  } else if( fits_i8( (int64_t)disp ) ) {
    mod = 1U;
  } else {
    mod = 2U;
  }
  emit_u8( e, (uint8_t)(((uint32_t)mod << 6) | ((uint32_t)reg_lo << 3) | 4U) );
  emit_u8( e, (uint8_t)((((uint32_t)scale_log2 & 3U) << 6) | ((uint32_t)index_lo << 3) | (uint32_t)base_lo) );
  if( mod == 1U ) {
    emit_u8( e, (uint8_t)(int8_t)disp );
  } else if( mod == 2U ) {
    emit_u32( e, (uint32_t)disp );
  }
}

/* --- Typed x86_64 instruction emitters --- */

static inline void
x86_push( fd_recomp_emit_t * e, uint8_t r ) {
  if( r >= 8U ) emit_u8( e, 0x41U );
  emit_u8( e, (uint8_t)(0x50U | (r & 7U)) );
}

static inline void
x86_pop( fd_recomp_emit_t * e, uint8_t r ) {
  if( r >= 8U ) emit_u8( e, 0x41U );
  emit_u8( e, (uint8_t)(0x58U | (r & 7U)) );
}

static inline void
x86_ret( fd_recomp_emit_t * e ) {
  emit_u8( e, 0xC3U );
}

static inline void
x86_mov_rr64( fd_recomp_emit_t * e, uint8_t dst, uint8_t src )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  if( dst == src ) return;
  emit_rex( e, 1, src, 0, dst, 0 );
  emit_u8( e, 0x89U );
  emit_modrm_rr( e, src, dst );
}

static inline void
x86_mov_rr32( fd_recomp_emit_t * e, uint8_t dst, uint8_t src )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  /* Always emits even if dst==src to zero-extend upper 32 bits */
  emit_rex( e, 0, src, 0, dst, 0 );
  emit_u8( e, 0x89U );
  emit_modrm_rr( e, src, dst );
}

static inline void
x86_movsxd( fd_recomp_emit_t * e, uint8_t dst, uint8_t src ) {
  emit_rex( e, 1, dst, 0, src, 0 );
  emit_u8( e, 0x63U );
  emit_modrm_rr( e, dst, src );
}

static inline void
x86_movzx_r32_r16( fd_recomp_emit_t * e, uint8_t dst, uint8_t src ) {
  emit_rex( e, 0, dst, 0, src, 0 );
  emit_u8( e, 0x0FU );
  emit_u8( e, 0xB7U );
  emit_modrm_rr( e, dst, src );
}

static inline void
x86_xor_rr32( fd_recomp_emit_t * e, uint8_t dst, uint8_t src ) {
  emit_rex( e, 0, src, 0, dst, 0 );
  emit_u8( e, 0x31U );
  emit_modrm_rr( e, src, dst );
}

static inline void
x86_mov_ri64( fd_recomp_emit_t * e, uint8_t dst, uint64_t imm )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  if( imm == 0ULL ) {
    x86_xor_rr32( e, dst, dst );
  } else if( imm <= 0xFFFFFFFFULL ) {
    emit_rex( e, 0, 0, 0, dst, 0 );
    emit_u8( e, (uint8_t)(0xB8U | (dst & 7U)) );
    emit_u32( e, (uint32_t)imm );
  } else if( fits_i32_u64( imm ) ) {
    emit_rex( e, 1, 0, 0, dst, 0 );
    emit_u8( e, 0xC7U );
    emit_modrm_rr( e, 0, dst );
    emit_u32( e, (uint32_t)(int32_t)(int64_t)imm );
  } else {
    emit_rex( e, 1, 0, 0, dst, 0 );
    emit_u8( e, (uint8_t)(0xB8U | (dst & 7U)) );
    emit_u64( e, imm );
  }
}

static inline void
x86_mov_ri32( fd_recomp_emit_t * e, uint8_t dst, uint32_t imm )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  if( imm == 0U ) {
    x86_xor_rr32( e, dst, dst );
  } else {
    emit_rex( e, 0, 0, 0, dst, 0 );
    emit_u8( e, (uint8_t)(0xB8U | (dst & 7U)) );
    emit_u32( e, imm );
  }
}

/* Standard ALU group: alu_ext in {0=ADD, 1=OR, 4=AND, 5=SUB, 6=XOR, 7=CMP} */
static inline void
x86_alu_rr( fd_recomp_emit_t * e, int w, uint8_t alu_ext, uint8_t dst, uint8_t src )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  emit_rex( e, w, src, 0, dst, 0 );
  emit_u8( e, (uint8_t)(((uint32_t)alu_ext << 3) | 0x01U) );
  emit_modrm_rr( e, src, dst );
}

static inline void
x86_alu_ri32( fd_recomp_emit_t * e, int w, uint8_t alu_ext, uint8_t dst, int32_t imm )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  emit_rex( e, w, 0, 0, dst, 0 );
  if( fits_i8( (int64_t)imm ) ) {
    emit_u8( e, 0x83U );
    emit_modrm_rr( e, alu_ext, dst );
    emit_u8( e, (uint8_t)(int8_t)imm );
  } else {
    emit_u8( e, 0x81U );
    emit_modrm_rr( e, alu_ext, dst );
    emit_u32( e, (uint32_t)imm );
  }
}

static inline void
x86_alu_ri64( fd_recomp_emit_t * e, uint8_t alu_ext, uint8_t dst, uint64_t imm )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  if( fits_i32_u64( imm ) ) {
    x86_alu_ri32( e, 1, alu_ext, dst, (int32_t)(int64_t)imm );
  } else {
    x86_mov_ri64( e, X86_REG_TMP1, imm );
    x86_alu_rr( e, 1, alu_ext, dst, X86_REG_TMP1 );
  }
}

static inline void
x86_test_rr( fd_recomp_emit_t * e, int w, uint8_t a, uint8_t b ) {
  emit_rex( e, w, b, 0, a, 0 );
  emit_u8( e, 0x85U );
  emit_modrm_rr( e, b, a );
}

static inline void
x86_test_ri32( fd_recomp_emit_t * e, int w, uint8_t a, uint32_t imm ) {
  emit_rex( e, w, 0, 0, a, 0 );
  emit_u8( e, 0xF7U );
  emit_modrm_rr( e, 0, a );
  emit_u32( e, imm );
}

static inline void
x86_imul_rr( fd_recomp_emit_t * e, int w, uint8_t dst, uint8_t src ) {
  emit_rex( e, w, dst, 0, src, 0 );
  emit_u8( e, 0x0FU );
  emit_u8( e, 0xAFU );
  emit_modrm_rr( e, dst, src );
}

static inline void
x86_imul_rri32( fd_recomp_emit_t * e, int w, uint8_t dst, uint8_t src, int32_t imm ) {
  emit_rex( e, w, dst, 0, src, 0 );
  if( fits_i8( (int64_t)imm ) ) {
    emit_u8( e, 0x6BU );
    emit_modrm_rr( e, dst, src );
    emit_u8( e, (uint8_t)(int8_t)imm );
  } else {
    emit_u8( e, 0x69U );
    emit_modrm_rr( e, dst, src );
    emit_u32( e, (uint32_t)imm );
  }
}

static inline void
x86_mul_r( fd_recomp_emit_t * e, int w, uint8_t src ) {
  /* RDX:RAX = RAX * src (unsigned) */
  emit_rex( e, w, 0, 0, src, 0 );
  emit_u8( e, 0xF7U );
  emit_modrm_rr( e, 4, src );
}

static inline void
x86_div_r( fd_recomp_emit_t * e, int w, uint8_t src ) {
  /* RAX = RDX:RAX / src, RDX = RDX:RAX % src (unsigned) */
  emit_rex( e, w, 0, 0, src, 0 );
  emit_u8( e, 0xF7U );
  emit_modrm_rr( e, 6, src );
}

static inline void
x86_neg_r( fd_recomp_emit_t * e, int w, uint8_t r ) {
  emit_rex( e, w, 0, 0, r, 0 );
  emit_u8( e, 0xF7U );
  emit_modrm_rr( e, 3, r );
}

/* Shift group: sh_ext in {4=SHL, 5=SHR, 7=SAR} */
static inline void
x86_shift_ri( fd_recomp_emit_t * e, int w, uint8_t sh_ext, uint8_t dst, uint8_t cnt )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  emit_rex( e, w, 0, 0, dst, 0 );
  if( cnt == 1U ) {
    emit_u8( e, 0xD1U );
    emit_modrm_rr( e, sh_ext, dst );
  } else {
    emit_u8( e, 0xC1U );
    emit_modrm_rr( e, sh_ext, dst );
    emit_u8( e, cnt );
  }
}

static inline void
x86_shift_cl( fd_recomp_emit_t * e, int w, uint8_t sh_ext, uint8_t dst ) {
  emit_rex( e, w, 0, 0, dst, 0 );
  emit_u8( e, 0xD3U );
  emit_modrm_rr( e, sh_ext, dst );
}

static inline void
x86_rol16_i( fd_recomp_emit_t * e, uint8_t dst, uint8_t cnt ) {
  emit_u8( e, 0x66U );
  emit_rex( e, 0, 0, 0, dst, 0 );
  emit_u8( e, 0xC1U );
  emit_modrm_rr( e, 0, dst );
  emit_u8( e, cnt );
}

static inline void
x86_bswap( fd_recomp_emit_t * e, int w, uint8_t dst ) {
  emit_rex( e, w, 0, 0, dst, 0 );
  emit_u8( e, 0x0FU );
  emit_u8( e, (uint8_t)(0xC8U | (dst & 7U)) );
}

static inline void
x86_lea_disp( fd_recomp_emit_t * e, uint8_t dst, uint8_t base, int32_t disp ) {
  emit_rex( e, 1, dst, 0, base, 0 );
  emit_u8( e, 0x8DU );
  emit_modrm_mem( e, dst, base, disp );
}

static inline void
x86_lea_sib( fd_recomp_emit_t * e, uint8_t dst, uint8_t base, uint8_t index, uint8_t scale_log2, int32_t disp ) {
  emit_rex( e, 1, dst, index, base, 0 );
  emit_u8( e, 0x8DU );
  emit_modrm_sib( e, dst, base, index, scale_log2, disp );
}

/* Memory loads/stores: [base + disp] */
static inline void
x86_ld64( fd_recomp_emit_t * e, uint8_t dst, uint8_t base, int32_t disp )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  emit_rex( e, 1, dst, 0, base, 0 );
  emit_u8( e, 0x8BU );
  emit_modrm_mem( e, dst, base, disp );
}

static inline void
x86_ld32( fd_recomp_emit_t * e, uint8_t dst, uint8_t base, int32_t disp ) {
  emit_rex( e, 0, dst, 0, base, 0 );
  emit_u8( e, 0x8BU );
  emit_modrm_mem( e, dst, base, disp );
}

static inline void
x86_ld16_zx( fd_recomp_emit_t * e, uint8_t dst, uint8_t base, int32_t disp ) {
  emit_rex( e, 0, dst, 0, base, 0 );
  emit_u8( e, 0x0FU );
  emit_u8( e, 0xB7U );
  emit_modrm_mem( e, dst, base, disp );
}

static inline void
x86_ld8_zx( fd_recomp_emit_t * e, uint8_t dst, uint8_t base, int32_t disp ) {
  emit_rex( e, 0, dst, 0, base, 0 );
  emit_u8( e, 0x0FU );
  emit_u8( e, 0xB6U );
  emit_modrm_mem( e, dst, base, disp );
}

static inline void
x86_st64( fd_recomp_emit_t * e, uint8_t base, int32_t disp, uint8_t src )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  emit_rex( e, 1, src, 0, base, 0 );
  emit_u8( e, 0x89U );
  emit_modrm_mem( e, src, base, disp );
}

static inline void
x86_st32( fd_recomp_emit_t * e, uint8_t base, int32_t disp, uint8_t src ) {
  emit_rex( e, 0, src, 0, base, 0 );
  emit_u8( e, 0x89U );
  emit_modrm_mem( e, src, base, disp );
}

static inline void
x86_st16( fd_recomp_emit_t * e, uint8_t base, int32_t disp, uint8_t src ) {
  emit_u8( e, 0x66U );
  emit_rex( e, 0, src, 0, base, 0 );
  emit_u8( e, 0x89U );
  emit_modrm_mem( e, src, base, disp );
}

static inline void
x86_st8( fd_recomp_emit_t * e, uint8_t base, int32_t disp, uint8_t src ) {
  /* CRITICAL: REX required when src in {4..7} so spl/bpl/sil/dil is encoded instead of ah..bh! */
  emit_rex( e, 0, src, 0, base, (src >= 4U) );
  emit_u8( e, 0x88U );
  emit_modrm_mem( e, src, base, disp );
}

static inline void
x86_st_imm( fd_recomp_emit_t * e, uint8_t log2_sz, uint8_t base, int32_t disp, uint64_t imm )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  if( log2_sz == 0U ) {
    emit_rex( e, 0, 0, 0, base, 0 );
    emit_u8( e, 0xC6U );
    emit_modrm_mem( e, 0, base, disp );
    emit_u8( e, (uint8_t)imm );
  } else if( log2_sz == 1U ) {
    emit_u8( e, 0x66U );
    emit_rex( e, 0, 0, 0, base, 0 );
    emit_u8( e, 0xC7U );
    emit_modrm_mem( e, 0, base, disp );
    emit_u16( e, (uint16_t)imm );
  } else if( log2_sz == 2U ) {
    emit_rex( e, 0, 0, 0, base, 0 );
    emit_u8( e, 0xC7U );
    emit_modrm_mem( e, 0, base, disp );
    emit_u32( e, (uint32_t)imm );
  } else {
    if( fits_i32_u64( imm ) ) {
      emit_rex( e, 1, 0, 0, base, 0 );
      emit_u8( e, 0xC7U );
      emit_modrm_mem( e, 0, base, disp );
      emit_u32( e, (uint32_t)(int32_t)(int64_t)imm );
    } else {
      x86_mov_ri64( e, X86_REG_TMP1, imm );
      x86_st64( e, base, disp, X86_REG_TMP1 );
    }
  }
}

/* Memory-operand ALU helpers: op dst, [base + disp] / [base + idx*scale + disp] */
static inline void
x86_cmp_rm64( fd_recomp_emit_t * e, uint8_t reg, uint8_t base, int32_t disp ) {
  emit_rex( e, 1, reg, 0, base, 0 );
  emit_u8( e, 0x3BU );
  emit_modrm_mem( e, reg, base, disp );
}

static inline void
x86_cmp_mr64( fd_recomp_emit_t * e, uint8_t base, int32_t disp, uint8_t reg ) {
  emit_rex( e, 1, reg, 0, base, 0 );
  emit_u8( e, 0x39U );
  emit_modrm_mem( e, reg, base, disp );
}

static inline void
x86_add_rm64( fd_recomp_emit_t * e, uint8_t dst, uint8_t base, int32_t disp ) {
  emit_rex( e, 1, dst, 0, base, 0 );
  emit_u8( e, 0x03U );
  emit_modrm_mem( e, dst, base, disp );
}

static inline void
x86_sub_rm64( fd_recomp_emit_t * e, uint8_t dst, uint8_t base, int32_t disp ) {
  emit_rex( e, 1, dst, 0, base, 0 );
  emit_u8( e, 0x2BU );
  emit_modrm_mem( e, dst, base, disp );
}

static inline void
x86_add_mi32_64( fd_recomp_emit_t * e, uint8_t base, int32_t disp, int32_t imm ) {
  emit_rex( e, 1, 0, 0, base, 0 );
  emit_u8( e, 0x81U );
  emit_modrm_mem( e, 0, base, disp );
  emit_u32( e, (uint32_t)imm );
}

static inline void
x86_sub_rm32_sib( fd_recomp_emit_t * e, uint8_t dst, uint8_t base, uint8_t idx, uint8_t sc, int32_t disp ) {
  emit_rex( e, 0, dst, idx, base, 0 );
  emit_u8( e, 0x2BU );
  emit_modrm_sib( e, dst, base, idx, sc, disp );
}

static inline void
x86_ld32_sib( fd_recomp_emit_t * e, uint8_t dst, uint8_t base, uint8_t idx, uint8_t sc, int32_t disp ) {
  emit_rex( e, 0, dst, idx, base, 0 );
  emit_u8( e, 0x8BU );
  emit_modrm_sib( e, dst, base, idx, sc, disp );
}

static inline void
x86_add_rm64_sib( fd_recomp_emit_t * e, uint8_t dst, uint8_t base, uint8_t idx, uint8_t sc, int32_t disp ) {
  emit_rex( e, 1, dst, idx, base, 0 );
  emit_u8( e, 0x03U );
  emit_modrm_sib( e, dst, base, idx, sc, disp );
}

/* Branches & Calls */
enum {
  X86_CC_B  = 0x82, /* jb  / jc  (unsigned <)  */
  X86_CC_AE = 0x83, /* jae / jnc (unsigned >=) */
  X86_CC_E  = 0x84, /* je  / jz                */
  X86_CC_NE = 0x85, /* jne / jnz               */
  X86_CC_BE = 0x86, /* jbe (unsigned <=)       */
  X86_CC_A  = 0x87, /* ja  (unsigned >)        */
  X86_CC_L  = 0x8C, /* jl  (signed <)          */
  X86_CC_GE = 0x8D, /* jge (signed >=)         */
  X86_CC_LE = 0x8E, /* jle (signed <=)         */
  X86_CC_G  = 0x8F  /* jg  (signed >)          */
};

static inline uint8_t
recomp_cond_to_x86_cc( uint8_t cond ) {
  switch( cond ) {
  case FD_RECOMP_COND_EQ:  return X86_CC_E;
  case FD_RECOMP_COND_NE:  return X86_CC_NE;
  case FD_RECOMP_COND_GT:  return X86_CC_A;
  case FD_RECOMP_COND_GE:  return X86_CC_AE;
  case FD_RECOMP_COND_LT:  return X86_CC_B;
  case FD_RECOMP_COND_LE:  return X86_CC_BE;
  case FD_RECOMP_COND_SGT: return X86_CC_G;
  case FD_RECOMP_COND_SGE: return X86_CC_GE;
  case FD_RECOMP_COND_SLT: return X86_CC_L;
  case FD_RECOMP_COND_SLE: return X86_CC_LE;
  case FD_RECOMP_COND_SET: return X86_CC_NE;
  default:              return X86_CC_NE;
  }
}

static inline uint32_t
x86_jmp_rel32_placeholder( fd_recomp_emit_t * e ) {
  emit_u8( e, 0xE9U );
  uint32_t patch_off = e->pos;
  emit_u32( e, 0U );
  return patch_off;
}

static inline uint32_t
x86_jcc_rel32_placeholder( fd_recomp_emit_t * e, uint8_t cc ) {
  emit_u8( e, 0x0FU );
  emit_u8( e, cc );
  uint32_t patch_off = e->pos;
  emit_u32( e, 0U );
  return patch_off;
}

static inline void
x86_jmp_target( fd_recomp_emit_t * e, uint8_t const * target ) {
  emit_u8( e, 0xE9U );
  int64_t diff = (int64_t)(uintptr_t)target - (int64_t)((uintptr_t)(e->buf + e->pos) + 4U);
  if( diff < INT32_MIN || diff > INT32_MAX ) e->overflow = 1;
  emit_u32( e, (uint32_t)(int32_t)diff );
}

static inline void
x86_jcc_target( fd_recomp_emit_t * e, uint8_t cc, uint8_t const * target ) {
  emit_u8( e, 0x0FU );
  emit_u8( e, cc );
  int64_t diff = (int64_t)(uintptr_t)target - (int64_t)((uintptr_t)(e->buf + e->pos) + 4U);
  if( diff < INT32_MIN || diff > INT32_MAX ) e->overflow = 1;
  emit_u32( e, (uint32_t)(int32_t)diff );
}

static inline void
x86_call_target( fd_recomp_emit_t * e, uint8_t const * target ) {
  emit_u8( e, 0xE8U );
  int64_t diff = (int64_t)(uintptr_t)target - (int64_t)((uintptr_t)(e->buf + e->pos) + 4U);
  if( diff < INT32_MIN || diff > INT32_MAX ) e->overflow = 1;
  emit_u32( e, (uint32_t)(int32_t)diff );
}

static inline void
x86_jmp_r( fd_recomp_emit_t * e, uint8_t r ) {
  emit_rex( e, 0, 0, 0, r, 0 );
  emit_u8( e, 0xFFU );
  emit_modrm_rr( e, 4, r );
}

static inline void
x86_jmp_m64( fd_recomp_emit_t * e, uint8_t base, int32_t disp ) {
  emit_rex( e, 0, 0, 0, base, 0 );
  emit_u8( e, 0xFFU );
  emit_modrm_mem( e, 4, base, disp );
}

static inline void
x86_call_m64( fd_recomp_emit_t * e, uint8_t base, int32_t disp ) {
  emit_rex( e, 0, 0, 0, base, 0 );
  emit_u8( e, 0xFFU );
  emit_modrm_mem( e, 2, base, disp );
}

static inline void
patch_branch_here( fd_recomp_emit_t * e, uint32_t patch_off ) {
  uint32_t rel = e->pos - (patch_off + 4U);
  patch_u32_at( e, patch_off, rel );
}

/* --- Emit a single pure ALU / endian IR op --- */

static void
emit_bin_rr_helper( fd_recomp_emit_t * e, int w, uint8_t alu_ext, int is_comm,
                    uint8_t d, uint8_t s0, uint8_t s1 )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  if( d == s0 ) {
    x86_alu_rr( e, w, alu_ext, d, s1 );
  } else if( is_comm && d == s1 ) {
    x86_alu_rr( e, w, alu_ext, d, s0 );
  } else if( d != s1 ) {
    if( w ) x86_mov_rr64( e, d, s0 );
    else    x86_mov_rr32( e, d, s0 );
    x86_alu_rr( e, w, alu_ext, d, s1 );
  } else {
    /* Non-commutative with d == s1 != s0: use TMP0 */
    if( w ) x86_mov_rr64( e, X86_REG_TMP0, s0 );
    else    x86_mov_rr32( e, X86_REG_TMP0, s0 );
    x86_alu_rr( e, w, alu_ext, X86_REG_TMP0, s1 );
    if( w ) x86_mov_rr64( e, d, X86_REG_TMP0 );
    else    x86_mov_rr32( e, d, X86_REG_TMP0 );
  }
}

static void
emit_var_shift( fd_recomp_emit_t * e, int w, uint8_t sh_ext,
                uint8_t d, uint8_t s0, uint8_t s1 )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  if( s1 == X86_RCX && (d != X86_RCX || d == s0) ) {
    if( d != s0 ) {
      if( w ) x86_mov_rr64( e, d, s0 );
      else    x86_mov_rr32( e, d, s0 );
    }
    x86_shift_cl( e, w, sh_ext, d );
  } else if( s1 == X86_RCX ) {
    /* d == s1 == RCX && d != s0: stage s0 in TMP0 so CL is not clobbered before shift */
    if( w ) x86_mov_rr64( e, X86_REG_TMP0, s0 );
    else    x86_mov_rr32( e, X86_REG_TMP0, s0 );
    x86_shift_cl( e, w, sh_ext, X86_REG_TMP0 );
    if( w ) x86_mov_rr64( e, d, X86_REG_TMP0 );
    else    x86_mov_rr32( e, d, X86_REG_TMP0 );
  } else if( d != X86_RCX && d == s0 ) {
    x86_mov_rr64( e, X86_REG_TMP0, X86_RCX );
    x86_mov_rr64( e, X86_RCX, s1 );
    x86_shift_cl( e, w, sh_ext, d );
    x86_mov_rr64( e, X86_RCX, X86_REG_TMP0 );
  } else {
    /* General case (handles d == RCX or d != s0 without aliasing) */
    if( w ) x86_mov_rr64( e, X86_REG_TMP1, s0 );
    else    x86_mov_rr32( e, X86_REG_TMP1, s0 );
    x86_mov_rr64( e, X86_REG_TMP0, X86_RCX );
    x86_mov_rr64( e, X86_RCX, s1 );
    x86_shift_cl( e, w, sh_ext, X86_REG_TMP1 );
    x86_mov_rr64( e, X86_RCX, X86_REG_TMP0 );
    if( w ) x86_mov_rr64( e, d, X86_REG_TMP1 );
    else    x86_mov_rr32( e, d, X86_REG_TMP1 );
  }
}

/* Constant unsigned 32-bit div/rem via Granlund-Montgomery (zero rax/rdx clobber!) */
static void
emit_udiv_urem_imm32( fd_recomp_emit_t * e, int is_rem, uint8_t d, uint8_t s0, uint32_t imm )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e, sizeof(fd_recomp_emit_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e->buf, e->cap ) )
  FD_RECOMP_FN_REQUIRES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_ASSIGNS( e->pos, e->overflow, __CPROVER_object_upto( e->buf, e->cap ) )
  FD_RECOMP_FN_ENSURES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
{
  if( imm == 0U ) return;
  if( imm == 1U ) {
    if( is_rem ) x86_xor_rr32( e, d, d );
    else         x86_mov_rr32( e, d, s0 );
    return;
  }
  if( (imm & (imm - 1U)) == 0U ) {
    uint8_t sh = 0U;
    while( (imm >> sh) > 1U )
      FD_RECOMP_LOOP_ASSIGNS( sh )
      FD_RECOMP_LOOP_INVARIANT( sh < 32U && (imm >> sh) >= 1U )
      FD_RECOMP_LOOP_DECREASES( 32U - sh )
    {
      sh++;
    }
    if( d != s0 ) x86_mov_rr32( e, d, s0 );
    if( is_rem ) x86_alu_ri32( e, 0, 4, d, (int32_t)(imm - 1U) );
    else         x86_shift_ri( e, 0, 5, d, sh );
    return;
  }
  fd_recomp_udiv32_magic_t m = fd_recomp_udiv32_magic_compute( imm );
  x86_mov_rr32( e, X86_REG_TMP0, s0 );             /* TMP0 = (u64)(u32)n */
  x86_mov_ri32( e, X86_REG_TMP1, (uint32_t)m.mul );/* TMP1 = (u64)(u32)mul */
  x86_imul_rr( e, 1, X86_REG_TMP1, X86_REG_TMP0 ); /* TMP1 = n * mul (64b) */
  x86_shift_ri( e, 1, 5, X86_REG_TMP1, 32 );       /* TMP1 = t = hi32 */
  if( !m.add ) {
    if( m.shift ) x86_shift_ri( e, 0, 5, X86_REG_TMP1, m.shift ); /* TMP1 = q */
  } else {
    /* q = (((n - t) >> 1) + t) >> shift; keep TMP0 = n if is_rem! */
    if( is_rem ) x86_st64( e, X86_RSP, FD_RECOMP_STK_SCRATCH0, X86_REG_TMP0 );
    x86_alu_rr( e, 0, 5, X86_REG_TMP0, X86_REG_TMP1 ); /* TMP0 = n - t */
    x86_shift_ri( e, 0, 5, X86_REG_TMP0, 1 );          /* TMP0 = (n - t) >> 1 */
    x86_alu_rr( e, 0, 0, X86_REG_TMP1, X86_REG_TMP0 ); /* TMP1 = ((n - t) >> 1) + t */
    if( m.shift ) x86_shift_ri( e, 0, 5, X86_REG_TMP1, m.shift ); /* TMP1 = q */
    if( is_rem ) x86_ld32( e, X86_REG_TMP0, X86_RSP, FD_RECOMP_STK_SCRATCH0 );
  }
  if( !is_rem ) {
    x86_mov_rr32( e, d, X86_REG_TMP1 );
  } else {
    /* rem = n - q * imm */
    x86_imul_rri32( e, 0, X86_REG_TMP1, X86_REG_TMP1, (int32_t)imm );
    x86_alu_rr( e, 0, 5, X86_REG_TMP0, X86_REG_TMP1 );
    x86_mov_rr32( e, d, X86_REG_TMP0 );
  }
}

/* Constant unsigned 64-bit div/rem via Granlund-Montgomery */
static void
emit_udiv_urem_imm64( fd_recomp_emit_t * e, int is_rem, uint8_t d, uint8_t s0, uint64_t imm )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e, sizeof(fd_recomp_emit_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e->buf, e->cap ) )
  FD_RECOMP_FN_REQUIRES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_ASSIGNS( e->pos, e->overflow, __CPROVER_object_upto( e->buf, e->cap ) )
  FD_RECOMP_FN_ENSURES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
{
  if( imm == 0ULL ) return;
  if( imm == 1ULL ) {
    if( is_rem ) x86_xor_rr32( e, d, d );
    else         x86_mov_rr64( e, d, s0 );
    return;
  }
  if( (imm & (imm - 1ULL)) == 0ULL ) {
    uint8_t sh = 0U;
    while( (imm >> sh) > 1ULL )
      FD_RECOMP_LOOP_ASSIGNS( sh )
      FD_RECOMP_LOOP_INVARIANT( sh < 64U && (imm >> sh) >= 1ULL )
      FD_RECOMP_LOOP_DECREASES( 64U - sh )
    {
      sh++;
    }
    if( d != s0 ) x86_mov_rr64( e, d, s0 );
    if( is_rem ) x86_alu_ri64( e, 4, d, imm - 1ULL );
    else         x86_shift_ri( e, 1, 5, d, sh );
    return;
  }
  fd_recomp_udiv64_magic_t m = fd_recomp_udiv64_magic_compute( imm );
  /* Save RAX (r0) and RDX (r2) */
  x86_st64( e, X86_RSP, FD_RECOMP_STK_SCRATCH0, X86_RAX );
  x86_st64( e, X86_RSP, FD_RECOMP_STK_SCRATCH1, X86_RDX );

  x86_mov_rr64( e, X86_REG_TMP0, s0 );     /* TMP0 = n */
  x86_mov_rr64( e, X86_RAX, X86_REG_TMP0 );/* RAX  = n */
  x86_mov_ri64( e, X86_REG_TMP1, m.mul );  /* TMP1 = mul */
  x86_mul_r( e, 1, X86_REG_TMP1 );         /* RDX  = t = hi64(n * mul) */
  if( !m.add ) {
    x86_mov_rr64( e, X86_REG_TMP1, X86_RDX );
    if( m.shift ) x86_shift_ri( e, 1, 5, X86_REG_TMP1, m.shift ); /* TMP1 = q */
  } else {
    /* TMP1 = (((n - t) >> 1) + t) >> shift; keep TMP0 = n */
    x86_mov_rr64( e, X86_REG_TMP1, X86_REG_TMP0 );
    x86_alu_rr( e, 1, 5, X86_REG_TMP1, X86_RDX );      /* TMP1 = n - t */
    x86_shift_ri( e, 1, 5, X86_REG_TMP1, 1 );          /* TMP1 = (n - t) >> 1 */
    x86_alu_rr( e, 1, 0, X86_REG_TMP1, X86_RDX );      /* TMP1 = ((n - t) >> 1) + t */
    if( m.shift ) x86_shift_ri( e, 1, 5, X86_REG_TMP1, m.shift );
  }
  if( is_rem ) {
    /* TMP0 = n - q * imm */
    if( fits_i32_u64( imm ) ) {
      x86_imul_rri32( e, 1, X86_REG_TMP1, X86_REG_TMP1, (int32_t)(int64_t)imm );
    } else {
      x86_mov_ri64( e, X86_RAX, imm );
      x86_imul_rr( e, 1, X86_REG_TMP1, X86_RAX );
    }
    x86_alu_rr( e, 1, 5, X86_REG_TMP0, X86_REG_TMP1 );
    x86_mov_rr64( e, X86_REG_TMP1, X86_REG_TMP0 );
  }

  /* Restore RAX and RDX, then write d */
  x86_ld64( e, X86_RAX, X86_RSP, FD_RECOMP_STK_SCRATCH0 );
  x86_ld64( e, X86_RDX, X86_RSP, FD_RECOMP_STK_SCRATCH1 );
  x86_mov_rr64( e, d, X86_REG_TMP1 );
}

void
fd_recomp_x86_emit_pure_op( fd_recomp_emit_t * e, fd_recomp_op_t const * op )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e, sizeof(fd_recomp_emit_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e->buf, e->cap ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_r_ok( op, sizeof(fd_recomp_op_t) ) )
  FD_RECOMP_FN_REQUIRES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_ASSIGNS( e->pos, e->overflow, __CPROVER_object_upto( e->buf, e->cap ) )
  FD_RECOMP_FN_ENSURES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
{
  uint8_t d  = (op->dst  < FD_RECOMP_REG_CNT) ? fd_recomp_x86_reg_map[ op->dst  ] : 0;
  uint8_t s0 = (op->src0 < FD_RECOMP_REG_CNT) ? fd_recomp_x86_reg_map[ op->src0 ] : 0;
  uint8_t s1 = (op->src1 < FD_RECOMP_REG_CNT) ? fd_recomp_x86_reg_map[ op->src1 ] : 0;

  switch( op->opc ) {
  case FD_RECOMP_OP_NOP:
    break;

  case FD_RECOMP_OP_MOVI:
    x86_mov_ri64( e, d, op->imm );
    break;

  case FD_RECOMP_OP_MOV:
    x86_mov_rr64( e, d, s0 );
    break;

  case FD_RECOMP_OP_MOV32:
  case FD_RECOMP_OP_EXT32U:
    x86_mov_rr32( e, d, s0 );
    break;

  case FD_RECOMP_OP_EXT16U:
    x86_movzx_r32_r16( e, d, s0 );
    break;

  case FD_RECOMP_OP_BSWAP16:
    x86_movzx_r32_r16( e, d, s0 );
    x86_rol16_i( e, d, 8 );
    break;

  case FD_RECOMP_OP_BSWAP32:
    x86_mov_rr32( e, d, s0 );
    x86_bswap( e, 0, d );
    break;

  case FD_RECOMP_OP_BSWAP64:
    x86_mov_rr64( e, d, s0 );
    x86_bswap( e, 1, d );
    break;

  /* --- 64-bit ALU --- */
  case FD_RECOMP_OP_ADD64:
    if( d != s0 && d != s1 && s1 != X86_RSP ) {
      x86_lea_sib( e, d, s0, s1, 0, 0 );
    } else {
      emit_bin_rr_helper( e, 1, 0, 1, d, s0, s1 );
    }
    break;
  case FD_RECOMP_OP_ADDI64:
    if( d != s0 && fits_i32_u64( op->imm ) ) {
      x86_lea_disp( e, d, s0, (int32_t)(int64_t)op->imm );
    } else {
      x86_mov_rr64( e, d, s0 );
      x86_alu_ri64( e, 0, d, op->imm );
    }
    break;
  case FD_RECOMP_OP_SUB64:
    emit_bin_rr_helper( e, 1, 5, 0, d, s0, s1 );
    break;
  case FD_RECOMP_OP_SUBI64:
    x86_mov_rr64( e, d, s0 );
    x86_alu_ri64( e, 5, d, op->imm );
    break;
  case FD_RECOMP_OP_MUL64:
    if( d == s0 )      x86_imul_rr( e, 1, d, s1 );
    else if( d == s1 ) x86_imul_rr( e, 1, d, s0 );
    else             { x86_mov_rr64( e, d, s0 ); x86_imul_rr( e, 1, d, s1 ); }
    break;
  case FD_RECOMP_OP_MULI64:
    if( fits_i32_u64( op->imm ) ) {
      x86_imul_rri32( e, 1, d, s0, (int32_t)(int64_t)op->imm );
    } else {
      x86_mov_ri64( e, X86_REG_TMP1, op->imm );
      x86_mov_rr64( e, d, s0 );
      x86_imul_rr( e, 1, d, X86_REG_TMP1 );
    }
    break;
  case FD_RECOMP_OP_UDIVI64:
    emit_udiv_urem_imm64( e, 0, d, s0, op->imm );
    break;
  case FD_RECOMP_OP_UREMI64:
    emit_udiv_urem_imm64( e, 1, d, s0, op->imm );
    break;
  case FD_RECOMP_OP_OR64:
    emit_bin_rr_helper( e, 1, 1, 1, d, s0, s1 );
    break;
  case FD_RECOMP_OP_ORI64:
    x86_mov_rr64( e, d, s0 );
    x86_alu_ri64( e, 1, d, op->imm );
    break;
  case FD_RECOMP_OP_AND64:
    emit_bin_rr_helper( e, 1, 4, 1, d, s0, s1 );
    break;
  case FD_RECOMP_OP_ANDI64:
    x86_mov_rr64( e, d, s0 );
    x86_alu_ri64( e, 4, d, op->imm );
    break;
  case FD_RECOMP_OP_XOR64:
    emit_bin_rr_helper( e, 1, 6, 1, d, s0, s1 );
    break;
  case FD_RECOMP_OP_XORI64:
    x86_mov_rr64( e, d, s0 );
    x86_alu_ri64( e, 6, d, op->imm );
    break;
  case FD_RECOMP_OP_SHL64:
    emit_var_shift( e, 1, 4, d, s0, s1 );
    break;
  case FD_RECOMP_OP_SHLI64:
    x86_mov_rr64( e, d, s0 );
    if( op->imm & 63U ) x86_shift_ri( e, 1, 4, d, (uint8_t)(op->imm & 63U) );
    break;
  case FD_RECOMP_OP_SHR64:
    emit_var_shift( e, 1, 5, d, s0, s1 );
    break;
  case FD_RECOMP_OP_SHRI64:
    x86_mov_rr64( e, d, s0 );
    if( op->imm & 63U ) x86_shift_ri( e, 1, 5, d, (uint8_t)(op->imm & 63U) );
    break;
  case FD_RECOMP_OP_SAR64:
    emit_var_shift( e, 1, 7, d, s0, s1 );
    break;
  case FD_RECOMP_OP_SARI64:
    x86_mov_rr64( e, d, s0 );
    if( op->imm & 63U ) x86_shift_ri( e, 1, 7, d, (uint8_t)(op->imm & 63U) );
    break;
  case FD_RECOMP_OP_NEG64:
    x86_mov_rr64( e, d, s0 );
    x86_neg_r( e, 1, d );
    break;

  /* --- 32-bit ALU (sign-extending ADD/SUB/MUL, zero-extending others) --- */
  case FD_RECOMP_OP_ADD32_SEXT:
    emit_bin_rr_helper( e, 0, 0, 1, d, s0, s1 );
    x86_movsxd( e, d, d );
    break;
  case FD_RECOMP_OP_ADDI32_SEXT:
    if( d != s0 ) x86_mov_rr32( e, d, s0 );
    x86_alu_ri32( e, 0, 0, d, (int32_t)(uint32_t)op->imm );
    x86_movsxd( e, d, d );
    break;
  case FD_RECOMP_OP_SUB32_SEXT:
    emit_bin_rr_helper( e, 0, 5, 0, d, s0, s1 );
    x86_movsxd( e, d, d );
    break;
  case FD_RECOMP_OP_SUBI32_SEXT:
    if( d != s0 ) x86_mov_rr32( e, d, s0 );
    x86_alu_ri32( e, 0, 5, d, (int32_t)(uint32_t)op->imm );
    x86_movsxd( e, d, d );
    break;
  case FD_RECOMP_OP_MUL32_SEXT:
    if( d == s0 )      x86_imul_rr( e, 0, d, s1 );
    else if( d == s1 ) x86_imul_rr( e, 0, d, s0 );
    else             { x86_mov_rr32( e, d, s0 ); x86_imul_rr( e, 0, d, s1 ); }
    x86_movsxd( e, d, d );
    break;
  case FD_RECOMP_OP_MULI32_SEXT:
    x86_imul_rri32( e, 0, d, s0, (int32_t)(uint32_t)op->imm );
    x86_movsxd( e, d, d );
    break;
  case FD_RECOMP_OP_UDIVI32:
    emit_udiv_urem_imm32( e, 0, d, s0, (uint32_t)op->imm );
    break;
  case FD_RECOMP_OP_UREMI32:
    emit_udiv_urem_imm32( e, 1, d, s0, (uint32_t)op->imm );
    break;
  case FD_RECOMP_OP_OR32:
    emit_bin_rr_helper( e, 0, 1, 1, d, s0, s1 );
    break;
  case FD_RECOMP_OP_ORI32:
    if( d != s0 ) x86_mov_rr32( e, d, s0 );
    x86_alu_ri32( e, 0, 1, d, (int32_t)(uint32_t)op->imm );
    break;
  case FD_RECOMP_OP_AND32:
    emit_bin_rr_helper( e, 0, 4, 1, d, s0, s1 );
    break;
  case FD_RECOMP_OP_ANDI32:
    if( d != s0 ) x86_mov_rr32( e, d, s0 );
    x86_alu_ri32( e, 0, 4, d, (int32_t)(uint32_t)op->imm );
    break;
  case FD_RECOMP_OP_XOR32:
    emit_bin_rr_helper( e, 0, 6, 1, d, s0, s1 );
    break;
  case FD_RECOMP_OP_XORI32:
    if( d != s0 ) x86_mov_rr32( e, d, s0 );
    x86_alu_ri32( e, 0, 6, d, (int32_t)(uint32_t)op->imm );
    break;
  case FD_RECOMP_OP_SHL32:
    emit_var_shift( e, 0, 4, d, s0, s1 );
    break;
  case FD_RECOMP_OP_SHLI32:
    x86_mov_rr32( e, d, s0 );
    if( op->imm & 31U ) x86_shift_ri( e, 0, 4, d, (uint8_t)(op->imm & 31U) );
    break;
  case FD_RECOMP_OP_SHR32:
    emit_var_shift( e, 0, 5, d, s0, s1 );
    break;
  case FD_RECOMP_OP_SHRI32:
    x86_mov_rr32( e, d, s0 );
    if( op->imm & 31U ) x86_shift_ri( e, 0, 5, d, (uint8_t)(op->imm & 31U) );
    break;
  case FD_RECOMP_OP_SAR32:
    emit_var_shift( e, 0, 7, d, s0, s1 );
    break;
  case FD_RECOMP_OP_SARI32:
    x86_mov_rr32( e, d, s0 );
    if( op->imm & 31U ) x86_shift_ri( e, 0, 7, d, (uint8_t)(op->imm & 31U) );
    break;
  case FD_RECOMP_OP_NEG32:
    x86_mov_rr32( e, d, s0 );
    x86_neg_r( e, 0, d );
    break;

  default:
    break;
  }
}

/* --- Save/restore all 11 guest regs to/from vm->reg[0..10] --- */

static void
emit_save_guest_regs( fd_recomp_emit_t * e, fd_recomp_x86_layout_t const * lay ) {
  for( uint8_t i = 0U; i < FD_RECOMP_REG_CNT; i++ ) {
    x86_st64( e, X86_REG_VM, lay->vm_reg_off + (int32_t)(i * 8U), fd_recomp_x86_reg_map[ i ] );
  }
}

static void
emit_load_guest_regs( fd_recomp_emit_t * e, fd_recomp_x86_layout_t const * lay ) {
  for( uint8_t i = 0U; i < FD_RECOMP_REG_CNT; i++ ) {
    x86_ld64( e, fd_recomp_x86_reg_map[ i ], X86_REG_VM, lay->vm_reg_off + (int32_t)(i * 8U) );
  }
}

/* Save/restore caller-saved guest regs (rax, rcx, rdx, rsi, r8, r9, r10, r11)
   around a C helper call.  Note: 8 pushes = 64 bytes (maintains 16B alignment!). */
static uint8_t const caller_saved_regs[8] = {
  X86_RAX, X86_RCX, X86_RDX, X86_RSI, X86_R8, X86_R9, X86_R10, X86_R11
};

static void
emit_push_caller_saved( fd_recomp_emit_t * e ) {
  for( int i = 0; i < 8; i++ ) x86_push( e, caller_saved_regs[ i ] );
}

static void
emit_pop_caller_saved( fd_recomp_emit_t * e ) {
  for( int i = 7; i >= 0; i-- ) x86_pop( e, caller_saved_regs[ i ] );
}

static void
emit_trampoline_epilogue( fd_recomp_emit_t * e ) {
  /* Return value is already in RAX */
  x86_alu_ri32( e, 1, 0, X86_RSP, FD_RECOMP_STK_FRAME_SZ ); /* add rsp, 72 */
  x86_pop( e, X86_R15 );
  x86_pop( e, X86_R14 );
  x86_pop( e, X86_R13 );
  x86_pop( e, X86_R12 );
  x86_pop( e, X86_RBP );
  x86_pop( e, X86_RBX );
  x86_ret( e );
}

/* --- Emit shared trampoline and stubs (called once per code cache) --- */

int
fd_recomp_x86_emit_stubs( fd_recomp_emit_t *             e,
                       fd_recomp_x86_layout_t const * lay,
                       fd_recomp_x86_stubs_t *        stubs ) {
  /* 1. trampoline_enter(fd_vm_t * rdi, uint8_t * rsi, fd_recomp_rt_t * rdx) */
  stubs->trampoline_enter = e->buf + e->pos;
  x86_push( e, X86_RBX );
  x86_push( e, X86_RBP );
  x86_push( e, X86_R12 );
  x86_push( e, X86_R13 );
  x86_push( e, X86_R14 );
  x86_push( e, X86_R15 );
  x86_alu_ri32( e, 1, 5, X86_RSP, FD_RECOMP_STK_FRAME_SZ ); /* sub rsp, 72 -> 16B aligned! */

  x86_mov_rr64( e, X86_REG_VM, X86_RDI );   /* r12 = vm */
  x86_mov_rr64( e, X86_REG_TMP1, X86_RSI ); /* r15 = tb_code */
  x86_st64( e, X86_RSP, FD_RECOMP_STK_RT, X86_RDX );

  /* Load rt->jmp_cache and rt->prog_key into stack frame */
  x86_ld64( e, X86_REG_TMP0, X86_RDX, lay->rt_jmp_cache_off );
  x86_st64( e, X86_RSP, FD_RECOMP_STK_JMP_CACHE, X86_REG_TMP0 );
  x86_ld64( e, X86_REG_TMP0, X86_RDX, lay->rt_prog_key_off );
  x86_st64( e, X86_RSP, FD_RECOMP_STK_PROG_KEY, X86_REG_TMP0 );

  /* Compute ic_cu_anchor = vm->ic + vm->cu */
  x86_ld64( e, X86_REG_CU, X86_REG_VM, lay->vm_cu_off );
  x86_ld64( e, X86_REG_TMP0, X86_REG_VM, lay->vm_ic_off );
  x86_alu_rr( e, 1, 0, X86_REG_TMP0, X86_REG_CU );
  x86_st64( e, X86_RSP, FD_RECOMP_STK_ANCHOR, X86_REG_TMP0 );

  /* Compute frame_haddr = &vm->stack[0] + (vm->frame_cnt + 1) * 4096 */
  x86_ld64( e, X86_REG_TMP0, X86_REG_VM, lay->vm_frame_cnt_off );
  x86_alu_ri32( e, 1, 0, X86_REG_TMP0, 1 );
  x86_shift_ri( e, 1, 4, X86_REG_TMP0, 12 );
  x86_alu_rr( e, 1, 0, X86_REG_TMP0, X86_REG_VM );
  x86_alu_ri32( e, 1, 0, X86_REG_TMP0, lay->vm_stack_off );
  x86_st64( e, X86_RSP, FD_RECOMP_STK_FRAME_HADDR, X86_REG_TMP0 );

  /* frame_clean_cnt = vm->stack_clean >> 12 */
  x86_ld64( e, X86_REG_TMP0, X86_REG_VM, lay->vm_stack_clean_off );
  x86_shift_ri( e, 1, 5, X86_REG_TMP0, 12 );
  x86_st64( e, X86_RSP, FD_RECOMP_STK_FRAME_CLEAN, X86_REG_TMP0 );

  /* Load all 11 guest regs and jump to TB */
  emit_load_guest_regs( e, lay );
  x86_jmp_r( e, X86_REG_TMP1 );

  /* 2. stub_exit_halt: RDI = exit_pc.  CU already billed in RBP. */
  stubs->stub_exit_halt = e->buf + e->pos;
  emit_save_guest_regs( e, lay );
  x86_st64( e, X86_REG_VM, lay->vm_pc_off, X86_REG_TMP0 );
  x86_st64( e, X86_REG_VM, lay->vm_cu_off, X86_REG_CU );
  x86_ld64( e, X86_REG_TMP1, X86_RSP, FD_RECOMP_STK_ANCHOR );
  x86_alu_rr( e, 1, 5, X86_REG_TMP1, X86_REG_CU );
  x86_st64( e, X86_REG_VM, lay->vm_ic_off, X86_REG_TMP1 );
  x86_mov_ri32( e, X86_RAX, FD_RECOMP_EXIT_HALT );
  emit_trampoline_epilogue( e );

  /* 2b. stub_exit_interp: RDI = tb_start_pc.  Zero insns of this TB executed;
         save guest state cleanly and hand off to interpreter for exact CU cutoff. */
  stubs->stub_exit_interp = e->buf + e->pos;
  emit_save_guest_regs( e, lay );
  x86_st64( e, X86_REG_VM, lay->vm_pc_off, X86_REG_TMP0 );
  x86_st64( e, X86_REG_VM, lay->vm_cu_off, X86_REG_CU );
  x86_ld64( e, X86_REG_TMP1, X86_RSP, FD_RECOMP_STK_ANCHOR );
  x86_alu_rr( e, 1, 5, X86_REG_TMP1, X86_REG_CU );
  x86_st64( e, X86_REG_VM, lay->vm_ic_off, X86_REG_TMP1 );
  x86_mov_ri32( e, X86_RAX, FD_RECOMP_EXIT_INTERP );
  emit_trampoline_epilogue( e );

  /* 3. stub_exit_chain: EDI = tb_idx, R15D = slot (0 or 1).  CU already billed. */
  stubs->stub_exit_chain = e->buf + e->pos;
  emit_save_guest_regs( e, lay );
  x86_st64( e, X86_REG_VM, lay->vm_cu_off, X86_REG_CU );
  x86_ld64( e, X86_RAX, X86_RSP, FD_RECOMP_STK_ANCHOR );
  x86_alu_rr( e, 1, 5, X86_RAX, X86_REG_CU );
  x86_st64( e, X86_REG_VM, lay->vm_ic_off, X86_RAX );
  x86_ld64( e, X86_RAX, X86_RSP, FD_RECOMP_STK_RT );
  x86_st32( e, X86_RAX, lay->rt_exit_tb_idx_off, X86_REG_TMP0 );
  x86_st32( e, X86_RAX, lay->rt_exit_slot_off, X86_REG_TMP1 );
  x86_mov_ri32( e, X86_RAX, FD_RECOMP_EXIT_CHAIN );
  emit_trampoline_epilogue( e );

  /* 4. stub_exit_indirect: RDI = target_pc.  CU already billed. */
  stubs->stub_exit_indirect = e->buf + e->pos;
  emit_save_guest_regs( e, lay );
  x86_st64( e, X86_REG_VM, lay->vm_pc_off, X86_REG_TMP0 );
  x86_st64( e, X86_REG_VM, lay->vm_cu_off, X86_REG_CU );
  x86_ld64( e, X86_RAX, X86_RSP, FD_RECOMP_STK_ANCHOR );
  x86_alu_rr( e, 1, 5, X86_RAX, X86_REG_CU );
  x86_st64( e, X86_REG_VM, lay->vm_ic_off, X86_RAX );
  x86_mov_ri32( e, X86_RAX, FD_RECOMP_EXIT_INDIRECT );
  emit_trampoline_epilogue( e );

  /* 5. stub_ooc: RDI = fault_pc, R15D = ic_cnt (RBP was already subbed & borrowed!) */
  stubs->stub_ooc = e->buf + e->pos;
  emit_save_guest_regs( e, lay );
  /* Restore old_cu = RBP + ic_cnt, then ic = (anchor - old_cu) + ic_cnt = anchor - RBP! */
  x86_ld64( e, X86_RAX, X86_RSP, FD_RECOMP_STK_ANCHOR );
  x86_alu_rr( e, 1, 5, X86_RAX, X86_REG_CU ); /* anchor - (old_cu - ic_cnt) = old_ic + ic_cnt! */
  x86_st64( e, X86_REG_VM, lay->vm_ic_off, X86_RAX );
  x86_xor_rr32( e, X86_RAX, X86_RAX );
  x86_st64( e, X86_REG_VM, lay->vm_cu_off, X86_RAX );
  x86_st64( e, X86_REG_VM, lay->vm_pc_off, X86_REG_TMP0 );
  x86_ld64( e, X86_RAX, X86_RSP, FD_RECOMP_STK_RT );
  x86_st_imm( e, 2, X86_RAX, lay->rt_exit_fault_off, FD_RECOMP_FAULT_EXCEEDED_CU );
  x86_mov_ri32( e, X86_RAX, FD_RECOMP_EXIT_FAULT );
  emit_trampoline_epilogue( e );

  /* 6. stub_fault (mid-TB fault):
        EDI = fault_code, R15D = insn_idx, [rsp+STK_SCRATCH1] = fault_pc.
        Exact INTERP_FAULT semantics:
          ic += insn_idx
          if insn_idx > cu: fault = EXCEEDED_CU, cu = 0
          else: cu -= insn_idx */
  stubs->stub_fault = e->buf + e->pos;
  emit_save_guest_regs( e, lay );
  /* Compute new ic = (anchor - cu) + insn_idx */
  x86_ld64( e, X86_RAX, X86_RSP, FD_RECOMP_STK_ANCHOR );
  x86_alu_rr( e, 1, 5, X86_RAX, X86_REG_CU );
  x86_alu_rr( e, 1, 0, X86_RAX, X86_REG_TMP1 );
  x86_st64( e, X86_REG_VM, lay->vm_ic_off, X86_RAX );
  /* Check cu >= insn_idx */
  x86_alu_rr( e, 1, 5, X86_REG_CU, X86_REG_TMP1 ); /* cu -= insn_idx */
  uint32_t jae_ok = x86_jcc_rel32_placeholder( e, X86_CC_AE );
  /* Overran CU */
  x86_xor_rr32( e, X86_REG_CU, X86_REG_CU );
  x86_mov_ri32( e, X86_REG_TMP0, FD_RECOMP_FAULT_EXCEEDED_CU );
  patch_branch_here( e, jae_ok );
  x86_st64( e, X86_REG_VM, lay->vm_cu_off, X86_REG_CU );
  x86_ld64( e, X86_RAX, X86_RSP, FD_RECOMP_STK_SCRATCH1 );
  x86_st64( e, X86_REG_VM, lay->vm_pc_off, X86_RAX );
  x86_ld64( e, X86_RAX, X86_RSP, FD_RECOMP_STK_RT );
  x86_st32( e, X86_RAX, lay->rt_exit_fault_off, X86_REG_TMP0 );
  x86_mov_ri32( e, X86_RAX, FD_RECOMP_EXIT_FAULT );
  emit_trampoline_epilogue( e );

  /* 7. stub_fault_cur (post-CU-bill fault, e.g. sigstack/sigtextbr/sigillbr):
        EDI = fault_code, [rsp+STK_SCRATCH1] = fault_pc.  CU already billed in RBP. */
  stubs->stub_fault_cur = e->buf + e->pos;
  emit_save_guest_regs( e, lay );
  x86_st64( e, X86_REG_VM, lay->vm_cu_off, X86_REG_CU );
  x86_ld64( e, X86_RAX, X86_RSP, FD_RECOMP_STK_ANCHOR );
  x86_alu_rr( e, 1, 5, X86_RAX, X86_REG_CU );
  x86_st64( e, X86_REG_VM, lay->vm_ic_off, X86_RAX );
  x86_ld64( e, X86_RAX, X86_RSP, FD_RECOMP_STK_SCRATCH1 );
  x86_st64( e, X86_REG_VM, lay->vm_pc_off, X86_RAX );
  x86_ld64( e, X86_RAX, X86_RSP, FD_RECOMP_STK_RT );
  x86_st32( e, X86_RAX, lay->rt_exit_fault_off, X86_REG_TMP0 );
  x86_mov_ri32( e, X86_RAX, FD_RECOMP_EXIT_FAULT );
  emit_trampoline_epilogue( e );

  /* 8. stub_mmu_ld_slow / stub_mmu_st_slow:
        Called via `call` (so rsp%16 == 8 on entry!).
        Inputs: RDI = vaddr, R15D = sz.
        Output: RDI = haddr (0 on segfault).  Preserves all 11 guest regs & RBP & R12! */
  for( int is_st = 0; is_st < 2; is_st++ ) {
    if( !is_st ) stubs->stub_mmu_ld_slow = e->buf + e->pos;
    else         stubs->stub_mmu_st_slow = e->buf + e->pos;

    /* 8 pushes = 64B, plus 8B sub = 72B -> total 80B with call ret -> 16B aligned!
       Stack delta from trampoline rsp is +80 bytes! */
    emit_push_caller_saved( e );
    x86_alu_ri32( e, 1, 5, X86_RSP, 8 ); /* align rsp to 16B */
    /* Args for fd_vm_mem_haddr_{ld,st}_slow(vm, vaddr, sz): rdi=vm, rsi=vaddr, rdx=sz */
    x86_mov_rr64( e, X86_RSI, X86_REG_TMP0 );
    x86_mov_rr64( e, X86_RDX, X86_REG_TMP1 );
    x86_mov_rr64( e, X86_RDI, X86_REG_VM );
    x86_ld64( e, X86_RAX, X86_RSP, 80 + FD_RECOMP_STK_RT );
    x86_call_m64( e, X86_RAX, is_st ? lay->rt_fn_mmu_st_off : lay->rt_fn_mmu_ld_off );
    /* Return haddr in RDI, refresh frame_clean_cnt in trampoline frame! */
    x86_mov_rr64( e, X86_REG_TMP0, X86_RAX );
    x86_ld64( e, X86_REG_TMP1, X86_REG_VM, lay->vm_stack_clean_off );
    x86_shift_ri( e, 1, 5, X86_REG_TMP1, 12 );
    x86_st64( e, X86_RSP, 80 + FD_RECOMP_STK_FRAME_CLEAN, X86_REG_TMP1 );
    x86_alu_ri32( e, 1, 0, X86_RSP, 8 );
    emit_pop_caller_saved( e );
    x86_ret( e );
  }

  /* 9. stub_stack_grow:
        Called via `call` (rsp%16 == 8) when frame_cnt >= frame_clean_cnt.
        Calls rt->fn_stack_grow(vm) and refreshes STK_FRAME_CLEAN. */
  stubs->stub_stack_grow = e->buf + e->pos;
  emit_push_caller_saved( e );
  x86_alu_ri32( e, 1, 5, X86_RSP, 8 ); /* delta from trampoline rsp = +80 */
  x86_mov_rr64( e, X86_RDI, X86_REG_VM );
  x86_ld64( e, X86_RAX, X86_RSP, 80 + FD_RECOMP_STK_RT );
  x86_call_m64( e, X86_RAX, lay->rt_fn_stack_grow_off );
  x86_ld64( e, X86_REG_TMP1, X86_REG_VM, lay->vm_stack_clean_off );
  x86_shift_ri( e, 1, 5, X86_REG_TMP1, 12 );
  x86_st64( e, X86_RSP, 80 + FD_RECOMP_STK_FRAME_CLEAN, X86_REG_TMP1 );
  x86_alu_ri32( e, 1, 0, X86_RSP, 8 );
  emit_pop_caller_saved( e );
  x86_ret( e );

  /* 10. stub_syscall:
         Called via `call` (rsp%16 == 8).
         Inputs: EDI = syscall_hash, R15 = call_pc.  CU already billed in RBP!
         If syscall succeeds: updates RBP/anchor/frame_clean/guest regs and returns.
         If syscall fails: discards return addr and exits trampoline with FAULT! */
  stubs->stub_syscall = e->buf + e->pos;
  /* Note: stack delta from trampoline rsp is +8 (from `call`). */
  emit_save_guest_regs( e, lay );
  x86_st64( e, X86_REG_VM, lay->vm_pc_off, X86_REG_TMP1 );
  x86_st64( e, X86_REG_VM, lay->vm_cu_off, X86_REG_CU );
  x86_ld64( e, X86_RAX, X86_RSP, 8 + FD_RECOMP_STK_ANCHOR );
  x86_alu_rr( e, 1, 5, X86_RAX, X86_REG_CU );
  x86_st64( e, X86_REG_VM, lay->vm_ic_off, X86_RAX );

  /* Call rt->fn_syscall(vm, hash) with 16B alignment (sub rsp, 8 -> delta = +16) */
  x86_alu_ri32( e, 1, 5, X86_RSP, 8 );
  x86_mov_rr32( e, X86_RSI, X86_REG_TMP0 ); /* arg1 = hash */
  x86_mov_rr64( e, X86_RDI, X86_REG_VM );   /* arg0 = vm */
  x86_ld64( e, X86_RAX, X86_RSP, 16 + FD_RECOMP_STK_RT );
  x86_call_m64( e, X86_RAX, lay->rt_fn_syscall_off );
  x86_alu_ri32( e, 1, 0, X86_RSP, 8 );      /* back to delta = +8 */

  /* Check return value in EAX: 0 = ok, >0 = FD_RECOMP_FAULT_* */
  x86_test_rr( e, 0, X86_RAX, X86_RAX );
  uint32_t jz_sys_ok = x86_jcc_rel32_placeholder( e, X86_CC_E );

  /* Syscall failed: discard `call` return address and return FAULT to C! */
  x86_alu_ri32( e, 1, 0, X86_RSP, 8 );      /* back to trampoline rsp */
  x86_ld64( e, X86_REG_TMP0, X86_RSP, FD_RECOMP_STK_RT );
  x86_st32( e, X86_REG_TMP0, lay->rt_exit_fault_off, X86_RAX );
  x86_mov_ri32( e, X86_RAX, FD_RECOMP_EXIT_FAULT );
  emit_trampoline_epilogue( e );

  patch_branch_here( e, jz_sys_ok );
  /* Success: refresh RBP=vm->cu, anchor=vm->ic+vm->cu, frame_clean, and reload guest regs */
  x86_ld64( e, X86_REG_CU, X86_REG_VM, lay->vm_cu_off );
  x86_ld64( e, X86_REG_TMP0, X86_REG_VM, lay->vm_ic_off );
  x86_alu_rr( e, 1, 0, X86_REG_TMP0, X86_REG_CU );
  x86_st64( e, X86_RSP, 8 + FD_RECOMP_STK_ANCHOR, X86_REG_TMP0 );
  x86_ld64( e, X86_REG_TMP0, X86_REG_VM, lay->vm_stack_clean_off );
  x86_shift_ri( e, 1, 5, X86_REG_TMP0, 12 );
  x86_st64( e, X86_RSP, 8 + FD_RECOMP_STK_FRAME_CLEAN, X86_REG_TMP0 );
  emit_load_guest_regs( e, lay );
  x86_ret( e );

  return e->overflow ? -1 : 0;
}

/* --- Cold-tail fixup records emitted at the end of each TB --- */

enum {
  COLD_DIV_ZERO = 0,
  COLD_MMU_SLOW,
  COLD_OOC,
  COLD_CHAIN_EXIT,
  COLD_FAULT_CUR,
  COLD_INTERP_FALLBACK
};

typedef struct recomp_cold_fixup {
  uint8_t  kind;
  uint8_t  aux_u8;      /* is_write / slot / fault_code */
  uint8_t  sz;          /* mem size {1,2,4,8} */
  uint16_t insn_idx;
  uint32_t branch_off;  /* offset of rel32 jumping to cold stub */
  uint32_t branch2_off; /* optional second rel32 (for MMU region>=5 + bounds) */
  uint32_t resume_off;  /* offset to jump back to on MMU slow hit */
  uint64_t pc;
} recomp_cold_fixup_t;

/* Helper: emit inline shadow-frame push (used by CALL_LOCAL and CALL_REG) */
static void
emit_shadow_push( fd_recomp_emit_t *             e,
                  fd_recomp_x86_layout_t const * lay,
                  uint64_t                    call_pc,
                  recomp_cold_fixup_t *          cold,
                  uint32_t *                  cold_cnt,
                  uint32_t                    cold_max )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e, sizeof(fd_recomp_emit_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e->buf, e->cap ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_r_ok( lay, sizeof(fd_recomp_x86_layout_t) ) )
  FD_RECOMP_FN_REQUIRES( lay->vm_shadow_off >= 0 && lay->vm_shadow_off <= INT32_MAX - 64 )
  FD_RECOMP_FN_REQUIRES( cold_max == FD_RECOMP_MAX_OPS + 4U )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( cold, cold_max * sizeof(recomp_cold_fixup_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( cold_cnt, sizeof(uint32_t) ) )
  FD_RECOMP_FN_REQUIRES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_REQUIRES( *cold_cnt <= cold_max )
  FD_RECOMP_FN_REQUIRES(
    __CPROVER_forall { uint32_t k; (k >= 0U && k < FD_RECOMP_MAX_OPS + 4U) ==>
      (!(k < *cold_cnt) || (cold[k].kind != COLD_MMU_SLOW || cold[k].resume_off <= e->cap)) } )
  FD_RECOMP_FN_ASSIGNS(
    e->pos, e->overflow, __CPROVER_object_upto( e->buf, e->cap ),
    *cold_cnt, __CPROVER_object_upto( cold, cold_max * sizeof(recomp_cold_fixup_t) ) )
  FD_RECOMP_FN_ENSURES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_ENSURES( *cold_cnt <= cold_max )
  FD_RECOMP_FN_ENSURES(
    __CPROVER_forall { uint32_t k; (k >= 0U && k < FD_RECOMP_MAX_OPS + 4U) ==>
      (!(k < *cold_cnt) || (cold[k].kind != COLD_MMU_SLOW || cold[k].resume_off <= e->cap)) } )
{
  /* rdi = vm->frame_cnt */
  x86_ld64( e, X86_REG_TMP0, X86_REG_VM, lay->vm_frame_cnt_off );
  /* r15 = rdi * 48 + vm */
  x86_lea_sib( e, X86_REG_TMP1, X86_REG_TMP0, X86_REG_TMP0, 1, 0 ); /* r15 = 3*rdi */
  x86_shift_ri( e, 1, 4, X86_REG_TMP1, 4 );                         /* r15 = 48*rdi */
  x86_alu_rr( e, 1, 0, X86_REG_TMP1, X86_REG_VM );                  /* r15 = vm + 48*rdi */
  x86_st64( e, X86_REG_TMP1, lay->vm_shadow_off +  0, fd_recomp_x86_reg_map[ 6 ] );
  x86_st64( e, X86_REG_TMP1, lay->vm_shadow_off +  8, fd_recomp_x86_reg_map[ 7 ] );
  x86_st64( e, X86_REG_TMP1, lay->vm_shadow_off + 16, fd_recomp_x86_reg_map[ 8 ] );
  x86_st64( e, X86_REG_TMP1, lay->vm_shadow_off + 24, fd_recomp_x86_reg_map[ 9 ] );
  x86_st64( e, X86_REG_TMP1, lay->vm_shadow_off + 32, fd_recomp_x86_reg_map[ 10 ] );
  x86_st_imm( e, 3, X86_REG_TMP1, lay->vm_shadow_off + 40, call_pc );

  x86_alu_ri32( e, 1, 0, X86_REG_TMP0, 1 );
  x86_st64( e, X86_REG_VM, lay->vm_frame_cnt_off, X86_REG_TMP0 );
  x86_alu_ri32( e, 1, 7, X86_REG_TMP0, 64 ); /* cmp frame_cnt, 64 */
  uint32_t jae_depth = x86_jcc_rel32_placeholder( e, X86_CC_AE );
  if( *cold_cnt < cold_max ) {
    recomp_cold_fixup_t * f = &cold[ (*cold_cnt)++ ];
    f->kind        = COLD_FAULT_CUR;
    f->aux_u8      = FD_RECOMP_FAULT_CALL_DEPTH;
    f->branch_off  = jae_depth;
    f->branch2_off = UINT32_MAX;
    f->pc          = call_pc;
  } else {
    e->overflow = 1;
  }

  /* r10 += 4096; frame_haddr += 4096 */
  x86_alu_ri32( e, 1, 0, fd_recomp_x86_reg_map[ 10 ], 4096 );
  x86_add_mi32_64( e, X86_RSP, FD_RECOMP_STK_FRAME_HADDR, 4096 );
}

/* Helper: emit inline multi-program direct-mapped jmp_cache dispatch (target_pc in RDI) */
static void
emit_indirect_dispatch( fd_recomp_emit_t *             e,
                        fd_recomp_x86_layout_t const * lay,
                        fd_recomp_x86_stubs_t const *  stubs )
  FD_RECOMP_FN_REQUIRES( __CPROVER_r_ok( stubs, sizeof(fd_recomp_x86_stubs_t) ) )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  (void)lay;
  /* Save target_pc in STK_SCRATCH0 in case prog_key tag mismatches */
  x86_st64( e, X86_RSP, FD_RECOMP_STK_SCRATCH0, X86_REG_TMP0 );
  /* Hash index = (prog_key ^ target_pc) & (JMP_CACHE_SZ - 1) */
  x86_ld64( e, X86_REG_TMP1, X86_RSP, FD_RECOMP_STK_PROG_KEY );
  x86_alu_rr( e, 1, 6, X86_REG_TMP1, X86_REG_TMP0 ); /* xor */
  x86_alu_ri32( e, 0, 4, X86_REG_TMP1, (int32_t)(FD_RECOMP_JMP_CACHE_SZ - 1U) );
  x86_shift_ri( e, 1, 4, X86_REG_TMP1, 5 ); /* * 32 bytes */
  x86_add_rm64( e, X86_REG_TMP1, X86_RSP, FD_RECOMP_STK_JMP_CACHE );
  /* Check entry->pc == target_pc (RDI still holds target_pc!) */
  x86_cmp_mr64( e, X86_REG_TMP1, 0, X86_REG_TMP0 );
  x86_jcc_target( e, X86_CC_NE, stubs->stub_exit_indirect );
  /* Check entry->prog_key == [rsp + STK_PROG_KEY] (multi-program / CPI / eviction safe!) */
  x86_ld64( e, X86_REG_TMP0, X86_RSP, FD_RECOMP_STK_PROG_KEY );
  x86_cmp_mr64( e, X86_REG_TMP1, 16, X86_REG_TMP0 );
  uint32_t je_hit = x86_jcc_rel32_placeholder( e, X86_CC_E );
  x86_ld64( e, X86_REG_TMP0, X86_RSP, FD_RECOMP_STK_SCRATCH0 );
  x86_jmp_target( e, stubs->stub_exit_indirect );
  patch_branch_here( e, je_hit );
  x86_jmp_m64( e, X86_REG_TMP1, 8 ); /* jmp entry->code! */
}

/* Helper: emit CU decrement + branch to cold OOC stub */
static void
emit_cu_check( fd_recomp_emit_t *    e,
               uint32_t           ic_cnt,
               uint64_t           term_pc,
               recomp_cold_fixup_t * cold,
               uint32_t *         cold_cnt,
               uint32_t           cold_max )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e, sizeof(fd_recomp_emit_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e->buf, e->cap ) )
  FD_RECOMP_FN_REQUIRES( cold_max == FD_RECOMP_MAX_OPS + 4U )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( cold, cold_max * sizeof(recomp_cold_fixup_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( cold_cnt, sizeof(uint32_t) ) )
  FD_RECOMP_FN_REQUIRES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_REQUIRES( *cold_cnt <= cold_max )
  FD_RECOMP_FN_REQUIRES(
    __CPROVER_forall { uint32_t k; (k >= 0U && k < FD_RECOMP_MAX_OPS + 4U) ==>
      (!(k < *cold_cnt) || (cold[k].kind != COLD_MMU_SLOW || cold[k].resume_off <= e->cap)) } )
  FD_RECOMP_FN_ASSIGNS(
    e->pos, e->overflow, __CPROVER_object_upto( e->buf, e->cap ),
    *cold_cnt, __CPROVER_object_upto( cold, cold_max * sizeof(recomp_cold_fixup_t) ) )
  FD_RECOMP_FN_ENSURES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_ENSURES( *cold_cnt <= cold_max )
  FD_RECOMP_FN_ENSURES(
    __CPROVER_forall { uint32_t k; (k >= 0U && k < FD_RECOMP_MAX_OPS + 4U) ==>
      (!(k < *cold_cnt) || (cold[k].kind != COLD_MMU_SLOW || cold[k].resume_off <= e->cap)) } )
{
  if( ic_cnt == 0U ) return;
  x86_alu_ri32( e, 1, 5, X86_REG_CU, (int32_t)ic_cnt ); /* sub rbp, ic_cnt */
  uint32_t jb_ooc = x86_jcc_rel32_placeholder( e, X86_CC_B );
  if( *cold_cnt < cold_max ) {
    recomp_cold_fixup_t * f = &cold[ (*cold_cnt)++ ];
    f->kind        = COLD_OOC;
    f->insn_idx    = (uint16_t)ic_cnt;
    f->branch_off  = jb_ooc;
    f->branch2_off = UINT32_MAX;
    f->pc          = term_pc;
  } else {
    e->overflow = 1;
  }
}

/* Exact hardware UDIV/UREM hot sequence (also verified directly by CBMC!) */
static inline void
fd_recomp_x86_emit_divmod_hw( fd_recomp_emit_t * e,
                           int             is_64,
                           int             is_rem,
                           uint8_t         d,
                           uint8_t         s0,
                           uint8_t         s1,
                           uint32_t *      out_jz_div0 )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e, sizeof(fd_recomp_emit_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e->buf, e->cap ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( out_jz_div0, sizeof(uint32_t) ) )
  FD_RECOMP_FN_REQUIRES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_ASSIGNS( e->pos, e->overflow, __CPROVER_object_upto( e->buf, e->cap ), *out_jz_div0 )
  FD_RECOMP_FN_ENSURES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
{
  x86_test_rr( e, is_64, s1, s1 );
  *out_jz_div0 = x86_jcc_rel32_placeholder( e, X86_CC_E );
  x86_st64( e, X86_RSP, FD_RECOMP_STK_SCRATCH0, X86_RAX );
  x86_st64( e, X86_RSP, FD_RECOMP_STK_SCRATCH1, X86_RDX );
  x86_mov_rr64( e, X86_REG_TMP1, s1 ); /* copy divisor BEFORE writing RAX! */
  if( is_64 ) x86_mov_rr64( e, X86_RAX, s0 );
  else        x86_mov_rr32( e, X86_RAX, s0 );
  x86_xor_rr32( e, X86_RDX, X86_RDX );
  x86_div_r( e, is_64, X86_REG_TMP1 );
  x86_mov_rr64( e, X86_REG_TMP0, is_rem ? X86_RDX : X86_RAX );
  x86_ld64( e, X86_RAX, X86_RSP, FD_RECOMP_STK_SCRATCH0 );
  x86_ld64( e, X86_RDX, X86_RSP, FD_RECOMP_STK_SCRATCH1 );
  if( is_64 ) x86_mov_rr64( e, d, X86_REG_TMP0 );
  else        x86_mov_rr32( e, d, X86_REG_TMP0 );
}

/* Exact STACK_FAST LD/ST/STI sequence (also verified directly by CBMC!) */
static inline void
fd_recomp_x86_emit_stack_fast_op( fd_recomp_emit_t *     e,
                               fd_recomp_op_t const * op,
                               uint8_t             d,
                               uint8_t             s0,
                               int *               tmp0_has_frame_haddr )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e, sizeof(fd_recomp_emit_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e->buf, e->cap ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_r_ok( op, sizeof(fd_recomp_op_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( tmp0_has_frame_haddr, sizeof(int) ) )
  FD_RECOMP_FN_REQUIRES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_REQUIRES( *tmp0_has_frame_haddr == 0 || *tmp0_has_frame_haddr == 1 )
  FD_RECOMP_FN_ASSIGNS( e->pos, e->overflow, __CPROVER_object_upto( e->buf, e->cap ), *tmp0_has_frame_haddr )
  FD_RECOMP_FN_ENSURES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_ENSURES( *tmp0_has_frame_haddr == 0 || *tmp0_has_frame_haddr == 1 )
{
  uint8_t log2_sz = op->flags & FD_RECOMP_MEM_SZ_MASK;
  if( !*tmp0_has_frame_haddr ) {
    x86_ld64( e, X86_REG_TMP0, X86_RSP, FD_RECOMP_STK_FRAME_HADDR );
    *tmp0_has_frame_haddr = 1;
  }
  if( op->opc == FD_RECOMP_OP_LD ) {
    if( log2_sz == 0U )      x86_ld8_zx( e, d, X86_REG_TMP0, op->off );
    else if( log2_sz == 1U ) x86_ld16_zx( e, d, X86_REG_TMP0, op->off );
    else if( log2_sz == 2U ) x86_ld32( e, d, X86_REG_TMP0, op->off );
    else                     x86_ld64( e, d, X86_REG_TMP0, op->off );
  } else if( op->opc == FD_RECOMP_OP_ST ) {
    if( log2_sz == 0U )      x86_st8( e, X86_REG_TMP0, op->off, s0 );
    else if( log2_sz == 1U ) x86_st16( e, X86_REG_TMP0, op->off, s0 );
    else if( log2_sz == 2U ) x86_st32( e, X86_REG_TMP0, op->off, s0 );
    else                     x86_st64( e, X86_REG_TMP0, op->off, s0 );
  } else {
    x86_st_imm( e, log2_sz, X86_REG_TMP0, op->off, op->imm );
  }
}

/* Exact BRCOND compare + Jcc sequence (also verified directly by CBMC!) */
static inline uint32_t
fd_recomp_x86_emit_brcond_cmp_jcc( fd_recomp_emit_t *     e,
                                fd_recomp_op_t const * op,
                                uint8_t             s0,
                                uint8_t             s1 )
  FD_RECOMP_FN_REQUIRES( __CPROVER_r_ok( op, sizeof(fd_recomp_op_t) ) )
  FD_RECOMP_EMIT_CONTRACT( e )
{
  int     is_64  = ((op->flags & FD_RECOMP_BR_FLAG_32)  == 0U);
  int     is_imm = ((op->flags & FD_RECOMP_BR_FLAG_IMM) != 0U);
  uint8_t cond   = op->flags & FD_RECOMP_BR_COND_MASK;

  if( cond == FD_RECOMP_COND_SET ) {
    if( !is_imm ) {
      x86_test_rr( e, is_64, s0, s1 );
    } else if( !is_64 ) {
      x86_test_ri32( e, 0, s0, (uint32_t)op->imm );
    } else if( fits_i32_u64( op->imm ) ) {
      x86_test_ri32( e, 1, s0, (uint32_t)(int32_t)(int64_t)op->imm );
    } else {
      x86_mov_ri64( e, X86_REG_TMP1, op->imm );
      x86_test_rr( e, 1, s0, X86_REG_TMP1 );
    }
  } else {
    if( !is_imm ) {
      x86_alu_rr( e, is_64, 7, s0, s1 );
    } else if( !is_64 ) {
      x86_alu_ri32( e, 0, 7, s0, (int32_t)(uint32_t)op->imm );
    } else {
      x86_alu_ri64( e, 7, s0, op->imm );
    }
  }
  uint8_t cc = recomp_cond_to_x86_cc( cond );
  return x86_jcc_rel32_placeholder( e, cc );
}

static void
fd_recomp_x86_emit_tb_op( fd_recomp_emit_t *             e,
                          fd_recomp_ir_t const *         ir,
                          uint32_t                       tb_start,
                          fd_recomp_x86_layout_t const * lay,
                          fd_recomp_x86_stubs_t const *  stubs,
                          fd_recomp_tb_emit_info_t *     out_info,
                          recomp_cold_fixup_t *          cold,
                          uint32_t *                     cold_cnt,
                          uint32_t                       cold_max,
                          int *                          tmp0_has_frame_haddr,
                          fd_recomp_op_t const *         op )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e, sizeof(fd_recomp_emit_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e->buf, e->cap ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_r_ok( ir, sizeof(fd_recomp_ir_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_r_ok( lay, sizeof(fd_recomp_x86_layout_t) ) )
  FD_RECOMP_FN_REQUIRES( lay->vm_shadow_off >= 0 && lay->vm_shadow_off <= INT32_MAX - 64 )
  FD_RECOMP_FN_REQUIRES( __CPROVER_r_ok( stubs, sizeof(fd_recomp_x86_stubs_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( out_info, sizeof(fd_recomp_tb_emit_info_t) ) )
  FD_RECOMP_FN_REQUIRES( cold_max == FD_RECOMP_MAX_OPS + 4U )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( cold, cold_max * sizeof(recomp_cold_fixup_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( cold_cnt, sizeof(uint32_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( tmp0_has_frame_haddr, sizeof(int) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_r_ok( op, sizeof(fd_recomp_op_t) ) )
  FD_RECOMP_FN_REQUIRES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_REQUIRES( *cold_cnt <= cold_max )
  FD_RECOMP_FN_REQUIRES( *tmp0_has_frame_haddr == 0 || *tmp0_has_frame_haddr == 1 )
  FD_RECOMP_FN_REQUIRES(
    __CPROVER_forall { uint32_t k; (k >= 0U && k < FD_RECOMP_MAX_OPS + 4U) ==>
      (!(k < *cold_cnt) || (cold[k].kind != COLD_MMU_SLOW || cold[k].resume_off <= e->cap)) } )
  FD_RECOMP_FN_ASSIGNS(
    e->pos,
    e->overflow,
    __CPROVER_object_upto( e->buf, e->cap ),
    *cold_cnt,
    *tmp0_has_frame_haddr,
    out_info->jmp_patch_off[0],
    out_info->jmp_patch_off[1],
    __CPROVER_object_upto( cold, cold_max * sizeof(recomp_cold_fixup_t) ) )
  FD_RECOMP_FN_ENSURES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_ENSURES( *cold_cnt <= cold_max )
  FD_RECOMP_FN_ENSURES( *tmp0_has_frame_haddr == 0 || *tmp0_has_frame_haddr == 1 )
  FD_RECOMP_FN_ENSURES(
    __CPROVER_forall { uint32_t k; (k >= 0U && k < FD_RECOMP_MAX_OPS + 4U) ==>
      (!(k < *cold_cnt) || (cold[k].kind != COLD_MMU_SLOW || cold[k].resume_off <= e->cap)) } );

static void
fd_recomp_x86_emit_cold_fixup( fd_recomp_emit_t *            e,
                               uint32_t                      tb_idx,
                               fd_recomp_x86_stubs_t const * stubs,
                               recomp_cold_fixup_t const *   f )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e, sizeof(fd_recomp_emit_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_w_ok( e->buf, e->cap ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_r_ok( stubs, sizeof(fd_recomp_x86_stubs_t) ) )
  FD_RECOMP_FN_REQUIRES( __CPROVER_r_ok( f, sizeof(recomp_cold_fixup_t) ) )
  FD_RECOMP_FN_REQUIRES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) )
  FD_RECOMP_FN_REQUIRES( f->kind != COLD_MMU_SLOW || f->resume_off <= e->cap )
  FD_RECOMP_FN_ASSIGNS(
    e->pos,
    e->overflow,
    __CPROVER_object_upto( e->buf, e->cap ) )
  FD_RECOMP_FN_ENSURES( e->pos <= e->cap && (e->overflow == 0 || e->overflow == 1) );

/* --- Main TB compiler --- */

int
fd_recomp_x86_emit_tb( fd_recomp_emit_t *             e,
                    fd_recomp_ir_t const *         ir,
                    uint32_t                    tb_idx,
                    fd_recomp_x86_layout_t const * lay,
                    fd_recomp_x86_stubs_t const *  stubs,
                    fd_recomp_tb_emit_info_t *     out_info ) {
  uint32_t tb_start = e->pos;
  out_info->jmp_patch_off[0] = UINT32_MAX;
  out_info->jmp_patch_off[1] = UINT32_MAX;

  recomp_cold_fixup_t cold[ FD_RECOMP_MAX_OPS + 4U ];
  uint32_t cold_cnt = 0U;
  uint32_t cold_max = FD_RECOMP_MAX_OPS + 4U;

  int tmp0_has_frame_haddr = 0;

  /* TB-entry CU cutoff guard:
     Ensure remaining CU >= max instructions this TB can bill so the
     interpreter's per-instruction dispatch cutoff (pc < pc0 + 2*cu + 1)
     can never trigger mid-TB.  When cu < tb_cu_min (at most once per
     transaction, on the final TB before exhaustion), exit cleanly BEFORE
     executing any instruction of this TB (including chained entries) and
     let fd_vm_exec finish instruction-for-instruction. */
  uint32_t tb_cu_min = ir->ic_cnt;
  if( ir->op_cnt > 0U && ir->ops[ ir->op_cnt - 1U ].opc == FD_RECOMP_OP_FAULT ) {
    tb_cu_min = ir->ic_cnt + 1U;
  } else if( tb_cu_min == 0U ) {
    tb_cu_min = 1U;
  }
  x86_alu_ri32( e, 1, 7, X86_REG_CU, (int32_t)tb_cu_min ); /* cmp rbp, tb_cu_min */
  uint32_t jb_interp = x86_jcc_rel32_placeholder( e, X86_CC_B );
  if( cold_cnt < cold_max ) {
    recomp_cold_fixup_t * f = &cold[ cold_cnt++ ];
    f->kind        = COLD_INTERP_FALLBACK;
    f->branch_off  = jb_interp;
    f->branch2_off = UINT32_MAX;
    f->pc          = ir->start_pc;
  } else {
    e->overflow = 1;
  }

  /* If TB uses any STACK_FAST accesses, emit ONE single frame-clean guard at TB entry! */
  if( ir->has_stack_fast ) {
    x86_ld64( e, X86_REG_TMP1, X86_REG_VM, lay->vm_frame_cnt_off );
    x86_cmp_rm64( e, X86_REG_TMP1, X86_RSP, FD_RECOMP_STK_FRAME_CLEAN );
    uint32_t jb_clean = x86_jcc_rel32_placeholder( e, X86_CC_B );
    x86_call_target( e, stubs->stub_stack_grow );
    patch_branch_here( e, jb_clean );
  }

  for( uint32_t i = 0U; i < ir->op_cnt; i++ )
    FD_RECOMP_LOOP_ASSIGNS(
      i,
      cold_cnt,
      tmp0_has_frame_haddr,
      e->pos,
      e->overflow,
      out_info->jmp_patch_off[0],
      out_info->jmp_patch_off[1],
      cold,
      __CPROVER_object_upto( e->buf, e->cap ) )
    FD_RECOMP_LOOP_INVARIANT( i <= ir->op_cnt )
    FD_RECOMP_LOOP_INVARIANT( cold_cnt <= cold_max )
    FD_RECOMP_LOOP_INVARIANT( e->pos <= e->cap )
    FD_RECOMP_LOOP_INVARIANT( e->overflow == 0 || e->overflow == 1 )
    FD_RECOMP_LOOP_INVARIANT( tmp0_has_frame_haddr == 0 || tmp0_has_frame_haddr == 1 )
    FD_RECOMP_LOOP_INVARIANT(
      __CPROVER_forall { uint32_t k; (k >= 0U && k < FD_RECOMP_MAX_OPS + 4U) ==>
        (!(k < cold_cnt) || (cold[k].kind != COLD_MMU_SLOW || cold[k].resume_off <= e->cap)) } )
    FD_RECOMP_LOOP_DECREASES( ir->op_cnt - i )
  {
    fd_recomp_x86_emit_tb_op( e, ir, tb_start, lay, stubs, out_info,
                              cold, &cold_cnt, cold_max, &tmp0_has_frame_haddr,
                              &ir->ops[ i ] );
  }

  /* Emit cold-path tail stubs */
  for( uint32_t c = 0U; c < cold_cnt; c++ )
    FD_RECOMP_LOOP_ASSIGNS(
      c,
      e->pos,
      e->overflow,
      __CPROVER_object_upto( e->buf, e->cap ) )
    FD_RECOMP_LOOP_INVARIANT( c <= cold_cnt )
    FD_RECOMP_LOOP_INVARIANT( e->pos <= e->cap )
    FD_RECOMP_LOOP_INVARIANT( e->overflow == 0 || e->overflow == 1 )
    FD_RECOMP_LOOP_DECREASES( cold_cnt - c )
  {
    fd_recomp_x86_emit_cold_fixup( e, tb_idx, stubs, &cold[ c ] );
  }

  out_info->code_sz = e->pos - tb_start;
  return e->overflow ? -1 : 0;
}

static void
fd_recomp_x86_emit_tb_op( fd_recomp_emit_t *             e,
                          fd_recomp_ir_t const *         ir,
                          uint32_t                       tb_start,
                          fd_recomp_x86_layout_t const * lay,
                          fd_recomp_x86_stubs_t const *  stubs,
                          fd_recomp_tb_emit_info_t *     out_info,
                          recomp_cold_fixup_t *          cold,
                          uint32_t *                     cold_cnt_p,
                          uint32_t                       cold_max,
                          int *                          tmp0_has_frame_haddr_p,
                          fd_recomp_op_t const *         op ) {
    uint32_t cold_cnt = *cold_cnt_p;
    int tmp0_has_frame_haddr = *tmp0_has_frame_haddr_p;
    uint8_t d  = (op->dst  < FD_RECOMP_REG_CNT) ? fd_recomp_x86_reg_map[ op->dst  ] : 0;
    uint8_t s0 = (op->src0 < FD_RECOMP_REG_CNT) ? fd_recomp_x86_reg_map[ op->src0 ] : 0;
    uint8_t s1 = (op->src1 < FD_RECOMP_REG_CNT) ? fd_recomp_x86_reg_map[ op->src1 ] : 0;

    switch( op->opc ) {

    /* --- Variable division/modulo (with exact zero check) --- */
    case FD_RECOMP_OP_UDIV64:
    case FD_RECOMP_OP_UREM64:
    case FD_RECOMP_OP_UDIV32:
    case FD_RECOMP_OP_UREM32: {
      tmp0_has_frame_haddr = 0;
      int is_64  = (op->opc == FD_RECOMP_OP_UDIV64 || op->opc == FD_RECOMP_OP_UREM64);
      int is_rem = (op->opc == FD_RECOMP_OP_UREM64 || op->opc == FD_RECOMP_OP_UREM32);
      uint32_t jz_div0 = 0U;
      fd_recomp_x86_emit_divmod_hw( e, is_64, is_rem, d, s0, s1, &jz_div0 );
      if( cold_cnt < cold_max ) {
        recomp_cold_fixup_t * f = &cold[ cold_cnt++ ];
        f->kind        = COLD_DIV_ZERO;
        f->insn_idx    = op->insn_idx;
        f->branch_off  = jz_div0;
        f->branch2_off = UINT32_MAX;
        f->pc          = op->aux;
      } else {
        e->overflow = 1;
      }
      break;
    }

    /* --- Memory Loads & Stores --- */
    case FD_RECOMP_OP_LD:
    case FD_RECOMP_OP_ST:
    case FD_RECOMP_OP_STI: {
      int     is_ld   = (op->opc == FD_RECOMP_OP_LD);
      uint8_t log2_sz = op->flags & FD_RECOMP_MEM_SZ_MASK;
      uint8_t sz      = (uint8_t)(1U << log2_sz);
      uint8_t base    = is_ld ? s0 : d;

      if( op->flags & FD_RECOMP_MEM_STACK_FAST ) {
        fd_recomp_x86_emit_stack_fast_op( e, op, d, s0, &tmp0_has_frame_haddr );
      } else {
        tmp0_has_frame_haddr = 0;
        /* Inline unified 5-region TLB (exact match to fd_vm_interp_core.c) */
        if( op->off != 0 ) x86_lea_disp( e, X86_REG_TMP0, base, op->off );
        else               x86_mov_rr64( e, X86_REG_TMP0, base );
        x86_st64( e, X86_RSP, FD_RECOMP_STK_SCRATCH0, X86_REG_TMP0 );
        x86_mov_rr64( e, X86_REG_TMP1, X86_REG_TMP0 );
        x86_shift_ri( e, 1, 5, X86_REG_TMP1, 32 ); /* region = vaddr >> 32 */
        x86_alu_ri32( e, 1, 7, X86_REG_TMP1, 5 );  /* cmp region, 5 */
        uint32_t jae_reg = x86_jcc_rel32_placeholder( e, X86_CC_AE );

        x86_mov_rr32( e, X86_REG_TMP0, X86_REG_TMP0 ); /* offset = (u32)vaddr */
        x86_sub_rm32_sib( e, X86_REG_TMP0, X86_REG_VM, X86_REG_TMP1, 2, lay->vm_region_voff_off );
        x86_alu_ri32( e, 1, 0, X86_REG_TMP0, (int32_t)sz ); /* rel + sz (64b) */
        x86_ld32_sib( e, X86_REG_TMP1, X86_REG_VM, X86_REG_TMP1, 2,
                      is_ld ? lay->vm_region_ld_sz_off : lay->vm_region_st_sz_off );
        x86_alu_rr( e, 1, 7, X86_REG_TMP0, X86_REG_TMP1 ); /* cmp rel+sz, region_sz */
        uint32_t ja_bnd = x86_jcc_rel32_placeholder( e, X86_CC_A );

        /* Fast hit: haddr = region_haddr[region] + offset */
        x86_ld32( e, X86_REG_TMP0, X86_RSP, FD_RECOMP_STK_SCRATCH0 );
        x86_ld32( e, X86_REG_TMP1, X86_RSP, FD_RECOMP_STK_SCRATCH0 + 4 );
        x86_add_rm64_sib( e, X86_REG_TMP0, X86_REG_VM, X86_REG_TMP1, 3, lay->vm_region_haddr_off );

        uint32_t resume_off = e->pos;
        if( cold_cnt < cold_max ) {
          recomp_cold_fixup_t * f = &cold[ cold_cnt++ ];
          f->kind        = COLD_MMU_SLOW;
          f->aux_u8      = (uint8_t)(!is_ld);
          f->sz          = sz;
          f->insn_idx    = op->insn_idx;
          f->branch_off  = jae_reg;
          f->branch2_off = ja_bnd;
          f->resume_off  = resume_off;
          f->pc          = op->aux;
        } else {
          e->overflow = 1;
        }

        /* Perform actual load/store at [TMP0] */
        if( is_ld ) {
          if( log2_sz == 0U )      x86_ld8_zx( e, d, X86_REG_TMP0, 0 );
          else if( log2_sz == 1U ) x86_ld16_zx( e, d, X86_REG_TMP0, 0 );
          else if( log2_sz == 2U ) x86_ld32( e, d, X86_REG_TMP0, 0 );
          else                     x86_ld64( e, d, X86_REG_TMP0, 0 );
        } else if( op->opc == FD_RECOMP_OP_ST ) {
          if( log2_sz == 0U )      x86_st8( e, X86_REG_TMP0, 0, s0 );
          else if( log2_sz == 1U ) x86_st16( e, X86_REG_TMP0, 0, s0 );
          else if( log2_sz == 2U ) x86_st32( e, X86_REG_TMP0, 0, s0 );
          else                     x86_st64( e, X86_REG_TMP0, 0, s0 );
        } else {
          x86_st_imm( e, log2_sz, X86_REG_TMP0, 0, op->imm );
        }
      }
      break;
    }

    /* --- Terminators --- */
    case FD_RECOMP_OP_GOTO_TB: {
      emit_cu_check( e, ir->ic_cnt, op->imm, cold, &cold_cnt, cold_max );
      uint32_t p0 = x86_jmp_rel32_placeholder( e );
      out_info->jmp_patch_off[0] = p0 - tb_start;
      if( cold_cnt < cold_max ) {
        recomp_cold_fixup_t * f = &cold[ cold_cnt++ ];
        f->kind        = COLD_CHAIN_EXIT;
        f->aux_u8      = 0U;
        f->branch_off  = p0;
        f->branch2_off = UINT32_MAX;
      } else {
        e->overflow = 1;
      }
      break;
    }

    case FD_RECOMP_OP_BRCOND: {
      emit_cu_check( e, ir->ic_cnt, op->aux, cold, &cold_cnt, cold_max );
      uint32_t p1 = fd_recomp_x86_emit_brcond_cmp_jcc( e, op, s0, s1 ); /* taken -> slot 1 */
      uint32_t p0 = x86_jmp_rel32_placeholder( e );                  /* fallthrough -> slot 0 */
      out_info->jmp_patch_off[0] = p0 - tb_start;
      out_info->jmp_patch_off[1] = p1 - tb_start;
      if( cold_cnt + 2U <= cold_max ) {
        recomp_cold_fixup_t * f0 = &cold[ cold_cnt++ ];
        f0->kind = COLD_CHAIN_EXIT; f0->aux_u8 = 0U; f0->branch_off = p0; f0->branch2_off = UINT32_MAX;
        recomp_cold_fixup_t * f1 = &cold[ cold_cnt++ ];
        f1->kind = COLD_CHAIN_EXIT; f1->aux_u8 = 1U; f1->branch_off = p1; f1->branch2_off = UINT32_MAX;
      } else {
        e->overflow = 1;
      }
      break;
    }

    case FD_RECOMP_OP_CALL_LOCAL: {
      emit_cu_check( e, ir->ic_cnt, op->imm, cold, &cold_cnt, cold_max );
      emit_shadow_push( e, lay, op->imm, cold, &cold_cnt, cold_max );
      uint32_t p0 = x86_jmp_rel32_placeholder( e );
      out_info->jmp_patch_off[0] = p0 - tb_start;
      if( cold_cnt < cold_max ) {
        recomp_cold_fixup_t * f = &cold[ cold_cnt++ ];
        f->kind = COLD_CHAIN_EXIT; f->aux_u8 = 0U; f->branch_off = p0; f->branch2_off = UINT32_MAX;
      } else {
        e->overflow = 1;
      }
      break;
    }

    case FD_RECOMP_OP_CALL_SYSCALL: {
      emit_cu_check( e, ir->ic_cnt, op->aux, cold, &cold_cnt, cold_max );
      x86_mov_ri32( e, X86_REG_TMP0, (uint32_t)op->imm );
      x86_mov_ri64( e, X86_REG_TMP1, op->aux );
      x86_call_target( e, stubs->stub_syscall );
      uint32_t p0 = x86_jmp_rel32_placeholder( e );
      out_info->jmp_patch_off[0] = p0 - tb_start;
      if( cold_cnt < cold_max ) {
        recomp_cold_fixup_t * f = &cold[ cold_cnt++ ];
        f->kind = COLD_CHAIN_EXIT; f->aux_u8 = 0U; f->branch_off = p0; f->branch2_off = UINT32_MAX;
      } else {
        e->overflow = 1;
      }
      break;
    }

    case FD_RECOMP_OP_CALL_REG: {
      emit_cu_check( e, ir->ic_cnt, op->imm, cold, &cold_cnt, cold_max );
      if( op->flags == 0U ) {
        /* V3: read target vaddr BEFORE shadow push (matches interpreter line 409) */
        x86_st64( e, X86_RSP, FD_RECOMP_STK_SCRATCH0, s0 );
        emit_shadow_push( e, lay, op->imm, cold, &cold_cnt, cold_max );
        x86_ld64( e, X86_REG_TMP0, X86_RSP, FD_RECOMP_STK_SCRATCH0 );
      } else if( op->flags == 1U ) {
        /* V0: read reg[imm&15] AFTER shadow push (matches interpreter line 415) */
        emit_shadow_push( e, lay, op->imm, cold, &cold_cnt, cold_max );
        x86_mov_rr64( e, X86_REG_TMP0, s0 );
      } else {
        /* V0 reg[11..15] == 0 -> always fails region == 1 check after shadow push */
        emit_shadow_push( e, lay, op->imm, cold, &cold_cnt, cold_max );
        x86_xor_rr32( e, X86_REG_TMP0, X86_REG_TMP0 );
      }

      /* Validate region == 1 && (((vaddr & 0xffffffff) - vm->text_off) / 8) < text_cnt */
      x86_mov_rr64( e, X86_REG_TMP1, X86_REG_TMP0 );
      x86_shift_ri( e, 1, 5, X86_REG_TMP1, 32 );
      x86_alu_ri32( e, 1, 7, X86_REG_TMP1, 1 );
      uint32_t jne_reg = x86_jcc_rel32_placeholder( e, X86_CC_NE );

      x86_mov_rr32( e, X86_REG_TMP0, X86_REG_TMP0 );
      x86_sub_rm64( e, X86_REG_TMP0, X86_REG_VM, lay->vm_text_off_off );
      x86_shift_ri( e, 1, 5, X86_REG_TMP0, 3 ); /* target_pc */
      x86_cmp_rm64( e, X86_REG_TMP0, X86_REG_VM, lay->vm_text_cnt_off );
      uint32_t jae_pc = x86_jcc_rel32_placeholder( e, X86_CC_AE );

      if( cold_cnt < cold_max ) {
        recomp_cold_fixup_t * f = &cold[ cold_cnt++ ];
        f->kind        = COLD_FAULT_CUR;
        f->aux_u8      = FD_RECOMP_FAULT_CALL_OUTSIDE_TEXT;
        f->branch_off  = jne_reg;
        f->branch2_off = jae_pc;
        f->pc          = op->imm;
      } else {
        e->overflow = 1;
      }

      emit_indirect_dispatch( e, lay, stubs );
      break;
    }

    case FD_RECOMP_OP_EXIT: {
      emit_cu_check( e, ir->ic_cnt, op->imm, cold, &cold_cnt, cold_max );
      x86_ld64( e, X86_REG_TMP0, X86_REG_VM, lay->vm_frame_cnt_off );
      x86_test_rr( e, 1, X86_REG_TMP0, X86_REG_TMP0 );
      uint32_t jnz_pop = x86_jcc_rel32_placeholder( e, X86_CC_NE );
      /* Root frame EXIT -> halt with FD_VM_SUCCESS */
      x86_mov_ri64( e, X86_REG_TMP0, op->imm );
      x86_jmp_target( e, stubs->stub_exit_halt );

      patch_branch_here( e, jnz_pop );
      x86_alu_ri32( e, 1, 5, X86_REG_TMP0, 1 ); /* --frame_cnt */
      x86_st64( e, X86_REG_VM, lay->vm_frame_cnt_off, X86_REG_TMP0 );
      x86_lea_sib( e, X86_REG_TMP1, X86_REG_TMP0, X86_REG_TMP0, 1, 0 );
      x86_shift_ri( e, 1, 4, X86_REG_TMP1, 4 );
      x86_alu_rr( e, 1, 0, X86_REG_TMP1, X86_REG_VM );
      x86_ld64( e, fd_recomp_x86_reg_map[ 6 ],  X86_REG_TMP1, lay->vm_shadow_off +  0 );
      x86_ld64( e, fd_recomp_x86_reg_map[ 7 ],  X86_REG_TMP1, lay->vm_shadow_off +  8 );
      x86_ld64( e, fd_recomp_x86_reg_map[ 8 ],  X86_REG_TMP1, lay->vm_shadow_off + 16 );
      x86_ld64( e, fd_recomp_x86_reg_map[ 9 ],  X86_REG_TMP1, lay->vm_shadow_off + 24 );
      x86_ld64( e, fd_recomp_x86_reg_map[ 10 ], X86_REG_TMP1, lay->vm_shadow_off + 32 );
      x86_ld64( e, X86_REG_TMP0,             X86_REG_TMP1, lay->vm_shadow_off + 40 );
      x86_alu_ri32( e, 1, 0, X86_REG_TMP0, 1 ); /* ret_pc = sh->pc + 1 */
      x86_add_mi32_64( e, X86_RSP, FD_RECOMP_STK_FRAME_HADDR, -4096 );
      emit_indirect_dispatch( e, lay, stubs );
      break;
    }

    case FD_RECOMP_OP_FAULT: {
      x86_mov_ri64( e, X86_REG_TMP0, op->imm );
      x86_st64( e, X86_RSP, FD_RECOMP_STK_SCRATCH1, X86_REG_TMP0 );
      x86_mov_ri32( e, X86_REG_TMP0, (uint32_t)op->flags );
      x86_mov_ri32( e, X86_REG_TMP1, (uint32_t)op->insn_idx );
      x86_jmp_target( e, stubs->stub_fault );
      break;
    }

    case FD_RECOMP_OP_FAULT_BR: {
      emit_cu_check( e, ir->ic_cnt, op->imm, cold, &cold_cnt, cold_max );
      x86_mov_ri64( e, X86_REG_TMP0, op->imm );
      x86_st64( e, X86_RSP, FD_RECOMP_STK_SCRATCH1, X86_REG_TMP0 );
      x86_mov_ri32( e, X86_REG_TMP0, (uint32_t)op->flags );
      x86_jmp_target( e, stubs->stub_fault_cur );
      break;
    }

    default:
      /* Only preserve tmp0_has_frame_haddr across pure ops guaranteed not to touch TMP0 */
      if( op->opc == FD_RECOMP_OP_SHL64  || op->opc == FD_RECOMP_OP_SHR64  || op->opc == FD_RECOMP_OP_SAR64  ||
          op->opc == FD_RECOMP_OP_SHL32  || op->opc == FD_RECOMP_OP_SHR32  || op->opc == FD_RECOMP_OP_SAR32  ||
          op->opc == FD_RECOMP_OP_UDIVI64|| op->opc == FD_RECOMP_OP_UREMI64||
          op->opc == FD_RECOMP_OP_UDIVI32|| op->opc == FD_RECOMP_OP_UREMI32||
          op->opc == FD_RECOMP_OP_SUB64  || op->opc == FD_RECOMP_OP_SUB32_SEXT ) {
        tmp0_has_frame_haddr = 0;
      }
      fd_recomp_x86_emit_pure_op( e, op );
      break;
    }
    *cold_cnt_p = cold_cnt;
    *tmp0_has_frame_haddr_p = tmp0_has_frame_haddr;
}

static void
fd_recomp_x86_emit_cold_fixup( fd_recomp_emit_t *            e,
                               uint32_t                      tb_idx,
                               fd_recomp_x86_stubs_t const * stubs,
                               recomp_cold_fixup_t const *   f ) {
    patch_branch_here( e, f->branch_off );
    if( f->branch2_off != UINT32_MAX ) patch_branch_here( e, f->branch2_off );

    switch( f->kind ) {
    case COLD_DIV_ZERO:
      x86_mov_ri64( e, X86_REG_TMP0, f->pc );
      x86_st64( e, X86_RSP, FD_RECOMP_STK_SCRATCH1, X86_REG_TMP0 );
      x86_mov_ri32( e, X86_REG_TMP0, FD_RECOMP_FAULT_DIV_ZERO );
      x86_mov_ri32( e, X86_REG_TMP1, (uint32_t)f->insn_idx );
      x86_jmp_target( e, stubs->stub_fault );
      break;

    case COLD_MMU_SLOW:
      x86_ld64( e, X86_REG_TMP0, X86_RSP, FD_RECOMP_STK_SCRATCH0 );
      x86_mov_ri32( e, X86_REG_TMP1, (uint32_t)f->sz );
      x86_call_target( e, f->aux_u8 ? stubs->stub_mmu_st_slow : stubs->stub_mmu_ld_slow );
      x86_test_rr( e, 1, X86_REG_TMP0, X86_REG_TMP0 );
      x86_jcc_target( e, X86_CC_NE, e->buf + f->resume_off );
      x86_mov_ri64( e, X86_REG_TMP0, f->pc );
      x86_st64( e, X86_RSP, FD_RECOMP_STK_SCRATCH1, X86_REG_TMP0 );
      x86_mov_ri32( e, X86_REG_TMP0, FD_RECOMP_FAULT_ACCESS_VIOLATION );
      x86_mov_ri32( e, X86_REG_TMP1, (uint32_t)f->insn_idx );
      x86_jmp_target( e, stubs->stub_fault );
      break;

    case COLD_OOC:
      x86_mov_ri64( e, X86_REG_TMP0, f->pc );
      x86_mov_ri32( e, X86_REG_TMP1, (uint32_t)f->insn_idx );
      x86_jmp_target( e, stubs->stub_ooc );
      break;

    case COLD_CHAIN_EXIT:
      x86_mov_ri32( e, X86_REG_TMP0, tb_idx );
      x86_mov_ri32( e, X86_REG_TMP1, (uint32_t)f->aux_u8 );
      x86_jmp_target( e, stubs->stub_exit_chain );
      break;

    case COLD_FAULT_CUR:
      x86_mov_ri64( e, X86_REG_TMP0, f->pc );
      x86_st64( e, X86_RSP, FD_RECOMP_STK_SCRATCH1, X86_REG_TMP0 );
      x86_mov_ri32( e, X86_REG_TMP0, (uint32_t)f->aux_u8 );
      x86_jmp_target( e, stubs->stub_fault_cur );
      break;

    case COLD_INTERP_FALLBACK:
      x86_mov_ri64( e, X86_REG_TMP0, f->pc );
      x86_jmp_target( e, stubs->stub_exit_interp );
      break;
    }
}
