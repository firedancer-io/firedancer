/* Standalone C harness for Clang LLVM-IR extraction into Lean 4 (SbpfRecompVerify).
   Includes the ACTUAL production C headers and sources verbatim — zero duplicated logic!
   Compiled by extract_llvm_ir.py via:
     clang -I<repo_root> -O1 -fno-jump-tables -S -emit-llvm llvm_extract_harness.c */

#include <stdint.h>
#include <stddef.h>
#include "../../fd_recomp_ir.h"
#include "../../fd_recomp_idiv.h"
#include "../../fd_recomp_x86.h"
#include "../../fd_recomp_frontend.c"
#include "../../fd_recomp_x86.c"

/* --- 1. Core IR & Arithmetic Primitives (fd_recomp_ir.h, fd_recomp_idiv.h, fd_recomp_frontend.c) --- */

uint64_t wrap_sext32( uint32_t x ) { return fd_recomp_sext32( x ); }
uint32_t wrap_sar32( uint32_t a, uint32_t s ) { return fd_recomp_sar32( a, s ); }
uint64_t wrap_sar64( uint64_t a, uint32_t s ) { return fd_recomp_sar64( a, s ); }
uint16_t wrap_bswap16( uint16_t x ) { return fd_recomp_bswap16( x ); }
uint32_t wrap_bswap32( uint32_t x ) { return fd_recomp_bswap32( x ); }
uint64_t wrap_bswap64( uint64_t x ) { return fd_recomp_bswap64( x ); }
int      wrap_eval_cond( uint8_t flags, uint64_t lhs, uint64_t rhs ) { return fd_recomp_eval_cond( flags, lhs, rhs ); }

uint32_t wrap_udiv32_apply( uint32_t n, uint32_t mul, uint8_t shift, uint8_t add ) {
  fd_recomp_udiv32_magic_t m = { .mul = mul, .shift = shift, .add = add };
  return fd_recomp_udiv32_magic_apply( n, m );
}

uint64_t wrap_udiv64_apply( uint64_t n, uint64_t mul, uint8_t shift, uint8_t add ) {
  fd_recomp_udiv64_magic_t m = { .mul = mul, .shift = shift, .add = add };
  return fd_recomp_udiv64_magic_apply( n, m );
}

int64_t wrap_sat_add_i64( int64_t a, int64_t b ) { return recomp_sat_add_i64( a, b ); }

/* --- 2. Cache Bijectivity & Program Key Functions (fd_recomp_ir.h / fd_recomp.c) --- */

uint64_t wrap_mix64( uint64_t x ) { return fd_recomp_mix64_bijective( x ); }
uint64_t wrap_prog_sig_rev( uint64_t prog_rev, int allow_stack_fast ) { return fd_recomp_prog_sig_rev( prog_rev, allow_stack_fast ); }
uint64_t wrap_prog_sig_from_hash( uint64_t h, int allow_stack_fast ) { return fd_recomp_prog_sig_from_hash( h, allow_stack_fast ); }

/* --- 3. IR Metadata & x86_64 Mapping Helpers (fd_recomp_ir.h, fd_recomp_x86.c, fd_recomp_x86.h) --- */

uint8_t wrap_cond_to_x86_cc( uint8_t c ) { return recomp_cond_to_x86_cc( c ); }
int     wrap_fits_i8( int64_t v ) { return fits_i8( v ); }
int     wrap_fits_i32_u64( uint64_t v ) { return fits_i32_u64( v ); }
uint8_t wrap_guest_reg_map( uint8_t r ) { return r < FD_RECOMP_REG_CNT ? fd_recomp_x86_reg_map[ r ] : 255U; }
int     wrap_op_writes_dst( uint8_t opc ) { return fd_recomp_op_writes_dst( opc ); }
int     wrap_op_can_fault( uint8_t opc ) { return fd_recomp_op_can_fault( opc ); }
int     wrap_op_is_terminator( uint8_t opc ) { return fd_recomp_op_is_terminator( opc ); }

/* --- 4. Actual x86_64 Byte-Buffer Emitters (fd_recomp_x86.c & fd_recomp_x86.h) ---
   All write into buf[0..cap) and return emitted byte count (or 0xFFFFFFFFU on overflow). */

uint32_t wrap_emit_mov_rr64( uint8_t * buf, uint32_t cap, uint8_t dst, uint8_t src ) {
  fd_recomp_emit_t e = { .buf = buf, .pos = 0U, .cap = cap, .overflow = 0 };
  x86_mov_rr64( &e, dst, src );
  return e.overflow ? 0xFFFFFFFFU : e.pos;
}

uint32_t wrap_emit_mov_rr32( uint8_t * buf, uint32_t cap, uint8_t dst, uint8_t src ) {
  fd_recomp_emit_t e = { .buf = buf, .pos = 0U, .cap = cap, .overflow = 0 };
  x86_mov_rr32( &e, dst, src );
  return e.overflow ? 0xFFFFFFFFU : e.pos;
}

uint32_t wrap_emit_mov_ri64( uint8_t * buf, uint32_t cap, uint8_t dst, uint64_t imm ) {
  fd_recomp_emit_t e = { .buf = buf, .pos = 0U, .cap = cap, .overflow = 0 };
  x86_mov_ri64( &e, dst, imm );
  return e.overflow ? 0xFFFFFFFFU : e.pos;
}

uint32_t wrap_emit_alu_rr( uint8_t * buf, uint32_t cap, int w, uint8_t ext, uint8_t dst, uint8_t src ) {
  fd_recomp_emit_t e = { .buf = buf, .pos = 0U, .cap = cap, .overflow = 0 };
  x86_alu_rr( &e, w, ext, dst, src );
  return e.overflow ? 0xFFFFFFFFU : e.pos;
}

uint32_t wrap_emit_alu_ri32( uint8_t * buf, uint32_t cap, int w, uint8_t ext, uint8_t dst, int32_t imm ) {
  fd_recomp_emit_t e = { .buf = buf, .pos = 0U, .cap = cap, .overflow = 0 };
  x86_alu_ri32( &e, w, ext, dst, imm );
  return e.overflow ? 0xFFFFFFFFU : e.pos;
}

uint32_t wrap_emit_alu_ri64( uint8_t * buf, uint32_t cap, uint8_t ext, uint8_t dst, uint64_t imm ) {
  fd_recomp_emit_t e = { .buf = buf, .pos = 0U, .cap = cap, .overflow = 0 };
  x86_alu_ri64( &e, ext, dst, imm );
  return e.overflow ? 0xFFFFFFFFU : e.pos;
}

int wrap_patch_rel32_check( uint64_t patch_site, uint64_t target ) {
  int64_t diff = (int64_t)target - (int64_t)(patch_site + 4ULL);
  if( diff < INT32_MIN || diff > INT32_MAX ) return -1;
  return 0;
}

uint32_t wrap_emit_shift_ri( uint8_t * buf, uint32_t cap, int w, uint8_t ext, uint8_t dst, uint8_t cnt ) {
  fd_recomp_emit_t e = { .buf = buf, .pos = 0U, .cap = cap, .overflow = 0 };
  x86_shift_ri( &e, w, ext, dst, cnt );
  return e.overflow ? 0xFFFFFFFFU : e.pos;
}

uint32_t wrap_emit_shift_cl( uint8_t * buf, uint32_t cap, int w, uint8_t ext, uint8_t dst ) {
  fd_recomp_emit_t e = { .buf = buf, .pos = 0U, .cap = cap, .overflow = 0 };
  x86_shift_cl( &e, w, ext, dst );
  return e.overflow ? 0xFFFFFFFFU : e.pos;
}

uint32_t wrap_emit_neg_r( uint8_t * buf, uint32_t cap, int w, uint8_t r ) {
  fd_recomp_emit_t e = { .buf = buf, .pos = 0U, .cap = cap, .overflow = 0 };
  x86_neg_r( &e, w, r );
  return e.overflow ? 0xFFFFFFFFU : e.pos;
}

uint32_t wrap_emit_bswap( uint8_t * buf, uint32_t cap, int w, uint8_t dst ) {
  fd_recomp_emit_t e = { .buf = buf, .pos = 0U, .cap = cap, .overflow = 0 };
  x86_bswap( &e, w, dst );
  return e.overflow ? 0xFFFFFFFFU : e.pos;
}

uint32_t wrap_emit_rol16( uint8_t * buf, uint32_t cap, uint8_t dst, uint8_t cnt ) {
  fd_recomp_emit_t e = { .buf = buf, .pos = 0U, .cap = cap, .overflow = 0 };
  x86_rol16_i( &e, dst, cnt );
  return e.overflow ? 0xFFFFFFFFU : e.pos;
}

uint32_t wrap_emit_lea_disp( uint8_t * buf, uint32_t cap, uint8_t dst, uint8_t base, int32_t disp ) {
  fd_recomp_emit_t e = { .buf = buf, .pos = 0U, .cap = cap, .overflow = 0 };
  x86_lea_disp( &e, dst, base, disp );
  return e.overflow ? 0xFFFFFFFFU : e.pos;
}

uint32_t wrap_emit_st8( uint8_t * buf, uint32_t cap, uint8_t base, int32_t disp, uint8_t src ) {
  fd_recomp_emit_t e = { .buf = buf, .pos = 0U, .cap = cap, .overflow = 0 };
  x86_st8( &e, base, disp, src );
  return e.overflow ? 0xFFFFFFFFU : e.pos;
}

uint32_t wrap_emit_ld64( uint8_t * buf, uint32_t cap, uint8_t dst, uint8_t base, int32_t disp ) {
  fd_recomp_emit_t e = { .buf = buf, .pos = 0U, .cap = cap, .overflow = 0 };
  x86_ld64( &e, dst, base, disp );
  return e.overflow ? 0xFFFFFFFFU : e.pos;
}

uint32_t wrap_emit_st64( uint8_t * buf, uint32_t cap, uint8_t base, int32_t disp, uint8_t src ) {
  fd_recomp_emit_t e = { .buf = buf, .pos = 0U, .cap = cap, .overflow = 0 };
  x86_st64( &e, base, disp, src );
  return e.overflow ? 0xFFFFFFFFU : e.pos;
}
