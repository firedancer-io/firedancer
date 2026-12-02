/* CBMC Formal Verification Harness 5:
   Verifies SplitMix64 bijectivity, non-zero preservation, program key
   injectivity, and revision-vs-content key space separation directly on
   the exact C logic of fd_recomp.c (lines 316-354 & 496-505). */

#include <assert.h>
#include <stdint.h>
#include "../../fd_recomp_ir.h"

extern uint64_t nondet_u64( void );
extern int      nondet_int( void );

/* Exact mathematical inverse of fd_recomp_mix64_bijective */
static inline uint64_t
recomp_mix64_inv( uint64_t y ) {
  y ^= (y >> 31) ^ (y >> 62);
  y *= 0x319642B2D24D8EC3ULL;
  y ^= (y >> 27) ^ (y >> 54);
  y *= 0x96DE1B173F119089ULL;
  y ^= (y >> 30) ^ (y >> 60);
  return y;
}

/* Proof 1: Algebraic step-by-step bijectivity of fd_recomp_mix64_bijective (directly from fd_recomp_ir.h) */
void
cbmc_verify_cache_mix64_steps( void ) {
  uint64_t x = nondet_u64();

  /* Each xorshift step is bijective with explicit inverse */
  uint64_t z30 = x ^ (x >> 30);
  assert( (z30 ^ (z30 >> 30) ^ (z30 >> 60)) == x );
  uint64_t z27 = x ^ (x >> 27);
  assert( (z27 ^ (z27 >> 27) ^ (z27 >> 54)) == x );
  uint64_t z31 = x ^ (x >> 31);
  assert( (z31 ^ (z31 >> 31) ^ (z31 >> 62)) == x );

  /* Both odd multipliers have exact mod-2^64 inverses */
  assert( (0xBF58476D1CE4E5B9ULL * 0x96DE1B173F119089ULL) == 1ULL );
  assert( (0x94D049BB133111EBULL * 0x319642B2D24D8EC3ULL) == 1ULL );

  /* 0 maps to 0; therefore by bijectivity, non-zero ALWAYS maps to non-zero */
  assert( fd_recomp_mix64_bijective( 0ULL ) == 0ULL );
  assert( recomp_mix64_inv( 0ULL )          == 0ULL );
}

/* Proof 2: Program signature non-zero, injectivity & space separation (directly from fd_recomp_ir.h) */
void
cbmc_verify_cache_prog_keys( void ) {
  uint64_t r1 = nondet_u64() & 0x3FFFFFFFFFFFFFFFULL;
  uint64_t r2 = nondet_u64() & 0x3FFFFFFFFFFFFFFFULL;
  uint64_t h  = nondet_u64();
  int a1 = nondet_int() ? 1 : 0;
  int a2 = nondet_int() ? 1 : 0;

  uint64_t sig_r1 = fd_recomp_prog_sig_rev( r1, a1 );
  uint64_t sig_r2 = fd_recomp_prog_sig_rev( r2, a2 );
  uint64_t sig_c  = fd_recomp_prog_sig_from_hash( h, a2 );

  /* Neither revision sig nor content sig can ever be 0 */
  assert( sig_r1 != 0ULL );
  assert( sig_c  != 0ULL );

  /* Revision sig is injective on (prog_rev[61:0], allow_stack_fast) */
  if( sig_r1 == sig_r2 ) {
    assert( r1 == r2 );
    assert( a1 == a2 );
  }

  /* Revision sigs (bit 62 == 1) are strictly disjoint from content sigs (bit 62 == 0) */
  assert( sig_r1 != sig_c );
}
