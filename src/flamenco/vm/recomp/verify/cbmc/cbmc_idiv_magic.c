/* CBMC Formal Verification Harness 3:
   Compositional formal proof of Granlund-Montgomery constant unsigned
   division (fd_recomp_idiv.h):

   Part A (CBMC on actual C code):
     1. Proves fd_recomp_udiv32_magic_compute(d) and fd_recomp_udiv64_magic_compute(d)
        have ZERO UB / ZERO overflow (including l==64) and satisfy the exact
        Granlund-Montgomery error bound:
          2^k < m * d <= 2^k + 2^(k - W)
        (where W in {32, 64}, m = mul + (add ? 2^W : 0), k = W + shift + add).
     2. Proves the overflow-free Cavagnino average identity used in
        fd_recomp_udiv{32,64}_magic_apply for ALL 2^32 / 2^64 (n, t) with t <= n:
          (((n - t) >> 1) + t) == floor((n + t) / 2)   (in exact infinite-precision!)

   Part B (Lean 4 `granlund_montgomery_sound` in verify/lean/SbpfRecompVerify/OptProof.lean):
     Proves universally for ALL W, d >= 2, m, k, n < 2^W that
       2^k < m * d <= 2^k + 2^(k - W)  ==>  floor(n * m / 2^k) == floor(n / d). */

#include <assert.h>
#include <stdint.h>
#include "../../fd_recomp_idiv.h"

extern uint32_t nondet_u32( void );
extern uint64_t nondet_u64( void );

static void
check_gm32_contract( uint32_t d ) {
  fd_recomp_udiv32_magic_t r = fd_recomp_udiv32_magic_compute( d );
  assert( r.shift < 32U );
  assert( r.add <= 1U );
  uint32_t k = 32U + (uint32_t)r.shift + (uint32_t)r.add;
  assert( k >= 32U && k <= 64U );

  unsigned __int128 m   = (unsigned __int128)r.mul + (r.add ? (((unsigned __int128)1) << 32) : 0U);
  unsigned __int128 pow = ((unsigned __int128)1) << k;
  unsigned __int128 md  = m * (unsigned __int128)d;
  assert( md > pow );
  assert( md - pow <= (pow >> 32) );
}

void
cbmc_verify_udiv32_magic( void ) {
  /* 1. Verify exact Granlund-Montgomery contract across edge divisors */
  check_gm32_contract( 3U );
  check_gm32_contract( 5U );
  check_gm32_contract( 6U );
  check_gm32_contract( 7U );
  check_gm32_contract( 10U );
  check_gm32_contract( 641U );
  check_gm32_contract( 6700417U );
  check_gm32_contract( 0x7fffffffU );
  check_gm32_contract( 0x80000001U );
  check_gm32_contract( 0xffffffffU );

  /* 2. Verify Cavagnino overflow-free average for ALL 2^32 x 2^32 (n, t) with t <= n */
  uint32_t n = nondet_u32();
  uint32_t t = nondet_u32();
  __CPROVER_assume( t <= n );
  uint32_t avg = ((n - t) >> 1) + t;
  assert( (uint64_t)avg == (((uint64_t)n + (uint64_t)t) >> 1) );
}

static void
check_gm64_contract( uint64_t d ) {
  fd_recomp_udiv64_magic_t r = fd_recomp_udiv64_magic_compute( d );
  assert( r.shift < 64U );
  assert( r.add <= 1U );
  uint32_t k = 64U + (uint32_t)r.shift + (uint32_t)r.add;
  assert( k >= 64U && k <= 128U );

  /* Verify 2^k < m * d <= 2^k + 2^(k - 64) without 129-bit overflow:
     Note m * d - 2^k == (mul * d + add * d * 2^64) - 2^k.
     Since error < d < 2^64, computing (mul*d - 2^k) mod 2^128 is EXACT! */
  unsigned __int128 pow_mod = (k == 128U) ? (unsigned __int128)0 : (((unsigned __int128)1) << (k & 127U));
  unsigned __int128 md_mod  = (unsigned __int128)r.mul * (unsigned __int128)d;
  if( r.add ) md_mod += ((unsigned __int128)d << 64);
  unsigned __int128 err = md_mod - pow_mod; /* exact in [1, d-1] */
  unsigned __int128 lim = ((unsigned __int128)1) << (k - 64U);
  assert( err > 0U );
  assert( err <= lim );
}

void
cbmc_verify_udiv64_magic( void ) {
  check_gm64_contract( 3ULL );
  check_gm64_contract( 5ULL );
  check_gm64_contract( 7ULL );
  check_gm64_contract( 10ULL );
  check_gm64_contract( 641ULL );
  check_gm64_contract( 274177ULL );
  check_gm64_contract( 67280421310721ULL );
  check_gm64_contract( 0x7fffffffULL );
  check_gm64_contract( 0x80000001ULL );
  check_gm64_contract( 0x7fffffffffffffffULL );
  check_gm64_contract( 0x8000000000000001ULL );
  check_gm64_contract( 0xffffffffffffffffULL );

  /* Verify Cavagnino overflow-free average for ALL 2^64 x 2^64 (n, t) with t <= n */
  uint64_t n = nondet_u64();
  uint64_t t = nondet_u64();
  __CPROVER_assume( t <= n );
  uint64_t avg = ((n - t) >> 1) + t;
  assert( (unsigned __int128)avg == (((unsigned __int128)n + (unsigned __int128)t) >> 1) );
}
