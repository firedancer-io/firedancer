#ifndef HEADER_fd_src_flamenco_vm_recomp_fd_recomp_idiv_h
#define HEADER_fd_src_flamenco_vm_recomp_fd_recomp_idiv_h

/* Granlund-Montgomery / Hacker's Delight constant unsigned division
   magic multiplier derivation.

   Standalone header (no Firedancer dependencies) so CBMC can verify it
   directly alongside production builds. */

#include <stdint.h>

#ifdef __CPROVER_LOOP_CONTRACTS__
#  ifndef FD_RECOMP_LOOP_ASSIGNS
#    define FD_RECOMP_LOOP_ASSIGNS(...)   __CPROVER_assigns(__VA_ARGS__)
#    define FD_RECOMP_LOOP_INVARIANT(...) __CPROVER_loop_invariant(__VA_ARGS__)
#    define FD_RECOMP_LOOP_DECREASES(...) __CPROVER_decreases(__VA_ARGS__)
#  endif
#  ifndef FD_RECOMP_FN_REQUIRES
#    define FD_RECOMP_FN_REQUIRES(...)    __CPROVER_requires(__VA_ARGS__)
#    define FD_RECOMP_FN_ASSIGNS(...)     __CPROVER_assigns(__VA_ARGS__)
#    define FD_RECOMP_FN_ENSURES(...)     __CPROVER_ensures(__VA_ARGS__)
#  endif
#else
#  ifndef FD_RECOMP_LOOP_ASSIGNS
#    define FD_RECOMP_LOOP_ASSIGNS(...)
#    define FD_RECOMP_LOOP_INVARIANT(...)
#    define FD_RECOMP_LOOP_DECREASES(...)
#  endif
#  ifndef FD_RECOMP_FN_REQUIRES
#    define FD_RECOMP_FN_REQUIRES(...)
#    define FD_RECOMP_FN_ASSIGNS(...)
#    define FD_RECOMP_FN_ENSURES(...)
#  endif
#endif

__extension__ typedef unsigned __int128 fd_recomp_u128_t;

typedef struct fd_recomp_udiv32_magic {
  uint64_t mul;   /* 32-bit multiplier (fits in [0, 2^32)) */
  uint8_t  shift; /* post-shift in [0, 31] */
  uint8_t  add;   /* 0: q = (hi(n*mul)) >> shift
                     1: t = hi(n*mul); q = (((n - t) >> 1) + t) >> shift */
} fd_recomp_udiv32_magic_t;

typedef struct fd_recomp_udiv64_magic {
  uint64_t mul;   /* 64-bit multiplier */
  uint8_t  shift; /* post-shift in [0, 63] */
  uint8_t  add;   /* 0: q = hi128(n*mul) >> shift
                     1: t = hi128(n*mul); q = (((n - t) >> 1) + t) >> shift */
} fd_recomp_udiv64_magic_t;

/* Compute magic constants for unsigned 32-bit division by d, where
   d >= 2 and d is not a power of 2.  Follows Hacker's Delight 2nd ed.
   Ch. 10 (magicu) with 64-bit arithmetic. */

static inline fd_recomp_udiv32_magic_t
fd_recomp_udiv32_magic_compute( uint32_t d )
  FD_RECOMP_FN_REQUIRES( d >= 2U && (d & (d - 1U)) != 0U )
  FD_RECOMP_FN_ENSURES( __CPROVER_return_value.shift < 32U && __CPROVER_return_value.add <= 1U )
{
  /* Precondition: d >= 2 and (d & (d - 1)) != 0 */
  int l = 0;
  while( l < 32 && (1ULL << l) < (uint64_t)d )
    FD_RECOMP_LOOP_ASSIGNS( l )
    FD_RECOMP_LOOP_INVARIANT( l >= 0 && l <= 32 )
    FD_RECOMP_LOOP_INVARIANT( l == 0 || (1ULL << (l - 1)) < (uint64_t)d )
    FD_RECOMP_LOOP_DECREASES( 32 - l )
  {
    l++;
  }
  /* 2^(l-1) < d < 2^l, l in [2, 32] */

  /* Try direct multiplier m = ceil(2^(32 + l - 1) / d) < 2^32? */
  uint64_t pow_lo = 1ULL << (32 + l - 1);
  uint64_t m_lo   = (pow_lo + (uint64_t)d - 1ULL) / (uint64_t)d;
  uint64_t err_lo = m_lo * (uint64_t)d - pow_lo;
  /* Direct works iff err_lo <= 2^(l-1) (error < 1/2^32 * 2^(32+l-1)) */
  if( err_lo <= (1ULL << (l - 1)) && m_lo < (1ULL << 32) ) {
    fd_recomp_udiv32_magic_t res;
    res.mul   = m_lo;
    res.shift = (uint8_t)(l - 1);
    res.add   = 0U;
    return res;
  }

  /* Otherwise use 33-bit multiplier m = ceil(2^(32+l) / d) - 2^32,
     with add-indicator (Hacker's Delight Fig. 10-2 / Cavagnino).
     Here t = hi32(n * (m - 2^32)), then
     ((n - t) >> 1) + t = floor((n + t) / 2), shifted by (l - 1). */
  fd_recomp_u128_t pow_hi = ((fd_recomp_u128_t)1) << (32 + l);
  fd_recomp_u128_t m_hi   = (pow_hi + (fd_recomp_u128_t)d - 1U) / (fd_recomp_u128_t)d;
  fd_recomp_udiv32_magic_t res;
  res.mul   = (uint64_t)(m_hi - (((fd_recomp_u128_t)1) << 32));
  res.shift = (uint8_t)(l - 1);
  res.add   = 1U;
  return res;
}

static inline uint32_t
fd_recomp_udiv32_magic_apply( uint32_t n, fd_recomp_udiv32_magic_t m ) {
  uint32_t t = (uint32_t)(((uint64_t)n * m.mul) >> 32);
  if( !m.add ) {
    return t >> m.shift;
  } else {
    return (((n - t) >> 1) + t) >> m.shift;
  }
}

/* Compute magic constants for unsigned 64-bit division by d, where
   d >= 2 and d is not a power of 2.  Follows Hacker's Delight 2nd ed.
   Ch. 10 (magicu) using unsigned __int128. */

static inline fd_recomp_udiv64_magic_t
fd_recomp_udiv64_magic_compute( uint64_t d )
  FD_RECOMP_FN_REQUIRES( d >= 2ULL && (d & (d - 1ULL)) != 0ULL )
  FD_RECOMP_FN_ENSURES( __CPROVER_return_value.shift < 64U && __CPROVER_return_value.add <= 1U )
{
  /* Precondition: d >= 2 and (d & (d - 1)) != 0 */
  int l = 0;
  uint64_t tmp = d - 1ULL;
  while( tmp )
    FD_RECOMP_LOOP_ASSIGNS( tmp, l )
    FD_RECOMP_LOOP_INVARIANT( l >= 0 && l <= 64 )
    FD_RECOMP_LOOP_INVARIANT( l < 64 ? (tmp == ((d - 1ULL) >> l)) : (tmp == 0ULL) )
    FD_RECOMP_LOOP_DECREASES( 64 - l )
  {
    tmp >>= 1;
    l++;
  }
  /* 2^(l-1) < d < 2^l, l in [2, 64] */

  /* Compute m_lo = ceil(2^(64 + l - 1) / d).
     Since l <= 64, 64 + l - 1 <= 127, fits in unsigned __int128! */
  fd_recomp_u128_t pow_lo = ((fd_recomp_u128_t)1) << (64 + l - 1);
  fd_recomp_u128_t q_lo   = pow_lo / (fd_recomp_u128_t)d;
  fd_recomp_u128_t r_lo   = pow_lo % (fd_recomp_u128_t)d;
  fd_recomp_u128_t m_lo   = r_lo ? (q_lo + 1U) : q_lo;
  fd_recomp_u128_t err_lo = r_lo ? ((fd_recomp_u128_t)d - r_lo) : 0U;
  fd_recomp_u128_t lim_lo = ((fd_recomp_u128_t)1) << (l - 1);

  if( err_lo <= lim_lo && (m_lo >> 64) == 0U ) {
    fd_recomp_udiv64_magic_t res;
    res.mul   = (uint64_t)m_lo;
    res.shift = (uint8_t)(l - 1);
    res.add   = 0U;
    return res;
  }

  /* Add-indicator form: m = ceil(2^(64+l) / d) - 2^64.
     Note 2^(64+l) = 2 * 2^(64+l-1) = 2 * (q_lo * d + r_lo).
     Avoids 129-bit overflow when l == 64! */
  fd_recomp_u128_t two_r = r_lo + r_lo;
  fd_recomp_u128_t q_hi  = q_lo + q_lo;
  fd_recomp_u128_t r_hi  = two_r;
  if( r_hi >= (fd_recomp_u128_t)d ) {
    q_hi += 1U;
    r_hi -= (fd_recomp_u128_t)d;
  }
  fd_recomp_u128_t m_hi = r_hi ? (q_hi + 1U) : q_hi;
  fd_recomp_udiv64_magic_t res;
  res.mul   = (uint64_t)m_hi; /* low 64 bits == m_hi - 2^64 */
  res.shift = (uint8_t)(l - 1);
  res.add   = 1U;
  return res;
}

static inline uint64_t
fd_recomp_udiv64_magic_apply( uint64_t n, fd_recomp_udiv64_magic_t m ) {
  uint64_t t = (uint64_t)(((fd_recomp_u128_t)n * (fd_recomp_u128_t)m.mul) >> 64);
  if( !m.add ) {
    return t >> m.shift;
  } else {
    return (((n - t) >> 1) + t) >> m.shift;
  }
}

#endif /* HEADER_fd_src_flamenco_vm_recomp_fd_recomp_idiv_h */
