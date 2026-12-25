/* fd_aes_gcm_aesni.c implements AES-GCM using AES-NI, PCLMULQDQ, and
   SSE4.1 SIMD primitives (compatible with both SSE4.1-only IMPL=1 and
   AVX/AVX2 IMPL=2 targets).

   GHASH follows the reflected-domain carry-less multiplication and
   two-step Montgomery reduction described in Gueron & Kounavis,
   "Intel Carry-Less Multiplication Instruction and its Usage for
   Computing the GCM Mode" (2010/2014):
   - Subkey powers H^1..H^8 are stored ascending in reflected domain,
     pre-scaled by x mod (x^128 + x^127 + x^126 + x^121 + 1).
   - Bulk loop processes 8 blocks (128 bytes) per iteration, pipelining
     8 independent AES-CTR rounds with 8-way aggregated reflected
     Karatsuba GHASH and a single two-step reduction per 128 bytes.
   - Sub-block tails (< 16 bytes) are transferred in power-of-two scalar
     chunks (8, 4, 2, 1 bytes) via general-purpose registers. */

#include "fd_aes_gcm.h"
#include "../../util/simd/fd_sse.h"
#include <stddef.h>

FD_STATIC_ASSERT( offsetof( fd_aes_gcm_aesni_t, h_pow ) % 16UL == 0UL,              layout );
FD_STATIC_ASSERT( sizeof  ( fd_aes_gcm_aesni_t        ) % FD_AES_GCM_ALIGN == 0UL,  layout );

/* Local AES-NI / PCLMULQDQ / SSSE3 / SSE4.1 wrappers not in fd_sse.h */

static inline __attribute__((always_inline)) vb_t vb_aesenc    ( vb_t a, vb_t rk ) { return _mm_aesenc_si128    ( a, rk ); }
static inline __attribute__((always_inline)) vb_t vb_aesenclast( vb_t a, vb_t rk ) { return _mm_aesenclast_si128( a, rk ); }
static inline __attribute__((always_inline)) vb_t vb_shuffle   ( vb_t a, vb_t m  ) { return _mm_shuffle_epi8    ( a, m  ); }
static inline __attribute__((always_inline)) int  vb_is_zero   ( vb_t a          ) { return _mm_testz_si128     ( a, a  ); }

#define vb_shl_bytes( a, imm ) _mm_slli_si128( (a), (imm) )
#define vb_shr_bytes( a, imm ) _mm_srli_si128( (a), (imm) )
#define vv_clmul( a, b, imm )  _mm_clmulepi64_si128( (a), (b), (imm) )
#define vv_swap64( a )         vu_permute( (a), 2, 3, 0, 1 )

static inline vb_t
bswap_128( void ) {
  return vb( 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 );
}

/* High 64-bit term of the reflected GCM polynomial:
   P_refl(x) = x^128 + (0xc200000000000000)*x^64 + 1. */
static inline vb_t
ghash_poly_128( void ) {
  return vv( 0UL, 0xc200000000000000UL );
}

/* Load 1 <= len <= 15 bytes from [src, src+len) into an XMM register
   with trailing bytes zeroed. */
static inline vb_t
load_tail_128( uchar const * src,
               ulong         len ) {
  ulong lo = 0UL;
  ulong hi = 0UL;
  if( len >= 8UL ) {
    lo   = FD_LOAD( ulong, src );
    src += 8UL;
    len -= 8UL;
    uint sh = 0U;
    if( len >= 4UL ) { hi |= (ulong)FD_LOAD( uint,   src ) << sh; src += 4UL; len -= 4UL; sh += 32U; }
    if( len >= 2UL ) { hi |= (ulong)FD_LOAD( ushort, src ) << sh; src += 2UL; len -= 2UL; sh += 16U; }
    if( len )        { hi |= (ulong)src[ 0 ]               << sh; }
  } else {
    uint sh = 0U;
    if( len >= 4UL ) { lo |= (ulong)FD_LOAD( uint,   src ) << sh; src += 4UL; len -= 4UL; sh += 32U; }
    if( len >= 2UL ) { lo |= (ulong)FD_LOAD( ushort, src ) << sh; src += 2UL; len -= 2UL; sh += 16U; }
    if( len )        { lo |= (ulong)src[ 0 ]               << sh; }
  }
  return vv( lo, hi );
}

/* Store 1 <= len <= 15 low bytes of v into [dst, dst+len). */
static inline void
store_tail_128( uchar * dst,
                vb_t    v,
                ulong   len ) {
  ulong lo = vv_extract( v, 0 );
  if( len >= 8UL ) {
    FD_STORE( ulong, dst, lo );
    dst += 8UL;
    len -= 8UL;
    ulong hi = vv_extract( v, 1 );
    if( len >= 4UL ) { FD_STORE( uint,   dst, (uint)  hi ); dst += 4UL; hi >>= 32; len -= 4UL; }
    if( len >= 2UL ) { FD_STORE( ushort, dst, (ushort)hi ); dst += 2UL; hi >>= 16; len -= 2UL; }
    if( len )        { dst[ 0 ] = (uchar)hi; }
  } else {
    if( len >= 4UL ) { FD_STORE( uint,   dst, (uint)  lo ); dst += 4UL; lo >>= 32; len -= 4UL; }
    if( len >= 2UL ) { FD_STORE( ushort, dst, (ushort)lo ); dst += 2UL; lo >>= 16; len -= 2UL; }
    if( len )        { dst[ 0 ] = (uchar)lo; }
  }
}

/* Zero bytes [len..15] of v for 1 <= len <= 15 using GPR bitmasks. */
static inline vb_t
zeropad_tail_128( vb_t  v,
                  ulong len ) {
  ulong lo = vv_extract( v, 0 );
  ulong hi = 0UL;
  if( len < 8UL ) {
    lo &= (1UL << (len << 3)) - 1UL;
  } else if( len > 8UL ) {
    hi = vv_extract( v, 1 ) & ((1UL << ((len - 8UL) << 3)) - 1UL);
  }
  return vv( lo, hi );
}

/* Byte-reflect raw GHASH subkey H and scale by x mod P_refl(x):
   shift 128-bit value left by 1 bit and conditionally XOR P_refl mod x^128
   when bit 127 was set. */
static inline vb_t
ghash_scale_h_128( vb_t h_be ) {
  vb_t h      = vb_shuffle( h_be, bswap_128() );
  vb_t shl1   = vb_or( vv_shl( h, 1 ), vb_shl_bytes( vv_shr( h, 63 ), 8 ) );
  vb_t msb    = vu_permute( vi_shr( h, 31 ), 3, 3, 3, 3 );
  vb_t p_refl = vv( 1UL, 0xc200000000000000UL );
  return vb_xor( shl1, vb_and( msb, p_refl ) );
}

/* Two-step reflected Montgomery reduction of 256-bit unreduced product
   lo + mid*x^64 + hi*x^128 mod P_refl(x) (Gueron & Kounavis, 2014).
   Note: t0 depends only on lo[63:0], which is unaffected by (mid << 64),
   so t0 starts in parallel with folding mid into (lo, hi). */
static inline __attribute__((always_inline)) vb_t
ghash_reduce_128( vb_t lo,
                  vb_t mid,
                  vb_t hi,
                  vb_t poly ) {
  vb_t t0 = vv_clmul( lo, poly, 0x10 );
  lo = vb_xor( lo, vb_shl_bytes( mid, 8 ) );
  hi = vb_xor( hi, vb_shr_bytes( mid, 8 ) );
  lo = vb_xor( vv_swap64( lo ), t0 );
  vb_t t1 = vv_clmul( lo, poly, 0x10 );
  return vb_xor( vb_xor( hi, vv_swap64( lo ) ), t1 );
}

/* Reduce Karatsuba accumulators (lo, mid_k, hi) where mid = mid_k ^ lo ^ hi. */
static inline __attribute__((always_inline)) vb_t
ghash_karat_reduce_128( vb_t lo,
                        vb_t mid_k,
                        vb_t hi,
                        vb_t poly ) {
  vb_t t0  = vv_clmul( lo, poly, 0x10 );
  vb_t mid = vb_xor( vb_xor( mid_k, lo ), hi );
  lo = vb_xor( lo, vb_shl_bytes( mid, 8 ) );
  hi = vb_xor( hi, vb_shr_bytes( mid, 8 ) );
  lo = vb_xor( vv_swap64( lo ), t0 );
  vb_t t1 = vv_clmul( lo, poly, 0x10 );
  return vb_xor( vb_xor( hi, vv_swap64( lo ) ), t1 );
}

/* Single-block reflected GF(2^128) multiply using schoolbook + 2-step reduction. */
static inline __attribute__((always_inline)) vb_t
ghash_mul_128( vb_t a,
               vb_t b,
               vb_t poly ) {
  vb_t lo  = vv_clmul( a, b, 0x00 );
  vb_t hi  = vv_clmul( a, b, 0x11 );
  vb_t mid = vb_xor( vv_clmul( a, b, 0x01 ), vv_clmul( a, b, 0x10 ) );
  return ghash_reduce_128( lo, mid, hi, poly );
}

static inline vb_t
aes_enc_block_128( vb_t                 s,
                   fd_aes_key_t const * key,
                   ulong                nr ) {
  s = vb_xor( s, vb_ldu( key->rd_key[ 0 ] ) );
  for( ulong r=1UL; r<nr; r++ ) {
    s = vb_aesenc( s, vb_ldu( key->rd_key[ r ] ) );
  }
  return vb_aesenclast( s, vb_ldu( key->rd_key[ nr ] ) );
}

/* Public init & set_iv ***********************************************/

void
fd_aes_gcm_set_iv( fd_aes_gcm_aesni_t * aes_gcm,
                   uchar const          iv[ 12 ] ) {
  fd_memcpy( aes_gcm->iv, iv, 12UL );
}

FD_FN_SENSITIVE void
fd_aes_gcm_init( fd_aes_gcm_aesni_t * aes_gcm,
                 uchar const *        key,
                 ulong                key_sz,
                 uchar const          iv[ 12 ] ) {
  if( FD_UNLIKELY( key_sz!=16UL && key_sz!=24UL && key_sz!=32UL ) ) {
    FD_LOG_CRIT(( "invalid key_sz %lu", key_sz ));
  }
  fd_aes_set_encrypt_key( key, key_sz<<3, &aes_gcm->key );
  fd_memcpy( aes_gcm->iv, iv, 12UL );

  /* Encrypt all-zeroes block to obtain raw GHASH subkey H and scale. */
  ulong nr   = (key_sz>>2) + 6UL;
  vb_t  poly = ghash_poly_128();
  vb_t  h1   = ghash_scale_h_128( aes_enc_block_128( vb_zero(), &aes_gcm->key, nr ) );

  /* Precompute ascending powers H^1 .. H^8 in 3 parallel doubling levels. */
  vb_t h2 = ghash_mul_128( h1, h1, poly );

  vb_t h3 = ghash_mul_128( h2, h1, poly );
  vb_t h4 = ghash_mul_128( h2, h2, poly );

  vb_t h5 = ghash_mul_128( h4, h1, poly );
  vb_t h6 = ghash_mul_128( h4, h2, poly );
  vb_t h7 = ghash_mul_128( h4, h3, poly );
  vb_t h8 = ghash_mul_128( h4, h4, poly );

  vb_stu( aes_gcm->h_pow[ 0 ], h1 );
  vb_stu( aes_gcm->h_pow[ 1 ], h2 );
  vb_stu( aes_gcm->h_pow[ 2 ], h3 );
  vb_stu( aes_gcm->h_pow[ 3 ], h4 );
  vb_stu( aes_gcm->h_pow[ 4 ], h5 );
  vb_stu( aes_gcm->h_pow[ 5 ], h6 );
  vb_stu( aes_gcm->h_pow[ 6 ], h7 );
  vb_stu( aes_gcm->h_pow[ 7 ], h8 );
}

/* Reflected Karatsuba accumulation macros ****************************/

#define GHASH_KARAT_FIRST( d, pow_idx, lo, mid_k, hi ) do {          \
  vb_t _d  = (d);                                                    \
  vb_t _hp = vb_ldu( aes_gcm->h_pow[ (pow_idx) ] );                  \
  vb_t _dx = vb_xor( _d,  vv_swap64( _d  ) );                        \
  vb_t _hx = vb_xor( _hp, vv_swap64( _hp ) );                        \
  (lo)    = vv_clmul( _hp, _d,  0x00 );                              \
  (hi)    = vv_clmul( _hp, _d,  0x11 );                              \
  (mid_k) = vv_clmul( _hx, _dx, 0x00 );                              \
} while(0)

#define GHASH_KARAT_ACC( d, pow_idx, lo, mid_k, hi ) do {            \
  vb_t _d  = (d);                                                    \
  vb_t _hp = vb_ldu( aes_gcm->h_pow[ (pow_idx) ] );                  \
  vb_t _dx = vb_xor( _d,  vv_swap64( _d  ) );                        \
  vb_t _hx = vb_xor( _hp, vv_swap64( _hp ) );                        \
  (lo)    = vb_xor( (lo),    vv_clmul( _hp, _d,  0x00 ) );           \
  (hi)    = vb_xor( (hi),    vv_clmul( _hp, _d,  0x11 ) );           \
  (mid_k) = vb_xor( (mid_k), vv_clmul( _hx, _dx, 0x00 ) );           \
} while(0)

/* AAD GHASH **********************************************************/

static inline __attribute__((always_inline)) vb_t
ghash_aad_aesni( fd_aes_gcm_aesni_t const * aes_gcm,
                 uchar const *              aad,
                 ulong                      aad_sz ) {
  if( FD_UNLIKELY( !aad_sz ) ) return vb_zero();

  vb_t const bswap = bswap_128();
  vb_t const poly  = ghash_poly_128();

  /* Fast paths for common TLS/QUIC AAD sizes (1..32 bytes). */
  if( FD_LIKELY( aad_sz <= 32UL ) ) {
    if( aad_sz <= 16UL ) {
      vb_t d  = vb_shuffle( (aad_sz == 16UL) ? vb_ldu( aad ) : load_tail_128( aad, aad_sz ), bswap );
      vb_t h1 = vb_ldu( aes_gcm->h_pow[ 0 ] );
      return ghash_mul_128( d, h1, poly );
    }
    vb_t d0 = vb_shuffle( vb_ldu( aad ), bswap );
    vb_t d1 = vb_shuffle( (aad_sz == 32UL) ? vb_ldu( aad + 16 ) : load_tail_128( aad + 16, aad_sz - 16UL ), bswap );
    vb_t lo, mid_k, hi;
    GHASH_KARAT_FIRST( d0, 1UL, lo, mid_k, hi );
    GHASH_KARAT_ACC  ( d1, 0UL, lo, mid_k, hi );
    return ghash_karat_reduce_128( lo, mid_k, hi, poly );
  }

  vb_t acc = vb_zero();
  vb_t h1  = vb_ldu( aes_gcm->h_pow[ 0 ] );

  while( aad_sz >= 16UL ) {
    vb_t d  = vb_shuffle( vb_ldu( aad ), bswap );
    acc     = ghash_mul_128( vb_xor( acc, d ), h1, poly );
    aad    += 16UL;
    aad_sz -= 16UL;
  }

  if( aad_sz ) {
    vb_t d = vb_shuffle( load_tail_128( aad, aad_sz ), bswap );
    acc    = ghash_mul_128( vb_xor( acc, d ), h1, poly );
  }

  return acc;
}

/* Main 8x XMM + parallel 4x tail + final core ************************/

#define AES_CTR_INIT_8( v0,v1,v2,v3,v4,v5,v6,v7 )                                       \
  vb_t rk0 = vb_ldu( aes_gcm->key.rd_key[ 0 ] );                                        \
  vb_t v0  = vb_xor( vb_shuffle( le_ctr, bswap ), rk0 ); le_ctr = vu_add( le_ctr, one ); \
  vb_t v1  = vb_xor( vb_shuffle( le_ctr, bswap ), rk0 ); le_ctr = vu_add( le_ctr, one ); \
  vb_t v2  = vb_xor( vb_shuffle( le_ctr, bswap ), rk0 ); le_ctr = vu_add( le_ctr, one ); \
  vb_t v3  = vb_xor( vb_shuffle( le_ctr, bswap ), rk0 ); le_ctr = vu_add( le_ctr, one ); \
  vb_t v4  = vb_xor( vb_shuffle( le_ctr, bswap ), rk0 ); le_ctr = vu_add( le_ctr, one ); \
  vb_t v5  = vb_xor( vb_shuffle( le_ctr, bswap ), rk0 ); le_ctr = vu_add( le_ctr, one ); \
  vb_t v6  = vb_xor( vb_shuffle( le_ctr, bswap ), rk0 ); le_ctr = vu_add( le_ctr, one ); \
  vb_t v7  = vb_xor( vb_shuffle( le_ctr, bswap ), rk0 ); le_ctr = vu_add( le_ctr, one )

#define AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, rk ) do { \
  vb_t _rk = (rk);                                      \
  (v0) = vb_aesenc( (v0), _rk );                        \
  (v1) = vb_aesenc( (v1), _rk );                        \
  (v2) = vb_aesenc( (v2), _rk );                        \
  (v3) = vb_aesenc( (v3), _rk );                        \
  (v4) = vb_aesenc( (v4), _rk );                        \
  (v5) = vb_aesenc( (v5), _rk );                        \
  (v6) = vb_aesenc( (v6), _rk );                        \
  (v7) = vb_aesenc( (v7), _rk );                        \
} while(0)

#if defined(__clang__)
#define FD_AESNI_NO_UNROLL _Pragma("clang loop unroll(disable)")
#else
#define FD_AESNI_NO_UNROLL
#endif

static inline __attribute__((always_inline)) int
aes_gcm_core_aesni( fd_aes_gcm_aesni_t const * aes_gcm,
                    uchar const                iv[ 12 ],
                    uchar const *              src,
                    uchar *                    dst,
                    ulong                      sz,
                    uchar const *              aad,
                    ulong                      aad_sz,
                    uchar *                    tag_out,
                    uchar const *              tag_in,
                    int const                  enc ) {
  if( FD_UNLIKELY( sz > FD_AES_GCM_MSG_MAX || aad_sz > FD_AES_GCM_AAD_MAX ) ) {
    if( enc ) FD_LOG_CRIT(( "invalid aes-gcm length (sz=%lu aad_sz=%lu)", sz, aad_sz ));
    return FD_AES_GCM_DECRYPT_FAIL;
  }

  vb_t  const bswap  = bswap_128();
  vu_t  const one    = vu( 1U, 0U, 0U, 0U );
  ulong const key_sz = aes_gcm->key.key_sz;
  FD_DCHECK_CRIT( key_sz==16UL || key_sz==24UL || key_sz==32UL, "invalid key_sz" );
  ulong const nr     = (key_sz >> 2) + 6UL; /* 10, 12, or 14 */

  /* Build big-endian J0 = iv[0..11] || 0x00000001 and little-endian
     data counter starting at 2. */
  uint iv0 = fd_uint_load_4_fast( iv     );
  uint iv1 = fd_uint_load_4_fast( iv + 4 );
  uint iv2 = fd_uint_load_4_fast( iv + 8 );
  vb_t const j0_be = vu( iv0, iv1, iv2, 0x01000000U );
  vu_t le_ctr      = vu_add( vb_shuffle( j0_be, bswap ), one );

  vb_t acc             = ghash_aad_aesni( aes_gcm, aad, aad_sz );
  vb_t j0_enc          = vb_zero();
  int  j0_ready        = 0;
  ulong const total_sz = sz;

  if( sz >= 128UL ) {
    uchar const (* const rk_base)[ 16 ] = &aes_gcm->key.rd_key[ nr - 9UL ];

    if( enc ) {
      /* Encrypt first 8 blocks (128 bytes). */
      AES_CTR_INIT_8( v0,v1,v2,v3,v4,v5,v6,v7 );
      FD_AESNI_NO_UNROLL
      for( ulong r=1UL; r<nr; r++ ) {
        AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, vb_ldu( aes_gcm->key.rd_key[ r ] ) );
      }
      vb_t rkl = vb_ldu( aes_gcm->key.rd_key[ nr ] );
      vb_stu( dst + 0*16, vb_xor( vb_aesenclast( v0, rkl ), vb_ldu( src + 0*16 ) ) );
      vb_stu( dst + 1*16, vb_xor( vb_aesenclast( v1, rkl ), vb_ldu( src + 1*16 ) ) );
      vb_stu( dst + 2*16, vb_xor( vb_aesenclast( v2, rkl ), vb_ldu( src + 2*16 ) ) );
      vb_stu( dst + 3*16, vb_xor( vb_aesenclast( v3, rkl ), vb_ldu( src + 3*16 ) ) );
      vb_stu( dst + 4*16, vb_xor( vb_aesenclast( v4, rkl ), vb_ldu( src + 4*16 ) ) );
      vb_stu( dst + 5*16, vb_xor( vb_aesenclast( v5, rkl ), vb_ldu( src + 5*16 ) ) );
      vb_stu( dst + 6*16, vb_xor( vb_aesenclast( v6, rkl ), vb_ldu( src + 6*16 ) ) );
      vb_stu( dst + 7*16, vb_xor( vb_aesenclast( v7, rkl ), vb_ldu( src + 7*16 ) ) );

      src += 128UL;
      dst += 128UL;
      sz  -= 128UL;
    }

    /* Main 8x AES + 8x Karatsuba GHASH interleaved loop.
       Process blk0 ^ acc first so acc does not occupy an extra XMM register
       across the inner loop. */
    while( sz >= 128UL ) {
      uchar const * gh_src = enc ? (dst - 128UL) : src;
      AES_CTR_INIT_8( v0,v1,v2,v3,v4,v5,v6,v7 );

      /* Extra leading AES rounds for AES-192 / AES-256 */
      if( FD_UNLIKELY( key_sz != 16UL ) ) {
        if( key_sz == 32UL ) {
          AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, vb_ldu( aes_gcm->key.rd_key[ 1 ] ) );
          AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, vb_ldu( aes_gcm->key.rd_key[ 2 ] ) );
        }
        AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, vb_ldu( rk_base[ -2 ] ) );
        AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, vb_ldu( rk_base[ -1 ] ) );
      }

      /* Round (nr-9) + GHASH block 0 ^ acc (H^8) */
      vb_t lo, mid_k, hi, d;
      AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, vb_ldu( rk_base[ 0 ] ) );
      d = vb_xor( vb_shuffle( vb_ldu( gh_src + 0*16 ), bswap ), acc );
      GHASH_KARAT_FIRST( d, 7UL, lo, mid_k, hi );

      /* Rounds (nr-8)..(nr-2) + GHASH blocks 1..7 (H^7 .. H^1) */
      FD_AESNI_NO_UNROLL
      for( ulong k=1UL; k<=7UL; k++ ) {
        AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, vb_ldu( rk_base[ k ] ) );
        d = vb_shuffle( vb_ldu( gh_src + k*16UL ), bswap );
        GHASH_KARAT_ACC( d, 7UL - k, lo, mid_k, hi );
      }

      /* Round (nr-1) + first step of reflected Montgomery reduction */
      AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, vb_ldu( rk_base[ 8 ] ) );
      vb_t poly = ghash_poly_128();
      vb_t t0   = vv_clmul( lo, poly, 0x10 );
      vb_t mid  = vb_xor( vb_xor( mid_k, lo ), hi );
      lo = vb_xor( lo, vb_shl_bytes( mid, 8 ) );
      hi = vb_xor( hi, vb_shr_bytes( mid, 8 ) );
      lo = vb_xor( vv_swap64( lo ), t0 );

      /* Round nr + second step of reflected Montgomery reduction */
      vb_t rkl = vb_ldu( aes_gcm->key.rd_key[ nr ] );
      v0 = vb_aesenclast( v0, rkl );
      v1 = vb_aesenclast( v1, rkl );
      v2 = vb_aesenclast( v2, rkl );
      v3 = vb_aesenclast( v3, rkl );
      v4 = vb_aesenclast( v4, rkl );
      v5 = vb_aesenclast( v5, rkl );
      v6 = vb_aesenclast( v6, rkl );
      v7 = vb_aesenclast( v7, rkl );

      vb_t t1 = vv_clmul( lo, poly, 0x10 );
      acc = vb_xor( vb_xor( hi, vv_swap64( lo ) ), t1 );

      vb_stu( dst + 0*16, vb_xor( v0, vb_ldu( src + 0*16 ) ) );
      vb_stu( dst + 1*16, vb_xor( v1, vb_ldu( src + 1*16 ) ) );
      vb_stu( dst + 2*16, vb_xor( v2, vb_ldu( src + 2*16 ) ) );
      vb_stu( dst + 3*16, vb_xor( v3, vb_ldu( src + 3*16 ) ) );
      vb_stu( dst + 4*16, vb_xor( v4, vb_ldu( src + 4*16 ) ) );
      vb_stu( dst + 5*16, vb_xor( v5, vb_ldu( src + 5*16 ) ) );
      vb_stu( dst + 6*16, vb_xor( v6, vb_ldu( src + 6*16 ) ) );
      vb_stu( dst + 7*16, vb_xor( v7, vb_ldu( src + 7*16 ) ) );

      src += 128UL;
      dst += 128UL;
      sz  -= 128UL;
    }

    if( enc ) {
      /* Hash final 8 ciphertext blocks while encrypting J0 in parallel. */
      uchar const * gh_src = dst - 128UL;
      vb_t j0 = vb_xor( j0_be, vb_ldu( aes_gcm->key.rd_key[ 0 ] ) );
      if( FD_UNLIKELY( key_sz != 16UL ) ) {
        if( key_sz == 32UL ) {
          j0 = vb_aesenc( j0, vb_ldu( aes_gcm->key.rd_key[ 1 ] ) );
          j0 = vb_aesenc( j0, vb_ldu( aes_gcm->key.rd_key[ 2 ] ) );
        }
        j0 = vb_aesenc( j0, vb_ldu( rk_base[ -2 ] ) );
        j0 = vb_aesenc( j0, vb_ldu( rk_base[ -1 ] ) );
      }
      vb_t lo, mid_k, hi, d;
      j0 = vb_aesenc( j0, vb_ldu( rk_base[ 0 ] ) );
      d  = vb_xor( vb_shuffle( vb_ldu( gh_src + 0*16 ), bswap ), acc );
      GHASH_KARAT_FIRST( d, 7UL, lo, mid_k, hi );
      for( ulong k=1UL; k<=7UL; k++ ) {
        j0 = vb_aesenc( j0, vb_ldu( rk_base[ k ] ) );
        d  = vb_shuffle( vb_ldu( gh_src + k*16UL ), bswap );
        GHASH_KARAT_ACC( d, 7UL - k, lo, mid_k, hi );
      }
      j0       = vb_aesenc    ( j0, vb_ldu( rk_base[ 8 ] ) );
      j0_enc   = vb_aesenclast( j0, vb_ldu( aes_gcm->key.rd_key[ nr ] ) );
      j0_ready = 1;
      acc      = ghash_karat_reduce_128( lo, mid_k, hi, ghash_poly_128() );
    }
  }

  /* Tail: 1 <= sz < 128 bytes in 1..2 parallel 4-block passes (+ J0)
     with a single GHASH reduction at the end. */
  if( sz ) {
    ulong n_blk = (sz + 15UL) >> 4; /* 1..8 */
    ulong p_idx = n_blk - 1UL;      /* 0..7 */
    vb_t  lo    = vb_zero();
    vb_t  mid_k = vb_zero();
    vb_t  hi    = vb_zero();

    while( sz ) {
      vb_t rk0 = vb_ldu( aes_gcm->key.rd_key[ 0 ] );
      vb_t v0  = vb_xor( vb_shuffle( le_ctr, bswap ), rk0 ); le_ctr = vu_add( le_ctr, one );
      vb_t v1  = vb_xor( vb_shuffle( le_ctr, bswap ), rk0 ); le_ctr = vu_add( le_ctr, one );
      vb_t v2  = vb_xor( vb_shuffle( le_ctr, bswap ), rk0 ); le_ctr = vu_add( le_ctr, one );
      vb_t v3  = vb_xor( vb_shuffle( le_ctr, bswap ), rk0 ); le_ctr = vu_add( le_ctr, one );
      vb_t j0  = vb_xor( j0_be, rk0 );

      for( ulong r=1UL; r<nr; r++ ) {
        vb_t rk = vb_ldu( aes_gcm->key.rd_key[ r ] );
        v0 = vb_aesenc( v0, rk );
        v1 = vb_aesenc( v1, rk );
        v2 = vb_aesenc( v2, rk );
        v3 = vb_aesenc( v3, rk );
        if( !j0_ready ) j0 = vb_aesenc( j0, rk );
      }
      vb_t rkl = vb_ldu( aes_gcm->key.rd_key[ nr ] );
      v0 = vb_aesenclast( v0, rkl );
      v1 = vb_aesenclast( v1, rkl );
      v2 = vb_aesenclast( v2, rkl );
      v3 = vb_aesenclast( v3, rkl );
      if( !j0_ready ) {
        j0_enc   = vb_aesenclast( j0, rkl );
        j0_ready = 1;
      }

#     define TAIL_BLK( ks, off ) do {                               \
        ulong _rem = sz - (off);                                    \
        vb_t  _ct;                                                  \
        if( _rem >= 16UL ) {                                        \
          vb_t _in  = vb_ldu( src + (off) );                        \
          vb_t _out = vb_xor( (ks), _in );                          \
          vb_stu( dst + (off), _out );                              \
          _ct = enc ? _out : _in;                                   \
        } else {                                                    \
          vb_t _in  = load_tail_128( src + (off), _rem );           \
          vb_t _out = vb_xor( (ks), _in );                          \
          store_tail_128( dst + (off), _out, _rem );                \
          _ct = enc ? zeropad_tail_128( _out, _rem ) : _in;         \
        }                                                           \
        vb_t _g = vb_xor( vb_shuffle( _ct, bswap ), acc );          \
        acc = vb_zero();                                            \
        GHASH_KARAT_ACC( _g, p_idx, lo, mid_k, hi );                \
        p_idx--;                                                    \
      } while(0)

      TAIL_BLK( v0, 0*16UL );
      if( sz > 1*16UL ) TAIL_BLK( v1, 1*16UL );
      if( sz > 2*16UL ) TAIL_BLK( v2, 2*16UL );
      if( sz > 3*16UL ) TAIL_BLK( v3, 3*16UL );

#     undef TAIL_BLK

      if( sz <= 64UL ) break;
      src += 64UL;
      dst += 64UL;
      sz  -= 64UL;
    }

    acc = ghash_karat_reduce_128( lo, mid_k, hi, ghash_poly_128() );
  }

  /* Finalize GHASH with lengths block and compute/verify tag. */
  vb_t poly    = ghash_poly_128();
  vb_t len_blk = vv( total_sz << 3, aad_sz << 3 );
  vb_t h1      = vb_ldu( aes_gcm->h_pow[ 0 ] );

  if( !j0_ready ) {
    j0_enc = aes_enc_block_128( j0_be, &aes_gcm->key, nr );
  }
  acc = ghash_mul_128( vb_xor( acc, len_blk ), h1, poly );
  acc = vb_shuffle( acc, bswap );
  vb_t computed_tag = vb_xor( acc, j0_enc );

  if( enc ) {
    vb_stu( tag_out, computed_tag );
    return 1;
  } else {
    vb_t diff = vb_xor( computed_tag, vb_ldu( tag_in ) );
    return vb_is_zero( diff );
  }
}

#undef FD_AESNI_NO_UNROLL
#undef AES_CTR_INIT_8
#undef AES_ROUND_8
#undef GHASH_KARAT_FIRST
#undef GHASH_KARAT_ACC

void
fd_aes_gcm_encrypt( fd_aes_gcm_aesni_t * aes_gcm,
                    uchar *              c,
                    uchar const *        p,
                    ulong                sz,
                    uchar const *        aad,
                    ulong                aad_sz,
                    uchar                tag[ 16 ] ) {
  aes_gcm_core_aesni( aes_gcm, aes_gcm->iv, p, c, sz, aad, aad_sz, tag, NULL, 1 );
}

int
fd_aes_gcm_decrypt( fd_aes_gcm_aesni_t * aes_gcm,
                    uchar const *        c,
                    uchar *              p,
                    ulong                sz,
                    uchar const *        aad,
                    ulong                aad_sz,
                    uchar const          tag[ 16 ] ) {
  return aes_gcm_core_aesni( aes_gcm, aes_gcm->iv, c, p, sz, aad, aad_sz, NULL, tag, 0 );
}

void
fd_aes_gcm_encrypt_iv( fd_aes_gcm_aesni_t const * aes_gcm,
                       uchar const                iv[ 12 ],
                       uchar *                    c,
                       uchar const *              p,
                       ulong                      sz,
                       uchar const *              aad,
                       ulong                      aad_sz,
                       uchar                      tag[ 16 ] ) {
  aes_gcm_core_aesni( aes_gcm, iv, p, c, sz, aad, aad_sz, tag, NULL, 1 );
}

int
fd_aes_gcm_decrypt_iv( fd_aes_gcm_aesni_t const * aes_gcm,
                       uchar const                iv[ 12 ],
                       uchar const *              c,
                       uchar *                    p,
                       ulong                      sz,
                       uchar const *              aad,
                       ulong                      aad_sz,
                       uchar const                tag[ 16 ] ) {
  return aes_gcm_core_aesni( aes_gcm, iv, c, p, sz, aad, aad_sz, NULL, tag, 0 );
}
