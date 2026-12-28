/* fd_aes_gcm_avx10.c implements AES-GCM using AVX-512, VAES, and
   VPCLMULQDQ SIMD primitives, tuned for Zen 5 / Ice Lake+.

   GHASH follows the reflected-domain carry-less multiplication and
   two-step Montgomery reduction described in Gueron & Kounavis,
   "Intel Carry-Less Multiplication Instruction and its Usage for
   Computing the GCM Mode" (2010/2014):
   - Subkey powers are stored in 8 ascending 512-bit ZMM groups
     h_pow[g] = [H^(4g+4), H^(4g+3), H^(4g+2), H^(4g+1)] (reflected,
     pre-scaled by x mod (x^128 + x^127 + x^126 + x^121 + 1)).
   - Main bulk loop processes 512 bytes (8 ZMM = 32 AES blocks) per
     iteration, interleaving 8 independent VAES-CTR streams with 8-way
     512-bit reflected Karatsuba GHASH and a single two-step reduction.
   - Tail (< 512 B) overlaps AES and GHASH in BOTH directions:
     - On encrypt after bulk chunks, the pending 512-byte ciphertext
       chunk is hashed in lockstep with the tail AES rounds + J0.
     - On decrypt, the tail ciphertext (already available before CTR
       keystream generation) is hashed in lockstep with the tail AES
       rounds + J0.
   - Partial blocks and tails use native AVX-512 byte-masked loads and
     stores and valignq-aligned h_pow loads. */

#include "fd_aes_gcm.h"
#include "../../util/simd/fd_sse.h"
#include "../../util/simd/fd_avx.h"
#include "../../util/simd/fd_avx512.h"
#include <stddef.h>

FD_STATIC_ASSERT( offsetof( fd_aes_gcm_avx10_t, h_pow ) % 64UL == 0UL,              layout );
FD_STATIC_ASSERT( sizeof  ( fd_aes_gcm_avx10_t        ) % FD_AES_GCM_ALIGN == 0UL,  layout );

/* Local VAES / VPCLMULQDQ / AVX-512 wrappers not in fd_{sse,avx,avx512}.h */

static inline __attribute__((always_inline)) vb_t  vb_aesenc      ( vb_t  a, vb_t  rk         ) { return _mm_aesenc_si128         ( a, rk               ); }
static inline __attribute__((always_inline)) vb_t  vb_aesenclast  ( vb_t  a, vb_t  rk         ) { return _mm_aesenclast_si128     ( a, rk               ); }
static inline __attribute__((always_inline)) vb_t  vb_shuffle     ( vb_t  a, vb_t  m          ) { return _mm_shuffle_epi8         ( a, m                ); }
static inline __attribute__((always_inline)) vb_t  vb_xor3        ( vb_t  a, vb_t  b, vb_t  c ) { return _mm_ternarylogic_epi64   ( a, b, c, 0x96       ); }
static inline __attribute__((always_inline)) vb_t  vb_maskz_ldu   ( uint  m, void const * p   ) { return _mm_maskz_loadu_epi8     ( (__mmask16)m, p     ); }
static inline __attribute__((always_inline)) int   vb_is_zero     ( vb_t  a                   ) { return _mm_testz_si128          ( a, a                ); }

#define vb_shl_bytes( a, imm )    _mm_slli_si128( (a), (imm) )
#define vb_shr_bytes( a, imm )    _mm_srli_si128( (a), (imm) )
#define vv_clmul( a, b, imm )     _mm_clmulepi64_si128( (a), (b), (imm) )
#define vv_swap64( a )            vu_permute( (a), 2, 3, 0, 1 )

static inline __attribute__((always_inline)) wb_t  wb_bcast_128   ( vb_t  v                   ) { return _mm256_broadcastsi128_si256( v                 ); }
static inline __attribute__((always_inline)) wb_t  wb_pack_128    ( vb_t  lo, vb_t hi         ) { return _mm256_inserti128_si256( _mm256_castsi128_si256( lo ), hi, 1 ); }
static inline __attribute__((always_inline)) vb_t  wb_lo128       ( wb_t  v                   ) { return _mm256_castsi256_si128   ( v                   ); }
static inline __attribute__((always_inline)) vb_t  wb_hi128       ( wb_t  v                   ) { return _mm256_extracti128_si256 ( v, 1                ); }
static inline __attribute__((always_inline)) wb_t  wb_shuffle     ( wb_t  a, wb_t  m          ) { return _mm256_shuffle_epi8      ( a, m                ); }
static inline __attribute__((always_inline)) wb_t  wb_xor3        ( wb_t  a, wb_t  b, wb_t  c ) { return _mm256_ternarylogic_epi64( a, b, c, 0x96       ); }
static inline __attribute__((always_inline)) wb_t  wb_maskz_ldu   ( uint  m, void const * p   ) { return _mm256_maskz_loadu_epi8  ( (__mmask32)m, p     ); }

#define wb_shl_bytes( a, imm )    _mm256_bslli_epi128( (a), (imm) )
#define wb_shr_bytes( a, imm )    _mm256_bsrli_epi128( (a), (imm) )
#define wv_clmul( a, b, imm )     _mm256_clmulepi64_epi128( (a), (b), (imm) )
#define wv_swap64( a )            _mm256_shuffle_epi32( (a), _MM_SHUFFLE( 1, 0, 3, 2 ) )

static inline __attribute__((always_inline)) wwb_t wwb_aesenc     ( wwb_t a, wwb_t rk         ) { return _mm512_aesenc_epi128     ( a, rk               ); }
static inline __attribute__((always_inline)) wwb_t wwb_aesenclast ( wwb_t a, wwb_t rk         ) { return _mm512_aesenclast_epi128 ( a, rk               ); }
static inline __attribute__((always_inline)) wwb_t wwb_shuffle    ( wwb_t a, wwb_t m          ) { return _mm512_shuffle_epi8      ( a, m                ); }
static inline __attribute__((always_inline)) wwb_t wwb_xor3       ( wwb_t a, wwb_t b, wwb_t c ) { return _mm512_ternarylogic_epi64( a, b, c, 0x96       ); }
static inline __attribute__((always_inline)) wwb_t wwb_bcast_128  ( vb_t  v                   ) { return _mm512_broadcast_i32x4   ( v                   ); }
static inline __attribute__((always_inline)) wwb_t wwb_zext_128   ( vb_t  v                   ) { return _mm512_zextsi128_si512   ( v                   ); }
static inline __attribute__((always_inline)) wwb_t wwb_pack_256   ( wb_t  lo, wb_t hi         ) { return _mm512_inserti64x4( _mm512_castsi256_si512( lo ), hi, 1 ); }
static inline __attribute__((always_inline)) wwb_t wwb_bcast_lane0( wwb_t v                   ) { return _mm512_shuffle_i64x2     ( v, v, _MM_SHUFFLE( 0, 0, 0, 0 ) ); }
static inline __attribute__((always_inline)) vb_t  wwb_lo128      ( wwb_t v                   ) { return _mm512_castsi512_si128   ( v                   ); }
static inline __attribute__((always_inline)) wwb_t wwb_maskz_ldu  ( ulong m, void const * p   ) { return _mm512_maskz_loadu_epi8  ( (__mmask64)m, p     ); }
static inline __attribute__((always_inline)) void  wwb_mask_stu   ( void * p, ulong m, wwb_t v) {        _mm512_mask_storeu_epi8  ( p, (__mmask64)m, v  ); }
static inline __attribute__((always_inline)) wwb_t wwb_maskz_mov  ( ulong m, wwb_t v          ) { return _mm512_maskz_mov_epi8    ( (__mmask64)m, v     ); }

#define wwb_shl_bytes( a, imm )   _mm512_bslli_epi128( (a), (imm) )
#define wwb_shr_bytes( a, imm )   _mm512_bsrli_epi128( (a), (imm) )
#define wwb_extract_128( a, imm ) _mm512_extracti32x4_epi32( (a), (imm) )
#define wwv_clmul( a, b, imm )    _mm512_clmulepi64_epi128( (a), (b), (imm) )
#define wwv_swap64( a )           _mm512_shuffle_epi32( (a), _MM_SHUFFLE( 1, 0, 3, 2 ) )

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

static inline __attribute__((always_inline)) wwb_t
bcast_rk_512( uchar const rk[ 16 ] ) {
  return wwb_bcast_128( vb_ldu( rk ) );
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

/* Reflected multiply + two-step Montgomery reduction (Gueron & Kounavis,
   2014) at 128-bit, 256-bit, and 512-bit widths.
   t0 = clmul(lo, poly, 0x10) starts in parallel with mid because
   (mid << 64) does not affect lo[63:0]. */

static inline __attribute__((always_inline)) vb_t
ghash_mul_128( vb_t a, vb_t b, vb_t poly ) {
  vb_t lo  = vv_clmul( a, b, 0x00 );
  vb_t hi  = vv_clmul( a, b, 0x11 );
  vb_t t0  = vv_clmul( lo, poly, 0x10 );
  vb_t mid = vb_xor( vv_clmul( a, b, 0x01 ), vv_clmul( a, b, 0x10 ) );
  lo = vb_xor( lo, vb_shl_bytes( mid, 8 ) );
  hi = vb_xor( hi, vb_shr_bytes( mid, 8 ) );
  lo = vb_xor( vv_swap64( lo ), t0 );
  vb_t t1 = vv_clmul( lo, poly, 0x10 );
  return vb_xor3( hi, vv_swap64( lo ), t1 );
}

static inline __attribute__((always_inline)) wb_t
ghash_mul_256( wb_t a, wb_t b, wb_t poly ) {
  wb_t lo  = wv_clmul( a, b, 0x00 );
  wb_t hi  = wv_clmul( a, b, 0x11 );
  wb_t t0  = wv_clmul( lo, poly, 0x10 );
  wb_t mid = wb_xor( wv_clmul( a, b, 0x01 ), wv_clmul( a, b, 0x10 ) );
  lo = wb_xor( lo, wb_shl_bytes( mid, 8 ) );
  hi = wb_xor( hi, wb_shr_bytes( mid, 8 ) );
  lo = wb_xor( wv_swap64( lo ), t0 );
  wb_t t1 = wv_clmul( lo, poly, 0x10 );
  return wb_xor3( hi, wv_swap64( lo ), t1 );
}

static inline __attribute__((always_inline)) wwb_t
ghash_mul_512( wwb_t a, wwb_t b, wwb_t poly ) {
  wwb_t lo  = wwv_clmul( a, b, 0x00 );
  wwb_t hi  = wwv_clmul( a, b, 0x11 );
  wwb_t t0  = wwv_clmul( lo, poly, 0x10 );
  wwb_t ax  = wwb_xor( a, wwv_swap64( a ) );
  wwb_t bx  = wwb_xor( b, wwv_swap64( b ) );
  wwb_t mid = wwb_xor3( wwv_clmul( ax, bx, 0x00 ), lo, hi );
  lo = wwb_xor( lo, wwb_shl_bytes( mid, 8 ) );
  hi = wwb_xor( hi, wwb_shr_bytes( mid, 8 ) );
  lo = wwb_xor( wwv_swap64( lo ), t0 );
  wwb_t t1 = wwv_clmul( lo, poly, 0x10 );
  return wwb_xor3( hi, wwv_swap64( lo ), t1 );
}

static inline vb_t
hxor_512( wwb_t v ) {
  vb_t v0 = wwb_lo128      ( v    );
  vb_t v1 = wwb_extract_128( v, 1 );
  vb_t v2 = wwb_extract_128( v, 2 );
  vb_t v3 = wwb_extract_128( v, 3 );
  return vb_xor3( vb_xor( v0, v1 ), v2, v3 );
}

/* Reduce 512-bit Karatsuba accumulators (lo, mid_k, hi) via two-step
   reflected Montgomery reduction and fold the 4 128-bit lanes. */
static inline __attribute__((always_inline)) vb_t
ghash_karat_reduce_512( wwb_t lo, wwb_t mid_k, wwb_t hi, wwb_t poly ) {
  wwb_t t0  = wwv_clmul( lo, poly, 0x10 );
  wwb_t mid = wwb_xor3( mid_k, lo, hi );
  lo = wwb_xor( lo, wwb_shl_bytes( mid, 8 ) );
  hi = wwb_xor( hi, wwb_shr_bytes( mid, 8 ) );
  lo = wwb_xor( wwv_swap64( lo ), t0 );
  wwb_t t1  = wwv_clmul( lo, poly, 0x10 );
  hi = wwb_xor3( hi, wwv_swap64( lo ), t1 );
  return hxor_512( hi );
}

/* Extract [H^(rem_blks), H^(rem_blks-1), H^(rem_blks-2), H^(rem_blks-3)]
   (with 0 for powers <= 0) from ascending ZMM groups h_pow[0..7] using
   group loads and valignq. */
static inline wwb_t
load_hpow4_rem( fd_aes_gcm_avx10_t const * aes_gcm,
                ulong                      rem_blks ) {
  ulong g = (rem_blks - 1UL) >> 2; /* 0..7 */
  ulong r = rem_blks & 3UL;        /* 0 => 4, else 1..3 */
  if( FD_UNLIKELY( g >= 8UL ) ) __builtin_unreachable();
  wwb_t hi_g = wwb_ldu( aes_gcm->h_pow[ g ][ 0 ] );
  if( FD_LIKELY( r == 0UL ) ) return hi_g;
  wwb_t lo_g = (g > 0UL) ? wwb_ldu( aes_gcm->h_pow[ g - 1UL ][ 0 ] ) : wwb_zero();
  if( r == 3UL ) return wwv_slide( hi_g, lo_g, 2 );
  if( r == 2UL ) return wwv_slide( hi_g, lo_g, 4 );
  return                wwv_slide( hi_g, lo_g, 6 );
}

static inline vb_t
aes_enc_block_128( vb_t s, fd_aes_key_t const * key, ulong nr ) {
  s = vb_xor( s, vb_ldu( key->rd_key[ 0 ] ) );
  for( ulong r=1UL; r<nr; r++ ) {
    s = vb_aesenc( s, vb_ldu( key->rd_key[ r ] ) );
  }
  return vb_aesenclast( s, vb_ldu( key->rd_key[ nr ] ) );
}

/* Public init & set_iv ***********************************************/

void
fd_aes_gcm_set_iv_avx10_512( fd_aes_gcm_avx10_t * aes_gcm,
                             uchar const          iv[ 12 ] ) {
  fd_memcpy( aes_gcm->iv, iv, 12UL );
}

FD_FN_SENSITIVE void
fd_aes_gcm_init_avx10_512( fd_aes_gcm_avx10_t * aes_gcm,
                           uchar const *        key,
                           ulong                key_sz,
                           uchar const          iv[ 12 ] ) {
  if( FD_UNLIKELY( key_sz!=16UL && key_sz!=24UL && key_sz!=32UL ) ) {
    FD_LOG_CRIT(( "invalid key_sz %lu", key_sz ));
  }
  fd_aes_set_encrypt_key( key, key_sz<<3, &aes_gcm->key );
  fd_memcpy( aes_gcm->iv, iv, 12UL );

  /* Encrypt all-zeroes block to obtain raw GHASH subkey H and scale. */
  ulong nr      = (key_sz>>2) + 6UL;
  vb_t  poly128 = ghash_poly_128();
  wb_t  poly256 = wb_bcast_128( poly128 );
  wwb_t poly512 = wwb_bcast_128( poly128 );
  vb_t  h1      = ghash_scale_h_128( aes_enc_block_128( vb_zero(), &aes_gcm->key, nr ) );

  /* Precompute 8 ascending ZMM groups h_pow[g] = [H^(4g+4)..H^(4g+1)]
     in 5 parallel doubling steps. */
  vb_t  h2   = ghash_mul_128( h1, h1, poly128 );
  wb_t  y_21 = wb_pack_128( h2, h1 );                                        /* [H^2, H^1] */
  wb_t  y_43 = ghash_mul_256( wb_bcast_128( h2 ), y_21, poly256 );           /* [H^4, H^3] */
  wwb_t g0   = wwb_pack_256( y_43, y_21 );                                   /* [H^4 ..H^1 ] */

  wwb_t h4_b = wwb_bcast_lane0( g0 );
  wwb_t g1   = ghash_mul_512( h4_b, g0, poly512 );                           /* [H^8 ..H^5 ] */

  wwb_t h8_b = wwb_bcast_lane0( g1 );
  wwb_t g2   = ghash_mul_512( h8_b, g0, poly512 );                           /* [H^12..H^9 ] */
  wwb_t g3   = ghash_mul_512( h8_b, g1, poly512 );                           /* [H^16..H^13] */

  wwb_t h16_b = wwb_bcast_lane0( g3 );
  wwb_t g4    = ghash_mul_512( h16_b, g0, poly512 );                         /* [H^20..H^17] */
  wwb_t g5    = ghash_mul_512( h16_b, g1, poly512 );                         /* [H^24..H^21] */
  wwb_t g6    = ghash_mul_512( h16_b, g2, poly512 );                         /* [H^28..H^25] */
  wwb_t g7    = ghash_mul_512( h16_b, g3, poly512 );                         /* [H^32..H^29] */

  wwb_stu( aes_gcm->h_pow[ 0 ][ 0 ], g0 );
  wwb_stu( aes_gcm->h_pow[ 1 ][ 0 ], g1 );
  wwb_stu( aes_gcm->h_pow[ 2 ][ 0 ], g2 );
  wwb_stu( aes_gcm->h_pow[ 3 ][ 0 ], g3 );
  wwb_stu( aes_gcm->h_pow[ 4 ][ 0 ], g4 );
  wwb_stu( aes_gcm->h_pow[ 5 ][ 0 ], g5 );
  wwb_stu( aes_gcm->h_pow[ 6 ][ 0 ], g6 );
  wwb_stu( aes_gcm->h_pow[ 7 ][ 0 ], g7 );
}

/* AAD GHASH **********************************************************/

static inline __attribute__((always_inline)) vb_t
ghash_aad_avx10( fd_aes_gcm_avx10_t const * aes_gcm,
                 uchar const *              aad,
                 ulong                      aad_sz,
                 vb_t                       bswap128,
                 vb_t                       poly128 ) {
  if( FD_UNLIKELY( !aad_sz ) ) return vb_zero();

  if( FD_LIKELY( aad_sz <= 16UL ) ) {
    uint m  = (1U << aad_sz) - 1U;
    vb_t d  = vb_shuffle( vb_maskz_ldu( m, aad ), bswap128 );
    vb_t h1 = vb_ldu( aes_gcm->h_pow[ 0 ][ 3 ] );
    return ghash_mul_128( d, h1, poly128 );
  }

  if( FD_LIKELY( aad_sz <= 32UL ) ) {
    uint m    = (aad_sz == 32UL) ? ~0U : (uint)((1UL << aad_sz) - 1UL);
    wb_t d    = wb_shuffle( wb_maskz_ldu( m, aad ), wb_bcast_128( bswap128 ) );
    wb_t hp   = wb_ldu( aes_gcm->h_pow[ 0 ][ 2 ] ); /* [H^2, H^1] */
    wb_t prod = ghash_mul_256( hp, d, wb_bcast_128( poly128 ) );
    return vb_xor( wb_lo128( prod ), wb_hi128( prod ) );
  }

  wwb_t const bswap512 = wwb_bcast_128( bswap128 );
  wwb_t const poly512  = wwb_bcast_128( poly128 );
  vb_t        acc      = vb_zero();

  if( FD_UNLIKELY( aad_sz >= 64UL ) ) {
    wwb_t const g0 = wwb_ldu( aes_gcm->h_pow[ 0 ][ 0 ] );
    do {
      wwb_t d = wwb_shuffle( wwb_ldu( aad ), bswap512 );
      d   = wwb_xor( d, wwb_zext_128( acc ) );
      acc = hxor_512( ghash_mul_512( g0, d, poly512 ) );
      aad    += 64UL;
      aad_sz -= 64UL;
    } while( aad_sz >= 64UL );
  }

  if( aad_sz ) {
    ulong m     = (1UL << aad_sz) - 1UL;
    ulong n_blk = (aad_sz + 15UL) >> 4; /* 1..4 */
    wwb_t d     = wwb_shuffle( wwb_maskz_ldu( m, aad ), bswap512 );
    d           = wwb_xor( d, wwb_zext_128( acc ) );
    wwb_t hp    = load_hpow4_rem( aes_gcm, n_blk );
    acc         = hxor_512( ghash_mul_512( hp, d, poly512 ) );
  }
  return acc;
}

/* Main 8x ZMM + overlapped tail + final core *************************/

#define AES_CTR_INIT_8( v0,v1,v2,v3,v4,v5,v6,v7 )                                           \
  wwb_t v0 = wwb_xor( wwb_shuffle( ctr0, bswap512 ), rk0 ); ctr0 = wwu_add( ctr0, inc8 );    \
  wwb_t v1 = wwb_xor( wwb_shuffle( ctr1, bswap512 ), rk0 ); ctr1 = wwu_add( ctr1, inc8 );    \
  wwb_t v2 = wwb_xor( wwb_shuffle( ctr0, bswap512 ), rk0 ); ctr0 = wwu_add( ctr0, inc8 );    \
  wwb_t v3 = wwb_xor( wwb_shuffle( ctr1, bswap512 ), rk0 ); ctr1 = wwu_add( ctr1, inc8 );    \
  wwb_t v4 = wwb_xor( wwb_shuffle( ctr0, bswap512 ), rk0 ); ctr0 = wwu_add( ctr0, inc8 );    \
  wwb_t v5 = wwb_xor( wwb_shuffle( ctr1, bswap512 ), rk0 ); ctr1 = wwu_add( ctr1, inc8 );    \
  wwb_t v6 = wwb_xor( wwb_shuffle( ctr0, bswap512 ), rk0 ); ctr0 = wwu_add( ctr0, inc8 );    \
  wwb_t v7 = wwb_xor( wwb_shuffle( ctr1, bswap512 ), rk0 ); ctr1 = wwu_add( ctr1, inc8 )

#define AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, rk ) do { \
  wwb_t _rk = (rk);                                     \
  (v0) = wwb_aesenc( (v0), _rk );                       \
  (v1) = wwb_aesenc( (v1), _rk );                       \
  (v2) = wwb_aesenc( (v2), _rk );                       \
  (v3) = wwb_aesenc( (v3), _rk );                       \
  (v4) = wwb_aesenc( (v4), _rk );                       \
  (v5) = wwb_aesenc( (v5), _rk );                       \
  (v6) = wwb_aesenc( (v6), _rk );                       \
  (v7) = wwb_aesenc( (v7), _rk );                       \
} while(0)

#define GHASH_KARAT_512_FIRST( d, hp_vec, lo, mid_k, hi ) do {  \
  wwb_t _kd  = (d);                                             \
  wwb_t _khp = (hp_vec);                                        \
  wwb_t _kdx = wwb_xor( _kd,  wwv_swap64( _kd  ) );             \
  wwb_t _khx = wwb_xor( _khp, wwv_swap64( _khp ) );             \
  (lo)    = wwv_clmul( _khp, _kd,  0x00 );                      \
  (hi)    = wwv_clmul( _khp, _kd,  0x11 );                      \
  (mid_k) = wwv_clmul( _khx, _kdx, 0x00 );                      \
} while(0)

#define GHASH_KARAT_512_ACC( d, hp_vec, lo, mid_k, hi ) do {    \
  wwb_t _kd  = (d);                                             \
  wwb_t _khp = (hp_vec);                                        \
  wwb_t _kdx = wwb_xor( _kd,  wwv_swap64( _kd  ) );             \
  wwb_t _khx = wwb_xor( _khp, wwv_swap64( _khp ) );             \
  (lo)    = wwb_xor( (lo),    wwv_clmul( _khp, _kd,  0x00 ) );  \
  (hi)    = wwb_xor( (hi),    wwv_clmul( _khp, _kd,  0x11 ) );  \
  (mid_k) = wwb_xor( (mid_k), wwv_clmul( _khx, _kdx, 0x00 ) );  \
} while(0)

#define GHASH_512_CHUNK_FIRST( gh_src, lo, mid_k, hi ) do {                       \
  wwb_t _d = wwb_shuffle( wwb_ldu( (gh_src) + 7*64 ), bswap512 );                 \
  GHASH_KARAT_512_FIRST( _d, wwb_ldu( aes_gcm->h_pow[ 0 ][ 0 ] ), lo, mid_k, hi ); \
} while(0)

#define GHASH_512_CHUNK_MID( gh_src, k, lo, mid_k, hi ) do {                         \
  ulong _idx = 7UL - (k);                                                            \
  wwb_t _d = wwb_shuffle( wwb_ldu( (gh_src) + _idx*64UL ), bswap512 );               \
  GHASH_KARAT_512_ACC( _d, wwb_ldu( aes_gcm->h_pow[ (k) ][ 0 ] ), lo, mid_k, hi );   \
} while(0)

#define GHASH_512_CHUNK_LAST( gh_src, acc, lo, mid_k, hi ) do {                   \
  wwb_t _d = wwb_xor( wwb_shuffle( wwb_ldu( (gh_src) ), bswap512 ),               \
                      wwb_zext_128( (acc) ) );                                    \
  GHASH_KARAT_512_ACC( _d, wwb_ldu( aes_gcm->h_pow[ 7 ][ 0 ] ), lo, mid_k, hi );  \
} while(0)

/* Clang's list scheduler otherwise hoists all 24 vpclmulqdq ahead of all
   80 vaesenc in the main loop, serializing GHASH and AES on Zen 5.
   Keeping the inner loop rolled on Clang preserves interleaving. */
#if defined(__clang__)
#define FD_NO_UNROLL _Pragma("clang loop unroll(disable)")
#else
#define FD_NO_UNROLL
#endif

static inline __attribute__((always_inline)) int
aes_gcm_core_avx10( fd_aes_gcm_avx10_t const * aes_gcm,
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

  vb_t  const bswap128 = bswap_128();
  vb_t  const poly128  = ghash_poly_128();
  wwb_t const bswap512 = wwb_bcast_128( bswap128 );
  wwb_t const poly512  = wwb_bcast_128( poly128 );

  ulong const key_sz = aes_gcm->key.key_sz;
  FD_DCHECK_CRIT( key_sz==16UL || key_sz==24UL || key_sz==32UL, "invalid key_sz" );
  ulong const nr     = (key_sz >> 2) + 6UL; /* 10, 12, or 14 */

  /* Construct big-endian J0 = iv[0..11] || 0x00000001 and little-endian
     counter base le_j0 = bswap128(J0). */
  uint iv0 = fd_uint_load_4_fast( iv     );
  uint iv1 = fd_uint_load_4_fast( iv + 4 );
  uint iv2 = fd_uint_load_4_fast( iv + 8 );
  vb_t const j0_be = vu( iv0, iv1, iv2, 0x01000000U );
  vb_t const le_j0 = vb_shuffle( j0_be, bswap128 );

  vb_t acc    = ghash_aad_avx10( aes_gcm, aad, aad_sz, bswap128, poly128 );
  vb_t j0_enc = vb_zero();
  int  j0_ready = 0;

  ulong const total_sz = sz;

  if( sz ) {
    wwu_t const ctr_init = wwu( 1U,0U,0U,0U, 2U,0U,0U,0U, 3U,0U,0U,0U, 4U,0U,0U,0U );
    wwu_t const inc4     = wwb_bcast_128( vu( 4U, 0U, 0U, 0U ) );
    wwu_t const inc8     = wwb_bcast_128( vu( 8U, 0U, 0U, 0U ) );
    wwb_t const rk0      = bcast_rk_512( aes_gcm->key.rd_key[ 0 ] );
    wwb_t const rklast   = bcast_rk_512( aes_gcm->key.rd_key[ nr ] );

    wwu_t ctr0 = wwu_add( wwb_bcast_128( le_j0 ), ctr_init );
    wwu_t ctr1 = wwu_add( ctr0, inc4 );
    int   enc_pending_512 = 0;

    /* Main 8x ZMM loop: 512 bytes (32 AES blocks) per iteration */
    if( sz >= 512UL ) {
      if( enc ) {
        AES_CTR_INIT_8( v0,v1,v2,v3,v4,v5,v6,v7 );

        FD_NO_UNROLL
        for( ulong r=1UL; r<nr; r++ ) {
          AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, bcast_rk_512( aes_gcm->key.rd_key[ r ] ) );
        }
        wwb_stu( dst + 0*64, wwb_aesenclast( v0, wwb_xor( rklast, wwb_ldu( src + 0*64 ) ) ) );
        wwb_stu( dst + 1*64, wwb_aesenclast( v1, wwb_xor( rklast, wwb_ldu( src + 1*64 ) ) ) );
        wwb_stu( dst + 2*64, wwb_aesenclast( v2, wwb_xor( rklast, wwb_ldu( src + 2*64 ) ) ) );
        wwb_stu( dst + 3*64, wwb_aesenclast( v3, wwb_xor( rklast, wwb_ldu( src + 3*64 ) ) ) );
        wwb_stu( dst + 4*64, wwb_aesenclast( v4, wwb_xor( rklast, wwb_ldu( src + 4*64 ) ) ) );
        wwb_stu( dst + 5*64, wwb_aesenclast( v5, wwb_xor( rklast, wwb_ldu( src + 5*64 ) ) ) );
        wwb_stu( dst + 6*64, wwb_aesenclast( v6, wwb_xor( rklast, wwb_ldu( src + 6*64 ) ) ) );
        wwb_stu( dst + 7*64, wwb_aesenclast( v7, wwb_xor( rklast, wwb_ldu( src + 7*64 ) ) ) );
        src += 512UL;
        dst += 512UL;
        sz  -= 512UL;
        enc_pending_512 = 1;
      }

      uchar const (* const rk_base)[ 16 ] = aes_gcm->key.rd_key + (nr - 9UL);

      while( sz >= 512UL ) {
        uchar const * gh_src = enc ? (dst - 512UL) : src;
        AES_CTR_INIT_8( v0,v1,v2,v3,v4,v5,v6,v7 );

        /* Extra leading AES rounds for AES-192 / AES-256 */
        if( FD_UNLIKELY( key_sz != 16UL ) ) {
          if( key_sz == 32UL ) {
            AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, bcast_rk_512( aes_gcm->key.rd_key[ 1 ] ) );
            AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, bcast_rk_512( aes_gcm->key.rd_key[ 2 ] ) );
          }
          AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, bcast_rk_512( rk_base[ -2 ] ) );
          AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, bcast_rk_512( rk_base[ -1 ] ) );
        }

        /* Round (nr-9) + GHASH chunk 7 (group 0 = H^4..H^1) */
        wwb_t lo, mid_k, hi;
        AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, bcast_rk_512( rk_base[ 0 ] ) );
        GHASH_512_CHUNK_FIRST( gh_src, lo, mid_k, hi );

        /* Rounds (nr-8)..(nr-3) + GHASH chunks 6..1 (groups 1..6) */
        FD_NO_UNROLL
        for( ulong k=1UL; k<=6UL; k++ ) {
          AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, bcast_rk_512( rk_base[ k ] ) );
          GHASH_512_CHUNK_MID( gh_src, k, lo, mid_k, hi );
        }

        /* Round (nr-2) + GHASH chunk 0 ^ acc (group 7 = H^32..H^29) */
        AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, bcast_rk_512( rk_base[ 7 ] ) );
        GHASH_512_CHUNK_LAST( gh_src, acc, lo, mid_k, hi );

        /* Round (nr-1) + two-step reflected Montgomery reduction */
        AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, bcast_rk_512( rk_base[ 8 ] ) );
        acc = ghash_karat_reduce_512( lo, mid_k, hi, poly512 );

        /* Final AES round + store */
        wwb_stu( dst + 0*64, wwb_aesenclast( v0, wwb_xor( rklast, wwb_ldu( src + 0*64 ) ) ) );
        wwb_stu( dst + 1*64, wwb_aesenclast( v1, wwb_xor( rklast, wwb_ldu( src + 1*64 ) ) ) );
        wwb_stu( dst + 2*64, wwb_aesenclast( v2, wwb_xor( rklast, wwb_ldu( src + 2*64 ) ) ) );
        wwb_stu( dst + 3*64, wwb_aesenclast( v3, wwb_xor( rklast, wwb_ldu( src + 3*64 ) ) ) );
        wwb_stu( dst + 4*64, wwb_aesenclast( v4, wwb_xor( rklast, wwb_ldu( src + 4*64 ) ) ) );
        wwb_stu( dst + 5*64, wwb_aesenclast( v5, wwb_xor( rklast, wwb_ldu( src + 5*64 ) ) ) );
        wwb_stu( dst + 6*64, wwb_aesenclast( v6, wwb_xor( rklast, wwb_ldu( src + 6*64 ) ) ) );
        wwb_stu( dst + 7*64, wwb_aesenclast( v7, wwb_xor( rklast, wwb_ldu( src + 7*64 ) ) ) );

        src += 512UL;
        dst += 512UL;
        sz  -= 512UL;
      }

      /* If enc and no tail remains, hash the final 512-byte ciphertext chunk
         while encrypting J0 in parallel.  (When a tail remains, we overlap
         this GHASH with the tail AES rounds below.) */
      if( enc && !sz ) {
        uchar const * gh_src = dst - 512UL;
        vb_t j0 = vb_xor( j0_be, vb_ldu( aes_gcm->key.rd_key[ 0 ] ) );
        if( FD_UNLIKELY( key_sz != 16UL ) ) {
          if( key_sz == 32UL ) {
            j0 = vb_aesenc( j0, vb_ldu( aes_gcm->key.rd_key[ 1 ] ) );
            j0 = vb_aesenc( j0, vb_ldu( aes_gcm->key.rd_key[ 2 ] ) );
          }
          j0 = vb_aesenc( j0, vb_ldu( rk_base[ -2 ] ) );
          j0 = vb_aesenc( j0, vb_ldu( rk_base[ -1 ] ) );
        }
        wwb_t lo, mid_k, hi;
        j0 = vb_aesenc( j0, vb_ldu( rk_base[ 0 ] ) );
        GHASH_512_CHUNK_FIRST( gh_src, lo, mid_k, hi );

        FD_NO_UNROLL
        for( ulong k=1UL; k<=6UL; k++ ) {
          j0 = vb_aesenc( j0, vb_ldu( rk_base[ k ] ) );
          GHASH_512_CHUNK_MID( gh_src, k, lo, mid_k, hi );
        }
        j0 = vb_aesenc( j0, vb_ldu( rk_base[ 7 ] ) );
        GHASH_512_CHUNK_LAST( gh_src, acc, lo, mid_k, hi );

        j0       = vb_aesenc    ( j0, vb_ldu( rk_base[ 8 ] ) );
        j0_enc   = vb_aesenclast( j0, vb_ldu( aes_gcm->key.rd_key[ nr ] ) );
        j0_ready = 1;
        acc      = ghash_karat_reduce_512( lo, mid_k, hi, poly512 );
        enc_pending_512 = 0;
      }
    }

    /* Tail: 1 <= sz < 512 bytes in one parallel AES pass (1, 4, or 8 ZMMs)
       using native AVX-512 byte masks and a single GHASH reduction.
       - On encrypt: overlaps any pending 512-byte GHASH with tail AES + J0,
         then finishes masked store + tail GHASH.
       - On decrypt: overlaps tail GHASH (reading ciphertext from src before
         any store to dst, so in-place dst == src is safe) with tail AES + J0,
         then finishes masked decrypt stores. */
    if( sz ) {
      ulong const n_blk = (sz + 15UL) >> 4; /* 1..32 */
      vb_t j0 = vb_xor( j0_be, vb_ldu( aes_gcm->key.rd_key[ 0 ] ) );
      uchar const (* const rk_base)[ 16 ] = aes_gcm->key.rd_key + (nr - 9UL);

      if( enc ) {
        wwb_t lo, mid_k, hi;

#       define ENC_TAIL_LANE( v, lane_idx, is_first ) do {                              \
          ulong _off      = (lane_idx) * 64UL;                                          \
          ulong _rem      = sz - _off;                                                  \
          ulong _rem_blks = n_blk - ((lane_idx) * 4UL);                                 \
          ulong _m        = (_rem >= 64UL) ? ~0UL : ((1UL << _rem) - 1UL);              \
          wwb_t _in       = wwb_maskz_ldu( _m, src + _off );                            \
          wwb_t _out      = wwb_aesenclast( (v), wwb_xor( rklast, _in ) );              \
          wwb_mask_stu( dst + _off, _m, _out );                                         \
          wwb_t _ct       = wwb_maskz_mov( _m, _out );                                  \
          wwb_t _g        = wwb_shuffle( _ct, bswap512 );                               \
          wwb_t _thp      = load_hpow4_rem( aes_gcm, _rem_blks );                       \
          if( is_first ) {                                                              \
            _g = wwb_xor( _g, wwb_zext_128( acc ) );                                    \
            GHASH_KARAT_512_FIRST( _g, _thp, lo, mid_k, hi );                           \
          } else {                                                                      \
            GHASH_KARAT_512_ACC( _g, _thp, lo, mid_k, hi );                             \
          }                                                                             \
        } while(0)

#       define RUN_ENC_TAIL_AES( ROUND_BODY ) do {                                      \
          if( enc_pending_512 ) {                                                       \
            uchar const * _gh = dst - 512UL;                                            \
            if( FD_UNLIKELY( key_sz != 16UL ) ) {                                       \
              if( key_sz == 32UL ) {                                                    \
                vb_t _rk1 = vb_ldu( aes_gcm->key.rd_key[ 1 ] );                         \
                ROUND_BODY( wwb_bcast_128( _rk1 ), _rk1 );                              \
                vb_t _rk2 = vb_ldu( aes_gcm->key.rd_key[ 2 ] );                         \
                ROUND_BODY( wwb_bcast_128( _rk2 ), _rk2 );                              \
              }                                                                         \
              vb_t _rka = vb_ldu( rk_base[ -2 ] );                                      \
              ROUND_BODY( wwb_bcast_128( _rka ), _rka );                                \
              vb_t _rkb = vb_ldu( rk_base[ -1 ] );                                      \
              ROUND_BODY( wwb_bcast_128( _rkb ), _rkb );                                \
            }                                                                           \
            wwb_t _plo, _pmid, _phi;                                                    \
            {                                                                           \
              vb_t _rk128 = vb_ldu( rk_base[ 0 ] );                                     \
              ROUND_BODY( wwb_bcast_128( _rk128 ), _rk128 );                            \
              GHASH_512_CHUNK_FIRST( _gh, _plo, _pmid, _phi );                          \
            }                                                                           \
            FD_NO_UNROLL                                                                \
            for( ulong _k=1UL; _k<=6UL; _k++ ) {                                        \
              vb_t _rk128 = vb_ldu( rk_base[ _k ] );                                    \
              ROUND_BODY( wwb_bcast_128( _rk128 ), _rk128 );                            \
              GHASH_512_CHUNK_MID( _gh, _k, _plo, _pmid, _phi );                        \
            }                                                                           \
            {                                                                           \
              vb_t _rk128 = vb_ldu( rk_base[ 7 ] );                                     \
              ROUND_BODY( wwb_bcast_128( _rk128 ), _rk128 );                            \
              GHASH_512_CHUNK_LAST( _gh, acc, _plo, _pmid, _phi );                      \
            }                                                                           \
            {                                                                           \
              vb_t _rk128 = vb_ldu( rk_base[ 8 ] );                                     \
              ROUND_BODY( wwb_bcast_128( _rk128 ), _rk128 );                            \
              acc = ghash_karat_reduce_512( _plo, _pmid, _phi, poly512 );               \
            }                                                                           \
          } else {                                                                      \
            FD_NO_UNROLL                                                                \
            for( ulong _r=1UL; _r<nr; _r++ ) {                                          \
              vb_t _rk128 = vb_ldu( aes_gcm->key.rd_key[ _r ] );                        \
              ROUND_BODY( wwb_bcast_128( _rk128 ), _rk128 );                            \
            }                                                                           \
          }                                                                             \
          j0_enc   = vb_aesenclast( j0, vb_ldu( aes_gcm->key.rd_key[ nr ] ) );          \
          j0_ready = 1;                                                                 \
        } while(0)

        if( sz <= 64UL ) {
          wwb_t v0 = wwb_xor( wwb_shuffle( ctr0, bswap512 ), rk0 );
#         define TAIL_R1( rk512, rk128 ) do { v0 = wwb_aesenc( v0, (rk512) ); j0 = vb_aesenc( j0, (rk128) ); } while(0)
          RUN_ENC_TAIL_AES( TAIL_R1 );
#         undef TAIL_R1
          ENC_TAIL_LANE( v0, 0UL, 1 );
        } else if( sz <= 256UL ) {
          wwb_t v0 = wwb_xor( wwb_shuffle( ctr0, bswap512 ), rk0 );
          wwb_t v1 = wwb_xor( wwb_shuffle( ctr1, bswap512 ), rk0 );
          wwb_t v2 = wwb_xor( wwb_shuffle( wwu_add( ctr0, inc8 ), bswap512 ), rk0 );
          wwb_t v3 = wwb_xor( wwb_shuffle( wwu_add( ctr1, inc8 ), bswap512 ), rk0 );
#         define TAIL_R4( rk512, rk128 ) do {                                           \
            wwb_t _r5 = (rk512);                                                        \
            v0 = wwb_aesenc( v0, _r5 ); v1 = wwb_aesenc( v1, _r5 );                     \
            v2 = wwb_aesenc( v2, _r5 ); v3 = wwb_aesenc( v3, _r5 );                     \
            j0 = vb_aesenc( j0, (rk128) );                                              \
          } while(0)
          RUN_ENC_TAIL_AES( TAIL_R4 );
#         undef TAIL_R4
          ENC_TAIL_LANE( v0, 0UL, 1 );
          ENC_TAIL_LANE( v1, 1UL, 0 );
          if( sz > 2*64UL ) ENC_TAIL_LANE( v2, 2UL, 0 );
          if( sz > 3*64UL ) ENC_TAIL_LANE( v3, 3UL, 0 );
        } else {
          AES_CTR_INIT_8( v0,v1,v2,v3,v4,v5,v6,v7 );
#         define TAIL_R8( rk512, rk128 ) do {                                           \
            AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, (rk512) );                            \
            j0 = vb_aesenc( j0, (rk128) );                                              \
          } while(0)
          RUN_ENC_TAIL_AES( TAIL_R8 );
#         undef TAIL_R8
          ENC_TAIL_LANE( v0, 0UL, 1 );
          ENC_TAIL_LANE( v1, 1UL, 0 );
          ENC_TAIL_LANE( v2, 2UL, 0 );
          ENC_TAIL_LANE( v3, 3UL, 0 );
          ENC_TAIL_LANE( v4, 4UL, 0 );
          if( sz > 5*64UL ) ENC_TAIL_LANE( v5, 5UL, 0 );
          if( sz > 6*64UL ) ENC_TAIL_LANE( v6, 6UL, 0 );
          if( sz > 7*64UL ) ENC_TAIL_LANE( v7, 7UL, 0 );
        }

#       undef RUN_ENC_TAIL_AES
#       undef ENC_TAIL_LANE

        acc = ghash_karat_reduce_512( lo, mid_k, hi, poly512 );

      } else {
        /* Decrypt tail: ciphertext in src is ready up front, so interleave
           GHASH with AES-CTR + J0 rounds and defer all dst writes until
           after GHASH has finished reading src (safe for in-place dst==src). */
        wwb_t lo, mid_k, hi;

#       define DEC_GHASH_LANE( lane_idx, is_first ) do {                                \
          ulong _off      = (lane_idx) * 64UL;                                          \
          ulong _rem      = sz - _off;                                                  \
          ulong _rem_blks = n_blk - ((lane_idx) * 4UL);                                 \
          ulong _m        = (_rem >= 64UL) ? ~0UL : ((1UL << _rem) - 1UL);              \
          wwb_t _ct       = wwb_maskz_ldu( _m, src + _off );                            \
          wwb_t _g        = wwb_shuffle( _ct, bswap512 );                               \
          wwb_t _thp      = load_hpow4_rem( aes_gcm, _rem_blks );                       \
          if( is_first ) {                                                              \
            _g = wwb_xor( _g, wwb_zext_128( acc ) );                                    \
            GHASH_KARAT_512_FIRST( _g, _thp, lo, mid_k, hi );                           \
          } else {                                                                      \
            GHASH_KARAT_512_ACC( _g, _thp, lo, mid_k, hi );                             \
          }                                                                             \
        } while(0)

#       define DEC_STORE_LANE( v, lane_idx ) do {                                       \
          ulong _off = (lane_idx) * 64UL;                                               \
          ulong _rem = sz - _off;                                                       \
          ulong _m   = (_rem >= 64UL) ? ~0UL : ((1UL << _rem) - 1UL);                   \
          wwb_t _in  = wwb_maskz_ldu( _m, src + _off );                                 \
          wwb_t _out = wwb_aesenclast( (v), wwb_xor( rklast, _in ) );                   \
          wwb_mask_stu( dst + _off, _m, _out );                                         \
        } while(0)

        if( sz <= 64UL ) {
          ulong m0  = (sz == 64UL) ? ~0UL : ((1UL << sz) - 1UL);
          wwb_t in0 = wwb_maskz_ldu( m0, src );
          wwb_t v0  = wwb_xor( wwb_shuffle( ctr0, bswap512 ), rk0 );
          /* Hash the single 1..64 B chunk in parallel with AES rounds */
          wwb_t g0  = wwb_xor( wwb_shuffle( in0, bswap512 ), wwb_zext_128( acc ) );
          GHASH_KARAT_512_FIRST( g0, load_hpow4_rem( aes_gcm, n_blk ), lo, mid_k, hi );
          for( ulong r=1UL; r<nr; r++ ) {
            vb_t rk128 = vb_ldu( aes_gcm->key.rd_key[ r ] );
            v0 = wwb_aesenc( v0, wwb_bcast_128( rk128 ) );
            j0 = vb_aesenc ( j0, rk128 );
          }
          acc      = ghash_karat_reduce_512( lo, mid_k, hi, poly512 );
          j0_enc   = vb_aesenclast( j0, vb_ldu( aes_gcm->key.rd_key[ nr ] ) );
          j0_ready = 1;
          wwb_mask_stu( dst, m0, wwb_aesenclast( v0, wwb_xor( rklast, in0 ) ) );
        } else if( sz <= 256UL ) {
          wwb_t v0 = wwb_xor( wwb_shuffle( ctr0, bswap512 ), rk0 );
          wwb_t v1 = wwb_xor( wwb_shuffle( ctr1, bswap512 ), rk0 );
          wwb_t v2 = wwb_xor( wwb_shuffle( wwu_add( ctr0, inc8 ), bswap512 ), rk0 );
          wwb_t v3 = wwb_xor( wwb_shuffle( wwu_add( ctr1, inc8 ), bswap512 ), rk0 );
#         define DEC_R4( rk_ptr ) do {                                                  \
            vb_t  _rk128 = vb_ldu( (rk_ptr) );                                          \
            wwb_t _rk512 = wwb_bcast_128( _rk128 );                                     \
            v0 = wwb_aesenc( v0, _rk512 ); v1 = wwb_aesenc( v1, _rk512 );               \
            v2 = wwb_aesenc( v2, _rk512 ); v3 = wwb_aesenc( v3, _rk512 );               \
            j0 = vb_aesenc( j0, _rk128 );                                               \
          } while(0)
          if( FD_UNLIKELY( key_sz != 16UL ) ) {
            if( key_sz == 32UL ) {
              DEC_R4( aes_gcm->key.rd_key[ 1 ] );
              DEC_R4( aes_gcm->key.rd_key[ 2 ] );
            }
            DEC_R4( rk_base[ -2 ] );
            DEC_R4( rk_base[ -1 ] );
          }
          DEC_R4( rk_base[ 0 ] ); DEC_GHASH_LANE( 0UL, 1 );
          DEC_R4( rk_base[ 1 ] ); DEC_GHASH_LANE( 1UL, 0 );
          DEC_R4( rk_base[ 2 ] ); if( sz > 2*64UL ) DEC_GHASH_LANE( 2UL, 0 );
          DEC_R4( rk_base[ 3 ] ); if( sz > 3*64UL ) DEC_GHASH_LANE( 3UL, 0 );
          DEC_R4( rk_base[ 4 ] ); acc = ghash_karat_reduce_512( lo, mid_k, hi, poly512 );
          DEC_R4( rk_base[ 5 ] );
          DEC_R4( rk_base[ 6 ] );
          DEC_R4( rk_base[ 7 ] );
          DEC_R4( rk_base[ 8 ] );
#         undef DEC_R4
          j0_enc   = vb_aesenclast( j0, vb_ldu( aes_gcm->key.rd_key[ nr ] ) );
          j0_ready = 1;
          DEC_STORE_LANE( v0, 0UL );
          DEC_STORE_LANE( v1, 1UL );
          if( sz > 2*64UL ) DEC_STORE_LANE( v2, 2UL );
          if( sz > 3*64UL ) DEC_STORE_LANE( v3, 3UL );
        } else {
          AES_CTR_INIT_8( v0,v1,v2,v3,v4,v5,v6,v7 );
#         define DEC_R8( rk_ptr ) do {                                                  \
            vb_t _rk128 = vb_ldu( (rk_ptr) );                                           \
            AES_ROUND_8( v0,v1,v2,v3,v4,v5,v6,v7, wwb_bcast_128( _rk128 ) );            \
            j0 = vb_aesenc( j0, _rk128 );                                               \
          } while(0)
          if( FD_UNLIKELY( key_sz != 16UL ) ) {
            if( key_sz == 32UL ) {
              DEC_R8( aes_gcm->key.rd_key[ 1 ] );
              DEC_R8( aes_gcm->key.rd_key[ 2 ] );
            }
            DEC_R8( rk_base[ -2 ] );
            DEC_R8( rk_base[ -1 ] );
          }
          DEC_R8( rk_base[ 0 ] ); DEC_GHASH_LANE( 0UL, 1 );
          DEC_R8( rk_base[ 1 ] ); DEC_GHASH_LANE( 1UL, 0 );
          DEC_R8( rk_base[ 2 ] ); DEC_GHASH_LANE( 2UL, 0 );
          DEC_R8( rk_base[ 3 ] ); DEC_GHASH_LANE( 3UL, 0 );
          DEC_R8( rk_base[ 4 ] ); DEC_GHASH_LANE( 4UL, 0 );
          DEC_R8( rk_base[ 5 ] ); if( sz > 5*64UL ) DEC_GHASH_LANE( 5UL, 0 );
          DEC_R8( rk_base[ 6 ] ); if( sz > 6*64UL ) DEC_GHASH_LANE( 6UL, 0 );
          DEC_R8( rk_base[ 7 ] ); if( sz > 7*64UL ) DEC_GHASH_LANE( 7UL, 0 );
          DEC_R8( rk_base[ 8 ] ); acc = ghash_karat_reduce_512( lo, mid_k, hi, poly512 );
#         undef DEC_R8
          j0_enc   = vb_aesenclast( j0, vb_ldu( aes_gcm->key.rd_key[ nr ] ) );
          j0_ready = 1;
          DEC_STORE_LANE( v0, 0UL );
          DEC_STORE_LANE( v1, 1UL );
          DEC_STORE_LANE( v2, 2UL );
          DEC_STORE_LANE( v3, 3UL );
          DEC_STORE_LANE( v4, 4UL );
          if( sz > 5*64UL ) DEC_STORE_LANE( v5, 5UL );
          if( sz > 6*64UL ) DEC_STORE_LANE( v6, 6UL );
          if( sz > 7*64UL ) DEC_STORE_LANE( v7, 7UL );
        }

#       undef DEC_GHASH_LANE
#       undef DEC_STORE_LANE
      }
    }
  }

  /* Finalize GHASH with lengths block and compute/verify tag. */
  vb_t len_blk = vv( total_sz << 3, aad_sz << 3 );
  vb_t h1      = vb_ldu( aes_gcm->h_pow[ 0 ][ 3 ] );
  acc = vb_xor( acc, len_blk );

  if( !j0_ready ) {
    j0_enc = aes_enc_block_128( j0_be, &aes_gcm->key, nr );
  }
  acc = ghash_mul_128( acc, h1, poly128 );
  acc = vb_shuffle( acc, bswap128 );

  if( enc ) {
    vb_stu( tag_out, vb_xor( acc, j0_enc ) );
    return 1;
  } else {
    vb_t expected = vb_ldu( tag_in );
    vb_t diff     = vb_xor3( acc, j0_enc, expected );
    return vb_is_zero( diff );
  }
}

#undef FD_NO_UNROLL
#undef AES_CTR_INIT_8
#undef AES_ROUND_8
#undef GHASH_KARAT_512_FIRST
#undef GHASH_KARAT_512_ACC
#undef GHASH_512_CHUNK_FIRST
#undef GHASH_512_CHUNK_MID
#undef GHASH_512_CHUNK_LAST

void
fd_aes_gcm_encrypt_avx10_512( fd_aes_gcm_avx10_t * aes_gcm,
                              uchar *              c,
                              uchar const *        p,
                              ulong                sz,
                              uchar const *        aad,
                              ulong                aad_sz,
                              uchar                tag[ 16 ] ) {
  aes_gcm_core_avx10( aes_gcm, aes_gcm->iv, p, c, sz, aad, aad_sz, tag, NULL, 1 );
}

int
fd_aes_gcm_decrypt_avx10_512( fd_aes_gcm_avx10_t * aes_gcm,
                              uchar const *        c,
                              uchar *              p,
                              ulong                sz,
                              uchar const *        aad,
                              ulong                aad_sz,
                              uchar const          tag[ 16 ] ) {
  return aes_gcm_core_avx10( aes_gcm, aes_gcm->iv, c, p, sz, aad, aad_sz, NULL, tag, 0 );
}

void
fd_aes_gcm_encrypt_iv_avx10_512( fd_aes_gcm_avx10_t const * aes_gcm,
                                 uchar const                iv[ 12 ],
                                 uchar *                    c,
                                 uchar const *              p,
                                 ulong                      sz,
                                 uchar const *              aad,
                                 ulong                      aad_sz,
                                 uchar                      tag[ 16 ] ) {
  aes_gcm_core_avx10( aes_gcm, iv, p, c, sz, aad, aad_sz, tag, NULL, 1 );
}

int
fd_aes_gcm_decrypt_iv_avx10_512( fd_aes_gcm_avx10_t const * aes_gcm,
                                 uchar const                iv[ 12 ],
                                 uchar const *              c,
                                 uchar *                    p,
                                 ulong                      sz,
                                 uchar const *              aad,
                                 ulong                      aad_sz,
                                 uchar const                tag[ 16 ] ) {
  return aes_gcm_core_avx10( aes_gcm, iv, c, p, sz, aad, aad_sz, NULL, tag, 0 );
}
