// Source originally from https://github.com/BLAKE3-team/BLAKE3
// From commit: c0ea395cf91d242f078c23d5f8d87eb9dd5f7b78

#include "fd_blake3_private.h"
#include "../../util/simd/fd_sse.h"

#define _mm_shuffle_ps2(a, b, c)                                       \
  (_mm_castps_si128(                                                   \
      _mm_shuffle_ps(_mm_castsi128_ps(a), _mm_castsi128_ps(b), (c))))

#define vu_rot16 vb_exch_adj_pair

static inline __attribute__((always_inline)) vu_t
vu_rot12( vu_t x ) {
  return vu_xor( vu_shr( x, 12 ), vu_shl( x, 32-12 ) );
}

static inline __attribute__((always_inline)) vu_t
vu_rot8( vu_t x ) {
  vb_t const mask = vb( 1,2,3,0, 5,6,7,4, 9,10,11,8, 13,14,15,12 );
  return _mm_shuffle_epi8( x, mask );
}

static inline __attribute__((always_inline)) vu_t
vu_rot7( vu_t x ) {
  return vu_xor( vu_shr( x, 7 ), vu_shl( x, 32-7 ) );
}

static inline __attribute__((always_inline)) void
g1( vu_t * row0,
    vu_t * row1,
    vu_t * row2,
    vu_t * row3,
    vu_t   m ) {
  *row0 = vu_add(vu_add(*row0, m), *row1);
  *row3 = vu_xor(*row3, *row0);
  *row3 = vu_rot16(*row3);
  *row2 = vu_add(*row2, *row3);
  *row1 = vu_xor(*row1, *row2);
  *row1 = vu_rot12(*row1);
}

static inline __attribute__((always_inline)) void
g2( vu_t * row0,
    vu_t * row1,
    vu_t * row2,
    vu_t * row3,
    vu_t   m ) {
  *row0 = vu_add(vu_add(*row0, m), *row1);
  *row3 = vu_xor(*row3, *row0);
  *row3 = vu_rot8(*row3);
  *row2 = vu_add(*row2, *row3);
  *row1 = vu_xor(*row1, *row2);
  *row1 = vu_rot7(*row1);
}

static inline __attribute__((always_inline)) void
diagonalize( vu_t * row0, vu_t * row2, vu_t * row3 ) {
  *row0 = _mm_shuffle_epi32(*row0, _MM_SHUFFLE(2, 1, 0, 3));
  *row3 = _mm_shuffle_epi32(*row3, _MM_SHUFFLE(1, 0, 3, 2));
  *row2 = _mm_shuffle_epi32(*row2, _MM_SHUFFLE(0, 3, 2, 1));
}

static inline __attribute__((always_inline)) void
undiagonalize( vu_t * row0, vu_t * row2, vu_t * row3 ) {
  *row0 = _mm_shuffle_epi32(*row0, _MM_SHUFFLE(0, 3, 2, 1));
  *row3 = _mm_shuffle_epi32(*row3, _MM_SHUFFLE(1, 0, 3, 2));
  *row2 = _mm_shuffle_epi32(*row2, _MM_SHUFFLE(2, 1, 0, 3));
}

static inline __attribute__((always_inline)) void
compress_pre( vu_t *      r0,
              vu_t *      r1,
              vu_t *      r2,
              vu_t *      r3,
              vu_t        cv0,
              vu_t        cv1,
              uchar const block[ static FD_BLAKE3_BLOCK_SZ ],
              uint        block_len,
              uint        ctr_lo,
              uint        ctr_hi,
              uint        flags ) {
  vu_t row0 = cv0;
  vu_t row1 = cv1;
  vu_t row2 = vu( FD_BLAKE3_IV[0], FD_BLAKE3_IV[1], FD_BLAKE3_IV[2], FD_BLAKE3_IV[3] );
  vu_t row3 = vu( ctr_lo, ctr_hi, block_len, flags );

  vu_t m0 = vb_ldu( block    ); vu_t m1 = vb_ldu( block+16 );
  vu_t m2 = vb_ldu( block+32 ); vu_t m3 = vb_ldu( block+48 );

  vu_t t0, t1, t2, t3, tt;

  /* Round 1 */
  t0 = _mm_shuffle_ps2(m0, m1, _MM_SHUFFLE(2, 0, 2, 0));
  g1(&row0, &row1, &row2, &row3, t0);
  t1 = _mm_shuffle_ps2(m0, m1, _MM_SHUFFLE(3, 1, 3, 1));
  g2(&row0, &row1, &row2, &row3, t1);
  diagonalize(&row0, &row2, &row3);
  t2 = _mm_shuffle_ps2(m2, m3, _MM_SHUFFLE(2, 0, 2, 0));
  t2 = _mm_shuffle_epi32(t2, _MM_SHUFFLE(2, 1, 0, 3));
  g1(&row0, &row1, &row2, &row3, t2);
  t3 = _mm_shuffle_ps2(m2, m3, _MM_SHUFFLE(3, 1, 3, 1));
  t3 = _mm_shuffle_epi32(t3, _MM_SHUFFLE(2, 1, 0, 3));
  g2(&row0, &row1, &row2, &row3, t3);
  undiagonalize(&row0, &row2, &row3);
  m0 = t0; m1 = t1; m2 = t2; m3 = t3;

#define PERM_ROUND() do {                                           \
    t0 = _mm_shuffle_ps2(m0, m1, _MM_SHUFFLE(3, 1, 1, 2));          \
    t0 = _mm_shuffle_epi32(t0, _MM_SHUFFLE(0, 3, 2, 1));            \
    g1(&row0, &row1, &row2, &row3, t0);                             \
    t1 = _mm_shuffle_ps2(m2, m3, _MM_SHUFFLE(3, 3, 2, 2));          \
    tt = _mm_shuffle_epi32(m0, _MM_SHUFFLE(0, 0, 3, 3));            \
    t1 = _mm_blend_epi16(tt, t1, 0xCC);                             \
    g2(&row0, &row1, &row2, &row3, t1);                             \
    diagonalize(&row0, &row2, &row3);                               \
    t2 = _mm_unpacklo_epi64(m3, m1);                                \
    tt = _mm_blend_epi16(t2, m2, 0xC0);                             \
    t2 = _mm_shuffle_epi32(tt, _MM_SHUFFLE(1, 3, 2, 0));            \
    g1(&row0, &row1, &row2, &row3, t2);                             \
    t3 = _mm_unpackhi_epi32(m1, m3);                                \
    tt = _mm_unpacklo_epi32(m2, t3);                                \
    t3 = _mm_shuffle_epi32(tt, _MM_SHUFFLE(0, 1, 3, 2));            \
    g2(&row0, &row1, &row2, &row3, t3);                             \
    undiagonalize(&row0, &row2, &row3);                             \
    m0 = t0; m1 = t1; m2 = t2; m3 = t3;                             \
  } while(0)

  /* Rounds 2..7 (unrolled explicitly so GCC never emits a loop) */
  PERM_ROUND();
  PERM_ROUND();
  PERM_ROUND();
  PERM_ROUND();
  PERM_ROUND();
  PERM_ROUND();
#undef PERM_ROUND

  *r0 = row0; *r1 = row1; *r2 = row2; *r3 = row3;
}

void
fd_blake3_sse_step1( fd_blake3_lanes_t * lanes,
                     ulong               lane,
                     ulong               steps,
                     int                 is_end ) {
  uint const ctr_lo = lanes->ctr_lo[ lane ];
  uint const ctr_hi = lanes->ctr_hi[ lane ];
  uint       flags  = lanes->flags [ lane ];
  uchar const * ptr = lanes->ptr   [ lane ];

  vu_t cv0 = vu( lanes->cv[0][lane], lanes->cv[1][lane], lanes->cv[2][lane], lanes->cv[3][lane] );
  vu_t cv1 = vu( lanes->cv[4][lane], lanes->cv[5][lane], lanes->cv[6][lane], lanes->cv[7][lane] );

  for( ulong s=0UL; s<steps-1UL; s++ ) {
    vu_t r0, r1, r2, r3;
    compress_pre( &r0, &r1, &r2, &r3, cv0, cv1, ptr, (uint)FD_BLAKE3_BLOCK_SZ, ctr_lo, ctr_hi, flags );
    cv0 = vu_xor( r0, r2 );
    cv1 = vu_xor( r1, r3 );
    ptr   += FD_BLAKE3_BLOCK_SZ;
    flags &= ~FD_BLAKE3_FLAG_CHUNK_START;
  }

  uchar const * src    = is_end ? lanes->tail_ptr[ lane ]            : ptr;
  uint          blen   = is_end ? lanes->last_len[ lane ]            : (uint)FD_BLAKE3_BLOCK_SZ;
  uint          bflags = is_end ? (flags | lanes->end_flags[ lane ]) : flags;

  vu_t r0, r1, r2, r3;
  compress_pre( &r0, &r1, &r2, &r3, cv0, cv1, src, blen, ctr_lo, ctr_hi, bflags );
  cv0 = vu_xor( r0, r2 );
  cv1 = vu_xor( r1, r3 );

  lanes->cv[0][lane] = (uint)vu_extract( cv0, 0 );
  lanes->cv[1][lane] = (uint)vu_extract( cv0, 1 );
  lanes->cv[2][lane] = (uint)vu_extract( cv0, 2 );
  lanes->cv[3][lane] = (uint)vu_extract( cv0, 3 );
  lanes->cv[4][lane] = (uint)vu_extract( cv1, 0 );
  lanes->cv[5][lane] = (uint)vu_extract( cv1, 1 );
  lanes->cv[6][lane] = (uint)vu_extract( cv1, 2 );
  lanes->cv[7][lane] = (uint)vu_extract( cv1, 3 );
  lanes->flags[ lane ] = flags & ~FD_BLAKE3_FLAG_CHUNK_START;
  lanes->ptr  [ lane ] = ptr + FD_BLAKE3_BLOCK_SZ;
}

void
fd_blake3_sse_xof2048( uint const * FD_RESTRICT root_cv,
                       uint const * FD_RESTRICT root_msg,
                       uint                     block_len,
                       uint                     flags,
                       uchar * FD_RESTRICT      out,
                       ushort * FD_RESTRICT     acc,
                       int                      sub ) {
  vu_t const cv0 = vu_ldu( root_cv   );
  vu_t const cv1 = vu_ldu( root_cv+4 );
  uchar const * msg = (uchar const *)root_msg;

  for( uint ctr=0U; ctr<32U; ctr++ ) {
    vu_t r0, r1, r2, r3;
    compress_pre( &r0, &r1, &r2, &r3, cv0, cv1, msg, block_len, ctr, 0U, flags );
    vu_t o0 = vu_xor( r0,  r2 );
    vu_t o1 = vu_xor( r1,  r3 );
    vu_t o2 = vu_xor( cv0, r2 );
    vu_t o3 = vu_xor( cv1, r3 );

    if( out ) {
      uchar * p = out + (ulong)ctr*64UL;
      vu_stu( p,      o0 );
      vu_stu( p + 16, o1 );
      vu_stu( p + 32, o2 );
      vu_stu( p + 48, o3 );
    }
    if( acc ) {
      __m128i * a = (__m128i *)(acc + (ulong)ctr*32UL);
      if( sub ) {
        _mm_store_si128( a+0, _mm_sub_epi16( _mm_load_si128( a+0 ), o0 ) );
        _mm_store_si128( a+1, _mm_sub_epi16( _mm_load_si128( a+1 ), o1 ) );
        _mm_store_si128( a+2, _mm_sub_epi16( _mm_load_si128( a+2 ), o2 ) );
        _mm_store_si128( a+3, _mm_sub_epi16( _mm_load_si128( a+3 ), o3 ) );
      } else {
        _mm_store_si128( a+0, _mm_add_epi16( _mm_load_si128( a+0 ), o0 ) );
        _mm_store_si128( a+1, _mm_add_epi16( _mm_load_si128( a+1 ), o1 ) );
        _mm_store_si128( a+2, _mm_add_epi16( _mm_load_si128( a+2 ), o2 ) );
        _mm_store_si128( a+3, _mm_add_epi16( _mm_load_si128( a+3 ), o3 ) );
      }
    }
  }
}
