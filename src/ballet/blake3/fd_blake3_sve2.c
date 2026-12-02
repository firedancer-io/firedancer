#include "fd_blake3_private.h"

#include <arm_sve.h>

/* Message words are added before the b term so the load is off the
   critical path. */

#define G( a, b, c, d, x, y ) do {                                       \
    (a) = svadd_u32_x( pg4, svadd_u32_x( pg4, (a), (x) ), (b) );         \
    (d) = svxar_n_u32( (d), (a), 16 );                                   \
    (c) = svadd_u32_x( pg4, (c), (d) );                                  \
    (b) = svxar_n_u32( (b), (c), 12 );                                   \
    (a) = svadd_u32_x( pg4, svadd_u32_x( pg4, (a), (y) ), (b) );         \
    (d) = svxar_n_u32( (d), (a),  8 );                                   \
    (c) = svadd_u32_x( pg4, (c), (d) );                                  \
    (b) = svxar_n_u32( (b), (c),  7 );                                   \
  } while(0)

#define ROUND( M ) do {                  \
    G( v0, v4, v8,  v12, M( 0), M( 1) ); \
    G( v1, v5, v9,  v13, M( 2), M( 3) ); \
    G( v2, v6, v10, v14, M( 4), M( 5) ); \
    G( v3, v7, v11, v15, M( 6), M( 7) ); \
    G( v0, v5, v10, v15, M( 8), M( 9) ); \
    G( v1, v6, v11, v12, M(10), M(11) ); \
    G( v2, v7, v8,  v13, M(12), M(13) ); \
    G( v3, v4, v9,  v14, M(14), M(15) ); \
  } while(0)

/* 4x4 transpose of 32-bit words (lane-major <-> word-major) */

#define T4( r0, r1, r2, r3, o0, o1, o2, o3 ) do {                                                             \
    svuint32_t _t0 = svtrn1_u32( (r0), (r1) );                                                                  \
    svuint32_t _t1 = svtrn2_u32( (r0), (r1) );                                                                  \
    svuint32_t _t2 = svtrn1_u32( (r2), (r3) );                                                                  \
    svuint32_t _t3 = svtrn2_u32( (r2), (r3) );                                                                  \
    (o0) = svreinterpret_u32_u64( svtrn1_u64( svreinterpret_u64_u32( _t0 ), svreinterpret_u64_u32( _t2 ) ) );   \
    (o1) = svreinterpret_u32_u64( svtrn1_u64( svreinterpret_u64_u32( _t1 ), svreinterpret_u64_u32( _t3 ) ) );   \
    (o2) = svreinterpret_u32_u64( svtrn2_u64( svreinterpret_u64_u32( _t0 ), svreinterpret_u64_u32( _t2 ) ) );   \
    (o3) = svreinterpret_u32_u64( svtrn2_u64( svreinterpret_u64_u32( _t1 ), svreinterpret_u64_u32( _t3 ) ) );   \
  } while(0)

void
fd_blake3_sve2_step4( fd_blake3_lanes_t * lanes,
                      ulong               steps,
                      uint                end_mask ) {
  svbool_t const pg4 = svwhilelt_b32_u64( 0UL, 4UL );

  svuint32_t h0 = svld1_u32( pg4, lanes->cv[0] );
  svuint32_t h1 = svld1_u32( pg4, lanes->cv[1] );
  svuint32_t h2 = svld1_u32( pg4, lanes->cv[2] );
  svuint32_t h3 = svld1_u32( pg4, lanes->cv[3] );
  svuint32_t h4 = svld1_u32( pg4, lanes->cv[4] );
  svuint32_t h5 = svld1_u32( pg4, lanes->cv[5] );
  svuint32_t h6 = svld1_u32( pg4, lanes->cv[6] );
  svuint32_t h7 = svld1_u32( pg4, lanes->cv[7] );

  svuint32_t const ctr_lo = svld1_u32( pg4, lanes->ctr_lo );
  svuint32_t const ctr_hi = svld1_u32( pg4, lanes->ctr_hi );
  svuint32_t       flags  = svld1_u32( pg4, lanes->flags  );

  for( ulong s=0UL; s<steps; s++ ) {
    int const is_last = (s == steps-1UL);
    uint const * src[4];
    uint blen_lane [4] __attribute__((aligned(16)));
    uint bflag_lane[4] __attribute__((aligned(16)));

    for( ulong k=0UL; k<4UL; k++ ) {
      uchar const * p = lanes->ptr[ k ];
      lanes->ptr[ k ] = p + FD_BLAKE3_BLOCK_SZ;
      if( is_last && (end_mask & (1U<<k)) ) {
        src[ k ]        = (uint const *)lanes->tail_ptr[ k ];
        blen_lane [ k ] = lanes->last_len[ k ];
        bflag_lane[ k ] = lanes->flags[ k ] | lanes->end_flags[ k ];
      } else {
        src[ k ]        = (uint const *)p;
        blen_lane [ k ] = (uint)FD_BLAKE3_BLOCK_SZ;
        bflag_lane[ k ] = lanes->flags[ k ];
      }
      lanes->flags[ k ] &= ~FD_BLAKE3_FLAG_CHUNK_START;
    }

    uint words[16][4] __attribute__((aligned(64)));
    for( ulong q=0UL; q<4UL; q++ ) {
      svuint32_t w0, w1, w2, w3;
      T4( svld1_u32( pg4, src[0]+4UL*q ), svld1_u32( pg4, src[1]+4UL*q ),
          svld1_u32( pg4, src[2]+4UL*q ), svld1_u32( pg4, src[3]+4UL*q ), w0, w1, w2, w3 );
      svst1_u32( pg4, words[4UL*q+0UL], w0 );
      svst1_u32( pg4, words[4UL*q+1UL], w1 );
      svst1_u32( pg4, words[4UL*q+2UL], w2 );
      svst1_u32( pg4, words[4UL*q+3UL], w3 );
    }

    svuint32_t v0  = h0;
    svuint32_t v1  = h1;
    svuint32_t v2  = h2;
    svuint32_t v3  = h3;
    svuint32_t v4  = h4;
    svuint32_t v5  = h5;
    svuint32_t v6  = h6;
    svuint32_t v7  = h7;
    svuint32_t v8  = svdup_n_u32( FD_BLAKE3_IV[0] );
    svuint32_t v9  = svdup_n_u32( FD_BLAKE3_IV[1] );
    svuint32_t v10 = svdup_n_u32( FD_BLAKE3_IV[2] );
    svuint32_t v11 = svdup_n_u32( FD_BLAKE3_IV[3] );
    svuint32_t v12 = ctr_lo;
    svuint32_t v13 = ctr_hi;
    svuint32_t v14 = is_last ? svld1_u32( pg4, blen_lane  ) : svdup_n_u32( (uint)FD_BLAKE3_BLOCK_SZ );
    svuint32_t v15 = is_last ? svld1_u32( pg4, bflag_lane ) : flags;

#define M( idx ) svld1_u32( pg4, words[ FD_BLAKE3_MSG_SCHEDULE[ round ][ (idx) ] ] )
    _Pragma( "GCC unroll 7" )
    for( ulong round=0UL; round<7UL; round++ ) ROUND( M );
#undef M

    h0 = sveor_u32_x( pg4, v0, v8  );
    h1 = sveor_u32_x( pg4, v1, v9  );
    h2 = sveor_u32_x( pg4, v2, v10 );
    h3 = sveor_u32_x( pg4, v3, v11 );
    h4 = sveor_u32_x( pg4, v4, v12 );
    h5 = sveor_u32_x( pg4, v5, v13 );
    h6 = sveor_u32_x( pg4, v6, v14 );
    h7 = sveor_u32_x( pg4, v7, v15 );
    flags = svand_n_u32_x( pg4, flags, ~FD_BLAKE3_FLAG_CHUNK_START );
  }

  svst1_u32( pg4, lanes->cv[0], h0 );
  svst1_u32( pg4, lanes->cv[1], h1 );
  svst1_u32( pg4, lanes->cv[2], h2 );
  svst1_u32( pg4, lanes->cv[3], h3 );
  svst1_u32( pg4, lanes->cv[4], h4 );
  svst1_u32( pg4, lanes->cv[5], h5 );
  svst1_u32( pg4, lanes->cv[6], h6 );
  svst1_u32( pg4, lanes->cv[7], h7 );
}

void
fd_blake3_sve2_xof2048( uint const * FD_RESTRICT root_cv,
                        uint const * FD_RESTRICT root_msg,
                        uint                     block_len,
                        uint                     flags,
                        uchar * FD_RESTRICT      out,
                        ushort * FD_RESTRICT     acc,
                        int                      sub ) {
  svbool_t const pg4  = svwhilelt_b32_u64( 0UL,  4UL );
  svbool_t const pg8  = svwhilelt_b16_u64( 0UL,  8UL );
  svbool_t const pg16 = svwhilelt_b8_u64 ( 0UL, 16UL );

  for( ulong wave=0UL; wave<8UL; wave++ ) {
    uint const ctr0 = (uint)(wave*4UL);
    svuint32_t v0  = svdup_n_u32( root_cv[0] );
    svuint32_t v1  = svdup_n_u32( root_cv[1] );
    svuint32_t v2  = svdup_n_u32( root_cv[2] );
    svuint32_t v3  = svdup_n_u32( root_cv[3] );
    svuint32_t v4  = svdup_n_u32( root_cv[4] );
    svuint32_t v5  = svdup_n_u32( root_cv[5] );
    svuint32_t v6  = svdup_n_u32( root_cv[6] );
    svuint32_t v7  = svdup_n_u32( root_cv[7] );
    svuint32_t v8  = svdup_n_u32( FD_BLAKE3_IV[0] );
    svuint32_t v9  = svdup_n_u32( FD_BLAKE3_IV[1] );
    svuint32_t v10 = svdup_n_u32( FD_BLAKE3_IV[2] );
    svuint32_t v11 = svdup_n_u32( FD_BLAKE3_IV[3] );
    svuint32_t v12 = svindex_u32( ctr0, 1U );
    svuint32_t v13 = svdup_n_u32( 0U );
    svuint32_t v14 = svdup_n_u32( block_len );
    svuint32_t v15 = svdup_n_u32( flags     );

#define M( idx ) svdup_n_u32( root_msg[ FD_BLAKE3_MSG_SCHEDULE[ round ][ (idx) ] ] )
    _Pragma( "GCC unroll 7" )
    for( ulong round=0UL; round<7UL; round++ ) ROUND( M );
#undef M

    svuint32_t o0, o1, o2, o3;
    uchar *  p = out ? (out + wave*256UL) : NULL;
    ushort * a = acc ? (acc + wave*128UL) : NULL;
#define EMIT4( x0, x1, x2, x3, boff, hoff ) do {                                           \
    T4( x0, x1, x2, x3, o0, o1, o2, o3 );                                                   \
    if( p ) {                                                                               \
      svst1_u8( pg16, p +   0UL + (boff), svreinterpret_u8_u32( o0 ) );                     \
      svst1_u8( pg16, p +  64UL + (boff), svreinterpret_u8_u32( o1 ) );                     \
      svst1_u8( pg16, p + 128UL + (boff), svreinterpret_u8_u32( o2 ) );                     \
      svst1_u8( pg16, p + 192UL + (boff), svreinterpret_u8_u32( o3 ) );                     \
    }                                                                                       \
    if( a ) {                                                                               \
      svuint16_t a0 = svld1_u16( pg8, a +  0UL + (hoff) );                                  \
      svuint16_t a1 = svld1_u16( pg8, a + 32UL + (hoff) );                                  \
      svuint16_t a2 = svld1_u16( pg8, a + 64UL + (hoff) );                                  \
      svuint16_t a3 = svld1_u16( pg8, a + 96UL + (hoff) );                                  \
      if( sub ) {                                                                           \
        a0 = svsub_u16_x( pg8, a0, svreinterpret_u16_u32( o0 ) );                           \
        a1 = svsub_u16_x( pg8, a1, svreinterpret_u16_u32( o1 ) );                           \
        a2 = svsub_u16_x( pg8, a2, svreinterpret_u16_u32( o2 ) );                           \
        a3 = svsub_u16_x( pg8, a3, svreinterpret_u16_u32( o3 ) );                           \
      } else {                                                                              \
        a0 = svadd_u16_x( pg8, a0, svreinterpret_u16_u32( o0 ) );                           \
        a1 = svadd_u16_x( pg8, a1, svreinterpret_u16_u32( o1 ) );                           \
        a2 = svadd_u16_x( pg8, a2, svreinterpret_u16_u32( o2 ) );                           \
        a3 = svadd_u16_x( pg8, a3, svreinterpret_u16_u32( o3 ) );                           \
      }                                                                                     \
      svst1_u16( pg8, a +  0UL + (hoff), a0 );                                              \
      svst1_u16( pg8, a + 32UL + (hoff), a1 );                                              \
      svst1_u16( pg8, a + 64UL + (hoff), a2 );                                              \
      svst1_u16( pg8, a + 96UL + (hoff), a3 );                                              \
    }                                                                                       \
  } while(0)

    EMIT4( sveor_u32_x( pg4, v0, v8  ), sveor_u32_x( pg4, v1, v9  ), sveor_u32_x( pg4, v2, v10 ), sveor_u32_x( pg4, v3, v11 ),  0UL,  0UL );
    EMIT4( sveor_u32_x( pg4, v4, v12 ), sveor_u32_x( pg4, v5, v13 ), sveor_u32_x( pg4, v6, v14 ), sveor_u32_x( pg4, v7, v15 ), 16UL,  8UL );
    EMIT4( sveor_n_u32_x( pg4, v8,  root_cv[0] ), sveor_n_u32_x( pg4, v9,  root_cv[1] ), sveor_n_u32_x( pg4, v10, root_cv[2] ), sveor_n_u32_x( pg4, v11, root_cv[3] ), 32UL, 16UL );
    EMIT4( sveor_n_u32_x( pg4, v12, root_cv[4] ), sveor_n_u32_x( pg4, v13, root_cv[5] ), sveor_n_u32_x( pg4, v14, root_cv[6] ), sveor_n_u32_x( pg4, v15, root_cv[7] ), 48UL, 24UL );
#undef EMIT4
  }
}

#undef T4
#undef ROUND
#undef G
