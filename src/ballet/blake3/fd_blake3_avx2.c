// Source originally from https://github.com/BLAKE3-team/BLAKE3
// From commit: 64747d48ffe9d1fbf4b71e94cabeb8a211461081

#include "fd_blake3_private.h"
#include "../../util/simd/fd_avx.h"

#define wu_rot16 wb_exch_adj_pair

static inline __attribute__((always_inline)) wu_t
wu_rot12( wu_t x ) {
  return wu_ror( x, 12 );
}

static inline __attribute__((always_inline)) wu_t
wu_rot8( wu_t x ) {
  wb_t const mask =
    wb( 1,2,3,0,  5,6,7,4,  9,10,11,8,  13,14,15,12,
        1,2,3,0,  5,6,7,4,  9,10,11,8,  13,14,15,12 );
  return _mm256_shuffle_epi8( x, mask );
}

static inline __attribute__((always_inline)) wu_t
wu_rot7( wu_t x ) {
  return wu_ror( x, 7 );
}

static inline __attribute__((always_inline)) void
round_fn8( wu_t  v[16],
           wu_t  m[16],
           ulong r ) {
  v[ 0] = wu_add(v[0], m[(ulong)FD_BLAKE3_MSG_SCHEDULE[r][0]]);
  v[ 1] = wu_add(v[1], m[(ulong)FD_BLAKE3_MSG_SCHEDULE[r][2]]);
  v[ 2] = wu_add(v[2], m[(ulong)FD_BLAKE3_MSG_SCHEDULE[r][4]]);
  v[ 3] = wu_add(v[3], m[(ulong)FD_BLAKE3_MSG_SCHEDULE[r][6]]);
  v[ 0] = wu_add(v[0], v[4]);
  v[ 1] = wu_add(v[1], v[5]);
  v[ 2] = wu_add(v[2], v[6]);
  v[ 3] = wu_add(v[3], v[7]);
  v[12] = wu_xor(v[12], v[0]);
  v[13] = wu_xor(v[13], v[1]);
  v[14] = wu_xor(v[14], v[2]);
  v[15] = wu_xor(v[15], v[3]);
  v[12] = wu_rot16(v[12]);
  v[13] = wu_rot16(v[13]);
  v[14] = wu_rot16(v[14]);
  v[15] = wu_rot16(v[15]);
  v[ 8] = wu_add(v[8], v[12]);
  v[ 9] = wu_add(v[9], v[13]);
  v[10] = wu_add(v[10], v[14]);
  v[11] = wu_add(v[11], v[15]);
  v[ 4] = wu_xor(v[4], v[8]);
  v[ 5] = wu_xor(v[5], v[9]);
  v[ 6] = wu_xor(v[6], v[10]);
  v[ 7] = wu_xor(v[7], v[11]);
  v[ 4] = wu_rot12(v[4]);
  v[ 5] = wu_rot12(v[5]);
  v[ 6] = wu_rot12(v[6]);
  v[ 7] = wu_rot12(v[7]);
  v[ 0] = wu_add(v[0], m[(ulong)FD_BLAKE3_MSG_SCHEDULE[r][1]]);
  v[ 1] = wu_add(v[1], m[(ulong)FD_BLAKE3_MSG_SCHEDULE[r][3]]);
  v[ 2] = wu_add(v[2], m[(ulong)FD_BLAKE3_MSG_SCHEDULE[r][5]]);
  v[ 3] = wu_add(v[3], m[(ulong)FD_BLAKE3_MSG_SCHEDULE[r][7]]);
  v[ 0] = wu_add(v[0], v[4]);
  v[ 1] = wu_add(v[1], v[5]);
  v[ 2] = wu_add(v[2], v[6]);
  v[ 3] = wu_add(v[3], v[7]);
  v[12] = wu_xor(v[12], v[0]);
  v[13] = wu_xor(v[13], v[1]);
  v[14] = wu_xor(v[14], v[2]);
  v[15] = wu_xor(v[15], v[3]);
  v[12] = wu_rot8(v[12]);
  v[13] = wu_rot8(v[13]);
  v[14] = wu_rot8(v[14]);
  v[15] = wu_rot8(v[15]);
  v[ 8] = wu_add(v[8], v[12]);
  v[ 9] = wu_add(v[9], v[13]);
  v[10] = wu_add(v[10], v[14]);
  v[11] = wu_add(v[11], v[15]);
  v[ 4] = wu_xor(v[4], v[8]);
  v[ 5] = wu_xor(v[5], v[9]);
  v[ 6] = wu_xor(v[6], v[10]);
  v[ 7] = wu_xor(v[7], v[11]);
  v[ 4] = wu_rot7(v[4]);
  v[ 5] = wu_rot7(v[5]);
  v[ 6] = wu_rot7(v[6]);
  v[ 7] = wu_rot7(v[7]);

  v[ 0] = wu_add(v[0], m[(ulong)FD_BLAKE3_MSG_SCHEDULE[r][8]]);
  v[ 1] = wu_add(v[1], m[(ulong)FD_BLAKE3_MSG_SCHEDULE[r][10]]);
  v[ 2] = wu_add(v[2], m[(ulong)FD_BLAKE3_MSG_SCHEDULE[r][12]]);
  v[ 3] = wu_add(v[3], m[(ulong)FD_BLAKE3_MSG_SCHEDULE[r][14]]);
  v[ 0] = wu_add(v[0], v[5]);
  v[ 1] = wu_add(v[1], v[6]);
  v[ 2] = wu_add(v[2], v[7]);
  v[ 3] = wu_add(v[3], v[4]);
  v[15] = wu_xor(v[15], v[0]);
  v[12] = wu_xor(v[12], v[1]);
  v[13] = wu_xor(v[13], v[2]);
  v[14] = wu_xor(v[14], v[3]);
  v[15] = wu_rot16(v[15]);
  v[12] = wu_rot16(v[12]);
  v[13] = wu_rot16(v[13]);
  v[14] = wu_rot16(v[14]);
  v[10] = wu_add(v[10], v[15]);
  v[11] = wu_add(v[11], v[12]);
  v[ 8] = wu_add(v[8], v[13]);
  v[ 9] = wu_add(v[9], v[14]);
  v[ 5] = wu_xor(v[5], v[10]);
  v[ 6] = wu_xor(v[6], v[11]);
  v[ 7] = wu_xor(v[7], v[8]);
  v[ 4] = wu_xor(v[4], v[9]);
  v[ 5] = wu_rot12(v[5]);
  v[ 6] = wu_rot12(v[6]);
  v[ 7] = wu_rot12(v[7]);
  v[ 4] = wu_rot12(v[4]);
  v[ 0] = wu_add(v[0], m[(ulong)FD_BLAKE3_MSG_SCHEDULE[r][9]]);
  v[ 1] = wu_add(v[1], m[(ulong)FD_BLAKE3_MSG_SCHEDULE[r][11]]);
  v[ 2] = wu_add(v[2], m[(ulong)FD_BLAKE3_MSG_SCHEDULE[r][13]]);
  v[ 3] = wu_add(v[3], m[(ulong)FD_BLAKE3_MSG_SCHEDULE[r][15]]);
  v[ 0] = wu_add(v[0], v[5]);
  v[ 1] = wu_add(v[1], v[6]);
  v[ 2] = wu_add(v[2], v[7]);
  v[ 3] = wu_add(v[3], v[4]);
  v[15] = wu_xor(v[15], v[0]);
  v[12] = wu_xor(v[12], v[1]);
  v[13] = wu_xor(v[13], v[2]);
  v[14] = wu_xor(v[14], v[3]);
  v[15] = wu_rot8(v[15]);
  v[12] = wu_rot8(v[12]);
  v[13] = wu_rot8(v[13]);
  v[14] = wu_rot8(v[14]);
  v[10] = wu_add(v[10], v[15]);
  v[11] = wu_add(v[11], v[12]);
  v[ 8] = wu_add(v[8], v[13]);
  v[ 9] = wu_add(v[9], v[14]);
  v[ 5] = wu_xor(v[5], v[10]);
  v[ 6] = wu_xor(v[6], v[11]);
  v[ 7] = wu_xor(v[7], v[8]);
  v[ 4] = wu_xor(v[4], v[9]);
  v[ 5] = wu_rot7(v[5]);
  v[ 6] = wu_rot7(v[6]);
  v[ 7] = wu_rot7(v[7]);
  v[ 4] = wu_rot7(v[4]);
}

void
fd_blake3_avx2_step8( fd_blake3_lanes_t * lanes,
                      ulong               steps,
                      uint                end_mask ) {
  wu_t const iv0    = wu_bcast( FD_BLAKE3_IV[0] );
  wu_t const iv1    = wu_bcast( FD_BLAKE3_IV[1] );
  wu_t const iv2    = wu_bcast( FD_BLAKE3_IV[2] );
  wu_t const iv3    = wu_bcast( FD_BLAKE3_IV[3] );
  wu_t const wu_64  = wu_bcast( FD_BLAKE3_BLOCK_SZ );
  wu_t const clr_cs = wu_bcast( ~FD_BLAKE3_FLAG_CHUNK_START );

  wu_t h0 = wu_ld( lanes->cv[0] ); wu_t h1 = wu_ld( lanes->cv[1] );
  wu_t h2 = wu_ld( lanes->cv[2] ); wu_t h3 = wu_ld( lanes->cv[3] );
  wu_t h4 = wu_ld( lanes->cv[4] ); wu_t h5 = wu_ld( lanes->cv[5] );
  wu_t h6 = wu_ld( lanes->cv[6] ); wu_t h7 = wu_ld( lanes->cv[7] );

  wu_t const ctr_lo = wu_ld( lanes->ctr_lo );
  wu_t const ctr_hi = wu_ld( lanes->ctr_hi );
  wu_t       flags  = wu_ld( lanes->flags  );

  /* Interior full 64-byte blocks (steps 0 .. steps-2) */

  ulong off = 0UL;
  for( ulong s=0UL; s<steps-1UL; s++ ) {
    uchar const * p0 = lanes->ptr[0] + off; uchar const * p1 = lanes->ptr[1] + off;
    uchar const * p2 = lanes->ptr[2] + off; uchar const * p3 = lanes->ptr[3] + off;
    uchar const * p4 = lanes->ptr[4] + off; uchar const * p5 = lanes->ptr[5] + off;
    uchar const * p6 = lanes->ptr[6] + off; uchar const * p7 = lanes->ptr[7] + off;
    off += FD_BLAKE3_BLOCK_SZ;

    wu_t m[16] = {
      wu_ldu( p0    ), wu_ldu( p1    ), wu_ldu( p2    ), wu_ldu( p3    ),
      wu_ldu( p4    ), wu_ldu( p5    ), wu_ldu( p6    ), wu_ldu( p7    ),
      wu_ldu( p0+32 ), wu_ldu( p1+32 ), wu_ldu( p2+32 ), wu_ldu( p3+32 ),
      wu_ldu( p4+32 ), wu_ldu( p5+32 ), wu_ldu( p6+32 ), wu_ldu( p7+32 ),
    };
    wu_transpose_8x8( m[0x0], m[0x1], m[0x2], m[0x3], m[0x4], m[0x5], m[0x6], m[0x7],
                      m[0x0], m[0x1], m[0x2], m[0x3], m[0x4], m[0x5], m[0x6], m[0x7] );
    wu_transpose_8x8( m[0x8], m[0x9], m[0xa], m[0xb], m[0xc], m[0xd], m[0xe], m[0xf],
                      m[0x8], m[0x9], m[0xa], m[0xb], m[0xc], m[0xd], m[0xe], m[0xf] );

    wu_t v[16] = {
      h0,     h1,     h2,    h3,
      h4,     h5,     h6,    h7,
      iv0,    iv1,    iv2,   iv3,
      ctr_lo, ctr_hi, wu_64, flags,
    };

    round_fn8( v, m, 0 );
    round_fn8( v, m, 1 );
    round_fn8( v, m, 2 );
    round_fn8( v, m, 3 );
    round_fn8( v, m, 4 );
    round_fn8( v, m, 5 );
    round_fn8( v, m, 6 );

    h0 = wu_xor( v[0], v[ 8] ); h1 = wu_xor( v[1], v[ 9] );
    h2 = wu_xor( v[2], v[10] ); h3 = wu_xor( v[3], v[11] );
    h4 = wu_xor( v[4], v[12] ); h5 = wu_xor( v[5], v[13] );
    h6 = wu_xor( v[6], v[14] ); h7 = wu_xor( v[7], v[15] );

    flags = wu_and( flags, clr_cs );
  }

  /* Final step (steps-1) */

  uchar const * s[8];
  wu_t blen;
  wu_t bflags;
  if( FD_LIKELY( (end_mask & 0xffU) == 0xffU ) ) {
    for( ulong k=0UL; k<8UL; k++ ) s[ k ] = lanes->tail_ptr[ k ];
    blen   = wu_ld( lanes->last_len );
    bflags = wu_or( flags, wu_ld( lanes->end_flags ) );
  } else {
    for( ulong k=0UL; k<8UL; k++ ) {
      uchar const * p = lanes->ptr[ k ] + off;
      lanes->ptr[ k ] = p + FD_BLAKE3_BLOCK_SZ;
      s[ k ] = (end_mask & (1U<<k)) ? lanes->tail_ptr[ k ] : p;
    }
    blen   = wu_64;
    bflags = flags;
    if( FD_LIKELY( end_mask & 0xffU ) ) {
      wc_t end_c = wc_unpack( (int)(end_mask & 0xffU) );
      blen   = wu_if( end_c, wu_ld( lanes->last_len ), wu_64 );
      bflags = wu_if( end_c, wu_or( flags, wu_ld( lanes->end_flags ) ), flags );
    }
    wu_st( lanes->flags, wu_and( flags, clr_cs ) );
  }

  wu_t m[16] = {
    wu_ldu( s[0]    ), wu_ldu( s[1]    ), wu_ldu( s[2]    ), wu_ldu( s[3]    ),
    wu_ldu( s[4]    ), wu_ldu( s[5]    ), wu_ldu( s[6]    ), wu_ldu( s[7]    ),
    wu_ldu( s[0]+32 ), wu_ldu( s[1]+32 ), wu_ldu( s[2]+32 ), wu_ldu( s[3]+32 ),
    wu_ldu( s[4]+32 ), wu_ldu( s[5]+32 ), wu_ldu( s[6]+32 ), wu_ldu( s[7]+32 ),
  };
  wu_transpose_8x8( m[0x0], m[0x1], m[0x2], m[0x3], m[0x4], m[0x5], m[0x6], m[0x7],
                    m[0x0], m[0x1], m[0x2], m[0x3], m[0x4], m[0x5], m[0x6], m[0x7] );
  wu_transpose_8x8( m[0x8], m[0x9], m[0xa], m[0xb], m[0xc], m[0xd], m[0xe], m[0xf],
                    m[0x8], m[0x9], m[0xa], m[0xb], m[0xc], m[0xd], m[0xe], m[0xf] );

  wu_t v[16] = {
    h0,     h1,     h2,   h3,
    h4,     h5,     h6,   h7,
    iv0,    iv1,    iv2,  iv3,
    ctr_lo, ctr_hi, blen, bflags,
  };

  round_fn8( v, m, 0 );
  round_fn8( v, m, 1 );
  round_fn8( v, m, 2 );
  round_fn8( v, m, 3 );
  round_fn8( v, m, 4 );
  round_fn8( v, m, 5 );
  round_fn8( v, m, 6 );

  wu_st( lanes->cv[0], wu_xor( v[0], v[ 8] ) );
  wu_st( lanes->cv[1], wu_xor( v[1], v[ 9] ) );
  wu_st( lanes->cv[2], wu_xor( v[2], v[10] ) );
  wu_st( lanes->cv[3], wu_xor( v[3], v[11] ) );
  wu_st( lanes->cv[4], wu_xor( v[4], v[12] ) );
  wu_st( lanes->cv[5], wu_xor( v[5], v[13] ) );
  wu_st( lanes->cv[6], wu_xor( v[6], v[14] ) );
  wu_st( lanes->cv[7], wu_xor( v[7], v[15] ) );
}

void
fd_blake3_avx2_xof2048( uint const * FD_RESTRICT root_cv,
                        uint const * FD_RESTRICT root_msg,
                        uint                     block_len,
                        uint                     flags,
                        uchar * FD_RESTRICT      out,
                        ushort * FD_RESTRICT     acc,
                        int                      sub ) {
  wu_t m[16];
  for( ulong j=0UL; j<16UL; j++ ) m[ j ] = wu_bcast( root_msg[ j ] );

  wu_t const h0 = wu_bcast( root_cv[0] ); wu_t const h1 = wu_bcast( root_cv[1] );
  wu_t const h2 = wu_bcast( root_cv[2] ); wu_t const h3 = wu_bcast( root_cv[3] );
  wu_t const h4 = wu_bcast( root_cv[4] ); wu_t const h5 = wu_bcast( root_cv[5] );
  wu_t const h6 = wu_bcast( root_cv[6] ); wu_t const h7 = wu_bcast( root_cv[7] );

  wu_t const iv0     = wu_bcast( FD_BLAKE3_IV[0] );
  wu_t const iv1     = wu_bcast( FD_BLAKE3_IV[1] );
  wu_t const iv2     = wu_bcast( FD_BLAKE3_IV[2] );
  wu_t const iv3     = wu_bcast( FD_BLAKE3_IV[3] );
  wu_t const ctr_hi  = wu_zero();
  wu_t const blen_v  = wu_bcast( block_len );
  wu_t const flags_v = wu_bcast( flags );

  wu_t ctr_lo = wu( 0, 1, 2, 3, 4, 5, 6, 7 );

  for( ulong wave=0UL; wave<4UL; wave++ ) {
    wu_t v[16] = {
      h0,     h1,     h2,     h3,
      h4,     h5,     h6,     h7,
      iv0,    iv1,    iv2,    iv3,
      ctr_lo, ctr_hi, blen_v, flags_v,
    };

    round_fn8( v, m, 0 );
    round_fn8( v, m, 1 );
    round_fn8( v, m, 2 );
    round_fn8( v, m, 3 );
    round_fn8( v, m, 4 );
    round_fn8( v, m, 5 );
    round_fn8( v, m, 6 );

    wu_t lo[8];
    wu_t hi[8];
    wu_transpose_8x8(
      wu_xor( v[0], v[ 8] ), wu_xor( v[1], v[ 9] ), wu_xor( v[2], v[10] ), wu_xor( v[3], v[11] ),
      wu_xor( v[4], v[12] ), wu_xor( v[5], v[13] ), wu_xor( v[6], v[14] ), wu_xor( v[7], v[15] ),
      lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7] );
    wu_transpose_8x8(
      wu_xor( h0,   v[ 8] ), wu_xor( h1,   v[ 9] ), wu_xor( h2,   v[10] ), wu_xor( h3,   v[11] ),
      wu_xor( h4,   v[12] ), wu_xor( h5,   v[13] ), wu_xor( h6,   v[14] ), wu_xor( h7,   v[15] ),
      hi[0], hi[1], hi[2], hi[3], hi[4], hi[5], hi[6], hi[7] );

    if( out ) {
      uchar * p = out + wave*512UL;
      for( ulong k=0UL; k<8UL; k++ ) {
        wu_stu( p + k*64UL,      lo[ k ] );
        wu_stu( p + k*64UL + 32, hi[ k ] );
      }
    }
    if( acc ) {
      ushort * a = acc + wave*256UL;
      if( sub ) {
        for( ulong k=0UL; k<8UL; k++ ) {
          wh_st( a + k*32UL,      wh_sub( wh_ld( a + k*32UL      ), lo[ k ] ) );
          wh_st( a + k*32UL + 16, wh_sub( wh_ld( a + k*32UL + 16 ), hi[ k ] ) );
        }
      } else {
        for( ulong k=0UL; k<8UL; k++ ) {
          wh_st( a + k*32UL,      wh_add( wh_ld( a + k*32UL      ), lo[ k ] ) );
          wh_st( a + k*32UL + 16, wh_add( wh_ld( a + k*32UL + 16 ), hi[ k ] ) );
        }
      }
    }

    ctr_lo = wu_add( ctr_lo, wu_bcast( 8U ) );
  }
}

void
fd_blake3_avx2_xof2048_acc8( uint const               cv       [ 8 ][ FD_BLAKE3_PARA_MAX ],
                             uchar const              msg      [ 8 ][ FD_BLAKE3_BLOCK_SZ ],
                             uint const * FD_RESTRICT block_len,
                             uint const * FD_RESTRICT flags,
                             ushort * FD_RESTRICT     acc,
                             uint                     sub_mask ) {
  wu_t m[16] = {
    wu_ldu( msg[0]    ), wu_ldu( msg[1]    ), wu_ldu( msg[2]    ), wu_ldu( msg[3]    ),
    wu_ldu( msg[4]    ), wu_ldu( msg[5]    ), wu_ldu( msg[6]    ), wu_ldu( msg[7]    ),
    wu_ldu( msg[0]+32 ), wu_ldu( msg[1]+32 ), wu_ldu( msg[2]+32 ), wu_ldu( msg[3]+32 ),
    wu_ldu( msg[4]+32 ), wu_ldu( msg[5]+32 ), wu_ldu( msg[6]+32 ), wu_ldu( msg[7]+32 ),
  };
  wu_transpose_8x8( m[0x0], m[0x1], m[0x2], m[0x3], m[0x4], m[0x5], m[0x6], m[0x7],
                    m[0x0], m[0x1], m[0x2], m[0x3], m[0x4], m[0x5], m[0x6], m[0x7] );
  wu_transpose_8x8( m[0x8], m[0x9], m[0xa], m[0xb], m[0xc], m[0xd], m[0xe], m[0xf],
                    m[0x8], m[0x9], m[0xa], m[0xb], m[0xc], m[0xd], m[0xe], m[0xf] );

  wu_t const h0 = wu_ld( cv[0] ); wu_t const h1 = wu_ld( cv[1] );
  wu_t const h2 = wu_ld( cv[2] ); wu_t const h3 = wu_ld( cv[3] );
  wu_t const h4 = wu_ld( cv[4] ); wu_t const h5 = wu_ld( cv[5] );
  wu_t const h6 = wu_ld( cv[6] ); wu_t const h7 = wu_ld( cv[7] );

  wu_t const iv0     = wu_bcast( FD_BLAKE3_IV[0] );
  wu_t const iv1     = wu_bcast( FD_BLAKE3_IV[1] );
  wu_t const iv2     = wu_bcast( FD_BLAKE3_IV[2] );
  wu_t const iv3     = wu_bcast( FD_BLAKE3_IV[3] );
  wu_t const ctr_hi  = wu_zero();
  wu_t const blen_v  = wu_ld( block_len );
  wu_t const flags_v = wu_ld( flags );

  sub_mask &= 0xffU;
  int        all_sub = (sub_mask == 0xffU);
  int        mixed   = (sub_mask != 0U) && !all_sub;
  wh_t const neg_v   = mixed ? wc_unpack( (int)sub_mask ) : wh_zero();

  for( uint ctr=0U; ctr<32U; ctr++ ) {
    wu_t v[16] = {
      h0,              h1,     h2,     h3,
      h4,              h5,     h6,     h7,
      iv0,             iv1,    iv2,    iv3,
      wu_bcast( ctr ), ctr_hi, blen_v, flags_v,
    };

    round_fn8( v, m, 0 );
    round_fn8( v, m, 1 );
    round_fn8( v, m, 2 );
    round_fn8( v, m, 3 );
    round_fn8( v, m, 4 );
    round_fn8( v, m, 5 );
    round_fn8( v, m, 6 );

    wu_t d0 = wu_xor( v[0], v[ 8] ); wu_t d1 = wu_xor( v[1], v[ 9] );
    wu_t d2 = wu_xor( v[2], v[10] ); wu_t d3 = wu_xor( v[3], v[11] );
    wu_t d4 = wu_xor( v[4], v[12] ); wu_t d5 = wu_xor( v[5], v[13] );
    wu_t d6 = wu_xor( v[6], v[14] ); wu_t d7 = wu_xor( v[7], v[15] );
    wu_t d8 = wu_xor( h0,   v[ 8] ); wu_t d9 = wu_xor( h1,   v[ 9] );
    wu_t dA = wu_xor( h2,   v[10] ); wu_t dB = wu_xor( h3,   v[11] );
    wu_t dC = wu_xor( h4,   v[12] ); wu_t dD = wu_xor( h5,   v[13] );
    wu_t dE = wu_xor( h6,   v[14] ); wu_t dF = wu_xor( h7,   v[15] );

    if( FD_UNLIKELY( mixed ) ) {
      d0 = wh_sub( wh_xor( d0, neg_v ), neg_v ); d1 = wh_sub( wh_xor( d1, neg_v ), neg_v );
      d2 = wh_sub( wh_xor( d2, neg_v ), neg_v ); d3 = wh_sub( wh_xor( d3, neg_v ), neg_v );
      d4 = wh_sub( wh_xor( d4, neg_v ), neg_v ); d5 = wh_sub( wh_xor( d5, neg_v ), neg_v );
      d6 = wh_sub( wh_xor( d6, neg_v ), neg_v ); d7 = wh_sub( wh_xor( d7, neg_v ), neg_v );
      d8 = wh_sub( wh_xor( d8, neg_v ), neg_v ); d9 = wh_sub( wh_xor( d9, neg_v ), neg_v );
      dA = wh_sub( wh_xor( dA, neg_v ), neg_v ); dB = wh_sub( wh_xor( dB, neg_v ), neg_v );
      dC = wh_sub( wh_xor( dC, neg_v ), neg_v ); dD = wh_sub( wh_xor( dD, neg_v ), neg_v );
      dE = wh_sub( wh_xor( dE, neg_v ), neg_v ); dF = wh_sub( wh_xor( dF, neg_v ), neg_v );
    }

    wu_t l0, l1, l2, l3, l4, l5, l6, l7;
    wu_t r0, r1, r2, r3, r4, r5, r6, r7;
    wu_transpose_8x8( d0, d1, d2, d3, d4, d5, d6, d7, l0, l1, l2, l3, l4, l5, l6, l7 );
    wu_transpose_8x8( d8, d9, dA, dB, dC, dD, dE, dF, r0, r1, r2, r3, r4, r5, r6, r7 );

    wh_t sl = wh_add( wh_add( wh_add( l0, l1 ), wh_add( l2, l3 ) ),
                      wh_add( wh_add( l4, l5 ), wh_add( l6, l7 ) ) );
    wh_t sh = wh_add( wh_add( wh_add( r0, r1 ), wh_add( r2, r3 ) ),
                      wh_add( wh_add( r4, r5 ), wh_add( r6, r7 ) ) );

    ushort * a = acc + ((ulong)ctr << 5);
    if( all_sub ) {
      wh_st( a,      wh_sub( wh_ld( a      ), sl ) );
      wh_st( a + 16, wh_sub( wh_ld( a + 16 ), sh ) );
    } else {
      wh_st( a,      wh_add( wh_ld( a      ), sl ) );
      wh_st( a + 16, wh_add( wh_ld( a + 16 ), sh ) );
    }
  }
}
