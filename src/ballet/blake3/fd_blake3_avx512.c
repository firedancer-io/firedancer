// Source originally from https://github.com/BLAKE3-team/BLAKE3
// From commit: c0ea395cf91d242f078c23d5f8d87eb9dd5f7b78

#include "fd_blake3_private.h"
#include "../../util/simd/fd_avx512.h"

static inline __attribute__((always_inline)) void
round_fn16( wwu_t v[16],
            wwu_t m[16],
            ulong r ) {
  v[0x0] = wwu_add(v[0x0], m[(size_t)FD_BLAKE3_MSG_SCHEDULE[r][0]]);
  v[0x1] = wwu_add(v[0x1], m[(size_t)FD_BLAKE3_MSG_SCHEDULE[r][2]]);
  v[0x2] = wwu_add(v[0x2], m[(size_t)FD_BLAKE3_MSG_SCHEDULE[r][4]]);
  v[0x3] = wwu_add(v[0x3], m[(size_t)FD_BLAKE3_MSG_SCHEDULE[r][6]]);
  v[0x0] = wwu_add(v[0x0], v[0x4]);
  v[0x1] = wwu_add(v[0x1], v[0x5]);
  v[0x2] = wwu_add(v[0x2], v[0x6]);
  v[0x3] = wwu_add(v[0x3], v[0x7]);
  v[0xc] = wwu_xor(v[0xc], v[0x0]);
  v[0xd] = wwu_xor(v[0xd], v[0x1]);
  v[0xe] = wwu_xor(v[0xe], v[0x2]);
  v[0xf] = wwu_xor(v[0xf], v[0x3]);
  v[0xc] = wwu_ror(v[0xc], 16);
  v[0xd] = wwu_ror(v[0xd], 16);
  v[0xe] = wwu_ror(v[0xe], 16);
  v[0xf] = wwu_ror(v[0xf], 16);
  v[0x8] = wwu_add(v[0x8], v[0xc]);
  v[0x9] = wwu_add(v[0x9], v[0xd]);
  v[0xa] = wwu_add(v[0xa], v[0xe]);
  v[0xb] = wwu_add(v[0xb], v[0xf]);
  v[0x4] = wwu_xor(v[0x4], v[0x8]);
  v[0x5] = wwu_xor(v[0x5], v[0x9]);
  v[0x6] = wwu_xor(v[0x6], v[0xa]);
  v[0x7] = wwu_xor(v[0x7], v[0xb]);
  v[0x4] = wwu_ror(v[0x4], 12);
  v[0x5] = wwu_ror(v[0x5], 12);
  v[0x6] = wwu_ror(v[0x6], 12);
  v[0x7] = wwu_ror(v[0x7], 12);
  v[0x0] = wwu_add(v[0x0], m[(size_t)FD_BLAKE3_MSG_SCHEDULE[r][1]]);
  v[0x1] = wwu_add(v[0x1], m[(size_t)FD_BLAKE3_MSG_SCHEDULE[r][3]]);
  v[0x2] = wwu_add(v[0x2], m[(size_t)FD_BLAKE3_MSG_SCHEDULE[r][5]]);
  v[0x3] = wwu_add(v[0x3], m[(size_t)FD_BLAKE3_MSG_SCHEDULE[r][7]]);
  v[0x0] = wwu_add(v[0x0], v[0x4]);
  v[0x1] = wwu_add(v[0x1], v[0x5]);
  v[0x2] = wwu_add(v[0x2], v[0x6]);
  v[0x3] = wwu_add(v[0x3], v[0x7]);
  v[0xc] = wwu_xor(v[0xc], v[0x0]);
  v[0xd] = wwu_xor(v[0xd], v[0x1]);
  v[0xe] = wwu_xor(v[0xe], v[0x2]);
  v[0xf] = wwu_xor(v[0xf], v[0x3]);
  v[0xc] = wwu_ror(v[0xc], 8);
  v[0xd] = wwu_ror(v[0xd], 8);
  v[0xe] = wwu_ror(v[0xe], 8);
  v[0xf] = wwu_ror(v[0xf], 8);
  v[0x8] = wwu_add(v[0x8], v[0xc]);
  v[0x9] = wwu_add(v[0x9], v[0xd]);
  v[0xa] = wwu_add(v[0xa], v[0xe]);
  v[0xb] = wwu_add(v[0xb], v[0xf]);
  v[0x4] = wwu_xor(v[0x4], v[0x8]);
  v[0x5] = wwu_xor(v[0x5], v[0x9]);
  v[0x6] = wwu_xor(v[0x6], v[0xa]);
  v[0x7] = wwu_xor(v[0x7], v[0xb]);
  v[0x4] = wwu_ror(v[0x4], 7);
  v[0x5] = wwu_ror(v[0x5], 7);
  v[0x6] = wwu_ror(v[0x6], 7);
  v[0x7] = wwu_ror(v[0x7], 7);

  v[0x0] = wwu_add(v[0x0], m[(size_t)FD_BLAKE3_MSG_SCHEDULE[r][8]]);
  v[0x1] = wwu_add(v[0x1], m[(size_t)FD_BLAKE3_MSG_SCHEDULE[r][10]]);
  v[0x2] = wwu_add(v[0x2], m[(size_t)FD_BLAKE3_MSG_SCHEDULE[r][12]]);
  v[0x3] = wwu_add(v[0x3], m[(size_t)FD_BLAKE3_MSG_SCHEDULE[r][14]]);
  v[0x0] = wwu_add(v[0x0], v[0x5]);
  v[0x1] = wwu_add(v[0x1], v[0x6]);
  v[0x2] = wwu_add(v[0x2], v[0x7]);
  v[0x3] = wwu_add(v[0x3], v[0x4]);
  v[0xf] = wwu_xor(v[0xf], v[0x0]);
  v[0xc] = wwu_xor(v[0xc], v[0x1]);
  v[0xd] = wwu_xor(v[0xd], v[0x2]);
  v[0xe] = wwu_xor(v[0xe], v[0x3]);
  v[0xf] = wwu_ror(v[0xf], 16);
  v[0xc] = wwu_ror(v[0xc], 16);
  v[0xd] = wwu_ror(v[0xd], 16);
  v[0xe] = wwu_ror(v[0xe], 16);
  v[0xa] = wwu_add(v[0xa], v[0xf]);
  v[0xb] = wwu_add(v[0xb], v[0xc]);
  v[0x8] = wwu_add(v[0x8], v[0xd]);
  v[0x9] = wwu_add(v[0x9], v[0xe]);
  v[0x5] = wwu_xor(v[0x5], v[0xa]);
  v[0x6] = wwu_xor(v[0x6], v[0xb]);
  v[0x7] = wwu_xor(v[0x7], v[0x8]);
  v[0x4] = wwu_xor(v[0x4], v[0x9]);
  v[0x5] = wwu_ror(v[0x5], 12);
  v[0x6] = wwu_ror(v[0x6], 12);
  v[0x7] = wwu_ror(v[0x7], 12);
  v[0x4] = wwu_ror(v[0x4], 12);
  v[0x0] = wwu_add(v[0x0], m[(size_t)FD_BLAKE3_MSG_SCHEDULE[r][9]]);
  v[0x1] = wwu_add(v[0x1], m[(size_t)FD_BLAKE3_MSG_SCHEDULE[r][11]]);
  v[0x2] = wwu_add(v[0x2], m[(size_t)FD_BLAKE3_MSG_SCHEDULE[r][13]]);
  v[0x3] = wwu_add(v[0x3], m[(size_t)FD_BLAKE3_MSG_SCHEDULE[r][15]]);
  v[0x0] = wwu_add(v[0x0], v[0x5]);
  v[0x1] = wwu_add(v[0x1], v[0x6]);
  v[0x2] = wwu_add(v[0x2], v[0x7]);
  v[0x3] = wwu_add(v[0x3], v[0x4]);
  v[0xf] = wwu_xor(v[0xf], v[0x0]);
  v[0xc] = wwu_xor(v[0xc], v[0x1]);
  v[0xd] = wwu_xor(v[0xd], v[0x2]);
  v[0xe] = wwu_xor(v[0xe], v[0x3]);
  v[0xf] = wwu_ror(v[0xf], 8);
  v[0xc] = wwu_ror(v[0xc], 8);
  v[0xd] = wwu_ror(v[0xd], 8);
  v[0xe] = wwu_ror(v[0xe], 8);
  v[0xa] = wwu_add(v[0xa], v[0xf]);
  v[0xb] = wwu_add(v[0xb], v[0xc]);
  v[0x8] = wwu_add(v[0x8], v[0xd]);
  v[0x9] = wwu_add(v[0x9], v[0xe]);
  v[0x5] = wwu_xor(v[0x5], v[0xa]);
  v[0x6] = wwu_xor(v[0x6], v[0xb]);
  v[0x7] = wwu_xor(v[0x7], v[0x8]);
  v[0x4] = wwu_xor(v[0x4], v[0x9]);
  v[0x5] = wwu_ror(v[0x5], 7);
  v[0x6] = wwu_ror(v[0x6], 7);
  v[0x7] = wwu_ror(v[0x7], 7);
  v[0x4] = wwu_ror(v[0x4], 7);
}

void
fd_blake3_avx512_step16( fd_blake3_lanes_t * lanes,
                         ulong               steps,
                         uint                end_mask ) {
  wwu_t h0 = wwu_ld( lanes->cv[0] ); wwu_t h1 = wwu_ld( lanes->cv[1] );
  wwu_t h2 = wwu_ld( lanes->cv[2] ); wwu_t h3 = wwu_ld( lanes->cv[3] );
  wwu_t h4 = wwu_ld( lanes->cv[4] ); wwu_t h5 = wwu_ld( lanes->cv[5] );
  wwu_t h6 = wwu_ld( lanes->cv[6] ); wwu_t h7 = wwu_ld( lanes->cv[7] );

  wwu_t flags = wwu_ld( lanes->flags );

  /* Interior full 64-byte blocks (steps 0 .. steps-2) */

  ulong off = 0UL;
  for( ulong s=0UL; s<steps-1UL; s++ ) {
    wwu_t m[16];
    m[0x0] = wwu_ldu( lanes->ptr[0x0] + off ); m[0x1] = wwu_ldu( lanes->ptr[0x1] + off );
    m[0x2] = wwu_ldu( lanes->ptr[0x2] + off ); m[0x3] = wwu_ldu( lanes->ptr[0x3] + off );
    m[0x4] = wwu_ldu( lanes->ptr[0x4] + off ); m[0x5] = wwu_ldu( lanes->ptr[0x5] + off );
    m[0x6] = wwu_ldu( lanes->ptr[0x6] + off ); m[0x7] = wwu_ldu( lanes->ptr[0x7] + off );
    m[0x8] = wwu_ldu( lanes->ptr[0x8] + off ); m[0x9] = wwu_ldu( lanes->ptr[0x9] + off );
    m[0xa] = wwu_ldu( lanes->ptr[0xa] + off ); m[0xb] = wwu_ldu( lanes->ptr[0xb] + off );
    m[0xc] = wwu_ldu( lanes->ptr[0xc] + off ); m[0xd] = wwu_ldu( lanes->ptr[0xd] + off );
    m[0xe] = wwu_ldu( lanes->ptr[0xe] + off ); m[0xf] = wwu_ldu( lanes->ptr[0xf] + off );
    off += FD_BLAKE3_BLOCK_SZ;

    wwu_transpose_16x16( m[0x0], m[0x1], m[0x2], m[0x3], m[0x4], m[0x5], m[0x6], m[0x7],
                         m[0x8], m[0x9], m[0xa], m[0xb], m[0xc], m[0xd], m[0xe], m[0xf],
                         m[0x0], m[0x1], m[0x2], m[0x3], m[0x4], m[0x5], m[0x6], m[0x7],
                         m[0x8], m[0x9], m[0xa], m[0xb], m[0xc], m[0xd], m[0xe], m[0xf] );

    wwu_t v[16] = {
      h0, h1, h2, h3,
      h4, h5, h6, h7,
      wwu_bcast( FD_BLAKE3_IV[0] ), wwu_bcast( FD_BLAKE3_IV[1] ),
      wwu_bcast( FD_BLAKE3_IV[2] ), wwu_bcast( FD_BLAKE3_IV[3] ),
      wwu_ld( lanes->ctr_lo ), wwu_ld( lanes->ctr_hi ),
      wwu_bcast( FD_BLAKE3_BLOCK_SZ ), flags,
    };

    round_fn16( v, m, 0 );
    round_fn16( v, m, 1 );
    round_fn16( v, m, 2 );
    round_fn16( v, m, 3 );
    round_fn16( v, m, 4 );
    round_fn16( v, m, 5 );
    round_fn16( v, m, 6 );

    h0 = wwu_xor( v[0x0], v[0x8] ); h1 = wwu_xor( v[0x1], v[0x9] );
    h2 = wwu_xor( v[0x2], v[0xa] ); h3 = wwu_xor( v[0x3], v[0xb] );
    h4 = wwu_xor( v[0x4], v[0xc] ); h5 = wwu_xor( v[0x5], v[0xd] );
    h6 = wwu_xor( v[0x6], v[0xe] ); h7 = wwu_xor( v[0x7], v[0xf] );

    flags = wwu_and( flags, wwu_bcast( ~FD_BLAKE3_FLAG_CHUNK_START ) );
  }

  /* Final step (steps-1): apply tail_ptr, last_len, and end_flags to
     lanes marked in end_mask.  When all 16 lanes complete together,
     skip ptr/flags writeback and lane masking. */

  uchar const * s[16];
  wwu_t blen;
  wwu_t bflags;
  if( FD_LIKELY( end_mask == 0xffffU ) ) {
    for( ulong k=0UL; k<16UL; k++ ) s[ k ] = lanes->tail_ptr[ k ];
    blen   = wwu_ld( lanes->last_len );
    bflags = wwu_or( flags, wwu_ld( lanes->end_flags ) );
  } else {
    for( ulong k=0UL; k<16UL; k++ ) {
      uchar const * p = lanes->ptr[ k ] + off;
      lanes->ptr[ k ] = p + FD_BLAKE3_BLOCK_SZ;
      s[ k ] = (end_mask & (1U<<k)) ? lanes->tail_ptr[ k ] : p;
    }
    wwu_t const wwu_64 = wwu_bcast( FD_BLAKE3_BLOCK_SZ );
    blen   = wwu_64;
    bflags = flags;
    if( FD_LIKELY( end_mask ) ) {
      blen   = wwu_if( end_mask, wwu_ld( lanes->last_len ), wwu_64 );
      bflags = wwu_if( end_mask, wwu_or( flags, wwu_ld( lanes->end_flags ) ), flags );
    }
    wwu_st( lanes->flags, wwu_and( flags, wwu_bcast( ~FD_BLAKE3_FLAG_CHUNK_START ) ) );
  }

  wwu_t m[16];
  m[0x0] = wwu_ldu( s[0x0] ); m[0x1] = wwu_ldu( s[0x1] );
  m[0x2] = wwu_ldu( s[0x2] ); m[0x3] = wwu_ldu( s[0x3] );
  m[0x4] = wwu_ldu( s[0x4] ); m[0x5] = wwu_ldu( s[0x5] );
  m[0x6] = wwu_ldu( s[0x6] ); m[0x7] = wwu_ldu( s[0x7] );
  m[0x8] = wwu_ldu( s[0x8] ); m[0x9] = wwu_ldu( s[0x9] );
  m[0xa] = wwu_ldu( s[0xa] ); m[0xb] = wwu_ldu( s[0xb] );
  m[0xc] = wwu_ldu( s[0xc] ); m[0xd] = wwu_ldu( s[0xd] );
  m[0xe] = wwu_ldu( s[0xe] ); m[0xf] = wwu_ldu( s[0xf] );

  wwu_transpose_16x16( m[0x0], m[0x1], m[0x2], m[0x3], m[0x4], m[0x5], m[0x6], m[0x7],
                       m[0x8], m[0x9], m[0xa], m[0xb], m[0xc], m[0xd], m[0xe], m[0xf],
                       m[0x0], m[0x1], m[0x2], m[0x3], m[0x4], m[0x5], m[0x6], m[0x7],
                       m[0x8], m[0x9], m[0xa], m[0xb], m[0xc], m[0xd], m[0xe], m[0xf] );

  wwu_t v[16] = {
    h0, h1, h2, h3,
    h4, h5, h6, h7,
    wwu_bcast( FD_BLAKE3_IV[0] ), wwu_bcast( FD_BLAKE3_IV[1] ),
    wwu_bcast( FD_BLAKE3_IV[2] ), wwu_bcast( FD_BLAKE3_IV[3] ),
    wwu_ld( lanes->ctr_lo ), wwu_ld( lanes->ctr_hi ),
    blen, bflags,
  };

  round_fn16( v, m, 0 );
  round_fn16( v, m, 1 );
  round_fn16( v, m, 2 );
  round_fn16( v, m, 3 );
  round_fn16( v, m, 4 );
  round_fn16( v, m, 5 );
  round_fn16( v, m, 6 );

  wwu_st( lanes->cv[0], wwu_xor( v[0x0], v[0x8] ) );
  wwu_st( lanes->cv[1], wwu_xor( v[0x1], v[0x9] ) );
  wwu_st( lanes->cv[2], wwu_xor( v[0x2], v[0xa] ) );
  wwu_st( lanes->cv[3], wwu_xor( v[0x3], v[0xb] ) );
  wwu_st( lanes->cv[4], wwu_xor( v[0x4], v[0xc] ) );
  wwu_st( lanes->cv[5], wwu_xor( v[0x5], v[0xd] ) );
  wwu_st( lanes->cv[6], wwu_xor( v[0x6], v[0xe] ) );
  wwu_st( lanes->cv[7], wwu_xor( v[0x7], v[0xf] ) );
}

static void __attribute__((noinline))
xof2048_wave( uint const * FD_RESTRICT root_cv,
              uint const * FD_RESTRICT root_msg,
              uint                     block_len,
              uint                     flags,
              uint                     ctr0,
              uchar * FD_RESTRICT      out,
              ushort * FD_RESTRICT     acc,
              int                      sub ) {
  wwu_t m[16];
  for( ulong j=0UL; j<16UL; j++ ) m[ j ] = wwu_bcast( root_msg[ j ] );

  wwu_t const h0 = wwu_bcast( root_cv[0] ); wwu_t const h1 = wwu_bcast( root_cv[1] );
  wwu_t const h2 = wwu_bcast( root_cv[2] ); wwu_t const h3 = wwu_bcast( root_cv[3] );
  wwu_t const h4 = wwu_bcast( root_cv[4] ); wwu_t const h5 = wwu_bcast( root_cv[5] );
  wwu_t const h6 = wwu_bcast( root_cv[6] ); wwu_t const h7 = wwu_bcast( root_cv[7] );

  wwu_t ctr_lo = wwu_add( wwu_bcast( ctr0 ),
                          wwu( 0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7,
                               0x8, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf ) );

  wwu_t v[16] = {
    h0,                           h1,                           h2,                           h3,
    h4,                           h5,                           h6,                           h7,
    wwu_bcast( FD_BLAKE3_IV[0] ), wwu_bcast( FD_BLAKE3_IV[1] ), wwu_bcast( FD_BLAKE3_IV[2] ), wwu_bcast( FD_BLAKE3_IV[3] ),
    ctr_lo,                       wwu_zero(),                   wwu_bcast( block_len ),       wwu_bcast( flags ),
  };

  round_fn16( v, m, 0 );
  round_fn16( v, m, 1 );
  round_fn16( v, m, 2 );
  round_fn16( v, m, 3 );
  round_fn16( v, m, 4 );
  round_fn16( v, m, 5 );
  round_fn16( v, m, 6 );

  wwu_t o0, o1, o2, o3, o4, o5, o6, o7, o8, o9, oA, oB, oC, oD, oE, oF;
  wwu_transpose_16x16(
    wwu_xor( v[0x0], v[0x8] ), wwu_xor( v[0x1], v[0x9] ), wwu_xor( v[0x2], v[0xa] ), wwu_xor( v[0x3], v[0xb] ),
    wwu_xor( v[0x4], v[0xc] ), wwu_xor( v[0x5], v[0xd] ), wwu_xor( v[0x6], v[0xe] ), wwu_xor( v[0x7], v[0xf] ),
    wwu_xor( h0,     v[0x8] ), wwu_xor( h1,     v[0x9] ), wwu_xor( h2,     v[0xa] ), wwu_xor( h3,     v[0xb] ),
    wwu_xor( h4,     v[0xc] ), wwu_xor( h5,     v[0xd] ), wwu_xor( h6,     v[0xe] ), wwu_xor( h7,     v[0xf] ),
    o0, o1, o2, o3, o4, o5, o6, o7, o8, o9, oA, oB, oC, oD, oE, oF );

  if( out ) {
    wwu_stu( out + 0x000UL, o0 ); wwu_stu( out + 0x040UL, o1 ); wwu_stu( out + 0x080UL, o2 ); wwu_stu( out + 0x0c0UL, o3 );
    wwu_stu( out + 0x100UL, o4 ); wwu_stu( out + 0x140UL, o5 ); wwu_stu( out + 0x180UL, o6 ); wwu_stu( out + 0x1c0UL, o7 );
    wwu_stu( out + 0x200UL, o8 ); wwu_stu( out + 0x240UL, o9 ); wwu_stu( out + 0x280UL, oA ); wwu_stu( out + 0x2c0UL, oB );
    wwu_stu( out + 0x300UL, oC ); wwu_stu( out + 0x340UL, oD ); wwu_stu( out + 0x380UL, oE ); wwu_stu( out + 0x3c0UL, oF );
  }
  if( acc ) {
    if( sub ) {
      wwh_st( acc + 0x000UL, wwh_sub( wwh_ld( acc + 0x000UL ), o0 ) ); wwh_st( acc + 0x020UL, wwh_sub( wwh_ld( acc + 0x020UL ), o1 ) );
      wwh_st( acc + 0x040UL, wwh_sub( wwh_ld( acc + 0x040UL ), o2 ) ); wwh_st( acc + 0x060UL, wwh_sub( wwh_ld( acc + 0x060UL ), o3 ) );
      wwh_st( acc + 0x080UL, wwh_sub( wwh_ld( acc + 0x080UL ), o4 ) ); wwh_st( acc + 0x0a0UL, wwh_sub( wwh_ld( acc + 0x0a0UL ), o5 ) );
      wwh_st( acc + 0x0c0UL, wwh_sub( wwh_ld( acc + 0x0c0UL ), o6 ) ); wwh_st( acc + 0x0e0UL, wwh_sub( wwh_ld( acc + 0x0e0UL ), o7 ) );
      wwh_st( acc + 0x100UL, wwh_sub( wwh_ld( acc + 0x100UL ), o8 ) ); wwh_st( acc + 0x120UL, wwh_sub( wwh_ld( acc + 0x120UL ), o9 ) );
      wwh_st( acc + 0x140UL, wwh_sub( wwh_ld( acc + 0x140UL ), oA ) ); wwh_st( acc + 0x160UL, wwh_sub( wwh_ld( acc + 0x160UL ), oB ) );
      wwh_st( acc + 0x180UL, wwh_sub( wwh_ld( acc + 0x180UL ), oC ) ); wwh_st( acc + 0x1a0UL, wwh_sub( wwh_ld( acc + 0x1a0UL ), oD ) );
      wwh_st( acc + 0x1c0UL, wwh_sub( wwh_ld( acc + 0x1c0UL ), oE ) ); wwh_st( acc + 0x1e0UL, wwh_sub( wwh_ld( acc + 0x1e0UL ), oF ) );
    } else {
      wwh_st( acc + 0x000UL, wwh_add( wwh_ld( acc + 0x000UL ), o0 ) ); wwh_st( acc + 0x020UL, wwh_add( wwh_ld( acc + 0x020UL ), o1 ) );
      wwh_st( acc + 0x040UL, wwh_add( wwh_ld( acc + 0x040UL ), o2 ) ); wwh_st( acc + 0x060UL, wwh_add( wwh_ld( acc + 0x060UL ), o3 ) );
      wwh_st( acc + 0x080UL, wwh_add( wwh_ld( acc + 0x080UL ), o4 ) ); wwh_st( acc + 0x0a0UL, wwh_add( wwh_ld( acc + 0x0a0UL ), o5 ) );
      wwh_st( acc + 0x0c0UL, wwh_add( wwh_ld( acc + 0x0c0UL ), o6 ) ); wwh_st( acc + 0x0e0UL, wwh_add( wwh_ld( acc + 0x0e0UL ), o7 ) );
      wwh_st( acc + 0x100UL, wwh_add( wwh_ld( acc + 0x100UL ), o8 ) ); wwh_st( acc + 0x120UL, wwh_add( wwh_ld( acc + 0x120UL ), o9 ) );
      wwh_st( acc + 0x140UL, wwh_add( wwh_ld( acc + 0x140UL ), oA ) ); wwh_st( acc + 0x160UL, wwh_add( wwh_ld( acc + 0x160UL ), oB ) );
      wwh_st( acc + 0x180UL, wwh_add( wwh_ld( acc + 0x180UL ), oC ) ); wwh_st( acc + 0x1a0UL, wwh_add( wwh_ld( acc + 0x1a0UL ), oD ) );
      wwh_st( acc + 0x1c0UL, wwh_add( wwh_ld( acc + 0x1c0UL ), oE ) ); wwh_st( acc + 0x1e0UL, wwh_add( wwh_ld( acc + 0x1e0UL ), oF ) );
    }
  }
}

void
fd_blake3_avx512_xof2048( uint const * FD_RESTRICT root_cv,
                          uint const * FD_RESTRICT root_msg,
                          uint                     block_len,
                          uint                     flags,
                          uchar * FD_RESTRICT      out,
                          ushort * FD_RESTRICT     acc,
                          int                      sub ) {
  xof2048_wave( root_cv, root_msg, block_len, flags,  0U, out, acc, sub );
  xof2048_wave( root_cv, root_msg, block_len, flags, 16U,
                out ? out + 1024UL : NULL,
                acc ? acc +  512UL : NULL,
                sub );
}

void
fd_blake3_avx512_xof2048_acc16( uint const               cv       [ 8 ][ FD_BLAKE3_PARA_MAX ],
                                uchar const              msg      [ 16 ][ FD_BLAKE3_BLOCK_SZ ],
                                uint const * FD_RESTRICT block_len,
                                uint const * FD_RESTRICT flags,
                                ushort * FD_RESTRICT     acc,
                                uint                     sub_mask ) {
  wwu_t m[16] = {
    wwu_ldu( msg[0x0] ), wwu_ldu( msg[0x1] ), wwu_ldu( msg[0x2] ), wwu_ldu( msg[0x3] ),
    wwu_ldu( msg[0x4] ), wwu_ldu( msg[0x5] ), wwu_ldu( msg[0x6] ), wwu_ldu( msg[0x7] ),
    wwu_ldu( msg[0x8] ), wwu_ldu( msg[0x9] ), wwu_ldu( msg[0xa] ), wwu_ldu( msg[0xb] ),
    wwu_ldu( msg[0xc] ), wwu_ldu( msg[0xd] ), wwu_ldu( msg[0xe] ), wwu_ldu( msg[0xf] ),
  };
  wwu_transpose_16x16( m[0x0], m[0x1], m[0x2], m[0x3], m[0x4], m[0x5], m[0x6], m[0x7],
                       m[0x8], m[0x9], m[0xa], m[0xb], m[0xc], m[0xd], m[0xe], m[0xf],
                       m[0x0], m[0x1], m[0x2], m[0x3], m[0x4], m[0x5], m[0x6], m[0x7],
                       m[0x8], m[0x9], m[0xa], m[0xb], m[0xc], m[0xd], m[0xe], m[0xf] );

  wwu_t const h0 = wwu_ld( cv[0] ); wwu_t const h1 = wwu_ld( cv[1] );
  wwu_t const h2 = wwu_ld( cv[2] ); wwu_t const h3 = wwu_ld( cv[3] );
  wwu_t const h4 = wwu_ld( cv[4] ); wwu_t const h5 = wwu_ld( cv[5] );
  wwu_t const h6 = wwu_ld( cv[6] ); wwu_t const h7 = wwu_ld( cv[7] );

  wwu_t const blen_v  = wwu_ld( block_len );
  wwu_t const flags_v = wwu_ld( flags );

  sub_mask &= 0xffffU;
  int       all_sub  = (sub_mask == 0xffffU);
  __mmask32 neg_mask = (__mmask32)0U;
  if( FD_UNLIKELY( sub_mask && !all_sub ) ) {
    uint x = sub_mask;
    x = (x | (x << 8)) & 0x00ff00ffU;
    x = (x | (x << 4)) & 0x0f0f0f0fU;
    x = (x | (x << 2)) & 0x33333333U;
    x = (x | (x << 1)) & 0x55555555U;
    neg_mask = (__mmask32)(x | (x << 1));
  }

  for( uint ctr=0U; ctr<32U; ctr++ ) {
    wwu_t v[16] = {
      h0,                           h1,                           h2,                           h3,
      h4,                           h5,                           h6,                           h7,
      wwu_bcast( FD_BLAKE3_IV[0] ), wwu_bcast( FD_BLAKE3_IV[1] ), wwu_bcast( FD_BLAKE3_IV[2] ), wwu_bcast( FD_BLAKE3_IV[3] ),
      wwu_bcast( ctr ),             wwu_zero(),                   blen_v,                       flags_v,
    };

    round_fn16( v, m, 0 );
    round_fn16( v, m, 1 );
    round_fn16( v, m, 2 );
    round_fn16( v, m, 3 );
    round_fn16( v, m, 4 );
    round_fn16( v, m, 5 );
    round_fn16( v, m, 6 );

    wwu_t d0 = wwu_xor( v[0x0], v[0x8] ); wwu_t d1 = wwu_xor( v[0x1], v[0x9] );
    wwu_t d2 = wwu_xor( v[0x2], v[0xa] ); wwu_t d3 = wwu_xor( v[0x3], v[0xb] );
    wwu_t d4 = wwu_xor( v[0x4], v[0xc] ); wwu_t d5 = wwu_xor( v[0x5], v[0xd] );
    wwu_t d6 = wwu_xor( v[0x6], v[0xe] ); wwu_t d7 = wwu_xor( v[0x7], v[0xf] );
    wwu_t d8 = wwu_xor( h0,     v[0x8] ); wwu_t d9 = wwu_xor( h1,     v[0x9] );
    wwu_t dA = wwu_xor( h2,     v[0xa] ); wwu_t dB = wwu_xor( h3,     v[0xb] );
    wwu_t dC = wwu_xor( h4,     v[0xc] ); wwu_t dD = wwu_xor( h5,     v[0xd] );
    wwu_t dE = wwu_xor( h6,     v[0xe] ); wwu_t dF = wwu_xor( h7,     v[0xf] );

    if( FD_UNLIKELY( neg_mask ) ) {
      wwu_t z = wwu_zero();
      d0 = _mm512_mask_sub_epi16( d0, neg_mask, z, d0 ); d1 = _mm512_mask_sub_epi16( d1, neg_mask, z, d1 );
      d2 = _mm512_mask_sub_epi16( d2, neg_mask, z, d2 ); d3 = _mm512_mask_sub_epi16( d3, neg_mask, z, d3 );
      d4 = _mm512_mask_sub_epi16( d4, neg_mask, z, d4 ); d5 = _mm512_mask_sub_epi16( d5, neg_mask, z, d5 );
      d6 = _mm512_mask_sub_epi16( d6, neg_mask, z, d6 ); d7 = _mm512_mask_sub_epi16( d7, neg_mask, z, d7 );
      d8 = _mm512_mask_sub_epi16( d8, neg_mask, z, d8 ); d9 = _mm512_mask_sub_epi16( d9, neg_mask, z, d9 );
      dA = _mm512_mask_sub_epi16( dA, neg_mask, z, dA ); dB = _mm512_mask_sub_epi16( dB, neg_mask, z, dB );
      dC = _mm512_mask_sub_epi16( dC, neg_mask, z, dC ); dD = _mm512_mask_sub_epi16( dD, neg_mask, z, dD );
      dE = _mm512_mask_sub_epi16( dE, neg_mask, z, dE ); dF = _mm512_mask_sub_epi16( dF, neg_mask, z, dF );
    }

    wwu_t o0, o1, o2, o3, o4, o5, o6, o7, o8, o9, oA, oB, oC, oD, oE, oF;
    wwu_transpose_16x16( d0, d1, d2, d3, d4, d5, d6, d7,
                         d8, d9, dA, dB, dC, dD, dE, dF,
                         o0, o1, o2, o3, o4, o5, o6, o7,
                         o8, o9, oA, oB, oC, oD, oE, oF );

    wwh_t s0 = wwh_add( o0, o1 ); wwh_t s1 = wwh_add( o2, o3 );
    wwh_t s2 = wwh_add( o4, o5 ); wwh_t s3 = wwh_add( o6, o7 );
    wwh_t s4 = wwh_add( o8, o9 ); wwh_t s5 = wwh_add( oA, oB );
    wwh_t s6 = wwh_add( oC, oD ); wwh_t s7 = wwh_add( oE, oF );
    s0 = wwh_add( s0, s1 ); s2 = wwh_add( s2, s3 );
    s4 = wwh_add( s4, s5 ); s6 = wwh_add( s6, s7 );
    s0 = wwh_add( s0, s2 ); s4 = wwh_add( s4, s6 );
    s0 = wwh_add( s0, s4 );

    ushort * a = acc + ((ulong)ctr << 5);
    wwh_st( a, all_sub ? wwh_sub( wwh_ld( a ), s0 ) : wwh_add( wwh_ld( a ), s0 ) );
  }
}

/* fd_blake3_avx512_xof2048_acc8 expands 8 root blocks in parallel at
   full 512-bit width by pairing two consecutive XOF counters (2*i in
   lanes 0..7, 2*i+1 in lanes 8..15) across 16 iterations. */

void
fd_blake3_avx512_xof2048_acc8( uint const               cv       [ 8 ][ FD_BLAKE3_PARA_MAX ],
                               uchar const              msg      [ 8 ][ FD_BLAKE3_BLOCK_SZ ],
                               uint const * FD_RESTRICT block_len,
                               uint const * FD_RESTRICT flags,
                               ushort * FD_RESTRICT     acc,
                               uint                     sub_mask ) {
  wwu_t m[16] = {
    wwu_ldu( msg[0] ), wwu_ldu( msg[1] ), wwu_ldu( msg[2] ), wwu_ldu( msg[3] ),
    wwu_ldu( msg[4] ), wwu_ldu( msg[5] ), wwu_ldu( msg[6] ), wwu_ldu( msg[7] ),
    wwu_ldu( msg[0] ), wwu_ldu( msg[1] ), wwu_ldu( msg[2] ), wwu_ldu( msg[3] ),
    wwu_ldu( msg[4] ), wwu_ldu( msg[5] ), wwu_ldu( msg[6] ), wwu_ldu( msg[7] ),
  };
  wwu_transpose_16x16( m[0x0], m[0x1], m[0x2], m[0x3], m[0x4], m[0x5], m[0x6], m[0x7],
                       m[0x8], m[0x9], m[0xa], m[0xb], m[0xc], m[0xd], m[0xe], m[0xf],
                       m[0x0], m[0x1], m[0x2], m[0x3], m[0x4], m[0x5], m[0x6], m[0x7],
                       m[0x8], m[0x9], m[0xa], m[0xb], m[0xc], m[0xd], m[0xe], m[0xf] );

  wwu_t const h0 = _mm512_broadcast_i64x4( _mm256_load_si256( (__m256i const *)cv[0] ) );
  wwu_t const h1 = _mm512_broadcast_i64x4( _mm256_load_si256( (__m256i const *)cv[1] ) );
  wwu_t const h2 = _mm512_broadcast_i64x4( _mm256_load_si256( (__m256i const *)cv[2] ) );
  wwu_t const h3 = _mm512_broadcast_i64x4( _mm256_load_si256( (__m256i const *)cv[3] ) );
  wwu_t const h4 = _mm512_broadcast_i64x4( _mm256_load_si256( (__m256i const *)cv[4] ) );
  wwu_t const h5 = _mm512_broadcast_i64x4( _mm256_load_si256( (__m256i const *)cv[5] ) );
  wwu_t const h6 = _mm512_broadcast_i64x4( _mm256_load_si256( (__m256i const *)cv[6] ) );
  wwu_t const h7 = _mm512_broadcast_i64x4( _mm256_load_si256( (__m256i const *)cv[7] ) );

  wwu_t const blen_v  = _mm512_broadcast_i64x4( _mm256_load_si256( (__m256i const *)block_len ) );
  wwu_t const flags_v = _mm512_broadcast_i64x4( _mm256_load_si256( (__m256i const *)flags ) );

  sub_mask &= 0xffU;
  int       all_sub  = (sub_mask == 0xffU);
  __mmask32 neg_mask = (__mmask32)0U;
  if( FD_UNLIKELY( sub_mask && !all_sub ) ) {
    uint x = sub_mask;
    x = (x | (x << 4)) & 0x0f0fU;
    x = (x | (x << 2)) & 0x3333U;
    x = (x | (x << 1)) & 0x5555U;
    uint m16 = x | (x << 1);
    neg_mask = (__mmask32)(m16 | (m16 << 16));
  }

  wwu_t ctr_v = wwu( 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1 );

  for( uint i=0U; i<16U; i++ ) {
    wwu_t v[16] = {
      h0,                           h1,                           h2,                           h3,
      h4,                           h5,                           h6,                           h7,
      wwu_bcast( FD_BLAKE3_IV[0] ), wwu_bcast( FD_BLAKE3_IV[1] ), wwu_bcast( FD_BLAKE3_IV[2] ), wwu_bcast( FD_BLAKE3_IV[3] ),
      ctr_v,                        wwu_zero(),                   blen_v,                       flags_v,
    };

    round_fn16( v, m, 0 );
    round_fn16( v, m, 1 );
    round_fn16( v, m, 2 );
    round_fn16( v, m, 3 );
    round_fn16( v, m, 4 );
    round_fn16( v, m, 5 );
    round_fn16( v, m, 6 );

    wwu_t d0 = wwu_xor( v[0x0], v[0x8] ); wwu_t d1 = wwu_xor( v[0x1], v[0x9] );
    wwu_t d2 = wwu_xor( v[0x2], v[0xa] ); wwu_t d3 = wwu_xor( v[0x3], v[0xb] );
    wwu_t d4 = wwu_xor( v[0x4], v[0xc] ); wwu_t d5 = wwu_xor( v[0x5], v[0xd] );
    wwu_t d6 = wwu_xor( v[0x6], v[0xe] ); wwu_t d7 = wwu_xor( v[0x7], v[0xf] );
    wwu_t d8 = wwu_xor( h0,     v[0x8] ); wwu_t d9 = wwu_xor( h1,     v[0x9] );
    wwu_t dA = wwu_xor( h2,     v[0xa] ); wwu_t dB = wwu_xor( h3,     v[0xb] );
    wwu_t dC = wwu_xor( h4,     v[0xc] ); wwu_t dD = wwu_xor( h5,     v[0xd] );
    wwu_t dE = wwu_xor( h6,     v[0xe] ); wwu_t dF = wwu_xor( h7,     v[0xf] );

    if( FD_UNLIKELY( neg_mask ) ) {
      wwu_t z = wwu_zero();
      d0 = _mm512_mask_sub_epi16( d0, neg_mask, z, d0 ); d1 = _mm512_mask_sub_epi16( d1, neg_mask, z, d1 );
      d2 = _mm512_mask_sub_epi16( d2, neg_mask, z, d2 ); d3 = _mm512_mask_sub_epi16( d3, neg_mask, z, d3 );
      d4 = _mm512_mask_sub_epi16( d4, neg_mask, z, d4 ); d5 = _mm512_mask_sub_epi16( d5, neg_mask, z, d5 );
      d6 = _mm512_mask_sub_epi16( d6, neg_mask, z, d6 ); d7 = _mm512_mask_sub_epi16( d7, neg_mask, z, d7 );
      d8 = _mm512_mask_sub_epi16( d8, neg_mask, z, d8 ); d9 = _mm512_mask_sub_epi16( d9, neg_mask, z, d9 );
      dA = _mm512_mask_sub_epi16( dA, neg_mask, z, dA ); dB = _mm512_mask_sub_epi16( dB, neg_mask, z, dB );
      dC = _mm512_mask_sub_epi16( dC, neg_mask, z, dC ); dD = _mm512_mask_sub_epi16( dD, neg_mask, z, dD );
      dE = _mm512_mask_sub_epi16( dE, neg_mask, z, dE ); dF = _mm512_mask_sub_epi16( dF, neg_mask, z, dF );
    }

    wwu_t o0, o1, o2, o3, o4, o5, o6, o7, o8, o9, oA, oB, oC, oD, oE, oF;
    wwu_transpose_16x16( d0, d1, d2, d3, d4, d5, d6, d7,
                         d8, d9, dA, dB, dC, dD, dE, dF,
                         o0, o1, o2, o3, o4, o5, o6, o7,
                         o8, o9, oA, oB, oC, oD, oE, oF );

    wwh_t s0 = wwh_add( wwh_add( wwh_add( o0, o1 ), wwh_add( o2, o3 ) ),
                        wwh_add( wwh_add( o4, o5 ), wwh_add( o6, o7 ) ) );
    wwh_t s1 = wwh_add( wwh_add( wwh_add( o8, o9 ), wwh_add( oA, oB ) ),
                        wwh_add( wwh_add( oC, oD ), wwh_add( oE, oF ) ) );

    ushort * a0 = acc + ((ulong)i << 6);
    ushort * a1 = a0 + 32UL;
    if( all_sub ) {
      wwh_st( a0, wwh_sub( wwh_ld( a0 ), s0 ) );
      wwh_st( a1, wwh_sub( wwh_ld( a1 ), s1 ) );
    } else {
      wwh_st( a0, wwh_add( wwh_ld( a0 ), s0 ) );
      wwh_st( a1, wwh_add( wwh_ld( a1 ), s1 ) );
    }

    ctr_v = wwu_add( ctr_v, wwu_bcast( 2U ) );
  }
}
