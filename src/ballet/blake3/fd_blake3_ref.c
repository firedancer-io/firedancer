#include "fd_blake3_private.h"

static inline void
g( uint * state,
   ulong  a,
   ulong  b,
   ulong  c,
   ulong  d,
   uint   x,
   uint   y ) {
  state[a] = state[a] + state[b] + x;
  state[d] = fd_uint_rotate_right( state[d] ^ state[a], 16 );
  state[c] = state[c] + state[d];
  state[b] = fd_uint_rotate_right( state[b] ^ state[c], 12 );
  state[a] = state[a] + state[b] + y;
  state[d] = fd_uint_rotate_right( state[d] ^ state[a],  8 );
  state[c] = state[c] + state[d];
  state[b] = fd_uint_rotate_right( state[b] ^ state[c],  7 );
}

static inline void
round_fn( uint         state[ static 16 ],
          uint const * msg,
          ulong        round ) {
  uchar const * schedule = FD_BLAKE3_MSG_SCHEDULE[ round ];
  g( state,  0,  4,  8, 12, msg[ schedule[ 0] ], msg[ schedule[ 1] ] );
  g( state,  1,  5,  9, 13, msg[ schedule[ 2] ], msg[ schedule[ 3] ] );
  g( state,  2,  6, 10, 14, msg[ schedule[ 4] ], msg[ schedule[ 5] ] );
  g( state,  3,  7, 11, 15, msg[ schedule[ 6] ], msg[ schedule[ 7] ] );
  g( state,  0,  5, 10, 15, msg[ schedule[ 8] ], msg[ schedule[ 9] ] );
  g( state,  1,  6, 11, 12, msg[ schedule[10] ], msg[ schedule[11] ] );
  g( state,  2,  7,  8, 13, msg[ schedule[12] ], msg[ schedule[13] ] );
  g( state,  3,  4,  9, 14, msg[ schedule[14] ], msg[ schedule[15] ] );
}

static inline void
compress_pre( uint        state[ static 16 ],
              uint const  cv   [ static  8 ],
              uchar const block[ static FD_BLAKE3_BLOCK_SZ ],
              uint        block_len,
              uint        ctr_lo,
              uint        ctr_hi,
              uint        flags ) {
  uint block_words[16];
  memcpy( block_words, block, 64UL );

  state[ 0] = cv[0];           state[ 1] = cv[1];
  state[ 2] = cv[2];           state[ 3] = cv[3];
  state[ 4] = cv[4];           state[ 5] = cv[5];
  state[ 6] = cv[6];           state[ 7] = cv[7];
  state[ 8] = FD_BLAKE3_IV[0]; state[ 9] = FD_BLAKE3_IV[1];
  state[10] = FD_BLAKE3_IV[2]; state[11] = FD_BLAKE3_IV[3];
  state[12] = ctr_lo;          state[13] = ctr_hi;
  state[14] = block_len;       state[15] = flags;

  round_fn( state, block_words, 0 );
  round_fn( state, block_words, 1 );
  round_fn( state, block_words, 2 );
  round_fn( state, block_words, 3 );
  round_fn( state, block_words, 4 );
  round_fn( state, block_words, 5 );
  round_fn( state, block_words, 6 );
}

void
fd_blake3_ref_step1( fd_blake3_lanes_t * lanes,
                     ulong               lane,
                     ulong               steps,
                     int                 is_end ) {
  uint const ctr_lo = lanes->ctr_lo[ lane ];
  uint const ctr_hi = lanes->ctr_hi[ lane ];
  uint       flags  = lanes->flags [ lane ];
  uchar const * ptr = lanes->ptr   [ lane ];

  uint cv[8];
  for( ulong w=0UL; w<8UL; w++ ) cv[ w ] = lanes->cv[ w ][ lane ];

  uint state[16];
  for( ulong s=0UL; s<steps-1UL; s++ ) {
    compress_pre( state, cv, ptr, (uint)FD_BLAKE3_BLOCK_SZ, ctr_lo, ctr_hi, flags );
    for( ulong w=0UL; w<8UL; w++ ) cv[ w ] = state[ w ] ^ state[ w+8UL ];
    ptr   += FD_BLAKE3_BLOCK_SZ;
    flags &= ~FD_BLAKE3_FLAG_CHUNK_START;
  }

  uchar const * src    = is_end ? lanes->tail_ptr[ lane ]            : ptr;
  uint          blen   = is_end ? lanes->last_len[ lane ]            : (uint)FD_BLAKE3_BLOCK_SZ;
  uint          bflags = is_end ? (flags | lanes->end_flags[ lane ]) : flags;

  compress_pre( state, cv, src, blen, ctr_lo, ctr_hi, bflags );
  for( ulong w=0UL; w<8UL; w++ ) lanes->cv[ w ][ lane ] = state[ w ] ^ state[ w+8UL ];
  lanes->flags[ lane ] = flags & ~FD_BLAKE3_FLAG_CHUNK_START;
  lanes->ptr  [ lane ] = ptr + FD_BLAKE3_BLOCK_SZ;
}

void
fd_blake3_ref_xof2048( uint const * FD_RESTRICT root_cv,
                       uint const * FD_RESTRICT root_msg,
                       uint                     block_len,
                       uint                     flags,
                       uchar * FD_RESTRICT      out,
                       ushort * FD_RESTRICT     acc,
                       int                      sub ) {
  uchar const * msg = (uchar const *)root_msg;
  for( uint ctr=0U; ctr<32U; ctr++ ) {
    uint state[16];
    compress_pre( state, root_cv, msg, block_len, ctr, 0U, flags );

    uint words[16];
    for( ulong w=0UL; w<8UL; w++ ) words[ w     ] = state[ w ]   ^ state[ w+8UL ];
    for( ulong w=0UL; w<8UL; w++ ) words[ w+8UL ] = root_cv[ w ] ^ state[ w+8UL ];

    if( out ) {
      memcpy( out + (ulong)ctr*64UL, words, 64UL );
    }
    if( acc ) {
      ushort * a = acc + (ulong)ctr*32UL;
      if( sub ) {
        for( ulong w=0UL; w<16UL; w++ ) {
          a[ 2UL*w     ] = (ushort)( a[ 2UL*w     ] - (ushort)(words[ w ]      ) );
          a[ 2UL*w+1UL ] = (ushort)( a[ 2UL*w+1UL ] - (ushort)(words[ w ] >> 16) );
        }
      } else {
        for( ulong w=0UL; w<16UL; w++ ) {
          a[ 2UL*w     ] = (ushort)( a[ 2UL*w     ] + (ushort)(words[ w ]      ) );
          a[ 2UL*w+1UL ] = (ushort)( a[ 2UL*w+1UL ] + (ushort)(words[ w ] >> 16) );
        }
      }
    }
  }
}
