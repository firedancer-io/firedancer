#include "fd_blake3.h"
#include "fd_blake3_private.h"

/* Static 1024-byte zero sentinel so inactive SIMD lanes can advance
   ptr[k] += 64 for up to 16 steps without out-of-bounds reads or
   per-block lane masking. */

static uchar const fd_blake3_zero_chunk[ FD_BLAKE3_CHUNK_SZ ] __attribute__((aligned(64)));

/* Backend dispatch ***************************************************/

static inline void
fd_blake3_xof2048( uint const   root_cv [ static  8 ],
                   uint const   root_msg[ static 16 ],
                   uint         block_len,
                   uint         flags,
                   uchar *      out,
                   ushort *     acc,
                   int          sub ) {
#if FD_HAS_AVX512
  fd_blake3_avx512_xof2048( root_cv, root_msg, block_len, flags, out, acc, sub );
#elif FD_HAS_AVX
  fd_blake3_avx2_xof2048( root_cv, root_msg, block_len, flags, out, acc, sub );
#elif FD_HAS_SVE2
  fd_blake3_sve2_xof2048( root_cv, root_msg, block_len, flags, out, acc, sub );
#elif FD_HAS_SSE
  fd_blake3_sse_xof2048( root_cv, root_msg, block_len, flags, out, acc, sub );
#else
  fd_blake3_ref_xof2048( root_cv, root_msg, block_len, flags, out, acc, sub );
#endif
}

static inline void
fd_blake3_step1( fd_blake3_lanes_t * lanes,
                 ulong               lane,
                 ulong               steps,
                 int                 is_end ) {
#if FD_HAS_SSE
  fd_blake3_sse_step1( lanes, lane, steps, is_end );
#else
  fd_blake3_ref_step1( lanes, lane, steps, is_end );
#endif
}

static inline void
fd_blake3_step( fd_blake3_lanes_t * lanes,
                uint                active_mask,
                ulong               steps,
                uint                end_mask ) {
  if( (active_mask & (active_mask - 1U)) == 0U ) {
    ulong k = (ulong)fd_uint_find_lsb( active_mask );
    fd_blake3_step1( lanes, k, steps, !!(end_mask & active_mask) );
    return;
  }
#if FD_HAS_AVX512
  if( !(active_mask >> 8) ) {
    uint parked = (~active_mask) & 0xffU;
    while( parked ) {
      ulong k = (ulong)fd_uint_find_lsb( parked );
      parked &= parked - 1U;
      lanes->ptr[ k ] = fd_blake3_zero_chunk;
    }
    fd_blake3_avx2_step8( lanes, steps, end_mask );
  } else {
    uint parked = (~active_mask) & 0xffffU;
    while( parked ) {
      ulong k = (ulong)fd_uint_find_lsb( parked );
      parked &= parked - 1U;
      lanes->ptr[ k ] = fd_blake3_zero_chunk;
    }
    fd_blake3_avx512_step16( lanes, steps, end_mask );
  }
#elif FD_HAS_AVX
  uint parked = (~active_mask) & 0xffU;
  while( parked ) {
    ulong k = (ulong)fd_uint_find_lsb( parked );
    parked &= parked - 1U;
    lanes->ptr[ k ] = fd_blake3_zero_chunk;
  }
  fd_blake3_avx2_step8( lanes, steps, end_mask );
#elif FD_HAS_SVE2
  uint parked = (~active_mask) & 0xfU;
  while( parked ) {
    ulong k = (ulong)fd_uint_find_lsb( parked );
    parked &= parked - 1U;
    lanes->ptr[ k ] = fd_blake3_zero_chunk;
  }
  fd_blake3_sve2_step4( lanes, steps, end_mask );
#else
  fd_blake3_step1( lanes, 0UL, steps, !!(end_mask & 1U) );
#endif
}

/* Lane helpers *******************************************************/

static inline void
lane_load_iv( fd_blake3_lanes_t * lanes,
              ulong               k ) {
  lanes->cv[0][k] = FD_BLAKE3_IV[0]; lanes->cv[1][k] = FD_BLAKE3_IV[1];
  lanes->cv[2][k] = FD_BLAKE3_IV[2]; lanes->cv[3][k] = FD_BLAKE3_IV[3];
  lanes->cv[4][k] = FD_BLAKE3_IV[4]; lanes->cv[5][k] = FD_BLAKE3_IV[5];
  lanes->cv[6][k] = FD_BLAKE3_IV[6]; lanes->cv[7][k] = FD_BLAKE3_IV[7];
}

static inline void
lanes_load_iv_all( fd_blake3_lanes_t * lanes ) {
  for( ulong w=0UL; w<8UL; w++ ) {
    uint iv = FD_BLAKE3_IV[ w ];
    for( ulong k=0UL; k<FD_BLAKE3_PARA_MAX; k++ ) lanes->cv[ w ][ k ] = iv;
  }
}

static inline void
lane_extract_cv( fd_blake3_lanes_t const * lanes,
                 ulong                     k,
                 uint                      out_cv[ static 8 ] ) {
  out_cv[0] = lanes->cv[0][k]; out_cv[1] = lanes->cv[1][k];
  out_cv[2] = lanes->cv[2][k]; out_cv[3] = lanes->cv[3][k];
  out_cv[4] = lanes->cv[4][k]; out_cv[5] = lanes->cv[5][k];
  out_cv[6] = lanes->cv[6][k]; out_cv[7] = lanes->cv[7][k];
}

static inline void
copy_seg3( uchar *       dst,
           uchar const * hdr,  ulong hdr_sz,
           uchar const * body, ulong body_sz,
           uchar const * ftr,  ulong ftr_sz,
           ulong         off,
           ulong         len ) {
  (void)ftr_sz;
  if( off < hdr_sz ) {
    ulong n = fd_ulong_min( len, hdr_sz - off );
    if( n ) { fd_memcpy( dst, hdr + off, n ); dst += n; len -= n; }
    off = 0UL;
  } else {
    off -= hdr_sz;
  }
  if( !len ) return;

  if( off < body_sz ) {
    ulong n = fd_ulong_min( len, body_sz - off );
    if( n ) { fd_memcpy( dst, body + off, n ); dst += n; len -= n; }
    off = 0UL;
  } else {
    off -= body_sz;
  }
  if( !len ) return;

  fd_memcpy( dst, ftr + off, len );
}

/* Pipelined multi-message engine *************************************/

#define FD_BLAKE3_LANE_FREE          (0U)
#define FD_BLAKE3_LANE_SINGLE_HASH32 (1U)
#define FD_BLAKE3_LANE_SINGLE_XOF    (2U)
#define FD_BLAKE3_LANE_TREE_LEAF     (3U)
#define FD_BLAKE3_LANE_TREE_PARENT   (4U)
#define FD_BLAKE3_LANE_TREE_STACK    (5U)
#define FD_BLAKE3_LANE_TREE_ROOT32   (6U)

#define FD_BLAKE3_ALL_LANES_MASK ((uint)((1UL << FD_BLAKE3_PARA_MAX) - 1UL))
#define FD_BLAKE3_ALL_TREES_MASK ((uint)((1UL << FD_BLAKE3_PIPE_TREE_MAX) - 1UL))

static inline void
pipe_park_lane( fd_blake3_pipe_t * pipe,
                ulong              k ) {
  pipe->lanes.ptr     [ k ] = fd_blake3_zero_chunk;
  pipe->lanes.tail_ptr[ k ] = fd_blake3_zero_chunk;
  pipe->lane_rem      [ k ] = 0xffU;
  pipe->lane[ k ].kind      = FD_BLAKE3_LANE_FREE;
  pipe->active_lanes       &= ~(1U << k);
}

fd_blake3_pipe_t *
fd_blake3_pipe_init( fd_blake3_pipe_t * pipe ) {
  pipe->active_lanes = 0U;
  pipe->active_trees = 0U;
# if FD_HAS_AVX
  pipe->xof_acc      = NULL;
  pipe->xof_sub_mask = 0U;
  pipe->xof_cnt      = 0U;
# endif
  for( ulong k=0UL; k<FD_BLAKE3_PARA_MAX; k++ ) {
    pipe->lanes.ptr     [ k ] = fd_blake3_zero_chunk;
    pipe->lanes.tail_ptr[ k ] = fd_blake3_zero_chunk;
    pipe->lane_rem      [ k ] = 0xffU;
    pipe->lane[ k ].kind      = FD_BLAKE3_LANE_FREE;
  }
  return pipe;
}

#if FD_HAS_AVX

static void
pipe_xof_flush( fd_blake3_pipe_t * pipe ) {
  uint cnt = pipe->xof_cnt;
  if( !cnt ) return;

  ushort * acc      = pipe->xof_acc;
  uint     sub_mask = pipe->xof_sub_mask;
  ulong    start    = 0UL;

# if FD_HAS_AVX512
  if( cnt == 16U ) {
    fd_blake3_avx512_xof2048_acc16( (uint const (*)[ FD_BLAKE3_PARA_MAX ])pipe->xof_cv,
                                    (uchar const (*)[ FD_BLAKE3_BLOCK_SZ ])pipe->xof_msg,
                                    pipe->xof_len, pipe->xof_flags, acc, sub_mask );
    pipe->xof_cnt      = 0U;
    pipe->xof_sub_mask = 0U;
    return;
  }
# endif

  if( cnt >= 8U ) {
# if FD_HAS_AVX512
    fd_blake3_avx512_xof2048_acc8( (uint const (*)[ FD_BLAKE3_PARA_MAX ])pipe->xof_cv,
                                   (uchar const (*)[ FD_BLAKE3_BLOCK_SZ ])pipe->xof_msg,
                                   pipe->xof_len, pipe->xof_flags, acc, sub_mask & 0xffU );
# else
    fd_blake3_avx2_xof2048_acc8( (uint const (*)[ FD_BLAKE3_PARA_MAX ])pipe->xof_cv,
                                 (uchar const (*)[ FD_BLAKE3_BLOCK_SZ ])pipe->xof_msg,
                                 pipe->xof_len, pipe->xof_flags, acc, sub_mask & 0xffU );
# endif
    start = 8UL;
  }

  for( ulong i=start; i<(ulong)cnt; i++ ) {
    uint cv[ 8 ];
    for( ulong w=0UL; w<8UL; w++ ) cv[ w ] = pipe->xof_cv[ w ][ i ];
    fd_blake3_xof2048( cv, (uint const *)pipe->xof_msg[ i ],
                       pipe->xof_len[ i ], pipe->xof_flags[ i ],
                       NULL, acc, (int)((sub_mask >> i) & 1U) );
  }

  pipe->xof_cnt      = 0U;
  pipe->xof_sub_mask = 0U;
}

static inline void
pipe_emit_xof2048( fd_blake3_pipe_t * pipe,
                   uint const *       root_cv,
                   uint const *       root_msg,
                   uint               block_len,
                   uint               flags,
                   uchar *            out,
                   ushort *           acc,
                   int                sub ) {
  if( out || !acc ) {
    fd_blake3_xof2048( root_cv, root_msg, block_len, flags, out, acc, sub );
    return;
  }
  if( FD_UNLIKELY( pipe->xof_cnt && pipe->xof_acc != acc ) ) pipe_xof_flush( pipe );
  ulong idx = pipe->xof_cnt;
  pipe->xof_acc = acc;
  for( ulong w=0UL; w<8UL; w++ ) pipe->xof_cv[ w ][ idx ] = root_cv[ w ];
  fd_memcpy( pipe->xof_msg[ idx ], root_msg, FD_BLAKE3_BLOCK_SZ );
  pipe->xof_len  [ idx ] = block_len;
  pipe->xof_flags[ idx ] = flags;
  if( sub ) pipe->xof_sub_mask |= (1U << idx);
  if( ++pipe->xof_cnt == FD_BLAKE3_PARA_MAX ) pipe_xof_flush( pipe );
}

#else

static inline void
pipe_xof_flush( fd_blake3_pipe_t * pipe ) {
  (void)pipe;
}

static inline void
pipe_emit_xof2048( fd_blake3_pipe_t * pipe,
                   uint const *       root_cv,
                   uint const *       root_msg,
                   uint               block_len,
                   uint               flags,
                   uchar *            out,
                   ushort *           acc,
                   int                sub ) {
  (void)pipe;
  fd_blake3_xof2048( root_cv, root_msg, block_len, flags, out, acc, sub );
}

#endif

/* tree_start_subtree configures the next up-to-16-leaf heap-indexed
   mini-tree in sub_cv[1..31].  For a whole power-of-2 message (R in
   {2,4,8,16}), the top parent is excluded from valid_parents so its
   two children become the root block for XOF or ROOT32. */

static void
tree_start_subtree( fd_blake3_pipe_tree_t * t,
                    ulong                   base ) {
  ulong rem = t->total_chunks - base;
  uint  R   = (uint)fd_ulong_min( rem, 16UL );

  t->sub_base_chunk = base;
  t->sub_leaf_cnt   = R;
  t->sub_dispatched = 0U;
  t->sub_in_flight  = 0U;
  t->sub_done_mask  = 0U;
  t->ready_parents  = 0U;

  uint vp = 0U;
  if( R >=  2U ) vp |= ((1U << (R >> 1)) - 1U) << 8;
  if( R >=  4U ) vp |= ((1U << (R >> 2)) - 1U) << 4;
  if( R >=  8U ) vp |= ((1U << (R >> 3)) - 1U) << 2;
  if( R == 16U ) vp |= 1U << 1;

  if( base==0UL && rem==(ulong)R && (R & (R - 1U))==0U ) {
    if( vp ) vp &= ~(1U << fd_uint_find_lsb( vp ));
  }
  t->valid_parents = vp;
}

static inline void
cv_copy( uint *       dst,
         uint const * src ) {
  for( ulong w=0UL; w<8UL; w++ ) dst[ w ] = src[ w ];
}

static void
tree_check_advance( fd_blake3_pipe_t * pipe,
                    ulong              tree_idx ) {
  fd_blake3_pipe_tree_t * t = &pipe->tree[ tree_idx ];

  if( t->sub_leaf_cnt &&
      t->sub_dispatched  == t->sub_leaf_cnt &&
      t->sub_in_flight   == 0U &&
      t->ready_parents   == 0U &&
      t->stack_merge_rem == 0U &&
      !t->stack_merging ) {

    uint  R       = t->sub_leaf_cnt;
    ulong next    = t->sub_base_chunk + (ulong)R;
    int   is_last = (next == t->total_chunks);

    if( t->sub_base_chunk==0UL && is_last && (R & (R - 1U))==0U ) {
      uint r0 = 32U >> fd_uint_find_lsb( R );
      cv_copy( t->stack_cv + 0, t->sub_cv + ((ulong)r0     << 3) );
      cv_copy( t->stack_cv + 8, t->sub_cv + ((ulong)(r0+1U)<< 3) );
      t->stack_len       = 2U;
      t->stack_merge_rem = 0U;
    } else if( R == 16U ) {
      cv_copy( t->stack_cv + ((ulong)(t->stack_len++) << 3), t->sub_cv + (1UL << 3) );
      if( is_last ) {
        t->stack_merge_rem = t->stack_len - 2U;
      } else {
        ulong g = next >> 4;
        t->stack_merge_rem = (uint)fd_ulong_find_lsb( g );
      }
    } else {
      uint off = 0U;
      for( uint bit=8U; bit; bit>>=1 ) {
        if( R & bit ) {
          uint node = (16U + off) / bit;
          cv_copy( t->stack_cv + ((ulong)(t->stack_len++) << 3), t->sub_cv + ((ulong)node << 3) );
          off += bit;
        }
      }
      t->stack_merge_rem = t->stack_len - 2U;
    }

    if( !is_last ) {
      tree_start_subtree( t, next );
    } else {
      t->sub_leaf_cnt = 0U;
    }
  }

  if( t->sub_leaf_cnt    == 0U &&
      t->stack_merge_rem == 0U &&
      !t->stack_merging &&
      !t->root_in_flight &&
      t->stack_len == 2U ) {
    if( t->is_xof ) {
      pipe_emit_xof2048( pipe, FD_BLAKE3_IV, t->stack_cv, 64U,
                         FD_BLAKE3_FLAG_PARENT | FD_BLAKE3_FLAG_ROOT,
                         t->out, t->acc, (int)t->sub );
      pipe->active_trees &= ~(1U << tree_idx);
    }
  }
}

static inline void
pipe_load_parent_lane( fd_blake3_pipe_t * pipe,
                       ulong              k,
                       uchar const *      src64,
                       uint               end_flags,
                       uchar              kind,
                       uchar              tree_idx,
                       uchar              node_idx ) {
  lane_load_iv( &pipe->lanes, k );
  pipe->lanes.ctr_lo   [ k ] = 0U;
  pipe->lanes.ctr_hi   [ k ] = 0U;
  pipe->lanes.flags    [ k ] = FD_BLAKE3_FLAG_PARENT;
  pipe->lanes.end_flags[ k ] = end_flags;
  pipe->lanes.last_len [ k ] = (uint)FD_BLAKE3_BLOCK_SZ;
  pipe->lanes.ptr      [ k ] = src64;
  pipe->lanes.tail_ptr [ k ] = src64;

  pipe->lane_rem      [ k ] = 1U;
  pipe->lane[ k ].kind      = kind;
  pipe->lane[ k ].tree_idx  = tree_idx;
  pipe->lane[ k ].node_idx  = node_idx;
  pipe->active_lanes       |= (1U << k);
}

static inline void
pipe_load_tree_leaf( fd_blake3_pipe_t *      pipe,
                     ulong                   k,
                     ulong                   tree_idx,
                     fd_blake3_pipe_tree_t * t ) {
  uint  local_idx = t->sub_dispatched++;
  ulong chunk_idx = t->sub_base_chunk + (ulong)local_idx;
  ulong off       = chunk_idx << FD_BLAKE3_CHUNK_LG_SZ;
  ulong chunk_len = fd_ulong_min( t->total_sz - off, FD_BLAKE3_CHUNK_SZ );
  ulong blocks    = (chunk_len + FD_BLAKE3_BLOCK_SZ - 1UL) >> FD_BLAKE3_BLOCK_LG_SZ;
  ulong tail_len  = chunk_len - ((blocks - 1UL) << FD_BLAKE3_BLOCK_LG_SZ);

  uchar const * ptr;
  uchar const * tail_ptr;
  if( t->borrowed && off >= t->hdr_sz && (off + chunk_len) <= (t->hdr_sz + t->body_sz) ) {
    uchar const * src = t->body + (off - t->hdr_sz);
    ptr = src;
    if( tail_len == FD_BLAKE3_BLOCK_SZ ) {
      tail_ptr = src + ((blocks - 1UL) << FD_BLAKE3_BLOCK_LG_SZ);
    } else {
      uchar * tb = pipe->tail_buf[ k ];
      fd_memset( tb + tail_len, 0, FD_BLAKE3_BLOCK_SZ - tail_len );
      fd_memcpy( tb, src + ((blocks - 1UL) << FD_BLAKE3_BLOCK_LG_SZ), tail_len );
      tail_ptr = tb;
    }
  } else {
    uchar * cb = pipe->chunk_buf[ k ];
    copy_seg3( cb, t->hdr, t->hdr_sz, t->body, t->body_sz, t->ftr, t->ftr_sz, off, chunk_len );
    ulong padded = blocks << FD_BLAKE3_BLOCK_LG_SZ;
    if( padded > chunk_len ) fd_memset( cb + chunk_len, 0, padded - chunk_len );
    ptr      = cb;
    tail_ptr = cb + ((blocks - 1UL) << FD_BLAKE3_BLOCK_LG_SZ);
  }

  lane_load_iv( &pipe->lanes, k );
  pipe->lanes.ctr_lo   [ k ] = (uint)chunk_idx;
  pipe->lanes.ctr_hi   [ k ] = (uint)(chunk_idx >> 32);
  pipe->lanes.flags    [ k ] = FD_BLAKE3_FLAG_CHUNK_START;
  pipe->lanes.end_flags[ k ] = FD_BLAKE3_FLAG_CHUNK_END;
  pipe->lanes.last_len [ k ] = (uint)tail_len;
  pipe->lanes.ptr      [ k ] = ptr;
  pipe->lanes.tail_ptr [ k ] = tail_ptr;

  pipe->lane_rem      [ k ] = (uchar)blocks;
  pipe->lane[ k ].kind      = FD_BLAKE3_LANE_TREE_LEAF;
  pipe->lane[ k ].tree_idx  = (uchar)tree_idx;
  pipe->lane[ k ].node_idx  = (uchar)(16U + local_idx);
  pipe->active_lanes       |= (1U << k);
  t->sub_in_flight++;
}

static inline uint
pipe_dispatch_parents( fd_blake3_pipe_t * pipe,
                       uint               free_mask ) {
  uint tm = pipe->active_trees;
  while( tm && free_mask ) {
    ulong ti = (ulong)fd_uint_find_lsb( tm );
    tm &= tm - 1U;
    fd_blake3_pipe_tree_t * t = &pipe->tree[ ti ];

    if( t->stack_merge_rem && !t->stack_merging ) {
      ulong k = (ulong)fd_uint_find_lsb( free_mask );
      free_mask &= free_mask - 1U;
      pipe_load_parent_lane( pipe, k, (uchar const *)(t->stack_cv + ((ulong)(t->stack_len - 2U) << 3)),
                             FD_BLAKE3_FLAG_PARENT, FD_BLAKE3_LANE_TREE_STACK, (uchar)ti, 0U );
      t->stack_merging = 1U;
      if( !free_mask ) return 0U;
    }

    if( !t->is_xof && t->sub_leaf_cnt==0U && t->stack_merge_rem==0U &&
        !t->stack_merging && !t->root_in_flight && t->stack_len==2U ) {
      ulong k = (ulong)fd_uint_find_lsb( free_mask );
      free_mask &= free_mask - 1U;
      pipe_load_parent_lane( pipe, k, (uchar const *)t->stack_cv,
                             FD_BLAKE3_FLAG_PARENT | FD_BLAKE3_FLAG_ROOT,
                             FD_BLAKE3_LANE_TREE_ROOT32, (uchar)ti, 0U );
      t->root_in_flight = 1U;
      if( !free_mask ) return 0U;
    }

    while( t->ready_parents && free_mask ) {
      uint  p = (uint)fd_uint_find_lsb( t->ready_parents );
      t->ready_parents &= t->ready_parents - 1U;
      ulong k = (ulong)fd_uint_find_lsb( free_mask );
      free_mask &= free_mask - 1U;
      pipe_load_parent_lane( pipe, k, (uchar const *)(t->sub_cv + ((ulong)(p << 1) << 3)),
                             FD_BLAKE3_FLAG_PARENT, FD_BLAKE3_LANE_TREE_PARENT, (uchar)ti, (uchar)p );
      t->sub_in_flight++;
    }
  }
  return free_mask;
}

static inline uint
pipe_dispatch_leaves( fd_blake3_pipe_t * pipe,
                      uint               free_mask ) {
  uint tm = pipe->active_trees;
  while( tm && free_mask ) {
    ulong ti = (ulong)fd_uint_find_lsb( tm );
    tm &= tm - 1U;
    fd_blake3_pipe_tree_t * t = &pipe->tree[ ti ];

    while( t->sub_dispatched < t->sub_leaf_cnt && free_mask ) {
      ulong k = (ulong)fd_uint_find_lsb( free_mask );
      free_mask &= free_mask - 1U;
      pipe_load_tree_leaf( pipe, k, ti, t );
    }
  }
  return free_mask;
}

static void
pipe_fill_lanes( fd_blake3_pipe_t * pipe ) {
  if( !pipe->active_trees ) return;
  uint free_mask = (~pipe->active_lanes) & FD_BLAKE3_ALL_LANES_MASK;
  if( !free_mask ) return;

  /* Count ready 1-block parents and check if undispatched leaves exist. */

  uint ready_parents = 0U;
  uint has_leaves    = 0U;
  uint tm            = pipe->active_trees;
  while( tm ) {
    ulong ti = (ulong)fd_uint_find_lsb( tm );
    tm &= tm - 1U;
    fd_blake3_pipe_tree_t const * t = &pipe->tree[ ti ];
    ready_parents += (uint)fd_uint_popcnt( t->ready_parents );
    if( t->stack_merge_rem && !t->stack_merging ) ready_parents++;
    if( !t->is_xof && t->sub_leaf_cnt==0U && t->stack_merge_rem==0U &&
        !t->stack_merging && !t->root_in_flight && t->stack_len==2U ) ready_parents++;
    if( t->sub_dispatched < t->sub_leaf_cnt ) has_leaves = 1U;
  }

  /* Phase-preserving lane scheduling:
     - On an empty pipeline, never mix 1-block parents with fresh
       multi-block leaves (doing so splits leaf waves across phases).
       Batch parents until a full SIMD wave is ready, or drain parents
       once no leaves remain.
     - On a busy pipeline, weave leaves into free lanes first.  Only
       weave 1-block parents when no leaves remain AND enough lanes are
       free (at least PARA_MAX/4) so busy leaf waves are not interrupted
       for a single parent node. */

  if( !pipe->active_lanes ) {
    if( ready_parents >= FD_BLAKE3_PARA_MAX || (!has_leaves && ready_parents) ) {
      pipe_dispatch_parents( pipe, free_mask );
    } else if( has_leaves ) {
      pipe_dispatch_leaves( pipe, free_mask );
    }
    return;
  }

  if( has_leaves ) {
    pipe_dispatch_leaves( pipe, free_mask );
    return;
  }

  if( ready_parents ) {
    uint free_cnt = (uint)fd_uint_popcnt( free_mask );
    if( free_cnt >= (uint)fd_ulong_max( 1UL, FD_BLAKE3_PARA_MAX >> 2 ) ) {
      pipe_dispatch_parents( pipe, free_mask );
    }
  }
}

static void
pipe_step_once( fd_blake3_pipe_t * pipe ) {
  pipe_fill_lanes( pipe );
  uint active = pipe->active_lanes;
  if( FD_UNLIKELY( !active ) ) return;

  /* Determine the minimum remaining blocks across all active lanes
     (parked lanes hold sentinel 0xff) so the SIMD kernel runs that many
     blocks consecutively in registers before weaving out completed
     lanes. */

  uint min_rem = 0xffU;
  for( ulong k=0UL; k<FD_BLAKE3_PARA_MAX; k++ ) {
    uint r = pipe->lane_rem[ k ];
    min_rem = fd_uint_min( min_rem, r );
  }

  uint end_mask = 0U;
  for( ulong k=0UL; k<FD_BLAKE3_PARA_MAX; k++ ) {
    uint r = pipe->lane_rem[ k ];
    if( r != 0xffU ) {
      r -= min_rem;
      pipe->lane_rem[ k ] = (uchar)r;
      if( !r ) end_mask |= (1U << k);
    }
  }

  fd_blake3_step( &pipe->lanes, active, (ulong)min_rem, end_mask );

  /* Fast paths when a full 16-lane (AVX-512) or low 8-lane (AVX2/AVX-512)
     wave of single-chunk accumulate-only XOF lanes completes together:
     expand and sum directly from lanes.cv + tail_buf in one pass. */

# if FD_HAS_AVX512
  if( FD_LIKELY( end_mask == 0xffffU ) ) {
    ushort * acc0 = pipe->lane[ 0 ].acc;
    if( acc0 ) {
      int all_xof = 1;
      for( ulong k=0UL; k<16UL; k++ ) {
        if( pipe->lane[ k ].kind != FD_BLAKE3_LANE_SINGLE_XOF ||
            pipe->lane[ k ].out  != NULL ||
            pipe->lane[ k ].acc  != acc0 ) {
          all_xof = 0;
          break;
        }
      }
      if( FD_LIKELY( all_xof ) ) {
        uint sub_mask = 0U;
        for( ulong k=0UL; k<16UL; k++ ) {
          pipe->lanes.last_len[ k ] = pipe->lane[ k ].root_len;
          pipe->lanes.flags   [ k ] = pipe->lane[ k ].root_flags;
          sub_mask                 |= ((uint)pipe->lane[ k ].sub << k);
          pipe_park_lane( pipe, k );
        }
        fd_blake3_avx512_xof2048_acc16( (uint const (*)[ FD_BLAKE3_PARA_MAX ])pipe->lanes.cv,
                                        (uchar const (*)[ FD_BLAKE3_BLOCK_SZ ])pipe->tail_buf,
                                        pipe->lanes.last_len, pipe->lanes.flags, acc0, sub_mask );
        return;
      }
    }
  }
# endif

# if FD_HAS_AVX
  if( end_mask == 0xffU ) {
    ushort * acc0 = pipe->lane[ 0 ].acc;
    if( acc0 ) {
      int all_xof = 1;
      for( ulong k=0UL; k<8UL; k++ ) {
        if( pipe->lane[ k ].kind != FD_BLAKE3_LANE_SINGLE_XOF ||
            pipe->lane[ k ].out  != NULL ||
            pipe->lane[ k ].acc  != acc0 ) {
          all_xof = 0;
          break;
        }
      }
      if( all_xof ) {
        uint sub_mask = 0U;
        for( ulong k=0UL; k<8UL; k++ ) {
          pipe->lanes.last_len[ k ] = pipe->lane[ k ].root_len;
          pipe->lanes.flags   [ k ] = pipe->lane[ k ].root_flags;
          sub_mask                 |= ((uint)pipe->lane[ k ].sub << k);
          pipe_park_lane( pipe, k );
        }
# if FD_HAS_AVX512
        fd_blake3_avx512_xof2048_acc8( (uint const (*)[ FD_BLAKE3_PARA_MAX ])pipe->lanes.cv,
                                       (uchar const (*)[ FD_BLAKE3_BLOCK_SZ ])pipe->tail_buf,
                                       pipe->lanes.last_len, pipe->lanes.flags, acc0, sub_mask );
# else
        fd_blake3_avx2_xof2048_acc8( (uint const (*)[ FD_BLAKE3_PARA_MAX ])pipe->lanes.cv,
                                     (uchar const (*)[ FD_BLAKE3_BLOCK_SZ ])pipe->tail_buf,
                                     pipe->lanes.last_len, pipe->lanes.flags, acc0, sub_mask );
# endif
        return;
      }
    }
  }
# endif

  /* Weave out completed lanes. */

  uint done = end_mask;
  while( done ) {
    ulong k = (ulong)fd_uint_find_lsb( done );
    done &= done - 1U;

    fd_blake3_pipe_lane_t const lm = pipe->lane[ k ];
    pipe_park_lane( pipe, k );

    switch( lm.kind ) {
    case FD_BLAKE3_LANE_SINGLE_HASH32: {
      uint cv[ 8 ];
      lane_extract_cv( &pipe->lanes, k, cv );
      fd_memcpy( lm.out, cv, 32UL );
      break;
    }
    case FD_BLAKE3_LANE_SINGLE_XOF: {
      uint cv[ 8 ];
      lane_extract_cv( &pipe->lanes, k, cv );
      pipe_emit_xof2048( pipe, cv, (uint const *)pipe->tail_buf[ k ],
                         lm.root_len, lm.root_flags, lm.out, lm.acc, (int)lm.sub );
      break;
    }
    case FD_BLAKE3_LANE_TREE_LEAF:
    case FD_BLAKE3_LANE_TREE_PARENT: {
      fd_blake3_pipe_tree_t * t = &pipe->tree[ lm.tree_idx ];
      lane_extract_cv( &pipe->lanes, k, t->sub_cv + ((ulong)lm.node_idx << 3) );
      t->sub_in_flight--;
      t->sub_done_mask |= (1U << lm.node_idx);
      uint p = (uint)lm.node_idx >> 1;
      if( (t->valid_parents & (1U << p)) && (t->sub_done_mask & (1U << (lm.node_idx ^ 1U))) ) {
        t->ready_parents |= (1U << p);
      }
      if( FD_UNLIKELY( !t->sub_in_flight && !t->ready_parents ) ) {
        tree_check_advance( pipe, lm.tree_idx );
      }
      break;
    }
    case FD_BLAKE3_LANE_TREE_STACK: {
      fd_blake3_pipe_tree_t * t = &pipe->tree[ lm.tree_idx ];
      lane_extract_cv( &pipe->lanes, k, t->stack_cv + ((ulong)(t->stack_len - 2U) << 3) );
      t->stack_len--;
      t->stack_merge_rem--;
      t->stack_merging = 0U;
      tree_check_advance( pipe, lm.tree_idx );
      break;
    }
    case FD_BLAKE3_LANE_TREE_ROOT32: {
      fd_blake3_pipe_tree_t * t = &pipe->tree[ lm.tree_idx ];
      uint cv[ 8 ];
      lane_extract_cv( &pipe->lanes, k, cv );
      fd_memcpy( t->out, cv, 32UL );
      pipe->active_trees &= ~(1U << lm.tree_idx);
      break;
    }
    default:
      break;
    }
  }
}

static inline void
pipe_submit( fd_blake3_pipe_t * pipe,
             void const *       _hdr,
             ulong              hdr_sz,
             void const *       _body,
             ulong              body_sz,
             void const *       _ftr,
             ulong              ftr_sz,
             void *             out,
             ushort *           acc,
             int                sub,
             int                is_xof,
             int                borrowed ) {
  uchar const * hdr  = (uchar const *)_hdr;
  uchar const * body = (uchar const *)_body;
  uchar const * ftr  = (uchar const *)_ftr;
  ulong total_sz = hdr_sz + body_sz + ftr_sz;

  /* Fast path 1: <= 64 byte XOF needs zero compression blocks. */

  if( is_xof && total_sz <= FD_BLAKE3_BLOCK_SZ ) {
    uint root_msg[ 16 ] __attribute__((aligned(64))) = {0};
    if( total_sz ) {
      if( !hdr_sz && !ftr_sz ) fd_memcpy( root_msg, body, total_sz );
      else                     copy_seg3( (uchar *)root_msg, hdr, hdr_sz, body, body_sz, ftr, ftr_sz, 0UL, total_sz );
    }
    pipe_emit_xof2048( pipe, FD_BLAKE3_IV, root_msg, (uint)total_sz,
                       FD_BLAKE3_FLAG_CHUNK_START | FD_BLAKE3_FLAG_CHUNK_END | FD_BLAKE3_FLAG_ROOT,
                       (uchar *)out, acc, sub );
    return;
  }

  /* Fast path 2: single-chunk message (<= 1024 bytes) uses 1 lane and
     no tree slot. */

  if( total_sz <= FD_BLAKE3_CHUNK_SZ ) {
    while( pipe->active_lanes == FD_BLAKE3_ALL_LANES_MASK ) pipe_step_once( pipe );
    ulong k = (ulong)fd_uint_find_lsb( ~pipe->active_lanes );

    if( is_xof ) {
      ulong pre_blocks = (total_sz - 1UL) >> FD_BLAKE3_BLOCK_LG_SZ; /* in [1, 15] */
      ulong pre_bytes  = pre_blocks << FD_BLAKE3_BLOCK_LG_SZ;
      ulong root_len   = total_sz - pre_bytes;                      /* in [1, 64] */

      uchar * tb = pipe->tail_buf[ k ];
      uchar const * ptr;
      if( !hdr_sz && !ftr_sz ) {
        if( root_len < FD_BLAKE3_BLOCK_SZ ) fd_memset( tb + root_len, 0, FD_BLAKE3_BLOCK_SZ - root_len );
        fd_memcpy( tb, body + pre_bytes, root_len );
        if( borrowed ) {
          ptr = body;
        } else {
          uchar * cb = pipe->chunk_buf[ k ];
          fd_memcpy( cb, body, pre_bytes );
          ptr = cb;
        }
      } else {
        uchar * cb = pipe->chunk_buf[ k ];
        if( hdr_sz  ) fd_memcpy( cb,                    hdr,  hdr_sz  );
        if( body_sz ) fd_memcpy( cb + hdr_sz,           body, body_sz );
        if( ftr_sz  ) fd_memcpy( cb + hdr_sz + body_sz, ftr,  ftr_sz  );
        if( root_len < FD_BLAKE3_BLOCK_SZ ) fd_memset( cb + total_sz, 0, FD_BLAKE3_BLOCK_SZ - root_len );
        fd_memcpy( tb, cb + pre_bytes, FD_BLAKE3_BLOCK_SZ );
        ptr = cb;
      }

      lane_load_iv( &pipe->lanes, k );
      pipe->lanes.ctr_lo   [ k ] = 0U;
      pipe->lanes.ctr_hi   [ k ] = 0U;
      pipe->lanes.flags    [ k ] = FD_BLAKE3_FLAG_CHUNK_START;
      pipe->lanes.end_flags[ k ] = 0U;
      pipe->lanes.last_len [ k ] = (uint)FD_BLAKE3_BLOCK_SZ;
      pipe->lanes.ptr      [ k ] = ptr;
      pipe->lanes.tail_ptr [ k ] = ptr + ((pre_blocks - 1UL) << FD_BLAKE3_BLOCK_LG_SZ);

      pipe->lane_rem      [ k ] = (uchar)pre_blocks;
      pipe->lane[ k ].out       = (uchar *)out;
      pipe->lane[ k ].acc       = acc;
      pipe->lane[ k ].kind      = FD_BLAKE3_LANE_SINGLE_XOF;
      pipe->lane[ k ].root_len  = (uchar)root_len;
      pipe->lane[ k ].root_flags = FD_BLAKE3_FLAG_CHUNK_END | FD_BLAKE3_FLAG_ROOT;
      pipe->lane[ k ].sub       = !!sub;
      pipe->active_lanes       |= (1U << k);
    } else {
      ulong blocks   = total_sz ? ((total_sz + FD_BLAKE3_BLOCK_SZ - 1UL) >> FD_BLAKE3_BLOCK_LG_SZ) : 1UL;
      ulong tail_len = total_sz - ((blocks - 1UL) << FD_BLAKE3_BLOCK_LG_SZ);

      uchar const * ptr;
      uchar const * tail_ptr;
      if( borrowed && !hdr_sz && !ftr_sz && total_sz ) {
        ptr = body;
        if( tail_len == FD_BLAKE3_BLOCK_SZ ) {
          tail_ptr = body + ((blocks - 1UL) << FD_BLAKE3_BLOCK_LG_SZ);
        } else {
          uchar * tb = pipe->tail_buf[ k ];
          fd_memset( tb + tail_len, 0, FD_BLAKE3_BLOCK_SZ - tail_len );
          fd_memcpy( tb, body + ((blocks - 1UL) << FD_BLAKE3_BLOCK_LG_SZ), tail_len );
          tail_ptr = tb;
        }
      } else {
        uchar * cb = pipe->chunk_buf[ k ];
        if( total_sz ) {
          if( !hdr_sz && !ftr_sz ) fd_memcpy( cb, body, total_sz );
          else                     copy_seg3( cb, hdr, hdr_sz, body, body_sz, ftr, ftr_sz, 0UL, total_sz );
        }
        ulong padded = blocks << FD_BLAKE3_BLOCK_LG_SZ;
        if( padded > total_sz ) fd_memset( cb + total_sz, 0, padded - total_sz );
        ptr      = cb;
        tail_ptr = cb + ((blocks - 1UL) << FD_BLAKE3_BLOCK_LG_SZ);
      }

      lane_load_iv( &pipe->lanes, k );
      pipe->lanes.ctr_lo   [ k ] = 0U;
      pipe->lanes.ctr_hi   [ k ] = 0U;
      pipe->lanes.flags    [ k ] = FD_BLAKE3_FLAG_CHUNK_START;
      pipe->lanes.end_flags[ k ] = FD_BLAKE3_FLAG_CHUNK_END | FD_BLAKE3_FLAG_ROOT;
      pipe->lanes.last_len [ k ] = (uint)tail_len;
      pipe->lanes.ptr      [ k ] = ptr;
      pipe->lanes.tail_ptr [ k ] = tail_ptr;

      pipe->lane_rem      [ k ] = (uchar)blocks;
      pipe->lane[ k ].out       = (uchar *)out;
      pipe->lane[ k ].acc       = NULL;
      pipe->lane[ k ].kind      = FD_BLAKE3_LANE_SINGLE_HASH32;
      pipe->active_lanes       |= (1U << k);
    }
    return;
  }

  /* Multi-chunk message (> 1024 bytes): allocate a tree slot and weave
     its chunks and parents into the pipeline. */

  while( pipe->active_trees == FD_BLAKE3_ALL_TREES_MASK ) pipe_step_once( pipe );
  ulong ti = (ulong)fd_uint_find_lsb( ~pipe->active_trees );
  fd_blake3_pipe_tree_t * t = &pipe->tree[ ti ];

  if( hdr_sz ) fd_memcpy( t->hdr, hdr, hdr_sz );
  if( ftr_sz ) fd_memcpy( t->ftr, ftr, ftr_sz );
  t->body            = body;
  t->hdr_sz          = hdr_sz;
  t->body_sz         = body_sz;
  t->ftr_sz          = ftr_sz;
  t->total_sz        = total_sz;
  t->out             = (uchar *)out;
  t->acc             = acc;
  t->is_xof          = !!is_xof;
  t->sub             = !!sub;
  t->borrowed        = !!borrowed;
  t->total_chunks    = (total_sz + FD_BLAKE3_CHUNK_SZ - 1UL) >> FD_BLAKE3_CHUNK_LG_SZ;
  t->stack_len       = 0U;
  t->stack_merge_rem = 0U;
  t->stack_merging   = 0U;
  t->root_in_flight  = 0U;

  tree_start_subtree( t, 0UL );
  pipe->active_trees |= (1U << ti);

  pipe_fill_lanes( pipe );

  /* If body is ephemeral (borrowed==0), pump until every chunk of t
     has been copied into a lane chunk_buf so the caller can safely
     reuse or release body upon return. */

  if( !borrowed ) {
    while( (pipe->active_trees & (1U << ti)) &&
           t->sub_leaf_cnt &&
           (t->sub_base_chunk + t->sub_dispatched) < t->total_chunks ) {
      pipe_step_once( pipe );
      pipe_fill_lanes( pipe );
    }
  }
}

void
fd_blake3_pipe_push_hash( fd_blake3_pipe_t * pipe,
                          void const *       data,
                          ulong              sz,
                          void *             out,
                          int                borrowed ) {
  pipe_submit( pipe, NULL, 0UL, data, sz, NULL, 0UL, out, NULL, 0, 0, borrowed );
}

void
fd_blake3_pipe_push_xof2048( fd_blake3_pipe_t * pipe,
                             void const *       data,
                             ulong              sz,
                             void *             out,
                             ushort *           acc,
                             int                sub,
                             int                borrowed ) {
  pipe_submit( pipe, NULL, 0UL, data, sz, NULL, 0UL, out, acc, sub, 1, borrowed );
}

void
fd_blake3_pipe_push_xof2048_3( fd_blake3_pipe_t * pipe,
                               void const *       hdr,
                               ulong              hdr_sz,
                               void const *       body,
                               ulong              body_sz,
                               void const *       ftr,
                               ulong              ftr_sz,
                               void *             out,
                               ushort *           acc,
                               int                sub,
                               int                borrowed ) {
  pipe_submit( pipe, hdr, hdr_sz, body, body_sz, ftr, ftr_sz, out, acc, sub, 1, borrowed );
}

int
fd_blake3_pipe_has_out( fd_blake3_pipe_t const * pipe,
                        void const *             out ) {
  uint tm = pipe->active_trees;
  while( tm ) {
    ulong ti = (ulong)fd_uint_find_lsb( tm );
    tm &= tm - 1U;
    if( pipe->tree[ ti ].out == (uchar const *)out ) return 1;
  }
  uint lm = pipe->active_lanes;
  while( lm ) {
    ulong k = (ulong)fd_uint_find_lsb( lm );
    lm &= lm - 1U;
    uchar kind = pipe->lane[ k ].kind;
    if( (kind == FD_BLAKE3_LANE_SINGLE_HASH32 || kind == FD_BLAKE3_LANE_SINGLE_XOF) &&
        pipe->lane[ k ].out == (uchar const *)out ) {
      return 1;
    }
  }
  return 0;
}

void
fd_blake3_pipe_flush( fd_blake3_pipe_t * pipe ) {
  while( pipe->active_lanes || pipe->active_trees ) {
    pipe_step_once( pipe );
  }
  pipe_xof_flush( pipe );
}

/* Single-message fast tree helpers ***********************************/

/* compress_parent1 compresses a single 64-byte parent node (two
   adjacent 32-byte CVs) into out_cv. */

static inline void
compress_parent1( uint       out_cv[ static 8 ],
                  uint const in_cvs[ static 16 ],
                  uint       flags ) {
  fd_blake3_lanes_t lanes;
  lane_load_iv( &lanes, 0UL );
  lanes.ctr_lo   [ 0 ] = 0U;
  lanes.ctr_hi   [ 0 ] = 0U;
  lanes.flags    [ 0 ] = flags;
  lanes.end_flags[ 0 ] = flags;
  lanes.last_len [ 0 ] = (uint)FD_BLAKE3_BLOCK_SZ;
  lanes.ptr      [ 0 ] = (uchar const *)in_cvs;
  lanes.tail_ptr [ 0 ] = (uchar const *)in_cvs;
  fd_blake3_step1( &lanes, 0UL, 1UL, 1 );
  lane_extract_cv( &lanes, 0UL, out_cv );
}

/* cv_stack_push pushes a subtree CV onto cv_stack and merges the top
   two entries merge_cnt times. */

static inline void
cv_stack_push( uint *      cv_stack,
               uint *      cv_stack_len,
               uint const  cv[ static 8 ],
               ulong       merge_cnt ) {
  uint len = *cv_stack_len;
  fd_memcpy( cv_stack + ((ulong)(len++) << 3), cv, 32UL );
  while( merge_cnt-- ) {
    uint * pair = cv_stack + ((ulong)(len - 2U) << 3);
    compress_parent1( pair, pair, FD_BLAKE3_FLAG_PARENT );
    len--;
  }
  *cv_stack_len = len;
}

/* compress_full_chunks_wave compresses n_chunks full 1024-byte chunks
   (1 <= n_chunks <= FD_BLAKE3_PARA_MAX) into out_cvs[0..n_chunks-1]
   in a single SIMD wave. */

static void
compress_full_chunks_wave( uint *        out_cvs,
                           uchar const * data,
                           ulong         n_chunks,
                           ulong         chunk_idx ) {
  fd_blake3_lanes_t lanes;
  lanes_load_iv_all( &lanes );
  uint active = (uint)((1UL << n_chunks) - 1UL);
  for( ulong k=0UL; k<n_chunks; k++ ) {
    uchar const * p = data + (k << FD_BLAKE3_CHUNK_LG_SZ);
    ulong ctr = chunk_idx + k;
    lanes.ctr_lo   [ k ] = (uint)ctr;
    lanes.ctr_hi   [ k ] = (uint)(ctr >> 32);
    lanes.flags    [ k ] = FD_BLAKE3_FLAG_CHUNK_START;
    lanes.end_flags[ k ] = FD_BLAKE3_FLAG_CHUNK_END;
    lanes.last_len [ k ] = (uint)FD_BLAKE3_BLOCK_SZ;
    lanes.ptr      [ k ] = p;
    lanes.tail_ptr [ k ] = p + (15UL << FD_BLAKE3_BLOCK_LG_SZ);
  }
  for( ulong k=n_chunks; k<FD_BLAKE3_PARA_MAX; k++ ) {
    lanes.ptr     [ k ] = fd_blake3_zero_chunk;
    lanes.tail_ptr[ k ] = fd_blake3_zero_chunk;
  }
  fd_blake3_step( &lanes, active, 16UL, active );
  for( ulong k=0UL; k<n_chunks; k++ ) lane_extract_cv( &lanes, k, out_cvs + (k << 3) );
}

/* compress_parents_wave compresses n_pairs adjacent CV pairs
   (in_cvs[2*k] || in_cvs[2*k+1], 1 <= n_pairs <= FD_BLAKE3_PARA_MAX)
   into out_cvs[0..n_pairs-1] in a single SIMD wave. */

static void
compress_parents_wave( uint *       out_cvs,
                       uint const * in_cvs,
                       ulong        n_pairs ) {
  fd_blake3_lanes_t lanes;
  lanes_load_iv_all( &lanes );
  uint active = (uint)((1UL << n_pairs) - 1UL);
  for( ulong k=0UL; k<n_pairs; k++ ) {
    uchar const * p = (uchar const *)(in_cvs + (k << 4));
    lanes.ctr_lo   [ k ] = 0U;
    lanes.ctr_hi   [ k ] = 0U;
    lanes.flags    [ k ] = FD_BLAKE3_FLAG_PARENT;
    lanes.end_flags[ k ] = FD_BLAKE3_FLAG_PARENT;
    lanes.last_len [ k ] = (uint)FD_BLAKE3_BLOCK_SZ;
    lanes.ptr      [ k ] = p;
    lanes.tail_ptr [ k ] = p;
  }
  for( ulong k=n_pairs; k<FD_BLAKE3_PARA_MAX; k++ ) {
    lanes.ptr     [ k ] = fd_blake3_zero_chunk;
    lanes.tail_ptr[ k ] = fd_blake3_zero_chunk;
  }
  fd_blake3_step( &lanes, active, 1UL, active );
  for( ulong k=0UL; k<n_pairs; k++ ) lane_extract_cv( &lanes, k, out_cvs + (k << 3) );
}

/* compress_pow2_subtree compresses an aligned power-of-2 block of
   n_chunks (n_chunks <= 256, multiple of FD_BLAKE3_PARA_MAX) into a
   single subtree CV, running both leaves and upper parent layers at
   full SIMD width. */

static void
compress_pow2_subtree( uint          out_cv[ static 8 ],
                       uchar const * data,
                       ulong         n_chunks,
                       ulong         chunk_idx ) {
  uint cvs[ 256 * 8 ] __attribute__((aligned(64)));
  for( ulong off=0UL; off<n_chunks; off+=FD_BLAKE3_PARA_MAX ) {
    ulong cnt = fd_ulong_min( n_chunks - off, FD_BLAKE3_PARA_MAX );
    compress_full_chunks_wave( cvs + (off << 3), data + (off << FD_BLAKE3_CHUNK_LG_SZ), cnt, chunk_idx + off );
  }
  ulong cnt = n_chunks;
  while( cnt > 1UL ) {
    ulong pairs = cnt >> 1;
    for( ulong off=0UL; off<pairs; off+=FD_BLAKE3_PARA_MAX ) {
      ulong w = fd_ulong_min( pairs - off, FD_BLAKE3_PARA_MAX );
      compress_parents_wave( cvs + (off << 3), cvs + (off << 4), w );
    }
    cnt = pairs;
  }
  fd_memcpy( out_cv, cvs, 32UL );
}

/* compress_chunks_bulk consumes n_chunks full 1024-byte chunks
   (guaranteed non-root) into (cv_stack, cv_stack_len, chunk_idx) using
   the largest aligned power-of-2 subtrees up to 256 chunks. */

static void
compress_chunks_bulk( uint *        cv_stack,
                      uint *        cv_stack_len,
                      ulong *       chunk_idx_p,
                      uchar const * data,
                      ulong         n_chunks ) {
  ulong chunk_idx = *chunk_idx_p;
  while( n_chunks ) {
    /* Largest aligned power-of-2 block <= min(n_chunks, 256) */
    ulong max_align = chunk_idx ? (chunk_idx & (~chunk_idx + 1UL)) : 256UL;
    ulong blk = fd_ulong_min( max_align, 256UL );
    while( blk > n_chunks ) blk >>= 1;

    uint sub_cv[ 8 ];
    compress_pow2_subtree( sub_cv, data, blk, chunk_idx );

    chunk_idx += blk;
    data      += blk << FD_BLAKE3_CHUNK_LG_SZ;
    n_chunks  -= blk;

    /* Number of stack merges = ctz(chunk_idx) - log2(blk) */
    ulong merges = (ulong)fd_ulong_find_lsb( chunk_idx ) - (ulong)fd_ulong_find_lsb( blk );
    cv_stack_push( cv_stack, cv_stack_len, sub_cv, merges );
  }
  *chunk_idx_p = chunk_idx;
}

/* compress_single_chunk hashes a single <=1024B message (32B or 2048B). */

static void
compress_single_chunk( uchar const * data,
                       ulong         sz,
                       void *        hash,
                       int           is_xof ) {
  if( is_xof && sz <= FD_BLAKE3_BLOCK_SZ ) {
    uint root_msg[ 16 ] __attribute__((aligned(64))) = {0};
    if( sz ) fd_memcpy( root_msg, data, sz );
    fd_blake3_xof2048( FD_BLAKE3_IV, root_msg, (uint)sz,
                       FD_BLAKE3_FLAG_CHUNK_START | FD_BLAKE3_FLAG_CHUNK_END | FD_BLAKE3_FLAG_ROOT,
                       (uchar *)hash, NULL, 0 );
    return;
  }

  fd_blake3_lanes_t lanes;
  lane_load_iv( &lanes, 0UL );
  lanes.ctr_lo[ 0 ] = 0U;
  lanes.ctr_hi[ 0 ] = 0U;
  lanes.flags [ 0 ] = FD_BLAKE3_FLAG_CHUNK_START;

  if( is_xof ) {
    ulong pre_blocks = (sz - 1UL) >> FD_BLAKE3_BLOCK_LG_SZ; /* in [1, 15] */
    ulong pre_bytes  = pre_blocks << FD_BLAKE3_BLOCK_LG_SZ;
    ulong root_len   = sz - pre_bytes;

    lanes.end_flags[ 0 ] = 0U;
    lanes.last_len [ 0 ] = (uint)FD_BLAKE3_BLOCK_SZ;
    lanes.ptr      [ 0 ] = data;
    lanes.tail_ptr [ 0 ] = data + ((pre_blocks - 1UL) << FD_BLAKE3_BLOCK_LG_SZ);
    fd_blake3_step1( &lanes, 0UL, pre_blocks, 1 );

    uint cv[ 8 ];
    lane_extract_cv( &lanes, 0UL, cv );
    uint root_msg[ 16 ] __attribute__((aligned(64))) = {0};
    fd_memcpy( root_msg, data + pre_bytes, root_len );
    fd_blake3_xof2048( cv, root_msg, (uint)root_len,
                       FD_BLAKE3_FLAG_CHUNK_END | FD_BLAKE3_FLAG_ROOT,
                       (uchar *)hash, NULL, 0 );
  } else {
    ulong blocks   = sz ? ((sz + FD_BLAKE3_BLOCK_SZ - 1UL) >> FD_BLAKE3_BLOCK_LG_SZ) : 1UL;
    ulong tail_len = sz - ((blocks - 1UL) << FD_BLAKE3_BLOCK_LG_SZ);
    uchar tail[ FD_BLAKE3_BLOCK_SZ ] __attribute__((aligned(64)));

    lanes.end_flags[ 0 ] = FD_BLAKE3_FLAG_CHUNK_END | FD_BLAKE3_FLAG_ROOT;
    lanes.last_len [ 0 ] = (uint)tail_len;
    lanes.ptr      [ 0 ] = sz ? data : fd_blake3_zero_chunk;
    if( tail_len == FD_BLAKE3_BLOCK_SZ ) {
      lanes.tail_ptr[ 0 ] = data + ((blocks - 1UL) << FD_BLAKE3_BLOCK_LG_SZ);
    } else {
      fd_memset( tail + tail_len, 0, FD_BLAKE3_BLOCK_SZ - tail_len );
      if( tail_len ) fd_memcpy( tail, data + ((blocks - 1UL) << FD_BLAKE3_BLOCK_LG_SZ), tail_len );
      lanes.tail_ptr[ 0 ] = tail;
    }
    fd_blake3_step1( &lanes, 0UL, blocks, 1 );

    uint cv[ 8 ];
    lane_extract_cv( &lanes, 0UL, cv );
    fd_memcpy( hash, cv, 32UL );
  }
}

/* fini_multi_tail compresses the remaining tail bytes [data, data+sz)
   (1 <= sz <= PRIVATE_BUF_MAX) into cv_stack, collapses cv_stack to the
   root, and writes the 32B digest or 2048B XOF to hash. */

static void
fini_multi_tail( uint *        cv_stack,
                 uint          cv_stack_len,
                 ulong         chunk_idx,
                 uchar const * data,
                 ulong         sz,
                 void *        hash,
                 int           is_xof ) {
  /* Compress all remaining chunks (1 .. PARA_MAX) in parallel, weaving
     out the shorter final chunk early so full chunks keep running in
     registers with zero wasted steps. */

  ulong n_chunks = (sz + FD_BLAKE3_CHUNK_SZ - 1UL) >> FD_BLAKE3_CHUNK_LG_SZ;
  uint  leaf_cvs[ FD_BLAKE3_PARA_MAX * 8 ];

  if( n_chunks ) {
    ulong last_k   = n_chunks - 1UL;
    ulong last_sz  = sz - (last_k << FD_BLAKE3_CHUNK_LG_SZ); /* in [1, 1024] */
    ulong last_blk = (last_sz + FD_BLAKE3_BLOCK_SZ - 1UL) >> FD_BLAKE3_BLOCK_LG_SZ;
    ulong tail_len = last_sz - ((last_blk - 1UL) << FD_BLAKE3_BLOCK_LG_SZ);

    fd_blake3_lanes_t lanes;
    lanes_load_iv_all( &lanes );
    uchar tail[ FD_BLAKE3_BLOCK_SZ ] __attribute__((aligned(64)));

    for( ulong k=0UL; k<last_k; k++ ) {
      uchar const * p = data + (k << FD_BLAKE3_CHUNK_LG_SZ);
      ulong ctr = chunk_idx + k;
      lanes.ctr_lo   [ k ] = (uint)ctr;
      lanes.ctr_hi   [ k ] = (uint)(ctr >> 32);
      lanes.flags    [ k ] = FD_BLAKE3_FLAG_CHUNK_START;
      lanes.end_flags[ k ] = FD_BLAKE3_FLAG_CHUNK_END;
      lanes.last_len [ k ] = (uint)FD_BLAKE3_BLOCK_SZ;
      lanes.ptr      [ k ] = p;
      lanes.tail_ptr [ k ] = p + (15UL << FD_BLAKE3_BLOCK_LG_SZ);
    }

    {
      uchar const * p = data + (last_k << FD_BLAKE3_CHUNK_LG_SZ);
      ulong ctr = chunk_idx + last_k;
      lanes.ctr_lo   [ last_k ] = (uint)ctr;
      lanes.ctr_hi   [ last_k ] = (uint)(ctr >> 32);
      lanes.flags    [ last_k ] = FD_BLAKE3_FLAG_CHUNK_START;
      lanes.end_flags[ last_k ] = FD_BLAKE3_FLAG_CHUNK_END;
      lanes.last_len [ last_k ] = (uint)tail_len;
      lanes.ptr      [ last_k ] = p;
      if( tail_len == FD_BLAKE3_BLOCK_SZ ) {
        lanes.tail_ptr[ last_k ] = p + ((last_blk - 1UL) << FD_BLAKE3_BLOCK_LG_SZ);
      } else {
        fd_memset( tail + tail_len, 0, FD_BLAKE3_BLOCK_SZ - tail_len );
        fd_memcpy( tail, p + ((last_blk - 1UL) << FD_BLAKE3_BLOCK_LG_SZ), tail_len );
        lanes.tail_ptr[ last_k ] = tail;
      }
    }

    for( ulong k=n_chunks; k<FD_BLAKE3_PARA_MAX; k++ ) {
      lanes.ptr     [ k ] = fd_blake3_zero_chunk;
      lanes.tail_ptr[ k ] = fd_blake3_zero_chunk;
    }

    uint active = (uint)((1UL << n_chunks) - 1UL);
    if( last_blk == 16UL ) {
      fd_blake3_step( &lanes, active, 16UL, active );
      for( ulong k=0UL; k<n_chunks; k++ ) lane_extract_cv( &lanes, k, leaf_cvs + (k << 3) );
    } else {
      fd_blake3_step( &lanes, active, last_blk, 1U << last_k );
      lane_extract_cv( &lanes, last_k, leaf_cvs + (last_k << 3) );
#if FD_BLAKE3_PARA_MAX > 1UL
      if( last_k ) {
        lanes.ptr     [ last_k ] = fd_blake3_zero_chunk;
        lanes.tail_ptr[ last_k ] = fd_blake3_zero_chunk;
        uint rem_active = active & ~(1U << last_k);
        fd_blake3_step( &lanes, rem_active, 16UL - last_blk, rem_active );
        for( ulong k=0UL; k<last_k; k++ ) lane_extract_cv( &lanes, k, leaf_cvs + (k << 3) );
      }
#endif
    }

    /* Fold leaf_cvs[0..n_chunks-1] into cv_stack. */
    ulong pos = 0UL;
    while( pos < n_chunks ) {
      ulong rem = n_chunks - pos;
      ulong max_align = chunk_idx ? (chunk_idx & (~chunk_idx + 1UL)) : FD_BLAKE3_PARA_MAX;
      ulong blk = fd_ulong_min( max_align, FD_BLAKE3_PARA_MAX );
      while( blk > rem ) blk >>= 1;

#if FD_BLAKE3_PARA_MAX > 1UL
      if( blk > 1UL ) {
        int whole_msg = (cv_stack_len == 0U && pos == 0UL && blk == n_chunks);
        ulong cnt = blk;
        uint tmp[ FD_BLAKE3_PARA_MAX * 8 ];
        fd_memcpy( tmp, leaf_cvs + (pos << 3), blk * 32UL );
        while( cnt > (whole_msg ? 2UL : 1UL) ) {
          ulong pairs = cnt >> 1;
          compress_parents_wave( tmp, tmp, pairs );
          cnt = pairs;
        }
        if( whole_msg ) {
          fd_memcpy( cv_stack + 0, tmp + 0, 32UL );
          fd_memcpy( cv_stack + 8, tmp + 8, 32UL );
          cv_stack_len = 2U;
        } else {
          chunk_idx += blk;
          ulong merges = (pos + blk < n_chunks)
                       ? ((ulong)fd_ulong_find_lsb( chunk_idx ) - (ulong)fd_ulong_find_lsb( blk ))
                       : 0UL;
          cv_stack_push( cv_stack, &cv_stack_len, tmp, merges );
        }
        pos += blk;
        continue;
      }
#endif
      chunk_idx += 1UL;
      ulong merges = (pos + 1UL < n_chunks) ? (ulong)fd_ulong_find_lsb( chunk_idx ) : 0UL;
      cv_stack_push( cv_stack, &cv_stack_len, leaf_cvs + (pos << 3), merges );
      pos += 1UL;
    }
  }

  /* Collapse cv_stack right-to-left until 2 root children remain. */

  while( cv_stack_len > 2U ) {
    uint * pair = cv_stack + ((ulong)(cv_stack_len - 2U) << 3);
    compress_parent1( pair, pair, FD_BLAKE3_FLAG_PARENT );
    cv_stack_len--;
  }

  if( is_xof ) {
    fd_blake3_xof2048( FD_BLAKE3_IV, cv_stack, 64U,
                       FD_BLAKE3_FLAG_PARENT | FD_BLAKE3_FLAG_ROOT,
                       (uchar *)hash, NULL, 0 );
  } else {
    uint root_cv[ 8 ];
    compress_parent1( root_cv, cv_stack, FD_BLAKE3_FLAG_PARENT | FD_BLAKE3_FLAG_ROOT );
    fd_memcpy( hash, root_cv, 32UL );
  }
}

/* Single-message public API ******************************************/

fd_blake3_t *
fd_blake3_init( fd_blake3_t * sha ) {
  sha->chunk_idx    = 0UL;
  sha->buf_sz       = 0UL;
  sha->cv_stack_len = 0U;
  return sha;
}

fd_blake3_t *
fd_blake3_append( fd_blake3_t * sha,
                  void const *  _data,
                  ulong         sz ) {
  if( FD_UNLIKELY( !sz ) ) return sha;

  uchar const * data     = (uchar const *)_data;
  ulong         buf_used = sha->buf_sz;

  /* Always keep at least 1 byte buffered when total input > 0 so the
     final chunk's root/non-root status is known at fini(). */

  if( FD_UNLIKELY( buf_used ) ) {
    if( buf_used == FD_BLAKE3_PRIVATE_BUF_MAX ) {
      compress_chunks_bulk( sha->cv_stack, &sha->cv_stack_len, &sha->chunk_idx,
                            sha->buf, FD_BLAKE3_PARA_MAX );
      sha->buf_sz = 0UL;
    } else {
      ulong rem = FD_BLAKE3_PRIVATE_BUF_MAX - buf_used;
      if( sz <= rem ) {
        fd_memcpy( sha->buf + buf_used, data, sz );
        sha->buf_sz = buf_used + sz;
        return sha;
      }
      fd_memcpy( sha->buf + buf_used, data, rem );
      data += rem;
      sz   -= rem;
      compress_chunks_bulk( sha->cv_stack, &sha->cv_stack_len, &sha->chunk_idx,
                            sha->buf, FD_BLAKE3_PARA_MAX );
      sha->buf_sz = 0UL;
    }
  }

  /* Process full PRIVATE_BUF_MAX batches directly from caller memory,
     leaving at least 1 byte (and at most PRIVATE_BUF_MAX bytes) for
     the trailing buffer. */

  if( sz > FD_BLAKE3_PRIVATE_BUF_MAX ) {
    ulong bulk_chunks = ((sz - 1UL) >> FD_BLAKE3_PRIVATE_LG_BUF_MAX) << FD_BLAKE3_PARA_LG_MAX;
    compress_chunks_bulk( sha->cv_stack, &sha->cv_stack_len, &sha->chunk_idx, data, bulk_chunks );
    ulong consumed = bulk_chunks << FD_BLAKE3_CHUNK_LG_SZ;
    data += consumed;
    sz   -= consumed;
  }

  fd_memcpy( sha->buf, data, sz );
  sha->buf_sz = sz;
  return sha;
}

void *
fd_blake3_fini( fd_blake3_t * sha,
                void *        hash ) {
  if( sha->chunk_idx == 0UL && sha->buf_sz <= FD_BLAKE3_CHUNK_SZ ) {
    compress_single_chunk( sha->buf, sha->buf_sz, hash, 0 );
  } else {
    fini_multi_tail( sha->cv_stack, sha->cv_stack_len, sha->chunk_idx,
                     sha->buf, sha->buf_sz, hash, 0 );
  }
  return hash;
}

void *
fd_blake3_fini_2048( fd_blake3_t * sha,
                     void *        hash ) {
  if( sha->chunk_idx == 0UL && sha->buf_sz <= FD_BLAKE3_CHUNK_SZ ) {
    compress_single_chunk( sha->buf, sha->buf_sz, hash, 1 );
  } else {
    fini_multi_tail( sha->cv_stack, sha->cv_stack_len, sha->chunk_idx,
                     sha->buf, sha->buf_sz, hash, 1 );
  }
  return hash;
}

static void *
blake3_hash_impl( void const * _data,
                  ulong        sz,
                  void *       hash,
                  int          is_xof ) {
  uchar const * data = (uchar const *)_data;
  if( sz <= FD_BLAKE3_CHUNK_SZ ) {
    compress_single_chunk( data, sz, hash, is_xof );
    return hash;
  }

  uint  cv_stack[ FD_BLAKE3_ROW_CNT * 8 ] __attribute__((aligned(64)));
  uint  cv_stack_len = 0U;
  ulong chunk_idx    = 0UL;

  if( sz > FD_BLAKE3_PRIVATE_BUF_MAX ) {
    ulong bulk_chunks = ((sz - 1UL) >> FD_BLAKE3_PRIVATE_LG_BUF_MAX) << FD_BLAKE3_PARA_LG_MAX;
    compress_chunks_bulk( cv_stack, &cv_stack_len, &chunk_idx, data, bulk_chunks );
    ulong consumed = bulk_chunks << FD_BLAKE3_CHUNK_LG_SZ;
    data += consumed;
    sz   -= consumed;
  }

  fini_multi_tail( cv_stack, cv_stack_len, chunk_idx, data, sz, hash, is_xof );
  return hash;
}

void *
fd_blake3_hash( void const * data,
                ulong        sz,
                void *       hash ) {
  return blake3_hash_impl( data, sz, hash, 0 );
}

void *
fd_blake3_hash_2048( void const * data,
                     ulong        sz,
                     void *       hash ) {
  return blake3_hash_impl( data, sz, hash, 1 );
}
