/* CBMC formal verification proofs for fd_blake3's tree-reduction state
   machine and 3-segment scatter-gather copy logic.

   Directly #includes the production fd_blake3.c with the scalar
   reference backend (FD_BLAKE3_PARA_MAX=1) and an algebraic BLAKE3
   tree-interval mock:

   - Every parent compression asserts the exact canonical BLAKE3 binary
     split condition on child intervals [a, m) and [m, b):
       (1) left_len = m - a is a power of 2,
       (2) a is aligned to left_len (a % left_len == 0), and
       (3) 1 <= (b - m) <= left_len
           (left_len is the largest power of 2 strictly less than b - a).
   - By induction on (b - a), there is a unique binary tree over [0, N)
     satisfying (1)-(3): the canonical BLAKE3 Merkle tree.

   Proofs verified under `make proof` (`cbmc --c17 -DCBMC --function cbmc_main`):
   1. proof_copy_seg3:
      Exhaustive memory safety and byte-for-byte equivalence of
      copy_seg3 against flat concatenation hdr || body || ftr.
   2. proof_tree_inductive:
      Inductive proof over multi-chunk message sizes total_chunks in
      [2, 4096] (up to 4 MiB) and all 16-chunk aligned positions
      base < total_chunks (up to 4 active CV stack entries) that
      tree_start_subtree + tree_check_advance + stack merges:
        - never overflow sub_cv[32*8] or stack_cv[32*8],
        - never underflow stack_len - 2,
        - preserve the BLAKE3 binary Merkle CV stack invariant on every
          non-final 16-chunk subtree, and
        - collapse to the unique canonical BLAKE3 root covering
          [0, total_chunks) on the final subtree (for both 32B digest
          and 2048B XOF).
   3. proof_pipe_single_chunk:
      Verifies single-chunk (0..1024 B) hash32 and XOF2048 lane setup,
      CHUNK_START/CHUNK_END/ROOT flags, and fused add/sub accumulation. */

#if !defined(CBMC)
#error "Intended to only be used from CBMC"
#endif

#define FD_HAS_AVX512 0
#define FD_HAS_AVX    0
#define FD_HAS_SSE    0
#define FD_HAS_SVE2   0

#include "fd_blake3.c"

void
fd_log_private_1( int          level,
                  long         now,
                  char const * file,
                  int          line,
                  char const * func,
                  char const * msg ) {
  (void)level; (void)now; (void)file; (void)line; (void)func; (void)msg;
}

void
fd_log_private_2( int          level,
                  long         now,
                  char const * file,
                  int          line,
                  char const * func,
                  char const * msg ) {
  (void)level; (void)now; (void)file; (void)line; (void)func; (void)msg;
  __CPROVER_assert( 0, "FD_LOG_ERR reached" );
}

char const *
fd_log_private_0( char const * fmt, ... ) {
  (void)fmt;
  return "";
}

/* Algebraic BLAKE3 tree-interval encoding ****************************

   Each 8-word CV encodes an interval over chunk indices [lo, hi):
     cv[0] = tag (CV_TAG_INPROG, CV_TAG_NONROOT, CV_TAG_ROOT)
     cv[1] = lo (inclusive, 32-bit chunk index <= 2^31)
     cv[2] = hi (exclusive, 32-bit chunk index <= 2^31)
     cv[3] = byte_len (used for single-chunk byte tracking)
     cv[4] = blocks_seen (when CV_TAG_INPROG) */

#define CV_TAG_INPROG  (0xB3010101U)
#define CV_TAG_NONROOT (0xB3020202U)
#define CV_TAG_ROOT    (0xB3030303U)

static int
cv_is_iv( uint const cv[ 8 ] ) {
  return cv[0]==FD_BLAKE3_IV[0] && cv[1]==FD_BLAKE3_IV[1] &&
         cv[2]==FD_BLAKE3_IV[2] && cv[3]==FD_BLAKE3_IV[3] &&
         cv[4]==FD_BLAKE3_IV[4] && cv[5]==FD_BLAKE3_IV[5] &&
         cv[6]==FD_BLAKE3_IV[6] && cv[7]==FD_BLAKE3_IV[7];
}

static void
check_parent_combine( uint const left [ 8 ],
                      uint const right[ 8 ],
                      uint       flags,
                      uint       out  [ 8 ] ) {
  __CPROVER_assert( (flags & FD_BLAKE3_FLAG_PARENT) != 0U, "parent flag set" );
  __CPROVER_assert( (flags & (FD_BLAKE3_FLAG_CHUNK_START | FD_BLAKE3_FLAG_CHUNK_END)) == 0U,
                    "parent has no chunk flags" );

  __CPROVER_assert( left [0] == CV_TAG_NONROOT, "left child is valid non-root CV" );
  __CPROVER_assert( right[0] == CV_TAG_NONROOT, "right child is valid non-root CV" );
  __CPROVER_assert( left [2] == right[1],       "children are contiguous intervals" );

  uint left_len  = left [2] - left [1];
  uint right_len = right[2] - right[1];

  __CPROVER_assert( left_len > 0U && (left_len & (left_len - 1U)) == 0U,
                    "left subtree size is a power of 2" );
  __CPROVER_assert( (left[1] & (left_len - 1U)) == 0U,
                    "left subtree start is aligned to left_len" );
  __CPROVER_assert( right_len > 0U && right_len <= left_len,
                    "left_len is largest power of 2 < total subtree size" );

  out[0] = (flags & FD_BLAKE3_FLAG_ROOT) ? CV_TAG_ROOT : CV_TAG_NONROOT;
  out[1] = left[1];
  out[2] = right[2];
  out[3] = left[3] + right[3];
  out[4] = 0U; out[5] = 0U; out[6] = 0U; out[7] = 0U;
}

static void
mock_step_lane( fd_blake3_lanes_t * lanes,
                ulong               k,
                ulong               steps,
                int                 is_end ) {
  if( lanes->ptr[ k ] == fd_blake3_zero_chunk &&
      lanes->tail_ptr[ k ] == fd_blake3_zero_chunk ) {
    return;
  }

  __CPROVER_assert( steps >= 1UL && steps <= 16UL, "valid step count" );

  uint cv[ 8 ];
  for( ulong w=0UL; w<8UL; w++ ) cv[ w ] = lanes->cv[ w ][ k ];

  uint flags = lanes->flags[ k ];
  uint ctr   = lanes->ctr_lo[ k ];

  if( flags & FD_BLAKE3_FLAG_PARENT ) {
    __CPROVER_assert( steps == 1UL && is_end, "parent is always 1 final block" );
    __CPROVER_assert( ctr == 0U && lanes->ctr_hi[ k ] == 0U, "parent counter is 0" );
    __CPROVER_assert( cv_is_iv( cv ), "parent starts from IV" );
    __CPROVER_assert( lanes->last_len[ k ] == 64U, "parent block_len is 64" );

    uint const * msg = (uint const *)lanes->tail_ptr[ k ];
    uint out_cv[ 8 ];
    check_parent_combine( msg, msg + 8, flags | lanes->end_flags[ k ], out_cv );
    for( ulong w=0UL; w<8UL; w++ ) lanes->cv[ w ][ k ] = out_cv[ w ];
    return;
  }

  for( ulong s=0UL; s<16UL; s++ ) {
    if( s >= steps ) break;
    int  last_step = is_end && (s == steps - 1UL);
    uint bflags    = last_step ? (flags | lanes->end_flags[ k ]) : flags;
    uint blen      = last_step ? lanes->last_len[ k ] : 64U;

    __CPROVER_assert( blen <= 64U, "block_len <= 64" );

    if( cv_is_iv( cv ) ) {
      __CPROVER_assert( (bflags & FD_BLAKE3_FLAG_CHUNK_START) != 0U,
                        "first block of chunk has CHUNK_START" );
      cv[0] = CV_TAG_INPROG;
      cv[1] = ctr;
      cv[2] = ctr + 1U;
      cv[3] = blen;
      cv[4] = 1U;
      cv[5] = 0U; cv[6] = 0U; cv[7] = 0U;
    } else {
      __CPROVER_assert( cv[0] == CV_TAG_INPROG, "continuing in-progress chunk" );
      __CPROVER_assert( (bflags & FD_BLAKE3_FLAG_CHUNK_START) == 0U,
                        "CHUNK_START cleared after first block" );
      __CPROVER_assert( cv[1] == ctr, "chunk counter preserved across steps" );
      cv[3] += blen;
      cv[4] += 1U;
    }

    __CPROVER_assert( cv[4] <= 16U && cv[3] <= 1024U, "chunk within 16 blocks / 1024 B" );

    if( bflags & FD_BLAKE3_FLAG_CHUNK_END ) {
      __CPROVER_assert( last_step, "CHUNK_END only on final step" );
      cv[0] = (bflags & FD_BLAKE3_FLAG_ROOT) ? CV_TAG_ROOT : CV_TAG_NONROOT;
    } else {
      __CPROVER_assert( (bflags & FD_BLAKE3_FLAG_ROOT) == 0U, "ROOT requires CHUNK_END" );
      __CPROVER_assert( blen == 64U, "non-final chunk block must be 64 B" );
    }

    flags &= ~FD_BLAKE3_FLAG_CHUNK_START;
  }

  for( ulong w=0UL; w<8UL; w++ ) lanes->cv[ w ][ k ] = cv[ w ];
  if( !is_end ) {
    lanes->ptr  [ k ] += steps * FD_BLAKE3_BLOCK_SZ;
    lanes->flags[ k ]  = flags;
  }
}

void
fd_blake3_ref_step1( fd_blake3_lanes_t * lanes,
                     ulong               lane,
                     ulong               steps,
                     int                 is_end ) {
  mock_step_lane( lanes, lane, steps, is_end );
}

void
fd_blake3_ref_xof2048( uint const * FD_RESTRICT root_cv,
                       uint const * FD_RESTRICT root_msg,
                       uint                     block_len,
                       uint                     flags,
                       uchar * FD_RESTRICT      out,
                       ushort * FD_RESTRICT     acc,
                       int                      sub ) {
  __CPROVER_assert( (flags & FD_BLAKE3_FLAG_ROOT) != 0U, "xof2048 has ROOT flag" );
  __CPROVER_assert( block_len <= 64U, "xof2048 block_len <= 64" );

  uint res[ 8 ];
  if( flags & FD_BLAKE3_FLAG_PARENT ) {
    __CPROVER_assert( cv_is_iv( root_cv ), "parent xof2048 starts from IV" );
    __CPROVER_assert( block_len == 64U,    "parent xof2048 block_len == 64" );
    check_parent_combine( root_msg, root_msg + 8, flags, res );
  } else {
    __CPROVER_assert( (flags & FD_BLAKE3_FLAG_CHUNK_END) != 0U,
                      "single-chunk xof2048 has CHUNK_END" );
    if( cv_is_iv( root_cv ) ) {
      __CPROVER_assert( (flags & FD_BLAKE3_FLAG_CHUNK_START) != 0U,
                        "<=64B xof2048 has CHUNK_START" );
      res[0] = CV_TAG_ROOT;
      res[1] = 0U;
      res[2] = 1U;
      res[3] = block_len;
      res[4] = 1U;
      res[5] = 0U; res[6] = 0U; res[7] = 0U;
    } else {
      __CPROVER_assert( root_cv[0] == CV_TAG_INPROG, "continuing single-chunk xof2048" );
      __CPROVER_assert( (flags & FD_BLAKE3_FLAG_CHUNK_START) == 0U,
                        "65..1024B xof2048 has CHUNK_START cleared" );
      __CPROVER_assert( root_cv[1] == 0U && root_cv[2] == 1U, "single-chunk counter 0" );
      __CPROVER_assert( root_cv[3] + block_len <= 1024U, "single-chunk <= 1024 B" );
      res[0] = CV_TAG_ROOT;
      res[1] = 0U;
      res[2] = 1U;
      res[3] = root_cv[3] + block_len;
      res[4] = root_cv[4] + 1U;
      res[5] = 0U; res[6] = 0U; res[7] = 0U;
    }
  }

  if( out ) {
    for( ulong w=0UL; w<8UL; w++ ) ((uint *)out)[ w ] = res[ w ];
  }
  if( acc ) {
    ushort v = (ushort)res[3];
    acc[0] = sub ? (ushort)(acc[0] - v) : (ushort)(acc[0] + v);
  }
}

/* Proof 1: copy_seg3 exact scatter-gather equivalence ****************/

static void
proof_copy_seg3( void ) {
  uchar hdr [ 4 ];
  uchar body[ 8 ];
  uchar ftr [ 4 ];
  uchar ref [ 16 ];
  uchar dst [ 16 ];

  ulong hdr_sz;  __CPROVER_assume( hdr_sz  <= 4UL );
  ulong body_sz; __CPROVER_assume( body_sz <= 8UL );
  ulong ftr_sz;  __CPROVER_assume( ftr_sz  <= 4UL );

  ulong total_sz = hdr_sz + body_sz + ftr_sz;
  ulong off; __CPROVER_assume( off <= total_sz );
  ulong len; __CPROVER_assume( len <= total_sz - off );

  for( ulong i=0UL; i<4UL; i++ ) { if( i < hdr_sz  ) ref[ i ]                    = hdr [ i ]; }
  for( ulong i=0UL; i<8UL; i++ ) { if( i < body_sz ) ref[ hdr_sz + i ]           = body[ i ]; }
  for( ulong i=0UL; i<4UL; i++ ) { if( i < ftr_sz  ) ref[ hdr_sz + body_sz + i ] = ftr [ i ]; }

  if( len ) {
    copy_seg3( dst, hdr, hdr_sz, body, body_sz, ftr, ftr_sz, off, len );
    for( ulong i=0UL; i<16UL; i++ ) {
      if( i < len ) __CPROVER_assert( dst[ i ] == ref[ off + i ], "copy_seg3 matches flat concat" );
    }
  }
}

/* Proof 2: Inductive proof of tree_start_subtree + tree_check_advance
   + stack collapse for total_chunks in [2, 4096] and all 16-chunk
   aligned positions base < total_chunks (up to 4 active stack entries).

   Inductive invariant at chunk offset base = 16 * g:
   stack_cv[0..stack_len-1] holds one valid non-root CV per 1-bit of g
   (from MSB to LSB), covering contiguous aligned power-of-2 intervals
   partitioning [0, base). */

static void
proof_tree_inductive( void ) {
  /* Inductive step over total_chunks in [2, 4096] (up to 4 MiB) and
     all 16-chunk-aligned positions base < total_chunks with up to 4
     active CV stack entries (covering every R in [1..16], power-of-2
     whole-message bypasses, and multi-level stack merges). */
  ulong total_chunks;
  __CPROVER_assume( total_chunks >= 2UL && total_chunks <= 4096UL );

  int is_xof;
  __CPROVER_assume( is_xof == 0 || is_xof == 1 );

  fd_blake3_pipe_t pipe[ 1 ];
  fd_blake3_pipe_init( pipe );

  uint out[ 8 ] = {0};
  fd_blake3_pipe_tree_t * t = &pipe->tree[ 0 ];
  t->total_chunks    = total_chunks;
  t->out             = (uchar *)out;
  t->acc             = NULL;
  t->is_xof          = !!is_xof;
  t->sub             = 0U;
  t->borrowed        = 1U;
  t->stack_merge_rem = 0U;
  t->stack_merging   = 0U;
  t->root_in_flight  = 0U;
  pipe->active_trees = 1U;

  uint slen;
  __CPROVER_assume( slen <= 4U );
  uint cur       = 0U;
  uint prev_span = 0U;
  for( uint i=0U; i<4U; i++ ) {
    if( i < slen ) {
      uint shift;
      __CPROVER_assume( shift <= 7U );
      uint span = 16U << shift;
      if( i > 0U ) __CPROVER_assume( span < prev_span );
      __CPROVER_assume( (cur & (span - 1U)) == 0U );
      __CPROVER_assume( (ulong)cur + (ulong)span < total_chunks );
      t->stack_cv[ (i << 3) + 0U ] = CV_TAG_NONROOT;
      t->stack_cv[ (i << 3) + 1U ] = cur;
      t->stack_cv[ (i << 3) + 2U ] = cur + span;
      t->stack_cv[ (i << 3) + 3U ] = 0U;
      cur      += span;
      prev_span = span;
    }
  }
  t->stack_len = slen;
  ulong base = (ulong)cur;

  /* Execute production tree_start_subtree */
  tree_start_subtree( t, base );
  uint R = t->sub_leaf_cnt;
  __CPROVER_assert( R >= 1U && R <= 16U, "R in [1, 16]" );

  /* Populate completed leaves 16 .. 16+R-1 in sub_cv (constant index i) */
  for( uint i=0U; i<16U; i++ ) {
    if( i < R ) {
      t->sub_cv[ ((16U + i) << 3) + 0U ] = CV_TAG_NONROOT;
      t->sub_cv[ ((16U + i) << 3) + 1U ] = (uint)(base + (ulong)i);
      t->sub_cv[ ((16U + i) << 3) + 2U ] = (uint)(base + (ulong)i + 1UL);
      t->sub_cv[ ((16U + i) << 3) + 3U ] = 0U;
      t->sub_done_mask |= (1U << (16U + i));
    }
  }
  t->sub_dispatched = R;

  /* Evaluate every valid internal parent in heap bottom-up order (15..1)
     and verify every single parent satisfies the exact BLAKE3 split rule. */
  for( uint p=15U; p>=1U; p-- ) {
    if( t->valid_parents & (1U << p) ) {
      __CPROVER_assert( (t->sub_done_mask & (1U << (2U * p))) &&
                        (t->sub_done_mask & (1U << (2U * p + 1U))),
                        "both children completed before parent" );
      uint const * lc = t->sub_cv + ((ulong)(2U * p     ) << 3);
      uint const * rc = t->sub_cv + ((ulong)(2U * p + 1U) << 3);
      uint         pc[ 8 ];
      check_parent_combine( lc, rc, FD_BLAKE3_FLAG_PARENT, pc );
      t->sub_cv[ (p << 3) + 0U ] = pc[0];
      t->sub_cv[ (p << 3) + 1U ] = pc[1];
      t->sub_cv[ (p << 3) + 2U ] = pc[2];
      t->sub_cv[ (p << 3) + 3U ] = pc[3];
      t->sub_done_mask |= (1U << p);
    }
  }

  /* Execute production tree_check_advance */
  tree_check_advance( pipe, 0UL );

  __CPROVER_assert( t->stack_len <= FD_BLAKE3_ROW_CNT, "stack_cv never overflows 32" );

  int is_last = (base + (ulong)R == total_chunks);

  if( is_last && is_xof && t->stack_merge_rem == 0U ) {
    __CPROVER_assert( pipe->active_trees == 0U,     "tree retired" );
    __CPROVER_assert( out[0] == CV_TAG_ROOT,        "XOF root tag" );
    __CPROVER_assert( out[1] == 0U,                 "XOF covers from 0" );
    __CPROVER_assert( out[2] == (uint)total_chunks, "XOF covers all chunks" );
    return;
  }

  /* Execute the stack_merge_rem merges scheduled by tree_check_advance.
     Keep the running top-of-stack CV in a local variable so CBMC does
     zero symbolic writes into stack_cv inside the loop. */
  __CPROVER_assert( t->stack_merge_rem <= 6U, "bounded stack_merge_rem" );
  if( t->stack_merge_rem ) {
    __CPROVER_assert( t->stack_len >= t->stack_merge_rem + 1U, "stack has enough entries" );
    uint top[ 8 ];
    uint const * init_top = t->stack_cv + ((ulong)(t->stack_len - 1U) << 3);
    top[0] = init_top[0]; top[1] = init_top[1]; top[2] = init_top[2]; top[3] = 0U;
    for( uint m=0U; m<6U; m++ ) {
      if( !t->stack_merge_rem ) break;
      __CPROVER_assert( t->stack_len >= 2U, "at least 2 CVs on stack for merge" );
      uint const * left = t->stack_cv + ((ulong)(t->stack_len - 2U) << 3);
      uint merged[ 8 ];
      check_parent_combine( left, top, FD_BLAKE3_FLAG_PARENT, merged );
      top[0] = merged[0]; top[1] = merged[1]; top[2] = merged[2]; top[3] = 0U;
      t->stack_len--;
      t->stack_merge_rem--;
    }
    uint * dst = t->stack_cv + ((ulong)(t->stack_len - 1U) << 3);
    dst[0] = top[0]; dst[1] = top[1]; dst[2] = top[2]; dst[3] = 0U;
  }
  __CPROVER_assert( t->stack_merge_rem == 0U, "all scheduled merges completed" );

  if( is_last ) {
    __CPROVER_assert( t->sub_leaf_cnt == 0U, "no more subtrees" );
    __CPROVER_assert( t->stack_len == 2U,    "exactly 2 root children remain" );
    uint root[ 8 ];
    check_parent_combine( t->stack_cv, t->stack_cv + 8,
                          FD_BLAKE3_FLAG_PARENT | FD_BLAKE3_FLAG_ROOT, root );
    __CPROVER_assert( root[0] == CV_TAG_ROOT,        "final root tag" );
    __CPROVER_assert( root[1] == 0U,                 "final tree starts at 0" );
    __CPROVER_assert( root[2] == (uint)total_chunks, "final tree covers [0, total_chunks)" );
  } else {
    /* Verify inductive post-state: stack_cv[0..stack_len-1] is again a
       valid strictly-decreasing aligned power-of-2 partition of
       [0, base + 16)! */
    ulong next = base + 16UL;
    __CPROVER_assert( t->sub_base_chunk == next, "advanced to next 16-chunk subtree" );
    __CPROVER_assert( t->stack_len >= 1U && t->stack_len <= 5U, "post-state stack_len in [1,5]" );
    uint post_cur  = 0U;
    uint post_prev = 0U;
    for( uint i=0U; i<5U; i++ ) {
      if( i < t->stack_len ) {
        uint tag  = t->stack_cv[ (i << 3) + 0U ];
        uint lo   = t->stack_cv[ (i << 3) + 1U ];
        uint hi   = t->stack_cv[ (i << 3) + 2U ];
        uint span = hi - lo;
        __CPROVER_assert( tag == CV_TAG_NONROOT,                   "post-state CV valid" );
        __CPROVER_assert( lo == post_cur,                          "post-state contiguous" );
        __CPROVER_assert( span >= 16U && (span & (span - 1U))==0U, "post-state power-of-2 >= 16" );
        __CPROVER_assert( (lo & (span - 1U)) == 0U,                "post-state aligned" );
        if( i > 0U ) __CPROVER_assert( span < post_prev,           "post-state strictly decreasing" );
        post_cur  = hi;
        post_prev = span;
      }
    }
    __CPROVER_assert( (ulong)post_cur == next, "post-state partitions [0, base+16)" );
  }
}

/* Proof 3: Single-chunk (0..1024 B) pipeline hash32 & XOF2048 +
   fused add/sub accumulation. */

static void
proof_pipe_single_chunk( void ) {
  static uchar dummy[ 1024 ];
  uint out_h[ 8 ] = {0};
  uint out_x[ 8 ] = {0};

  /* 1. Exhaustive symbolic proof of compress_single_chunk for ALL
        single-chunk lengths 0..1024 (both 32B digest and 2048B XOF). */
  ulong sz;
  __CPROVER_assume( sz <= 1024UL );
  compress_single_chunk( dummy, sz, out_h, 0 );
  __CPROVER_assert( out_h[0] == CV_TAG_ROOT && out_h[1] == 0U && out_h[2] == 1U && out_h[3] == (uint)sz,
                    "compress_single_chunk hash32 exact" );
  compress_single_chunk( dummy, sz, out_x, 1 );
  __CPROVER_assert( out_x[0] == CV_TAG_ROOT && out_x[1] == 0U && out_x[2] == 1U && out_x[3] == (uint)sz,
                    "compress_single_chunk xof2048 exact" );

  /* 2. Concrete boundary lengths through the full pipe_submit +
        pipe_step_once path (<=64B fast path, 65B, 273B Solana stake,
        1023B, 1024B full chunk, 3-segment gather, fused add/sub). */
  static ulong const lens[ 7 ] = { 0UL, 1UL, 64UL, 65UL, 273UL, 1023UL, 1024UL };
  ushort acc[ 1 ] = {0};
  ushort exp_acc  = 0U;

  fd_blake3_pipe_t pipe[ 1 ];
  fd_blake3_pipe_init( pipe );

  for( ulong i=0UL; i<7UL; i++ ) {
    ulong l   = lens[ i ];
    int   sub = (int)(i & 1UL);
    uint  o[ 8 ] = {0};
    fd_blake3_pipe_push_xof2048( pipe, dummy, l, o, acc, sub, 1 );
    if( pipe->active_lanes ) pipe_step_once( pipe );
    __CPROVER_assert( pipe->active_lanes == 0U && pipe->active_trees == 0U, "pipe drained" );
    __CPROVER_assert( o[0] == CV_TAG_ROOT && o[1] == 0U && o[2] == 1U && o[3] == (uint)l,
                      "pipe xof2048 exact" );
    exp_acc = sub ? (ushort)(exp_acc - (ushort)l) : (ushort)(exp_acc + (ushort)l);

    uint oh[ 8 ] = {0};
    fd_blake3_pipe_push_hash( pipe, dummy, l, oh, 1 );
    if( pipe->active_lanes ) pipe_step_once( pipe );
    __CPROVER_assert( pipe->active_lanes == 0U && pipe->active_trees == 0U, "pipe hash drained" );
    __CPROVER_assert( oh[0] == CV_TAG_ROOT && oh[1] == 0U && oh[2] == 1U && oh[3] == (uint)l,
                      "pipe hash32 exact" );
  }
  __CPROVER_assert( acc[0] == exp_acc, "pipe fused add/sub exact" );

  /* 3-segment Solana account layout (8B hdr + 200B body + 65B ftr = 273B) */
  uint o3[ 8 ] = {0};
  fd_blake3_pipe_push_xof2048_3( pipe, dummy, 8UL, dummy, 200UL, dummy, 65UL, o3, acc, 0, 1 );
  if( pipe->active_lanes ) pipe_step_once( pipe );
  __CPROVER_assert( pipe->active_lanes == 0U && pipe->active_trees == 0U, "pipe seg3 drained" );
  __CPROVER_assert( o3[0] == CV_TAG_ROOT && o3[1] == 0U && o3[2] == 1U && o3[3] == 273U,
                    "pipe seg3 xof2048 exact" );
  __CPROVER_assert( acc[0] == (ushort)(exp_acc + 273U), "pipe seg3 acc exact" );
}

void
cbmc_main( void ) {
  proof_copy_seg3();
  proof_tree_inductive();
  proof_pipe_single_chunk();
}
