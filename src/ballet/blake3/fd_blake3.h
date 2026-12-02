#ifndef HEADER_fd_src_ballet_blake3_fd_blake3_h
#define HEADER_fd_src_ballet_blake3_fd_blake3_h

#include "../fd_ballet_base.h"

/* fd_blake3 provides APIs for BLAKE3 hashing and 2048-byte XOF (LtHash)
   expansion.

   The BLAKE3 specification is available here:
   https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf

   ### High-level overview

   fd_blake3 provides the "hash" mode of BLAKE3 with 32-byte digest or
   2048-byte XOF (LtHash) output.  Keyed hashing and key derivation are
   not supported.

   Two APIs are provided over the same underlying SIMD compression and
   XOF kernels:

   1. Single-message API:
      - One-shot: fd_blake3_hash / fd_blake3_hash_2048
      - Streaming: fd_blake3_{init,append,fini,fini_2048}

   2. Pipelined multi-message API (fd_blake3_pipe_t):
      Continuously weaves messages of arbitrary sizes (0 bytes to 2 TiB)
      and their internal Merkle tree nodes in and out of all available
      SIMD lanes (16 on AVX-512, 8 on AVX2, 4 on SVE2, 1 on SSE/ref).
      Unlike an all-or-nothing batch API, when any lane finishes a short
      chunk or 1-block parent node, a new chunk or parent node is
      immediately woven into that lane while longer chunks continue
      uninterrupted in the remaining lanes.

      Supports both 32-byte digests and 2048-byte XOF outputs (with
      optional fused LtHash uint16 add/sub accumulation), contiguous or
      3-segment scatter-gather inputs (e.g. Solana accounts), and both
      borrowed (zero-copy) and copied (ephemeral) input lifetimes. */

/* Protocol constants *************************************************/

#define FD_BLAKE3_BLOCK_LG_SZ    (6)
#define FD_BLAKE3_BLOCK_SZ       (64UL)

#define FD_BLAKE3_OUTCHAIN_LG_SZ (5)
#define FD_BLAKE3_OUTCHAIN_SZ    (32UL)

#define FD_BLAKE3_CHUNK_LG_SZ    (10)
#define FD_BLAKE3_CHUNK_SZ       (1024UL)

#define FD_BLAKE3_KEY_SZ         (32UL)

/* Implementation constants *******************************************/

/* FD_BLAKE3_ROW_CNT is the max supported tree height of fd_blake3. */

#define FD_BLAKE3_ROW_CNT (32UL)

/* FD_BLAKE3_INPUT_MAX_SZ is the max supported message size of
   fd_blake3, derived by FD_BLAKE3_ROW_CNT.  (2 TiB) */

#define FD_BLAKE3_INPUT_MAX_SZ ((1UL<<(FD_BLAKE3_ROW_CNT-1UL))<<FD_BLAKE3_CHUNK_LG_SZ)

#if FD_HAS_AVX512
#define FD_BLAKE3_PARA_LG_MAX (4UL)
#elif FD_HAS_AVX
#define FD_BLAKE3_PARA_LG_MAX (3UL)
#elif FD_HAS_SVE2
#define FD_BLAKE3_PARA_LG_MAX (2UL)
#else
#define FD_BLAKE3_PARA_LG_MAX (0UL)
#endif
#define FD_BLAKE3_PARA_MAX (1UL<<FD_BLAKE3_PARA_LG_MAX)

#define FD_BLAKE3_PRIVATE_LG_BUF_MAX (FD_BLAKE3_PARA_LG_MAX+FD_BLAKE3_CHUNK_LG_SZ)
#define FD_BLAKE3_PRIVATE_BUF_MAX    (1UL<<FD_BLAKE3_PRIVATE_LG_BUF_MAX)

/* Single-message streaming state *************************************/

struct __attribute__((aligned(64))) fd_blake3 {
  uint  cv_stack[ FD_BLAKE3_ROW_CNT * 8 ] __attribute__((aligned(64))); /* BLAKE3 Merkle CV stack (32 x 8 words) */
  uchar buf     [ FD_BLAKE3_PRIVATE_BUF_MAX ] __attribute__((aligned(64))); /* buffered input bytes */
  ulong chunk_idx;                                                          /* full chunks already committed to cv_stack */
  ulong buf_sz;                                                             /* valid bytes in buf [0, PRIVATE_BUF_MAX] */
  uint  cv_stack_len;                                                       /* number of CVs currently on cv_stack */
};

typedef struct fd_blake3 fd_blake3_t;

/* Pipelined multi-lane engine state **********************************/

/* fd_blake3_lanes_t holds the Structure-of-Arrays SIMD lane state for
   FD_BLAKE3_PARA_MAX concurrent BLAKE3 compression lanes.  Each row of
   cv[w] is 64-byte aligned on AVX-512 (32-byte aligned on AVX2) so all
   lanes load/store as aligned SIMD vectors while weaving a single lane
   in or out costs only 8 scalar word accesses. */

struct __attribute__((aligned(64))) fd_blake3_lanes {
  uint          cv       [ 8 ][ FD_BLAKE3_PARA_MAX ]; /* SoA chaining value words */
  uint          ctr_lo   [ FD_BLAKE3_PARA_MAX ];      /* low 32 bits of chunk counter */
  uint          ctr_hi   [ FD_BLAKE3_PARA_MAX ];      /* high 32 bits of chunk counter */
  uint          flags    [ FD_BLAKE3_PARA_MAX ];      /* per-lane block flags (CHUNK_START cleared after step 0) */
  uint          end_flags[ FD_BLAKE3_PARA_MAX ];      /* extra flags ORed on final block (CHUNK_END / ROOT) */
  uint          last_len [ FD_BLAKE3_PARA_MAX ];      /* byte length of final block in [0,64] */
  uchar const * ptr      [ FD_BLAKE3_PARA_MAX ];      /* current 64-byte block pointer (advanced per step) */
  uchar const * tail_ptr [ FD_BLAKE3_PARA_MAX ];      /* padded 64-byte final block pointer */
};

typedef struct fd_blake3_lanes fd_blake3_lanes_t;

/* FD_BLAKE3_PIPE_TREE_MAX is the max number of multi-chunk (>1024 B)
   messages tracked concurrently in a fd_blake3_pipe_t.  Single-chunk
   messages (<=1024 B) occupy only a lane and require no tree slot. */

#define FD_BLAKE3_PIPE_TREE_MAX ((FD_BLAKE3_PARA_MAX>1UL) ? (FD_BLAKE3_PARA_MAX>>1) : 1UL)

/* fd_blake3_pipe_lane_t holds per-lane completion metadata paired with
   fd_blake3_lanes_t. */

struct fd_blake3_pipe_lane {
  uchar *  out;            /* destination digest/XOF buffer (or NULL) */
  ushort * acc;            /* destination LtHash uint16 accumulator (or NULL) */
  uchar    kind;           /* FD_BLAKE3_LANE_* job type */
  uchar    tree_idx;       /* owning pipe->tree[] slot (tree lanes) */
  uchar    node_idx;       /* heap index in tree->sub_cv[] (1..31) */
  uchar    root_len;       /* root block length in [1,64] (SINGLE_XOF) */
  uint     root_flags : 4; /* root block flags (SINGLE_XOF) */
  uint     sub        : 1; /* 1 to subtract from acc, 0 to add */
};

typedef struct fd_blake3_pipe_lane fd_blake3_pipe_lane_t;

/* fd_blake3_pipe_tree_t tracks one multi-chunk (>1024 B) message in
   flight inside fd_blake3_pipe_t.  Chunks are compressed in 16-leaf
   mini-trees stored in heap order in sub_cv[1..31] (leaves at 16..31,
   parent of (2p, 2p+1) at p); completed subtree CVs are folded onto
   stack_cv following the BLAKE3 binary Merkle stack. */

struct __attribute__((aligned(64))) fd_blake3_pipe_tree {
  uint          stack_cv[ FD_BLAKE3_ROW_CNT * 8 ]; /* BLAKE3 Merkle CV stack (32 x 8 words) */
  uint          sub_cv  [ 32 * 8 ];                /* 16-leaf mini-tree CVs in heap order [1..31] */

  uchar         hdr[ 64 ];                         /* copied header segment (hdr_sz <= 64) */
  uchar         ftr[ 128 ];                        /* copied footer segment (ftr_sz <= 128) */
  uchar const * body;                              /* body segment pointer (zero-copy if borrowed) */
  ulong         hdr_sz;                            /* header byte length */
  ulong         body_sz;                           /* body byte length */
  ulong         ftr_sz;                            /* footer byte length */
  ulong         total_sz;                          /* hdr_sz + body_sz + ftr_sz */

  uchar *       out;                               /* destination digest/XOF buffer (or NULL) */
  ushort *      acc;                               /* destination LtHash uint16 accumulator (or NULL) */

  ulong         total_chunks;                      /* ceil(total_sz / 1024) */
  ulong         sub_base_chunk;                    /* first chunk index of current mini-tree */
  uint          sub_leaf_cnt;                      /* leaves in current mini-tree (0..16; 0 = done) */
  uint          sub_dispatched;                    /* mini-tree leaves dispatched to lanes so far */
  uint          sub_in_flight;                     /* mini-tree leaves + parents currently in lanes */
  uint          sub_done_mask;                     /* bitmask of completed sub_cv[] node indices */
  uint          valid_parents;                     /* bitmask of internal parent nodes to compute */
  uint          ready_parents;                     /* bitmask of parents with both children ready */
  uint          stack_len;                         /* number of CVs currently on stack_cv */
  uint          stack_merge_rem;                   /* pending top-of-stack parent merges */

  uint          is_xof         : 1;                /* 1 for 2048 B XOF output, 0 for 32 B digest */
  uint          sub            : 1;                /* 1 to subtract from acc, 0 to add */
  uint          borrowed       : 1;                /* 1 if body stays valid until pipe flush */
  uint          stack_merging  : 1;                /* 1 while a stack-merge lane is in flight */
  uint          root_in_flight : 1;                /* 1 while the 32 B root lane is in flight */
};

typedef struct fd_blake3_pipe_tree fd_blake3_pipe_tree_t;

#define FD_BLAKE3_PIPE_ALIGN (64UL)

struct __attribute__((aligned(FD_BLAKE3_PIPE_ALIGN))) fd_blake3_pipe {
  fd_blake3_lanes_t     lanes;                                                                  /* SoA SIMD lane registers */
  uchar                 lane_rem [ FD_BLAKE3_PARA_MAX ] __attribute__((aligned(16)));           /* remaining blocks per lane (0xff = parked) */
  uint                  active_lanes;                                                           /* bitmask of occupied lane[] slots */
  uint                  active_trees;                                                           /* bitmask of occupied tree[] slots */
  fd_blake3_pipe_lane_t lane     [ FD_BLAKE3_PARA_MAX ];                                        /* per-lane completion metadata */
  uchar                 tail_buf [ FD_BLAKE3_PARA_MAX ][ FD_BLAKE3_BLOCK_SZ ] __attribute__((aligned(64))); /* padded partial tail / XOF root block */
#if FD_HAS_AVX
  uint                  xof_cv   [ 8 ][ FD_BLAKE3_PARA_MAX ]                  __attribute__((aligned(64))); /* staged XOF root CVs (SoA) */
  uint                  xof_len  [ FD_BLAKE3_PARA_MAX ]                       __attribute__((aligned(64))); /* staged XOF root block lengths */
  uint                  xof_flags[ FD_BLAKE3_PARA_MAX ]                       __attribute__((aligned(64))); /* staged XOF root flags */
  uchar                 xof_msg  [ FD_BLAKE3_PARA_MAX ][ FD_BLAKE3_BLOCK_SZ ] __attribute__((aligned(64))); /* staged XOF root blocks */
  ushort *              xof_acc;                                                                /* common accumulator for staged XOFs */
  uint                  xof_sub_mask;                                                           /* bitmask of staged XOFs to subtract */
  uint                  xof_cnt;                                                                /* number of staged XOFs (0..PARA_MAX-1) */
#endif
  uchar                 chunk_buf[ FD_BLAKE3_PARA_MAX ][ FD_BLAKE3_CHUNK_SZ ] __attribute__((aligned(64))); /* copied chunk buffer (ephemeral/segmented) */
  fd_blake3_pipe_tree_t tree     [ FD_BLAKE3_PIPE_TREE_MAX ];                                   /* active multi-chunk message trees */
};

typedef struct fd_blake3_pipe fd_blake3_pipe_t;

#define FD_BLAKE3_PIPE_FOOTPRINT (sizeof(fd_blake3_pipe_t))

FD_PROTOTYPES_BEGIN

/* Single-message API *************************************************/

fd_blake3_t *
fd_blake3_init( fd_blake3_t * sha );

fd_blake3_t *
fd_blake3_append( fd_blake3_t * sha,
                  void const *  data,
                  ulong         sz );

void *
fd_blake3_fini( fd_blake3_t * sha,
                void *        hash );

void *
fd_blake3_fini_2048( fd_blake3_t * sha,
                     void *        hash );

void *
fd_blake3_hash( void const * data,
                ulong        sz,
                void *       hash );

void *
fd_blake3_hash_2048( void const * data,
                     ulong        sz,
                     void *       hash );

/* Pipelined multi-message API ****************************************/

/* fd_blake3_pipe_init initializes a pipelined BLAKE3 engine.  Returns
   pipe.  Only touches control state (does not zero data buffers). */

fd_blake3_pipe_t *
fd_blake3_pipe_init( fd_blake3_pipe_t * pipe );

/* fd_blake3_pipe_push_hash submits a contiguous message [data,data+sz)
   for 32-byte BLAKE3 hashing into out (32 bytes, arbitrary alignment).
   If borrowed==0, the caller may overwrite or free data immediately
   after return.  If borrowed!=0, data must remain valid and unmodified
   until fd_blake3_pipe_flush returns.  out must remain valid until
   flush returns. */

void
fd_blake3_pipe_push_hash( fd_blake3_pipe_t * pipe,
                          void const *       data,
                          ulong              sz,
                          void *             out,
                          int                borrowed );

/* fd_blake3_pipe_push_xof2048_3 submits a 3-segment message
   (hdr[0..hdr_sz) || body[0..body_sz) || ftr[0..ftr_sz)) for 2048-byte
   BLAKE3 XOF (LtHash) expansion.  hdr_sz must be <=64 and ftr_sz must
   be <=128.  hdr and ftr are always copied on push; body follows
   borrowed semantics.

   Output behavior (either or both may be non-NULL):
   - out != NULL: writes 2048 bytes of XOF output to out (align>=1).
   - acc != NULL: adds (sub==0) or subtracts (sub!=0) the 1024 uint16
     elements into acc (64-byte aligned, 2048 bytes).
   out and acc must remain valid until fd_blake3_pipe_flush returns. */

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
                               int                borrowed );

/* fd_blake3_pipe_push_xof2048 submits a contiguous message for
   2048-byte XOF / LtHash output and/or accumulation. */

void
fd_blake3_pipe_push_xof2048( fd_blake3_pipe_t * pipe,
                             void const *       data,
                             ulong              sz,
                             void *             out,
                             ushort *           acc,
                             int                sub,
                             int                borrowed );

/* fd_blake3_pipe_has_out returns 1 if any in-flight job in pipe will
   write to `out`, 0 otherwise.  Useful when a caller wants to reuse an
   output/memo buffer without flushing unnecessarily. */

FD_FN_PURE int
fd_blake3_pipe_has_out( fd_blake3_pipe_t const * pipe,
                        void const *             out );

/* fd_blake3_pipe_flush completes all in-flight messages and tree nodes.
   On return, all submitted outputs and accumulators are complete and
   pipe is empty and ready for reuse. */

void
fd_blake3_pipe_flush( fd_blake3_pipe_t * pipe );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_blake3_fd_blake3_h */
