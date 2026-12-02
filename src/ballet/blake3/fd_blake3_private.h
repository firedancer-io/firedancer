#ifndef HEADER_fd_src_ballet_blake3_fd_blake3_private_h
#define HEADER_fd_src_ballet_blake3_fd_blake3_private_h

#include "fd_blake3.h"

/* Set FD_BLAKE3_TRACING to 1 to dump out a high-level trace of BLAKE3
   operations to the debug log. */
#define FD_BLAKE3_TRACING 0

#if FD_BLAKE3_TRACING
#define FD_BLAKE3_TRACE( ... ) FD_LOG_DEBUG( __VA_ARGS__ )
#else
#define FD_BLAKE3_TRACE( ... ) (void)0
#endif

/* Protocol constants *************************************************/

static const uchar FD_BLAKE3_MSG_SCHEDULE[7][16] = {
  {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
  {  2,  6,  3, 10,  7,  0,  4, 13,  1, 11, 12,  5,  9, 14, 15,  8 },
  {  3,  4, 10, 12, 13,  2,  7, 14,  6,  5,  9,  0, 11, 15,  8,  1 },
  { 10,  7, 12,  9, 14,  3, 13, 15,  4,  0, 11,  2,  5,  8,  1,  6 },
  { 12, 13,  9, 11, 15, 10, 14,  8,  7,  2,  5,  3,  0,  1,  6,  4 },
  {  9, 14, 11,  5,  8, 12, 15,  1, 13,  3,  0, 10,  2,  6,  4,  7 },
  { 11, 15,  5,  0,  1,  9,  8,  6, 14, 10,  2, 12,  3,  4,  7, 13 },
};

static const uint FD_BLAKE3_IV[8] = {
  0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU,
  0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U
};

#define FD_BLAKE3_FLAG_CHUNK_START (1U<<0) /* 1 */
#define FD_BLAKE3_FLAG_CHUNK_END   (1U<<1) /* 2 */
#define FD_BLAKE3_FLAG_PARENT      (1U<<2) /* 4 */
#define FD_BLAKE3_FLAG_ROOT        (1U<<3) /* 8 */

/* Backend primitives *************************************************

   Every ISA backend implements exactly two orthogonal primitives:

   1. step{1,4,8,16}( lanes, steps, end_mask ):
      Advances the SIMD lanes in `lanes` by `steps` (>=1) consecutive
      64-byte compression blocks.
      - Steps 0 .. steps-2 read full 64-byte blocks from ptr[k] + s*64
        with block_len = 64 and flags[k] (clearing CHUNK_START after
        step 0).
      - Step steps-1 reads from tail_ptr[k] with last_len[k] and
        (flags[k] | end_flags[k]) for lanes whose bit is set in
        end_mask, and from ptr[k] + (steps-1)*64 with len=64 and
        flags[k] for all other lanes.
      - Updates lanes->cv[0..7].  For lanes with bit k clear in
        end_mask, clears CHUNK_START from lanes->flags[k] and advances
        lanes->ptr[k] by steps*64.  (For lanes with bit k set in
        end_mask, lanes->ptr[k] and lanes->flags[k] are dead on return.)
      - Inactive lanes must point ptr[k] and tail_ptr[k] at the static
        1024-byte zero sentinel so loads are always in-bounds without
        masking.

   2. xof2048( root_cv, root_msg, block_len, flags, out, acc, sub ):
      Expands a single completed root block (counter = 0..31) into 2048
      bytes (1024 uint16 elements):
      - If out != NULL: writes 2048 bytes to out (unaligned OK).
      - If acc != NULL: adds (sub==0) or subtracts (sub!=0) the 1024
        uint16 elements into acc (64-byte aligned). */

FD_PROTOTYPES_BEGIN

/* Scalar reference backend (always compiled) */

void
fd_blake3_ref_step1( fd_blake3_lanes_t * lanes,
                     ulong               lane,
                     ulong               steps,
                     int                 is_end );

void
fd_blake3_ref_xof2048( uint const * FD_RESTRICT root_cv,
                       uint const * FD_RESTRICT root_msg,
                       uint                     block_len,
                       uint                     flags,
                       uchar * FD_RESTRICT      out,
                       ushort * FD_RESTRICT     acc,
                       int                      sub );

#if FD_HAS_SSE

void
fd_blake3_sse_step1( fd_blake3_lanes_t * lanes,
                     ulong               lane,
                     ulong               steps,
                     int                 is_end );

void
fd_blake3_sse_xof2048( uint const * FD_RESTRICT root_cv,
                       uint const * FD_RESTRICT root_msg,
                       uint                     block_len,
                       uint                     flags,
                       uchar * FD_RESTRICT      out,
                       ushort * FD_RESTRICT     acc,
                       int                      sub );

#endif /* FD_HAS_SSE */

#if FD_HAS_SVE2

void
fd_blake3_sve2_step4( fd_blake3_lanes_t * lanes,
                      ulong               steps,
                      uint                end_mask );

void
fd_blake3_sve2_xof2048( uint const * FD_RESTRICT root_cv,
                        uint const * FD_RESTRICT root_msg,
                        uint                     block_len,
                        uint                     flags,
                        uchar * FD_RESTRICT      out,
                        ushort * FD_RESTRICT     acc,
                        int                      sub );

#endif /* FD_HAS_SVE2 */

#if FD_HAS_AVX

void
fd_blake3_avx2_step8( fd_blake3_lanes_t * lanes,
                      ulong               steps,
                      uint                end_mask );

void
fd_blake3_avx2_xof2048( uint const * FD_RESTRICT root_cv,
                        uint const * FD_RESTRICT root_msg,
                        uint                     block_len,
                        uint                     flags,
                        uchar * FD_RESTRICT      out,
                        ushort * FD_RESTRICT     acc,
                        int                      sub );

void
fd_blake3_avx2_xof2048_acc8( uint const               cv       [ 8 ][ FD_BLAKE3_PARA_MAX ],
                             uchar const              msg      [ 8 ][ FD_BLAKE3_BLOCK_SZ ],
                             uint const * FD_RESTRICT block_len,
                             uint const * FD_RESTRICT flags,
                             ushort * FD_RESTRICT     acc,
                             uint                     sub_mask );

#endif /* FD_HAS_AVX */

#if FD_HAS_AVX512

void
fd_blake3_avx512_step16( fd_blake3_lanes_t * lanes,
                         ulong               steps,
                         uint                end_mask );

void
fd_blake3_avx512_xof2048( uint const * FD_RESTRICT root_cv,
                          uint const * FD_RESTRICT root_msg,
                          uint                     block_len,
                          uint                     flags,
                          uchar * FD_RESTRICT      out,
                          ushort * FD_RESTRICT     acc,
                          int                      sub );

void
fd_blake3_avx512_xof2048_acc16( uint const               cv       [ 8 ][ FD_BLAKE3_PARA_MAX ],
                                uchar const              msg      [ 16 ][ FD_BLAKE3_BLOCK_SZ ],
                                uint const * FD_RESTRICT block_len,
                                uint const * FD_RESTRICT flags,
                                ushort * FD_RESTRICT     acc,
                                uint                     sub_mask );

void
fd_blake3_avx512_xof2048_acc8( uint const               cv       [ 8 ][ FD_BLAKE3_PARA_MAX ],
                               uchar const              msg      [ 8 ][ FD_BLAKE3_BLOCK_SZ ],
                               uint const * FD_RESTRICT block_len,
                               uint const * FD_RESTRICT flags,
                               ushort * FD_RESTRICT     acc,
                               uint                     sub_mask );

#endif /* FD_HAS_AVX512 */

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_blake3_fd_blake3_private_h */
