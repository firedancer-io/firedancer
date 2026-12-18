#ifndef HEADER_fd_src_flamenco_accdb_fd_accdb_delta_h
#define HEADER_fd_src_flamenco_accdb_fd_accdb_delta_h

#include "../../util/bits/fd_bits.h"

/* Two bits per acc_pool index, relative to the last full snapshot.
   Unrooted and free entries are zero.  A version kept for a running
   incremental keeps its bits until that version is retired. */

#define FD_ACCDB_DELTA_UNCHANGED (0UL)
#define FD_ACCDB_DELTA_MODIFIED  (1UL)
#define FD_ACCDB_DELTA_CREATED   (2UL)
#define FD_ACCDB_DELTA_DELETED   (3UL)

#define FD_ACCDB_DELTA_ALIGN       ( 64UL)
#define FD_ACCDB_DELTA_BLOCK       (256UL) /* one cache line */
#define FD_ACCDB_DELTA_BLOCK_WORDS (FD_ACCDB_DELTA_BLOCK/32UL)

FD_FN_CONST static inline ulong
fd_accdb_delta_word_cnt( ulong max_accounts ) {
  return fd_ulong_align_up( max_accounts, FD_ACCDB_DELTA_BLOCK ) / 32UL;
}

/* The accdb tile is the only writer.  Publish whole words so a reader
   can never observe an intermediate state of a two-bit field. */

static inline ulong
fd_accdb_delta_get( ulong const * bits,
                    uint          idx ) {
  int lo = 2*(int)(idx & 31U);
  return fd_ulong_extract( __atomic_load_n( bits+(idx>>5), __ATOMIC_RELAXED ), lo, lo+1 );
}

static inline void
fd_accdb_delta_set( ulong * bits,
                    uint    idx,
                    ulong   state ) {
  int     lo   = 2*(int)(idx & 31U);
  ulong * p    = bits + (idx>>5);
  ulong   word = __atomic_load_n( p, __ATOMIC_RELAXED );
  ulong   next = fd_ulong_insert( word, lo, lo+1, state );
  if( next!=word ) __atomic_store_n( p, next, __ATOMIC_RELEASE );
}

/* fd_accdb_delta_scan scans one block at base, a multiple of
   FD_ACCDB_DELTA_BLOCK.  Writes matching indices to out in ascending
   order and returns their count.  The even bit of each pair selects
   any nonzero state (incremental) or only 11 (full reset).  Unused
   fields in the last block stay zero. */

static inline ulong
fd_accdb_delta_scan( ulong const * bits,
                     ulong         base,
                     int           deleted_only,
                     uint *        out ) {
  ulong const * src  = bits + base/32UL;
  ulong const   even = 0x5555555555555555UL;
  ulong         cnt  = 0UL;
  for( ulong i=0UL; i<FD_ACCDB_DELTA_BLOCK_WORDS; i++ ) {
    ulong x = __atomic_load_n( src+i, __ATOMIC_ACQUIRE );
    ulong m = ( deleted_only ? (x & (x>>1)) : (x | (x>>1)) ) & even;
    for( ; m; m=fd_ulong_pop_lsb( m ) ) {
      out[ cnt++ ] = (uint)(base + 32UL*i + (ulong)fd_ulong_find_lsb( m )/2UL);
    }
  }
  return cnt;
}

#endif /* HEADER_fd_src_flamenco_accdb_fd_accdb_delta_h */
