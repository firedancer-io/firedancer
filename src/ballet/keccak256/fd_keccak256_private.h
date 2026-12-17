#ifndef HEADER_fd_src_ballet_keccak256_fd_keccak256_private_h
#define HEADER_fd_src_ballet_keccak256_fd_keccak256_private_h

#include "../fd_ballet_base.h"
#include "../../third_party/xkcp/KeccakP-1600-plain64.h"

FD_PROTOTYPES_BEGIN

/* fd_keccak256_core applies the Keccak-f[1600] permutation to the 25
   lane state in place.  The permutation is the XKCP portable 64-bit
   implementation. */

static inline void
fd_keccak256_core( ulong * state ) {
  KeccakP1600_plain64_Permute_24rounds( (KeccakP1600_plain64_state *)state );
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_keccak256_fd_keccak256_private_h */
