#ifndef HEADER_fd_src_ballet_keccak256_fd_keccak256_h
#define HEADER_fd_src_ballet_keccak256_fd_keccak256_h

/* fd_keccak256 provides APIs for Keccak256 hashing of messages. */

#include "../fd_ballet_base.h"

/* FD_KECCAK256_{ALIGN,FOOTPRINT} describe the alignment and footprint needed
   for a memory region to hold a fd_keccak256_t.  ALIGN is a positive
   integer power of 2.  FOOTPRINT is a multiple of align.  ALIGN is
   recommended to be at least double cache line to mitigate various
   kinds of false sharing.  These are provided to facilitate compile
   time declarations. */

#define FD_KECCAK256_ALIGN     (128UL)
#define FD_KECCAK256_FOOTPRINT (256UL)

/* FD_KECCAK256_HASH_SZ describe the size of a KECCAK256 hash in bytes. */

#define FD_KECCAK256_HASH_SZ    (32UL)

/* A fd_keccak256_t should be treated as an opaque handle of a keccak256
   calculation state.  (It technically isn't here facilitate compile
   time declarations of fd_keccak256_t memory.) */

#define FD_KECCAK256_STATE_SZ (25UL)
#define FD_KECCAK256_OUT_SZ (32UL)
#define FD_KECCAK256_RATE ((sizeof(ulong)*FD_KECCAK256_STATE_SZ) - (2*FD_KECCAK256_OUT_SZ))

struct __attribute__((aligned(FD_KECCAK256_ALIGN))) fd_keccak256_private {

  /* This point is 128-byte aligned */

  /* This point is 64-byte aligned */

  ulong state[ 25 ];

  ulong padding_start; /* Number of buffered bytes, in [0,FD_KECCAK256_RATE) */

  /* Padding to 128-byte here */
};

typedef struct fd_keccak256_private fd_keccak256_t;

FD_PROTOTYPES_BEGIN

/* fd_keccak256_init starts a keccak256 calculation.  sha is assumed to be a
   current local join to a keccak256 calculation state with no other
   concurrent operation that would modify the state while this is
   executing.  Any preexisting state for an in-progress or recently
   completed calculation will be discarded.  Returns sha (on return, sha
   will have the state of a new in-progress calculation). */

fd_keccak256_t *
fd_keccak256_init( fd_keccak256_t * sha );

/* fd_keccak256_append adds sz bytes locally pointed to by data an
   in-progress keccak256 calculation.  sha, data and sz are assumed to be
   valid (i.e. sha is a current local join to a keccak256 calculation state
   with no other concurrent operations that would modify the state while
   this is executing, data points to the first of the sz bytes and will
   be unmodified while this is running with no interest retained after
   return ... data==NULL is fine if sz==0).  Returns sha (on return, sha
   will have the updated state of the in-progress calculation).

   It does not matter how the user groups data bytes for a keccak256
   calculation; the final hash will be identical. */

fd_keccak256_t *
fd_keccak256_append( fd_keccak256_t * sha,
                     void const *     data,
                     ulong            sz );

/* fd_keccak256_fini finishes a a keccak256 calculation.  sha and hash are
   assumed to be valid (i.e. sha is a local join to a keccak256 calculation
   state that has an in-progress calculation with no other concurrent
   operations that would modify the state while this is executing and
   hash points to the first byte of a 32-byte memory region where the
   result of the calculation should be stored).  Returns hash (on
   return, there will be no calculation in-progress on sha and 32-byte
   buffer pointed to by hash will be populated with the calculation
   result). */

void *
fd_keccak256_fini( fd_keccak256_t * sha,
                   void *           hash );

/* fd_keccak256_hash is a convenience implementation of:

     fd_keccak256_t keccak[1];
     return fd_keccak256_fini( fd_keccak256_append( fd_keccak256_init( keccak ), data, sz ), hash )

  It may eventually be streamlined. */

void *
fd_keccak256_hash( void const * data,
                   ulong        sz,
                   void *       hash );

/* fd_keccak256_p1600 applies the Keccak-p[1600,round_cnt] permutation
   (FIPS 202 section 3.3) to state in place, i.e. the last round_cnt
   rounds of Keccak-f[1600].  state[x+5*y] is lane A[x,y].  round_cnt is
   in [0,24]. */

void
fd_keccak256_p1600( ulong state[ 25 ],
                    ulong round_cnt );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_keccak256_fd_keccak256_h */
