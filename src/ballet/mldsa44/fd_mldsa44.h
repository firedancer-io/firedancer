#ifndef HEADER_fd_src_ballet_mldsa44_fd_mldsa44_h
#define HEADER_fd_src_ballet_mldsa44_fd_mldsa44_h

/* fd_mldsa44 provides APIs for ML-DSA-44 (FIPS 204) signature
   verification. */

#include "../fd_ballet_base.h"

#define FD_MLDSA44_SUCCESS    ( 0)
#define FD_MLDSA44_ERR_SIG    (-1) /* signature was obviously invalid */
#define FD_MLDSA44_ERR_PUBKEY (-2) /* public key was obviously invalid */
#define FD_MLDSA44_ERR_MSG    (-3) /* message didn't match the signature for the given key */

#define FD_MLDSA44_PUBKEY_SZ  (1312UL)
#define FD_MLDSA44_SIG_SZ     (2420UL)
#define FD_MLDSA44_CTX_SZ_MAX ( 255UL)

FD_PROTOTYPES_BEGIN

/* fd_mldsa44_verify verifies message according to ML-DSA.Verify
   (FIPS 204 Algorithm 3, not HashML-DSA).

   msg is assumed to point to the first byte of a msg_sz byte memory
   region which holds the message to verify (msg_sz==0 fine).

   sig is assumed to point to the first byte of a 2420 byte memory
   region which holds the signature of the message.

   public_key is assumed to point to first byte of a 1312 byte memory
   region that holds the public key to use to verify this message.

   ctx is assumed to point to the first byte of a ctx_sz byte memory
   region which holds the context string, ctx_sz<=FD_MLDSA44_CTX_SZ_MAX.

   Returns FD_MLDSA44_SUCCESS (0) if the message verified successfully
   or a FD_MLDSA44_ERR_* code indicating the failure reason otherwise.

   FIXME: THIS IS A STUB.  IT DOES NOT VERIFY ANYTHING AND RETURNS
   FD_MLDSA44_SUCCESS FOR ANY INPUT. */

int
fd_mldsa44_verify( uchar const msg[], /* msg_sz */
                   ulong       msg_sz,
                   uchar const sig[ FD_MLDSA44_SIG_SZ ],
                   uchar const public_key[ FD_MLDSA44_PUBKEY_SZ ],
                   uchar const ctx[], /* ctx_sz */
                   ulong       ctx_sz );

/* fd_mldsa44_strerror converts an FD_MLDSA44_SUCCESS / FD_MLDSA44_ERR_*
   code into a human readable cstr.  The lifetime of the returned
   pointer is infinite.  The returned pointer is always to a non-NULL
   cstr. */

FD_FN_CONST char const *
fd_mldsa44_strerror( int err );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_mldsa44_fd_mldsa44_h */
