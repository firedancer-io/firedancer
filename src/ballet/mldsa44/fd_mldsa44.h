#ifndef HEADER_fd_src_ballet_mldsa44_fd_mldsa44_h
#define HEADER_fd_src_ballet_mldsa44_fd_mldsa44_h

/* fd_mldsa44 provides APIs for ML-DSA-44 (FIPS 204) signatures.  Only
   the pure variant is supported (not HashML-DSA).

   FIXME: THIS IS A STUB.  Keys and signatures are all zero, and no
   signature verifies. */

#include "../fd_ballet_base.h"

#define FD_MLDSA44_SUCCESS    ( 0)
#define FD_MLDSA44_ERR_SIG    (-1) /* signature is not valid for the given message, context and public key */

#define FD_MLDSA44_SEED_SZ    (  32UL)
#define FD_MLDSA44_PUBKEY_SZ  (1312UL)
#define FD_MLDSA44_PRIVKEY_SZ (2560UL)
#define FD_MLDSA44_SIG_SZ     (2420UL)
#define FD_MLDSA44_RND_SZ     (  32UL)
#define FD_MLDSA44_CTX_SZ_MAX ( 255UL)

FD_PROTOTYPES_BEGIN

/* fd_mldsa44_keygen derives a key pair from seed, which holds 32
   cryptographically secure random bytes (xi in FIPS 204 Algorithm 6).
   The same seed always gives the same key pair. */

void FD_FN_SENSITIVE
fd_mldsa44_keygen( uchar       public_key [ FD_MLDSA44_PUBKEY_SZ  ],
                   uchar       private_key[ FD_MLDSA44_PRIVKEY_SZ ],
                   uchar const seed       [ FD_MLDSA44_SEED_SZ    ] );

/* fd_mldsa44_sign signs msg according to ML-DSA.Sign (FIPS 204
   Algorithm 2) and returns sig.  Assumes ctx_sz is at most
   FD_MLDSA44_CTX_SZ_MAX.  rnd holds 32 fresh random bytes, or 32 zero
   bytes for the deterministic variant. */

uchar * FD_FN_SENSITIVE
fd_mldsa44_sign( uchar       sig[ FD_MLDSA44_SIG_SZ ],
                 uchar const msg[], /* msg_sz */
                 ulong       msg_sz,
                 uchar const private_key[ FD_MLDSA44_PRIVKEY_SZ ],
                 uchar const ctx[], /* ctx_sz */
                 ulong       ctx_sz,
                 uchar const rnd[ FD_MLDSA44_RND_SZ ] );

/* fd_mldsa44_verify verifies msg according to ML-DSA.Verify (FIPS 204
   Algorithm 3).  Returns FD_MLDSA44_SUCCESS (0) if sig is valid and
   FD_MLDSA44_ERR_SIG otherwise. */

int
fd_mldsa44_verify( uchar const msg[], /* msg_sz */
                   ulong       msg_sz,
                   uchar const sig[ FD_MLDSA44_SIG_SZ ],
                   uchar const public_key[ FD_MLDSA44_PUBKEY_SZ ],
                   uchar const ctx[], /* ctx_sz */
                   ulong       ctx_sz );

/* fd_mldsa44_{sign,verify}_internal are ML-DSA.{Sign,Verify}_internal
   (FIPS 204 Algorithms 7 and 8).  The formatted message M' is the
   concatenation of pre and msg. */

uchar * FD_FN_SENSITIVE
fd_mldsa44_sign_internal( uchar       sig[ FD_MLDSA44_SIG_SZ ],
                          uchar const pre[], /* pre_sz */
                          ulong       pre_sz,
                          uchar const msg[], /* msg_sz */
                          ulong       msg_sz,
                          uchar const private_key[ FD_MLDSA44_PRIVKEY_SZ ],
                          uchar const rnd[ FD_MLDSA44_RND_SZ ] );

int
fd_mldsa44_verify_internal( uchar const pre[], /* pre_sz */
                            ulong       pre_sz,
                            uchar const msg[], /* msg_sz */
                            ulong       msg_sz,
                            uchar const sig[ FD_MLDSA44_SIG_SZ ],
                            uchar const public_key[ FD_MLDSA44_PUBKEY_SZ ] );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_mldsa44_fd_mldsa44_h */
