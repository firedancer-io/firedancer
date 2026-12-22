#ifndef HEADER_fd_src_ballet_mlkem_fd_mlkem768_h
#define HEADER_fd_src_ballet_mlkem_fd_mlkem768_h

/* fd_mlkem768 provides the ML-KEM-768 key encapsulation mechanism
   (FIPS 203). */

#include "../fd_ballet_base.h"

#define FD_MLKEM768_SEED_SZ       (  64UL)
#define FD_MLKEM768_PUBKEY_SZ     (1184UL)
#define FD_MLKEM768_PRIVKEY_SZ    (2400UL)
#define FD_MLKEM768_CIPHERTEXT_SZ (1088UL)
#define FD_MLKEM768_ENTROPY_SZ    (  32UL)
#define FD_MLKEM768_SECRET_SZ     (  32UL)

FD_PROTOTYPES_BEGIN

/* fd_mlkem768_keygen derives a key pair from seed, which holds 64
   cryptographically secure random bytes (d||z in FIPS 203). */

void FD_FN_SENSITIVE
fd_mlkem768_keygen( uchar       public_key [ FD_MLKEM768_PUBKEY_SZ  ],
                    uchar       private_key[ FD_MLKEM768_PRIVKEY_SZ ],
                    uchar const seed       [ FD_MLKEM768_SEED_SZ    ] );

/* fd_mlkem768_encaps derives a shared secret and encapsulates it to
   peer_public_key.  entropy holds 32 cryptographically secure random
   bytes and must not be reused.  Returns shared_secret on success and
   NULL if peer_public_key is malformed (FIPS 203 Section 7.2). */

uchar * FD_FN_SENSITIVE
fd_mlkem768_encaps( uchar       ciphertext     [ FD_MLKEM768_CIPHERTEXT_SZ ],
                    uchar       shared_secret  [ FD_MLKEM768_SECRET_SZ     ],
                    uchar const peer_public_key[ FD_MLKEM768_PUBKEY_SZ     ],
                    uchar const entropy        [ FD_MLKEM768_ENTROPY_SZ    ] );

/* fd_mlkem768_decaps recovers the shared secret from ciphertext.
   private_key must have been created by fd_mlkem768_keygen.  A forged
   ciphertext yields a pseudorandom shared secret. */

void FD_FN_SENSITIVE
fd_mlkem768_decaps( uchar       shared_secret[ FD_MLKEM768_SECRET_SZ     ],
                    uchar const ciphertext   [ FD_MLKEM768_CIPHERTEXT_SZ ],
                    uchar const private_key  [ FD_MLKEM768_PRIVKEY_SZ    ] );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_mlkem_fd_mlkem768_h */
