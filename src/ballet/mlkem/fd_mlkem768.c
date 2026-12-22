#include "fd_mlkem768.h"
#define MLK_CONFIG_PARAMETER_SET 768
#include "../../third_party/mlkem-native/mlkem_native.h"

FD_STATIC_ASSERT( FD_MLKEM768_SEED_SZ      ==2*MLKEM768_SYMBYTES,       layout );
FD_STATIC_ASSERT( FD_MLKEM768_PUBKEY_SZ    ==MLKEM768_PUBLICKEYBYTES,   layout );
FD_STATIC_ASSERT( FD_MLKEM768_PRIVKEY_SZ   ==MLKEM768_SECRETKEYBYTES,   layout );
FD_STATIC_ASSERT( FD_MLKEM768_CIPHERTEXT_SZ==MLKEM768_CIPHERTEXTBYTES,  layout );
FD_STATIC_ASSERT( FD_MLKEM768_ENTROPY_SZ   ==MLKEM768_SYMBYTES,         layout );
FD_STATIC_ASSERT( FD_MLKEM768_SECRET_SZ    ==MLKEM768_BYTES,            layout );

void FD_FN_SENSITIVE
fd_mlkem768_keygen( uchar       public_key [ FD_MLKEM768_PUBKEY_SZ  ],
                    uchar       private_key[ FD_MLKEM768_PRIVKEY_SZ ],
                    uchar const seed       [ FD_MLKEM768_SEED_SZ    ] ) {
  int err = PQCP_MLKEM_NATIVE_MLKEM768_keypair_derand( public_key, private_key, seed );
  if( FD_UNLIKELY( err ) ) FD_LOG_CRIT(( "ML-KEM-768 keygen failed (%d)", err ));
}

uchar * FD_FN_SENSITIVE
fd_mlkem768_encaps( uchar       ciphertext     [ FD_MLKEM768_CIPHERTEXT_SZ ],
                    uchar       shared_secret  [ FD_MLKEM768_SECRET_SZ     ],
                    uchar const peer_public_key[ FD_MLKEM768_PUBKEY_SZ     ],
                    uchar const entropy        [ FD_MLKEM768_ENTROPY_SZ    ] ) {
  int err = PQCP_MLKEM_NATIVE_MLKEM768_enc_derand( ciphertext, shared_secret, peer_public_key, entropy );
  return err ? NULL : shared_secret;
}

void FD_FN_SENSITIVE
fd_mlkem768_decaps( uchar       shared_secret[ FD_MLKEM768_SECRET_SZ     ],
                    uchar const ciphertext   [ FD_MLKEM768_CIPHERTEXT_SZ ],
                    uchar const private_key  [ FD_MLKEM768_PRIVKEY_SZ    ] ) {
  int err = PQCP_MLKEM_NATIVE_MLKEM768_dec( shared_secret, ciphertext, private_key );
  if( FD_UNLIKELY( err ) ) FD_LOG_CRIT(( "ML-KEM-768 decaps failed (%d)", err ));
}
