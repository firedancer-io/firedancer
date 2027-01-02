#include "fd_mldsa44.h"
#define MLD_CONFIG_PARAMETER_SET 44
#define MLD_CONFIG_NO_RANDOMIZED_API
#include "../../third_party/mldsa-native/mldsa_native.h"

FD_STATIC_ASSERT( FD_MLDSA44_SEED_SZ   ==MLDSA44_SEEDBYTES,      layout );
FD_STATIC_ASSERT( FD_MLDSA44_PUBKEY_SZ ==MLDSA44_PUBLICKEYBYTES, layout );
FD_STATIC_ASSERT( FD_MLDSA44_PRIVKEY_SZ==MLDSA44_SECRETKEYBYTES, layout );
FD_STATIC_ASSERT( FD_MLDSA44_SIG_SZ    ==MLDSA44_BYTES,          layout );
FD_STATIC_ASSERT( FD_MLDSA44_RND_SZ    ==MLDSA44_RNDBYTES,       layout );

void FD_FN_SENSITIVE
fd_mldsa44_keygen( uchar       public_key [ FD_MLDSA44_PUBKEY_SZ  ],
                   uchar       private_key[ FD_MLDSA44_PRIVKEY_SZ ],
                   uchar const seed       [ FD_MLDSA44_SEED_SZ    ] ) {
  int err = PQCP_MLDSA_NATIVE_MLDSA44_keypair_internal( public_key, private_key, seed );
  if( FD_UNLIKELY( err ) ) FD_LOG_CRIT(( "ML-DSA-44 keygen failed (%d)", err ));
}

uchar * FD_FN_SENSITIVE
fd_mldsa44_sign( uchar       sig[ FD_MLDSA44_SIG_SZ ],
                 uchar const msg[],
                 ulong       msg_sz,
                 uchar const private_key[ FD_MLDSA44_PRIVKEY_SZ ],
                 uchar const ctx[],
                 ulong       ctx_sz,
                 uchar const rnd[ FD_MLDSA44_RND_SZ ] ) {
  uchar pre[ MLD_DOMAIN_SEPARATION_MAX_BYTES ];
  ulong pre_sz = PQCP_MLDSA_NATIVE_MLDSA44_prepare_domain_separation_prefix(
      pre, NULL, 0UL, ctx, ctx_sz, MLD_PREHASH_NONE );
  if( FD_UNLIKELY( !pre_sz ) ) FD_LOG_CRIT(( "ML-DSA-44 sign invalid ctx_sz (%lu)", ctx_sz ));
  return fd_mldsa44_sign_internal( sig, pre, pre_sz, msg, msg_sz, private_key, rnd );
}

int
fd_mldsa44_verify( uchar const msg[],
                   ulong       msg_sz,
                   uchar const sig[ FD_MLDSA44_SIG_SZ ],
                   uchar const public_key[ FD_MLDSA44_PUBKEY_SZ ],
                   uchar const ctx[],
                   ulong       ctx_sz ) {
  int err = PQCP_MLDSA_NATIVE_MLDSA44_verify( sig, msg, msg_sz, ctx, ctx_sz, public_key );
  return err ? FD_MLDSA44_ERR_SIG : FD_MLDSA44_SUCCESS;
}

uchar * FD_FN_SENSITIVE
fd_mldsa44_sign_internal( uchar       sig[ FD_MLDSA44_SIG_SZ ],
                          uchar const pre[],
                          ulong       pre_sz,
                          uchar const msg[],
                          ulong       msg_sz,
                          uchar const private_key[ FD_MLDSA44_PRIVKEY_SZ ],
                          uchar const rnd[ FD_MLDSA44_RND_SZ ] ) {
  int err = PQCP_MLDSA_NATIVE_MLDSA44_signature_internal(
      sig, msg, msg_sz, pre, pre_sz, rnd, private_key, 0 );
  if( FD_UNLIKELY( err ) ) FD_LOG_CRIT(( "ML-DSA-44 sign failed (%d)", err ));
  return sig;
}

int
fd_mldsa44_verify_internal( uchar const pre[],
                            ulong       pre_sz,
                            uchar const msg[],
                            ulong       msg_sz,
                            uchar const sig[ FD_MLDSA44_SIG_SZ ],
                            uchar const public_key[ FD_MLDSA44_PUBKEY_SZ ] ) {
  int err = PQCP_MLDSA_NATIVE_MLDSA44_verify_internal(
      sig, msg, msg_sz, pre, pre_sz, public_key, 0 );
  return err ? FD_MLDSA44_ERR_SIG : FD_MLDSA44_SUCCESS;
}
