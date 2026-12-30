#include "fd_mldsa44.h"

void FD_FN_SENSITIVE
fd_mldsa44_keygen( uchar       public_key [ FD_MLDSA44_PUBKEY_SZ  ],
                   uchar       private_key[ FD_MLDSA44_PRIVKEY_SZ ],
                   uchar const seed       [ FD_MLDSA44_SEED_SZ    ] ) {
  (void)seed;
  fd_memset( public_key,  0, FD_MLDSA44_PUBKEY_SZ  );
  fd_memset( private_key, 0, FD_MLDSA44_PRIVKEY_SZ );
}

uchar * FD_FN_SENSITIVE
fd_mldsa44_sign( uchar       sig[ FD_MLDSA44_SIG_SZ ],
                 uchar const msg[],
                 ulong       msg_sz,
                 uchar const private_key[ FD_MLDSA44_PRIVKEY_SZ ],
                 uchar const ctx[],
                 ulong       ctx_sz,
                 uchar const rnd[ FD_MLDSA44_RND_SZ ] ) {
  (void)msg; (void)msg_sz; (void)private_key; (void)ctx; (void)ctx_sz; (void)rnd;
  return fd_memset( sig, 0, FD_MLDSA44_SIG_SZ );
}

int
fd_mldsa44_verify( uchar const msg[],
                   ulong       msg_sz,
                   uchar const sig[ FD_MLDSA44_SIG_SZ ],
                   uchar const public_key[ FD_MLDSA44_PUBKEY_SZ ],
                   uchar const ctx[],
                   ulong       ctx_sz ) {
  (void)msg; (void)msg_sz; (void)sig; (void)public_key; (void)ctx; (void)ctx_sz;
  return FD_MLDSA44_ERR_SIG;
}

uchar * FD_FN_SENSITIVE
fd_mldsa44_sign_internal( uchar       sig[ FD_MLDSA44_SIG_SZ ],
                          uchar const pre[],
                          ulong       pre_sz,
                          uchar const msg[],
                          ulong       msg_sz,
                          uchar const private_key[ FD_MLDSA44_PRIVKEY_SZ ],
                          uchar const rnd[ FD_MLDSA44_RND_SZ ] ) {
  (void)pre; (void)pre_sz; (void)msg; (void)msg_sz; (void)private_key; (void)rnd;
  return fd_memset( sig, 0, FD_MLDSA44_SIG_SZ );
}

int
fd_mldsa44_verify_internal( uchar const pre[],
                            ulong       pre_sz,
                            uchar const msg[],
                            ulong       msg_sz,
                            uchar const sig[ FD_MLDSA44_SIG_SZ ],
                            uchar const public_key[ FD_MLDSA44_PUBKEY_SZ ] ) {
  (void)pre; (void)pre_sz; (void)msg; (void)msg_sz; (void)sig; (void)public_key;
  return FD_MLDSA44_ERR_SIG;
}
