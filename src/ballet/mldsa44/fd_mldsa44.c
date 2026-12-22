#include "fd_mldsa44.h"

int
fd_mldsa44_verify( uchar const msg[],
                   ulong       msg_sz,
                   uchar const sig[ FD_MLDSA44_SIG_SZ ],
                   uchar const public_key[ FD_MLDSA44_PUBKEY_SZ ],
                   uchar const ctx[],
                   ulong       ctx_sz ) {
  (void)msg; (void)msg_sz; (void)sig; (void)public_key; (void)ctx; (void)ctx_sz;
  return FD_MLDSA44_SUCCESS;
}

char const *
fd_mldsa44_strerror( int err ) {
  switch( err ) {
  case FD_MLDSA44_SUCCESS:    return "success";
  case FD_MLDSA44_ERR_SIG:    return "bad signature";
  case FD_MLDSA44_ERR_PUBKEY: return "bad public key";
  case FD_MLDSA44_ERR_MSG:    return "bad message";
  default: break;
  }
  return "unknown";
}
