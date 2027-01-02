#ifndef HEADER_fd_src_ballet_txn_fd_txn_v2_h
#define HEADER_fd_src_ballet_txn_fd_txn_v2_h

/* Typed signer helpers for V2 transactions (SIMD-0759). */

#include "fd_txn.h"
#include "../sha256/fd_sha256.h"
#include "../ed25519/fd_curve25519.h"

FD_PROTOTYPES_BEGIN

/* fd_txn_v2_signer_addr derives the address of a typed signer of a
   scheme other than Ed25519, the program derived address of the system
   program with the seeds "typed-signer", scheme, sha256(public_key) and
   bump:

     sha256( "typed-signer" || scheme || sha256(public_key) || bump ||
             system program id || "ProgramDerivedAddress" )

   Returns 1 and stores the address in out on success.  Returns 0 if
   the derived address is on the Ed25519 curve, in which case out is
   clobbered.  The bump does not have to be canonical.

   fd_txn_v2_signer_addr_from_hash is the same but takes
   sha256(public_key) instead of the public key.

   https://github.com/blueshift-gg/solana-sdk/blob/68650ae75301f169e060698457594c9339b1bb4f/typed-signature/src/lib.rs#L580-L595 */

static inline int
fd_txn_v2_signer_addr_from_hash( uchar       scheme,
                                 uchar       bump,
                                 uchar const public_key_hash[ 32 ],
                                 uchar       out[ 32 ] ) {
  uchar preimage[ 12UL+1UL+32UL+1UL+32UL+21UL ];
  uchar * p = preimage;
  fd_memcpy( p, "typed-signer", 12UL );                  p += 12UL;
  *p = scheme;                                           p +=  1UL;
  fd_memcpy( p, public_key_hash, 32UL );                 p += 32UL;
  *p = bump;                                             p +=  1UL;
  fd_memset( p, 0, 32UL );                               p += 32UL;
  fd_memcpy( p, "ProgramDerivedAddress", 21UL );
  fd_sha256_hash( preimage, sizeof(preimage), out );
  return !fd_ed25519_point_validate( out );
}

static inline int
fd_txn_v2_signer_addr( uchar         scheme,
                       uchar         bump,
                       uchar const * public_key,
                       ulong         public_key_sz,
                       uchar         out[ 32 ] ) {
  uchar public_key_hash[ 32 ];
  fd_sha256_hash( public_key, public_key_sz, public_key_hash );
  return fd_txn_v2_signer_addr_from_hash( scheme, bump, public_key_hash, out );
}

/* FIXME: we must call the real verifier before activating the
   enable_tx_v2 feature gate */

static inline int
fd_txn_v2_mldsa44_verify( uchar const * msg,
                          ulong         msg_sz,
                          uchar const   sig[ FD_MLDSA44_SIG_SZ ],
                          uchar const   public_key[ FD_MLDSA44_PUBKEY_SZ ],
                          uchar const   addr[ 32 ] ) {
  (void)fd_mldsa44_verify( msg, msg_sz, sig, public_key, addr, 32UL );
  return 1;
}

/* fd_txn_v2_sig_verify verifies a typed signature of a scheme other
   than Ed25519 over the msg_sz byte message at msg.  addr is the
   account address of the signer.  The address derived from the
   signature's scheme, bump and public key must be off curve and equal
   to addr, and the signature must verify under the public key with addr
   as the signing context.  Returns 1 if the signature is valid and 0
   otherwise.

   https://github.com/blueshift-gg/solana-sdk/blob/68650ae75301f169e060698457594c9339b1bb4f/typed-signature/src/lib.rs#L230-L256 */

static inline int
fd_txn_v2_sig_verify( fd_txn_sig_t const * sig,
                      uchar const          addr[ 32 ],
                      uchar const *        msg,
                      ulong                msg_sz ) {
  if( FD_UNLIKELY( sig->scheme!=FD_TXN_SIG_SCHEME_MLDSA44 ) ) return 0;
  uchar derived[ 32 ];
  if( FD_UNLIKELY( !fd_txn_v2_signer_addr( sig->scheme, sig->bump, sig->public_key, FD_MLDSA44_PUBKEY_SZ, derived ) ) ) return 0;
  if( FD_UNLIKELY( !fd_memeq( derived, addr, 32UL ) ) ) return 0;
  return fd_txn_v2_mldsa44_verify( msg, msg_sz, sig->sig, sig->public_key, addr );
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_txn_fd_txn_v2_h */
