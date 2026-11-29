#ifndef HEADER_fd_src_disco_keyguard_fd_keyguard_client_h
#define HEADER_fd_src_disco_keyguard_fd_keyguard_client_h

/* A simple blocking client to a remote signing server, based on a pair
   of (input, output) mcaches and data regions.

   For maximum security, the caller should ensure a few things before
   using,

    (a) The request mcache and data region are placed in a shared memory
        map that is accessible exclusively to the calling tile, and the
        keyguard tile.  The keyguard tile should map the memory as read
        only.

    (b) The response mcache and data region are placed in a shared
        memory map that is accessible exclusively to the calling tile,
        and the keyguard tile.  The calling tile should map the memory
        as read only.

    (c) No other data is placed in these shared memory maps, and no
        other tiles have access to them.

    (d) Each input/output mcache correspond to a single role, and the
        keyguard tile verifies that all incoming requests are
        specifically formatted for that role. */

#include "../../tango/fd_tango_base.h"
#include "../sleep/fd_sleep.h"

#define FD_KEYGUARD_CLIENT_ALIGN (128UL)
#define FD_KEYGUARD_CLIENT_FOOTPRINT (256UL)

struct __attribute__((aligned(FD_KEYGUARD_CLIENT_ALIGN))) fd_keyguard_client {
  fd_frag_meta_t * request;
  ulong            request_seq;
  ulong            request_depth;
  fd_wksp_t *      request_mem;
  ulong            request_chunk;
  ulong            request_chunk0;
  ulong            request_wmark;
  ulong            request_mtu;

  fd_frag_meta_t * response;
  ulong            response_seq;
  ulong            response_depth;
  fd_wksp_t *      response_mem;
  ulong            response_chunk0;
  ulong            response_wmark;
  ulong            response_mtu;

  fd_sleep_t *    sleep;
  ulong           request_link_id;
  fd_sleep_wake_t wake;
};
typedef struct fd_keyguard_client fd_keyguard_client_t;

FD_PROTOTYPES_BEGIN

void *
fd_keyguard_client_new( void *           shmem,
                        fd_frag_meta_t * request_mcache,
                        uchar *          request_dcache,
                        fd_frag_meta_t * response_mcache,
                        uchar *          response_dcache,
                        ulong            request_mtu,
                        ulong            response_mtu,
                        fd_sleep_t *     sleep,
                        ulong            request_link_id,
                        ulong            sign_tile_id );

static inline fd_keyguard_client_t *
fd_keyguard_client_join( void * shclient ) { return (fd_keyguard_client_t*)shclient; }

static inline void *
fd_keyguard_client_leave( fd_keyguard_client_t * client ) { return (void*)client; }

static inline void *
fd_keyguard_client_delete( void * shclient ) { return shclient; }

/* fd_keyguard_client_sign sends a remote signing request to the signing
    server, and blocks (spins) until the response is received.

    Signing is treated as infallible, and there are no error codes or
    results. If the remote signer is stuck or not running, this function
    will not timeout and instead hangs forever waiting for a response.
    This is currently by design.

    sign_data should be a pointer to a buffer, with length sign_data_len
    that will be signed.  The data should correspond to one of the
    roles described in fd_keyguard.h.  If the remote signing tile
    receives a malformed signing request, or one for a role that does
    not correspond to the role assigned to the receiving mcache, it
    will abort the whole program with a critical error.

    FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY is a public-key query: sign_data
    contains a ulong authority index and no signing is performed.

    The response is written into the signature buffer, which must be at
    least FD_BLS_SIG_SZ (192) bytes for FD_KEYGUARD_SIGN_TYPE_BLS,
    FD_BLS_PUB_COMPRESSED_SZ (48) bytes for FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY,
    or 64 bytes for every other type.

    sign_type is in FD_KEYGUARD_SIGN_TYPE_{...}. */

void
fd_keyguard_client_sign( fd_keyguard_client_t * client,
                         uchar *                signature,
                         uchar const *          sign_data,
                         ulong                  sign_data_len,
                         int                    sign_type );

/* fd_keyguard_client_ag_vote_sign is fd_keyguard_client_sign for an
   Alpenglow BLS vote with a choice of key.  authority_idx is ULONG_MAX
   to sign with the BLS key derived from the identity, or else the index
   in [0,FD_KEYGUARD_AUTH_VOTERS_MAX) of the authorized voter the caller
   passes into the toml whose derived BLS key signs.  signature must
   have capacity for FD_BLS_SIG_SZ bytes. */

void
fd_keyguard_client_ag_vote_sign( fd_keyguard_client_t * client,
                                 uchar *                signature,
                                 ulong                  authority_idx,
                                 uchar const *          sign_data,
                                 ulong                  sign_data_len );

/* fd_keyguard_client_bls_pubkey returns the compressed BLS public key
   held by the sign tile.  authority_idx is ULONG_MAX for the identity,
   or an index in [0,FD_KEYGUARD_AUTH_VOTERS_MAX) of a loaded authorized
   voter, as in fd_keyguard_client_ag_vote_sign.  public_key must have
   room for FD_BLS_PUB_COMPRESSED_SZ bytes.  Uses the same blocking
   request/response channel as signing; only the public key is returned. */

void
fd_keyguard_client_bls_pubkey( fd_keyguard_client_t * client,
                               uchar *                public_key,
                               ulong                  authority_idx );

/* fd_keyguard_client_bls_key_masked queries the derived BLS secret key
   (XOR-masked with the caller-supplied 32-byte one-time pad so the
   shared-memory response dcache never holds plaintext secret material)
   and the 48-byte compressed BLS public key for authority_idx, wiping
   the request OTP in shared memory before returning. */

void FD_FN_SENSITIVE
fd_keyguard_client_bls_key_masked( fd_keyguard_client_t * client,
                                   uchar                  masked_secret[ static 32 ],
                                   uchar                  public_key[ static 48 ],
                                   ulong                  authority_idx,
                                   uchar const            otp[ static 32 ] );

/* fd_keyguard_client_vote_txn_sign sends a remote signing request to
   the signing server, and blocks (spins) until the response is
   received.

   Signing is treated as infallible, and there are no error codes or
   results. If the remote signer is stuck or not running, this function
   will not timeout and instead hangs forever waiting for a response.
   This is currently by design.

   A vote transaction can have up to 2 signers: either just the identity
   key or the combination of the identity key and an authorized voter.

   sign_data should be a pointer to a buffer, with length sign_data_len
   that will be signed.  The data should correspond to one of the
   roles described in fd_keyguard.h.  If the remote signing tile
   receives a malformed signing request, or one for a role that does
   not correspond to the role assigned to the receiving mcache, it
   will abort the whole program with a critical error.

   The authority_idx is the index of the second signer on the vote
   transaction where the index corresponds to the authorized voter
   the caller passes into the toml.  If there is no second signer
   (the case where the identity is the only signer) then the
   authority_idx should be ULONG_MAX.

   The response will be either 1 or 2 64 byte signatures which will be
   written into the signature buffer which must have the capacity to
   hold the maximum number of signatures, which is 2.  There will be
   2 signatures if authority_idx!=ULONG_MAX and 1 otherwise.
   authority_idx should be in the range [0,FD_KEYGUARD_AUTH_VOTERS_MAX). */

void
fd_keyguard_client_vote_txn_sign( fd_keyguard_client_t * client,
                                  uchar *                signatures,
                                  ulong                  authority_idx,
                                  uchar const *          sign_data,
                                  ulong                  sign_data_len );
FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_keyguard_fd_keyguard_client_h */
