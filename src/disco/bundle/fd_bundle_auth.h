#ifndef HEADER_fd_src_disco_bundle_fd_bundle_auth_h
#define HEADER_fd_src_disco_bundle_fd_bundle_auth_h

/* fd_bundle_auth.h acquires an auth token for a bundle server.

   The auth flow is as follows:
   - Client requests a challenge-response transaction
   - Server returns a 9 byte "challenge" to be signed using the client's
     identity key
   - Client sends back the signed challenge and requests an auth token
   - Server returns an auth token and a refresh token
   - Client refreshes the access token at half its lifetime
   - Client repeats the flow at half the refresh token's lifetime  */

#include "../../waltz/grpc/fd_grpc_client.h"
#include "../../disco/keyguard/fd_keyguard_client.h"

struct fd_bundle_auther {
  int   state;
  uint  needs_poll  : 1;
  uint  has_token   : 1;
  uint  has_pending : 1;
  uchar pubkey[ 32 ];

  char   challenge[ 9 ];
  char   access_token[ 1024 ];
  ushort access_token_sz;
  char   refresh_token[ 1024 ];
  ushort refresh_token_sz;

  long   access_expires_at;
  long   refresh_at;
  long   reauth_at;

  /* In-flight auth request tracking and staged response committed on OK
     gRPC completion (rx_end). */
  ulong  req_seq;
  ulong  inflight_req_ctx;
  struct {
    char   challenge[ 9 ];
    char   access_token[ 1024 ];
    ushort access_token_sz;
    char   refresh_token[ 1024 ];
    ushort refresh_token_sz;
    long   access_expires_at;
    long   refresh_at;
    long   reauth_at;
  } pending;
};

typedef struct fd_bundle_auther fd_bundle_auther_t;

#define FD_BUNDLE_CLIENT_REQ_KIND_MASK (0xFFUL)

#define FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge         1
#define FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens            2
#define FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken            3

FD_FN_CONST static inline ulong
fd_bundle_client_req_kind( ulong request_ctx ) {
  return request_ctx & FD_BUNDLE_CLIENT_REQ_KIND_MASK;
}

FD_FN_CONST static inline ulong
fd_bundle_client_req_ctx( ulong kind,
                          ulong seq ) {
  return (seq<<8) | (kind & FD_BUNDLE_CLIENT_REQ_KIND_MASK);
}

FD_FN_CONST static inline int
fd_bundle_client_req_is_auth( ulong request_ctx ) {
  ulong kind = fd_bundle_client_req_kind( request_ctx );
  return kind==FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge ||
         kind==FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens    ||
         kind==FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken;
}

#define FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE  0
#define FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE 1
#define FD_BUNDLE_AUTH_STATE_REQ_TOKENS     2
#define FD_BUNDLE_AUTH_STATE_WAIT_TOKENS    3
#define FD_BUNDLE_AUTH_STATE_DONE_WAIT      4
#define FD_BUNDLE_AUTH_STATE_WAIT_REFRESH   5

FD_PROTOTYPES_BEGIN

fd_bundle_auther_t *
fd_bundle_auther_init( fd_bundle_auther_t * auther );

/* fd_bundle_auther_has_token returns 1 if the auther currently holds a
   usable (non-expired, non-rejected) access token at wallclock time
   now, independent of whether a background refresh or re-authentication
   flow is in progress. */

FD_FN_PURE static inline int
fd_bundle_auther_has_token( fd_bundle_auther_t const * auther,
                            long                       now ) {
  return auther->has_token && now<auther->access_expires_at;
}

/* fd_bundle_auther_poll does request work.  Should be called as soon as
   possible if auther->needs_poll is set. */

void
fd_bundle_auther_poll( fd_bundle_auther_t *   auther,
                       fd_grpc_client_t *     client,
                       fd_keyguard_client_t * keyguard );

/* fd_bundle_auther_reset discards the current token and restarts
   authentication from scratch.  Intended to be called on connection
   reset or unrecoverable HTTP errors. */

void
fd_bundle_auther_reset( fd_bundle_auther_t * auther );

/* fd_bundle_auther_reauth starts a challenge-response authentication
   flow while keeping any existing unexpired access token usable until
   it expires or is rejected. */

void
fd_bundle_auther_reauth( fd_bundle_auther_t * auther );

/* fd_bundle_auther_invalidate_token marks the current access token as
   unusable (e.g. after UNAUTHENTICATED/PERMISSION_DENIED on an app
   RPC) and restarts authentication if not already in the challenge
   flow. */

void
fd_bundle_auther_invalidate_token( fd_bundle_auther_t * auther );

/* fd_bundle_auther_refresh sends a RefreshAccessToken request.
   Intended to be called in DONE_WAIT once refresh_at has passed. */

void
fd_bundle_auther_refresh( fd_bundle_auther_t * auther,
                          fd_grpc_client_t *   client );

/* Response handlers */

int
fd_bundle_auther_handle_request_fail( fd_bundle_auther_t * auther,
                                      ulong                request_ctx );

int
fd_bundle_auther_handle_request_ok( fd_bundle_auther_t * auther,
                                    ulong                request_ctx );

int
fd_bundle_auther_handle_challenge_resp(
    fd_bundle_auther_t * auther,
    ulong                request_ctx,
    void const *         data,
    ulong                data_sz
);

int
fd_bundle_auther_handle_tokens_resp(
    fd_bundle_auther_t * auther,
    ulong                request_ctx,
    void const *         data,
    ulong                data_sz,
    long                 now
);

int
fd_bundle_auther_handle_refresh_resp(
    fd_bundle_auther_t * auther,
    ulong                request_ctx,
    void const *         data,
    ulong                data_sz,
    long                 now
);

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_disco_bundle_fd_bundle_auth_h */
