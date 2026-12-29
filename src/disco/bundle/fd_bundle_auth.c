#include "fd_bundle_auth.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/pb/fd_pb_encode.h"
#include "../../ballet/pb/fd_pb_tokenize.h"
#include "../../disco/keyguard/fd_keyguard.h"
#include "../../disco/keyguard/fd_keyguard_client.h"

#define FD_BUNDLE_AUTH_REQUEST_TIMEOUT ((long)5e9) /* 5 seconds */

/* fd_bundle_auther_t generates auth tokens. */

/* FIXME consider rewriting this with coroutines or light threads */

fd_bundle_auther_t *
fd_bundle_auther_init( fd_bundle_auther_t * auther ) {
  *auther = (fd_bundle_auther_t) {
    .state      = FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE,
    .needs_poll = 1,
    .refresh_at = LONG_MAX,
    .reauth_at  = LONG_MAX
  };
  return auther;
}

static int
fd_bundle_auther_expected_state( ulong request_ctx ) {
  switch( fd_bundle_client_req_kind( request_ctx ) ) {
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge: return FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE;
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens:    return FD_BUNDLE_AUTH_STATE_WAIT_TOKENS;
  case FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken:    return FD_BUNDLE_AUTH_STATE_WAIT_REFRESH;
  default:                                              return -1;
  }
}

int
fd_bundle_auther_is_inflight( fd_bundle_auther_t const * auther,
                              ulong                      request_ctx ) {
  return auther->state==fd_bundle_auther_expected_state( request_ctx ) &&
         auther->inflight_req_ctx==request_ctx;
}

int
fd_bundle_auther_handle_request_fail( fd_bundle_auther_t * auther,
                                      ulong                request_ctx ) {
  if( FD_UNLIKELY( !fd_bundle_auther_is_inflight( auther, request_ctx ) ) ) return 0;
  switch( fd_bundle_client_req_kind( request_ctx ) ) {
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge:
    FD_LOG_DEBUG(( "Request for auth challenge failed, retrying" ));
    break;
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens:
    FD_LOG_DEBUG(( "Request for auth tokens failed" ));
    break;
  case FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken:
    FD_LOG_DEBUG(( "Request to refresh access token failed, re-authenticating" ));
    break;
  }
  fd_bundle_auther_reauth( auther );
  return 1;
}

int
fd_bundle_auther_handle_request_ok( fd_bundle_auther_t * auther,
                                    ulong                request_ctx ) {
  if( FD_UNLIKELY( !fd_bundle_auther_is_inflight( auther, request_ctx ) ) ) return 1;
  if( FD_UNLIKELY( !auther->has_pending ) ) {
    fd_bundle_auther_reauth( auther );
    return 0;
  }

  switch( fd_bundle_client_req_kind( request_ctx ) ) {
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge:
    fd_memcpy( auther->challenge, auther->pending.challenge, 9UL );
    auther->state      = FD_BUNDLE_AUTH_STATE_REQ_TOKENS;
    auther->needs_poll = 1;
    FD_LOG_DEBUG(( "Got auth challenge" ));
    break;
  case FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens:
    fd_memcpy( auther->refresh_token, auther->pending.refresh_token, auther->pending.refresh_token_sz );
    auther->refresh_token_sz  = auther->pending.refresh_token_sz;
    auther->reauth_at         = auther->pending.reauth_at;
    fd_memcpy( auther->access_token, auther->pending.access_token, auther->pending.access_token_sz );
    auther->access_token_sz   = auther->pending.access_token_sz;
    auther->access_expires_at = auther->pending.access_expires_at;
    auther->refresh_at        = auther->pending.refresh_at;
    auther->has_token         = 1;
    auther->token_gen++;
    auther->state             = FD_BUNDLE_AUTH_STATE_DONE_WAIT;
    FD_LOG_DEBUG(( "Got auth tokens" ));
    break;
  case FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken:
    fd_memcpy( auther->access_token, auther->pending.access_token, auther->pending.access_token_sz );
    auther->access_token_sz   = auther->pending.access_token_sz;
    auther->access_expires_at = auther->pending.access_expires_at;
    auther->refresh_at        = auther->pending.refresh_at;
    auther->has_token         = 1;
    auther->token_gen++;
    auther->state             = FD_BUNDLE_AUTH_STATE_DONE_WAIT;
    FD_LOG_DEBUG(( "Refreshed access token" ));
    break;
  }

  auther->inflight_req_ctx = 0UL;
  auther->has_pending      = 0;
  return 1;
}

static void
fd_bundle_auther_req_challenge( fd_bundle_auther_t *   auther,
                                fd_grpc_client_t *     client,
                                uchar const            pubkey[ static 32 ] ) {
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( client ) ) ) return;

  uchar req[ 64 ];
  fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, req, sizeof(req) );
  FD_TEST( fd_pb_push_uint32( enc, 1U, 2U ) ); /* role = VALIDATOR */
  FD_TEST( fd_pb_push_bytes( enc, 2U, pubkey, 32UL ) ); /* pubkey */

  static char const path[] = "/auth.AuthService/GenerateAuthChallenge";
  ulong req_ctx = fd_bundle_client_req_ctx( FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge, auther->req_seq+1UL );
  fd_grpc_h2_stream_t * request = fd_grpc_client_request_start(
      client,
      path, sizeof(path)-1,
      req_ctx,
      req, fd_pb_encoder_out_sz( enc ),
      NULL, 0,
      0 /* is_streaming */
  );
  FD_TEST_CRIT( request );

  auther->req_seq++;
  auther->inflight_req_ctx = req_ctx;
  auther->has_pending      = 0;
  auther->state            = FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE;
  auther->needs_poll       = 0;
  fd_grpc_client_deadline_set(
      request,
      FD_GRPC_DEADLINE_RX_END,
      fd_log_wallclock()+FD_BUNDLE_AUTH_REQUEST_TIMEOUT );

  char key_cstr[ FD_BASE58_ENCODED_32_SZ ];
  fd_base58_encode_32( pubkey, NULL, key_cstr );
  FD_LOG_INFO(( "Requesting bundle auth challenge (identity=%s)", key_cstr ));
}

int
fd_bundle_auther_handle_challenge_resp(
    fd_bundle_auther_t * auther,
    ulong                request_ctx,
    void const *         data,
    ulong                data_sz
) {
  if( FD_UNLIKELY( auther->state!=FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE ||
                   request_ctx!=auther->inflight_req_ctx ) ) {
    return 1;
  }

  fd_pb_inbuf_t in[1]; fd_pb_inbuf_init( in, data, data_sz );
  char challenge[ 9 ];
  int found_challenge = 0;
  while( fd_pb_inbuf_sz( in ) ) {
    fd_pb_tlv_t tlv[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( in, tlv ) ) ) {
      FD_LOG_WARNING(( "Protobuf decode of (auth.GenerateAuthChallengeResponse) failed" ));
      goto fail;
    }
    if( tlv->field_id==1U ) { /* challenge */
      uchar const * chal = fd_pb_tlv_bytes( in, tlv );
      if( FD_UNLIKELY( !chal ) ) {
        FD_LOG_WARNING(( "Protobuf decode of (auth.GenerateAuthChallengeResponse) failed" ));
        goto fail;
      }
      if( FD_UNLIKELY( tlv->len!=9UL ) ) {
        FD_LOG_WARNING(( "Unexpected auth.GenerateAuthChallengeResponse challenge size: %lu bytes", tlv->len ));
        goto fail;
      }
      fd_memcpy( challenge, chal, 9UL );
      found_challenge = 1;
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( in, tlv ) ) ) {
      FD_LOG_WARNING(( "Protobuf decode of (auth.GenerateAuthChallengeResponse) failed" ));
      goto fail;
    }
  }
  if( FD_UNLIKELY( !found_challenge ) ) {
    FD_LOG_WARNING(( "auth.GenerateAuthChallengeResponse: missing challenge" ));
    goto fail;
  }

  fd_memcpy( auther->pending.challenge, challenge, 9UL );
  auther->has_pending = 1;
  return 1;

fail:
  fd_bundle_auther_reauth( auther );
  return 0;
}

static void
fd_bundle_auther_req_tokens( fd_bundle_auther_t *   auther,
                             fd_grpc_client_t *     client,
                             fd_keyguard_client_t * keyguard,
                             uchar const            pubkey[ static 32 ] ) {
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( client ) ) ) return;

  /* Format challenge string as '{base58(pubkey)}-{challenge}' */
  char  chal[ FD_BASE58_ENCODED_32_SZ+1UL+9UL ];
  ulong enc_len;
  char * p = chal;
  fd_base58_encode_32( pubkey, &enc_len, p );
  p += enc_len;
  p = fd_cstr_append_char( p, '-' );
  p = fd_cstr_append_text( p, auther->challenge, 9UL );
  ulong chal_sz = (ulong)p - (ulong)chal;

  uchar signed_chal[ 64 ];
  fd_keyguard_client_sign( keyguard, signed_chal, (uchar const *)auther->challenge, 9UL, FD_KEYGUARD_SIGN_TYPE_PUBKEY_CONCAT_ED25519 );

  uchar req[ 256 ];
  fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, req, sizeof(req) );
  FD_TEST( fd_pb_push_bytes( enc, 1U, chal,        chal_sz ) ); /* challenge */
  FD_TEST( fd_pb_push_bytes( enc, 2U, pubkey,      32UL    ) ); /* client_pubkey */
  FD_TEST( fd_pb_push_bytes( enc, 3U, signed_chal, 64UL    ) ); /* signed_challenge */

  static char const path[] = "/auth.AuthService/GenerateAuthTokens";
  ulong req_ctx = fd_bundle_client_req_ctx( FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens, auther->req_seq+1UL );
  fd_grpc_h2_stream_t * request = fd_grpc_client_request_start(
      client,
      path, sizeof(path)-1,
      req_ctx,
      req, fd_pb_encoder_out_sz( enc ),
      NULL, 0,
      0 /* is_streaming */
  );
  FD_TEST_CRIT( request );

  auther->req_seq++;
  auther->inflight_req_ctx = req_ctx;
  auther->has_pending      = 0;
  auther->state            = FD_BUNDLE_AUTH_STATE_WAIT_TOKENS;
  auther->needs_poll       = 0;
  fd_grpc_client_deadline_set(
      request,
      FD_GRPC_DEADLINE_RX_END,
      fd_log_wallclock()+FD_BUNDLE_AUTH_REQUEST_TIMEOUT );

  FD_LOG_DEBUG(( "Requesting bundle auth tokens" ));
}

struct fd_bundle_auth_token {
  uchar const * value;
  ulong         value_sz;
  long          expires_sec;
  int           expires_nanos;
};

typedef struct fd_bundle_auth_token fd_bundle_auth_token_t;

static int
fd_bundle_auth_decode_token( fd_pb_inbuf_t            sub,
                             fd_bundle_auth_token_t * tok ) {
  while( fd_pb_inbuf_sz( &sub ) ) {
    fd_pb_tlv_t tlv[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( &sub, tlv ) ) ) return 0;
    if( tlv->field_id==1U ) { /* value */
      uchar const * val = fd_pb_tlv_bytes( &sub, tlv );
      if( FD_UNLIKELY( !val ) ) return 0;
      tok->value    = val;
      tok->value_sz = tlv->len;
    } else if( tlv->field_id==2U ) { /* expires_at_utc */
      fd_pb_inbuf_t ts[1];
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( &sub, tlv, ts ) ) ) return 0;
      while( fd_pb_inbuf_sz( ts ) ) {
        fd_pb_tlv_t ts_tlv[1];
        if( FD_UNLIKELY( !fd_pb_tlv_read( ts, ts_tlv ) ) ) return 0;
        switch( ts_tlv->field_id ) {
        case 1U: /* seconds */
          if( FD_UNLIKELY( ts_tlv->wire_type!=FD_PB_WIRE_TYPE_VARINT ) ) return 0;
          tok->expires_sec = (long)ts_tlv->varint;
          break;
        case 2U: /* nanos */
          if( FD_UNLIKELY( ts_tlv->wire_type!=FD_PB_WIRE_TYPE_VARINT ) ) return 0;
          tok->expires_nanos = (int)(uint)ts_tlv->varint;
          break;
        default:
          break;
        }
        if( FD_UNLIKELY( !fd_pb_tlv_skip( ts, ts_tlv ) ) ) return 0;
      }
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( &sub, tlv ) ) ) return 0;
  }
  return 1;
}

/* fd_bundle_auther_expires_at returns the token's expiry in nanoseconds
   since the Unix epoch, or LONG_MAX if the server did not set one.
   Returns 0 if the timestamp is malformed. */

static long
fd_bundle_auther_expires_at( fd_bundle_auth_token_t const * token ) {
  long sec   = token->expires_sec;
  int  nanos = token->expires_nanos;
  if( FD_UNLIKELY( !sec && !nanos ) ) return LONG_MAX;
  if( FD_UNLIKELY( sec<0L || nanos<0 || nanos>=(int)1e9 ) ) return 0L;
  if( FD_UNLIKELY( sec>=LONG_MAX/(long)1e9-1L ) ) return LONG_MAX;
  return sec*(long)1e9 + (long)nanos;
}

static long
fd_bundle_auther_half_life( long expires_at,
                            long now ) {
  if( FD_UNLIKELY( expires_at==LONG_MAX ) ) return LONG_MAX;
  return now + (expires_at-now)/2L;
}

static int
fd_bundle_auther_handle_token_resp(
    fd_bundle_auther_t * auther,
    ulong                request_ctx,
    void const *         data,
    ulong                data_sz,
    long                 now,
    int                  is_refresh
) {
  char const * msg_name = is_refresh
      ? "auth.RefreshAccessTokenResponse"
      : "auth.GenerateAuthTokensResponse";
  int expected_state = is_refresh
      ? FD_BUNDLE_AUTH_STATE_WAIT_REFRESH
      : FD_BUNDLE_AUTH_STATE_WAIT_TOKENS;
  if( FD_UNLIKELY( auther->state!=expected_state ||
                   request_ctx!=auther->inflight_req_ctx ) ) {
    /* Auth restarted or request superseded while in flight */
    return 1;
  }

  fd_bundle_auth_token_t access_token  = {0};
  fd_bundle_auth_token_t refresh_token = {0};
  fd_pb_inbuf_t in[1]; fd_pb_inbuf_init( in, data, data_sz );
  while( fd_pb_inbuf_sz( in ) ) {
    fd_pb_tlv_t tlv[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( in, tlv ) ) ) goto decode_fail;
    if( tlv->field_id==1U ) { /* access_token */
      fd_pb_inbuf_t sub[1];
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( in, tlv, sub ) ) ) goto decode_fail;
      if( FD_UNLIKELY( !fd_bundle_auth_decode_token( *sub, &access_token ) ) ) goto decode_fail;
    } else if( !is_refresh && tlv->field_id==2U ) { /* refresh_token */
      fd_pb_inbuf_t sub[1];
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( in, tlv, sub ) ) ) goto decode_fail;
      if( FD_UNLIKELY( !fd_bundle_auth_decode_token( *sub, &refresh_token ) ) ) goto decode_fail;
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( in, tlv ) ) ) goto decode_fail;
  }
  if( FD_UNLIKELY( !access_token.value || !access_token.value_sz ) ) {
    FD_LOG_WARNING(( "%s: missing access_token", msg_name ));
    goto fail;
  }
  if( FD_UNLIKELY( access_token.value_sz > sizeof(auther->access_token) ) ) {
    FD_LOG_WARNING(( "%s: oversz access_token: %lu bytes", msg_name, access_token.value_sz ));
    goto fail;
  }
  long access_expires_at = fd_bundle_auther_expires_at( &access_token );
  if( FD_UNLIKELY( access_expires_at<=now ) ) {
    FD_LOG_WARNING(( "%s: expired access_token", msg_name ));
    goto fail;
  }
  if( !is_refresh ) {
    if( FD_UNLIKELY( !refresh_token.value || !refresh_token.value_sz ) ) {
      FD_LOG_WARNING(( "%s: missing refresh_token", msg_name ));
      goto fail;
    }
    if( FD_UNLIKELY( refresh_token.value_sz > sizeof(auther->refresh_token) ) ) {
      FD_LOG_WARNING(( "%s: oversz refresh_token: %lu bytes", msg_name, refresh_token.value_sz ));
      goto fail;
    }
    long refresh_expires_at = fd_bundle_auther_expires_at( &refresh_token );
    if( FD_UNLIKELY( refresh_expires_at<=now ) ) {
      FD_LOG_WARNING(( "%s: expired refresh_token", msg_name ));
      goto fail;
    }
    fd_memcpy( auther->pending.refresh_token, refresh_token.value, refresh_token.value_sz );
    auther->pending.refresh_token_sz = (ushort)refresh_token.value_sz;
    auther->pending.reauth_at        = fd_bundle_auther_half_life( refresh_expires_at, now );
  }

  fd_memcpy( auther->pending.access_token, access_token.value, access_token.value_sz );
  auther->pending.access_token_sz   = (ushort)access_token.value_sz;
  auther->pending.access_expires_at = access_expires_at;
  auther->pending.refresh_at        = fd_bundle_auther_half_life( access_expires_at, now );
  auther->has_pending               = 1;
  return 1;

decode_fail:
  FD_LOG_WARNING(( "Protobuf decode of (%s) failed", msg_name ));
fail:
  fd_bundle_auther_reauth( auther );
  return 0;
}

int
fd_bundle_auther_handle_tokens_resp(
    fd_bundle_auther_t * auther,
    ulong                request_ctx,
    void const *         data,
    ulong                data_sz,
    long                 now
) {
  return fd_bundle_auther_handle_token_resp( auther, request_ctx, data, data_sz, now, 0 );
}

void
fd_bundle_auther_refresh( fd_bundle_auther_t * auther,
                          fd_grpc_client_t *   client ) {
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( client ) ) ) return;

  uchar req[ sizeof(auther->refresh_token)+32UL ];
  fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, req, sizeof(req) );
  FD_TEST( fd_pb_push_bytes( enc, 1U, auther->refresh_token, auther->refresh_token_sz ) ); /* refresh_token */

  static char const path[] = "/auth.AuthService/RefreshAccessToken";
  ulong req_ctx = fd_bundle_client_req_ctx( FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken, auther->req_seq+1UL );
  fd_grpc_h2_stream_t * request = fd_grpc_client_request_start(
      client,
      path, sizeof(path)-1,
      req_ctx,
      req, fd_pb_encoder_out_sz( enc ),
      NULL, 0,
      0 /* is_streaming */
  );
  if( FD_UNLIKELY( !request ) ) return;

  auther->req_seq++;
  auther->inflight_req_ctx = req_ctx;
  auther->has_pending      = 0;
  auther->state            = FD_BUNDLE_AUTH_STATE_WAIT_REFRESH;
  fd_grpc_client_deadline_set(
      request,
      FD_GRPC_DEADLINE_RX_END,
      fd_log_wallclock()+FD_BUNDLE_AUTH_REQUEST_TIMEOUT );

  FD_LOG_DEBUG(( "Requesting bundle access token refresh" ));
}

int
fd_bundle_auther_handle_refresh_resp(
    fd_bundle_auther_t * auther,
    ulong                request_ctx,
    void const *         data,
    ulong                data_sz,
    long                 now
) {
  return fd_bundle_auther_handle_token_resp( auther, request_ctx, data, data_sz, now, 1 );
}

void
fd_bundle_auther_poll( fd_bundle_auther_t *   auther,
                       fd_grpc_client_t *     client,
                       fd_keyguard_client_t * keyguard,
                       uchar const            pubkey[ static 32 ] ) {
  switch( auther->state ) {
  case FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE:
    fd_bundle_auther_req_challenge( auther, client, pubkey );
    break;
  case FD_BUNDLE_AUTH_STATE_REQ_TOKENS:
    fd_bundle_auther_req_tokens( auther, client, keyguard, pubkey );
    break;
  default:
    break;
  }
}

void
fd_bundle_auther_reset( fd_bundle_auther_t * auther ) {
  auther->state             = FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE;
  auther->needs_poll        = 1;
  auther->has_token         = 0;
  auther->access_expires_at = 0L;
  auther->refresh_at        = LONG_MAX;
  auther->reauth_at         = LONG_MAX;
  auther->inflight_req_ctx  = 0UL;
  auther->has_pending       = 0;
}

void
fd_bundle_auther_reauth( fd_bundle_auther_t * auther ) {
  auther->state            = FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE;
  auther->needs_poll       = 1;
  auther->refresh_at       = LONG_MAX;
  auther->reauth_at        = LONG_MAX;
  auther->inflight_req_ctx = 0UL;
  auther->has_pending      = 0;
}

void
fd_bundle_auther_invalidate_token( fd_bundle_auther_t * auther,
                                   ulong                token_gen ) {
  if( FD_UNLIKELY( token_gen!=auther->token_gen ) ) return;
  auther->has_token         = 0;
  auther->access_expires_at = 0L;
  if( auther->state>=FD_BUNDLE_AUTH_STATE_DONE_WAIT ) {
    fd_bundle_auther_reset( auther );
  }
}
