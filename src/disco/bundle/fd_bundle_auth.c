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

void
fd_bundle_auther_handle_request_fail( fd_bundle_auther_t * auther ) {
  switch( auther->state ) {
  case FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE:
    FD_LOG_DEBUG(( "Request for auth challenge failed, retrying" ));
    auther->state = FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE;
    auther->needs_poll = 1;
    break;
  case FD_BUNDLE_AUTH_STATE_WAIT_TOKENS:
    FD_LOG_DEBUG(( "Request for auth tokens failed" ));
    auther->state = FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE;
    auther->needs_poll = 1;
    break;
  case FD_BUNDLE_AUTH_STATE_WAIT_REFRESH:
    FD_LOG_DEBUG(( "Request to refresh access token failed, re-authenticating" ));
    auther->state = FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE;
    auther->needs_poll = 1;
    break;
  }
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
  fd_grpc_h2_stream_t * request = fd_grpc_client_request_start(
      client,
      path, sizeof(path)-1,
      FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge,
      req, fd_pb_encoder_out_sz( enc ),
      NULL, 0,
      0 /* is_streaming */
  );
  FD_TEST_CRIT( request );

  auther->state      = FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE;
  auther->needs_poll = 0;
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
    void const *         data,
    ulong                data_sz
) {
  auther->needs_poll = 1;

  fd_pb_inbuf_t in[1]; fd_pb_inbuf_init( in, data, data_sz );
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
      memcpy( auther->challenge, chal, 9UL );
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

  auther->state = FD_BUNDLE_AUTH_STATE_REQ_TOKENS;
  FD_LOG_DEBUG(( "Got auth challenge" ));
  return 1;

fail:
  auther->state = FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE;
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
  fd_grpc_h2_stream_t * request = fd_grpc_client_request_start(
      client,
      path, sizeof(path)-1,
      FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens,
      req, fd_pb_encoder_out_sz( enc ),
      NULL, 0,
      0 /* is_streaming */
  );
  FD_TEST_CRIT( request );

  auther->state      = FD_BUNDLE_AUTH_STATE_WAIT_TOKENS;
  auther->needs_poll = 0;
  fd_grpc_client_deadline_set(
      request,
      FD_GRPC_DEADLINE_RX_END,
      fd_log_wallclock()+FD_BUNDLE_AUTH_REQUEST_TIMEOUT );

  FD_LOG_DEBUG(( "Requesting bundle auth tokens" ));
}

struct fd_bundle_auth_token {
  uchar const * value;
  ulong         value_sz;
  int           has_expires_at;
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
      tok->has_expires_at = 1;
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

static long
fd_bundle_auther_half_life( fd_bundle_auth_token_t const * token,
                            long                           now ) {
  if( FD_UNLIKELY( !token->has_expires_at ) ) return LONG_MAX;
  long sec = token->expires_sec;
  if( FD_UNLIKELY( sec<=0L || sec>=LONG_MAX/(long)1e9-1L ) ) return LONG_MAX;
  long expires_at = sec*(long)1e9 + (long)token->expires_nanos;
  if( FD_UNLIKELY( expires_at<=now ) ) return LONG_MAX;
  return now + (expires_at-now)/2L;
}

int
fd_bundle_auther_handle_tokens_resp(
    fd_bundle_auther_t * auther,
    void const *         data,
    ulong                data_sz,
    long                 now
) {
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
    } else if( tlv->field_id==2U ) { /* refresh_token */
      fd_pb_inbuf_t sub[1];
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( in, tlv, sub ) ) ) goto decode_fail;
      if( FD_UNLIKELY( !fd_bundle_auth_decode_token( *sub, &refresh_token ) ) ) goto decode_fail;
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( in, tlv ) ) ) goto decode_fail;
  }
  if( FD_UNLIKELY( !access_token.value || !access_token.value_sz ) ) {
    FD_LOG_WARNING(( "auth.GenerateAuthTokensResponse: missing access_token" ));
    goto fail;
  }
  if( FD_UNLIKELY( access_token.value_sz > sizeof(auther->access_token) ) ) {
    FD_LOG_WARNING(( "auth.GenerateAuthTokensResponse: oversz access_token: %lu bytes", access_token.value_sz ));
    goto fail;
  }
  if( FD_UNLIKELY( !refresh_token.value || !refresh_token.value_sz ) ) {
    FD_LOG_WARNING(( "auth.GenerateAuthTokensResponse: missing refresh_token" ));
    goto fail;
  }
  if( FD_UNLIKELY( refresh_token.value_sz > sizeof(auther->refresh_token) ) ) {
    FD_LOG_WARNING(( "auth.GenerateAuthTokensResponse: oversz refresh_token: %lu bytes", refresh_token.value_sz ));
    goto fail;
  }

  fd_memcpy( auther->access_token, access_token.value, access_token.value_sz );
  auther->access_token_sz = (ushort)access_token.value_sz;
  auther->refresh_at      = fd_bundle_auther_half_life( &access_token, now );

  fd_memcpy( auther->refresh_token, refresh_token.value, refresh_token.value_sz );
  auther->refresh_token_sz = (ushort)refresh_token.value_sz;
  auther->reauth_at        = fd_bundle_auther_half_life( &refresh_token, now );

  auther->state = FD_BUNDLE_AUTH_STATE_DONE_WAIT;
  FD_LOG_DEBUG(( "Got auth tokens" ));
  return 1;

decode_fail:
  FD_LOG_WARNING(( "Protobuf decode of (auth.GenerateAuthTokensResponse) failed" ));
fail:
  auther->state = FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE;
  auther->needs_poll = 1;
  return 0;
}

static void
fd_bundle_auther_req_refresh( fd_bundle_auther_t * auther,
                              fd_grpc_client_t *   client ) {
  if( FD_UNLIKELY( fd_grpc_client_request_is_blocked( client ) ) ) return;

  uchar req[ sizeof(auther->refresh_token)+32UL ];
  fd_pb_encoder_t enc[1]; fd_pb_encoder_init( enc, req, sizeof(req) );
  FD_TEST( fd_pb_push_bytes( enc, 1U, auther->refresh_token, auther->refresh_token_sz ) ); /* refresh_token */

  static char const path[] = "/auth.AuthService/RefreshAccessToken";
  fd_grpc_h2_stream_t * request = fd_grpc_client_request_start(
      client,
      path, sizeof(path)-1,
      FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken,
      req, fd_pb_encoder_out_sz( enc ),
      NULL, 0,
      0 /* is_streaming */
  );
  if( FD_UNLIKELY( !request ) ) return;

  auther->state      = FD_BUNDLE_AUTH_STATE_WAIT_REFRESH;
  auther->needs_poll = 0;
  fd_grpc_client_deadline_set(
      request,
      FD_GRPC_DEADLINE_RX_END,
      fd_log_wallclock()+FD_BUNDLE_AUTH_REQUEST_TIMEOUT );

  FD_LOG_DEBUG(( "Requesting bundle access token refresh" ));
}

int
fd_bundle_auther_handle_refresh_resp(
    fd_bundle_auther_t * auther,
    void const *         data,
    ulong                data_sz,
    long                 now
) {
  /* Auth restarted while the refresh was in flight */
  if( FD_UNLIKELY( auther->state!=FD_BUNDLE_AUTH_STATE_WAIT_REFRESH ) ) return 1;

  fd_bundle_auth_token_t access_token = {0};
  fd_pb_inbuf_t in[1]; fd_pb_inbuf_init( in, data, data_sz );
  while( fd_pb_inbuf_sz( in ) ) {
    fd_pb_tlv_t tlv[1];
    if( FD_UNLIKELY( !fd_pb_tlv_read( in, tlv ) ) ) goto decode_fail;
    if( tlv->field_id==1U ) { /* access_token */
      fd_pb_inbuf_t sub[1];
      if( FD_UNLIKELY( !fd_pb_tlv_submsg( in, tlv, sub ) ) ) goto decode_fail;
      if( FD_UNLIKELY( !fd_bundle_auth_decode_token( *sub, &access_token ) ) ) goto decode_fail;
    }
    if( FD_UNLIKELY( !fd_pb_tlv_skip( in, tlv ) ) ) goto decode_fail;
  }
  if( FD_UNLIKELY( !access_token.value || !access_token.value_sz ) ) {
    FD_LOG_WARNING(( "auth.RefreshAccessTokenResponse: missing access_token" ));
    goto fail;
  }
  if( FD_UNLIKELY( access_token.value_sz > sizeof(auther->access_token) ) ) {
    FD_LOG_WARNING(( "auth.RefreshAccessTokenResponse: oversz access_token: %lu bytes", access_token.value_sz ));
    goto fail;
  }

  fd_memcpy( auther->access_token, access_token.value, access_token.value_sz );
  auther->access_token_sz = (ushort)access_token.value_sz;
  auther->refresh_at      = fd_bundle_auther_half_life( &access_token, now );
  auther->state = FD_BUNDLE_AUTH_STATE_DONE_WAIT;
  FD_LOG_DEBUG(( "Refreshed access token" ));
  return 1;

decode_fail:
  FD_LOG_WARNING(( "Protobuf decode of (auth.RefreshAccessTokenResponse) failed" ));
fail:
  auther->state = FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE;
  auther->needs_poll = 1;
  return 0;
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
  case FD_BUNDLE_AUTH_STATE_REQ_REFRESH:
    fd_bundle_auther_req_refresh( auther, client );
    break;
  default:
    break;
  }
}

void
fd_bundle_auther_reset( fd_bundle_auther_t * auther ) {
  auther->state      = FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE;
  auther->needs_poll = 1;
}

void
fd_bundle_auther_refresh( fd_bundle_auther_t * auther ) {
  auther->state      = FD_BUNDLE_AUTH_STATE_REQ_REFRESH;
  auther->needs_poll = 1;
}
