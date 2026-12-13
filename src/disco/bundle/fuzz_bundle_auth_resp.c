#if !FD_HAS_HOSTED
#error "This target requires FD_HAS_HOSTED"
#endif

#include "fd_bundle_auth.h"

#include <stdlib.h>

/* At least one byte is required for an operation selector */
#define MIN_INPUT_SIZE (1)

int LLVMFuzzerInitialize( int *argc, char ***argv ) {
  putenv( "FD_LOG_BACKTRACE=0" );
  setenv( "FD_LOG_PATH", "", 0 );

  fd_boot( argc, argv );

  atexit( fd_halt );

  fd_log_level_core_set( 4 );
  fd_log_level_stderr_set( 4 );
  fd_log_level_logfile_set( 4 );

  return 0;
}

int LLVMFuzzerTestOneInput( const uchar *data, ulong size ) {
  if( size < MIN_INPUT_SIZE ) {
    return 0;
  }

  uchar const op = data[ 0 ] % 5U;
  uchar const *payload = data+1;
  ulong payload_sz = size-1UL;

  fd_bundle_auther_t auther = {0};
  fd_bundle_auther_t *pAuther = fd_bundle_auther_init( &auther );

  int rc = 0;

  switch ( op ) {
    case 0:
      if( payload_sz ) {
        pAuther->state = (int)( payload[ 0 ] % (FD_BUNDLE_AUTH_STATE_WAIT_REFRESH+1) );
        ulong req_ctx = ( payload_sz>1UL ? payload[ 1 ] : 0UL ) % 4UL;
        pAuther->inflight_req_ctx = ( payload_sz>2UL && (payload[ 2 ] & 1U) ) ? req_ctx : 0UL;
        pAuther->has_pending      = ( payload_sz>2UL && (payload[ 2 ] & 2U) ) ? 1U : 0U;
        if( payload_sz>2UL && (payload[ 2 ] & 4U) ) {
          fd_bundle_auther_handle_request_ok( pAuther, req_ctx );
        } else {
          fd_bundle_auther_handle_request_fail( pAuther, req_ctx );
        }
      }
      break;
    case 1:
      pAuther->state            = FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE;
      pAuther->inflight_req_ctx = FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge;
      rc = fd_bundle_auther_handle_challenge_resp( pAuther, FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge, payload, payload_sz );
      if( rc ) {
        FD_TEST( pAuther->state==FD_BUNDLE_AUTH_STATE_WAIT_CHALLENGE );
        FD_TEST( pAuther->has_pending==1 );
        FD_TEST( fd_bundle_auther_handle_request_ok( pAuther, FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthChallenge )==1 );
        FD_TEST( pAuther->state==FD_BUNDLE_AUTH_STATE_REQ_TOKENS );
      } else {
        FD_TEST( pAuther->state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
        FD_TEST( pAuther->has_pending==0 );
      }
      break;
    case 2:
      pAuther->state            = FD_BUNDLE_AUTH_STATE_WAIT_TOKENS;
      pAuther->inflight_req_ctx = FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens;
      rc = fd_bundle_auther_handle_tokens_resp( pAuther, FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens, payload, payload_sz, 0L );
      if( rc ) {
        FD_TEST( pAuther->state==FD_BUNDLE_AUTH_STATE_WAIT_TOKENS );
        FD_TEST( pAuther->has_pending==1 );
        FD_TEST( fd_bundle_auther_handle_request_ok( pAuther, FD_BUNDLE_CLIENT_REQ_Auth_GenerateAuthTokens )==1 );
        FD_TEST( pAuther->state==FD_BUNDLE_AUTH_STATE_DONE_WAIT );
        FD_TEST( pAuther->has_token==1 );
      } else {
        FD_TEST( pAuther->state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
        FD_TEST( pAuther->has_pending==0 );
      }
      break;
    case 3:
      pAuther->state     = FD_BUNDLE_AUTH_STATE_DONE_WAIT;
      pAuther->has_token = 1;
      fd_bundle_auther_reset( pAuther );
      FD_TEST( pAuther->state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
      FD_TEST( pAuther->has_token==0 );
      break;
    case 4:
      pAuther->state            = FD_BUNDLE_AUTH_STATE_WAIT_REFRESH;
      pAuther->inflight_req_ctx = FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken;
      rc = fd_bundle_auther_handle_refresh_resp( pAuther, FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken, payload, payload_sz, 0L );
      if( rc ) {
        FD_TEST( pAuther->state==FD_BUNDLE_AUTH_STATE_WAIT_REFRESH );
        FD_TEST( pAuther->has_pending==1 );
        FD_TEST( fd_bundle_auther_handle_request_ok( pAuther, FD_BUNDLE_CLIENT_REQ_Auth_RefreshAccessToken )==1 );
        FD_TEST( pAuther->state==FD_BUNDLE_AUTH_STATE_DONE_WAIT );
        FD_TEST( pAuther->has_token==1 );
      } else {
        FD_TEST( pAuther->state==FD_BUNDLE_AUTH_STATE_REQ_CHALLENGE );
        FD_TEST( pAuther->has_pending==0 );
      }
      break;
  }

  FD_TEST( pAuther->state<=FD_BUNDLE_AUTH_STATE_WAIT_REFRESH );
  FD_TEST( pAuther->needs_poll<=1 );
  FD_TEST( pAuther->access_token_sz<=sizeof(pAuther->access_token) );
  FD_TEST( pAuther->refresh_token_sz<=sizeof(pAuther->refresh_token) );
  FD_TEST( pAuther->pending.access_token_sz<=sizeof(pAuther->pending.access_token) );
  FD_TEST( pAuther->pending.refresh_token_sz<=sizeof(pAuther->pending.refresh_token) );

  (void) rc; /* suppress unused-var warning when assertions are off */

  return 0;
}
