#include "test_failover_channel.h"

fd_failover_version_t const fd_failover_versions[] = {
  { 4U, FD_FAILOVER_AUTH_ED25519, "fd-fo/4" },
  { 3U, FD_FAILOVER_AUTH_ED25519, "fd-fo/3" },
  { 2U, FD_FAILOVER_AUTH_ED25519, "fd-fo/2" }
};

ulong const fd_failover_version_cnt = sizeof(fd_failover_versions)/sizeof(fd_failover_versions[0]);

static fd_failover_version_t const * tls_versions = fd_failover_versions;

#define fd_failover_versions tls_versions
#include "fd_failover_tls.c"
#undef fd_failover_versions

static void
test_invalid_versions( void ) {
  static fd_failover_version_t const invalid[] = {
    { 5U, FD_FAILOVER_AUTH_ED25519, "fd-fo/5" },
    { 3U, FD_FAILOVER_AUTH_ED25519, "fd-fo/2" },
    { 2U, FD_FAILOVER_AUTH_ED25519, "fd-fo/3" },
    { 0U, FD_FAILOVER_AUTH_ED25519, "fd-fo/2" },
    { 2U, USHORT_MAX,               "fd-fo/2" },
    { 2U, FD_FAILOVER_AUTH_ED25519, NULL      },
    { 2U, FD_FAILOVER_AUTH_ED25519, ""        }
  };
  fd_failover_tls_ctx_t ctx[1];
  fd_tls_sign_t signer = { .ctx=keys[2], .sign_fn=sign_fn };
  fd_failover_version_t versions[ sizeof(fd_failover_versions)/sizeof(fd_failover_versions[0]) ];
  fd_memcpy( versions, fd_failover_versions, sizeof(versions) );
  for( ulong idx=0UL; idx<sizeof(invalid)/sizeof(invalid[0]); idx++ ) {
    FD_TEST( !fd_failover_tls_ctx_init( ctx, keys[2]+32UL, signer ) && ctx->ready );
    versions[ fd_failover_version_cnt-1UL ] = invalid[idx];
    tls_versions = versions;
    FD_TEST( fd_failover_tls_ctx_init( ctx, keys[2]+32UL, signer )==-1 );
    FD_TEST( !ctx->ready );
    tls_versions = fd_failover_versions;
  }
  fd_failover_tls_ctx_fini( ctx );
}

static fd_failover_channel_t *
upgrade_member( ulong idx, char const * offer ) {
  fd_failover_channel_t * channel = member( idx, 2UL );
  fd_tls_t * tls = &channel->tls_ctx.tls;
  static uchar const all[] = ALPN_V4 ALPN_V3 ALPN_V2;
  FD_TEST( tls->alpn_sz==sizeof(all)-1UL && fd_memeq( tls->alpn, all, tls->alpn_sz ) );
  tls->alpn_sz = strlen( offer );
  FD_TEST( tls->alpn_sz<=sizeof(tls->alpn) );
  fd_memcpy( tls->alpn, offer, tls->alpn_sz );
  return channel;
}

static void
test_pair( char const * local, char const * remote, ushort expected ) {
  fd_failover_channel_t * listener = upgrade_member( 0UL, local );
  fd_failover_channel_t * dialer   = upgrade_member( 1UL, remote );
  proof_cnt = tls_cnt = 0UL;
  fd_failover_channel_init_dialer( dialer, FD_IP4_ADDR(127,0,0,1), fd_failover_channel_listen_port( listener ) );
  long until = fd_failover_clock()+5000000000L;
  do poll_handshake( listener, dialer, until );
  while( fd_failover_channel_state( dialer )!=FD_FAILOVER_SESSION_BACKOFF &&
         (listener->paired_idx<0 || dialer->paired_idx<0) );

  if( !expected ) {
    FD_TEST( !proof_cnt && !tls_cnt && !listener->generation && !dialer->generation );
    FD_TEST( listener->refused_log_at>0L );
  } else {
    FD_TEST( listener->paired_idx>=0 && dialer->paired_idx>=0 );
    FD_TEST( proof_cnt==2UL && tls_cnt==2UL );
    struct candidate const * inbound = &listener->candidates[ listener->paired_idx ];
    FD_TEST( inbound->offer.start.hello.version==FD_FAILOVER_ADMISSION_VERSION_V1 );
    FD_TEST( inbound->challenge.hello.version==expected );
    FD_TEST( inbound->auth==FD_FAILOVER_AUTH_ED25519 && inbound->proof_sz==FD_ED25519_SIG_SZ );
    FD_TEST( listener->peer_hello.version==expected && dialer->peer_hello.version==expected );
    FD_TEST( fd_failover_start_hello_check( &inbound->local_hello, &listener->peer_hello )==FD_FAILOVER_HELLO_ERR_VERSION );
    struct session * outbound = &dialer->sessions[ dialer->candidates[ dialer->paired_idx ].session ];
    ushort other_version = expected==4U ? 3U : 4U;
    FD_TEST( fd_failover_tls_select( &outbound->tls, other_version )==-1 );

    test_handoff_request( listener, dialer, until );

    FD_TEST( !fd_failover_channel_tx_pending( dialer ) );
    ulong frame_sz = fd_failover_wire_encode( outbound->tx, other_version, FD_FAILOVER_MSG_HANDOFF_REQUEST,
                                               (uchar const *)&handoff_request, sizeof(handoff_request) );
    FD_TEST( frame_sz==FD_FAILOVER_FRAME_HDR_SZ+sizeof(handoff_request) );
    FD_TEST( fd_failover_tls_write( &outbound->tls, outbound->tx, frame_sz )==(long)frame_sz );
    while( listener->paired_idx>=0 ) poll_handshake( listener, dialer, until );
    FD_TEST( !listener->peer_hello.boot_id && listener->generation==1UL );
  }
  fd_failover_channel_fini( listener );
  fd_failover_channel_fini( dialer );
}

static void
test_changed_selection( ushort replacement, ulong expected_proofs ) {
  fd_failover_channel_t * listener = upgrade_member( 0UL, ALPN_V4 ALPN_V3 );
  fd_failover_channel_t * dialer   = upgrade_member( 1UL, ALPN_V4 ALPN_V3 );
  proof_cnt = tls_cnt = 0UL;
  fd_failover_channel_init_dialer( dialer, FD_IP4_ADDR(127,0,0,1), fd_failover_channel_listen_port( listener ) );
  long until = fd_failover_clock()+5000000000L;
  struct candidate * inbound = &listener->candidates[ UNAUTHENTICATED_IDX ];
  while( inbound->phase!=PHASE_CHALLENGE_SEND ) poll_handshake( listener, dialer, until );
  FD_TEST( inbound->challenge.hello.version==4U );
  replace_challenge_version( inbound, replacement );
  while( fd_failover_channel_state( dialer )!=FD_FAILOVER_SESSION_BACKOFF ) poll_handshake( listener, dialer, until );
  FD_TEST( proof_cnt==expected_proofs && !tls_cnt && !listener->generation && !dialer->generation );
  fd_failover_channel_fini( listener );
  fd_failover_channel_fini( dialer );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  init_members();
  test_invalid_versions();
  FD_TEST( fd_failover_admission_version_supported( FD_FAILOVER_ADMISSION_VERSION_V1 ) );
  FD_TEST( !fd_failover_version_supported( FD_FAILOVER_VERSION_V1 ) );
  static char const * const offers[] = {
    NULL, ALPN_V2, ALPN_V3, ALPN_V2 ALPN_V3, ALPN_V4, ALPN_V4 ALPN_V2, ALPN_V4 ALPN_V3, ALPN_V2 ALPN_V4 ALPN_V3
  };
  for( uint local=1U; local<8U; local++ ) {
    for( uint remote=1U; remote<8U; remote++ ) {
      uint common = local & remote;
      test_pair( offers[local], offers[remote], common & 4U ? 4U : common & 2U ? 3U : common & 1U ? 2U : 0U );
    }
  }
  test_changed_selection( 2U, 0UL );
  test_changed_selection( 3U, 1UL );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
