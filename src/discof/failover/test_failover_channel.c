#include "test_failover_channel.h"

#define V1_CLIENT_HELLO_MAX (1792UL)
#define V1_ADMISSION_MAX    (2048UL)

static void
test_negotiation( void ) {
  fd_failover_channel_t * listener = member( 0UL, 2UL );
  fd_failover_tls_ctx_t * ctx = &listener->tls_ctx;
  fd_failover_hello_t unsupported = listener->self_hello;
  unsupported.version = 2U;
  FD_TEST( fd_failover_channel_set_identity( listener, ctx->tls.sign, listener->proof_signer, &unsupported )==-1 );
  FD_TEST( ctx->tls.alpn_sz==sizeof(ALPN_V1)-1UL && fd_memeq( ctx->tls.alpn, ALPN_V1, ctx->tls.alpn_sz ) );

  static struct {
    char const * alpn;
    int          ed25519;
    int          expected;
  } const cases[] = {
    { ALPN_V1,                         1, FD_FAILOVER_HELLO_OK            },
    { ALPN_V2 ALPN_V1,                 1, FD_FAILOVER_HELLO_OK            },
    { ALPN_V1 ALPN_V2,                 1, FD_FAILOVER_HELLO_OK            },
    { ALPN_V4 ALPN_V3 ALPN_V2 ALPN_V1, 1, FD_FAILOVER_HELLO_OK            },
    { ALPN_V2,                         1, FD_FAILOVER_HELLO_ERR_VERSION   },
    { "",                              1, FD_FAILOVER_HELLO_ERR_VERSION   },
    { ALPN_V1 "\x02" "x",              1, FD_FAILOVER_HELLO_ERR_TLS_PARSE },
    { ALPN_V1,                         0, FD_FAILOVER_HELLO_ERR_TLS_SIG   }
  };
  for( ulong idx=0UL; idx<sizeof(cases)/sizeof(cases[0]); idx++ ) {
    uchar record[ sizeof(fd_tlsrec_hdr_t)+FD_FAILOVER_CLIENT_HELLO_MAX ];
    ulong record_sz = test_client_hello( record, sizeof(record), (uchar const *)cases[idx].alpn,
                                         strlen( cases[idx].alpn ), cases[idx].ed25519 );
    ushort version;
    FD_TEST( fd_failover_tls_negotiate( ctx, record, record_sz, &version )==cases[idx].expected );
    FD_TEST( version==(cases[idx].expected ? 0U : FD_FAILOVER_VERSION_V1) );
    FD_TEST( fd_failover_tls_negotiate( ctx, record, record_sz-1UL, &version )==FD_FAILOVER_HELLO_ERR_TLS_PARSE );
    FD_TEST( !version );
    if( !cases[idx].expected ) {
      static uchar const tls13[] = { 0, FD_TLS_EXT_SUPPORTED_VERSIONS, 0, 3, 2, 3, 4 };
      uchar * versions = memmem( record, record_sz, tls13, sizeof(tls13) );
      FD_TEST( versions );
      versions[ sizeof(tls13)-1UL ] = 3U;
      FD_TEST( fd_failover_tls_negotiate( ctx, record, record_sz, &version )==FD_FAILOVER_HELLO_ERR_TLS_VER );
      FD_TEST( !version );
    }
    record[ sizeof(fd_tlsrec_hdr_t)+sizeof(fd_tls_msg_hdr_t)-1UL ] ^= 1U;
    FD_TEST( fd_failover_tls_negotiate( ctx, record, record_sz, &version )==FD_FAILOVER_HELLO_ERR_TLS_PARSE );
  }
  fd_failover_channel_fini( listener );
}

static void
test_incompatible_offer( void ) {
  fd_failover_channel_t * listener = member( 0UL, 2UL );
  fd_failover_channel_t * dialer   = member( 1UL, 2UL );
  fd_memcpy( dialer->tls_ctx.tls.alpn, ALPN_V2, sizeof(ALPN_V2)-1UL );
  dialer->tls_ctx.tls.alpn_sz = sizeof(ALPN_V2)-1UL;
  fd_failover_channel_init_dialer( dialer, FD_IP4_ADDR(127,0,0,1), fd_failover_channel_listen_port( listener ) );
  proof_cnt = tls_cnt = 0UL;
  long until = fd_failover_clock()+5000000000L;
  for( ulong attempt=0UL; attempt<2UL; attempt++ ) {
    dialer->retry_at = 0L;
    do poll_handshake( listener, dialer, until );
    while( fd_failover_channel_state( dialer )!=FD_FAILOVER_SESSION_BACKOFF );
    FD_TEST( listener->refused_log_at>0L && listener->refused_cnt==attempt );
    FD_TEST( !proof_cnt && !tls_cnt && !listener->generation && !dialer->generation );
  }
  fd_failover_channel_fini( listener );
  fd_failover_channel_fini( dialer );
}

static void
reject_before_challenge( fd_failover_channel_t * listener, fd_failover_channel_t * dialer, long until ) {
  struct candidate * inbound = &listener->candidates[ UNAUTHENTICATED_IDX ];
  uchar nonce[ sizeof(inbound->start.nonce) ];
  for( int attempt=0; attempt<2; attempt++ ) {
    while( inbound->fd==-1 || inbound->rx_used!=sizeof(inbound->start) ) poll_handshake( listener, dialer, until );
    FD_TEST( inbound->phase==PHASE_START_RECV && inbound->session==-1 );
    FD_TEST( inbound->start.client_hello_sz>1024UL+sizeof(fd_tlsrec_hdr_t) );
    if( !attempt ) fd_memcpy( nonce, inbound->start.nonce, sizeof(nonce) );
    else {
      FD_TEST( !fd_memeq( nonce, inbound->start.nonce, sizeof(nonce) ) );
      while( inbound->phase!=PHASE_CHALLENGE_SEND ) poll_handshake( listener, dialer, until );
    }
    close_candidate( listener, inbound );
    while( fd_failover_channel_state( dialer )!=FD_FAILOVER_SESSION_BACKOFF ) poll_handshake( listener, dialer, until );
    FD_TEST( !proof_cnt && !tls_cnt && !dialer->generation && !listener->generation );
    dialer->retry_at = 0L;
  }
}

static void
check_server_key_share( fd_failover_channel_t const * listener, int hybrid ) {
  struct candidate const * inbound = &listener->candidates[ UNAUTHENTICATED_IDX ];
  FD_TEST( inbound->session>=0 );
  FD_TEST( inbound->tx_used>=sizeof(fd_failover_admission_response_t)+sizeof(fd_tlsrec_hdr_t)+sizeof(fd_tls_msg_hdr_t) );
  uchar const * record = inbound->tx + sizeof(fd_failover_admission_response_t);
  fd_tlsrec_hdr_t hdr;
  fd_memcpy( &hdr, record, sizeof(hdr) );
  fd_tlsrec_hdr_bswap( &hdr );
  FD_TEST( hdr.content_type==FD_TLS_REC_HANDSHAKE && sizeof(fd_failover_admission_response_t)+sizeof(hdr)+hdr.length<=inbound->tx_used );
  fd_tls_msg_hdr_t msg;
  FD_TEST( fd_tls_decode_msg_hdr( &msg, record+sizeof(hdr), hdr.length )==(long)sizeof(msg) );
  ulong body_sz = fd_tls_u24_to_uint( msg.sz );
  FD_TEST( msg.type==FD_TLS_MSG_SERVER_HELLO && sizeof(msg)+body_sz<=hdr.length );
  fd_tls_server_hello_t hello = {0};
  FD_TEST( fd_tls_decode_server_hello( &hello, record+sizeof(hdr)+sizeof(msg), body_sz )==(long)body_sz );
  FD_TEST( !!hello.key_share.x25519mlkem768.buf==hybrid );
  FD_TEST( hello.key_share.has_x25519==!hybrid );
}

enum pair_type { HYBRID, X25519_LISTENER, X25519_DIALER, REPEATED_CLOSE, MULTIPLE_ALPNS };

static void
test_pair_and_transfer( enum pair_type peer ) {
  fd_failover_channel_t * a = member( 0UL, 2UL );
  fd_failover_channel_t * b = member( 1UL, 2UL );
  proof_cnt = tls_cnt = 0UL;
  a->tls_ctx.tls.x25519_only = peer==X25519_LISTENER;
  b->tls_ctx.tls.x25519_only = peer==X25519_DIALER;
  if( peer==MULTIPLE_ALPNS ) {
    static uchar const list[] = ALPN_V2 ALPN_V1;
    FD_STATIC_ASSERT( sizeof(list)-1UL<=sizeof(b->tls_ctx.tls.alpn), dual_version_offer );
    fd_memcpy( b->tls_ctx.tls.alpn, list, sizeof(list)-1UL );
    b->tls_ctx.tls.alpn_sz = sizeof(list)-1UL;
  }
  fd_failover_channel_init_dialer( b, FD_IP4_ADDR(127,0,0,1), fd_failover_channel_listen_port( a ) );
  long until = fd_failover_clock()+5000000000L;
  if( peer==REPEATED_CLOSE ) reject_before_challenge( a, b, until );
  while( a->candidates[ UNAUTHENTICATED_IDX ].phase!=PHASE_RESPONSE_SEND ) poll_handshake( a, b, until );
  FD_TEST( a->candidates[ UNAUTHENTICATED_IDX ].tx_used<=V1_ADMISSION_MAX );
  check_server_key_share( a, peer!=X25519_LISTENER && peer!=X25519_DIALER );
  while( fd_failover_channel_state( a )!=FD_FAILOVER_SESSION_PAIRED ||
         fd_failover_channel_state( b )!=FD_FAILOVER_SESSION_PAIRED ) {
    poll_handshake( a, b, until );
  }
  FD_TEST( proof_cnt==2UL && tls_cnt==2UL );
  struct candidate const * offer = &a->candidates[ a->paired_idx ];
  FD_TEST( offer->start.hello.version==FD_FAILOVER_ADMISSION_VERSION_DEFAULT );
  FD_TEST( offer->start.client_hello_sz<=sizeof(fd_tlsrec_hdr_t)+V1_CLIENT_HELLO_MAX );
  FD_TEST( sizeof(offer->start)+offer->start.client_hello_sz<=V1_ADMISSION_MAX );
  ulong header_sz = sizeof(fd_tlsrec_hdr_t)+sizeof(fd_tls_msg_hdr_t);
  FD_TEST( offer->start.client_hello_sz>header_sz );
  ulong body_sz = offer->start.client_hello_sz-header_sz;
  fd_tls_client_hello_t hello = {0};
  FD_TEST( fd_tls_decode_client_hello( &hello, offer->client_hello+header_sz, body_sz )==(long)body_sz );
  FD_TEST( hello.supported_groups.x25519mlkem768==(peer!=X25519_DIALER) );
  FD_TEST( hello.key_share.x25519mlkem768.bufsz==(peer==X25519_DIALER ? 0UL : FD_TLS_X25519MLKEM768_CLIENT_SHARE_SZ) );
  FD_TEST( hello.alpn.bufsz==b->tls_ctx.tls.alpn_sz && fd_memeq( hello.alpn.buf, b->tls_ctx.tls.alpn, hello.alpn.bufsz ) );
  fd_tls_t const * selected = &b->sessions[ OUTBOUND_IDX ].tls.conn.tls;
  FD_TEST( selected->alpn_sz==sizeof(ALPN_V1)-1UL && fd_memeq( selected->alpn, ALPN_V1, selected->alpn_sz ) );
  FD_TEST( a->peer_hello.version==FD_FAILOVER_VERSION_V1 && b->peer_hello.version==FD_FAILOVER_VERSION_V1 );
  FD_TEST( fd_failover_channel_generation( a )==1UL && fd_failover_channel_generation( b )==1UL );
  test_handoff_request( a, b, until );
  fd_failover_channel_fini( a );
  fd_failover_channel_fini( b );
}

enum fault {
  PARTIAL_CHALLENGE, BAD_VERSION, CHANGED_OFFER, BAD_CLIENT_PROOF, BAD_SERVER_PROOF,
  BAD_FLIGHT_SIZE, BAD_FLIGHT, WRONG_TLS_IDENTITY, CHANGED_HELLO
};

static void
test_rejected( enum fault fault,
               ulong      expected_proofs,
               ulong      expected_tls_signatures ) {
  fd_failover_channel_t * listener = member( 0UL, 2UL );
  fd_failover_channel_t * dialer   = member( 1UL, 2UL );
  if( fault==WRONG_TLS_IDENTITY ) {
    fd_tls_sign_t signer = { .ctx=keys[0], .sign_fn=sign_fn };
    FD_TEST( !fd_failover_tls_ctx_init( &dialer->tls_ctx, keys[0]+32UL, signer ) );
  }
  proof_cnt = tls_cnt = 0UL;
  fd_failover_channel_init_dialer( dialer, FD_IP4_ADDR(127,0,0,1), fd_failover_channel_listen_port( listener ) );
  long until = fd_failover_clock()+5000000000L;
  struct candidate * inbound  = &listener->candidates[ UNAUTHENTICATED_IDX ];
  struct candidate * outbound = &dialer->candidates[ OUTBOUND_IDX ];
  while( inbound->phase!=PHASE_CHALLENGE_SEND ) poll_handshake( listener, dialer, until );
  FD_TEST( inbound->session==-1 );
  switch( fault ) {
  case PARTIAL_CHALLENGE:
    FD_TEST( send( inbound->fd, inbound->tx, 1UL, MSG_NOSIGNAL )==1L );
    close_candidate( listener, inbound );
    break;
  case BAD_VERSION:
    replace_challenge_version( inbound, 2U );
    break;
  case CHANGED_OFFER:
    outbound->client_hello[ outbound->start.client_hello_sz-1UL ] ^= 1U;
    break;
  case BAD_CLIENT_PROOF:
    while( outbound->phase!=PHASE_REQUEST_SEND ) poll_handshake( listener, dialer, until );
    outbound->tx[ FD_FAILOVER_ADMISSION_SIG_SZ-1UL ] ^= 1U;
    break;
  case BAD_SERVER_PROOF:
  case BAD_FLIGHT_SIZE:
  case BAD_FLIGHT: {
    while( inbound->phase!=PHASE_RESPONSE_SEND ) poll_handshake( listener, dialer, until );
    uchar * response = inbound->tx;
    if( fault==BAD_SERVER_PROOF )     response[ offsetof(fd_failover_admission_response_t,proof) ] ^= 1U;
    else if( fault==BAD_FLIGHT_SIZE ) fd_memset( response, 0xFF, sizeof(ushort) );
    else                              response[ inbound->tx_used-1UL ] ^= 1U;
    break;
  }
  case CHANGED_HELLO:
  case WRONG_TLS_IDENTITY:
    while( outbound->phase!=PHASE_TLS ) poll_handshake( listener, dialer, until );
    if( fault==CHANGED_HELLO ) outbound->local_hello.commit[0] ^= 1U;
    break;
  }
  while( fd_failover_channel_state( dialer )!=FD_FAILOVER_SESSION_BACKOFF ) poll_handshake( listener, dialer, until );
  FD_TEST( !listener->generation && !dialer->generation );
  FD_TEST( !listener->peer_hello.boot_id && !dialer->peer_hello.boot_id );
  FD_TEST( proof_cnt==expected_proofs && tls_cnt==expected_tls_signatures );
  fd_failover_channel_fini( listener );
  fd_failover_channel_fini( dialer );
}

static void
test_wrong_staked_key( void ) {
  fd_failover_channel_t * a = member( 0UL, 2UL );
  fd_failover_channel_t * b = member( 1UL, 0UL );
  fd_failover_channel_init_dialer( b, FD_IP4_ADDR(127,0,0,1), fd_failover_channel_listen_port( a ) );
  long   until         = fd_failover_clock()+5000000000L;
  ushort type;
  ulong  sz;
  uchar  payload[ FD_FAILOVER_PAYLOAD_MAX ];
  int    hello_started = 0;
  while( !hello_started || fd_failover_channel_state( b )!=FD_FAILOVER_SESSION_BACKOFF ) {
    FD_TEST( fd_failover_clock()<until );
    FD_TEST( !poll_one( a, &type, payload, &sz ) );
    FD_TEST( !poll_one( b, &type, payload, &sz ) );
    hello_started |= fd_failover_channel_state( b )==FD_FAILOVER_SESSION_HELLO;
  }
  FD_TEST( !fd_failover_channel_generation( a ) && !fd_failover_channel_generation( b ) );
  FD_TEST( fd_failover_channel_state( a )!=FD_FAILOVER_SESSION_PAIRED );
  FD_TEST( fd_failover_channel_state( b )!=FD_FAILOVER_SESSION_PAIRED );
  FD_TEST( !fd_failover_channel_peer_hello( a )->boot_id && !fd_failover_channel_peer_hello( b )->boot_id );
  fd_failover_channel_fini( a );
  fd_failover_channel_fini( b );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  init_members();
  test_negotiation();
  test_incompatible_offer();
  test_pair_and_transfer( HYBRID );
  test_pair_and_transfer( X25519_LISTENER );
  test_pair_and_transfer( X25519_DIALER );
  test_pair_and_transfer( REPEATED_CLOSE );
  test_pair_and_transfer( MULTIPLE_ALPNS );
  test_rejected( PARTIAL_CHALLENGE,  0UL, 0UL );
  test_rejected( BAD_VERSION,        0UL, 0UL );
  test_rejected( CHANGED_OFFER,      1UL, 0UL );
  test_rejected( BAD_CLIENT_PROOF,   1UL, 0UL );
  test_rejected( BAD_SERVER_PROOF,   2UL, 1UL );
  test_rejected( BAD_FLIGHT_SIZE,    2UL, 1UL );
  test_rejected( BAD_FLIGHT,         2UL, 1UL );
  test_rejected( WRONG_TLS_IDENTITY, 2UL, 2UL );
  test_rejected( CHANGED_HELLO,      2UL, 2UL );
  test_wrong_staked_key();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
