#define _GNU_SOURCE
#include "../../util/fd_util.h"
#include <errno.h>
#include <sys/socket.h>

static ulong send_limit = ULONG_MAX;

static long
test_send( int fd, void const * buf, ulong sz, int flags ) {
  if( !send_limit ) { errno = EAGAIN; return -1L; }
  return send( fd, buf, fd_ulong_min( sz, send_limit ), flags );
}

#define send test_send
#include "test_failover_channel.h"
#undef send

static void
test_admission_bounds( void ) {
  int sockets[2];
  FD_TEST( !socketpair( AF_UNIX, SOCK_STREAM|SOCK_NONBLOCK, 0, sockets ) );
  struct candidate candidate = { .fd=sockets[0] };
  int busy = 0;
  uchar buf[2] = {0};
  FD_TEST( send( sockets[1], "ab", sizeof(buf), MSG_NOSIGNAL )==2L );
  FD_TEST( read_admission( &candidate, buf, 1UL, sizeof(buf), &busy )==-1 );
  FD_TEST( !busy && !candidate.rx_used );
  FD_TEST( read_admission( &candidate, buf, sizeof(buf), 1UL, &busy )==1 );
  FD_TEST( read_admission( &candidate, buf, sizeof(buf), sizeof(buf), &busy )==1 );
  FD_TEST( fd_memeq( buf, "ab", sizeof(buf) ) );
  FD_TEST( read_admission( &candidate, buf, sizeof(buf), 1UL, &busy )==-1 );

  fd_failover_channel_t * channel = fd_failover_channel_join( fd_failover_channel_new( scratch[0] ) );
  FD_TEST( channel );
  busy = 0;
  candidate.phase   = PHASE_START_SEND;
  candidate.tx_used = sizeof(candidate.offer)+1UL;
  FD_TEST( write_admission( channel, &candidate, &busy )==-1 );
  candidate.phase   = PHASE_CHALLENGE_SEND;
  candidate.tx_used = sizeof(candidate.challenge)+1UL;
  FD_TEST( write_admission( channel, &candidate, &busy )==-1 );
  candidate.phase   = PHASE_REQUEST_SEND;
  candidate.tx_used = sizeof(candidate.client_proof)+1UL;
  FD_TEST( write_admission( channel, &candidate, &busy )==-1 );
  candidate.phase   = PHASE_RESPONSE_SEND;
  candidate.tx_used = FD_FAILOVER_ADMISSION_MAX+1UL;
  FD_TEST( write_admission( channel, &candidate, &busy )==-1 );
  candidate.tx_used = FD_FAILOVER_ADMISSION_MAX;
  candidate.session = -1;
  FD_TEST( write_admission( channel, &candidate, &busy )==-1 );
  candidate.session = 0;
  send_limit = 0UL;
  candidate.tx_sent = candidate.tx_used;
  FD_TEST( write_admission( channel, &candidate, &busy )==-1 );
  candidate.tx_sent = candidate.tx_used+1UL;
  FD_TEST( write_admission( channel, &candidate, &busy )==-1 );
  send_limit = ULONG_MAX;
  FD_TEST( !busy && recv( sockets[1], buf, sizeof(buf), MSG_DONTWAIT )==-1 && errno==EAGAIN );
  fd_failover_channel_fini( channel );
  close( sockets[0] );
  close( sockets[1] );
}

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
  uchar nonce[ sizeof(inbound->offer.start.nonce) ];
  for( int attempt=0; attempt<2; attempt++ ) {
    while( inbound->fd==-1 || inbound->rx_used!=sizeof(inbound->offer.start) ) poll_handshake( listener, dialer, until );
    FD_TEST( inbound->phase==PHASE_START_RECV && inbound->session==-1 );
    FD_TEST( inbound->offer.start.client_hello_sz>1024UL+sizeof(fd_tlsrec_hdr_t) );
    if( !attempt ) fd_memcpy( nonce, inbound->offer.start.nonce, sizeof(nonce) );
    else {
      FD_TEST( !fd_memeq( nonce, inbound->offer.start.nonce, sizeof(nonce) ) );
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
  uchar const * record = listener->sessions[ inbound->session ].tx + sizeof(fd_failover_admission_response_t);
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
  admission_offer_t const * offer = &a->candidates[ a->paired_idx ].offer;
  FD_TEST( offer->start.hello.version==FD_FAILOVER_ADMISSION_VERSION_DEFAULT );
  FD_TEST( sizeof(offer->start)+offer->start.client_hello_sz<=V1_ADMISSION_MAX );
  fd_tls_client_hello_t hello = {0};
  check_client_offer( &hello, offer->client_hello, offer->start.client_hello_sz, b->tls_ctx.tls.alpn, b->tls_ctx.tls.alpn_sz );
  FD_TEST( hello.supported_groups.x25519mlkem768==(peer!=X25519_DIALER) );
  FD_TEST( hello.key_share.x25519mlkem768.bufsz==(peer==X25519_DIALER ? 0UL : FD_TLS_X25519MLKEM768_CLIENT_SHARE_SZ) );
  fd_tls_t const * selected = &b->sessions[ OUTBOUND_IDX ].tls.conn.tls;
  FD_TEST( selected->alpn_sz==sizeof(ALPN_V1)-1UL && fd_memeq( selected->alpn, ALPN_V1, selected->alpn_sz ) );
  FD_TEST( a->peer_hello.version==FD_FAILOVER_VERSION_V1 && b->peer_hello.version==FD_FAILOVER_VERSION_V1 );
  FD_TEST( fd_failover_channel_generation( a )==1UL && fd_failover_channel_generation( b )==1UL );
  test_handoff_request( a, b, until );
  if( peer==HYBRID ) {
    long    due = a->keepalive->ts_next_tx;
    int     busy = 0;
    ushort  type = 0U;
    ulong   sz   = 0UL;
    uchar   payload[ FD_FAILOVER_PAYLOAD_MAX ];
    FD_TEST( !fd_failover_channel_send( b, due, FD_FAILOVER_MSG_HANDOFF_REQUEST,
                                        (uchar const *)&handoff_request, sizeof(handoff_request) ) );
    while( !fd_failover_channel_poll( a, due, 0U, &busy, &type, payload, &sz ) ) {
      FD_TEST( fd_failover_clock()<until );
      FD_TEST( !fd_failover_channel_poll( b, due, 0U, &busy, &type, payload, &sz ) );
    }
    FD_TEST( type==FD_FAILOVER_MSG_HANDOFF_REQUEST && a->keepalive->ts_next_tx>due );
    while( b->keepalive->ts_last_rx<due ) {
      FD_TEST( fd_failover_clock()<until );
      FD_TEST( !fd_failover_channel_poll( b, due, 0U, &busy, &type, payload, &sz ) );
      FD_TEST( !fd_failover_channel_poll( a, due, 0U, &busy, &type, payload, &sz ) );
    }
    FD_TEST( !fd_failover_channel_poll( b, due+FD_FAILOVER_CHANNEL_IDLE_NANOS, 0U, &busy, &type, payload, &sz ) );
    FD_TEST( fd_failover_channel_state( b )==FD_FAILOVER_SESSION_PAIRED );
  }
  fd_failover_channel_fini( a );
  fd_failover_channel_fini( b );
}

static void
test_partial_response( void ) {
  fd_failover_channel_t * listener = member( 0UL, 2UL );
  fd_failover_channel_t * dialer   = member( 1UL, 2UL );
  fd_failover_channel_init_dialer( dialer, FD_IP4_ADDR(127,0,0,1), fd_failover_channel_listen_port( listener ) );
  struct candidate * inbound  = &listener->candidates[ UNAUTHENTICATED_IDX ];
  struct candidate * outbound = &dialer->candidates[ OUTBOUND_IDX ];
  long until = fd_failover_clock()+5000000000L;
  ulong const chunk_sz = 17UL;
  send_limit = chunk_sz;
  while( inbound->phase!=PHASE_RESPONSE_SEND || inbound->tx_sent<=sizeof(fd_failover_admission_response_t) )
    poll_handshake( listener, dialer, until );
  int   session = inbound->session;
  ulong sent    = inbound->tx_sent;
  FD_TEST( session>=0 && sent<inbound->tx_used );
  send_limit = 0UL;
  do poll_handshake( listener, dialer, until ); while( outbound->rx_used<sent );
  FD_TEST( inbound->tx_sent==sent && outbound->phase==PHASE_RESPONSE_RECV && outbound->rx_used==sent );
  close_candidate( listener, inbound );
  while( fd_failover_channel_state( dialer )!=FD_FAILOVER_SESSION_BACKOFF ) poll_handshake( listener, dialer, until );
  FD_TEST( listener->sessions[ session ].owner==-1 && dialer->sessions[ OUTBOUND_IDX ].owner==-1 );
  FD_TEST( !inbound->tx_sent && !inbound->tx_used && !outbound->rx_used );
  FD_TEST( !listener->generation && !dialer->generation );

  dialer->retry_at = 0L;
  proof_cnt = tls_cnt = 0UL;
  send_limit = chunk_sz;
  while( listener->paired_idx<0 || dialer->paired_idx<0 ) poll_handshake( listener, dialer, until );
  send_limit = ULONG_MAX;
  FD_TEST( inbound->session==session && outbound->session==OUTBOUND_IDX );
  FD_TEST( proof_cnt==2UL && tls_cnt==2UL );
  test_handoff_request( listener, dialer, until );
  fd_failover_channel_fini( listener );
  fd_failover_channel_fini( dialer );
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
    FD_TEST( send( inbound->fd, &inbound->challenge, 1UL, MSG_NOSIGNAL )==1L );
    close_candidate( listener, inbound );
    break;
  case BAD_VERSION:
    replace_challenge_version( inbound, 2U );
    break;
  case CHANGED_OFFER:
    outbound->offer.client_hello[ outbound->offer.start.client_hello_sz-1UL ] ^= 1U;
    break;
  case BAD_CLIENT_PROOF:
    while( outbound->phase!=PHASE_REQUEST_SEND ) poll_handshake( listener, dialer, until );
    outbound->client_proof[ FD_FAILOVER_ADMISSION_ED25519_SIG_SZ-1UL ] ^= 1U;
    break;
  case BAD_SERVER_PROOF:
  case BAD_FLIGHT_SIZE:
  case BAD_FLIGHT: {
    while( inbound->phase!=PHASE_RESPONSE_SEND ) poll_handshake( listener, dialer, until );
    uchar * response = listener->sessions[ inbound->session ].tx;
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
  test_admission_bounds();
  test_negotiation();
  test_incompatible_offer();
  test_pair_and_transfer( HYBRID );
  test_pair_and_transfer( X25519_LISTENER );
  test_pair_and_transfer( X25519_DIALER );
  test_pair_and_transfer( REPEATED_CLOSE );
  test_pair_and_transfer( MULTIPLE_ALPNS );
  test_partial_response();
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
