#include "test_failover_tile.h"

fd_failover_version_t const fd_failover_versions[] = {
  { 2U, FD_FAILOVER_AUTH_ED25519, "fd-fo/2" },
  { 1U, FD_FAILOVER_AUTH_ED25519, "fd-failover/on-demand/1" }
};

ulong const fd_failover_version_cnt = sizeof(fd_failover_versions)/sizeof(fd_failover_versions[0]);

static uchar       key[64] = {9};
static fd_sha512_t sha[1];
static long        until;

static void
tls_sign( void * ctx FD_PARAM_UNUSED, uchar sig[ static FD_ED25519_SIG_SZ ], uchar const msg[ static FD_TLS_CV_SIGN_SZ ] ) {
  fd_ed25519_sign( sig, msg, FD_TLS_CV_SIGN_SZ, key+32UL, key, sha );
}

static void
proof_sign( void * ctx FD_PARAM_UNUSED, uchar sig[ FD_ED25519_SIG_SZ ], uchar const msg[ FD_KEYGUARD_FAILOVER_PROOF_SZ ] ) {
  fd_ed25519_sign( sig, msg, FD_KEYGUARD_FAILOVER_PROOF_SZ, key+32UL, key, sha );
}

static void
advance( void ) {
  long now = fd_failover_clock();
  FD_TEST( now<until );
  int busy = 0;
  step_controller( ctl, stem );
  poll_peer( ctl, now, &busy );
  flush_pending( ctl, now );
}

static int
legacy_connect( int dial ) {
  int sock = socket( AF_INET, SOCK_STREAM|SOCK_CLOEXEC, 0 );
  FD_TEST( sock>=0 );
  int yes = 1;
  FD_TEST( !setsockopt( sock, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes) ) );
  struct sockaddr_in addr = { .sin_family=AF_INET, .sin_addr.s_addr=FD_IP4_ADDR(127,0,0,1) };
  if( dial ) {
    fd_failover_channel_init_listener( ctl->channel, addr.sin_addr.s_addr, 0 );
    addr.sin_port = fd_ushort_bswap( fd_failover_channel_listen_port( ctl->channel ) );
    FD_TEST( !connect( sock, fd_type_pun( &addr ), sizeof(addr) ) );
    return sock;
  }

  FD_TEST( !bind( sock, fd_type_pun( &addr ), sizeof(addr) ) && !listen( sock, 1 ) );
  FD_TEST( !fcntl( sock, F_SETFL, O_NONBLOCK ) );
  socklen_t addr_sz = sizeof(addr);
  FD_TEST( !getsockname( sock, fd_type_pun( &addr ), &addr_sz ) );
  fd_adminctl_failover_req_t req = { .version=FD_ADMINCTL_FAILOVER_PAYLOAD_VERSION, .cmd=FD_ADMINCTL_FAILOVER_CMD_HANDOFF,
                                     .addr=addr.sin_addr.s_addr, .port=fd_ushort_bswap( addr.sin_port ) };
  FD_TEST( apply_control( ctl, &req, fd_failover_clock() )==FD_FAILOVER_CMD_PENDING );
  ctl->cmd_nonce = 1UL;
  int fd;
  while( (fd=accept4( sock, NULL, NULL, SOCK_CLOEXEC ))<0 ) {
    FD_TEST( errno==EAGAIN || errno==EINTR );
    advance();
  }
  close( sock );
  return fd;
}

static void
legacy_io( fd_failover_tls_t * tls, int transmit, void * buf, ulong sz ) {
  for( ulong off=0UL; off<sz; ) {
    advance();
    uchar * data = (uchar *)buf+off;
    long bytes;
    if( tls->verified ) {
      bytes = transmit ? fd_failover_tls_write( tls, data, sz-off ) : fd_failover_tls_read( tls, data, sz-off );
      FD_TEST( bytes>=0L );
    } else {
      bytes = transmit ? send( tls->fd, data, sz-off, MSG_DONTWAIT|MSG_NOSIGNAL ) : recv( tls->fd, data, sz-off, MSG_DONTWAIT );
      if( bytes<0L && (errno==EAGAIN || errno==EINTR) ) continue;
      FD_TEST( bytes>0L );
    }
    off += (ulong)bytes;
  }
}

/* Pin the deployed v1 layouts independently of the current codec. */
FD_STATIC_ASSERT( sizeof(fd_failover_frame_hdr_t)==8UL, legacy_v1_frame_layout );
FD_STATIC_ASSERT( __builtin_offsetof( fd_failover_frame_hdr_t, version )==0UL, legacy_v1_frame_layout );
FD_STATIC_ASSERT( __builtin_offsetof( fd_failover_frame_hdr_t, len     )==2UL, legacy_v1_frame_layout );
FD_STATIC_ASSERT( __builtin_offsetof( fd_failover_frame_hdr_t, type    )==6UL, legacy_v1_frame_layout );
FD_STATIC_ASSERT( sizeof(fd_failover_handoff_request_t)==24UL, legacy_v1_request_layout );
FD_STATIC_ASSERT( __builtin_offsetof( fd_failover_handoff_request_t, handoff_id     )== 0UL, legacy_v1_request_layout );
FD_STATIC_ASSERT( __builtin_offsetof( fd_failover_handoff_request_t, target_boot_id )== 8UL, legacy_v1_request_layout );
FD_STATIC_ASSERT( __builtin_offsetof( fd_failover_handoff_request_t, replay_slot    )==16UL, legacy_v1_request_layout );

static void
legacy_frame( fd_failover_tls_t * tls, int transmit, ushort type, void const * payload, ulong sz ) {
  fd_failover_frame_hdr_t hdr = { .version=1U, .len=(uint)(sizeof(hdr)+sz), .type=type };
  uchar frame[ sizeof(hdr)+FD_FAILOVER_DEMOTED_PAYLOAD_MAX ];
  FD_TEST( sz<=sizeof(frame)-sizeof(hdr) );
  if( transmit ) {
    fd_memcpy( frame, &hdr, sizeof(hdr) );
    fd_memcpy( frame+sizeof(hdr), payload, sz );
  }
  legacy_io( tls, transmit, frame, sizeof(hdr)+sz );
  if( !transmit ) {
    FD_TEST( fd_memeq( frame, &hdr, sizeof(hdr) ) );
    FD_TEST( fd_memeq( frame+sizeof(hdr), payload, sz ) );
  }
}

static void
legacy_admit( fd_failover_tls_t * tls, int dial, fd_failover_hello_t const * holder, fd_failover_hello_t const * taker ) {
  fd_failover_admission_start_t start_msg = { .magic=FD_FAILOVER_ADMISSION_MAGIC, .hello=*taker };
  fd_failover_admission_challenge_t challenge = { .magic=FD_FAILOVER_ADMISSION_MAGIC, .hello=*holder };
  uchar client_hello[ sizeof(fd_tlsrec_hdr_t)+V1_CLIENT_HELLO_MAX ];
  if( dial ) {
    ulong sz = sizeof(client_hello);
    FD_TEST( !fd_failover_tls_client_hello( tls, client_hello, &sz ) );
    start_msg.client_hello_sz = (ushort)sz;
    FD_TEST( fd_rng_secure( start_msg.nonce, sizeof(start_msg.nonce) ) );
  } else FD_TEST( fd_rng_secure( challenge.nonce, sizeof(challenge.nonce) ) );
  legacy_io( tls, dial, &start_msg, sizeof(start_msg) );
  FD_TEST( start_msg.magic==FD_FAILOVER_ADMISSION_MAGIC && fd_memeq( &start_msg.hello, taker, sizeof(*taker) ) );
  FD_TEST( start_msg.client_hello_sz<=sizeof(client_hello) && sizeof(start_msg)+start_msg.client_hello_sz<=V1_ADMISSION_MAX );
  legacy_io( tls, dial, client_hello, start_msg.client_hello_sz );
  fd_tls_client_hello_t hello = {0};
  char const * offer = dial ? ALPN_V1 : ALPN_V2 ALPN_V1;
  check_client_offer( &hello, client_hello, start_msg.client_hello_sz, (uchar const *)offer, strlen( offer ) );
  legacy_io( tls, !dial, &challenge, sizeof(challenge) );
  FD_TEST( challenge.magic==FD_FAILOVER_ADMISSION_MAGIC && fd_memeq( &challenge.hello, holder, sizeof(*holder) ) );

  uchar transcript[ FD_FAILOVER_TRANSCRIPT_SZ ];
  uchar msg[ FD_KEYGUARD_FAILOVER_PROOF_SZ ];
  uchar proof[ FD_ED25519_SIG_SZ ];
  fd_failover_admission_hash( &start_msg, client_hello, &challenge, transcript );
  fd_failover_proof_msg( msg, 0, transcript );
  if( dial ) proof_sign( NULL, proof, msg );
  legacy_io( tls, dial, proof, sizeof(proof) );
  FD_TEST( fd_ed25519_verify( msg, sizeof(msg), proof, key+32UL, sha )==FD_ED25519_SUCCESS );

  fd_failover_admission_response_t response;
  uchar flight[ V1_ADMISSION_MAX-sizeof(response) ];
  if( !dial ) {
    FD_TEST( !fd_failover_tls_accept_flight( tls, client_hello, start_msg.client_hello_sz ) );
    FD_TEST( tls->sock.tx_sz<=sizeof(flight) );
    response.server_flight_sz = (ushort)tls->sock.tx_sz;
    fd_memcpy( flight, tls->sock.tx_buf, tls->sock.tx_sz );
    tls->sock.tx_sz = 0UL;
    fd_failover_response_hash( transcript, proof, sizeof(proof), flight, response.server_flight_sz, transcript );
    fd_failover_proof_msg( msg, 1, transcript );
    proof_sign( NULL, response.proof, msg );
  }
  legacy_io( tls, !dial, &response, sizeof(response) );
  FD_TEST( response.server_flight_sz && response.server_flight_sz<=sizeof(flight) );
  legacy_io( tls, !dial, flight, response.server_flight_sz );
  if( dial ) {
    fd_failover_response_hash( transcript, proof, sizeof(proof), flight, response.server_flight_sz, transcript );
    fd_failover_proof_msg( msg, 1, transcript );
    FD_TEST( fd_ed25519_verify( msg, sizeof(msg), response.proof, key+32UL, sha )==FD_ED25519_SUCCESS );
    FD_TEST( !fd_failover_tls_accept_flight( tls, flight, response.server_flight_sz ) );
  }
  int rc;
  do advance(); while( !(rc=fd_failover_tls_handshake( tls )) );
  FD_TEST( rc==1 && fd_memeq( tls->peer_pubkey, key+32UL, 32UL ) );
  legacy_frame( tls,  dial, FD_FAILOVER_MSG_HELLO, taker,  sizeof(*taker)  );
  legacy_frame( tls, !dial, FD_FAILOVER_MSG_HELLO, holder, sizeof(*holder) );
  tls->paired = 1;
  while( ctl->channel->paired_idx<0 ) advance();
  FD_TEST( ctl->channel->peer_hello.version==FD_FAILOVER_VERSION_V1 );
  struct candidate const * paired = &ctl->channel->candidates[ ctl->channel->paired_idx ];
  FD_TEST( paired->local_hello.version==FD_FAILOVER_VERSION_V1 );
  fd_tls_t const * selected = &ctl->channel->sessions[ paired->session ].tls.conn.tls;
  FD_TEST( selected->alpn_sz==sizeof(ALPN_V1)-1UL && fd_memeq( selected->alpn, ALPN_V1, selected->alpn_sz ) );
}

static void
test_legacy_handoff( int legacy_dials ) {
  until = fd_failover_clock()+5000000000L;
  controller_init( legacy_dials );
  fd_memcpy( ctl->hello.staked_pubkey, key+32UL, 32UL );
  if( legacy_dials ) fd_memcpy( ctl->installed, key+32UL, 32UL );
  fd_tls_sign_t signer = { .sign_fn=tls_sign };
  FD_TEST( !fd_failover_channel_set_identity( ctl->channel, signer, (fd_failover_proof_signer_t){ .sign_fn=proof_sign }, &ctl->hello ) );
  fd_tls_t const * offered = &ctl->channel->tls_ctx.tls;
  FD_TEST( ctl->hello.version==2U && offered->alpn_sz==sizeof(ALPN_V2 ALPN_V1)-1UL );
  FD_TEST( fd_memeq( offered->alpn, ALPN_V2 ALPN_V1, offered->alpn_sz ) );

  fd_failover_tls_ctx_t legacy[1];
  FD_TEST( !fd_failover_tls_ctx_init( legacy, key+32UL, signer ) );
  legacy->tls.x25519_only = 1;
  legacy->tls.alpn_sz = sizeof(ALPN_V1)-1UL;
  fd_memcpy( legacy->tls.alpn, ALPN_V1, legacy->tls.alpn_sz );
  int fd = legacy_connect( legacy_dials );
  fd_failover_tls_t tls[1];
  FD_TEST( !fd_failover_tls_new( tls, legacy, fd, legacy_dials ) );
  fd_failover_hello_t holder = { .version=1U, .holds=1U, .mode=FD_FAILOVER_MODE_ALPENGLOW, .boot_id=legacy_dials ? OUR_BOOT_ID : 77UL };
  fd_failover_hello_t taker  = { .version=1U, .holds=0U, .mode=FD_FAILOVER_MODE_ALPENGLOW, .boot_id=legacy_dials ? 77UL : OUR_BOOT_ID };
  fd_memcpy( holder.staked_pubkey, key+32UL, 32UL );
  fd_memcpy( taker.staked_pubkey,  key+32UL, 32UL );
  legacy_admit( tls, legacy_dials, &holder, &taker );

  ulong id = legacy_dials ? 42UL : ctl->request.id;
  fd_failover_handoff_request_t request = { .handoff_id=id, .target_boot_id=holder.boot_id, .replay_slot=100UL };
  fd_votor_hist_t hist;
  make_history( &hist, 99UL );
  if( legacy_dials ) ctl->current_history = hist;
  legacy_frame( tls, legacy_dials, FD_FAILOVER_MSG_HANDOFF_REQUEST, &request, sizeof(request) );
  if( legacy_dials ) {
    while( !is_switch_pending( ctl ) ) advance();
    FD_TEST( ctl->id_switch.pending_key==FD_FAILOVER_SWITCH_KEY_JUNK );
    switch_ok( ctl, 0UL );
  }
  /* Hardcode the serialized v1 layout. */
  uchar const state[] = {
    99U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,                  /* anchor */
    255U, 255U, 255U, 255U, 255U, 255U, 255U, 255U,   /* last_leader_slot */
    255U, 255U, 255U, 255U, 255U, 255U, 255U, 255U,   /* vote_bound */
    1U, 0U,                                           /* rec_cnt */
    99U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,                  /* rec[0].slot */
    1U                                                /* VOTED */
  };
  ulong state_sz = sizeof(state);
  uchar demoted[ 27UL+sizeof(state) ];
  FD_STORE( ulong,  demoted,      id );
  FD_STORE( ulong,  demoted+8UL,  taker.boot_id );
  FD_STORE( ulong,  demoted+16UL, 99UL );
  demoted[ 24 ] = 1U; /* v1 ALPENGLOW mode */
  FD_STORE( ushort, demoted+25UL, (ushort)state_sz );
  fd_memcpy( demoted+27UL, state, state_sz );
  ulong sz = sizeof(demoted);
  legacy_frame( tls, !legacy_dials, FD_FAILOVER_MSG_DEMOTED, demoted, sz );
  FD_TEST( !holds_identity( ctl ) );
  if( !legacy_dials ) {
    while( ctl->action!=FD_FAILOVER_ACTION_PROMOTE_WAIT_ADOPT ) advance();
    FD_TEST( ctl->promotion.from_peer && ctl->promotion.adopt.tip==99UL );
    FD_TEST( ctl->promotion.adopt.sz==state_sz && fd_memeq( ctl->promotion.adopt.state, state, state_sz ) );
    ctl->adopt_in_idx = 0UL;
    ctl->adopt_result = (fd_votor_adopt_result_t){ .result=FD_VOTOR_ADOPT_SUCCESS, .root=90UL, .vote_slot=99UL, .vote_bound=103UL };
    after_frag( ctl, 0UL, 0UL, ctl->promotion.adopt_id, sizeof(ctl->adopt_result), 0UL, 0UL, stem );
    advance();
    FD_TEST( ctl->id_switch.pending_key==FD_FAILOVER_SWITCH_KEY_STAKED );
    switch_ok( ctl, 0UL );
  }
  fd_failover_promote_ack_t ack = { .handoff_id=id };
  legacy_frame( tls, legacy_dials, FD_FAILOVER_MSG_PROMOTE_ACK, &ack, sizeof(ack) );
  fd_failover_handoff_result_t result = { .handoff_id=id, .result=FD_ADMINCTL_RESULT_SUCCESS };
  legacy_frame( tls, !legacy_dials, FD_FAILOVER_MSG_HANDOFF_RESULT, &result, sizeof(result) );
  while( ctl->action!=FD_FAILOVER_ACTION_IDLE ) advance();
  FD_TEST( !ctl->stuck && holds_identity( ctl )==!legacy_dials );
  if( legacy_dials ) FD_TEST( ctl->handoff.result==FD_FAILOVER_HANDOFF_TAKEN );
  else              FD_TEST( ctl->cmd_done && ctl->cmd_result==FD_ADMINCTL_RESULT_SUCCESS && !ctl->request.id );
  fd_failover_tls_fini( tls );
  close( fd );
  fd_failover_tls_ctx_fini( legacy );
  fd_failover_channel_fini( ctl->channel );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  FD_TEST( fd_sha512_join( fd_sha512_new( sha ) ) );
  fd_ed25519_public_from_private( key+32UL, key, sha );
  test_legacy_handoff( 0 );
  test_legacy_handoff( 1 );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
