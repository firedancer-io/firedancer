#include "fd_failover_proto.h"
#include "../../ballet/hex/fd_hex.h"
#include "../../choreo/votor/fd_votor_hist.h"
#include "../../util/fd_util.h"

static void
fill_hello( fd_failover_hello_t * h,
            uchar                 boot,
            uchar                 staked,
            uchar                 holds ) {
  fd_memset( h, 0, sizeof(fd_failover_hello_t) );
  h->version = (ushort)FD_FAILOVER_VERSION_V1;
  fd_memset( h->staked_pubkey, staked, 32UL );
  h->holds   = holds;
  h->mode    = (uchar)FD_FAILOVER_MODE_ALPENGLOW;
  h->boot_id = 0x1000UL+boot;
}

static void
test_hello( void ) {
  fd_failover_hello_t holder, other;
  fill_hello( &holder, 1U, 0xAA, 1 );
  fill_hello( &other,  2U, 0xAA, 0 );
  FD_TEST( fd_failover_admission_version_supported( FD_FAILOVER_ADMISSION_VERSION_DEFAULT ) );
  other.version = FD_FAILOVER_ADMISSION_VERSION_V1;
  holder.version = 0U;
  FD_TEST( fd_failover_start_hello_check( &holder, &other )==FD_FAILOVER_HELLO_OK );
  FD_TEST( fd_failover_hello_check( &holder, &other )==FD_FAILOVER_HELLO_ERR_VERSION );
  holder.version = other.version = FD_FAILOVER_VERSION_V1;
  FD_TEST( fd_failover_hello_check( &holder, &other )==FD_FAILOVER_HELLO_OK );
  FD_TEST( fd_failover_hello_check( &other, &holder )==FD_FAILOVER_HELLO_OK );
  uchar unsupported[] = { 0U, 2U, 255U };
  for( ulong i=0UL; i<sizeof(unsupported); i++ ) {
    other.version = unsupported[ i ];
    FD_TEST( fd_failover_start_hello_check( &holder, &other )==FD_FAILOVER_HELLO_ERR_VERSION );
    FD_TEST( fd_failover_hello_check( &holder, &other )==FD_FAILOVER_HELLO_ERR_VERSION );
    holder.version = other.version;
    FD_TEST( fd_failover_hello_check( &holder, &other )==FD_FAILOVER_HELLO_ERR_VERSION );
    holder.version = other.version = FD_FAILOVER_VERSION_V1;
    other.mode = unsupported[ i ];
    FD_TEST( fd_failover_hello_check( &holder, &other )==FD_FAILOVER_HELLO_ERR_MODE );
    holder.mode = other.mode;
    FD_TEST( fd_failover_hello_check( &holder, &other )==FD_FAILOVER_HELLO_ERR_MODE );
    holder.mode = FD_FAILOVER_MODE_ALPENGLOW;
  }
  /* A different staked key is refused. */
  fill_hello( &holder, 1U, 0xAA, 1 );
  fill_hello( &other,  2U, 0xAC, 0 );
  FD_TEST( fd_failover_start_hello_check( &holder, &other )==FD_FAILOVER_HELLO_ERR_STAKED );
  FD_TEST( fd_failover_hello_check( &holder, &other )==FD_FAILOVER_HELLO_ERR_STAKED );
  /* So are our own HELLO, as when we dial ourselves, and two holders. */
  fill_hello( &other,  1U, 0xAA, 0 );
  FD_TEST( fd_failover_hello_check( &holder, &other )==FD_FAILOVER_HELLO_ERR_SELF );
  fill_hello( &other,  2U, 0xAA, 1 );
  FD_TEST( fd_failover_hello_check( &holder, &other )==FD_FAILOVER_HELLO_ERR_BOTH_HOLD );
}

static void
test_admission_v1( void ) {
  fd_failover_admission_start_t start = { .magic=FD_FAILOVER_ADMISSION_MAGIC, .client_hello_sz=3U };
  fd_failover_admission_challenge_t challenge = { .magic=FD_FAILOVER_ADMISSION_MAGIC };
  fill_hello( &start.hello,     2U, 0xAA, 0 );
  fill_hello( &challenge.hello, 1U, 0xAA, 1 );
  start.hello.version = FD_FAILOVER_ADMISSION_VERSION_V1;
  fd_memset( start.nonce,     0x11, sizeof(start.nonce) );
  fd_memset( challenge.nonce, 0x22, sizeof(challenge.nonce) );

  uchar expected[ FD_FAILOVER_TRANSCRIPT_SZ ];
  uchar transcript[ FD_FAILOVER_TRANSCRIPT_SZ ];
  uchar msg[ FD_KEYGUARD_FAILOVER_PROOF_SZ ];
  FD_TEST( fd_hex_decode( expected, "8125289c6201484a820e89e9682d6851ef8419b561588efea04f2fbe4504fad0", sizeof(expected) )==sizeof(expected) );
  fd_failover_admission_hash( &start, (uchar const *)"abc", &challenge, transcript );
  fd_failover_proof_msg( msg, 0, transcript );
  FD_TEST( fd_memeq( msg, "FD_FAILOVER_CLI1", 16UL ) && fd_memeq( msg+16, expected, sizeof(expected) ) );

  FD_TEST( fd_failover_proof_sz( FD_FAILOVER_AUTH_ED25519 )==64UL );
  FD_TEST( !fd_failover_proof_sz( 0U ) && !fd_failover_proof_sz( USHORT_MAX ) );
  uchar proof[ FD_FAILOVER_ADMISSION_ED25519_SIG_SZ ];
  fd_memset( proof, 0xA5, sizeof(proof) );
  uchar shorter[ FD_FAILOVER_TRANSCRIPT_SZ ];
  FD_TEST( fd_hex_decode( expected, "b0acc7ff8021d7d8bef6c7adf4ad6d77acb1260831d92a382ebd7b3f49e4857c", sizeof(expected) )==sizeof(expected) );
  fd_failover_response_hash( transcript, proof, sizeof(proof)-1UL, (uchar const *)"xyz", 3U, shorter );
  FD_TEST( fd_memeq( shorter, expected, sizeof(shorter) ) );
  FD_TEST( fd_hex_decode( expected, "5f22b1246e8107d2e9db9492eb66e401ad72f91610f517d64ac0b61552d62e62", sizeof(expected) )==sizeof(expected) );
  fd_failover_response_hash( transcript, proof, sizeof(proof), (uchar const *)"xyz", 3U, transcript );
  fd_failover_proof_msg( msg, 1, transcript );
  FD_TEST( fd_memeq( msg, "FD_FAILOVER_SRV1", 16UL ) && fd_memeq( msg+16, expected, sizeof(expected) ) );
}

static void
test_demoted_decode( void ) {
  fd_votor_hist_t hist = { .anchor=100UL, .last_leader_slot=ULONG_MAX, .vote_bound=ULONG_MAX, .rec_cnt=1UL };
  hist.rec[ 0 ].slot  = 101UL;
  hist.rec[ 0 ].flags = FD_VOTOR_HIST_FLAG_VOTED;
  uchar state[ FD_FAILOVER_STATE_MAX ];
  ulong state_sz;
  FD_TEST( !fd_votor_hist_ser( &hist, state, sizeof(state), &state_sz ) );
  uchar payload[ FD_FAILOVER_DEMOTED_PAYLOAD_MAX ];
  ulong sz = fd_failover_demoted_encode( payload, 1UL, 2UL, 101UL, state, state_sz );
  fd_failover_demoted_t decoded;
  FD_TEST( sz && fd_failover_demoted_decode( &decoded, payload, sz ) );
  FD_TEST( decoded.mode==FD_FAILOVER_MODE_ALPENGLOW && decoded.last_vote_slot==101UL );
  FD_TEST( !fd_failover_demoted_decode( &decoded, payload, sz-1UL ) );
  FD_TEST( !fd_failover_demoted_decode( &decoded, payload, sz+1UL ) );
  fd_failover_demoted_t * header = (fd_failover_demoted_t *)payload;
  header->mode = 0U;
  FD_TEST( !fd_failover_demoted_decode( &decoded, payload, sz ) );
  header->mode           = FD_FAILOVER_MODE_ALPENGLOW;
  header->last_vote_slot = 102UL;
  /* The wire layer does not read the history, the controller compares
     the adopted tip with last_vote_slot. */
  FD_TEST( fd_failover_demoted_decode( &decoded, payload, sz ) && decoded.last_vote_slot==102UL );
}

/* test_handoff_decode: requests and results need their exact size and
   nonzero ids. */
static void
test_handoff_decode( void ) {
  fd_failover_handoff_request_t request = { .handoff_id=5UL, .target_boot_id=6UL, .replay_slot=FD_FAILOVER_SLOT_NULL }, request_out;
  FD_TEST( fd_failover_handoff_request_decode( &request_out, (uchar const *)&request, sizeof(request) ) && request_out.handoff_id==5UL );
  FD_TEST( request_out.replay_slot==FD_FAILOVER_SLOT_NULL );
  FD_TEST( !fd_failover_handoff_request_decode( &request_out, (uchar const *)&request, sizeof(request)-1UL ) );
  request.target_boot_id = 0UL;
  FD_TEST( !fd_failover_handoff_request_decode( &request_out, (uchar const *)&request, sizeof(request) ) );

  fd_failover_handoff_result_t result = { .handoff_id=5UL }, result_out;
  FD_TEST( fd_failover_handoff_result_decode( &result_out, (uchar const *)&result, sizeof(result) ) && result_out.handoff_id==5UL );
  FD_TEST( !fd_failover_handoff_result_decode( &result_out, (uchar const *)&result, sizeof(result)+1UL ) );
  result.handoff_id = 0UL;
  FD_TEST( !fd_failover_handoff_result_decode( &result_out, (uchar const *)&result, sizeof(result) ) );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  test_hello();
  test_admission_v1();
  test_demoted_decode();
  test_handoff_decode();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
