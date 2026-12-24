#ifndef HEADER_fd_src_discof_failover_test_failover_channel_h
#define HEADER_fd_src_discof_failover_test_failover_channel_h

#include "fd_failover_channel.c"
#include "test_failover_tls.h"
#include "../../disco/keyguard/fd_keyguard.h"
#include "../../ballet/ed25519/fd_ed25519.h"
#include "../../util/net/fd_ip4.h"

static uchar       scratch[ 2 ][ 32UL<<20 ] __attribute__((aligned(128)));
static uchar       keys[ 3 ][ 64 ] = { { 1 }, { 2 }, { 9 } };
static fd_sha512_t sha[ 1 ];
static ulong proof_cnt;
static ulong tls_cnt;

/* Stands in for the sign tile */
static void
sign_fn( void *      ctx,
         uchar       sig[ static FD_ED25519_SIG_SZ ],
         uchar const payload[ static FD_TLS_CV_SIGN_SZ ] ) {
  uchar const * key = ctx;
  tls_cnt++;
  fd_ed25519_sign( sig, payload, FD_TLS_CV_SIGN_SZ, key+32UL, key, sha );
}

static void
proof_fn( void * ctx, uchar sig[ FD_FAILOVER_ADMISSION_SIG_SZ ], uchar const msg[ FD_KEYGUARD_FAILOVER_PROOF_SZ ] ) {
  uchar const * key = ctx;
  proof_cnt++;
  fd_ed25519_sign( sig, msg, FD_KEYGUARD_FAILOVER_PROOF_SZ, key+32UL, key, sha );
}

/* Member idx hands off the identity in keys[staked_idx] */
static fd_failover_channel_t *
member( ulong idx, ulong staked_idx ) {
  fd_failover_channel_t * ch = fd_failover_channel_join( fd_failover_channel_new( scratch[idx] ) );
  FD_TEST( ch );
  fd_failover_hello_t hello = { .version=FD_FAILOVER_VERSION_DEFAULT, .boot_id=idx+1UL,
                                .holds=(uchar)(idx ? 0 : 1),
                                .mode=FD_FAILOVER_MODE_ALPENGLOW };
  fd_memcpy( hello.staked_pubkey, keys[staked_idx]+32UL, 32UL );
  FD_TEST( !fd_failover_channel_set_identity( ch, (fd_tls_sign_t){ .ctx=keys[staked_idx], .sign_fn=sign_fn },
                                                  (fd_failover_proof_signer_t){ .ctx=keys[staked_idx], .sign_fn=proof_fn }, &hello ) );
  fd_failover_channel_init_listener( ch, FD_IP4_ADDR(127,0,0,1), 0 );
  return ch;
}

static int
poll_one( fd_failover_channel_t * ch, ushort * type, uchar * payload, ulong * sz ) {
  int busy = 0;
  return fd_failover_channel_poll( ch, fd_failover_clock(), &busy, type, payload, sz );
}

static void
poll_handshake( fd_failover_channel_t * listener, fd_failover_channel_t * dialer, long until ) {
  ushort type;
  ulong  sz;
  uchar  payload[ FD_FAILOVER_PAYLOAD_MAX ];
  FD_TEST( fd_failover_clock()<until );
  FD_TEST( !poll_one( listener, &type, payload, &sz ) );
  FD_TEST( !poll_one( dialer, &type, payload, &sz ) );
}

static void
replace_challenge_version( struct candidate * inbound, ushort version ) {
  FD_TEST( inbound->phase==PHASE_CHALLENGE_SEND && !inbound->tx_sent && inbound->tx_used==sizeof(inbound->challenge) );
  fd_memcpy( inbound->tx+offsetof(fd_failover_admission_challenge_t,hello.version), &version, sizeof(version) );
}

static fd_failover_handoff_request_t const handoff_request = { .handoff_id=42UL, .target_boot_id=1UL };

static void
test_handoff_request( fd_failover_channel_t * listener, fd_failover_channel_t * dialer, long until ) {
  FD_TEST( !fd_failover_channel_send( dialer, fd_failover_clock(), FD_FAILOVER_MSG_HANDOFF_REQUEST,
                                      (uchar const *)&handoff_request, sizeof(handoff_request) ) );
  ushort type;
  ulong  sz;
  uchar  payload[ FD_FAILOVER_PAYLOAD_MAX ];
  while( !poll_one( listener, &type, payload, &sz ) ) {
    FD_TEST( fd_failover_clock()<until );
    FD_TEST( !poll_one( dialer, &type, payload, &sz ) );
  }
  FD_TEST( type==FD_FAILOVER_MSG_HANDOFF_REQUEST && sz==sizeof(handoff_request) && fd_memeq( payload, &handoff_request, sz ) );
}

static void
init_members( void ) {
  FD_TEST( fd_failover_channel_footprint()<=sizeof(scratch[0]) );
  FD_TEST( fd_sha512_join( fd_sha512_new( sha ) ) );
  for( ulong idx=0UL; idx<3UL; idx++ ) fd_ed25519_public_from_private( keys[idx]+32UL, keys[idx], sha );
}

#endif
