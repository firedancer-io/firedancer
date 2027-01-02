#include "fd_sign_tile.c"
#include "fd_keyguard_client.h"
#include "../../waltz/tls/fd_tls.h"

#include <pthread.h>
#include <sys/wait.h>
#include <unistd.h>

#define TEST_DEPTH (128UL)

static uchar request_mcache_mem [ FD_MCACHE_FOOTPRINT( TEST_DEPTH, 0UL ) ] __attribute__((aligned(FD_MCACHE_ALIGN)));
static uchar response_mcache_mem[ FD_MCACHE_FOOTPRINT( TEST_DEPTH, 0UL ) ] __attribute__((aligned(FD_MCACHE_ALIGN)));
static uchar request_data [ FD_KEYGUARD_SIGN_REQ_MTU       ] __attribute__((aligned(FD_CHUNK_ALIGN)));
static uchar response_data[ FD_KEYGUARD_FAILOVER_HYBRID_SZ ] __attribute__((aligned(FD_CHUNK_ALIGN)));

static fd_sign_ctx_t         ctx;
static fd_keyguard_client_t  client;
static fd_keyguard_bls_key_t  keys[ FD_KEYGUARD_BLS_KEY_MAX ];
static uchar                av_private_keys[ FD_KEYGUARD_AUTH_VOTERS_MAX ][ 32UL ];
static uchar                mldsa44_key[ FD_MLDSA44_PRIVKEY_SZ ];
static fd_stem_context_t     stem;
static uchar                identity_key[ 64 ];
static ulong                response_seq;
static ulong                response_depth = TEST_DEPTH;
static int                  out_reliable;

static void
setup( void ) {
  memset( &ctx, 0, sizeof(ctx) );
  memset( &client, 0, sizeof(client) );
  memset( &stem, 0, sizeof(stem) );
  memset( keys, 0, sizeof(keys) );
  memset( av_private_keys, 0, sizeof(av_private_keys) );
  FD_TEST( fd_sha512_join( fd_sha512_new( ctx.sha512 ) ) );
  memset( identity_key, 0x11, 32UL );
  fd_ed25519_public_from_private( identity_key+32UL, identity_key, ctx.sha512 );
  ctx.private_key = identity_key;
  ctx.public_key  = identity_key+32UL;
  ctx.bls_keys    = keys;
  ctx.authorized_voter_private_keys = av_private_keys;
  ctx.mldsa44_private_key = mldsa44_key;
  derive_fields( &ctx );
  FD_TEST( fd_histf_join( fd_metrics_histf_new_ns( ctx.sign_duration, FD_MHIST_EDGES_NS( SIGN, SIGN_DURATION_NANOS ) ) ) );

  client.request        = fd_mcache_join( fd_mcache_new( request_mcache_mem, TEST_DEPTH, 0UL, 0UL ) );
  client.response       = fd_mcache_join( fd_mcache_new( response_mcache_mem, TEST_DEPTH, 0UL, 0UL ) );
  FD_TEST( client.request && client.response );
  client.request_depth  = TEST_DEPTH;
  client.response_depth = TEST_DEPTH;
  client.request_mem    = (fd_wksp_t *)request_data;
  client.response_mem   = (fd_wksp_t *)response_data;
  client.request_mtu    = FD_KEYGUARD_SIGN_REQ_MTU;
  client.response_mtu   = FD_MLDSA44_SIG_SZ;
  ctx.in[0].role        = FD_KEYGUARD_ROLE_VOTOR;
  ctx.in[0].mem         = client.request_mem;
  ctx.in[0].mtu         = client.request_mtu;
  ctx.out[0].out_mem    = client.response_mem;

  /* One request at a time, so each data ring reuses chunk zero. */
  response_seq      = 0UL;
  stem.mcaches      = &client.response;
  stem.seqs         = &response_seq;
  stem.depths       = &response_depth;
  stem.out_reliable = &out_reliable;
}

static void *
sign_requests( void * arg ) {
  ulong cnt = *(ulong *)arg;
  for( ulong seq=0UL; seq<cnt; seq++ ) {
    fd_frag_meta_t const * line = client.request+fd_mcache_line_idx( seq, TEST_DEPTH );
    while( fd_frag_meta_seq_query( line )!=seq ) FD_SPIN_PAUSE();
    FD_COMPILER_MFENCE();
    ulong sig   = line->sig;
    ulong chunk = line->chunk;
    ulong sz    = line->sz;
    during_frag( &ctx, 0UL, seq, sig, chunk, sz, 0UL );
    after_frag( &ctx, 0UL, seq, sig, sz, 0UL, 0UL, &stem );
  }
  return NULL;
}

static void
test_bls_request_signing( void ) {
  setup();

  /* Generated independently by Agave 4.1.0 `solana-keygen
     bls_pubkey`.  The keypair is private seed followed by Ed25519
     public key. */
  static uchar const agave_keypair[ 64 ] = {
    149, 138, 120, 246, 229, 211,  77, 206, 163,  78,  57, 172, 248,  93, 205, 236,
     20,  90,   0,   7, 157, 121,  25,  54, 212, 189,  91,  26, 164, 253, 110, 203,
     51, 129, 127, 165, 142,   4, 248, 195,  91,  93,  33,  19,  91, 130, 175,   9,
    229, 142, 180, 156,  23, 173, 190, 249, 207,   5, 181,  31, 251,  76,   2, 208
  };
  static uchar const expected_public_key[ FD_BLS_PUB_COMPRESSED_SZ ] = {
    149, 157, 254, 148, 170,  68,   3,  78,  50,  10,   2, 167,  49,  36, 104, 157,
    220, 152, 181, 228,  47, 146, 210, 186, 254, 247,  17,  30, 130, 234, 224, 119,
    213, 125,  40, 244,  22,  34,  81,   8, 254, 105, 239,  43, 186, 178, 113,   1
  };

  fd_keyswitch_t identity_switch[1];
  fd_keyswitch_t voter_switch[1];
  ctx.keyswitch    = fd_keyswitch_join( fd_keyswitch_new( identity_switch, FD_KEYSWITCH_STATE_UNLOCKED ) );
  ctx.av_keyswitch = fd_keyswitch_join( fd_keyswitch_new( voter_switch, FD_KEYSWITCH_STATE_SWITCH_PENDING ) );
  FD_TEST( ctx.keyswitch && ctx.av_keyswitch );
  memcpy( voter_switch->bytes, agave_keypair, sizeof(agave_keypair) );
  voter_switch->param = FD_KEYSWITCH_PARAM_AV_ADD;
  during_housekeeping( &ctx );
  FD_TEST( fd_keyswitch_state_query( voter_switch )==FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( ctx.authorized_voters_cnt==1UL );
  FD_TEST( !memcmp( keys[1].public_key, expected_public_key, sizeof(expected_public_key) ) );

  fd_bls_pub_t public_keys[2];
  FD_TEST( !fd_bls_pub_de( &public_keys[0], keys[0].public_key, FD_BLS_PUB_COMPRESSED_SZ ) );
  FD_TEST( !fd_bls_pub_de( &public_keys[1], expected_public_key, sizeof(expected_public_key) ) );

  ulong     request_cnt = 12UL;
  pthread_t signer;
  FD_TEST( !pthread_create( &signer, NULL, sign_requests, &request_cnt ) );
  for( ulong i=0UL; i<2UL; i++ ) {
    ulong authority_idx = i ? 0UL : ULONG_MAX;
    uchar public_key[ FD_BLS_PUB_COMPRESSED_SZ+16UL ];
    memset( public_key, 0xA5, sizeof(public_key) );
    fd_keyguard_client_bls_pubkey( &client, public_key, authority_idx );
    FD_TEST( FD_LOAD( ulong, request_data )==authority_idx );
    fd_frag_meta_t const * response = client.response+fd_mcache_line_idx( client.response_seq-1UL, TEST_DEPTH );
    FD_TEST( response->sig==FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY && response->sz==FD_BLS_PUB_COMPRESSED_SZ );
    FD_TEST( !memcmp( public_key, keys[i].public_key, FD_BLS_PUB_COMPRESSED_SZ ) );
    for( ulong j=FD_BLS_PUB_COMPRESSED_SZ; j<sizeof(public_key); j++ ) FD_TEST( public_key[j]==0xA5 );
    for( uchar tag=1U; tag<=5U; tag++ ) {
      uchar payload[43];
      for( ulong j=0UL; j<sizeof(payload); j++ ) payload[j] = (uchar)(0x20UL+j);
      payload[0] = tag;
      ulong payload_sz = ( tag==1U || tag==4U ) ? 43UL : 11UL;
      uchar signature[ FD_BLS_SIG_SZ ];
      fd_keyguard_client_ag_vote_sign( &client, signature, authority_idx, payload, payload_sz );
      FD_TEST( !memcmp( request_data, payload, payload_sz ) );
      fd_bls_sig_t sig[1];
      FD_TEST( !fd_bls_sig_de( sig, signature ) );
      FD_TEST(  fd_bls_agg_verify( payload, payload_sz, &public_keys[i],         sig ) );
      FD_TEST( !fd_bls_agg_verify( payload, payload_sz, &public_keys[1UL-i],      sig ) );
    }
  }
  FD_TEST( !pthread_join( signer, NULL ) );

  fd_keyguard_bls_key_t identity_bls_key = keys[0];
  voter_switch->param = FD_KEYSWITCH_PARAM_AV_CLEAR;
  fd_keyswitch_state( voter_switch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( !ctx.authorized_voters_cnt );
  FD_TEST( !memcmp( &keys[0], &identity_bls_key, sizeof(identity_bls_key) ) );
  for( ulong i=sizeof(keys[0]); i<sizeof(keys); i++ ) FD_TEST( !((uchar *)keys)[i] );
}

static void
test_ed25519_request_signing( void ) {
  setup();
  ctx.in[0].role      = FD_KEYGUARD_ROLE_LEADER;
  client.response_mtu = FD_ED25519_SIG_SZ;
  uchar payload[32];
  memset( payload, 0x42, sizeof(payload) );
  uchar signature[ FD_ED25519_SIG_SZ+16UL ];
  memset( signature, 0xA5, sizeof(signature) );

  ulong     request_cnt = 1UL;
  pthread_t signer;
  FD_TEST( !pthread_create( &signer, NULL, sign_requests, &request_cnt ) );
  fd_keyguard_client_sign( &client, signature, payload, sizeof(payload), FD_KEYGUARD_SIGN_TYPE_ED25519 );
  FD_TEST( !pthread_join( signer, NULL ) );
  FD_TEST( !fd_ed25519_verify( payload, sizeof(payload), signature, ctx.public_key, ctx.sha512 ) );
  for( ulong i=FD_ED25519_SIG_SZ; i<sizeof(signature); i++ ) FD_TEST( signature[i]==0xA5 );
}

static void
test_vote_txn_sign_request( ulong authority_idx ) {
  setup();
  client.response_mtu = 2UL*FD_ED25519_SIG_SZ;
  uchar payload[32];
  memset( payload, 0x42, sizeof(payload) );

  /* Prepublish the signer's response so the blocking call returns.
     Inspect the request it publishes below. */
  ulong signatures_sz = authority_idx==ULONG_MAX ? FD_ED25519_SIG_SZ : 2UL*FD_ED25519_SIG_SZ;
  for( ulong i=0UL; i<signatures_sz; i++ ) response_data[i] = (uchar)i;
  fd_mcache_publish( client.response, TEST_DEPTH, 0UL, 0UL, 0UL, signatures_sz, 0UL, 0UL, 0UL );

  uchar signatures[ 2UL*FD_ED25519_SIG_SZ+16UL ];
  memset( signatures, 0xA5, sizeof(signatures) );
  fd_keyguard_client_vote_txn_sign( &client, signatures, authority_idx, payload, sizeof(payload) );

  fd_frag_meta_t const * request = client.request+fd_mcache_line_idx( 0UL, TEST_DEPTH );
  FD_TEST( request->sig==( authority_idx==ULONG_MAX ? 0UL : (1UL<<32) | (authority_idx<<33) ) );
  FD_TEST( request->sz==sizeof(payload) );
  FD_TEST( !memcmp( request_data, payload, sizeof(payload) ) );

  for( ulong i=0UL;           i<signatures_sz;      i++ ) FD_TEST( signatures[i]==(uchar)i );
  for( ulong i=signatures_sz; i<sizeof(signatures); i++ ) FD_TEST( signatures[i]==0xA5     );
}

static void
test_bls_keypair_mismatch_rejected( int other_key ) {
  fd_sha512_t sha[1];
  FD_TEST( fd_sha512_join( fd_sha512_new( sha ) ) );
  uchar private_key[32]; memset( private_key, 0x11, sizeof(private_key) );
  uchar public_key[32]; fd_ed25519_public_from_private( public_key, private_key, sha );
  if( other_key ) {
    uchar other_private_key[32]; memset( other_private_key, 0x22, sizeof(other_private_key) );
    fd_ed25519_public_from_private( public_key, other_private_key, sha );
  } else {
    public_key[0] ^= 1U;
  }

  pid_t pid = fork();
  FD_TEST( pid>=0 );
  if( !pid ) {
    fd_log_level_core_set( 8 );
    fd_keyguard_bls_key_t key;
    fd_keyguard_bls_key_derive( &key, public_key, private_key, sha );
    _exit( 0 );
  }
  int status;
  FD_TEST( waitpid( pid, &status, 0 )==pid );
  FD_TEST( WIFEXITED( status ) && WEXITSTATUS( status )==1 );
}

static int
bls_request_exit_status( ulong sig,
                         ulong sz ) {
  pid_t pid = fork();
  FD_TEST( pid>=0 );
  if( !pid ) {
    fd_log_level_core_set( 8 );
    after_frag( &ctx, 0UL, 0UL, sig, sz, 0UL, 0UL, &stem );
    _exit( 0 );
  }
  int status;
  FD_TEST( waitpid( pid, &status, 0 )==pid );
  FD_TEST( WIFEXITED( status ) );
  return WEXITSTATUS( status );
}

static void
test_bls_pubkey_generic_client( void ) {
  setup();
  ulong authority_idx = ULONG_MAX;
  uchar public_key[ FD_BLS_PUB_COMPRESSED_SZ+16UL ];
  memset( public_key, 0xA5, sizeof(public_key) );

  ulong     request_cnt = 1UL;
  pthread_t signer;
  FD_TEST( !pthread_create( &signer, NULL, sign_requests, &request_cnt ) );
  fd_keyguard_client_sign( &client, public_key, (uchar const *)&authority_idx, sizeof(authority_idx), FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY );
  FD_TEST( !pthread_join( signer, NULL ) );
  FD_TEST( !memcmp( public_key, keys[0].public_key, FD_BLS_PUB_COMPRESSED_SZ ) );
  for( ulong i=FD_BLS_PUB_COMPRESSED_SZ; i<sizeof(public_key); i++ ) FD_TEST( public_key[i]==0xA5 );
}

static void
test_bls_pubkey_last_authority( void ) {
  setup();
  uchar private_key[32]; memset( private_key, 0x22, sizeof(private_key) );
  uchar public_key[32]; fd_ed25519_public_from_private( public_key, private_key, ctx.sha512 );
  fd_keyguard_bls_key_derive( &keys[16], public_key, private_key, ctx.sha512 );
  ctx.authorized_voters_cnt = 16UL;

  ulong     request_cnt = 1UL;
  pthread_t signer;
  FD_TEST( !pthread_create( &signer, NULL, sign_requests, &request_cnt ) );
  uchar bls_pubkey[ FD_BLS_PUB_COMPRESSED_SZ ];
  fd_keyguard_client_bls_pubkey( &client, bls_pubkey, 15UL );
  FD_TEST( !pthread_join( signer, NULL ) );
  FD_TEST( !memcmp( bls_pubkey, keys[16].public_key, sizeof(bls_pubkey) ) );
}

static void
test_bls_pubkey_request_rejected( void ) {
  setup();
  FD_STORE( ulong, ctx._data, ULONG_MAX );
  FD_TEST( bls_request_exit_status( FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY, sizeof(ulong) )==0 );
  FD_TEST( bls_request_exit_status( FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY, sizeof(ulong)-1UL )==1 );
  FD_TEST( bls_request_exit_status( FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY, sizeof(ulong)+1UL )==1 );
  FD_TEST( bls_request_exit_status( FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY|(1UL<<32), sizeof(ulong) )==1 );
  ctx.in[0].role = FD_KEYGUARD_ROLE_VOTOR;
  FD_STORE( ulong, ctx._data, 0UL );
  FD_TEST( bls_request_exit_status( FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY, sizeof(ulong) )==1 );
  FD_STORE( ulong, ctx._data, 16UL );
  FD_TEST( bls_request_exit_status( FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY, sizeof(ulong) )==1 );
}

static void
test_bls_request_rejected( void ) {
  setup();
  ctx._data[ 0 ] = 3U; /* skip */
  FD_TEST( bls_request_exit_status( FD_KEYGUARD_SIGN_TYPE_BLS,           11UL )==0 );
  FD_TEST( bls_request_exit_status( FD_KEYGUARD_SIGN_TYPE_BLS,           10UL )==1 );
  FD_TEST( bls_request_exit_status( FD_KEYGUARD_SIGN_TYPE_BLS|(1UL<<32), 11UL )==1 ); /* authorized voter 0, none loaded */
}

static void
test_mldsa44_request_signing( void ) {
  setup();
  uchar vote     [ 40                     ] = { 0 }; /* slot, block id */
  uchar signature[ FD_MLDSA44_SIG_SZ+16UL ];
  memset( signature, 0xA5, sizeof(signature) );
  ulong     request_cnt = 1UL;
  pthread_t signer;
  FD_TEST( !pthread_create( &signer, NULL, sign_requests, &request_cnt ) );
  fd_keyguard_client_sign( &client, signature, vote, sizeof(vote), FD_KEYGUARD_SIGN_TYPE_MLDSA44 );
  FD_TEST( !pthread_join( signer, NULL ) );
  FD_TEST( client.response[ fd_mcache_line_idx( 0UL, TEST_DEPTH ) ].sz==FD_MLDSA44_SIG_SZ );
  FD_TEST( !memcmp( signature, response_data, FD_MLDSA44_SIG_SZ ) );
  for( ulong i=FD_MLDSA44_SIG_SZ; i<sizeof(signature); i++ ) FD_TEST( signature[i]==0xA5 );
}

/* With failover, the sign tile switches by public key between the junk
   key and the failover identity. */

static uchar junk_key    [ 64 ];
static uchar staked_key  [ 64 ];
static uchar failover_key[ 64 ]; /* the sign tile's page for the failover identity */
static fd_failover_mldsa44_key_t failover_mldsa44_keys[ FD_KEYGUARD_FAILOVER_KEY_CNT ];

static void
failover_setup( void ) {
  setup();
  fd_memset( junk_key,   0x33, 32UL );
  fd_memset( staked_key, 0x44, 32UL );
  fd_ed25519_public_from_private( junk_key  +32UL, junk_key,   ctx.sha512 );
  fd_ed25519_public_from_private( staked_key+32UL, staked_key, ctx.sha512 );
  fd_memcpy( identity_key, junk_key,   64UL ); /* a standby boots under the junk key */
  fd_memcpy( failover_key, staked_key, 64UL ); /* and hands off the staked key */
  derive_fields( &ctx );
  ctx.failover_junk_key     = junk_key;
  ctx.failover_key          = failover_key;
  ctx.failover_mldsa44_keys = failover_mldsa44_keys;
  derive_failover_keys( &ctx );
  ctx.in[0].role      = FD_KEYGUARD_ROLE_FAILOV;
  ctx.in[0].mtu       = FD_TLS_CV_SIGN_SZ;
  client.request_mtu  = FD_TLS_CV_SIGN_SZ;
  client.response_mtu = FD_KEYGUARD_FAILOVER_HYBRID_SZ;
}

static void *
sign_one( void * arg ) {
  ulong seq = *(ulong *)arg;
  fd_frag_meta_t const * line = client.request+fd_mcache_line_idx( seq, TEST_DEPTH );
  while( fd_frag_meta_seq_query( line )!=seq ) FD_SPIN_PAUSE();
  FD_COMPILER_MFENCE();
  during_frag( &ctx, 0UL, seq, line->sig, line->chunk, line->sz, 0UL );
  after_frag( &ctx, 0UL, seq, line->sig, line->sz, 0UL, 0UL, &stem );
  return NULL;
}

static void
failover_request( int           sign_type,
                  uchar const * payload,
                  ulong         payload_sz,
                  ulong         response_sz ) {
  uchar     response[ FD_KEYGUARD_FAILOVER_HYBRID_SZ+16UL ];
  ulong     seq = client.request_seq;
  pthread_t signer;
  fd_memset( response,      0xA5, sizeof(response)      );
  fd_memset( response_data, 0x5A, sizeof(response_data) );
  FD_TEST( !pthread_create( &signer, NULL, sign_one, &seq ) );
  fd_keyguard_client_sign( &client, response, payload, payload_sz, sign_type );
  FD_TEST( !pthread_join( signer, NULL ) );
  FD_TEST( client.response[ fd_mcache_line_idx( seq, TEST_DEPTH ) ].sz==response_sz );
  FD_TEST( fd_memeq( response, response_data, response_sz ) );
  for( ulong offset=response_sz; offset<sizeof(response); offset++ ) FD_TEST( response[offset]==0xA5 );
  for( ulong offset=response_sz; offset<sizeof(response_data); offset++ ) FD_TEST( response_data[offset]==0x5A );
}

/* Whether the sign tile signs payload with the key of public_key. */

static int
failover_signed_by( uchar const * payload,
                    ulong         payload_sz,
                    uchar const * public_key ) {
  failover_request( FD_KEYGUARD_SIGN_TYPE_ED25519, payload, payload_sz, FD_ED25519_SIG_SZ );
  return FD_ED25519_SUCCESS==fd_ed25519_verify( payload, payload_sz, response_data, public_key, ctx.sha512 );
}

static void
failover_switch( fd_keyswitch_t * ks,
                 uchar const *    public_key ) {
  fd_memcpy( ks->bytes,      public_key, 32UL );
  fd_memset( ks->bytes+32UL, 0,          32UL );
  ks->param = FD_KEYSWITCH_PARAM_IDENTITY_PUBKEY;
  fd_keyswitch_state( ks, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( fd_keyswitch_state_query( ks )==FD_KEYSWITCH_STATE_COMPLETED );
  for( ulong i=0UL; i<64UL; i++ ) FD_TEST( !ks->bytes[ i ] );
}

/* Without failover an identity switch takes the keypair whatever the
   param says, the failover key selection does not run. */

static void
test_identity_switch_without_failover( void ) {
  setup();
  fd_keyswitch_t identity_switch[1];
  ctx.keyswitch = fd_keyswitch_join( fd_keyswitch_new( identity_switch, FD_KEYSWITCH_STATE_UNLOCKED ) );
  FD_TEST( ctx.keyswitch );
  uchar keypair[ 64 ];
  fd_memset( keypair, 0x55, 32UL );
  fd_ed25519_public_from_private( keypair+32UL, keypair, ctx.sha512 );
  fd_memcpy( ctx.keyswitch->bytes, keypair, 64UL );
  ctx.keyswitch->param = FD_KEYSWITCH_PARAM_IDENTITY_PUBKEY;
  fd_keyswitch_state( ctx.keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( fd_keyswitch_state_query( ctx.keyswitch )==FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( fd_memeq( ctx.private_key, keypair, 32UL ) && fd_memeq( ctx.public_key, keypair+32UL, 32UL ) );

  /* Adding an authorized voter takes the normal path, whatever its
     key. */
  fd_keyswitch_t voter_switch[1];
  ctx.av_keyswitch = fd_keyswitch_join( fd_keyswitch_new( voter_switch, FD_KEYSWITCH_STATE_SWITCH_PENDING ) );
  FD_TEST( ctx.av_keyswitch );
  fd_memcpy( voter_switch->bytes, keypair, 64UL );
  voter_switch->param = FD_KEYSWITCH_PARAM_AV_ADD;
  during_housekeeping( &ctx );
  FD_TEST( fd_keyswitch_state_query( voter_switch )==FD_KEYSWITCH_STATE_COMPLETED && ctx.authorized_voters_cnt==1UL );
}

static void
test_failover_keys( void ) {
  failover_setup();
  fd_keyswitch_t identity_switch[1];
  ctx.keyswitch = fd_keyswitch_join( fd_keyswitch_new( identity_switch, FD_KEYSWITCH_STATE_UNLOCKED ) );
  FD_TEST( ctx.keyswitch );

  uchar proof[ FD_KEYGUARD_FAILOVER_PROOF_SZ ];
  fd_memcpy( proof, FD_KEYGUARD_FAILOVER_CLIENT_DOMAIN, FD_KEYGUARD_FAILOVER_DOMAIN_SZ );
  fd_memset( proof+FD_KEYGUARD_FAILOVER_DOMAIN_SZ, 0x5A, 32UL );
  uchar cv[ FD_TLS_CV_SIGN_SZ ];
  fd_memcpy( cv, fd_tls13_cli_sign_prefix, sizeof(fd_tls13_cli_sign_prefix) );
  fd_memset( cv+sizeof(fd_tls13_cli_sign_prefix), 0x5A, sizeof(cv)-sizeof(fd_tls13_cli_sign_prefix) );

  fd_keyguard_bls_key_t junk_bls[1], staked_bls[1];
  fd_keyguard_bls_key_derive( junk_bls,   junk_key  +32UL, junk_key,   ctx.sha512 );
  fd_keyguard_bls_key_derive( staked_bls, staked_key+32UL, staked_key, ctx.sha512 );

  uchar hybrid[ FD_KEYGUARD_FAILOVER_PROOF_SZ ] = FD_KEYGUARD_FAILOVER_CLIENT_V2;
  uchar const rnd[ FD_MLDSA44_RND_SZ ] = {0};
  uchar const context[] = FD_KEYGUARD_FAILOVER_CONTEXT;
  uchar admission_sig[ FD_MLDSA44_SIG_SZ ];
  uchar tls_sig      [ FD_MLDSA44_SIG_SZ ];
  fd_mldsa44_sign( admission_sig, hybrid, sizeof(hybrid), failover_mldsa44_keys[ FD_KEYGUARD_FAILOVER_KEY_ADMISSION ].private_key,
                   context, sizeof(context)-1UL, rnd );
  fd_mldsa44_sign( tls_sig, cv, sizeof(cv), failover_mldsa44_keys[ FD_KEYGUARD_FAILOVER_KEY_TLS ].private_key, NULL, 0UL, rnd );
  fd_memset( failover_mldsa44_keys[ FD_KEYGUARD_FAILOVER_KEY_ADMISSION ].public_key, 0x11, FD_MLDSA44_PUBKEY_SZ );
  fd_memset( failover_mldsa44_keys[ FD_KEYGUARD_FAILOVER_KEY_TLS       ].public_key, 0x22, FD_MLDSA44_PUBKEY_SZ );

  /* Junk, staked, then junk again.  The staked key always signs the
     proof and the handshake,. */
  for( ulong i=0UL; i<3UL; i++ ) {
    uchar const *                 installed = i==1UL ? staked_key : junk_key;
    fd_keyguard_bls_key_t const * bls       = i==1UL ? staked_bls : junk_bls;
    if( i ) failover_switch( identity_switch, installed+32UL );
    FD_TEST( fd_memeq( ctx.public_key,     installed+32UL,  32UL                      ) );
    FD_TEST( fd_memeq( ctx.private_key,    installed,       32UL                      ) );
    FD_TEST( fd_memeq( keys[0].public_key, bls->public_key, FD_BLS_PUB_COMPRESSED_SZ  ) );
    FD_TEST( failover_signed_by( proof, sizeof(proof), staked_key+32UL ) );
    FD_TEST( failover_signed_by( cv,    sizeof(cv),    staked_key+32UL ) );
    failover_request( FD_KEYGUARD_SIGN_TYPE_FAILOV_PROOF, hybrid, sizeof(hybrid), FD_KEYGUARD_FAILOVER_HYBRID_SZ );
    FD_TEST( fd_ed25519_verify( hybrid, sizeof(hybrid), response_data, staked_key+32UL, ctx.sha512 )==FD_ED25519_SUCCESS );
    FD_TEST( fd_memeq( response_data+FD_ED25519_SIG_SZ, admission_sig, FD_MLDSA44_SIG_SZ ) );
    failover_request( FD_KEYGUARD_SIGN_TYPE_FAILOV_TLS, cv, sizeof(cv), FD_MLDSA44_SIG_SZ );
    FD_TEST( fd_memeq( response_data, tls_sig, FD_MLDSA44_SIG_SZ ) );
    for( uchar key=0U; key<FD_KEYGUARD_FAILOVER_KEY_CNT; key++ ) {
      failover_request( FD_KEYGUARD_SIGN_TYPE_FAILOV_PUBKEY, &key, sizeof(key), FD_MLDSA44_PUBKEY_SZ );
      FD_TEST( response_data[0]==( key==FD_KEYGUARD_FAILOVER_KEY_ADMISSION ? 0x11 : 0x22 ) );
      FD_TEST( fd_memeq( response_data, failover_mldsa44_keys[ key ].public_key, FD_MLDSA44_PUBKEY_SZ ) );
    }
  }

  /* The failover identity can become an authorized voter as on main,
     admin checks it when failover prepares or switches to it. */
  fd_keyswitch_t voter_switch[1];
  ctx.av_keyswitch = fd_keyswitch_join( fd_keyswitch_new( voter_switch, FD_KEYSWITCH_STATE_SWITCH_PENDING ) );
  FD_TEST( ctx.av_keyswitch );
  fd_memcpy( voter_switch->bytes, staked_key, 64UL );
  voter_switch->param = FD_KEYSWITCH_PARAM_AV_ADD;
  during_housekeeping( &ctx );
  FD_TEST( fd_keyswitch_state_query( voter_switch )==FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( ctx.authorized_voters_cnt==1UL && fd_memeq( ctx.authorized_voter_pubkeys[ 0 ], staked_key+32UL, 32UL ) );
  for( ulong i=0UL; i<32UL; i++ ) FD_TEST( !voter_switch->bytes[ i ] );
  FD_LOG_NOTICE(( "pass: failover keys" ));
}

/* A set-identity keypair becomes the failover identity and signs the
   proof and the handshake. */

static void
operator_switch( fd_keyswitch_t * ks,
                 uchar const *    keypair ) {
  fd_memcpy( ks->bytes, keypair, 64UL );
  ks->param = FD_KEYSWITCH_PARAM_IDENTITY_KEYPAIR;
  fd_keyswitch_state( ks, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( fd_keyswitch_state_query( ks )==FD_KEYSWITCH_STATE_COMPLETED );
}

static void
test_failover_target_key( void ) {
  failover_setup();
  fd_failover_mldsa44_key_t staked_keys[ FD_KEYGUARD_FAILOVER_KEY_CNT ];
  fd_memcpy( staked_keys, failover_mldsa44_keys, sizeof(staked_keys) );
  fd_keyswitch_t identity_switch[1];
  ctx.keyswitch = fd_keyswitch_join( fd_keyswitch_new( identity_switch, FD_KEYSWITCH_STATE_UNLOCKED ) );
  FD_TEST( ctx.keyswitch );
  uchar third[ 64 ];
  fd_memset( third, 0x66, 32UL );
  fd_ed25519_public_from_private( third+32UL, third, ctx.sha512 );
  uchar proof[ FD_KEYGUARD_FAILOVER_PROOF_SZ ];
  fd_memcpy( proof, FD_KEYGUARD_FAILOVER_CLIENT_DOMAIN, FD_KEYGUARD_FAILOVER_DOMAIN_SZ );
  fd_memset( proof+FD_KEYGUARD_FAILOVER_DOMAIN_SZ, 0x5A, 32UL );

  operator_switch( identity_switch, third );
  FD_TEST( fd_memeq( ctx.public_key, third+32UL, 32UL ) && fd_memeq( failover_key, third, 64UL ) );
  FD_TEST( failover_signed_by( proof, sizeof(proof), third+32UL ) );

  /* A failover switch can now select the new key and the junk key. */
  failover_switch( identity_switch, junk_key+32UL );
  FD_TEST( fd_memeq( ctx.public_key, junk_key+32UL, 32UL ) );
  failover_switch( identity_switch, third+32UL );
  FD_TEST( fd_memeq( ctx.public_key, third+32UL, 32UL ) );

  /* A prepare replaces the failover identity without installing it. */
  fd_memset( failover_mldsa44_keys, 0xA5, sizeof(failover_mldsa44_keys) );
  fd_memcpy( identity_switch->bytes, staked_key, 64UL );
  identity_switch->param = FD_KEYSWITCH_PARAM_IDENTITY_PREPARE;
  fd_keyswitch_state( identity_switch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( fd_keyswitch_state_query( identity_switch )==FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( fd_memeq( ctx.public_key, third+32UL, 32UL ) && fd_memeq( failover_key, staked_key, 64UL ) );
  FD_TEST( fd_memeq( failover_mldsa44_keys, staked_keys, sizeof(staked_keys) ) );
  FD_TEST( failover_signed_by( proof, sizeof(proof), staked_key+32UL ) );
  failover_switch( identity_switch, staked_key+32UL );
  FD_TEST( fd_memeq( ctx.public_key, staked_key+32UL, 32UL ) );
  operator_switch( identity_switch, third );

  /* Authorized voters change as on main, also to the failover
     identity, admin checks it when failover switches to it. */
  fd_keyswitch_t voter_switch[1];
  ctx.av_keyswitch = fd_keyswitch_join( fd_keyswitch_new( voter_switch, FD_KEYSWITCH_STATE_SWITCH_PENDING ) );
  FD_TEST( ctx.av_keyswitch );
  fd_memcpy( voter_switch->bytes, third, 64UL );
  voter_switch->param = FD_KEYSWITCH_PARAM_AV_ADD;
  during_housekeeping( &ctx );
  FD_TEST( fd_keyswitch_state_query( voter_switch )==FD_KEYSWITCH_STATE_COMPLETED && ctx.authorized_voters_cnt==1UL );
  fd_keyswitch_state( voter_switch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  fd_memcpy( voter_switch->bytes, staked_key, 64UL );
  voter_switch->param = FD_KEYSWITCH_PARAM_AV_ADD;
  during_housekeeping( &ctx );
  FD_TEST( fd_keyswitch_state_query( voter_switch )==FD_KEYSWITCH_STATE_COMPLETED && ctx.authorized_voters_cnt==2UL );

  failover_mldsa44_keys[ FD_KEYGUARD_FAILOVER_KEY_TLS ].public_key[0] = 0xAB;
  fd_memcpy( identity_switch->bytes, staked_key, 64UL );
  identity_switch->param = FD_KEYSWITCH_PARAM_IDENTITY_PREPARE;
  fd_keyswitch_state( identity_switch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( fd_keyswitch_state_query( identity_switch )==FD_KEYSWITCH_STATE_FAILED );
  FD_TEST( fd_memeq( failover_key, third, 64UL ) );
  FD_TEST( failover_mldsa44_keys[ FD_KEYGUARD_FAILOVER_KEY_TLS ].public_key[0]==0xAB );

  /* set-identity back to the staked key makes it the failover identity
     again. */
  voter_switch->param = FD_KEYSWITCH_PARAM_AV_CLEAR;
  fd_keyswitch_state( voter_switch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( !ctx.authorized_voters_cnt );
  fd_memset( failover_mldsa44_keys, 0xA5, sizeof(failover_mldsa44_keys) );
  operator_switch( identity_switch, staked_key );
  FD_TEST( fd_memeq( failover_mldsa44_keys, staked_keys, sizeof(staked_keys) ) );
  FD_TEST( fd_memeq( failover_key, staked_key, 64UL ) );
  FD_TEST( failover_signed_by( proof, sizeof(proof), staked_key+32UL ) );
  failover_switch( identity_switch, junk_key+32UL );
  failover_switch( identity_switch, staked_key+32UL );
  FD_TEST( fd_memeq( ctx.public_key, staked_key+32UL, 32UL ) );
  FD_LOG_NOTICE(( "pass: failover operator key" ));
}

static fd_keyswitch_t failover_ks[1];

static void
switch_to_unknown_key( void ) {
  uchar other[ 64 ];
  fd_memset( other, 0x55, 32UL );
  fd_ed25519_public_from_private( other+32UL, other, ctx.sha512 );
  failover_switch( failover_ks, other+32UL );
}

/* A failov request outside the admission proof and TLS domains fails
   the keyguard. */
static void
sign_foreign_payload( void ) {
  fd_memcpy( ctx._data, "SOLANA_PING_PONG", 16UL );
  fd_memset( ctx._data+16UL, 0x5A, 16UL );
  after_frag( &ctx, 0UL, 0UL, FD_KEYGUARD_SIGN_TYPE_ED25519, 32UL, 0UL, 0UL, &stem );
}

static void
request_tls_signature( void ) {
  uchar cv[ FD_TLS_CV_SIGN_SZ ] = {0};
  uchar signature[ FD_MLDSA44_SIG_SZ ];
  fd_memcpy( cv, fd_tls13_cli_sign_prefix, sizeof(fd_tls13_cli_sign_prefix) );
  fd_keyguard_client_sign( &client, signature, cv, sizeof(cv), FD_KEYGUARD_SIGN_TYPE_FAILOV_TLS );
}

static int
child_exit_status( void (*fn)( void ) ) {
  pid_t pid = fork();
  FD_TEST( pid>=0 );
  if( !pid ) {
    fd_log_level_core_set( 8 );
    fn();
    _exit( 0 );
  }
  int status;
  FD_TEST( waitpid( pid, &status, 0 )==pid );
  FD_TEST( WIFEXITED( status ) );
  return WEXITSTATUS( status );
}

/* Stop the validator if we switch to an unknown key or a signing request arrives outside its
   domains. */

static void
test_failover_refusals( void ) {
  failover_setup();
  ctx.keyswitch = fd_keyswitch_join( fd_keyswitch_new( failover_ks, FD_KEYSWITCH_STATE_UNLOCKED ) );
  FD_TEST( ctx.keyswitch );
  FD_TEST( child_exit_status( switch_to_unknown_key )==1 );
  FD_TEST( child_exit_status( sign_foreign_payload  )==1 );
  fd_mcache_publish( client.response, TEST_DEPTH, 0UL, FD_KEYGUARD_SIGN_TYPE_FAILOV_TLS, 0UL, FD_ED25519_SIG_SZ, 0UL, 0UL, 0UL );
  FD_TEST( child_exit_status( request_tls_signature )==1 );
  fd_mcache_publish( client.response, TEST_DEPTH, 0UL, FD_KEYGUARD_SIGN_TYPE_FAILOV_TLS, 0UL, FD_KEYGUARD_FAILOVER_HYBRID_SZ, 0UL, 0UL, 0UL );
  FD_TEST( child_exit_status( request_tls_signature )==1 );
  FD_LOG_NOTICE(( "pass: failover refusals" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  test_bls_request_signing();
  test_ed25519_request_signing();
  test_vote_txn_sign_request( ULONG_MAX );
  test_vote_txn_sign_request( 5UL );
  test_bls_keypair_mismatch_rejected( 0 );
  test_bls_keypair_mismatch_rejected( 1 );
  test_bls_pubkey_generic_client();
  test_bls_pubkey_last_authority();
  test_bls_pubkey_request_rejected();
  test_bls_request_rejected();
  test_mldsa44_request_signing();
  test_identity_switch_without_failover();
  test_failover_keys();
  test_failover_target_key();
  test_failover_refusals();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
