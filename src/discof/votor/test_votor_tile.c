#define FD_TILE_TEST 1
#include "fd_votor_tile.c"
#include "../../choreo/votor/fd_votor_pool.c" /* the pool's private slot state */
#include "../../choreo/votor/test_fd_cert_builder.h"

#include <stdlib.h>

#define TEST_VOTER_MAX (4UL)

/* An fd_epoch_info_t is nearly 300 KiB, too big for the stack. */

static fd_epoch_info_t epoch_info_mem;

/* The secret BLS key of voter i in build_stakes. */

static void
voter_sec( fd_bls_sec_t * sec,
           ulong          i ) {
  memset( sec, (int)( i*7UL + 1UL ), FD_BLS_SEC_SZ );
}

/* Builds cnt voters with distinct identities and valid BLS keys, staked
   base, base+1, ... handle_epoch drops any voter whose BLS key fails to
   deserialize, so the keys have to be real points. */

static void
build_stakes( fd_vote_stake_weight_t * out,
              ulong                    cnt,
              ulong                    base ) {
  for( ulong i=0UL; i<cnt; i++ ) {
    memset( &out[i], 0, sizeof(fd_vote_stake_weight_t) );
    out[i].stake           = base + i;
    out[i].id_key.uc  [ 0 ] = (uchar)( i + 1UL );
    out[i].vote_key.uc[ 0 ] = (uchar)( i + 0x80UL );

    fd_bls_sec_t sec; voter_sec( &sec, i );
    fd_bls_pub_t pub; fd_bls_sec_to_pub( &sec, &pub );
    fd_bls_pub_compress( &pub, out[i].bls_key );
  }
}

/* test_epoch ranks stakes the way the tile does: it feeds an epoch
   message to handle_epoch on a scratch tile, so fixtures get production
   epoch infos without handle_epoch's side effects on their own ctx.
   fresh restarts the scratch tile.  Epochs rotate as in the tile: the
   first is current, the second next, and the fourth reuses the first's
   buffer.  Returns the epoch info just ranked. */

static fd_votor_tile_t epoch_ctx;

static fd_epoch_info_t *
test_epoch( fd_vote_stake_weight_t const * stakes,
            ulong                          cnt,
            int                            fresh ) {
  static uchar peers_mem        [ 1UL<<20 ] __attribute__((aligned(128)));
  static uchar contact_infos_mem[ 1UL<<22 ] __attribute__((aligned(128)));
  static uchar mleaders_mem     [ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
  static uchar votor_mem        [ 1UL<<21 ] __attribute__((aligned(128)));
  static void * pool_mem;
  static ulong  epoch;
  static uchar msg_mem[ FD_EPOCH_INFO_MSG_HEADER_SZ+TEST_VOTER_MAX*sizeof(fd_vote_stake_weight_t) ] __attribute__((aligned(8)));

  ulong pool_slot_max = FD_VOTOR_SLOTS_PER_WINDOW+FD_VOTOR_REWARD_SLOT_DELTA;
  if( FD_UNLIKELY( !pool_mem ) ) pool_mem = aligned_alloc( fd_votor_pool_align(), fd_votor_pool_footprint( pool_slot_max, QUIC_DGRAM_BURST ) );
  if( fresh ) {
    FD_TEST( pool_mem && fd_votor_loop_footprint( 64UL )<=sizeof(votor_mem) );
    memset( &epoch_ctx, 0, sizeof(fd_votor_tile_t) );
    epoch_ctx.peers            = peers_join( peers_new( peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
    epoch_ctx.contact_infos    = contact_infos_join( contact_infos_new( contact_infos_mem, CONTACT_INFOS_LG_SLOT_CNT, 42UL ) );
    epoch_ctx.mleaders         = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders_mem ) );
    epoch_ctx.pool             = fd_votor_pool_join( fd_votor_pool_new( pool_mem, pool_slot_max, QUIC_DGRAM_BURST, 42UL ) );
    epoch_ctx.votor            = fd_votor_loop_join( fd_votor_loop_new( votor_mem, 64UL, 42UL ) );
    epoch_ctx.next_epoch_slot  = ULONG_MAX;
    epoch_ctx.next_leader_slot = ULONG_MAX;
    epoch                      = 0UL;
    FD_TEST( epoch_ctx.peers && epoch_ctx.contact_infos && epoch_ctx.mleaders && epoch_ctx.pool && epoch_ctx.votor );
  }

  FD_TEST( cnt<=TEST_VOTER_MAX );
  fd_epoch_info_msg_t * msg = fd_type_pun( msg_mem );
  *msg = (fd_epoch_info_msg_t){ .epoch = epoch, .staked_vote_cnt = cnt, .start_slot = 64UL*epoch, .slot_cnt = 64UL, .ns_per_slot = 400000000UL };
  epoch++;
  msg->features.geo_aware_leader_schedule = FD_FEATURE_DISABLED;
  memcpy( fd_epoch_info_msg_stake_weights( msg ), stakes, cnt*sizeof(fd_vote_stake_weight_t) );
  handle_epoch( &epoch_ctx, msg );
  return epoch_ctx.next_epoch_info ? epoch_ctx.next_epoch_info : epoch_ctx.curr_epoch_info;
}

static void
test_epoch_resets_total_stake( void ) {
  fd_vote_stake_weight_t stakes[ TEST_VOTER_MAX ];

  build_stakes( stakes, 3UL, 10UL );
  fd_epoch_info_t * epoch_info = test_epoch( stakes, 3UL, 1 );
  FD_TEST( epoch_info->validator_cnt==3UL  );
  FD_TEST( epoch_info->total_stake  ==33UL ); /* 10+11+12 */

  /* The fourth epoch reuses the first's buffer. */

  build_stakes( stakes, 2UL, 5UL );
  test_epoch( stakes, 2UL, 0 );
  test_epoch( stakes, 2UL, 0 );
  FD_TEST( test_epoch( stakes, 2UL, 0 )==epoch_info );
  FD_TEST( epoch_info->validator_cnt==2UL  );
  FD_TEST( epoch_info->total_stake  ==11UL ); /* 5+6, not 33+11 */
}

static fd_votor_tile_t ack_ctx;
static fd_quic_conn_t  ack_conn[ 2 ];

static void
test_quic_client_ack_range( void ) {
  fd_votor_tile_t * ctx = &ack_ctx;
  for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) ctx->reward_votes[ i ].slot = ULONG_MAX;

  /* ACKs count only on the conn the vote was sent on. */

  reward_vote_t * rv = &ctx->reward_votes[ 100UL%REWARD_VOTE_MAX ];
  rv->slot         = 100UL;
  rv->tx_cnt       = 2UL;
  rv->conn         = &ack_conn[ 0 ];
  rv->pkt_num[ 0 ] = 7UL;
  rv->pkt_num[ 1 ] = 12UL;
  rv->pkt_num[ 2 ] = ULONG_MAX;
  rv->pkt_num[ 3 ] = ULONG_MAX;

  quic_client_ack_range( &ack_conn[ 1 ], 0UL, 20UL, ctx );
  FD_TEST( rv->slot==100UL );

  quic_client_ack_range( &ack_conn[ 0 ], 8UL, 11UL, ctx );
  FD_TEST( rv->slot==100UL );

  quic_client_ack_range( &ack_conn[ 0 ], 7UL, 7UL, ctx );
  FD_TEST( rv->slot==ULONG_MAX );

  quic_client_ack_range( &ack_conn[ 0 ], 0UL, 20UL, ctx );
  FD_TEST( rv->slot==ULONG_MAX );

  /* Every send is matched, the first as well as the last of a full
     window. */

  for( ulong k=0UL; k<2UL; k++ ) {
    rv->slot   = 100UL;
    rv->tx_cnt = REWARD_VOTE_TX_MAX;
    for( ulong j=0UL; j<REWARD_VOTE_TX_MAX; j++ ) rv->pkt_num[ j ] = 100UL+j;
    ulong acked = k ? 100UL+REWARD_VOTE_TX_MAX-1UL : 100UL;
    quic_client_ack_range( &ack_conn[ 0 ], acked, acked, ctx );
    FD_TEST( rv->slot==ULONG_MAX );
  }

  /* A new vote in the same entry does not inherit the stale sends. */

  rv->slot   = 100UL+REWARD_VOTE_MAX;
  rv->tx_cnt = 0UL;
  quic_client_ack_range( &ack_conn[ 0 ], 0UL, 20UL, ctx );
  FD_TEST( rv->slot==100UL+REWARD_VOTE_MAX );

  /* An entry whose conn was cleared on reconnect is ignored. */

  rv->tx_cnt = 1UL;
  rv->conn   = NULL;
  quic_client_ack_range( &ack_conn[ 0 ], 0UL, 20UL, ctx );
  FD_TEST( rv->slot==100UL+REWARD_VOTE_MAX );
}

static void
test_epoch_bls_keys( void ) {
  fd_vote_stake_weight_t stakes[ TEST_VOTER_MAX ];

  /* Ranked by descending stake: rank r is stakes[2-r]. */

  build_stakes( stakes, 3UL, 10UL );
  fd_epoch_info_t * epoch_info = test_epoch( stakes, 3UL, 1 );
  for( ulong rank=0UL; rank<3UL; rank++ ) {
    uchar const * bls_key = stakes[ 2UL-rank ].bls_key;
    FD_TEST( !memcmp( epoch_info->validators[ rank ].bls_key, bls_key, FD_BLS_PUB_COMPRESSED_SZ ) );
    fd_bls_pub_t pub; FD_TEST( !fd_bls_pub_de( &pub, bls_key, FD_BLS_PUB_COMPRESSED_SZ ) );
    FD_TEST( fd_bls_pub_eq( fd_epoch_info_pubkey( epoch_info, rank ), &pub ) );
  }

  /* The next epoch reuses known points: a planted point for an unchanged
     key is taken as is, while a changed key is decompressed, and an
     invalid one is dropped. */

  fd_bls_pub_t marker = *fd_epoch_info_pubkey( epoch_info, 1UL );
  epoch_info->pubkeys[ 0 ] = marker; /* rank 0 is stakes[2] */

  fd_bls_sec_t sec; memset( &sec, 0x55, FD_BLS_SEC_SZ );
  fd_bls_pub_t pub; fd_bls_sec_to_pub( &sec, &pub );
  fd_bls_pub_compress( &pub, stakes[ 1 ].bls_key );
  memset( stakes[ 0 ].bls_key, 0xff, FD_BLS_PUB_COMPRESSED_SZ );

  epoch_info = test_epoch( stakes, 3UL, 0 );
  FD_TEST( epoch_info->validator_cnt==2UL );
  FD_TEST( fd_bls_pub_eq( fd_epoch_info_pubkey( epoch_info, 0UL ), &marker ) );
  FD_TEST( fd_bls_pub_eq( fd_epoch_info_pubkey( epoch_info, 1UL ), &pub    ) );
}

/* Fills bls_keys[0,cnt) from secret keys memset to 7, 8, ... */

static void
build_bls_keys( uchar          (*bls_keys)[ FD_BLS_PUB_COMPRESSED_SZ ],
                fd_bls_sec_t * secs,
                fd_bls_pub_t * pubs,
                ulong          cnt ) {
  for( ulong i=0UL; i<cnt; i++ ) {
    memset( &secs[i], (int)( i + 7UL ), sizeof(fd_bls_sec_t) );
    fd_bls_sec_to_pub( &secs[i], &pubs[i] );
    fd_bls_pub_compress( &pubs[i], bls_keys[i] );
  }
}

/* Maps bls_keys[0] to our identity and bls_keys[i] to authorized voter
   i-1, as load_keys does. */

static void
init_keys( fd_votor_tile_t * ctx,
           auth_vtr_t *      auth_vtr_mem,
           uchar             (*bls_keys)[ FD_BLS_PUB_COMPRESSED_SZ ],
           ulong             cnt ) {
  ctx->auth_vtr = auth_vtr_join( auth_vtr_new( auth_vtr_mem ) );
  for( ulong i=0UL; i<cnt; i++ ) {
    auth_vtr_key_t bls_key; memcpy( bls_key.uc, bls_keys[i], FD_BLS_PUB_COMPRESSED_SZ );
    auth_vtr_t * auth_vtr = auth_vtr_insert( ctx->auth_vtr, bls_key );
    auth_vtr->paths_idx = i-1UL; /* ULONG_MAX for the identity */
  }
}

/* Returns the paths_idx mapped to bls_key, or LONG_MAX if none. */

static ulong
paths_idx_of( fd_votor_tile_t const * ctx,
              uchar                   bls_key[ FD_BLS_PUB_COMPRESSED_SZ ] ) {
  auth_vtr_key_t key; memcpy( key.uc, bls_key, FD_BLS_PUB_COMPRESSED_SZ );
  auth_vtr_t const * auth_vtr = auth_vtr_query_const( ctx->auth_vtr, key, NULL );
  return auth_vtr ? auth_vtr->paths_idx : LONG_MAX;
}

static uchar bls_pubkey_request_mcache [ FD_MCACHE_FOOTPRINT( 128UL, 0UL ) ] __attribute__((aligned(FD_MCACHE_ALIGN)));
static uchar bls_pubkey_response_mcache[ FD_MCACHE_FOOTPRINT( 128UL, 0UL ) ] __attribute__((aligned(FD_MCACHE_ALIGN)));
static uchar bls_pubkey_request [ FD_KEYGUARD_SIGN_REQ_MTU ] __attribute__((aligned(FD_CHUNK_ALIGN)));
static uchar bls_pubkey_response[ 17UL*FD_CHUNK_SZ ] __attribute__((aligned(FD_CHUNK_ALIGN)));

/* Joins client to a signer that has prepublished bls_keys[0,cnt) as its
   next public-key responses.  bls_pubkey_request holds the most recent
   request. */

static void
bls_pubkey_client_init( fd_keyguard_client_t * client,
                        uchar                  (*bls_keys)[ FD_BLS_PUB_COMPRESSED_SZ ],
                        ulong                  cnt ) {
  memset( client, 0, sizeof(fd_keyguard_client_t) );
  client->request        = fd_mcache_join( fd_mcache_new( bls_pubkey_request_mcache,  128UL, 0UL, 0UL ) );
  client->response       = fd_mcache_join( fd_mcache_new( bls_pubkey_response_mcache, 128UL, 0UL, 0UL ) );
  FD_TEST( client->request && client->response );
  client->request_depth  = 128UL;
  client->response_depth = 128UL;
  client->request_mem    = (fd_wksp_t *)bls_pubkey_request;
  client->response_mem   = (fd_wksp_t *)bls_pubkey_response;
  client->request_mtu    = sizeof(bls_pubkey_request);
  client->response_mtu   = FD_BLS_PUB_COMPRESSED_SZ;
  client->response_wmark = 16UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    memcpy( bls_pubkey_response+i*FD_CHUNK_SZ, bls_keys[i], FD_BLS_PUB_COMPRESSED_SZ );
    fd_mcache_publish( client->response, 128UL, i, FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY, i, FD_BLS_PUB_COMPRESSED_SZ, 0UL, 0UL, 0UL );
  }
}

static void
test_load_keys( int identity_is_voter ) {
  static fd_votor_tile_t ctx;
  static fd_topo_tile_t  tile;
  static auth_vtr_t      auth_vtr_mem[ 1UL<<AUTH_VTR_LG_SLOT_CNT ];

  uchar bls_keys[17][ FD_BLS_PUB_COMPRESSED_SZ ];
  fd_bls_sec_t secs[17];
  fd_bls_pub_t pubs[17];
  build_bls_keys( bls_keys, secs, pubs, 17UL );
  if( identity_is_voter ) memcpy( bls_keys[4], bls_keys[0], FD_BLS_PUB_COMPRESSED_SZ ); /* authorized voter 3 */
  ctx.auth_vtr = auth_vtr_join( auth_vtr_new( auth_vtr_mem ) );
  tile.votor.authorized_voter_paths_cnt = 16UL;

  /* The configured key paths are empty: load_keys must query the signer
     without opening keyfiles. */
  fd_keyguard_client_t * client = ctx.keyguard_client;
  bls_pubkey_client_init( client, bls_keys, 17UL );
  load_keys( &ctx, tile.votor.authorized_voter_paths_cnt );
  FD_TEST( client->request_seq==17UL && client->response_seq==17UL );
  FD_TEST( ctx.auth_vtr_path_cnt==16UL );
  FD_TEST( paths_idx_of( &ctx, bls_keys[0] )==ULONG_MAX );
  for( ulong i=1UL; i<17UL; i++ ) {
    if( identity_is_voter && i==4UL ) continue;
    FD_TEST( paths_idx_of( &ctx, bls_keys[i] )==i-1UL );
  }
  for( ulong i=0UL; i<17UL; i++ ) {
    fd_frag_meta_t const * request = client->request+fd_mcache_line_idx( i, 128UL );
    FD_TEST( request->sig==FD_KEYGUARD_SIGN_TYPE_BLS_PUBKEY );
    FD_TEST( request->sz==sizeof(ulong) );
  }
  FD_TEST( FD_LOAD( ulong, bls_pubkey_request )==15UL );
}

static fd_keyswitch_t id_keyswitch_mem[1];

#define TEST_POOL_SLOT_MAX (FD_VOTOR_SLOTS_PER_WINDOW+FD_VOTOR_REWARD_SLOT_DELTA)

static uchar pool_scratch[ 160UL<<20 ] __attribute__((aligned(128))); /* fd_votor_pool_footprint( TEST_POOL_SLOT_MAX, QUIC_DGRAM_BURST ) is ~31 MiB, mostly untouched */

/* Returns a pool holding epoch_info from slot 0, in which we are rank. */

static fd_votor_pool_t *
test_pool( fd_epoch_info_t const * epoch_info,
           ulong                   rank ) {
  FD_TEST( fd_votor_pool_footprint( TEST_POOL_SLOT_MAX, QUIC_DGRAM_BURST )<=sizeof(pool_scratch) );
  FD_TEST( fd_ulong_is_aligned( (ulong)pool_scratch, fd_votor_pool_align() ) );
  fd_votor_pool_t * pool = fd_votor_pool_join( fd_votor_pool_new( pool_scratch, TEST_POOL_SLOT_MAX, QUIC_DGRAM_BURST, 42UL ) );
  FD_TEST( pool );
  fd_votor_pool_from_genesis( pool, &(fd_block_id_t){ .slot = 0UL } );
  fd_votor_pool_advance_epoch( pool, epoch_info, rank, 0UL );
  return pool;
}

/* Once the admin tile has added an authorized voter to the sign tiles,
   the votor indexes the voter's BLS key under the next authorized voter
   index.  A voter whose key is the identity's still uses up an index. */

static void
test_auth_vtr_keyswitch_add( int identity_is_voter ) {
  static fd_votor_tile_t ctx;
  static auth_vtr_t      auth_vtr_mem[ 1UL<<AUTH_VTR_LG_SLOT_CNT ];
  static fd_keyswitch_t  keyswitch[1];

  /* The identity's key, authorized voters 0 and 1, and the voter added. */

  uchar bls_keys[4][ FD_BLS_PUB_COMPRESSED_SZ ];
  fd_bls_sec_t secs[4];
  fd_bls_pub_t pubs[4];
  build_bls_keys( bls_keys, secs, pubs, 4UL );
  if( identity_is_voter ) memcpy( bls_keys[3], bls_keys[0], FD_BLS_PUB_COMPRESSED_SZ );
  init_keys( &ctx, auth_vtr_mem, bls_keys, 3UL );
  ctx.auth_vtr_path_cnt  = 2UL;
  ctx.auth_vtr_keyswitch = fd_keyswitch_join( fd_keyswitch_new( keyswitch,        FD_KEYSWITCH_STATE_LOCKED   ) );
  ctx.id_keyswitch       = fd_keyswitch_join( fd_keyswitch_new( id_keyswitch_mem, FD_KEYSWITCH_STATE_UNLOCKED ) );
  FD_TEST( ctx.auth_vtr_keyswitch && ctx.id_keyswitch );
  fd_clock_tile_init( ctx.clock );
  fd_keyguard_client_t * client = ctx.keyguard_client;
  bls_pubkey_client_init( client, &bls_keys[3], 1UL );

  /* Nothing to do while the admin tile updates the sign tiles. */

  during_housekeeping( &ctx );
  FD_TEST( keyswitch->state==FD_KEYSWITCH_STATE_LOCKED && !client->request_seq );

  keyswitch->param = FD_KEYSWITCH_PARAM_AV_ADD;
  fd_keyswitch_state( keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( keyswitch->state==FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( client->request_seq==1UL && FD_LOAD( ulong, bls_pubkey_request )==2UL );
  FD_TEST( ctx.auth_vtr_path_cnt==3UL );
  FD_TEST( paths_idx_of( &ctx, bls_keys[0] )==ULONG_MAX );
  FD_TEST( paths_idx_of( &ctx, bls_keys[1] )==0UL );
  FD_TEST( paths_idx_of( &ctx, bls_keys[2] )==1UL );
  if( !identity_is_voter ) FD_TEST( paths_idx_of( &ctx, bls_keys[3] )==2UL );

  fd_keyswitch_state( keyswitch, FD_KEYSWITCH_STATE_UNHALT_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( keyswitch->state==FD_KEYSWITCH_STATE_UNLOCKED );
}

/* When a sign tile rejects the voter, the admin tile unlocks the votor
   without asking it to add anything. */

static void
test_auth_vtr_keyswitch_rejected( void ) {
  static fd_votor_tile_t ctx;
  static fd_keyswitch_t  keyswitch[1];

  ctx.auth_vtr_path_cnt  = 2UL;
  ctx.auth_vtr_keyswitch = fd_keyswitch_join( fd_keyswitch_new( keyswitch,        FD_KEYSWITCH_STATE_UNHALT_PENDING ) );
  ctx.id_keyswitch       = fd_keyswitch_join( fd_keyswitch_new( id_keyswitch_mem, FD_KEYSWITCH_STATE_UNLOCKED       ) );
  FD_TEST( ctx.auth_vtr_keyswitch && ctx.id_keyswitch );
  fd_clock_tile_init( ctx.clock );
  during_housekeeping( &ctx );
  FD_TEST( keyswitch->state==FD_KEYSWITCH_STATE_UNLOCKED && ctx.auth_vtr_path_cnt==2UL );
}

static uchar votor_scratch[ 1UL<<21 ] __attribute__((aligned(128)));
static uchar last_bls_signer[ FD_BLS_PUB_COMPRESSED_SZ ];

static void
capture_sign_bls( void *         signer_ctx,
                  fd_bls_sig_t * sig,
                  uchar const *  public_key,
                  uchar const *  payload,
                  ulong          payload_sz ) {
  (void)signer_ctx;
  memcpy( last_bls_signer, public_key, FD_BLS_PUB_COMPRESSED_SZ );
  fd_bls_sec_t sec; memset( &sec, 1, sizeof(fd_bls_sec_t) );
  fd_bls_sec_sign( &sec, payload, payload_sz, sig );
}

/* Signs with the fd_bls_sec_t at signer_ctx. */

static void
sec_sign_bls( void *         signer_ctx,
              fd_bls_sig_t * sig,
              uchar const *  public_key,
              uchar const *  payload,
              ulong          payload_sz ) {
  (void)public_key;
  fd_bls_sec_sign( (fd_bls_sec_t const *)signer_ctx, payload, payload_sz, sig );
}

/* Votor already holds the epoch when the voter is added, so the add has
   to re-check the epoch for votes to use the new voter's key. */

static void
test_auth_vtr_keyswitch_refreshes_epochs( void ) {
  static fd_votor_tile_t ctx;
  static auth_vtr_t      auth_vtr_mem[ 1UL<<AUTH_VTR_LG_SLOT_CNT ];
  static fd_keyswitch_t  keyswitch[1];

  /* We are rank 1, and our vote account's key belongs to the voter
     being added. */

  fd_vote_stake_weight_t stakes[ TEST_VOTER_MAX ];
  build_stakes( stakes, 3UL, 10UL );
  fd_epoch_info_t * epoch_info = test_epoch( stakes, 3UL, 1 );
  memcpy( ctx.id_key.uc, epoch_info->validators[1].id_key, sizeof(fd_pubkey_t) );
  ctx.curr_epoch_info = epoch_info;
  ctx.curr_epoch_slot = 0UL;

  uchar bls_keys[2][ FD_BLS_PUB_COMPRESSED_SZ ];
  fd_bls_sec_t secs[2];
  fd_bls_pub_t pubs[2];
  build_bls_keys( bls_keys, secs, pubs, 1UL );
  memcpy( bls_keys[1], epoch_info->validators[1].bls_key, FD_BLS_PUB_COMPRESSED_SZ );
  init_keys( &ctx, auth_vtr_mem, bls_keys, 1UL ); /* only the identity */
  ctx.auth_vtr_path_cnt  = 0UL;
  ctx.auth_vtr_keyswitch = fd_keyswitch_join( fd_keyswitch_new( keyswitch,        FD_KEYSWITCH_STATE_LOCKED   ) );
  ctx.id_keyswitch       = fd_keyswitch_join( fd_keyswitch_new( id_keyswitch_mem, FD_KEYSWITCH_STATE_UNLOCKED ) );
  FD_TEST( ctx.auth_vtr_keyswitch && ctx.id_keyswitch );
  fd_clock_tile_init( ctx.clock );
  bls_pubkey_client_init( ctx.keyguard_client, &bls_keys[1], 1UL );

  /* The epoch advanced before the add, so it has no key to vote with. */

  FD_TEST( fd_votor_loop_footprint( 64UL )<=sizeof(votor_scratch) );
  ctx.votor = fd_votor_loop_join( fd_votor_loop_new( votor_scratch, 64UL, 42UL ) );
  FD_TEST( ctx.votor );
  fd_votor_loop_init             ( ctx.votor, &(fd_block_id_t){ .slot = 0UL }, 0L, 400000000L, (ushort)1, capture_sign_bls, NULL );
  fd_votor_loop_arm_skip_timeouts( ctx.votor, 0L );
  fd_votor_loop_advance_epoch    ( ctx.votor, 400000000L, 1UL, 0UL, NULL );
  ctx.pool = test_pool( epoch_info, 1UL );

  keyswitch->param = FD_KEYSWITCH_PARAM_AV_ADD;
  fd_keyswitch_state( keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );

  /* Block 1 builds on the root, slot 0 with a zero hash. */

  fd_block_info_t block = {0};
  memset( &block.hash, 1, sizeof(fd_block_hash_t) );
  fd_votor_loop_process_replay( ctx.votor, 1UL, &block );

  fd_vote_t vote;
  uchar     reason;
  FD_TEST( fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) );
  FD_TEST( vote.kind==FD_VOTE_KIND_NOTAR );
  FD_TEST( !memcmp( last_bls_signer, bls_keys[1], FD_BLS_PUB_COMPRESSED_SZ ) );

  fd_votor_pool_delete( fd_votor_pool_leave( ctx.pool ) );
  fd_votor_loop_delete( fd_votor_loop_leave( ctx.votor ) );
}

/* Clearing drops every authorized voter but keeps the identity, and an
   epoch that votes with a removed voter's key stops voting instead of
   asking the sign tile for a key it is about to drop. */

static void
test_auth_vtr_keyswitch_clear( void ) {
  static fd_votor_tile_t ctx;
  static auth_vtr_t      auth_vtr_mem[ 1UL<<AUTH_VTR_LG_SLOT_CNT ];
  static fd_keyswitch_t  keyswitch[1];

  /* We are rank 0, and vote with authorized voter 1's key. */

  fd_vote_stake_weight_t stakes[ TEST_VOTER_MAX ];
  build_stakes( stakes, 3UL, 10UL );
  fd_epoch_info_t * epoch_info = test_epoch( stakes, 3UL, 1 );
  memcpy( ctx.id_key.uc, epoch_info->validators[0].id_key, sizeof(fd_pubkey_t) );
  ctx.curr_epoch_info = epoch_info;
  ctx.curr_epoch_slot = 0UL;

  uchar bls_keys[3][ FD_BLS_PUB_COMPRESSED_SZ ];
  fd_bls_sec_t secs[3];
  fd_bls_pub_t pubs[3];
  build_bls_keys( bls_keys, secs, pubs, 2UL );
  memcpy( bls_keys[2], epoch_info->validators[0].bls_key, FD_BLS_PUB_COMPRESSED_SZ );
  init_keys( &ctx, auth_vtr_mem, bls_keys, 3UL ); /* the identity, authorized voters 0 and 1 */
  ctx.auth_vtr_path_cnt  = 2UL;
  ctx.auth_vtr_keyswitch = fd_keyswitch_join( fd_keyswitch_new( keyswitch,        FD_KEYSWITCH_STATE_LOCKED   ) );
  ctx.id_keyswitch       = fd_keyswitch_join( fd_keyswitch_new( id_keyswitch_mem, FD_KEYSWITCH_STATE_UNLOCKED ) );
  FD_TEST( ctx.auth_vtr_keyswitch && ctx.id_keyswitch );
  fd_clock_tile_init( ctx.clock );
  bls_pubkey_client_init( ctx.keyguard_client, bls_keys, 1UL ); /* the identity's key, if asked */

  ctx.votor = fd_votor_loop_join( fd_votor_loop_new( votor_scratch, 64UL, 42UL ) );
  FD_TEST( ctx.votor );
  fd_votor_loop_init             ( ctx.votor, &(fd_block_id_t){ .slot = 0UL }, 0L, 400000000L, (ushort)1, capture_sign_bls, NULL );
  fd_votor_loop_arm_skip_timeouts( ctx.votor, 0L );
  fd_votor_loop_advance_epoch    ( ctx.votor, 400000000L, 0UL, 0UL, bls_keys[2] );
  ctx.pool = test_pool( epoch_info, 0UL );

  keyswitch->param = FD_KEYSWITCH_PARAM_AV_CLEAR;
  fd_keyswitch_state( keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( keyswitch->state==FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( ctx.auth_vtr_path_cnt==0UL );
  FD_TEST( paths_idx_of( &ctx, bls_keys[0] )==ULONG_MAX );
  FD_TEST( paths_idx_of( &ctx, bls_keys[1] )==(ulong)LONG_MAX );
  FD_TEST( paths_idx_of( &ctx, bls_keys[2] )==(ulong)LONG_MAX );

  /* Block 1 builds on the root, slot 0 with a zero hash. */

  fd_block_info_t block = {0};
  memset( &block.hash, 1, sizeof(fd_block_hash_t) );
  fd_votor_loop_process_replay( ctx.votor, 1UL, &block );

  fd_vote_t vote;
  uchar     reason;
  FD_TEST( !fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) );

  fd_keyswitch_state( keyswitch, FD_KEYSWITCH_STATE_UNHALT_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( keyswitch->state==FD_KEYSWITCH_STATE_UNLOCKED );

  fd_votor_pool_delete( fd_votor_pool_leave( ctx.pool ) );
  fd_votor_loop_delete( fd_votor_loop_leave( ctx.votor ) );
}

static fd_quic_limits_t const test_quic_limits = {
  .conn_cnt                    = 3UL,
  .handshake_cnt               = 3UL,
  .conn_id_cnt                 = FD_QUIC_MIN_CONN_ID_CNT,
  .inflight_frame_cnt          = 16UL,
  .min_inflight_frame_cnt_conn = 4UL,
};

static uchar quic_client_scratch[ 8UL<<20 ] __attribute__((aligned(FD_QUIC_ALIGN)));
static uchar quic_server_scratch[ 8UL<<20 ] __attribute__((aligned(FD_QUIC_ALIGN)));

static int
drop_aio_send( void *                    ctx,
               fd_aio_pkt_info_t const * batch,
               ulong                     batch_cnt,
               ulong *                   opt_batch_idx,
               int                       flush ) {
  (void)ctx; (void)batch; (void)batch_cnt; (void)opt_batch_idx; (void)flush;
  return FD_AIO_SUCCESS;
}

static fd_quic_t *
test_quic( uchar *           mem,
           ulong             mem_sz,
           int               role,
           fd_votor_tile_t * ctx,
           fd_aio_t const *  aio ) {
  FD_TEST( fd_quic_footprint( &test_quic_limits )<=mem_sz );
  fd_quic_t * quic = fd_quic_join( fd_quic_new( mem, &test_quic_limits ) );
  FD_TEST( quic );
  fd_quic_set_aio_net_tx( quic, aio );
  quic->config.role         = role;
  quic->config.idle_timeout = 5L*1000L*1000L*1000L;
  quic->config.ack_delay    = 2L*1000L*1000L;
  quic->config.sign         = quic_sign;
  quic->config.sign_ctx     = ctx;
  memcpy( quic->config.identity_public_key, ctx->id_key.uc, sizeof(fd_pubkey_t) );
  FD_TEST( fd_quic_init( quic ) );
  return quic;
}

static void
test_net_rx_proto( void ) {
  static fd_votor_tile_t ctx;
  static fd_aio_t        aio_mem[1];
  ctx.id_key.uc[ 0 ] = 1;
  ctx.in_kind[ 0 ] = IN_KIND_NET;
  ctx.curr_epoch_info = &epoch_info_mem;
  fd_clock_tile_init( ctx.clock );

  fd_aio_t * aio = fd_aio_join( fd_aio_new( aio_mem, NULL, drop_aio_send ) );
  FD_TEST( aio );
  ctx.quic_client = test_quic( quic_client_scratch, sizeof(quic_client_scratch), FD_QUIC_ROLE_CLIENT, &ctx, aio );
  ctx.quic_server = test_quic( quic_server_scratch, sizeof(quic_server_scratch), FD_QUIC_ROLE_SERVER, &ctx, aio );

  ulong client_sig = fd_disco_netmux_sig( 0U, (ushort)0, 0U, DST_PROTO_VOTOR_CLIENT, FD_NETMUX_SIG_MIN_HDR_SZ );
  ulong server_sig = fd_disco_netmux_sig( 0U, (ushort)0, 0U, DST_PROTO_VOTOR_SERVER, FD_NETMUX_SIG_MIN_HDR_SZ );
  ulong other_sig  = fd_disco_netmux_sig( 0U, (ushort)0, 0U, DST_PROTO_TPU_QUIC,     FD_NETMUX_SIG_MIN_HDR_SZ );
  FD_TEST( !before_frag( &ctx, 0UL, 0UL, client_sig ) );
  FD_TEST( !before_frag( &ctx, 0UL, 0UL, server_sig ) );
  FD_TEST(  before_frag( &ctx, 0UL, 0UL, other_sig  ) );

  /* The signature selects the QUIC instance without consulting UDP ports. */
  fd_ip4_udp_hdrs_t * hdr = fd_type_pun( ctx.net_buf );
  fd_ip4_udp_hdr_init( hdr, 0UL, FD_IP4_ADDR( 127, 0, 0, 1 ), (ushort)9000 );
  hdr->ip4->daddr     = FD_IP4_ADDR( 127, 0, 0, 2 );
  hdr->udp->net_dport = fd_ushort_bswap( (ushort)9001 );
  after_frag( &ctx, 0UL, 0UL, client_sig, sizeof(fd_ip4_udp_hdrs_t), 0UL, 0UL, NULL );
  FD_TEST( ctx.quic_client->metrics.net_rx_pkt_cnt==1UL );
  FD_TEST( ctx.quic_server->metrics.net_rx_pkt_cnt==0UL );
  after_frag( &ctx, 0UL, 0UL, server_sig, sizeof(fd_ip4_udp_hdrs_t), 0UL, 0UL, NULL );
  FD_TEST( ctx.quic_client->metrics.net_rx_pkt_cnt==1UL );
  FD_TEST( ctx.quic_server->metrics.net_rx_pkt_cnt==1UL );

  FD_LOG_NOTICE(( "pass, test_net_rx_proto" ));
}

/* Before epoch info, votor holds the replay completions it needs (the
   snapshot root's SLOT_COMPLETED initializes the pool) so stem polls
   them again, and still drops other replay sigs. */

static void
test_replay_before_epoch( void ) {
  static fd_votor_tile_t ctx;
  static fd_epoch_info_t epoch_info;
  ctx.in_kind[ 0 ]    = IN_KIND_REPLAY;
  ctx.curr_epoch_info = NULL;
  ctx.replay_in_seq   = 0UL;

  FD_TEST( before_frag( &ctx, 0UL, 5UL, REPLAY_SIG_SLOT_COMPLETED )==-1 );
  FD_TEST( before_frag( &ctx, 0UL, 5UL, REPLAY_SIG_SLOT_DEAD      )==-1 );
  FD_TEST( ctx.replay_in_seq==0UL );
  FD_TEST( before_frag( &ctx, 0UL, 4UL, REPLAY_SIG_ROOT_ADVANCED  )==1  );
  FD_TEST( ctx.replay_in_seq==5UL );

  ctx.curr_epoch_info = &epoch_info;
  FD_TEST( before_frag( &ctx, 0UL, 5UL, REPLAY_SIG_SLOT_COMPLETED )==0  );
  FD_TEST( ctx.replay_in_seq==6UL );
}

/* Votor classifies wait-for-supermajority itself and holds the skip
   timeouts until the wait ends, so none is armed before the restart
   instant.  The three inputs (the boot slot, the shred version, and
   WFS_DONE) arrive on separate links, so the gate is a recomputed
   conjunction and every order below must release. */

#define VOTOR_WFS_TEST_BOOT_SLOT     (4UL)
#define VOTOR_WFS_TEST_SHRED_VERSION ((ushort)1234)

static void
votor_wfs_test_ctx_new( fd_votor_tile_t * ctx,
                        ulong             wfs_slot ) {
  memset( ctx, 0, sizeof(fd_votor_tile_t) );

  fd_vote_stake_weight_t stakes[ TEST_VOTER_MAX ];
  build_stakes( stakes, 3UL, 10UL );
  fd_epoch_info_t * epoch_info = test_epoch( stakes, 3UL, 1 );

  ctx->in_kind[ 0 ]    = IN_KIND_REPLAY;
  ctx->in_kind[ 1 ]    = IN_KIND_IPECHO;
  memcpy( ctx->id_key.uc, epoch_info->validators[0].id_key, sizeof(fd_pubkey_t) );
  /* Two epoch messages, as init gates on the next epoch. */
  ctx->curr_epoch_info = epoch_info;
  ctx->next_epoch_info = epoch_info;
  ctx->curr_epoch_slot = 0UL;
  ctx->ns_per_slot     = 400000000L;
  for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) ctx->reward_votes[ i ].slot = ULONG_MAX;

  /* The sentinels unprivileged_init sets, which memset does not. */
  ctx->boot_block_id       = (fd_block_id_t){ .slot = ULONG_MAX };
  ctx->conn_ahead_slot     = ULONG_MAX;
  ctx->next_leader_slot    = ULONG_MAX;
  ctx->standstill_slot     = ULONG_MAX;
  ctx->standstill_ts       = LONG_MAX;
  ctx->vote_history_fd_dir = -1;
  ctx->vote_history_fd     = -1;
  ctx->vote_history_fd_swp = -1;

  ctx->wfs_slot          = wfs_slot;
  ctx->wfs_hash_is_zero  = 0;
  ctx->wfs_shred_version = VOTOR_WFS_TEST_SHRED_VERSION;

  fd_clock_tile_init( ctx->clock );
  FD_TEST( fd_votor_loop_footprint( 64UL )<=sizeof(votor_scratch) );
  ctx->votor = fd_votor_loop_join( fd_votor_loop_new( votor_scratch, 64UL, 42UL ) );
  FD_TEST( ctx->votor );

  /* Not fd_votor_pool_from_*: the boot SLOT_COMPLETED is what calls
     that. */
  FD_TEST( fd_votor_pool_footprint( TEST_POOL_SLOT_MAX, QUIC_DGRAM_BURST )<=sizeof(pool_scratch) );
  ctx->pool = fd_votor_pool_join( fd_votor_pool_new( pool_scratch, TEST_POOL_SLOT_MAX, QUIC_DGRAM_BURST, 42UL ) );
  FD_TEST( ctx->pool );

  /* The epoch always lands before the boot slot, so both advance_epoch
     calls run uninitialized here as they do in the tile. */
  fd_votor_pool_advance_epoch( ctx->pool,  epoch_info,       0UL, 0UL );
  fd_votor_loop_advance_epoch( ctx->votor, ctx->ns_per_slot, 0UL, 0UL, epoch_info->validators[0].bls_key );
}

static void
votor_wfs_test_ctx_delete( fd_votor_tile_t * ctx ) {
  fd_votor_pool_delete( fd_votor_pool_leave( ctx->pool  ) );
  fd_votor_loop_delete( fd_votor_loop_leave( ctx->votor ) );
}

/* Delivers a SLOT_COMPLETED the way replay does, hashes derived from
   the slot so a chain can be built.  The first one is the boot slot. */

static void
votor_wfs_test_slot_completed( fd_votor_tile_t * ctx,
                               ulong             slot ) {
  static fd_replay_message_t msg;
  memset( &msg, 0, sizeof(msg) );
  msg.slot_completed.slot        = slot;
  msg.slot_completed.parent_slot = slot ? slot-1UL : 0UL;
  memset( msg.slot_completed.block_id.uc,        (int)( slot     &0xffUL), sizeof(fd_hash_t) );
  memset( msg.slot_completed.parent_block_id.uc, (int)((slot-1UL)&0xffUL), sizeof(fd_hash_t) );
  handle_replay( ctx, REPLAY_SIG_SLOT_COMPLETED, &msg );
}

static void
votor_wfs_test_ipecho( fd_votor_tile_t * ctx ) {
  after_frag( ctx, 1UL, 0UL, (ulong)VOTOR_WFS_TEST_SHRED_VERSION, 0UL, 0UL, 0UL, NULL );
}

/* WFS_DONE is filtered, not accepted, so it is never gated on the
   epoch and never backpressures replay_slot. */

static void
votor_wfs_test_done( fd_votor_tile_t * ctx,
                     ulong             seq ) {
  FD_TEST( before_frag( ctx, 0UL, seq, REPLAY_SIG_WFS_DONE )==1 );
  FD_TEST( ctx->replay_in_seq==seq+1UL );
}

static void
test_votor_wfs_disabled( void ) {
  static fd_votor_tile_t ctx;
  votor_wfs_test_ctx_new( &ctx, 0UL ); /* no WFS slot configured */

  votor_wfs_test_slot_completed( &ctx, VOTOR_WFS_TEST_BOOT_SLOT );
  FD_TEST( !ctx.init ); /* no shred version yet */
  votor_wfs_test_ipecho( &ctx );
  FD_TEST( ctx.init );
  FD_TEST( fd_votor_loop_next_skip_timeout( ctx.votor )!=LONG_MAX );

  votor_wfs_test_ctx_delete( &ctx );
}

static void
test_votor_wfs_shred_version_is_config( void ) {
  static fd_votor_tile_t ctx;
  votor_wfs_test_ctx_new( &ctx, VOTOR_WFS_TEST_BOOT_SLOT );
  ctx.wfs_shred_version = (ushort)0;

  votor_wfs_test_slot_completed( &ctx, VOTOR_WFS_TEST_BOOT_SLOT );
  votor_wfs_test_ipecho( &ctx );
  FD_TEST( ctx.shred_version==VOTOR_WFS_TEST_SHRED_VERSION );
  FD_TEST( !ctx.wfs_signalled && wfs_is_ready( &ctx ) && ctx.init );

  votor_wfs_test_ctx_delete( &ctx );
}

static void
test_votor_wfs_match_signal_last( void ) {
  static fd_votor_tile_t ctx;
  votor_wfs_test_ctx_new( &ctx, VOTOR_WFS_TEST_BOOT_SLOT );

  votor_wfs_test_slot_completed( &ctx, VOTOR_WFS_TEST_BOOT_SLOT );
  votor_wfs_test_ipecho( &ctx );
  FD_TEST( !wfs_is_ready( &ctx ) && !ctx.init );
  FD_TEST( fd_votor_loop_next_skip_timeout( ctx.votor )==LONG_MAX ); /* nothing armed */

  /* A held votor is initialized, so the gate above
     fd_votor_loop_process_replay is the only thing stopping it voting
     on a block that arrives now. */
  votor_wfs_test_slot_completed( &ctx, VOTOR_WFS_TEST_BOOT_SLOT+1UL );
  FD_TEST( !fd_votor_loop_metrics( ctx.votor ).vote_events_cnt );
  FD_TEST( fd_votor_loop_next_skip_timeout( ctx.votor )==LONG_MAX );

  long before = fd_clock_tile_now( ctx.clock );
  votor_wfs_test_done( &ctx, 7UL );
  FD_TEST( ctx.wfs_signalled && wfs_is_ready( &ctx ) && ctx.init );
  long armed = fd_votor_loop_next_skip_timeout( ctx.votor );
  FD_TEST( armed>=before+FD_VOTOR_DELTA_TIMEOUT_NS+ctx.ns_per_slot );

  /* A repeat WFS_DONE must not re-arm. */
  votor_wfs_test_done( &ctx, 8UL );
  FD_TEST( fd_votor_loop_next_skip_timeout( ctx.votor )==armed );

  votor_wfs_test_ctx_delete( &ctx );
}

/* Every arrival order of the three gate inputs releases, and none of
   them releases early. */

static void
test_votor_wfs_match_all_orders( void ) {
  enum { BOOT, IPECHO, DONE };
  int const orders[ 6 ][ 3 ] = {
    { BOOT,   IPECHO, DONE   }, { BOOT,   DONE,   IPECHO },
    { IPECHO, BOOT,   DONE   }, { IPECHO, DONE,   BOOT   },
    { DONE,   BOOT,   IPECHO }, { DONE,   IPECHO, BOOT   }
  };

  static fd_votor_tile_t ctx;
  for( ulong o=0UL; o<6UL; o++ ) {
    votor_wfs_test_ctx_new( &ctx, VOTOR_WFS_TEST_BOOT_SLOT );
    for( ulong i=0UL; i<3UL; i++ ) {
      FD_TEST( !ctx.init );
      switch( orders[ o ][ i ] ) {
        case BOOT:   votor_wfs_test_slot_completed( &ctx, VOTOR_WFS_TEST_BOOT_SLOT ); break;
        case IPECHO: votor_wfs_test_ipecho( &ctx );                                   break;
        case DONE:   votor_wfs_test_done( &ctx, i );                                  break;
        default:     FD_LOG_CRIT(( "unreachable" ));
      }
    }
    FD_TEST( wfs_is_ready( &ctx ) && ctx.init );
    FD_TEST( fd_votor_loop_next_skip_timeout( ctx.votor )!=LONG_MAX );
    votor_wfs_test_ctx_delete( &ctx );
  }
}

/* NOOP: the boot slot is past the restart slot, so there is nothing to
   wait for and no WFS_DONE will ever arrive. */

static void
test_votor_wfs_noop( void ) {
  static fd_votor_tile_t ctx;
  votor_wfs_test_ctx_new( &ctx, VOTOR_WFS_TEST_BOOT_SLOT-1UL );

  votor_wfs_test_slot_completed( &ctx, VOTOR_WFS_TEST_BOOT_SLOT );
  votor_wfs_test_ipecho( &ctx );
  FD_TEST( !ctx.wfs_signalled && wfs_is_ready( &ctx ) && ctx.init );

  votor_wfs_test_ctx_delete( &ctx );
}

/* ERROR: the boot slot is behind the restart slot.  Replay owns that
   fatal, so votor just holds. */

static void
test_votor_wfs_error_holds( void ) {
  static fd_votor_tile_t ctx;
  votor_wfs_test_ctx_new( &ctx, VOTOR_WFS_TEST_BOOT_SLOT+1UL );

  votor_wfs_test_slot_completed( &ctx, VOTOR_WFS_TEST_BOOT_SLOT );
  votor_wfs_test_ipecho( &ctx );
  FD_TEST( !wfs_is_ready( &ctx ) && !ctx.init );
  FD_TEST( fd_votor_loop_next_skip_timeout( ctx.votor )==LONG_MAX );

  votor_wfs_test_ctx_delete( &ctx );
}

/* WFS_DONE arriving before any epoch must still be consumed, not
   retried: returning -1 here would backpressure replay_slot on
   replay_epoch. */

static void
test_votor_wfs_done_before_epoch( void ) {
  static fd_votor_tile_t ctx;
  votor_wfs_test_ctx_new( &ctx, VOTOR_WFS_TEST_BOOT_SLOT );
  ctx.curr_epoch_info = NULL;

  votor_wfs_test_done( &ctx, 2UL );
  FD_TEST( ctx.wfs_signalled && !ctx.init );

  votor_wfs_test_ctx_delete( &ctx );
}

static void
test_votor_wfs_keyswitch_during_wait( void ) {
  static fd_votor_tile_t ctx;
  static uchar           peers_mem        [ 1UL<<20 ] __attribute__((aligned(128)));
  static uchar           contact_infos_mem[ 1UL<<22 ] __attribute__((aligned(128)));
  static uchar           mleaders_mem[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
  static fd_keyswitch_t  av_keyswitch_mem[1];
  static fd_aio_t        aio_mem[1];
  static auth_vtr_t      auth_vtr_mem[ 1UL<<AUTH_VTR_LG_SLOT_CNT ];

  /* A boot slot that is the last of its window, which is what makes
     fd_votor_pool_from_snapshot queue a ParentReady. */
  ulong boot_slot = FD_VOTOR_SLOTS_PER_WINDOW-1UL;
  votor_wfs_test_ctx_new( &ctx, boot_slot );

  uchar bls_keys[1][ FD_BLS_PUB_COMPRESSED_SZ ];
  memcpy( bls_keys[0], ctx.curr_epoch_info->validators[0].bls_key, FD_BLS_PUB_COMPRESSED_SZ );
  init_keys( &ctx, auth_vtr_mem, bls_keys, 1UL );
  ctx.auth_vtr_path_cnt = 0UL;
  bls_pubkey_client_init( ctx.keyguard_client, bls_keys, 1UL );

  ctx.mleaders      = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders_mem      ) );
  ctx.peers         = peers_join        ( peers_new( peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
  ctx.contact_infos = contact_infos_join( contact_infos_new( contact_infos_mem, CONTACT_INFOS_LG_SLOT_CNT, 42UL ) );
  FD_TEST( ctx.mleaders && ctx.peers && ctx.contact_infos );

  fd_aio_t * aio = fd_aio_join( fd_aio_new( aio_mem, NULL, drop_aio_send ) );
  FD_TEST( aio );
  ctx.quic_client = test_quic( quic_client_scratch, sizeof(quic_client_scratch), FD_QUIC_ROLE_CLIENT, &ctx, aio );
  ctx.quic_server = test_quic( quic_server_scratch, sizeof(quic_server_scratch), FD_QUIC_ROLE_SERVER, &ctx, aio );

  ctx.auth_vtr_keyswitch = fd_keyswitch_join( fd_keyswitch_new( av_keyswitch_mem, FD_KEYSWITCH_STATE_UNLOCKED ) );
  ctx.id_keyswitch       = fd_keyswitch_join( fd_keyswitch_new( id_keyswitch_mem, FD_KEYSWITCH_STATE_LOCKED   ) );
  FD_TEST( ctx.auth_vtr_keyswitch && ctx.id_keyswitch );

  votor_wfs_test_slot_completed( &ctx, boot_slot );
  votor_wfs_test_ipecho( &ctx );
  FD_TEST( !ctx.init );
  FD_TEST( fd_votor_pool_metrics( ctx.pool ).pool_events_cnt==1UL ); /* undrainable while held */

  fd_pubkey_t new_id; memset( new_id.uc, 7, sizeof(fd_pubkey_t) );
  memcpy( ctx.id_keyswitch->bytes, new_id.uc, sizeof(fd_pubkey_t) );
  FD_STORE( ulong, ctx.id_keyswitch->bytes+32UL, 0UL );
  ctx.id_keyswitch->param = ctx.replay_in_seq;
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );

  during_housekeeping( &ctx );
  FD_TEST( ctx.id_keyswitch->state==FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( fd_pubkey_eq( &ctx.id_key, &new_id ) );

  /* Signing resumes without waiting for the supermajority. */
  FD_TEST( ctx.keyswitch_state==FD_KEYSWITCH_STATE_COMPLETED );
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_UNHALT_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( ctx.id_keyswitch->state==FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( ctx.keyswitch_state==FD_KEYSWITCH_STATE_UNLOCKED );

  /* The queued event is still there, and drains once the wait ends. */
  FD_TEST( fd_votor_pool_metrics( ctx.pool ).pool_events_cnt==1UL );
  votor_wfs_test_done( &ctx, 1UL );
  FD_TEST( ctx.init );

  votor_wfs_test_ctx_delete( &ctx );
}

static uchar reward_out_mem   [ 1UL<<20 ] __attribute__((aligned(FD_CHUNK_ALIGN)));
static uchar reward_mcache_mem[ FD_MCACHE_FOOTPRINT( 128UL, 0UL ) ] __attribute__((aligned(FD_MCACHE_ALIGN)));
/* reward_out_mem is a plain buffer, not a dcache: the last chunk a
   message of sizeof(fd_votor_msg_t) may start at */
#define REWARD_OUT_WMARK ( ( sizeof(reward_out_mem) - fd_ulong_align_up( sizeof(fd_votor_msg_t), 2UL*FD_CHUNK_SZ ) ) >> FD_CHUNK_LG_SZ )

static void
test_votor_wfs_parent_ready_survives_wait( void ) {
  static fd_votor_tile_t ctx;
  static uchar           peers_mem        [ 1UL<<20 ] __attribute__((aligned(128)));
  static uchar           contact_infos_mem[ 1UL<<22 ] __attribute__((aligned(128)));
  static fd_aio_t        aio_mem[1];
  static uchar           reconn_mem[ 1UL<<19 ] __attribute__((aligned(128)));
  static uchar           mleaders_mem2[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));

  ulong boot_slot = FD_VOTOR_SLOTS_PER_WINDOW-1UL; /* ends its window */
  votor_wfs_test_ctx_new( &ctx, boot_slot );

  ctx.peers         = peers_join        ( peers_new( peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
  ctx.contact_infos = contact_infos_join( contact_infos_new( contact_infos_mem, CONTACT_INFOS_LG_SLOT_CNT, 42UL ) );
  ctx.mleaders      = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders_mem2 ) );
  FD_TEST( ctx.mleaders );
  FD_TEST( reconn_prq_footprint( RECONN_MAX )<=sizeof(reconn_mem) );
  ctx.reconn_prq    = reconn_prq_join   ( reconn_prq_new   ( reconn_mem, RECONN_MAX ) );
  FD_TEST( ctx.peers && ctx.contact_infos && ctx.reconn_prq );

  fd_aio_t * aio = fd_aio_join( fd_aio_new( aio_mem, NULL, drop_aio_send ) );
  FD_TEST( aio );
  ctx.quic_client = test_quic( quic_client_scratch, sizeof(quic_client_scratch), FD_QUIC_ROLE_CLIENT, &ctx, aio );
  ctx.quic_server = test_quic( quic_server_scratch, sizeof(quic_server_scratch), FD_QUIC_ROLE_SERVER, &ctx, aio );

  votor_wfs_test_slot_completed( &ctx, boot_slot );
  votor_wfs_test_ipecho( &ctx );
  FD_TEST( !ctx.init );
  FD_TEST( fd_votor_pool_metrics( ctx.pool ).pool_events_cnt==1UL );

  /* The drain is below the !ctx->init return, so it does not run. */
  int charge_busy = 0;
  int poll_in;
  after_credit( &ctx, NULL, &poll_in, &charge_busy );
  FD_TEST( fd_votor_pool_metrics( ctx.pool ).pool_events_cnt==1UL );
  FD_TEST( ctx.highest_parent_ready_slot==0UL );

  votor_wfs_test_done( &ctx, 1UL );
  FD_TEST( ctx.init );

  /* Delivering it publishes PARENT_READY, so replay can drop a LEADER
     it still holds for an earlier window. */
  fd_frag_meta_t * mcache = fd_mcache_join( fd_mcache_new( reward_mcache_mem, 128UL, 0UL, 0UL ) );
  FD_TEST( mcache );
  ctx.votor_out_mem    = reward_out_mem;
  ctx.votor_out_chunk0 = 0UL;
  ctx.votor_out_chunk  = 0UL;
  ctx.votor_out_wmark  = REWARD_OUT_WMARK;
  fd_frag_meta_t *  mcaches[1]      = { mcache };
  ulong             seqs[1]         = { 0UL };
  ulong             depths[1]       = { 128UL };
  ulong             cr_avail[1]     = { ULONG_MAX };
  ulong             min_cr_avail[1] = { ULONG_MAX };
  int               reliable[1]     = { 0 };
  fd_stem_context_t stem[1]         = {{ .mcaches = mcaches, .seqs = seqs, .depths = depths, .cr_avail = cr_avail, .min_cr_avail = min_cr_avail, .out_reliable = reliable }};
  after_credit( &ctx, stem, &poll_in, &charge_busy );
  FD_TEST( !fd_votor_pool_metrics( ctx.pool ).pool_events_cnt );
  FD_TEST( ctx.highest_parent_ready_slot==boot_slot+1UL );
  fd_frag_meta_t const * meta = mcache + fd_mcache_line_idx( seqs[ 0 ]-1UL, 128UL );
  FD_TEST( meta->sig==FD_VOTOR_SIG_PARENT_READY );
  FD_TEST( ((fd_votor_msg_t const *)fd_chunk_to_laddr_const( ctx.votor_out_mem, meta->chunk ))->parent_ready.slot==boot_slot+1UL );


  votor_wfs_test_ctx_delete( &ctx );
}

static void
test_votor_wfs_standstill_from_resume( int ipecho_first ) {
  static fd_votor_tile_t ctx;
  static uchar           peers_mem        [ 1UL<<20 ] __attribute__((aligned(128)));
  static uchar           contact_infos_mem[ 1UL<<22 ] __attribute__((aligned(128)));
  static uchar           reconn_mem[ 1UL<<19 ] __attribute__((aligned(128)));
  static uchar           mleaders_mem[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
  static fd_aio_t        aio_mem[1];

  votor_wfs_test_ctx_new( &ctx, VOTOR_WFS_TEST_BOOT_SLOT );

  ctx.peers         = peers_join        ( peers_new( peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
  ctx.contact_infos = contact_infos_join( contact_infos_new( contact_infos_mem, CONTACT_INFOS_LG_SLOT_CNT, 42UL ) );
  ctx.mleaders      = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders_mem ) );
  FD_TEST( reconn_prq_footprint( RECONN_MAX )<=sizeof(reconn_mem) );
  ctx.reconn_prq    = reconn_prq_join   ( reconn_prq_new   ( reconn_mem, RECONN_MAX ) );
  FD_TEST( ctx.peers && ctx.contact_infos && ctx.mleaders && ctx.reconn_prq );
  fd_votor_pool_standstill_iter_init( ctx.standstill_iter, ctx.pool );
  peer_t * self = peers_insert( ctx.peers, ctx.id_key ); /* staked, unstaked never arms the standstill */
  memset( self->rx_conn, 0, sizeof(self->rx_conn) );
  self->prev_rank = USHORT_MAX;
  self->curr_rank = 0;
  self->next_rank = 0;
  self->tx_conn   = NULL;

  fd_aio_t * aio = fd_aio_join( fd_aio_new( aio_mem, NULL, drop_aio_send ) );
  FD_TEST( aio );
  ctx.quic_client = test_quic( quic_client_scratch, sizeof(quic_client_scratch), FD_QUIC_ROLE_CLIENT, &ctx, aio );
  ctx.quic_server = test_quic( quic_server_scratch, sizeof(quic_server_scratch), FD_QUIC_ROLE_SERVER, &ctx, aio );

  long boot = fd_clock_tile_now( ctx.clock );
  votor_wfs_test_slot_completed( &ctx, VOTOR_WFS_TEST_BOOT_SLOT );
  if( ipecho_first ) votor_wfs_test_ipecho( &ctx );
  FD_TEST( !ctx.init );

  /* A pass while held must not arm it. */
  int held_busy = 0;
  int held_poll_in;
  after_credit( &ctx, NULL, &held_poll_in, &held_busy );
  FD_TEST( ctx.standstill_ts==LONG_MAX );

  long resume = boot+2L*FD_VOTOR_DELTA_STANDSTILL_NS;
  fd_clock_tile_set( ctx.clock, resume );
  votor_wfs_test_done( &ctx, 1UL );
  if( !ipecho_first ) votor_wfs_test_ipecho( &ctx );
  FD_TEST( ctx.init );
  FD_TEST( ctx.standstill_ts==LONG_MAX );

  /* Bounded both ways: LONG_MAX if never armed, and the 1 s cycle if
     armed at boot, due on entry and already fired. */
  int charge_busy = 0;
  int poll_in;
  after_credit( &ctx, NULL, &poll_in, &charge_busy );
  FD_TEST( ctx.standstill_ts>=resume+FD_VOTOR_DELTA_STANDSTILL_NS && ctx.standstill_ts<=fd_clock_tile_now( ctx.clock )+FD_VOTOR_DELTA_STANDSTILL_NS );

  votor_wfs_test_ctx_delete( &ctx );
}

#undef VOTOR_WFS_TEST_BOOT_SLOT
#undef VOTOR_WFS_TEST_SHRED_VERSION

/* During set-identity votor halts right after replay.  It keeps voting
   until it has consumed replay_slot through the seq replay switched at,
   then stops voting, lets the votes it already signed go out under the
   old identity, takes the new identity and drops the old identity's
   connections.  On resume it votes as the new identity's rank and
   redials its peers. */

static void
test_id_keyswitch( void ) {
  static fd_votor_tile_t ctx;
  static auth_vtr_t      auth_vtr_mem     [ 1UL<<AUTH_VTR_LG_SLOT_CNT      ];
  static uchar           peers_mem        [ 1UL<<20 ] __attribute__((aligned(128)));
  static uchar           contact_infos_mem[ 1UL<<22 ] __attribute__((aligned(128)));
  static uchar           mleaders_mem[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
  static fd_keyswitch_t  av_keyswitch_mem[1];
  static fd_aio_t        aio_mem[1];

  /* We switch from rank 0 to rank 1, and peer with rank 2. */

  fd_vote_stake_weight_t stakes[ TEST_VOTER_MAX ];
  build_stakes( stakes, 3UL, 10UL );
  fd_epoch_info_t * epoch_info = test_epoch( stakes, 3UL, 1 );
  fd_pubkey_t old_id;  memcpy( old_id.uc,  epoch_info->validators[0].id_key, sizeof(fd_pubkey_t) );
  fd_pubkey_t new_id;  memcpy( new_id.uc,  epoch_info->validators[1].id_key, sizeof(fd_pubkey_t) );
  fd_pubkey_t peer_id; memcpy( peer_id.uc, epoch_info->validators[2].id_key, sizeof(fd_pubkey_t) );
  ctx.id_key          = old_id;
  ctx.curr_epoch_info = epoch_info;
  ctx.curr_epoch_slot = 0UL;

  uchar bls_keys[2][ FD_BLS_PUB_COMPRESSED_SZ ];
  memcpy( bls_keys[0], epoch_info->validators[0].bls_key, FD_BLS_PUB_COMPRESSED_SZ );
  memcpy( bls_keys[1], epoch_info->validators[1].bls_key, FD_BLS_PUB_COMPRESSED_SZ );
  init_keys( &ctx, auth_vtr_mem, bls_keys, 1UL ); /* the old identity's key */
  ctx.auth_vtr_path_cnt = 0UL;
  bls_pubkey_client_init( ctx.keyguard_client, bls_keys, 2UL ); /* any bytes sign the old identity's vote history, then the new identity's key, asked on resume */
  ctx.keyguard_client->response_mtu = FD_CHUNK_SZ;              /* the 64 byte signature */
  ctx.auth_vtr_keyswitch = fd_keyswitch_join( fd_keyswitch_new( av_keyswitch_mem, FD_KEYSWITCH_STATE_UNLOCKED ) );
  ctx.id_keyswitch       = fd_keyswitch_join( fd_keyswitch_new( id_keyswitch_mem, FD_KEYSWITCH_STATE_LOCKED   ) );
  FD_TEST( ctx.auth_vtr_keyswitch && ctx.id_keyswitch );
  fd_clock_tile_init( ctx.clock );

  ctx.votor = fd_votor_loop_join( fd_votor_loop_new( votor_scratch, 64UL, 42UL ) );
  FD_TEST( ctx.votor );
  fd_votor_loop_init             ( ctx.votor, &(fd_block_id_t){ .slot = 0UL }, 0L, 400000000L, (ushort)1, capture_sign_bls, NULL );
  fd_votor_loop_arm_skip_timeouts( ctx.votor, 0L );
  fd_votor_loop_advance_epoch    ( ctx.votor, 400000000L, 0UL, 0UL, bls_keys[0] );
  ctx.init = 1; /* hand-inited above, so the pool event queue drains */
  ctx.shred_version = 1;
  ctx.pool = test_pool( epoch_info, 0UL );
  fd_block_id_t root = { .slot = 0UL };
  fd_block_id_t b1   = { .slot = 1UL }; memset( &b1.hash, 1, sizeof(fd_block_hash_t) );
  FD_TEST( fd_votor_pool_add_block( ctx.pool, &b1, &root, ctx.scratch.bad )==FD_VOTOR_POOL_SUCCESS );

  ctx.mleaders      = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders_mem ) );
  ctx.peers         = peers_join        ( peers_new( peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
  ctx.contact_infos = contact_infos_join( contact_infos_new( contact_infos_mem, CONTACT_INFOS_LG_SLOT_CNT, 42UL ) );
  FD_TEST( ctx.mleaders && ctx.peers && ctx.contact_infos );

  /* The new identity leads every slot, and the window at slot 4 is
     already in progress. */

  static uchar stake_msg_mem[ FD_STAKE_CI_STAKE_MSG_HEADER_SZ+FD_STAKE_CI_STAKE_MSG_RECORD_SZ ] __attribute__((aligned(8)));
  fd_stake_weight_msg_t * stake_msg = fd_type_pun( stake_msg_mem );
  *stake_msg = (fd_stake_weight_msg_t){ .epoch = 0UL, .staked_vote_cnt = 1UL, .start_slot = 0UL, .slot_cnt = 64UL };
  *(fd_vote_stake_weight_t *)fd_type_pun( stake_msg+1 ) = (fd_vote_stake_weight_t){ .vote_key = new_id, .id_key = new_id, .stake = 10UL };
  fd_multi_epoch_leaders_stake_msg_init( ctx.mleaders, stake_msg );
  fd_multi_epoch_leaders_stake_msg_fini( ctx.mleaders );
  ctx.highest_parent_ready_slot = 4UL;
  fd_aio_t * aio = fd_aio_join( fd_aio_new( aio_mem, NULL, drop_aio_send ) );
  FD_TEST( aio );
  ctx.quic_client = test_quic( quic_client_scratch, sizeof(quic_client_scratch), FD_QUIC_ROLE_CLIENT, &ctx, aio );
  ctx.quic_server = test_quic( quic_server_scratch, sizeof(quic_server_scratch), FD_QUIC_ROLE_SERVER, &ctx, aio );
  ctx.src_ip_addr             = FD_IP4_ADDR( 127, 0, 0, 1 );
  ctx.client_udp_port = (ushort)9000;

  /* Votor dials only while its identity is ranked, so both identities
     are peers at their ranks. */

  fd_pubkey_t const ids[3] = { old_id, new_id, peer_id };
  peer_t *          peer   = NULL;
  for( ulong i=0UL; i<3UL; i++ ) {
    peer = peers_insert( ctx.peers, ids[ i ] );
    peer->prev_rank = USHORT_MAX;
    peer->curr_rank = (ushort)i;
    peer->next_rank = USHORT_MAX;
    peer->tx_conn   = NULL;
    memset( peer->rx_conn, 0, sizeof(peer->rx_conn) );
    peer->ban_ts    = 0L;
  }
  contact_info_t * ci = contact_infos_insert( ctx.contact_infos, peer_id );
  ci->ip4  = FD_IP4_ADDR( 127, 0, 0, 2 );
  ci->port = (ushort)9001;
  for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) ctx.reward_votes[ i ].slot = ULONG_MAX;
  for( ulong slot=0UL; slot<peers_slot_cnt( ctx.peers ); slot++ ) {
    peer_t * peer = &ctx.peers[ slot ];
    if( FD_LIKELY( peers_key_inval( peer->id_key ) ) ) continue;
    contact_info_t const * ci = contact_infos_query( ctx.contact_infos, peer->id_key, NULL );
    if( FD_LIKELY( ci ) ) quic_client_connect( &ctx, peer, ci, fd_clock_tile_now( ctx.clock ) );
  }
  fd_quic_conn_t * old_conn = peer->tx_conn;
  FD_TEST( old_conn );
  ctx.reward_votes[ 1UL ].slot = 1UL;

  /* The peer's established inbound conn survives the switch, since it
     identifies the peer, not us.  Inbound conns still in a handshake
     state are not rx_conns until they go active, and would complete as
     the old identity. */

  fd_quic_get_state( ctx.quic_server )->now = fd_clock_tile_now( ctx.clock );
  ulong             rx_conn_id  = 1UL;
  ulong             hs_conn_id  = 2UL;
  ulong             hc_conn_id  = 3UL;
  fd_quic_conn_id_t rx_peer_cid = fd_quic_conn_id_new( &rx_conn_id, 8UL );
  fd_quic_conn_id_t hs_peer_cid = fd_quic_conn_id_new( &hs_conn_id, 8UL );
  fd_quic_conn_id_t hc_peer_cid = fd_quic_conn_id_new( &hc_conn_id, 8UL );
  fd_quic_conn_t *  rx_conn     = fd_quic_conn_create( ctx.quic_server, rx_conn_id, &rx_peer_cid, ci->ip4, (ushort)9002, ctx.src_ip_addr, (ushort)9001, 1 );
  fd_quic_conn_t *  hs_conn     = fd_quic_conn_create( ctx.quic_server, hs_conn_id, &hs_peer_cid, ci->ip4, (ushort)9003, ctx.src_ip_addr, (ushort)9001, 1 );
  fd_quic_conn_t *  hc_conn     = fd_quic_conn_create( ctx.quic_server, hc_conn_id, &hc_peer_cid, ci->ip4, (ushort)9004, ctx.src_ip_addr, (ushort)9001, 1 );
  FD_TEST( rx_conn && hs_conn && hc_conn );
  rx_conn->state = FD_QUIC_CONN_STATE_ACTIVE;
  hc_conn->state = FD_QUIC_CONN_STATE_HANDSHAKE_COMPLETE;
  peer->rx_conn[ 0 ] = rx_conn;

  ctx.in_kind[ 0 ] = IN_KIND_NET;
  ulong net_sig = fd_disco_netmux_sig( 0U, (ushort)0, 0U, DST_PROTO_VOTOR_CLIENT, FD_NETMUX_SIG_MIN_HDR_SZ );
  FD_TEST( !before_frag( &ctx, 0UL, 0UL, net_sig ) );

  /* The old identity, which votor booted as, has its vote history
     files and the spare.  The new identity's file is already there. */

  char dir[] = "/tmp/test_id_keyswitch_XXXXXX";
  FD_TEST( mkdtemp( dir ) );
  ctx.vote_history_fd_dir = open( dir, O_RDONLY|O_DIRECTORY );
  FD_TEST( -1!=ctx.vote_history_fd_dir );
  FD_BASE58_ENCODE_32_BYTES( old_id.uc, old_b58 );
  FD_BASE58_ENCODE_32_BYTES( new_id.uc, new_b58 );
  char old_bin[ PATH_MAX ];
  char old_swp[ PATH_MAX ];
  char old_bak[ PATH_MAX ];
  char new_bin[ PATH_MAX ];
  char new_swp[ PATH_MAX ];
  char new_bak[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( old_bin, PATH_MAX, NULL, "vote_history-%s.bin", old_b58 ) );
  FD_TEST( fd_cstr_printf_check( old_swp, PATH_MAX, NULL, "%s.swp", old_bin ) );
  FD_TEST( fd_cstr_printf_check( old_bak, PATH_MAX, NULL, "%s.bak", old_bin ) );
  FD_TEST( fd_cstr_printf_check( new_bin, PATH_MAX, NULL, "vote_history-%s.bin", new_b58 ) );
  FD_TEST( fd_cstr_printf_check( new_swp, PATH_MAX, NULL, "%s.swp", new_bin ) );
  FD_TEST( fd_cstr_printf_check( new_bak, PATH_MAX, NULL, "%s.bak", new_bin ) );
  ctx.id_key_bak          = old_id;
  ctx.vote_history_fd_swp = openat( ctx.vote_history_fd_dir, old_swp, O_WRONLY|O_CREAT, 0644 );
  ctx.vote_history_fd     = openat( ctx.vote_history_fd_dir, old_bin, O_WRONLY|O_CREAT, 0644 );
  ctx.vote_history_fd_bak = openat( ctx.vote_history_fd_dir, old_bak, O_WRONLY|O_CREAT, 0644 );
  FD_TEST( -1!=ctx.vote_history_fd_swp && -1!=ctx.vote_history_fd && -1!=ctx.vote_history_fd_bak );
  FD_TEST( 4L==write( ctx.vote_history_fd_bak, "junk", 4UL ) );
  int new_fd = openat( ctx.vote_history_fd_dir, new_bin, O_WRONLY|O_CREAT, 0644 );
  FD_TEST( -1!=new_fd && 4L==write( new_fd, "copy", 4UL ) && !close( new_fd ) );

  /* A vote signed as the old identity is waiting to go out. */

  fd_block_info_t block = {0};
  memcpy( &block.hash, &b1.hash, sizeof(fd_block_hash_t) );
  fd_votor_loop_process_replay( ctx.votor, 1UL, &block );
  FD_TEST( fd_votor_loop_metrics( ctx.votor ).vote_events_cnt==1UL );

  memcpy( ctx.id_keyswitch->bytes, new_id.uc, sizeof(fd_pubkey_t) );
  FD_STORE( ulong, ctx.id_keyswitch->bytes+40UL, 7UL );
  FD_STORE( ulong, ctx.id_keyswitch->bytes+32UL, 4UL ); /* the vote history file's vote_history_slot */
  ctx.id_keyswitch->param = 8UL;
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );

  /* Replay switched at seq 8, so votor keeps voting as the old identity
     until it has consumed replay_slot through seq 7. */

  ctx.in_kind[ 1 ] = IN_KIND_REPLAY;
  FD_TEST( !before_frag( &ctx, 1UL, 6UL, REPLAY_SIG_SLOT_COMPLETED ) );
  during_housekeeping( &ctx );
  FD_TEST( ctx.id_keyswitch->state==FD_KEYSWITCH_STATE_SWITCH_PENDING && ctx.keyswitch_state==FD_KEYSWITCH_STATE_UNLOCKED );
  FD_TEST( !before_frag( &ctx, 0UL, 0UL, net_sig ) );
  FD_TEST( before_frag( &ctx, 1UL, 7UL, REPLAY_SIG_ROOT_ADVANCED ) );

  during_housekeeping( &ctx );
  FD_TEST( ctx.id_keyswitch->state==FD_KEYSWITCH_STATE_SWITCH_PENDING );
  FD_TEST( fd_pubkey_eq( &ctx.id_key, &old_id ) && peer->tx_conn==old_conn );
  FD_TEST( before_frag( &ctx, 0UL, 0UL, net_sig ) );

  /* Halted, the tile signs nothing more, so block 2's vote carries the
     identity signature the send path drops, and the queued vote goes
     out. */

  fd_bls_sig_t halted_sig;
  sign_vote( &ctx, &halted_sig, bls_keys[0], NULL, 0UL );
  FD_TEST( fd_bls_sig_is_inf( &halted_sig ) );

  block = (fd_block_info_t){0};
  block.parent = b1;
  memset( &block.hash, 2, sizeof(fd_block_hash_t) );
  fd_votor_loop_process_replay( ctx.votor, 2UL, &block );
  fd_vote_t vote;
  uchar     reason;
  FD_TEST( fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) );
  FD_TEST( fd_vote_slot( &vote )==1UL && fd_vote_rank( &vote )==0UL );
  FD_TEST( fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) && fd_vote_slot( &vote )==2UL );
  FD_TEST( !fd_votor_loop_metrics( ctx.votor ).vote_events_cnt );

  /* The other voters skip slot 1, which the old identity notarized, so
     the pool queues a safe-to-skip decided with the old rank.  Votor
     must handle it while it has no key, or the new identity would skip
     the rest of the window on the old identity's behalf. */

  fd_bls_sec_t secs[3];
  for( ulong rank=0UL; rank<3UL; rank++ ) voter_sec( &secs[ rank ], 2UL-rank ); /* ranked by descending stake */
  fd_vote_t pool_votes[3] = {
    fd_vote_construct_notar( sec_sign_bls, &secs[0], epoch_info->validators[0].bls_key, 1UL, &b1.hash, (ushort)0, (ushort)1 ),
    fd_vote_construct_skip ( sec_sign_bls, &secs[1], epoch_info->validators[1].bls_key, 1UL,           (ushort)1, (ushort)1 ),
    fd_vote_construct_skip ( sec_sign_bls, &secs[2], epoch_info->validators[2].bls_key, 1UL,           (ushort)2, (ushort)1 )
  };
  uchar quorum_reached;
  for( ulong i=0UL; i<3UL; i++ ) {
    FD_TEST( fd_votor_pool_add_vote( ctx.pool, &pool_votes[ i ], 0, ctx.scratch.bad, &quorum_reached )==FD_VOTOR_POOL_SUCCESS );
    FD_TEST( fd_bls_set_is_null( ctx.scratch.bad ) );
  }

  during_housekeeping( &ctx );
  FD_TEST( ctx.id_keyswitch->state==FD_KEYSWITCH_STATE_SWITCH_PENDING );
  FD_TEST( fd_pubkey_eq( &ctx.id_key, &old_id ) );

  fd_votor_pool_event_t pool_event;
  int                   safe_to_skip = 0;
  while( fd_votor_pool_poll_pool_event( ctx.pool, &pool_event ) ) {
    safe_to_skip |= pool_event.kind==FD_VOTOR_POOL_EVENT_SAFE_TO_SKIP && pool_event.safe_to_skip==1UL;
    fd_votor_loop_handle_pool_event( ctx.votor, &pool_event, 0L );
  }
  FD_TEST( safe_to_skip );
  while( fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) ); /* unsigned while halted, the send path drops them */
  FD_TEST( !fd_votor_loop_metrics( ctx.votor ).vote_events_cnt );

  during_housekeeping( &ctx );
  FD_TEST( ctx.id_keyswitch->state==FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( fd_pubkey_eq( &ctx.id_key, &new_id ) );
  FD_TEST( ctx.vote_history_slot==4UL );
  FD_TEST( ctx.failover_epoch==7UL );
  FD_TEST( ctx.next_leader_slot==8UL );
  FD_TEST( !memcmp( ctx.quic_client->config.identity_public_key, new_id.uc, sizeof(fd_pubkey_t) ) );
  FD_TEST( !memcmp( ctx.quic_server->config.identity_public_key, new_id.uc, sizeof(fd_pubkey_t) ) );
  FD_TEST( !peer->tx_conn && peer->rx_conn[ 0 ]==rx_conn && ctx.reward_votes[ 1UL ].slot==ULONG_MAX );
  FD_TEST( rx_conn->state==FD_QUIC_CONN_STATE_ACTIVE );
  FD_TEST( hs_conn->state==FD_QUIC_CONN_STATE_CLOSE_PENDING && hc_conn->state==FD_QUIC_CONN_STATE_CLOSE_PENDING );
  FD_TEST( before_frag( &ctx, 0UL, 0UL, net_sig ) );

  /* The old identity's file was written once, at the switch, and saved
     as its .bak.  The new identity has the spare, untouched, as its staging
     file and no file until unhalt writes one, and its file already
     there was moved to its .bak.  The floor from the switch is part of
     what votor voted. */

  uchar head[ FD_VOTE_HISTORY_SERDE_DATA_OFF+32UL ];
  int   head_fd = openat( ctx.vote_history_fd_dir, old_bak, O_RDONLY );
  FD_TEST( -1!=head_fd && read( head_fd, head, sizeof(head) )==(long)sizeof(head) && !close( head_fd ) );
  FD_TEST( fd_memeq( head+FD_VOTE_HISTORY_SERDE_DATA_OFF, old_id.uc, 32UL ) );
  struct stat st;
  FD_TEST( -1==faccessat( ctx.vote_history_fd_dir, old_bin, F_OK, 0 ) && -1==faccessat( ctx.vote_history_fd_dir, new_bin, F_OK, 0 ) );
  FD_TEST( !fstatat( ctx.vote_history_fd_dir, new_swp, &st, 0 ) && st.st_size==4L );
  FD_TEST( !fstatat( ctx.vote_history_fd_dir, new_bak, &st, 0 ) && st.st_size==4L );
  FD_TEST( !faccessat( ctx.vote_history_fd_dir, old_swp, F_OK, 0 ) );
  FD_TEST( fd_pubkey_eq( &ctx.id_key_bak, &old_id ) && ctx.keyswitch_state==FD_KEYSWITCH_STATE_COMPLETED && ctx.highest_vote_or_lead_slot>=3UL );
  char const * files[] = { old_bak, old_swp, new_swp, new_bak };
  for( ulong i=0UL; i<4UL; i++ ) FD_TEST( !unlinkat( ctx.vote_history_fd_dir, files[ i ], 0 ) );
  FD_TEST( !close( ctx.vote_history_fd_swp ) && !close( ctx.vote_history_fd ) && !close( ctx.vote_history_fd_bak ) );
  FD_TEST( !close( ctx.vote_history_fd_dir ) && !rmdir( dir ) );
  ctx.vote_history_fd_dir = -1;

  /* Epoch and gossip updates still arrive while halted, but must not
     dial before the sign tile has the new key. */

  for( ulong slot=0UL; slot<peers_slot_cnt( ctx.peers ); slot++ ) {
    peer_t * peer = &ctx.peers[ slot ];
    if( FD_LIKELY( peers_key_inval( peer->id_key ) ) ) continue;
    contact_info_t const * ci = contact_infos_query( ctx.contact_infos, peer->id_key, NULL );
    if( FD_LIKELY( ci ) ) quic_client_connect( &ctx, peer, ci, fd_clock_tile_now( ctx.clock ) );
  }
  FD_TEST( !peer->tx_conn );

  /* The admin tile switches the sign tile's keys, then resumes votor,
     whose vote history still waits past the slots the old identity
     voted in. */

  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_UNHALT_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( ctx.id_keyswitch->state==FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( ctx.vote_history_slot==FD_VOTOR_SLOTS_PER_WINDOW );
  FD_TEST( !before_frag( &ctx, 0UL, 0UL, net_sig ) );
  FD_TEST( paths_idx_of( &ctx, bls_keys[1] )==ULONG_MAX && paths_idx_of( &ctx, bls_keys[0] )==(ulong)LONG_MAX );
  FD_TEST( slot_state_query( ctx.pool, 1UL )->own_rank==1UL );
  FD_TEST( peer->tx_conn && peer->tx_conn!=old_conn );
  FD_TEST( fd_pubkey_eq( fd_quic_conn_get_context( peer->tx_conn ), &peer_id ) );

  /* Votes now carry the new identity's rank and key.  Block 2 arrived
     while votor was halted, so its vote is never sent. */

  fd_block_id_t b2 = { .slot = 2UL }; memset( &b2.hash, 2, sizeof(fd_block_hash_t) );
  fd_votor_pool_event_t parent_ready = { .kind = FD_VOTOR_POOL_EVENT_PARENT_READY };
  parent_ready.parent_ready.slot     = 4UL;
  parent_ready.parent_ready.parent   = b2;
  fd_votor_loop_handle_pool_event( ctx.votor, &parent_ready, 0L );
  fd_votor_pool_event_t b2_cert = { .kind = FD_VOTOR_POOL_EVENT_CERT_CREATED, .cert_created = { .kind = FD_CERT_KIND_NOTAR_FALLBACK, .notar_fallback = { .slot = 2UL } } };
  memcpy( &b2_cert.cert_created.notar_fallback.block_hash, &b2.hash, sizeof(fd_block_hash_t) );
  fd_votor_loop_handle_pool_event( ctx.votor, &b2_cert, 0L );
  fd_votor_pool_event_t skip3 = { .kind = FD_VOTOR_POOL_EVENT_CERT_CREATED, .cert_created = { .kind = FD_CERT_KIND_SKIP, .skip = { .slot = 3UL } } };
  fd_votor_loop_handle_pool_event( ctx.votor, &skip3, 0L );
  block = (fd_block_info_t){0};
  block.parent = b2;
  memset( &block.hash, 4, sizeof(fd_block_hash_t) );
  fd_votor_loop_process_replay( ctx.votor, 4UL, &block );
  FD_TEST( fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) );
  FD_TEST( fd_vote_slot( &vote )==4UL && fd_vote_rank( &vote )==1UL );
  FD_TEST( !memcmp( last_bls_signer, bls_keys[1], FD_BLS_PUB_COMPRESSED_SZ ) );
  FD_TEST( !fd_votor_loop_metrics( ctx.votor ).vote_events_cnt );

  /* A switch whose vote history file floor is past the next window
     leads from the floor. */

  FD_STORE( ulong, ctx.id_keyswitch->bytes+32UL, 16UL );
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( ctx.id_keyswitch->state==FD_KEYSWITCH_STATE_COMPLETED && ctx.next_leader_slot==16UL );

  /* A floor in an epoch whose leader schedule is not known yet leaves
     no leader slot, and the epoch update that brings the schedule
     leads from the floor. */

  FD_STORE( ulong, ctx.id_keyswitch->bytes+32UL, 72UL ); /* epoch 1 starts at slot 64, not yet tracked */
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( ctx.id_keyswitch->state==FD_KEYSWITCH_STATE_COMPLETED && ctx.vote_history_slot==72UL && ctx.next_leader_slot==ULONG_MAX );

  static uchar epoch_msg_mem[ FD_EPOCH_INFO_MSG_HEADER_SZ+sizeof(fd_vote_stake_weight_t) ] __attribute__((aligned(8)));
  fd_epoch_info_msg_t * epoch_msg = fd_type_pun( epoch_msg_mem );
  *epoch_msg = (fd_epoch_info_msg_t){ .epoch = 1UL, .staked_vote_cnt = 1UL, .start_slot = 64UL, .slot_cnt = 64UL, .ns_per_slot = 400000000UL };
  epoch_msg->features.geo_aware_leader_schedule = FD_FEATURE_DISABLED;
  fd_vote_stake_weight_t * epoch_weight = fd_epoch_info_msg_stake_weights( epoch_msg );
  *epoch_weight = (fd_vote_stake_weight_t){ .vote_key = new_id, .id_key = new_id, .stake = 10UL }; /* the new identity still leads every slot */
  memcpy( epoch_weight->bls_key, epoch_info->validators[1].bls_key, FD_BLS_PUB_COMPRESSED_SZ );
  handle_epoch( &ctx, epoch_msg );
  FD_TEST( ctx.next_epoch_slot==64UL && fd_multi_epoch_leaders_get_next_slot( ctx.mleaders, 64UL, &new_id )==64UL );
  FD_TEST( ctx.next_leader_slot==72UL );

  /* Promote an identity that already led window 196..199. Its
     schedule arrives two epochs later. */
  ctx.failover_enabled = 1;
  fd_votor_hist_t hist = { .anchor=0UL, .last_leader_slot=196UL, .vote_bound=ULONG_MAX, .rec_cnt=1UL,
                           .rec={{ .slot=4UL, .flags=FD_VOTOR_HIST_FLAG_VOTED }} };
  uchar state[ FD_VOTOR_HIST_SER_MAX ];
  ulong state_sz;
  FD_TEST( !fd_votor_hist_ser( &hist, state, sizeof(state), &state_sz ) );
  FD_TEST( failover_adopt_hist( &ctx, &old_id, state, state_sz ).result==FD_VOTOR_ADOPT_SUCCESS );
  memcpy( ctx.id_keyswitch->bytes, old_id.uc, sizeof(fd_pubkey_t) );
  FD_STORE( ulong, ctx.id_keyswitch->bytes+32UL, 0UL );
  ctx.id_keyswitch->failover = 1UL;
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( ctx.id_keyswitch->state==FD_KEYSWITCH_STATE_COMPLETED && ctx.vote_authority && ctx.next_leader_slot==ULONG_MAX );
  FD_TEST( ctx.vote_history_slot==72UL );

  epoch_weight->vote_key = epoch_weight->id_key = old_id;
  memcpy( epoch_weight->bls_key, bls_keys[0], FD_BLS_PUB_COMPRESSED_SZ );
  epoch_msg->epoch = 2UL;
  epoch_msg->start_slot = 128UL;
  handle_epoch( &ctx, epoch_msg );
  FD_TEST( fd_multi_epoch_leaders_get_next_slot( ctx.mleaders, 128UL, &old_id )==128UL );
  FD_TEST( ctx.next_leader_slot==ULONG_MAX );
  epoch_msg->epoch = 3UL;
  epoch_msg->start_slot = 192UL;
  handle_epoch( &ctx, epoch_msg );
  FD_TEST( ctx.next_leader_slot==200UL );

  /* Switch while window 256..259 is in progress and its schedule is
     still unknown.  The late schedule assigns that window to us. */
  ctx.highest_parent_ready_slot = 256UL;
  memcpy( ctx.id_keyswitch->bytes, new_id.uc, sizeof(fd_pubkey_t) );
  ctx.id_keyswitch->failover = 0UL;
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( ctx.id_keyswitch->state==FD_KEYSWITCH_STATE_COMPLETED && ctx.next_leader_slot==ULONG_MAX );
  FD_TEST( ctx.vote_history_slot==200UL );

  epoch_weight->vote_key = epoch_weight->id_key = new_id;
  memcpy( epoch_weight->bls_key, bls_keys[1], FD_BLS_PUB_COMPRESSED_SZ );
  epoch_msg->epoch = 4UL;
  epoch_msg->start_slot = 256UL;
  handle_epoch( &ctx, epoch_msg );
  FD_TEST( fd_multi_epoch_leaders_get_next_slot( ctx.mleaders, 256UL, &new_id )==256UL );
  FD_TEST( ctx.next_leader_slot==260UL );

  /* A window that becomes ready after the switch stays eligible. */
  ctx.highest_parent_ready_slot = 260UL;
  FD_TEST( find_next_leader_slot( &ctx, 256UL )==260UL );

  fd_votor_pool_delete( fd_votor_pool_leave( ctx.pool ) );
  fd_votor_loop_delete( fd_votor_loop_leave( ctx.votor ) );
}

static void
test_sign_bls_request( void ) {
  static fd_votor_tile_t ctx;
  static auth_vtr_t      auth_vtr_mem[ 1UL<<AUTH_VTR_LG_SLOT_CNT ];
  static uchar request_mcache_mem [ FD_MCACHE_FOOTPRINT( 128UL, 0UL ) ] __attribute__((aligned(FD_MCACHE_ALIGN)));
  static uchar response_mcache_mem[ FD_MCACHE_FOOTPRINT( 128UL, 0UL ) ] __attribute__((aligned(FD_MCACHE_ALIGN)));
  static uchar request_data [ FD_VOTE_SIGNING_SER_MAX ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  static uchar response_data[ FD_BLS_SIG_SZ ] __attribute__((aligned(FD_CHUNK_ALIGN)));

  fd_keyguard_client_t * client = ctx.keyguard_client;
  client->request        = fd_mcache_join( fd_mcache_new( request_mcache_mem, 128UL, 0UL, 0UL ) );
  client->response       = fd_mcache_join( fd_mcache_new( response_mcache_mem, 128UL, 0UL, 0UL ) );
  FD_TEST( client->request && client->response );
  client->request_depth  = 128UL;
  client->response_depth = 128UL;
  client->request_mem    = (fd_wksp_t *)request_data;
  client->response_mem   = (fd_wksp_t *)response_data;
  client->request_mtu    = sizeof(request_data);
  client->response_mtu   = sizeof(response_data);

  /* The identity's key, then authorized voters 0, 1 and 2. */

  uchar bls_keys[4][ FD_BLS_PUB_COMPRESSED_SZ ];
  fd_bls_sec_t secs[4];
  fd_bls_pub_t pubs[4];
  build_bls_keys( bls_keys, secs, pubs, 4UL );
  init_keys( &ctx, auth_vtr_mem, bls_keys, 4UL );

  for( ulong i=0UL; i<4UL; i++ ) {
    ulong request_sig = FD_KEYGUARD_SIGN_TYPE_BLS;
    if( i ) request_sig |= (1UL<<32) | ((i-1UL)<<33);

    for( uchar tag=1U; tag<=5U; tag++ ) {
      uchar payload[43];
      memset( payload, 0x42, sizeof(payload) );
      payload[0] = tag;
      ulong payload_sz = ( tag==1U || tag==4U ) ? 43UL : 11UL;
      ulong seq        = client->request_seq;

      /* Prepublish the signer's response so the blocking callback can
         run here.  Inspect the request it publishes below. */
      fd_bls_sig_t expected_sig;
      fd_bls_sec_sign( &secs[i], payload, payload_sz, &expected_sig );
      fd_bls_sig_ser( &expected_sig, response_data );
      fd_mcache_publish( client->response, 128UL, seq, request_sig, 0UL, FD_BLS_SIG_SZ, 0UL, 0UL, 0UL );

      fd_bls_sig_t sig;
      sign_vote( &ctx, &sig, bls_keys[i], payload, payload_sz );
      fd_frag_meta_t const * request = client->request+fd_mcache_line_idx( seq, 128UL );
      FD_TEST( fd_frag_meta_seq_query( request )==seq );
      FD_TEST( request->sig==request_sig );
      FD_TEST( request->sz==payload_sz );
      FD_TEST( !memcmp( request_data, payload, payload_sz ) );
      FD_TEST( fd_bls_agg_verify( payload, payload_sz, &pubs[i], &sig ) );
    }
  }
}

static uchar          peers_mem        [ 1UL<<20 ] __attribute__((aligned(128)));
static uchar          contact_infos_mem[ 1UL<<22 ] __attribute__((aligned(128)));
static uchar          reconn_prq_mem   [ 1UL<<19 ] __attribute__((aligned(128)));
static uchar          quic_mem         [ 1UL<<24 ] __attribute__((aligned(FD_QUIC_ALIGN)));

static peer_t *
test_peer( fd_votor_tile_t * ctx,
           uchar             id,
           ushort            curr_rank ) {
  fd_pubkey_t id_key = {0}; id_key.uc[ 0 ] = id;
  peer_t * peer            = peers_insert( ctx->peers, id_key );
  peer->prev_rank          = USHORT_MAX;
  peer->curr_rank          = curr_rank;
  peer->next_rank          = USHORT_MAX;
  peer->tx_conn            = NULL;
  memset( peer->rx_conn, 0, sizeof(peer->rx_conn) );
  peer->ban_ts             = 0L;
  peer->conn_ts            = 0L;
  peer->conn_backoff       = 0L;
  peer->last_replayed_slot = 0UL;
  peer->reconn_pending     = 0;
  return peer;
}

static contact_info_t *
test_ci( fd_votor_tile_t * ctx,
         peer_t const *    peer,
         ushort            port ) {
  contact_info_t * ci = contact_infos_insert( ctx->contact_infos, peer->id_key );
  ci->removed = 0;
  ci->ip4  = FD_IP4_ADDR( 10, 0, 0, 1 );
  ci->port = port;
  return ci;
}

static int
test_aio_drop( void *                    ctx,
               fd_aio_pkt_info_t const * batch,
               ulong                     batch_cnt,
               ulong *                   opt_batch_idx,
               int                       flush ) {
  (void)ctx; (void)batch; (void)batch_cnt; (void)opt_batch_idx; (void)flush;
  return FD_AIO_SUCCESS;
}

/* test_ctx_new sets up the peer, contact info and reconnect state of ctx,
   with us (id 1) ranked, and a client quic with conn_cnt conns. */

static void
test_ctx_new( fd_votor_tile_t * ctx,
              ulong             conn_cnt ) {
  static fd_aio_t aio;
  ctx->peers         = peers_join( peers_new( peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
  ctx->contact_infos = contact_infos_join( contact_infos_new( contact_infos_mem, CONTACT_INFOS_LG_SLOT_CNT, 42UL ) );
  FD_TEST( reconn_prq_footprint( RECONN_MAX )<=sizeof(reconn_prq_mem) );
  ctx->reconn_prq    = reconn_prq_join( reconn_prq_new( reconn_prq_mem, RECONN_MAX ) );
  FD_TEST( fd_votor_pool_footprint( FD_VOTOR_SLOTS_PER_WINDOW+FD_VOTOR_REWARD_SLOT_DELTA, QUIC_DGRAM_BURST )<=sizeof(pool_scratch) );
  ctx->pool          = fd_votor_pool_join( fd_votor_pool_new( pool_scratch, FD_VOTOR_SLOTS_PER_WINDOW+FD_VOTOR_REWARD_SLOT_DELTA, QUIC_DGRAM_BURST, 42UL ) );
  FD_TEST( ctx->peers && ctx->contact_infos && ctx->reconn_prq && ctx->pool );
  fd_votor_pool_from_genesis( ctx->pool, &(fd_block_id_t){ .slot = 0UL } );
  fd_clock_tile_init( ctx->clock );
  memset( &ctx->id_key, 0, sizeof(fd_pubkey_t) ); ctx->id_key.uc[ 0 ] = 1;
  test_peer( ctx, 1, 0 );

  fd_quic_limits_t limits = { .conn_cnt=conn_cnt, .handshake_cnt=conn_cnt, .conn_id_cnt=FD_QUIC_MIN_CONN_ID_CNT, .inflight_frame_cnt=16UL, .min_inflight_frame_cnt_conn=4UL };
  FD_TEST( fd_quic_footprint( &limits )<=sizeof(quic_mem) );
  ctx->quic_client = fd_quic_join( fd_quic_new( quic_mem, &limits ) );
  FD_TEST( ctx->quic_client );
  ctx->quic_client->config.role         = FD_QUIC_ROLE_CLIENT;
  ctx->quic_client->config.idle_timeout = 5L*1000L*1000L*1000L;
  ctx->quic_client->config.ack_delay    = 2L*1000L*1000L;
  memcpy( ctx->quic_client->config.identity_public_key, ctx->id_key.uc, 32UL );
  fd_quic_set_aio_net_tx( ctx->quic_client, fd_aio_join( fd_aio_new( &aio, NULL, test_aio_drop ) ) );
  FD_TEST( fd_quic_init( ctx->quic_client ) );
}

static void
test_ctx_delete( fd_votor_tile_t * ctx ) {
  fd_quic_delete( fd_quic_leave( fd_quic_fini( ctx->quic_client ) ) );
  fd_votor_pool_delete( fd_votor_pool_leave( ctx->pool ) );
  reconn_prq_delete( reconn_prq_leave( ctx->reconn_prq ) );
  contact_infos_delete( contact_infos_leave( ctx->contact_infos ) );
  peers_delete( peers_leave( ctx->peers ) );
}

/* test_drop_conn forgets peer's tx conn as if we closed it ourselves. */

static void
test_drop_conn( peer_t * peer ) {
  fd_quic_conn_set_context( peer->tx_conn, NULL );
  peer->tx_conn = NULL;
}

static void
test_connect_peer( void ) {
  static fd_votor_tile_t ctx;
  test_ctx_new( &ctx, 4UL );
  long             now   = 100L*1000L*1000L*1000L;
  peer_t *         self  = peers_query( ctx.peers, ctx.id_key, NULL );
  peer_t *         other = test_peer( &ctx, 2, 0 );
  contact_info_t * ci    = test_ci( &ctx, other, 8000 );

  /* Unstaked in the current epoch: connect only ahead of the next
     epoch, within QUIC_CLIENT_CONN_AHEAD_NS of it (50 slots at 200 ms), and never
     before anything is finalized; otherwise peers would refuse us with
     NOT_ADMITTED. */
  ctx.next_epoch_slot = 200000UL;
  ctx.ns_per_slot     = 200000000L;
  self->curr_rank = USHORT_MAX;
  struct { ushort prev; ushort next; ulong root; int ok; } win[] = {
    { USHORT_MAX, 0,          ULONG_MAX,   0 },
    { USHORT_MAX, 0,          200000UL-51, 0 },
    { USHORT_MAX, 0,          200000UL-50, 1 },
    { USHORT_MAX, 0,          200000UL,    1 },
    { USHORT_MAX, USHORT_MAX, 200000UL-50, 0 },
    { 0,          USHORT_MAX, 200000UL-50, 0 },
  };
  for( ulong i=0UL; i<sizeof(win)/sizeof(win[0]); i++ ) {
    self->prev_rank = win[i].prev; self->next_rank = win[i].next;
    if( win[i].root==ULONG_MAX ) ctx.pool = fd_votor_pool_join( fd_votor_pool_new( fd_votor_pool_delete( fd_votor_pool_leave( ctx.pool ) ), FD_VOTOR_SLOTS_PER_WINDOW+FD_VOTOR_REWARD_SLOT_DELTA, QUIC_DGRAM_BURST, 42UL ) );
    else                         fd_votor_pool_from_snapshot( ctx.pool, &(fd_block_id_t){ .slot = win[i].root } );
    quic_client_connect( &ctx, other, ci, now );
    FD_TEST( !!other->tx_conn==win[i].ok );
    if( other->tx_conn ) test_drop_conn( other );
  }
  self->prev_rank = USHORT_MAX; self->next_rank = USHORT_MAX;
  self->curr_rank = 1;

  /* Never ourselves, nor a peer marked for eviction. */
  quic_client_connect( &ctx, self, ci, now ); FD_TEST( !self->tx_conn );
  other->curr_rank = USHORT_MAX;
  quic_client_connect( &ctx, other, ci, now ); FD_TEST( !other->tx_conn );
  other->curr_rank = 0;

  /* A ban holds off the connect; a pending backoff does not. */
  other->ban_ts = now-QUIC_BAN_TIMEOUT_NS+1L;
  quic_client_connect( &ctx, other, ci, now ); FD_TEST( !other->tx_conn );
  other->ban_ts = now-QUIC_BAN_TIMEOUT_NS;
  other->conn_ts = now-1L; other->conn_backoff = QUIC_CLIENT_CONN_BACKOFF_MAX_NS;
  quic_client_connect( &ctx, other, ci, now );
  FD_TEST( other->tx_conn && other->conn_ts==now );

  /* The handshake fails at a server certificate that is not the peer's,
     before we authenticate to it. */
  fd_tls_estate_cli_t const * hs = &other->tx_conn->tls_hs->hs.cli;
  FD_TEST( hs->server_pubkey_pin && hs->server_pubkey_len==32UL && fd_memeq( hs->server_pubkey, other->id_key.uc, 32UL ) );

  /* An existing conn holds off a second connect. */
  fd_quic_conn_t * conn = other->tx_conn;
  quic_client_connect( &ctx, other, ci, now+1L ); FD_TEST( other->tx_conn==conn && other->conn_ts==now );

  test_ctx_delete( &ctx );
}

/* A new inbound conn from a peer takes a free slot.  With both taken it
   is refused, and the incumbents, which may carry the peer's votes, stay
   open.  A closed incumbent frees its slot. */

static void
test_server_conn_slots( void ) {
  static fd_votor_tile_t ctx;
  static fd_aio_t        aio;
  test_ctx_new( &ctx, 4UL );
  ctx.quic_server = test_quic( quic_server_scratch, sizeof(quic_server_scratch), FD_QUIC_ROLE_SERVER, &ctx, fd_aio_join( fd_aio_new( &aio, NULL, drop_aio_send ) ) );
  fd_quic_get_state( ctx.quic_server )->now = fd_clock_tile_now( ctx.clock );
  peer_t * peer = test_peer( &ctx, 2, 0 );

  static fd_quic_tls_hs_t hs;
  memcpy( hs.hs.srv.client_pubkey, peer->id_key.uc, 32UL );
  fd_quic_conn_t * conn[ 3 ];
  for( ulong i=0UL; i<3UL; i++ ) {
    ulong             conn_id  = i+1UL;
    fd_quic_conn_id_t peer_cid = fd_quic_conn_id_new( &conn_id, 8UL );
    conn[ i ] = fd_quic_conn_create( ctx.quic_server, conn_id, &peer_cid, FD_IP4_ADDR( 10, 0, 0, 2 ), (ushort)( 9000+i ), FD_IP4_ADDR( 127, 0, 0, 1 ), (ushort)8000, 1 );
    FD_TEST( conn[ i ] );
    conn[ i ]->state  = FD_QUIC_CONN_STATE_ACTIVE;
    conn[ i ]->tls_hs = &hs;
  }

  /* Before epoch information arrives an unknown peer is kept.  Once
     admission is known, reject it with the protocol's close code. */
  memset( hs.hs.srv.client_pubkey, 0xff, 32UL );
  ctx.curr_epoch_info = NULL;
  quic_server_conn_new( conn[ 2 ], &ctx );
  FD_TEST( conn[ 2 ]->state==FD_QUIC_CONN_STATE_ACTIVE && fd_quic_conn_get_context( conn[ 2 ] ) );
  quic_server_conn_final( conn[ 2 ], &ctx );
  ctx.curr_epoch_info = &epoch_info_mem;
  quic_server_conn_new( conn[ 2 ], &ctx );
  FD_TEST( conn[ 2 ]->state==FD_QUIC_CONN_STATE_CLOSE_PENDING && !fd_quic_conn_get_context( conn[ 2 ] ) );
  FD_TEST( conn[ 2 ]->app_reason==QUIC_CLOSE_CODE_NOT_ADMITTED );
  FD_TEST( !peer->rx_conn[ 0 ] && !peer->rx_conn[ 1 ] );
  conn[ 2 ]->state = FD_QUIC_CONN_STATE_ACTIVE;
  memcpy( hs.hs.srv.client_pubkey, peer->id_key.uc, 32UL );

  quic_server_conn_new( conn[ 0 ], &ctx );
  quic_server_conn_new( conn[ 1 ], &ctx );
  FD_TEST( peer->rx_conn[ 0 ]==conn[ 0 ] && peer->rx_conn[ 1 ]==conn[ 1 ] );
  quic_server_conn_new( conn[ 2 ], &ctx );
  FD_TEST( peer->rx_conn[ 0 ]==conn[ 0 ] && peer->rx_conn[ 1 ]==conn[ 1 ] );
  FD_TEST( conn[ 0 ]->state==FD_QUIC_CONN_STATE_ACTIVE && conn[ 1 ]->state==FD_QUIC_CONN_STATE_ACTIVE );
  FD_TEST( conn[ 2 ]->state==FD_QUIC_CONN_STATE_CLOSE_PENDING && !fd_quic_conn_get_context( conn[ 2 ] ) );

  quic_server_conn_final( conn[ 0 ], &ctx );
  FD_TEST( !peer->rx_conn[ 0 ] && peer->rx_conn[ 1 ]==conn[ 1 ] );
  conn[ 2 ]->state = FD_QUIC_CONN_STATE_ACTIVE; /* the peer's retry */
  quic_server_conn_new( conn[ 2 ], &ctx );
  FD_TEST( peer->rx_conn[ 0 ]==conn[ 2 ] && peer->rx_conn[ 1 ]==conn[ 1 ] );

  for( ulong i=0UL; i<3UL; i++ ) conn[ i ]->tls_hs = NULL;
  fd_quic_delete( fd_quic_leave( fd_quic_fini( ctx.quic_server ) ) );
  test_ctx_delete( &ctx );
}

/* A conn that closes on its own sets the backoff and queues one reconnect
   for when it expires: one PTO of the conn's RTT estimate, doubled on
   every close, capped at max, cleared by a completed handshake. */

static void
test_conn_final_backoff( void ) {
  static fd_votor_tile_t ctx;
  test_ctx_new( &ctx, 1UL );
  peer_t *       other = test_peer( &ctx, 2, 0 );
  fd_quic_conn_t conn[1];
  memset( conn, 0, sizeof(conn) );
  fd_quic_conn_set_context( conn, &other->id_key );
  conn->rtt->smoothed_rtt     = 50e6f;
  conn->rtt->var_rtt          = 5e6f;
  conn->peer_max_ack_delay_ns = 25e6f;
  long pto = 95000000L; /* 50 ms + 4*5 ms + 25 ms */

  long t      = fd_clock_tile_now( ctx.clock );
  long expect = pto;
  for( ulong i=0UL; i<16UL; i++ ) {
    other->tx_conn = conn; other->conn_ts = t;
    quic_client_conn_final( conn, &ctx );
    FD_TEST( !other->tx_conn && other->conn_backoff==expect );
    FD_TEST( other->reconn_pending && reconn_prq_cnt( ctx.reconn_prq )==1UL );
    FD_TEST( ctx.reconn_prq[ 0 ].timeout==other->conn_ts+expect );
    reconn_prq_remove_min( ctx.reconn_prq ); other->reconn_pending = 0;
    expect = fd_long_min( 2L*expect, QUIC_CLIENT_CONN_BACKOFF_MAX_NS );
  }
  FD_TEST( other->conn_backoff==QUIC_CLIENT_CONN_BACKOFF_MAX_NS );

  /* However long it lived, a conn that never completed its handshake
     keeps the (capped) backoff; a completed handshake clears it, so the
     next close backs off from one PTO again. */
  other->tx_conn = conn; other->conn_ts = fd_clock_tile_now( ctx.clock )-QUIC_CLIENT_CONN_BACKOFF_MAX_NS;
  quic_client_conn_final( conn, &ctx );
  FD_TEST( other->conn_backoff==QUIC_CLIENT_CONN_BACKOFF_MAX_NS );
  reconn_prq_remove_min( ctx.reconn_prq ); other->reconn_pending = 0;
  static fd_quic_tls_hs_t hs;
  memcpy( hs.hs.cli.server_pubkey, other->id_key.uc, sizeof(fd_pubkey_t) );
  conn->tls_hs = &hs;
  other->tx_conn = conn;
  quic_client_conn_hs_complete( conn, &ctx );
  FD_TEST( other->tx_conn==conn && other->conn_backoff==0L );
  conn->tls_hs = NULL;
  quic_client_conn_final( conn, &ctx );
  FD_TEST( other->conn_backoff==pto && ctx.reconn_prq[ 0 ].timeout==other->conn_ts+pto );

  /* A second close while a reconnect is queued does not queue another. */
  other->tx_conn = conn;
  quic_client_conn_final( conn, &ctx );
  FD_TEST( reconn_prq_cnt( ctx.reconn_prq )==1UL );

  /* A conn we closed ourselves (context cleared) queues nothing. */
  reconn_prq_remove_all( ctx.reconn_prq ); other->reconn_pending = 0;
  fd_quic_conn_set_context( conn, NULL );
  quic_client_conn_final( conn, &ctx );
  FD_TEST( !reconn_prq_cnt( ctx.reconn_prq ) );

  test_ctx_delete( &ctx );
}

/* A connect that fails for lack of conns is not a connect, so it must not
   restart the peer's backoff, but it is retried. */

static void
test_connect_fail_keeps_backoff( void ) {
  static fd_votor_tile_t ctx;
  test_ctx_new( &ctx, 1UL );
  long             now = 100L*1000L*1000L*1000L;
  peer_t *         a   = test_peer( &ctx, 2, 0 );
  peer_t *         b   = test_peer( &ctx, 3, 0 );
  contact_info_t * ci  = test_ci( &ctx, a, 8000 );

  quic_client_connect( &ctx, a, ci, now ); /* takes the only conn */
  FD_TEST( a->tx_conn && a->conn_ts==now );

  b->conn_ts = now-QUIC_CLIENT_CONN_BACKOFF_MAX_NS; b->conn_backoff = QUIC_CLIENT_CONN_BACKOFF_MAX_NS;
  quic_client_connect( &ctx, b, ci, now );
  FD_TEST( !b->tx_conn && b->conn_ts==now-QUIC_CLIENT_CONN_BACKOFF_MAX_NS && b->conn_backoff==QUIC_CLIENT_CONN_BACKOFF_MAX_NS );
  FD_TEST( b->reconn_pending && reconn_prq_cnt( ctx.reconn_prq )==1UL && ctx.reconn_prq[ 0 ].timeout==now+QUIC_CLIENT_CONN_BACKOFF_MIN_NS );

  test_ctx_delete( &ctx );
}

static void
test_gossip_connects_new_address( void ) {
  static fd_votor_tile_t            ctx;
  static fd_gossip_update_message_t msg;
  test_ctx_new( &ctx, 4UL );
  peer_t * other = test_peer( &ctx, 2, 0 );
  memcpy( msg.origin, other->id_key.uc, sizeof(fd_pubkey_t) );
  fd_gossip_socket_t * sock = &msg.contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_ALPENGLOW ];
  sock->ip4  = FD_IP4_ADDR( 10, 0, 0, 1 );
  sock->port = fd_ushort_bswap( 8000 );

  /* A new address connects at once with a fresh backoff. */
  other->conn_backoff = QUIC_CLIENT_CONN_BACKOFF_MAX_NS;
  handle_gossip( &ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO, &msg );
  FD_TEST( contact_infos_query( ctx.contact_infos, other->id_key, NULL ) );
  FD_TEST( other->tx_conn && other->conn_backoff==0L );

  /* A refresh of the same address connects nothing, even without a conn,
     and keeps the backoff. */
  test_drop_conn( other );
  other->conn_backoff = QUIC_CLIENT_CONN_BACKOFF_MAX_NS;
  handle_gossip( &ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO, &msg );
  FD_TEST( !other->tx_conn && other->conn_backoff==QUIC_CLIENT_CONN_BACKOFF_MAX_NS );

  /* A changed address, in place or after a removal, connects at once with
     a fresh backoff. */
  sock->port = fd_ushort_bswap( 8001 );
  handle_gossip( &ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO, &msg );
  FD_TEST( other->tx_conn && other->conn_backoff==0L );

  /* A removal keeps a peer's address and leaves the conn up. */
  handle_gossip( &ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO_REMOVE, &msg );
  FD_TEST( contact_infos_query( ctx.contact_infos, other->id_key, NULL )->removed && other->tx_conn );
  other->conn_backoff = QUIC_CLIENT_CONN_BACKOFF_MAX_NS;
  sock->ip4 = FD_IP4_ADDR( 10, 0, 0, 2 );
  handle_gossip( &ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO, &msg );
  FD_TEST( other->tx_conn && other->conn_backoff==0L );

  /* 0.0.0.0 is unreachable, like port 0, so it is a removal. */
  sock->ip4 = 0U;
  handle_gossip( &ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO, &msg );
  FD_TEST( other->tx_conn && !contact_infos_query( ctx.contact_infos, other->id_key, NULL ) );

  test_ctx_delete( &ctx );
}

/* gossip only sends a contact info again when it changes, so one that
   arrives before the peer is staked is kept, and the peer is connected
   once it is. */

static void
test_gossip_before_stake( void ) {
  static fd_votor_tile_t            ctx;
  static fd_gossip_update_message_t msg;
  test_ctx_new( &ctx, 4UL );
  fd_pubkey_t id_key = {0}; id_key.uc[ 0 ] = 2;
  memcpy( msg.origin, id_key.uc, sizeof(fd_pubkey_t) );
  fd_gossip_socket_t * sock = &msg.contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_ALPENGLOW ];
  sock->ip4  = FD_IP4_ADDR( 10, 0, 0, 1 );
  sock->port = fd_ushort_bswap( 8000 );

  handle_gossip( &ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO, &msg );
  FD_TEST( contact_infos_query( ctx.contact_infos, id_key, NULL ) );

  peer_t * other = test_peer( &ctx, 2, 0 );
  for( ulong slot=0UL; slot<peers_slot_cnt( ctx.peers ); slot++ ) {
    peer_t * peer = &ctx.peers[ slot ];
    if( FD_LIKELY( peers_key_inval( peer->id_key ) ) ) continue;
    contact_info_t const * ci = contact_infos_query( ctx.contact_infos, peer->id_key, NULL );
    if( FD_LIKELY( ci ) ) quic_client_connect( &ctx, peer, ci, fd_clock_tile_now( ctx.clock ) );
  }
  FD_TEST( other->tx_conn );

  test_ctx_delete( &ctx );
}

/* A tile ranked 0 in a three-voter epoch with consensus up at slot 0,
   failover on, booted under its own key, for the history tests. */

static fd_epoch_info_t *
hist_setup( fd_votor_tile_t * ctx ) {
  memset( ctx, 0, sizeof(fd_votor_tile_t) );
  ctx->vote_history_fd_dir = -1;
  ctx->id_keyswitch        = fd_keyswitch_join( fd_keyswitch_new( id_keyswitch_mem, FD_KEYSWITCH_STATE_UNLOCKED ) );
  FD_TEST( ctx->id_keyswitch );
  fd_vote_stake_weight_t stakes[ TEST_VOTER_MAX ];
  build_stakes( stakes, 3UL, 10UL );
  fd_epoch_info_t * epoch_info = test_epoch( stakes, 3UL, 1 );
  memcpy( ctx->id_key.uc, epoch_info->validators[0].id_key, sizeof(fd_pubkey_t) );
  ctx->curr_epoch_info          = epoch_info;
  ctx->failover_enabled         = 1;
  ctx->hist_out_idx             = ULONG_MAX;
  ctx->failov_out_idx           = ULONG_MAX;
  ctx->last_leader_slot         = ULONG_MAX;
  ctx->failover_last_leader_slot = ULONG_MAX;
  ctx->last_vote_slot           = ULONG_MAX;
  ctx->highest_unsent_slot      = ULONG_MAX;
  ctx->root_slot                = ULONG_MAX;

  ctx->pool  = test_pool( epoch_info, 0UL );
  ctx->votor = fd_votor_loop_join( fd_votor_loop_new( votor_scratch, 64UL, 42UL ) );
  FD_TEST( ctx->votor );
  fd_votor_loop_init         ( ctx->votor, &(fd_block_id_t){ .slot = 0UL }, 0L, 400000000L, (ushort)1, capture_sign_bls, NULL );
  fd_votor_loop_advance_epoch( ctx->votor, 400000000L, 0UL, 0UL, epoch_info->validators[0].bls_key );
  ctx->init = 1;
  return epoch_info;
}

static void
hist_teardown( fd_votor_tile_t * ctx ) {
  fd_votor_loop_delete( fd_votor_loop_leave( ctx->votor ) );
  fd_votor_pool_delete( fd_votor_pool_leave( ctx->pool ) );
}

/* after_credit connects queued peers once due and leaves the rest,
   requeues one whose backoff grew, and drops entries for peers that
   can no longer be connected. */

static void
test_reconnect( void ) {
  static fd_votor_tile_t ctx;
  test_ctx_new( &ctx, 4UL );
  ctx.quic_server = ctx.quic_client; /* after_credit services both */
  ctx.net_tx_cnt  = 0UL;
  ctx.init        = 0;               /* stop after the reconnects */
  peer_t * a     = test_peer( &ctx, 2, 0 );
  peer_t * b     = test_peer( &ctx, 3, 0 );
  peer_t * later = test_peer( &ctx, 4, 0 );
  peer_t * noci  = test_peer( &ctx, 5, 0 );
  test_ci( &ctx, a,     8000 );
  test_ci( &ctx, b,     8001 );
  test_ci( &ctx, later, 8002 );

  long     t    = fd_clock_tile_now( ctx.clock );
  long     wait = 60L*1000L*1000L*1000L;
  reconn_t e;
  a->conn_ts = t-QUIC_CLIENT_CONN_BACKOFF_MIN_NS; a->conn_backoff = QUIC_CLIENT_CONN_BACKOFF_MIN_NS;
  e = (reconn_t){ .timeout = t,      .id_key = a->id_key     }; reconn_prq_insert( ctx.reconn_prq, &e ); a->reconn_pending     = 1;
  e = (reconn_t){ .timeout = t,      .id_key = noci->id_key  }; reconn_prq_insert( ctx.reconn_prq, &e ); noci->reconn_pending  = 1;
  e = (reconn_t){ .timeout = t+wait, .id_key = later->id_key }; reconn_prq_insert( ctx.reconn_prq, &e ); later->reconn_pending = 1;

  /* b's entry predates a larger backoff: it goes back in. */
  b->conn_ts = t; b->conn_backoff = QUIC_CLIENT_CONN_BACKOFF_MAX_NS;
  e = (reconn_t){ .timeout = t,      .id_key = b->id_key     }; reconn_prq_insert( ctx.reconn_prq, &e ); b->reconn_pending     = 1;

  int busy = 0;
  int poll_in;
  after_credit( &ctx, NULL, &poll_in, &busy );
  FD_TEST( a->tx_conn && !a->reconn_pending );
  FD_TEST( !noci->tx_conn && !noci->reconn_pending );
  FD_TEST( !later->tx_conn && later->reconn_pending );
  FD_TEST( !b->tx_conn && b->reconn_pending && reconn_prq_cnt( ctx.reconn_prq )==2UL );
  FD_TEST( ctx.reconn_prq[ 0 ].timeout==t+wait || ctx.reconn_prq[ 0 ].timeout==t+QUIC_CLIENT_CONN_BACKOFF_MAX_NS );

  /* Unstaked, a due entry is dropped without a connect. */
  peers_query( ctx.peers, ctx.id_key, NULL )->curr_rank = USHORT_MAX;
  test_drop_conn( a ); a->conn_backoff = 0L;
  e = (reconn_t){ .timeout = t, .id_key = a->id_key }; reconn_prq_insert( ctx.reconn_prq, &e ); a->reconn_pending = 1;
  after_credit( &ctx, NULL, &poll_in, &busy );
  FD_TEST( !a->tx_conn && !a->reconn_pending && reconn_prq_cnt( ctx.reconn_prq )==2UL );

  test_ctx_delete( &ctx );
}

/* Ranked only in the next epoch, housekeeping queues one connect per
   peer once the epoch is within QUIC_CLIENT_CONN_AHEAD_NS, spread over the first
   half of it, and only once per epoch. */

static void
test_conn_ahead( void ) {
  static fd_votor_tile_t ctx;
  static fd_keyswitch_t  keyswitch[1];
  test_ctx_new( &ctx, 4UL );
  ctx.auth_vtr_keyswitch = fd_keyswitch_join( fd_keyswitch_new( keyswitch,        FD_KEYSWITCH_STATE_LOCKED   ) );
  ctx.id_keyswitch       = fd_keyswitch_join( fd_keyswitch_new( id_keyswitch_mem, FD_KEYSWITCH_STATE_UNLOCKED ) );
  ctx.next_epoch_slot    = 200000UL;
  ctx.ns_per_slot        = 200000000L;
  ctx.quic_server        = ctx.quic_client; /* after_credit services both */
  ctx.init               = 0;               /* stop after the reconnects */
  peer_t * self = peers_query( ctx.peers, ctx.id_key, NULL );
  self->curr_rank = USHORT_MAX; self->next_rank = 0;
  peer_t * a = test_peer( &ctx, 2, 0 ); test_ci( &ctx, a, 8000 );
  peer_t * b = test_peer( &ctx, 3, 0 ); test_ci( &ctx, b, 8001 );
  test_peer( &ctx, 4, 0 ); /* no contact info: nothing to connect to */

  fd_votor_pool_from_snapshot( ctx.pool, &(fd_block_id_t){ .slot = 200000UL-51UL } );
  during_housekeeping( &ctx );
  FD_TEST( !reconn_prq_cnt( ctx.reconn_prq ) && ctx.conn_ahead_slot!=ctx.next_epoch_slot );

  fd_votor_pool_from_snapshot( ctx.pool, &(fd_block_id_t){ .slot = 200000UL-50UL } );
  long t = fd_clock_tile_now( ctx.clock );
  during_housekeeping( &ctx );
  FD_TEST( reconn_prq_cnt( ctx.reconn_prq )==2UL && a->reconn_pending && b->reconn_pending );
  FD_TEST( ctx.conn_ahead_slot==ctx.next_epoch_slot );
  long lo = fd_long_min( ctx.reconn_prq[ 0 ].timeout, ctx.reconn_prq[ 1 ].timeout );
  long hi = fd_long_max( ctx.reconn_prq[ 0 ].timeout, ctx.reconn_prq[ 1 ].timeout );
  FD_TEST( lo>=t && hi-lo>=QUIC_CLIENT_CONN_AHEAD_NS/4L-1000000L && hi<=t+QUIC_CLIENT_CONN_AHEAD_NS/2L );

  /* Not again for the same epoch. */
  reconn_prq_remove_all( ctx.reconn_prq ); a->reconn_pending = 0; b->reconn_pending = 0;
  during_housekeeping( &ctx );
  FD_TEST( !reconn_prq_cnt( ctx.reconn_prq ) );

  test_ctx_delete( &ctx );
}

/* Park scheduling: next_deadline is the earliest QUIC, skip timeout,
   reward retry or standstill obligation.  Before init nothing pending
   parks untimed, and from the first pass on the standstill timer bounds
   every park.  A pending skip timer parks until it and fires on the
   pass that wakes, a reward retry that cannot go out makes no past
   deadline (no busy spin), and every pass that pops a vote charges
   busy, so the stem never parks with votes queued. */

#define PARK_SLOT_MAX (FD_VOTOR_SLOTS_PER_WINDOW+FD_VOTOR_REWARD_SLOT_DELTA)

static uchar park_quic_mem [ 2 ][ 1UL<<20 ] __attribute__((aligned(FD_QUIC_ALIGN)));
static uchar park_votor_mem[ 1UL<<20 ] __attribute__((aligned(128)));
static uchar park_peers_mem[ 1UL<<20 ] __attribute__((aligned(128)));

static void
park_sign( void *         ctx,
           fd_bls_sig_t * sig,
           uchar const *  public_key,
           uchar const *  payload,
           ulong          payload_sz ) {
  (void)ctx; (void)public_key; (void)payload; (void)payload_sz;
  memset( sig, 0, sizeof(fd_bls_sig_t) );
}

static int
park_aio_tx( void *                    ctx,
             fd_aio_pkt_info_t const * batch,
             ulong                     batch_cnt,
             ulong *                   opt_batch_idx,
             int                       flush ) {
  (void)ctx; (void)batch; (void)flush;
  if( opt_batch_idx ) *opt_batch_idx = batch_cnt;
  return FD_AIO_SUCCESS;
}

static fd_quic_t *
park_quic( void * mem,
           int    role ) {
  fd_quic_limits_t limits = { .conn_cnt = 4UL, .handshake_cnt = 4UL, .conn_id_cnt = FD_QUIC_MIN_CONN_ID_CNT,
                              .inflight_frame_cnt = 64UL, .min_inflight_frame_cnt_conn = 8UL };
  FD_TEST( fd_quic_footprint( &limits )<=sizeof(park_quic_mem[0]) );
  fd_quic_t * quic = fd_quic_join( fd_quic_new( mem, &limits ) );
  FD_TEST( quic );
  static fd_aio_t aio[ 2 ];
  fd_quic_set_aio_net_tx( quic, fd_aio_join( fd_aio_new( &aio[ role==FD_QUIC_ROLE_SERVER ], NULL, park_aio_tx ) ) );
  quic->config.role         = role;
  quic->config.idle_timeout = (long)5e9;
  quic->config.ack_delay    = (long)2e6;
  memset( quic->config.identity_public_key, 1, 32UL );
  FD_TEST( fd_quic_init( quic ) );
  return quic;
}

static void
test_park( void ) {
  static fd_votor_tile_t ctx[1];
  memset( ctx, 0, sizeof(fd_votor_tile_t) );
  ctx->vote_history_fd_dir = -1;
  fd_clock_tile_init( ctx->clock );

  void * park_pool_mem = aligned_alloc( fd_votor_pool_align(), fd_ulong_align_up( fd_votor_pool_footprint( PARK_SLOT_MAX, QUIC_DGRAM_BURST ), fd_votor_pool_align() ) );
  FD_TEST( park_pool_mem );
  FD_TEST( fd_votor_loop_footprint( PARK_SLOT_MAX )<=sizeof(park_votor_mem) );
  FD_TEST( peers_footprint( PEERS_LG_SLOT_CNT )<=sizeof(park_peers_mem)     );
  ctx->pool        = fd_votor_pool_join( fd_votor_pool_new( park_pool_mem,  PARK_SLOT_MAX, QUIC_DGRAM_BURST, 42UL ) );
  ctx->votor       = fd_votor_loop_join( fd_votor_loop_new( park_votor_mem, PARK_SLOT_MAX, 42UL ) );
  ctx->peers       = peers_join( peers_new( park_peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
  ctx->reconn_prq  = reconn_prq_join( reconn_prq_new( reconn_prq_mem, RECONN_MAX ) );
  ctx->quic_client = park_quic( park_quic_mem[ 0 ], FD_QUIC_ROLE_CLIENT );
  ctx->quic_server = park_quic( park_quic_mem[ 1 ], FD_QUIC_ROLE_SERVER );
  static uchar mleaders_mem[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
  ctx->mleaders    = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders_mem ) );
  FD_TEST( ctx->pool && ctx->votor && ctx->peers && ctx->reconn_prq && ctx->mleaders );
  ctx->id_key.uc[ 0 ] = 1; /* a valid key, unranked: we are unstaked */
  for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) ctx->reward_votes[ i ].slot = ULONG_MAX;
  ctx->next_leader_slot = ULONG_MAX;
  ctx->ns_per_slot      = 400000000L;
  ctx->standstill_slot  = ULONG_MAX;
  ctx->standstill_ts    = LONG_MAX;
  fd_votor_pool_standstill_iter_init( ctx->standstill_iter, ctx->pool );
  int charge_busy;
  int poll_in;

  /* Not yet init: no QUIC conns and nothing else counts. */
  FD_TEST( next_deadline( ctx )==LONG_MAX );

  /* Init sets the skip timers of the root's window: the park is timed
     on the earliest one (the window's first slot), in the tickcount
     domain. */
  long now = fd_clock_tile_now( ctx->clock );
  uchar bls_pubkey[ FD_BLS_PUB_COMPRESSED_SZ ] = { 1 };
  fd_votor_pool_from_genesis( ctx->pool, &(fd_block_id_t){ .slot = 0UL } );
  ctx->standstill_slot = 0UL;
  ctx->standstill_ts   = now+FD_VOTOR_DELTA_STANDSTILL_NS;
  fd_votor_loop_init( ctx->votor, &(fd_block_id_t){ .slot = 0UL }, now, ctx->ns_per_slot, 1, park_sign, ctx );
  fd_votor_loop_arm_skip_timeouts( ctx->votor, now );
  fd_votor_loop_advance_epoch( ctx->votor, ctx->ns_per_slot, 0UL, 0UL, bls_pubkey );
  ctx->shred_version = 1;

  /* Timers are set but after_credit only polls them once init (epoch
     info missing): counting them would be a past deadline, a spin. */
  FD_TEST( fd_votor_loop_next_skip_timeout( ctx->votor )!=LONG_MAX );
  FD_TEST( next_deadline( ctx )==LONG_MAX );

  ctx->init = 1;
  long timeout = fd_votor_loop_next_skip_timeout( ctx->votor );
  FD_TEST( timeout==now+FD_VOTOR_DELTA_TIMEOUT_NS+ctx->ns_per_slot );
  long due = next_deadline( ctx );
  FD_TEST( due==fd_clock_tile_wallclock_to_tickcount( ctx->clock, timeout ) );
  FD_TEST( due>fd_tickcount() );

  /* A reconnect due before the timer moves the park up. */
  reconn_t reconn = { .timeout = timeout-1000L, .id_key = ctx->id_key };
  reconn_prq_insert( ctx->reconn_prq, &reconn );
  FD_TEST( next_deadline( ctx )==fd_clock_tile_wallclock_to_tickcount( ctx->clock, timeout-1000L ) );
  reconn_prq_remove_min( ctx->reconn_prq );

  /* A dirty reward cert waiting out its republish rate moves the park up
     to when it may be republished. */
  ctx->reward_certs[ 0 ] = (reward_cert_t){ .slot = 0UL, .dirty = 1, .publish_ts = timeout-2000L-REWARD_REPUBLISH_NS };
  FD_TEST( next_deadline( ctx )==fd_clock_tile_wallclock_to_tickcount( ctx->clock, timeout-2000L ) );
  ctx->reward_certs[ 0 ] = (reward_cert_t){ .slot = ULONG_MAX };

  /* A fruitless pass before the timer does not charge busy (the stem
     parks) and leaves the deadline where it was. */
  charge_busy = 0;
  after_credit( ctx, NULL, &poll_in, &charge_busy );
  FD_TEST( !charge_busy );
  FD_TEST( fd_votor_loop_next_skip_timeout( ctx->votor )==timeout );

  fd_frag_meta_t * mcache = fd_mcache_join( fd_mcache_new( reward_mcache_mem, 128UL, 0UL, 0UL ) );
  FD_TEST( mcache );
  ctx->votor_out_mem    = reward_out_mem;
  ctx->votor_out_chunk0 = 0UL;
  ctx->votor_out_chunk  = 0UL;
  ctx->votor_out_wmark  = REWARD_OUT_WMARK;
  fd_frag_meta_t *  mcaches[1]      = { mcache };
  ulong             seqs[1]         = { 0UL };
  ulong             depths[1]       = { 128UL };
  ulong             cr_avail[1]     = { ULONG_MAX };
  ulong             min_cr_avail[1] = { ULONG_MAX };
  int               reliable[1]     = { 0 };
  fd_stem_context_t stem[1]         = {{ .mcaches = mcaches, .seqs = seqs, .depths = depths, .cr_avail = cr_avail, .min_cr_avail = min_cr_avail, .out_reliable = reliable }};

  /* The clock reaches the timer: the deadline is due (never park past
     it) and the pass that wakes pops it.  It is the root's, so no vote,
     and the park moves on to slot 1's timer, one slot later. */
  fd_clock_tile_set( ctx->clock, timeout );
  FD_TEST( next_deadline( ctx )<=fd_tickcount() );
  charge_busy = 0;
  after_credit( ctx, stem, &poll_in, &charge_busy );
  FD_TEST( charge_busy );
  fd_frag_meta_t const * meta = mcache + fd_mcache_line_idx( seqs[ 0 ]-1UL, 128UL );
  FD_TEST( seqs[ 0 ]==1UL && meta->sig==FD_VOTOR_SIG_SKIP_TIMEOUT );
  FD_TEST( ((fd_votor_msg_t const *)fd_chunk_to_laddr_const( ctx->votor_out_mem, meta->chunk ))->skip_timeout.slot==0UL );
  uchar reason;
  FD_TEST( !fd_votor_loop_poll_vote( ctx->votor, &ctx->scratch.vote, &reason ) );
  long timeout1 = fd_votor_loop_next_skip_timeout( ctx->votor );
  FD_TEST( timeout1==timeout+ctx->ns_per_slot );
  FD_TEST( next_deadline( ctx )>fd_tickcount() );
  charge_busy = 0;
  after_credit( ctx, NULL, &poll_in, &charge_busy );
  FD_TEST( !charge_busy );

  /* Slot 1's timer skips the rest of the window: three skip votes, one
     per pass, each charging busy though there is no epoch info to
     broadcast them against, so the stem never parks with votes queued.
     While signing is halted, due skip timers wait until unhalt. */
  fd_clock_tile_set( ctx->clock, timeout1 );
  ctx->keyswitch_state = FD_KEYSWITCH_STATE_COMPLETED;
  FD_TEST( next_deadline( ctx )>fd_tickcount() );
  charge_busy = 0;
  after_credit( ctx, stem, &poll_in, &charge_busy );
  FD_TEST( !charge_busy && fd_votor_loop_next_skip_timeout( ctx->votor )==timeout1 );
  ctx->keyswitch_state = FD_KEYSWITCH_STATE_UNLOCKED;

  ulong busy_cnt = 0UL;
  for( ulong i=0UL; i<16UL; i++ ) {
    charge_busy = 0;
    after_credit( ctx, stem, &poll_in, &charge_busy );
    if( !charge_busy ) break;
    busy_cnt++;
  }
  FD_TEST( busy_cnt==3UL ); /* the pop sends the first vote in the same pass */
  meta = mcache + fd_mcache_line_idx( seqs[ 0 ]-1UL, 128UL );
  FD_TEST( seqs[ 0 ]==2UL && meta->sig==FD_VOTOR_SIG_SKIP_TIMEOUT );
  FD_TEST( ((fd_votor_msg_t const *)fd_chunk_to_laddr_const( ctx->votor_out_mem, meta->chunk ))->skip_timeout.slot==1UL );
  FD_TEST( !fd_votor_loop_poll_vote( ctx->votor, &ctx->scratch.vote, &reason ) );
  long next = fd_votor_loop_next_skip_timeout( ctx->votor );
  FD_TEST( next==timeout1+ctx->ns_per_slot ); /* slot 2: still set, a no-op when it fires */

  /* A reward retry whose leader has no active conn is due like any
     other: the pass tries to bring the leader's conn up, charges no
     busy, and checks again REWARD_VOTE_RTT_MIN_NS later.  Unstaked, the
     standstill timer is never armed. */
  fd_clock_tile_set( ctx->clock, timeout+(long)10e9 );
  ulong timeout_slot;
  while( fd_votor_loop_poll_skip_timeout( ctx->votor, LONG_MAX-1L, &timeout_slot ) ) fd_votor_loop_handle_skip_timeout( ctx->votor, timeout_slot );
  while( fd_votor_loop_poll_vote( ctx->votor, &ctx->scratch.vote, &reason ) );
  FD_TEST( fd_votor_loop_next_skip_timeout( ctx->votor )==LONG_MAX );
  FD_TEST( ctx->standstill_ts==LONG_MAX );
  reward_vote_t * rv = &ctx->reward_votes[ 5UL%REWARD_VOTE_MAX ];
  rv->slot     = 5UL;
  rv->retry_ts = timeout;
  FD_TEST( next_deadline( ctx )==fd_clock_tile_wallclock_to_tickcount( ctx->clock, timeout ) );
  charge_busy = 0;
  long pass = fd_clock_tile_now( ctx->clock );
  after_credit( ctx, NULL, &poll_in, &charge_busy );
  FD_TEST( !charge_busy );
  FD_TEST( ctx->standstill_ts==LONG_MAX );
  FD_TEST( rv->retry_ts>=pass+REWARD_VOTE_RTT_MIN_NS && rv->retry_ts<=fd_clock_tile_now( ctx->clock )+REWARD_VOTE_RTT_MIN_NS );
  FD_TEST( next_deadline( ctx )==fd_clock_tile_wallclock_to_tickcount( ctx->clock, rv->retry_ts ) );
  FD_TEST( rv->slot==5UL );

  /* A reward vote that used up its sends is dropped when its next
     retry comes due, without sending. */

  rv->tx_cnt = REWARD_VOTE_TX_MAX;
  fd_clock_tile_set( ctx->clock, fd_long_max( rv->retry_ts, fd_clock_tile_now( ctx->clock ) ) );
  after_credit( ctx, NULL, &poll_in, &charge_busy );
  FD_TEST( rv->slot==ULONG_MAX );

  /* A buffered votor_gui batch below half full sets the deadline so
     the tile wakes to publish it after FD_VOTOR_GUI_FLUSH_NS. */

  FD_TEST( next_deadline( ctx )==LONG_MAX );
  ctx->gui.rec_cnt = 1UL;
  ctx->gui.rec_ts  = timeout;
  FD_TEST( next_deadline( ctx )==fd_clock_tile_wallclock_to_tickcount( ctx->clock, timeout+FD_VOTOR_GUI_FLUSH_NS ) );
  ctx->gui.rec_cnt = 0UL;
  FD_TEST( next_deadline( ctx )==LONG_MAX );

  reconn_prq_delete( reconn_prq_leave( ctx->reconn_prq ) );
  free( park_pool_mem );
  FD_LOG_NOTICE(( "pass: test_park" ));
}

/* test_standstill steps after_credit through a standstill: nothing is
   re-broadcast until the finalized slot stood still for
   FD_VOTOR_DELTA_STANDSTILL_NS, then one cert per STANDSTILL_TX_INTERVAL_NS,
   a STANDSTILL_CYCLE_INTERVAL_NS pause after the last, and a newly
   finalized slot restarts the wait and the bundle from there. */

static fd_cert_t
standstill_cert( uint  kind,
                 ulong slot ) {
  fd_cert_t cert = { .kind = kind };
  switch( kind ) {
  case FD_CERT_KIND_FAST_FINAL: cert.fast_final = (fd_cert_fast_final_t){ .slot = slot, .shred_version = 1 }; memset( &cert.fast_final.block_hash, (int)slot, sizeof(fd_block_hash_t) ); break;
  case FD_CERT_KIND_NOTAR:      cert.notar      = (fd_cert_notar_t)     { .slot = slot, .shred_version = 1 }; memset( &cert.notar.block_hash,      (int)slot, sizeof(fd_block_hash_t) ); break;
  case FD_CERT_KIND_SKIP:       cert.skip       = (fd_cert_skip_t)      { .slot = slot, .shred_version = 1 };                                                                     break;
  default:                      FD_LOG_ERR(( "unhandled kind" ));
  }
  return cert;
}

/* standstill_pass runs after_credit once the clock reaches the next
   standstill broadcast and returns that pass's start time. */

static long
standstill_pass( fd_votor_tile_t * ctx ) {
  int charge_busy = 0;
  int poll_in     = 1;
  fd_clock_tile_set( ctx->clock, ctx->standstill_ts );
  long pass = fd_clock_tile_now( ctx->clock );
  after_credit( ctx, NULL, &poll_in, &charge_busy );
  return pass;
}

static void
test_standstill( void ) {
  static fd_votor_tile_t ctx[1];
  memset( ctx, 0, sizeof(fd_votor_tile_t) );
  ctx->id_key.uc[ 0 ] = 1;
  ctx->vote_history_fd_dir = -1;
  fd_clock_tile_init( ctx->clock );

  void * pool_mem = aligned_alloc( fd_votor_pool_align(), fd_ulong_align_up( fd_votor_pool_footprint( PARK_SLOT_MAX, QUIC_DGRAM_BURST ), fd_votor_pool_align() ) );
  FD_TEST( pool_mem );
  ctx->pool        = fd_votor_pool_join( fd_votor_pool_new( pool_mem,       PARK_SLOT_MAX, QUIC_DGRAM_BURST, 42UL ) );
  ctx->votor       = fd_votor_loop_join( fd_votor_loop_new( park_votor_mem, PARK_SLOT_MAX, 42UL ) );
  ctx->peers       = peers_join( peers_new( park_peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
  ctx->reconn_prq  = reconn_prq_join( reconn_prq_new( reconn_prq_mem, RECONN_MAX ) );
  ctx->quic_client = park_quic( park_quic_mem[ 0 ], FD_QUIC_ROLE_CLIENT );
  ctx->quic_server = park_quic( park_quic_mem[ 1 ], FD_QUIC_ROLE_SERVER );
  static uchar mleaders_mem[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
  ctx->mleaders    = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders_mem ) );
  FD_TEST( ctx->pool && ctx->votor && ctx->peers && ctx->reconn_prq && ctx->mleaders );
  for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) ctx->reward_votes[ i ].slot = ULONG_MAX;
  ctx->next_leader_slot = ULONG_MAX;
  ctx->ns_per_slot      = 400000000L;
  ctx->standstill_slot  = ULONG_MAX;
  ctx->standstill_ts    = LONG_MAX;
  fd_votor_pool_standstill_iter_init( ctx->standstill_iter, ctx->pool );
  FD_TEST( fd_votor_pool_standstill_iter_done( ctx->standstill_iter ) );

  fd_vote_stake_weight_t stakes[ TEST_VOTER_MAX ];
  build_stakes( stakes, 3UL, 10UL );
  fd_epoch_info_t * epoch_info = test_epoch( stakes, 3UL, 1 );
  long now = fd_clock_tile_now( ctx->clock );
  fd_votor_pool_from_genesis ( ctx->pool,  &(fd_block_id_t){ .slot = 0UL } );
  ctx->standstill_slot = 0UL;
  ctx->standstill_ts   = now+FD_VOTOR_DELTA_STANDSTILL_NS;
  fd_votor_pool_advance_epoch( ctx->pool,  epoch_info, USHORT_MAX, 0UL );
  fd_votor_loop_init         ( ctx->votor, &(fd_block_id_t){ .slot = 0UL }, now, ctx->ns_per_slot, 1, park_sign, ctx );
  fd_votor_loop_advance_epoch( ctx->votor, ctx->ns_per_slot, 0UL, 0UL, NULL );
  ctx->shred_version = 1;
  ctx->init          = 1;
  peer_t * self = test_peer( ctx, 1, 0 ); /* staked, so standstill items are sent */
  self->next_rank = 0;

  fd_cert_t skip1  = standstill_cert( FD_CERT_KIND_SKIP,  1UL );
  fd_cert_t notar2 = standstill_cert( FD_CERT_KIND_NOTAR, 2UL );
  fd_cert_t skip3  = standstill_cert( FD_CERT_KIND_SKIP,  3UL );
  FD_TEST( fd_votor_pool_add_cert( ctx->pool, &skip1,  1, ctx->scratch.bad )==FD_VOTOR_POOL_SUCCESS );
  FD_TEST( fd_votor_pool_add_cert( ctx->pool, &notar2, 1, ctx->scratch.bad )==FD_VOTOR_POOL_SUCCESS );
  FD_TEST( fd_votor_pool_add_cert( ctx->pool, &skip3,  1, ctx->scratch.bad )==FD_VOTOR_POOL_SUCCESS );
  while( fd_votor_pool_poll_pool_event  ( ctx->pool, &ctx->scratch.pool_event   ) ); /* no votor_out to publish them on */
  while( fd_votor_pool_poll_repair_event( ctx->pool, &ctx->scratch.repair_event ) );

  /* The first pass starts the standstill timer on the root, and nothing
     goes out before it. */
  int charge_busy;
  int poll_in = 1;
  for( ulong i=0UL; i<64UL; i++ ) {
    charge_busy = 0;
    after_credit( ctx, NULL, &poll_in, &charge_busy );
    if( !charge_busy ) break;
  }
  FD_TEST( !charge_busy );
  FD_TEST( ctx->standstill_slot==0UL );
  FD_TEST( ctx->standstill_ts>=now+FD_VOTOR_DELTA_STANDSTILL_NS && ctx->standstill_ts<=fd_clock_tile_now( ctx->clock )+FD_VOTOR_DELTA_STANDSTILL_NS );
  FD_TEST( fd_votor_pool_standstill_iter_done( ctx->standstill_iter ) );

  /* One cert per pass, STANDSTILL_TX_INTERVAL_NS apart, and a cycle
     pause after the last.  The root has no slot state, so the bundle
     is slot 1's skip, slot 2's notar and slot 3's skip cert.  The table
     is where each pass leaves the bundle: on the next cert to send,
     done after the last, then a new cycle that sent slot 1's again. */
  ulong slot    [ 4 ] = { 2UL,                       3UL,                       0UL,                          2UL                       };
  uint  kind    [ 4 ] = { FD_CERT_KIND_NOTAR,        FD_CERT_KIND_SKIP,         0U,                           FD_CERT_KIND_NOTAR        };
  long  interval[ 4 ] = { STANDSTILL_TX_INTERVAL_NS, STANDSTILL_TX_INTERVAL_NS, STANDSTILL_CYCLE_INTERVAL_NS, STANDSTILL_TX_INTERVAL_NS };
  for( ulong i=0UL; i<4UL; i++ ) {
    fd_votor_pool_standstill_iter_t const * iter = ctx->standstill_iter;
    long pass = standstill_pass( ctx );
    FD_TEST( iter->finalized==0UL );
    FD_TEST( fd_votor_pool_standstill_iter_done( iter )==(i==2UL) );
    if( i!=2UL ) FD_TEST( !iter->is_vote && fd_cert_slot( &iter->cert )==slot[ i ] && iter->cert.kind==kind[ i ] );
    FD_TEST( ctx->standstill_ts>=pass+interval[ i ] && ctx->standstill_ts<=fd_clock_tile_now( ctx->clock )+interval[ i ] );

    /* A pass before the next broadcast leaves the bundle where it was
       (the skip timers due since the clock jumped still pop). */
    ulong iter_slot     = iter->slot;
    ulong iter_idx      = iter->idx;
    long  standstill_ts = ctx->standstill_ts;
    fd_clock_tile_set( ctx->clock, standstill_ts-STANDSTILL_TX_INTERVAL_NS/2L );
    after_credit( ctx, NULL, &poll_in, &charge_busy );
    FD_TEST( ctx->standstill_ts==standstill_ts && iter->slot==iter_slot && iter->idx==iter_idx );
  }

  /* A newly finalized slot mid-cycle restarts the wait, then the bundle
     starts over from its fast-final cert. */
  FD_TEST( !fd_votor_pool_standstill_iter_done( ctx->standstill_iter ) );
  fd_cert_t fast_final2 = standstill_cert( FD_CERT_KIND_FAST_FINAL, 2UL );
  FD_TEST( fd_votor_pool_add_cert( ctx->pool, &fast_final2, 1, ctx->scratch.bad )==FD_VOTOR_POOL_SUCCESS );
  FD_TEST( fd_votor_pool_finalized_slot( ctx->pool )==2UL );
  while( fd_votor_pool_poll_pool_event  ( ctx->pool, &ctx->scratch.pool_event   ) );
  while( fd_votor_pool_poll_repair_event( ctx->pool, &ctx->scratch.repair_event ) );
  long pass = fd_clock_tile_now( ctx->clock );
  for( ulong i=0UL; i<64UL; i++ ) {
    charge_busy = 0;
    after_credit( ctx, NULL, &poll_in, &charge_busy );
    if( !charge_busy ) break;
  }
  FD_TEST( !charge_busy );
  FD_TEST( ctx->standstill_slot==2UL );
  FD_TEST( ctx->standstill_ts>=pass+FD_VOTOR_DELTA_STANDSTILL_NS );
  FD_TEST( !fd_votor_pool_standstill_iter_done( ctx->standstill_iter ) && ctx->standstill_iter->finalized==0UL ); /* stale, not done */

  fd_votor_pool_standstill_iter_t head[1];
  fd_votor_pool_standstill_iter_init( head, ctx->pool );
  FD_TEST( head->finalized==2UL && !head->is_vote && fd_cert_slot( &head->cert )==2UL && head->cert.kind==FD_CERT_KIND_FAST_FINAL );

  standstill_pass( ctx );
  FD_TEST( ctx->standstill_iter->finalized==2UL );
  FD_TEST( !fd_votor_pool_standstill_iter_done( ctx->standstill_iter ) && !ctx->standstill_iter->is_vote );
  FD_TEST( fd_cert_slot( &ctx->standstill_iter->cert )==3UL && ctx->standstill_iter->cert.kind==FD_CERT_KIND_SKIP );
  standstill_pass( ctx );
  FD_TEST( fd_votor_pool_standstill_iter_done( ctx->standstill_iter ) );
  FD_TEST( !ctx->metrics.cert_tx_unstaked ); /* every item went out */

  /* Unstaked, the standstill is unarmed.  Staked again, the next pass
     arms it, and stale items are skipped while catching up. */

  self->curr_rank = USHORT_MAX;
  self->next_rank = USHORT_MAX;
  standstill_pass( ctx );
  FD_TEST( ctx->standstill_ts==LONG_MAX );

  self->curr_rank = 0;
  self->next_rank = 0;
  ctx->catchup_vote_slot = 4UL;
  pass = fd_clock_tile_now( ctx->clock );
  after_credit( ctx, NULL, &poll_in, &charge_busy );
  FD_TEST( ctx->standstill_ts>=pass+FD_VOTOR_DELTA_STANDSTILL_NS && ctx->standstill_ts<=fd_clock_tile_now( ctx->clock )+FD_VOTOR_DELTA_STANDSTILL_NS );
  standstill_pass( ctx );
  FD_TEST( !fd_votor_pool_standstill_iter_done( ctx->standstill_iter ) );
  standstill_pass( ctx );
  FD_TEST( fd_votor_pool_standstill_iter_done( ctx->standstill_iter ) && !ctx->metrics.cert_tx_unstaked );

  reconn_prq_delete( reconn_prq_leave( ctx->reconn_prq ) );
  free( pool_mem );
  FD_LOG_NOTICE(( "pass: test_standstill" ));
}

static uchar vote_history_request [ FD_KEYGUARD_SIGN_REQ_MTU ] __attribute__((aligned(FD_CHUNK_ALIGN)));
static uchar vote_history_response[ FD_CHUNK_SZ ]              __attribute__((aligned(FD_CHUNK_ALIGN)));

/* Joins client to a signer that has prepublished cnt zero signatures as
   its next responses. */

static void
sign_client_init( fd_keyguard_client_t * client,
                  ulong                  cnt ) {
  memset( client, 0, sizeof(fd_keyguard_client_t) );
  client->request        = fd_mcache_join( fd_mcache_new( bls_pubkey_request_mcache,  128UL, 0UL, 0UL ) );
  client->response       = fd_mcache_join( fd_mcache_new( bls_pubkey_response_mcache, 128UL, 0UL, 0UL ) );
  FD_TEST( client->request && client->response );
  client->request_depth  = 128UL;
  client->response_depth = 128UL;
  client->request_mem    = (fd_wksp_t *)vote_history_request;
  client->response_mem   = (fd_wksp_t *)vote_history_response;
  client->request_mtu    = sizeof(vote_history_request);
  client->response_mtu   = 64UL;
  for( ulong i=0UL; i<cnt; i++ ) fd_mcache_publish( client->response, 128UL, i, FD_KEYGUARD_SIGN_TYPE_ED25519, 0UL, 64UL, 0UL, 0UL, 0UL );
}

static void
file_make( int          dir_fd,
           char const * name,
           char const * text ) {
  int fd = openat( dir_fd, name, O_WRONLY|O_CREAT|O_TRUNC, 0644 );
  FD_TEST( -1!=fd );
  FD_TEST( (long)strlen( text )==write( fd, text, strlen( text ) ) );
  FD_TEST( !close( fd ) );
}

/* file_is returns whether name holds text, or if text is NULL, a vote
   history file for identity. */

static int
file_is( int                 dir_fd,
         char const *        name,
         char const *        text,
         fd_pubkey_t const * identity ) {
  uchar buf[ FD_VOTE_HISTORY_SERDE_DATA_OFF+32UL ] = {0};
  int   fd = openat( dir_fd, name, O_RDONLY );
  if( -1==fd ) return 0;
  long n = read( fd, buf, sizeof(buf) );
  FD_TEST( !close( fd ) );
  if( text ) return n==(long)strlen( text ) && !memcmp( buf, text, strlen( text ) );
  return n==(long)sizeof(buf) && FD_LOAD( uint, buf )==FD_VOTE_HISTORY_SERDE_KIND && fd_memeq( buf+FD_VOTE_HISTORY_SERDE_DATA_OFF, identity->uc, 32UL );
}

static ulong
file_root( int          dir_fd,
           char const * name ) {
  uchar buf[ FD_VOTE_HISTORY_SER_SZ ];
  int   fd = openat( dir_fd, name, O_RDONLY );
  FD_TEST( -1!=fd && read( fd, buf, sizeof(buf) )==(long)sizeof(buf) && !close( fd ) );
  return FD_LOAD( ulong, buf+FD_VOTE_HISTORY_SER_SZ-sizeof(ulong) );
}

/* write_vote_history writes a root past the votes votor cast.  It
   always fits. */

static void
test_write_vote_history( void ) {
  static fd_votor_tile_t ctx;
  sign_client_init( ctx.keyguard_client, 8UL );

  uchar bls_key[1][ FD_BLS_PUB_COMPRESSED_SZ ];
  fd_bls_sec_t sec[1];
  fd_bls_pub_t pub[1];
  build_bls_keys( bls_key, sec, pub, 1UL );
  ctx.votor = fd_votor_loop_join( fd_votor_loop_new( votor_scratch, 64UL, 42UL ) );
  fd_votor_loop_init             ( ctx.votor, &(fd_block_id_t){ .slot = 0UL }, 0L, 400000000L, (ushort)1, capture_sign_bls, NULL );
  fd_votor_loop_arm_skip_timeouts( ctx.votor, 0L );
  fd_votor_loop_advance_epoch    ( ctx.votor, 400000000L, 0UL, 0UL, bls_key[0] );

  fd_block_info_t block = {0};
  memset( &block.hash, 1, sizeof(fd_block_hash_t) );
  fd_votor_loop_process_replay( ctx.votor, 1UL, &block );
  fd_vote_t vote;
  uchar     reason;
  FD_TEST( fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) && vote.kind==FD_VOTE_KIND_NOTAR );

  char dir[] = "/tmp/test_write_vote_history_XXXXXX";
  FD_TEST( mkdtemp( dir ) );
  int dir_fd = open( dir, O_RDONLY|O_DIRECTORY );
  FD_TEST( -1!=dir_fd );
  ctx.vote_history_fd_dir = dir_fd;

  /* identity U */

  fd_pubkey_t id;
  char        name[ 2 ][ PATH_MAX ];
  memset( id.uc, 0x11, 32UL );
  FD_BASE58_ENCODE_32_BYTES( id.uc, b58 );
  FD_TEST( fd_cstr_printf_check( name[ 1 ], PATH_MAX, NULL, "vote_history-%s.bin", b58 ) );
  FD_TEST( fd_cstr_printf_check( name[ 0 ], PATH_MAX, NULL, "%s.swp", name[ 1 ] ) );

  ctx.id_key              = id;
  ctx.vote_history_fd_swp = openat( dir_fd, name[ 0 ], O_WRONLY|O_CREAT, 0644 );
  ctx.vote_history_fd     = openat( dir_fd, name[ 1 ], O_WRONLY|O_CREAT, 0644 );
  FD_TEST( -1!=ctx.vote_history_fd_swp && -1!=ctx.vote_history_fd );

  /* the first write, whose first bytes look like a txn message header */

  write_vote_history( &ctx );
  FD_TEST( file_is( dir_fd, name[ 1 ], NULL, &id ) );
  FD_TEST( file_root( dir_fd, name[ 1 ] )==FD_VOTOR_SLOTS_PER_WINDOW-1UL );

  /* a vote in slot 63 moves the root to the end of its window */

  ctx.highest_vote_or_lead_slot = 63UL;
  write_vote_history( &ctx );
  FD_TEST( file_is( dir_fd, name[ 1 ], NULL, &id ) );
  FD_TEST( file_root( dir_fd, name[ 1 ] )==63UL );

  /* The operator finishes an outstanding failover promotion.  The
     history file for the installed identity must cover the adopted vote. */
  ctx.init = 1;
  ctx.id_keyswitch = fd_keyswitch_join( fd_keyswitch_new( id_keyswitch_mem, FD_KEYSWITCH_STATE_UNLOCKED ) );
  fd_votor_hist_t history = { .anchor=0UL, .last_leader_slot=ULONG_MAX, .vote_bound=ULONG_MAX, .rec_cnt=1UL,
                              .rec={{ .slot=81UL, .flags=FD_VOTOR_HIST_FLAG_VOTED }} };
  uchar req[ FD_VOTOR_HIST_SER_MAX ];
  ulong sz;
  FD_TEST( !fd_votor_hist_ser( &history, req, sizeof(req), &sz ) );
  FD_TEST( failover_adopt_hist( &ctx, &id, req, sz ).result==FD_VOTOR_ADOPT_SUCCESS );
  failover_switched( &ctx );
  write_vote_history( &ctx );
  FD_TEST( file_is( dir_fd, name[ 1 ], NULL, &id ) && file_root( dir_fd, name[ 1 ] )==83UL );

  ctx.highest_vote_or_lead_slot = ULONG_MAX-1UL;
  write_vote_history( &ctx );
  FD_TEST( file_root( dir_fd, name[ 1 ] )==ULONG_MAX );

  for( ulong i=0UL; i<2UL; i++ ) FD_TEST( !unlinkat( dir_fd, name[ i ], 0 ) );
  FD_TEST( !close( ctx.vote_history_fd_swp ) && !close( ctx.vote_history_fd ) );
  FD_TEST( !close( dir_fd ) );
  FD_TEST( !rmdir( dir ) );
  fd_votor_loop_delete( fd_votor_loop_leave( ctx.votor ) );

  FD_LOG_NOTICE(( "pass: test_write_vote_history" ));
}

/* Booting waits to vote past the identity's vote history file, so a
   notar vote cast before it is never followed by a skip vote in its
   slot. */

static void
test_boot_vote_history_floor( void ) {
  fd_sha512_t sha[ 1 ];
  FD_TEST( fd_sha512_join( fd_sha512_new( sha ) ) );
  uchar keypair[ 64 ];
  memset( keypair, 7, 32UL );
  fd_ed25519_public_from_private( keypair+32UL, keypair, sha );

  char dir[] = "/tmp/test_boot_vote_history_floor_XXXXXX";
  FD_TEST( mkdtemp( dir ) );
  int dir_fd = open( dir, O_RDONLY|O_DIRECTORY );
  FD_TEST( -1!=dir_fd );

  char  json[ 512 ];
  char * p = fd_cstr_init( json );
  p = fd_cstr_append_char( p, '[' );
  for( ulong i=0UL; i<64UL; i++ ) {
    if( i ) p = fd_cstr_append_char( p, ',' );
    p = fd_cstr_append_uchar_as_text( p, 0, 0, keypair[ i ], fd_uint_base10_dig_cnt( keypair[ i ] ) );
  }
  p = fd_cstr_append_char( p, ']' );
  fd_cstr_fini( p );
  file_make( dir_fd, "identity.json", json );

  /* before the restart, a notar vote for slot 1 */

  uchar bls_key[1][ FD_BLS_PUB_COMPRESSED_SZ ];
  fd_bls_sec_t sec[1];
  fd_bls_pub_t pub[1];
  build_bls_keys( bls_key, sec, pub, 1UL );
  fd_votor_loop_t * votor = fd_votor_loop_join( fd_votor_loop_new( votor_scratch, 64UL, 42UL ) );
  fd_votor_loop_init         ( votor, &(fd_block_id_t){ .slot = 0UL }, 0L, 400000000L, (ushort)1, capture_sign_bls, NULL );
  fd_votor_loop_advance_epoch( votor, 400000000L, 0UL, 0UL, bls_key[0] );
  fd_block_info_t block = {0};
  memset( &block.hash, 1, sizeof(fd_block_hash_t) );
  fd_votor_loop_process_replay( votor, 1UL, &block );
  fd_vote_t vote;
  uchar     reason;
  FD_TEST( fd_votor_loop_poll_vote( votor, &vote, &reason ) && vote.kind==FD_VOTE_KIND_NOTAR && fd_vote_slot( &vote )==1UL );

  uchar buf[ FD_VOTE_HISTORY_SER_SZ ];
  ulong sz = FD_VOTE_HISTORY_SER_SZ;
  fd_vote_history_ser( keypair+32UL, FD_VOTOR_SLOTS_PER_WINDOW-1UL, buf );
  fd_ed25519_sign( buf+FD_VOTE_HISTORY_SERDE_SIG_OFF, buf+FD_VOTE_HISTORY_SERDE_DATA_OFF, sz-FD_VOTE_HISTORY_SERDE_DATA_OFF, keypair+32UL, keypair, sha );
  fd_votor_loop_delete( fd_votor_loop_leave( votor ) );

  FD_BASE58_ENCODE_32_BYTES( keypair+32UL, id_b58 );
  char name[ PATH_MAX ];
  char name_swp[ PATH_MAX ];
  char name_bak[ PATH_MAX ];
  FD_TEST( fd_cstr_printf_check( name,     PATH_MAX, NULL, "vote_history-%s.bin",     id_b58 ) );
  FD_TEST( fd_cstr_printf_check( name_swp, PATH_MAX, NULL, "vote_history-%s.bin.swp", id_b58 ) );
  FD_TEST( fd_cstr_printf_check( name_bak, PATH_MAX, NULL, "vote_history-%s.bin.bak", id_b58 ) );
  int fd = openat( dir_fd, name, O_WRONLY|O_CREAT|O_TRUNC, 0644 );
  FD_TEST( -1!=fd && (long)sz==write( fd, buf, sz ) && !close( fd ) );

  /* the boot, then one without vote history files */

  ulong       ctx_sz = sizeof(fd_votor_tile_t)+auth_vtr_footprint()+4096UL;
  fd_wksp_t * wksp   = fd_wksp_new_anonymous( FD_SHMEM_NORMAL_PAGE_SZ, ctx_sz/FD_SHMEM_NORMAL_PAGE_SZ+2UL, fd_shmem_cpu_idx( 0UL ), "test_boot_vote_history_floor", 0UL );
  FD_TEST( wksp );
  void * mem = fd_wksp_alloc_laddr( wksp, alignof(fd_votor_tile_t), ctx_sz, 1UL );
  FD_TEST( mem );

  static fd_topo_t topo[1];
  fd_topo_tile_t * tile = topo->tiles;
  topo->workspaces[ 0 ].wksp = wksp;
  topo->objs[ 0 ].offset     = fd_wksp_gaddr( wksp, mem );
  FD_TEST( fd_cstr_printf_check( tile->votor.identity_key_path, PATH_MAX, NULL, "%s/identity.json", dir ) );
  FD_TEST( fd_cstr_printf_check( tile->votor.vote_history_path, PATH_MAX, NULL, "%s",               dir ) );
  tile->votor.target_uid = getuid();
  tile->votor.target_gid = getgid();

  ulong floor[2] = { FD_VOTOR_SLOTS_PER_WINDOW, 0UL };
  for( ulong i=0UL; i<2UL; i++ ) {
    if( i==1UL ) FD_TEST( !unlinkat( dir_fd, name, 0 ) && !unlinkat( dir_fd, name_swp, 0 ) && !unlinkat( dir_fd, name_bak, 0 ) );
    privileged_init( topo, tile );
    fd_votor_tile_t * ctx = mem;
    FD_TEST( ctx->vote_history_slot==floor[ i ] );

    /* as unprivileged_init: no skip vote in slot 1's window */

    votor = fd_votor_loop_join( fd_votor_loop_new( votor_scratch, 64UL, 42UL ) );
    fd_votor_loop_init         ( votor, &(fd_block_id_t){ .slot = 0UL }, 0L, 400000000L, (ushort)1, capture_sign_bls, NULL );
    fd_votor_loop_advance_epoch( votor, 400000000L, 0UL, 0UL, bls_key[0] );
    fd_votor_loop_handle_skip_timeout( votor, 1UL );
    FD_TEST( fd_votor_loop_poll_vote( votor, &vote, &reason ) && ( fd_vote_slot( &vote )>=ctx->vote_history_slot )==!floor[ i ] );
    fd_votor_loop_delete( fd_votor_loop_leave( votor ) );

    FD_TEST( !close( ctx->vote_history_fd_swp ) && !close( ctx->vote_history_fd ) && !close( ctx->vote_history_fd_bak ) && !close( ctx->vote_history_fd_dir ) );
  }

  FD_TEST( !unlinkat( dir_fd, name, 0 ) && !unlinkat( dir_fd, name_swp, 0 ) && !unlinkat( dir_fd, name_bak, 0 ) && !unlinkat( dir_fd, "identity.json", 0 ) );
  FD_TEST( !close( dir_fd ) && !rmdir( dir ) );
  fd_wksp_free_laddr( mem );
  fd_wksp_delete_anonymous( wksp );

  FD_LOG_NOTICE(( "pass: test_boot_vote_history_floor" ));
}


/* Skip certs that make a later window ParentReady in the same burst as
   ours: the leader gate reads the pool, which knows at once, not the
   delivered events, so our window is given up, not led. */

static void
test_leader_window_superseded( void ) {
  static fd_votor_tile_t ctx[1];
  memset( ctx, 0, sizeof(fd_votor_tile_t) );
  ctx->id_key.uc[ 0 ] = 1;
  ctx->vote_history_fd_dir = -1;
  fd_clock_tile_init( ctx->clock );

  ulong const slot_max = 4UL*FD_VOTOR_SLOTS_PER_WINDOW+FD_VOTOR_REWARD_SLOT_DELTA; /* room for two windows of skips */
  void * pool_mem  = aligned_alloc( fd_votor_pool_align(), fd_ulong_align_up( fd_votor_pool_footprint( slot_max, QUIC_DGRAM_BURST ), fd_votor_pool_align() ) );
  void * votor_mem = aligned_alloc( fd_votor_loop_align(), fd_ulong_align_up( fd_votor_loop_footprint( slot_max                   ), fd_votor_loop_align() ) );
  FD_TEST( pool_mem && votor_mem );
  ctx->pool        = fd_votor_pool_join( fd_votor_pool_new( pool_mem,  slot_max, QUIC_DGRAM_BURST, 42UL ) );
  ctx->votor       = fd_votor_loop_join( fd_votor_loop_new( votor_mem, slot_max, 42UL ) );
  ctx->peers       = peers_join( peers_new( park_peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
  ctx->reconn_prq  = reconn_prq_join( reconn_prq_new( reconn_prq_mem, RECONN_MAX ) );
  ctx->quic_client = park_quic( park_quic_mem[ 0 ], FD_QUIC_ROLE_CLIENT );
  ctx->quic_server = park_quic( park_quic_mem[ 1 ], FD_QUIC_ROLE_SERVER );
  static uchar mleaders_mem[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
  ctx->mleaders    = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders_mem ) );
  FD_TEST( ctx->pool && ctx->votor && ctx->peers && ctx->reconn_prq && ctx->mleaders );
  for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) ctx->reward_votes[ i ].slot = ULONG_MAX;
  ctx->next_leader_slot = ULONG_MAX;
  ctx->ns_per_slot      = 400000000L;
  ctx->standstill_slot  = ULONG_MAX;
  ctx->standstill_ts    = LONG_MAX;
  fd_votor_pool_standstill_iter_init( ctx->standstill_iter, ctx->pool );

  fd_vote_stake_weight_t stakes[ TEST_VOTER_MAX ];
  build_stakes( stakes, 3UL, 10UL );
  fd_epoch_info_t * epoch_info = test_epoch( stakes, 3UL, 1 );
  long now = fd_clock_tile_now( ctx->clock );
  fd_votor_pool_from_genesis ( ctx->pool,  &(fd_block_id_t){ .slot = 0UL } );
  fd_votor_pool_advance_epoch( ctx->pool,  epoch_info, USHORT_MAX, 0UL );
  fd_votor_loop_init         ( ctx->votor, &(fd_block_id_t){ .slot = 0UL }, now, ctx->ns_per_slot, 1, park_sign, ctx );
  fd_votor_loop_advance_epoch( ctx->votor, ctx->ns_per_slot, 0UL, 0UL, NULL );
  ctx->shred_version = 1;
  ctx->init          = 1;
  while( fd_votor_pool_poll_pool_event( ctx->pool, &ctx->scratch.pool_event ) ); /* genesis' own window */
  ctx->highest_parent_ready_slot = 0UL;

  /* Skips of slots 1..2W-1 make windows W and 2W ParentReady at once,
     both events queued.  We lead window W. */
  ulong W = FD_VOTOR_SLOTS_PER_WINDOW;
  for( ulong slot=1UL; slot<2UL*W; slot++ ) {
    fd_cert_t skip = standstill_cert( FD_CERT_KIND_SKIP, slot );
    FD_TEST( fd_votor_pool_add_cert( ctx->pool, &skip, 1, ctx->scratch.bad )==FD_VOTOR_POOL_SUCCESS );
  }
  FD_TEST( fd_votor_pool_wait_for_parent_ready( ctx->pool, W ).slot!=ULONG_MAX );
  FD_TEST( fd_votor_pool_highest_parent_ready( ctx->pool )==2UL*W );
  FD_TEST( ctx->highest_parent_ready_slot<W ); /* none delivered */

  /* A real votor_out so after_credit can run; the gate runs in step 1,
     before step 4a delivers any queued ParentReady. */
  fd_frag_meta_t * mcache = fd_mcache_join( fd_mcache_new( reward_mcache_mem, 128UL, 0UL, 0UL ) );
  FD_TEST( mcache );
  ctx->votor_out_mem    = reward_out_mem;
  ctx->votor_out_chunk0 = 0UL;
  ctx->votor_out_chunk  = 0UL;
  ctx->votor_out_wmark  = REWARD_OUT_WMARK;
  fd_frag_meta_t *  mcaches[1]      = { mcache };
  ulong             seqs[1]         = { 0UL };
  ulong             depths[1]       = { 128UL };
  ulong             cr_avail[1]     = { ULONG_MAX };
  ulong             min_cr_avail[1] = { ULONG_MAX };
  int               reliable[1]     = { 0 };
  fd_stem_context_t stem[1]         = {{ .mcaches = mcaches, .seqs = seqs, .depths = depths, .cr_avail = cr_avail, .min_cr_avail = min_cr_avail, .out_reliable = reliable }};

  ctx->next_leader_slot = W;
  int charge_busy = 0;
  int poll_in     = 1;
  after_credit( ctx, stem, &poll_in, &charge_busy );
  FD_TEST( ctx->next_leader_slot==ULONG_MAX ); /* no later slot of ours in the empty schedule */
  FD_TEST( ctx->metrics.leader_window_superseded==1UL );
  for( ulong i=0UL; i<seqs[ 0 ]; i++ ) FD_TEST( mcache[ fd_mcache_line_idx( i, 128UL ) ].sig!=FD_VOTOR_SIG_LEADER ); /* never led */

  reconn_prq_delete( reconn_prq_leave( ctx->reconn_prq ) );
  free( votor_mem );
  free( pool_mem );
  FD_LOG_NOTICE(( "pass: test_leader_window_superseded" ));
}

/* OPTIMISTIC_LEADER: when replay completes the last block of the window
   before ours, votor tells replay it may start our window on that block,
   with LEADER's gates, once per window, and never once ParentReady has
   reached our window. */

static ulong
count_votor_sig( fd_frag_meta_t const * mcache,
                 ulong                  seq0,
                 ulong                  seq1,
                 ulong                  sig ) {
  ulong n = 0UL;
  for( ulong i=seq0; i<seq1; i++ ) n += (ulong)( mcache[ fd_mcache_line_idx( i, 128UL ) ].sig==sig );
  return n;
}

static void
test_optimistic_leader( void ) {
  static fd_votor_tile_t ctx[1];
  memset( ctx, 0, sizeof(fd_votor_tile_t) );
  ctx->id_key.uc[ 0 ] = 1;
  ctx->vote_history_fd_dir = -1;
  fd_clock_tile_init( ctx->clock );

  ulong const slot_max = 4UL*FD_VOTOR_SLOTS_PER_WINDOW+FD_VOTOR_REWARD_SLOT_DELTA;
  void * pool_mem  = aligned_alloc( fd_votor_pool_align(), fd_ulong_align_up( fd_votor_pool_footprint( slot_max, QUIC_DGRAM_BURST ), fd_votor_pool_align() ) );
  void * votor_mem = aligned_alloc( fd_votor_loop_align(), fd_ulong_align_up( fd_votor_loop_footprint( slot_max                   ), fd_votor_loop_align() ) );
  FD_TEST( pool_mem && votor_mem );
  ctx->pool  = fd_votor_pool_join( fd_votor_pool_new( pool_mem,  slot_max, QUIC_DGRAM_BURST, 42UL ) );
  ctx->votor = fd_votor_loop_join( fd_votor_loop_new( votor_mem, slot_max, 42UL ) );
  FD_TEST( ctx->pool && ctx->votor );

  fd_vote_stake_weight_t stakes[ TEST_VOTER_MAX ];
  build_stakes( stakes, 3UL, 10UL );
  fd_epoch_info_t * epoch_info = test_epoch( stakes, 3UL, 1 );
  fd_votor_pool_from_genesis ( ctx->pool, &(fd_block_id_t){ .slot = 0UL } );
  fd_votor_pool_advance_epoch( ctx->pool, epoch_info, USHORT_MAX, 0UL );
  while( fd_votor_pool_poll_pool_event( ctx->pool, &ctx->scratch.pool_event ) ); /* genesis' own window */
  ctx->init                   = 1;
  ctx->optimistic_leader_slot = ULONG_MAX;
  ctx->in_kind[ 0 ]           = IN_KIND_REPLAY; /* after_frag on a SLOT_COMPLETED of completed_block */
  ctx->hist_out_idx           = ULONG_MAX;      /* no failover tile to publish the history to */

  fd_frag_meta_t * mcache = fd_mcache_join( fd_mcache_new( reward_mcache_mem, 128UL, 0UL, 0UL ) );
  FD_TEST( mcache );
  ctx->votor_out_mem    = reward_out_mem;
  ctx->votor_out_chunk0 = 0UL;
  ctx->votor_out_chunk  = 0UL;
  ctx->votor_out_wmark  = REWARD_OUT_WMARK;
  fd_frag_meta_t *  mcaches[1]      = { mcache };
  ulong             seqs[1]         = { 0UL };
  ulong             depths[1]       = { 128UL };
  ulong             cr_avail[1]     = { ULONG_MAX };
  ulong             min_cr_avail[1] = { ULONG_MAX };
  int               reliable[1]     = { 0 };
  fd_stem_context_t stem[1]         = {{ .mcaches = mcaches, .seqs = seqs, .depths = depths, .cr_avail = cr_avail, .min_cr_avail = min_cr_avail, .out_reliable = reliable }};

  /* We lead window 2W.  Skips of 1..W-1 make window W ParentReady, not
     ours.  The last block of window W, slot 2W-1, completes. */
  ulong W = FD_VOTOR_SLOTS_PER_WINDOW;
  for( ulong slot=1UL; slot<W; slot++ ) {
    fd_cert_t skip = standstill_cert( FD_CERT_KIND_SKIP, slot );
    FD_TEST( fd_votor_pool_add_cert( ctx->pool, &skip, 1, ctx->scratch.bad )==FD_VOTOR_POOL_SUCCESS );
  }
  FD_TEST( fd_votor_pool_highest_parent_ready( ctx->pool )==W );
  fd_block_id_t last = { .slot = 2UL*W-1UL }; memset( &last.hash, 7, sizeof(fd_block_hash_t) );

  /* Gates: not our next window, not a window's last block, failover
     without vote authority, the block's window not ParentReady. */
  for( int c=0; c<4; c++ ) {
    ctx->next_leader_slot = 2UL*W; ctx->completed_block = last; ctx->failover_enabled = 0; ctx->vote_authority = 1;
    switch( c ) {
    case 0: ctx->next_leader_slot = 3UL*W;                                    break; /* not our next window */
    case 1: ctx->completed_block.slot = 2UL*W-2UL;                            break; /* not the window's last block */
    case 2: ctx->failover_enabled = 1; ctx->vote_authority = 0;               break; /* failover standby */
    case 3: ctx->completed_block.slot = 3UL*W-1UL; ctx->next_leader_slot = 3UL*W; break; /* its window not ParentReady */
    }
    ulong seq0 = seqs[ 0 ];
    after_frag( ctx, 0UL, 0UL, REPLAY_SIG_SLOT_COMPLETED, 0UL, 0UL, 0UL, stem );
    FD_TEST( seqs[ 0 ]==seq0 && ctx->optimistic_leader_slot==ULONG_MAX );
  }

  /* Sent, once, naming the completed block, with the window recorded. */
  ctx->next_leader_slot = 2UL*W; ctx->completed_block = last; ctx->failover_enabled = 0;
  ulong seq0 = seqs[ 0 ];
  after_frag( ctx, 0UL, 0UL, REPLAY_SIG_SLOT_COMPLETED, 0UL, 0UL, 0UL, stem );
  FD_TEST( count_votor_sig( mcache, seq0, seqs[ 0 ], FD_VOTOR_SIG_OPTIMISTIC_LEADER )==1UL );
  fd_votor_leader_t const * opt = &((fd_votor_msg_t const *)fd_chunk_to_laddr_const( reward_out_mem, mcache[ fd_mcache_line_idx( seq0, 128UL ) ].chunk ))->leader;
  FD_TEST( opt->slot==2UL*W && opt->parent_slot==2UL*W-1UL && !memcmp( opt->parent_block_id.uc, &last.hash, 32UL ) );
  FD_TEST( ctx->optimistic_leader_slot==2UL*W && ctx->highest_vote_or_lead_slot>=3UL*W-1UL );
  seq0 = seqs[ 0 ];
  after_frag( ctx, 0UL, 0UL, REPLAY_SIG_SLOT_COMPLETED, 0UL, 0UL, 0UL, stem );                              /* another fork's last block */
  FD_TEST( seqs[ 0 ]==seq0 );

  /* Once ParentReady reached our window, LEADER names the parent: no
     OPTIMISTIC_LEADER for it.  Skips of W..2W-1 make window 2W ParentReady. */
  ctx->optimistic_leader_slot = ULONG_MAX;
  for( ulong slot=W; slot<2UL*W; slot++ ) {
    fd_cert_t skip = standstill_cert( FD_CERT_KIND_SKIP, slot );
    FD_TEST( fd_votor_pool_add_cert( ctx->pool, &skip, 1, ctx->scratch.bad )==FD_VOTOR_POOL_SUCCESS );
  }
  FD_TEST( fd_votor_pool_highest_parent_ready( ctx->pool )>=2UL*W );
  seq0 = seqs[ 0 ];
  after_frag( ctx, 0UL, 0UL, REPLAY_SIG_SLOT_COMPLETED, 0UL, 0UL, 0UL, stem );
  FD_TEST( seqs[ 0 ]==seq0 && ctx->optimistic_leader_slot==ULONG_MAX );

  free( votor_mem );
  free( pool_mem );
  FD_LOG_NOTICE(( "pass: test_optimistic_leader" ));
}

/* reward_vote_sig returns the signature of the voter at rank over the
   vote of kind for slot and hash. */

static fd_bls_sig_t
reward_vote_sig( fd_epoch_info_t const * epoch_info,
                 ulong                   rank,
                 uint                    kind,
                 ulong                   slot,
                 fd_block_hash_t const * hash ) {
  uchar        msg[ FD_VOTE_SIGNING_SER_MAX ];
  ulong        msg_sz = fd_vote_signing_ser( kind, slot, hash, 1, msg );
  fd_bls_sec_t sec;     voter_sec( &sec, (ulong)epoch_info->validators[ rank ].id_key[ 0 ]-1UL );
  fd_bls_sig_t sig;     fd_bls_sec_sign( &sec, msg, msg_sz, &sig );
  return sig;
}

/* A leader's reward certs, published again after later votes, include
   the voters that verify. */

static void
test_reward_certs( void ) {
  static fd_votor_tile_t ctx;

  fd_vote_stake_weight_t stakes[ TEST_VOTER_MAX ];
  build_stakes( stakes, 4UL, 10UL );
  fd_epoch_info_t * epoch_info = test_epoch( stakes, 4UL, 1 );
  ctx.curr_epoch_info = epoch_info;
  ctx.curr_epoch_slot = 0UL;
  ctx.next_epoch_slot = ULONG_MAX;
  ctx.shred_version   = 1;
  ctx.pool            = test_pool( epoch_info, 0UL );
  ctx.peers           = peers_join( peers_new( peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
  ctx.reconn_prq      = reconn_prq_join( reconn_prq_new( reconn_prq_mem, RECONN_MAX ) );
  FD_TEST( ctx.peers && ctx.reconn_prq );
  fd_clock_tile_init( ctx.clock );
  for( ulong i=0UL; i<FD_VOTOR_SLOTS_PER_WINDOW; i++ ) ctx.reward_certs[ i ].slot = ULONG_MAX;

  fd_frag_meta_t * mcache = fd_mcache_join( fd_mcache_new( reward_mcache_mem, 128UL, 0UL, 0UL ) );
  FD_TEST( mcache );
  ctx.votor_out_mem    = reward_out_mem;
  ctx.votor_out_chunk0 = 0UL;
  ctx.votor_out_chunk  = 0UL;
  ctx.votor_out_wmark  = REWARD_OUT_WMARK;
  fd_frag_meta_t *  mcaches[1]      = { mcache };
  ulong             seqs[1]         = { 0UL };
  ulong             depths[1]       = { 128UL };
  ulong             cr_avail[1]     = { ULONG_MAX };
  ulong             min_cr_avail[1] = { ULONG_MAX };
  int               reliable[1]     = { 0 };
  fd_stem_context_t stem[1]         = {{ .mcaches = mcaches, .seqs = seqs, .depths = depths, .cr_avail = cr_avail, .min_cr_avail = min_cr_avail, .out_reliable = reliable }};

  ulong           slot = 2UL;
  fd_block_hash_t hash; memset( &hash, 9, sizeof(fd_block_hash_t) );
  fd_vote_t       vote = { .kind = FD_VOTE_KIND_NOTAR, .notar = { .slot = slot, .rank = 0, .shred_version = 1 } };
  memcpy( &vote.notar.block_hash, &hash, sizeof(fd_block_hash_t) );
  vote.notar.sig = reward_vote_sig( epoch_info, 0UL, FD_VOTE_KIND_NOTAR, slot, &hash );
  uchar quorum;
  FD_TEST( fd_votor_pool_add_vote( ctx.pool, &vote, 0, ctx.scratch.bad, &quorum )==FD_VOTOR_POOL_SUCCESS );

  publish_reward_cert( &ctx, stem, slot );
  FD_TEST( seqs[0]==1UL );
  fd_frag_meta_t const *    meta   = mcache+fd_mcache_line_idx( 0UL, 128UL );
  fd_votor_reward_t const * reward = &((fd_votor_msg_t const *)fd_chunk_to_laddr_const( ctx.votor_out_mem, meta->chunk ))->reward;
  FD_TEST( meta->sig==FD_VOTOR_SIG_REWARD && reward->slot==slot && fd_bls_set_cnt( reward->agg_notar.set )==1UL );
  FD_TEST( ctx.reward_certs[ slot%FD_VOTOR_SLOTS_PER_WINDOW ].slot==slot && !ctx.reward_certs[ slot%FD_VOTOR_SLOTS_PER_WINDOW ].dirty );

  /* A late vote failing verify is left out and its voter banned.  A late
     vote that verifies is included. */

  vote.notar.rank = 3;
  vote.notar.sig  = reward_vote_sig( epoch_info, 2UL, FD_VOTE_KIND_NOTAR, slot, &hash );
  FD_TEST( fd_votor_pool_add_vote( ctx.pool, &vote, 0, ctx.scratch.bad, &quorum )==FD_VOTOR_POOL_SUCCESS );
  fd_pubkey_t bad_id; memcpy( bad_id.uc, epoch_info->validators[3].id_key, sizeof(fd_pubkey_t) );
  peer_t * bad_peer = peers_insert( ctx.peers, bad_id );
  bad_peer->ban_ts         = LONG_MIN;
  bad_peer->tx_conn        = NULL;
  memset( bad_peer->rx_conn, 0, sizeof(bad_peer->rx_conn) );
  bad_peer->reconn_pending = 0;
  publish_reward_cert( &ctx, stem, slot );
  FD_TEST( seqs[0]==2UL && bad_peer->ban_ts!=LONG_MIN );
  meta   = mcache+fd_mcache_line_idx( 1UL, 128UL );
  reward = &((fd_votor_msg_t const *)fd_chunk_to_laddr_const( ctx.votor_out_mem, meta->chunk ))->reward;
  FD_TEST( fd_bls_set_cnt( reward->agg_notar.set )==1UL && fd_bls_set_test( reward->agg_notar.set, 0UL ) );

  vote.kind = FD_VOTE_KIND_SKIP;
  vote.skip = (fd_vote_skip_t){ .slot = slot, .rank = 1, .shred_version = 1, .sig = reward_vote_sig( epoch_info, 1UL, FD_VOTE_KIND_SKIP, slot, NULL ) };
  FD_TEST( fd_votor_pool_add_vote( ctx.pool, &vote, 0, ctx.scratch.bad, &quorum )==FD_VOTOR_POOL_SUCCESS );
  publish_reward_cert( &ctx, stem, slot );
  FD_TEST( seqs[0]==3UL );
  meta   = mcache+fd_mcache_line_idx( 2UL, 128UL );
  reward = &((fd_votor_msg_t const *)fd_chunk_to_laddr_const( ctx.votor_out_mem, meta->chunk ))->reward;
  FD_TEST( fd_bls_set_cnt( reward->agg_notar.set )==1UL && fd_bls_set_cnt( reward->agg_skip.set )==1UL && fd_bls_set_test( reward->agg_skip.set, 1UL ) );

  peers_delete( peers_leave( ctx.peers ) );
  fd_votor_pool_delete( fd_votor_pool_leave( ctx.pool ) );
  FD_LOG_NOTICE(( "pass: test_reward_certs" ));
}

/* Test that an adopted history raises the leader floor, and a lower one
   leaves it alone. */

static void
test_history_raises_the_leader_floor( void ) {
  static fd_votor_tile_t ctx;
  hist_setup( &ctx );

  fd_votor_hist_t hist = { .anchor = 0UL, .last_leader_slot = 12UL, .vote_bound = 17UL, .rec_cnt = 1UL };
  hist.rec[ 0 ].slot  = 1UL;
  hist.rec[ 0 ].flags = FD_VOTOR_HIST_FLAG_VOTED;
  uchar req[ FD_VOTOR_HIST_SER_MAX ];
  ulong req_sz;
  FD_TEST( !fd_votor_hist_ser( &hist, req, sizeof(req), &req_sz ) );
  fd_votor_adopt_result_t result = failover_adopt_hist( &ctx, &ctx.id_key, req, req_sz );
  FD_TEST( result.result==FD_VOTOR_ADOPT_SUCCESS && result.vote_slot==1UL && result.vote_bound==17UL );
  FD_TEST( fd_votor_loop_failover_get_vote_bound( ctx.votor )==ULONG_MAX );
  FD_TEST( fd_votor_loop_failover_get_staged_vote_bound( ctx.votor )==17UL );
  FD_TEST( ctx.staged_last_leader_slot==fd_first_slot_in_window( 17UL ) && failover_leader_floor( &ctx )==ULONG_MAX );

  hist.last_leader_slot = 4UL;
  hist.vote_bound       = 6UL;
  FD_TEST( !fd_votor_hist_ser( &hist, req, sizeof(req), &req_sz ) );
  result = failover_adopt_hist( &ctx, &ctx.id_key, req, req_sz );
  FD_TEST( result.result==FD_VOTOR_ADOPT_SUCCESS && result.vote_bound==17UL );
  FD_TEST( ctx.staged_last_leader_slot==fd_first_slot_in_window( 17UL ) );

  uchar empty[ FD_VOTOR_ADOPT_EMPTY_SZ ];
  FD_STORE( ulong, empty, 2UL );
  result = failover_adopt_hist( &ctx, &ctx.id_key, empty, sizeof(empty) );
  FD_TEST( result.result==FD_VOTOR_ADOPT_SUCCESS && result.vote_bound==17UL );
  FD_TEST( ctx.staged_last_leader_slot==fd_first_slot_in_window( 17UL ) && ctx.staged_tip==1UL );
  failover_switched( &ctx );
  FD_TEST( failover_leader_floor( &ctx )==fd_first_slot_in_window( 17UL ) );

  /* A history older than the votes this machine sent as that identity
     is rejected, one for another identity is not. */
  ctx.last_vote_slot = 3UL;
  ctx.last_vote_key  = ctx.id_key;
  result = failover_adopt_hist( &ctx, &ctx.id_key, req, req_sz );
  FD_TEST( result.result==FD_VOTOR_ADOPT_ERR_STALE );
  fd_pubkey_t other; fd_memset( other.uc, 0x77, 32UL );
  result = failover_adopt_hist( &ctx, &other, req, req_sz );
  FD_TEST( result.result==FD_VOTOR_ADOPT_SUCCESS && result.vote_bound==6UL );
  fd_votor_hist_t exported;
  fd_votor_loop_failover_hist_export( ctx.votor, failover_leader_floor( &ctx ), &exported );
  FD_TEST( exported.vote_bound==17UL && exported.last_leader_slot==fd_first_slot_in_window( 17UL ) );

  /* Staging the installed identity again after staging another identity
     preserves its retained bounds, and a failover demotion while another
     identity is staged discards only the staged state. */
  fd_pubkey_t saved_id = ctx.id_key;
  hist.rec[ 0 ].slot = 3UL;
  FD_TEST( !fd_votor_hist_ser( &hist, req, sizeof(req), &req_sz ) );
  result = failover_adopt_hist( &ctx, &saved_id, req, req_sz );
  FD_TEST( result.result==FD_VOTOR_ADOPT_SUCCESS && result.vote_bound==17UL );
  FD_TEST( ctx.staged_last_leader_slot==fd_first_slot_in_window( 17UL ) );

  result = failover_adopt_hist( &ctx, &other, req, req_sz );
  FD_TEST( result.result==FD_VOTOR_ADOPT_SUCCESS && result.vote_bound==6UL );
  fd_memset( ctx.id_key.uc, 0x99, 32UL );
  ctx.id_keyswitch->failover = 1UL;
  failover_switched( &ctx );
  FD_TEST( !ctx.vote_authority && !fd_votor_loop_failover_has_staged_hist( ctx.votor ) );
  FD_TEST( fd_pubkey_eq( &ctx.failover_key, &saved_id ) );
  FD_TEST( fd_votor_loop_failover_get_vote_bound( ctx.votor )==17UL );
  FD_TEST( failover_leader_floor( &ctx )==fd_first_slot_in_window( 17UL ) );

  hist_teardown( &ctx );
}

/* An operator can install the target of an unfinished promotion, or a
   different identity.  Only the target inherits the imported votes. */
static void
test_operator_switch_after_adoption( int install_target ) {
  static fd_votor_tile_t ctx;
  hist_setup( &ctx );
  fd_pubkey_t target;
  fd_memset( target.uc, 0x77, sizeof(target) );

  /* Keep a vote the local identity made before the promotion. */
  fd_vote_t vote;
  uchar reason;
  fd_votor_loop_handle_skip_timeout( ctx.votor, 4UL );
  for( ulong slot=4UL; slot<8UL; slot++ )
    FD_TEST( fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) && fd_vote_slot( &vote )==slot );

  ctx.highest_completed_slot = 16UL;
  fd_votor_hist_t hist = { .anchor=16UL,
                           .last_leader_slot=8UL,
                           .vote_bound=9UL,
                           .rec_cnt=1UL,
                           .rec={{ .slot=12UL, .flags=FD_VOTOR_HIST_FLAG_VOTED | FD_VOTOR_HIST_FLAG_RETIRED }} };
  uchar req[ FD_VOTOR_HIST_SER_MAX ];
  ulong sz;
  FD_TEST( !fd_votor_hist_ser( &hist, req, sizeof(req), &sz ) );
  FD_TEST( failover_adopt_hist( &ctx, &target, req, sz ).result==FD_VOTOR_ADOPT_SUCCESS );
  fd_votor_hist_t exported;
  fd_votor_loop_failover_hist_export( ctx.votor, failover_leader_floor( &ctx ), &exported );
  FD_TEST( !exported.anchor && fd_votor_hist_tip( &exported )==7UL ); /* the installed key never voted on slot 12 */
  FD_TEST( exported.vote_bound==ULONG_MAX && exported.last_leader_slot==ULONG_MAX );

  if( install_target ) ctx.id_key = target;
  else                 fd_memset( ctx.id_key.uc, 0x88, sizeof(fd_pubkey_t) );
  ctx.id_keyswitch->failover = 0UL;
  failover_switched( &ctx );
  FD_TEST( ctx.vote_authority && !fd_votor_loop_failover_has_staged_hist( ctx.votor ) );
  FD_TEST( fd_votor_loop_metrics( ctx.votor ).highest_final_slot==(install_target ? 16UL : 0UL) );
  FD_TEST( fd_votor_loop_failover_get_vote_bound( ctx.votor )==(install_target ? 9UL : ULONG_MAX) );
  FD_TEST( ctx.failover_last_leader_slot==(install_target ? 8UL : ULONG_MAX) );
  FD_TEST( ctx.highest_vote_or_lead_slot==(install_target ? 12UL : 0UL) );
  fd_votor_loop_handle_skip_timeout( ctx.votor, 4UL );
  FD_TEST( !fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) );
  fd_votor_loop_handle_skip_timeout( ctx.votor, 12UL );
  if( install_target ) FD_TEST( !fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) );
  else                 FD_TEST( fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) && fd_vote_slot( &vote )==12UL );
  hist_teardown( &ctx );
}

/* Test that the votor behaves as usual when the failover links are
   absent. */

static void
test_failover_off( void ) {
  static fd_votor_tile_t ctx;
  static fd_topo_t       topo[1];
  static fd_topo_tile_t  tile[1];
  static auth_vtr_t      auth_vtr_mem[ 1UL<<AUTH_VTR_LG_SLOT_CNT ];
  static uchar           peers_mem[ 1UL<<20 ] __attribute__((aligned(128)));
  static uchar           mleaders_mem[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
  static fd_keyswitch_t  av_keyswitch_mem[1];
  static fd_aio_t        aio_mem[1];
  memset( &ctx, 0, sizeof(fd_votor_tile_t) );
  memset( topo, 0, sizeof(fd_topo_t)       );
  memset( tile, 0, sizeof(fd_topo_tile_t)  );

  fd_vote_stake_weight_t stakes[ TEST_VOTER_MAX ];
  build_stakes( stakes, 3UL, 10UL );
  fd_epoch_info_t * epoch_info = test_epoch( stakes, 3UL, 1 );
  memcpy( ctx.id_key.uc, epoch_info->validators[0].id_key, sizeof(fd_pubkey_t) );
  failover_init( &ctx, topo, tile );
  FD_TEST( !ctx.failover_enabled && ctx.vote_authority );
  FD_TEST( ctx.hist_out_idx==ULONG_MAX && ctx.failov_out_idx==ULONG_MAX );

  uchar bls_key[ FD_BLS_PUB_COMPRESSED_SZ ]; memcpy( bls_key, epoch_info->validators[0].bls_key, FD_BLS_PUB_COMPRESSED_SZ );
  init_keys( &ctx, auth_vtr_mem, &bls_key, 1UL );
  ctx.curr_epoch_info  = epoch_info;
  ctx.next_epoch_slot  = ULONG_MAX;
  ctx.next_leader_slot = ULONG_MAX;
  ctx.pool  = test_pool( epoch_info, 0UL );
  ctx.votor = fd_votor_loop_join( fd_votor_loop_new( votor_scratch, 64UL, 42UL ) );
  FD_TEST( ctx.votor );
  fd_votor_loop_init         ( ctx.votor, &(fd_block_id_t){ .slot = 0UL }, 0L, 400000000L, (ushort)1, capture_sign_bls, NULL );
  fd_votor_loop_advance_epoch( ctx.votor, 400000000L, 0UL, 0UL, NULL ); /* no key until update_own_bls_key picks ours */
  update_own_rank( &ctx );
  update_own_bls_key( &ctx );
  ctx.init = 1;

  /* We lead every slot of epoch 0. */

  ctx.mleaders   = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders_mem ) );
  ctx.peers      = peers_join( peers_new( peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
  ctx.reconn_prq = reconn_prq_join( reconn_prq_new( reconn_prq_mem, RECONN_MAX ) );
  FD_TEST( ctx.mleaders && ctx.peers && ctx.reconn_prq );
  static uchar stake_msg_mem[ FD_STAKE_CI_STAKE_MSG_HEADER_SZ+FD_STAKE_CI_STAKE_MSG_RECORD_SZ ] __attribute__((aligned(8)));
  fd_stake_weight_msg_t * stake_msg = fd_type_pun( stake_msg_mem );
  *stake_msg = (fd_stake_weight_msg_t){ .epoch = 0UL, .staked_vote_cnt = 1UL, .start_slot = 0UL, .slot_cnt = 64UL };
  *(fd_vote_stake_weight_t *)fd_type_pun( stake_msg+1 ) = (fd_vote_stake_weight_t){ .vote_key = ctx.id_key, .id_key = ctx.id_key, .stake = 10UL };
  fd_multi_epoch_leaders_stake_msg_init( ctx.mleaders, stake_msg );
  fd_multi_epoch_leaders_stake_msg_fini( ctx.mleaders );
  fd_aio_t * aio = fd_aio_join( fd_aio_new( aio_mem, NULL, drop_aio_send ) );
  ctx.quic_client = test_quic( quic_client_scratch, sizeof(quic_client_scratch), FD_QUIC_ROLE_CLIENT, &ctx, aio );
  ctx.quic_server = test_quic( quic_server_scratch, sizeof(quic_server_scratch), FD_QUIC_ROLE_SERVER, &ctx, aio );
  ctx.auth_vtr_keyswitch = fd_keyswitch_join( fd_keyswitch_new( av_keyswitch_mem, FD_KEYSWITCH_STATE_UNLOCKED ) );
  ctx.id_keyswitch       = fd_keyswitch_join( fd_keyswitch_new( id_keyswitch_mem, FD_KEYSWITCH_STATE_UNLOCKED ) );
  FD_TEST( ctx.auth_vtr_keyswitch && ctx.id_keyswitch );
  fd_clock_tile_init( ctx.clock );
  ctx.vote_history_fd_dir = -1;
  for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) ctx.reward_votes[ i ].slot = ULONG_MAX;

  /* A completed slot gets our notar, and the failover state stays where
     failover_init put it. */

  static fd_replay_message_t replay;
  memset( &replay, 0, sizeof(replay) );
  replay.slot_completed.slot        = 1UL;
  replay.slot_completed.root_slot   = 0UL;
  replay.slot_completed.parent_slot = 0UL;
  memset( replay.slot_completed.block_id.uc, 1, sizeof(fd_hash_t) );
  handle_replay( &ctx, REPLAY_SIG_SLOT_COMPLETED, &replay );
  FD_TEST( ctx.highest_completed_slot==ULONG_MAX && ctx.root_slot==ULONG_MAX );
  FD_TEST( fd_votor_loop_metrics( ctx.votor ).vote_events_cnt==1UL );

  /* With no epoch info for its slot the notar is not sent, and the slot
     keeps its notar mark. */

  ctx.curr_epoch_info = NULL;
  int poll_in     = 1;
  int charge_busy = 0;
  after_credit( &ctx, NULL, &poll_in, &charge_busy );
  ctx.curr_epoch_info = epoch_info;
  FD_TEST( !fd_votor_loop_metrics( ctx.votor ).vote_events_cnt );
  static fd_votor_hist_t hist;
  fd_votor_loop_failover_hist_export( ctx.votor, ULONG_MAX, &hist );
  ulong rec_idx = ULONG_MAX;
  for( ulong i=0UL; i<hist.rec_cnt; i++ ) if( hist.rec[ i ].slot==1UL ) rec_idx = i;
  FD_TEST( rec_idx!=ULONG_MAX );
  FD_TEST( ( hist.rec[ rec_idx ].flags & FD_VOTOR_HIST_FLAG_VOTED_NOTAR ) && !( hist.rec[ rec_idx ].flags & FD_VOTOR_HIST_FLAG_BAD_WINDOW ) );
  FD_TEST( fd_votor_loop_failover_get_vote_bound( ctx.votor )==ULONG_MAX );

  /* A switch leads from the next window, the leader floor is not
     consulted and the vote authority stays. */

  ctx.last_leader_slot          = 40UL; /* a floor would move the leader slot past 40 */
  ctx.highest_parent_ready_slot = 4UL;
  memcpy( ctx.id_keyswitch->bytes, ctx.id_key.uc, sizeof(fd_pubkey_t) );
  ctx.id_keyswitch->result = 77UL;
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( ctx.id_keyswitch->state==FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( ctx.next_leader_slot==8UL && ctx.vote_authority );
  FD_TEST( ctx.id_keyswitch->result==77UL );

  fd_quic_delete( fd_quic_leave( fd_quic_fini( ctx.quic_client ) ) );
  fd_quic_delete( fd_quic_leave( fd_quic_fini( ctx.quic_server ) ) );
  reconn_prq_delete( reconn_prq_leave( ctx.reconn_prq ) );
  hist_teardown( &ctx );
}

/* Test that with failover a failover identity switch starts voting only
   after adoption, and that set-identity votes as on main, to any key. */

static void
operator_switch( int    operator,
                 ulong  new_rank,
                 int    expect_votes ) {
  static fd_votor_tile_t ctx;
  static auth_vtr_t      auth_vtr_mem[ 1UL<<AUTH_VTR_LG_SLOT_CNT ];
  fd_epoch_info_t * epoch_info = hist_setup( &ctx );
  uchar bls_key[ FD_BLS_PUB_COMPRESSED_SZ ]; memcpy( bls_key, epoch_info->validators[ new_rank ].bls_key, FD_BLS_PUB_COMPRESSED_SZ );
  init_keys( &ctx, auth_vtr_mem, &bls_key, 1UL ); /* the new identity's key, as the resume loads it */
  ctx.id_keyswitch = fd_keyswitch_join( fd_keyswitch_new( id_keyswitch_mem, FD_KEYSWITCH_STATE_SWITCH_PENDING ) );
  FD_TEST( ctx.id_keyswitch );
  ctx.id_keyswitch->failover = (ulong)!operator;
  ctx.hist_seq               = 77UL;

  memcpy( ctx.id_key.uc, epoch_info->validators[ new_rank ].id_key, sizeof(fd_pubkey_t) );
  failover_switched( &ctx );
  FD_TEST( ctx.vote_authority==expect_votes && !fd_votor_loop_failover_has_staged_hist( ctx.votor ) );
  FD_TEST( ctx.id_keyswitch->result==77UL );
  update_own_rank( &ctx );
  update_own_bls_key( &ctx );

  fd_block_info_t block = {0};
  memset( &block.hash, 1, sizeof(fd_block_hash_t) );
  fd_votor_loop_process_replay( ctx.votor, 1UL, &block );
  fd_vote_t vote;
  uchar     reason;
  FD_TEST( fd_votor_loop_poll_vote( ctx.votor, &vote, &reason )==expect_votes );
  if( expect_votes ) FD_TEST( fd_vote_rank( &vote )==new_rank );

  hist_teardown( &ctx );
}

/* With failover on, the end of the switch applies the failover rule and
   leaves the history watermark for the admin tile. */

static void
test_switch_runs_the_failover_rule( void ) {
  static fd_votor_tile_t ctx;
  static auth_vtr_t      auth_vtr_mem[ 1UL<<AUTH_VTR_LG_SLOT_CNT ];
  static uchar           peers_mem[ 1UL<<20 ] __attribute__((aligned(128)));
  static uchar           mleaders_mem[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
  static fd_keyswitch_t  av_keyswitch_mem[1];
  static fd_aio_t        aio_mem[1];
  fd_epoch_info_t * epoch_info = hist_setup( &ctx );
  uchar bls_key[ FD_BLS_PUB_COMPRESSED_SZ ]; memcpy( bls_key, epoch_info->validators[0].bls_key, FD_BLS_PUB_COMPRESSED_SZ );
  init_keys( &ctx, auth_vtr_mem, &bls_key, 1UL );
  ctx.vote_authority = 1;
  ctx.hist_seq       = 77UL;
  ctx.mleaders = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders_mem ) );
  ctx.peers    = peers_join( peers_new( peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
  FD_TEST( ctx.mleaders && ctx.peers );
  fd_aio_t * aio = fd_aio_join( fd_aio_new( aio_mem, NULL, drop_aio_send ) );
  ctx.quic_client = test_quic( quic_client_scratch, sizeof(quic_client_scratch), FD_QUIC_ROLE_CLIENT, &ctx, aio );
  ctx.quic_server = test_quic( quic_server_scratch, sizeof(quic_server_scratch), FD_QUIC_ROLE_SERVER, &ctx, aio );
  ctx.auth_vtr_keyswitch = fd_keyswitch_join( fd_keyswitch_new( av_keyswitch_mem, FD_KEYSWITCH_STATE_UNLOCKED ) );
  ctx.id_keyswitch       = fd_keyswitch_join( fd_keyswitch_new( id_keyswitch_mem, FD_KEYSWITCH_STATE_UNLOCKED ) );
  FD_TEST( ctx.auth_vtr_keyswitch && ctx.id_keyswitch );
  fd_clock_tile_init( ctx.clock );

  /* A failover switch back to the key we booted under, as a demotion
     to the junk key, no adoption.  Entering SWITCH_PENDING on a failover
     switch disables loop BLS keys before draining votes/pool events. */
  update_own_bls_key( &ctx );
  fd_votor_loop_handle_skip_timeout( ctx.votor, 4UL );
  FD_TEST( fd_votor_loop_metrics( ctx.votor ).vote_events_cnt==4UL );
  fd_votor_loop_failover_set_vote_bound( ctx.votor, 7UL );
  ctx.failover_last_leader_slot = 4UL;
  memcpy( ctx.id_keyswitch->bytes, ctx.id_key.uc, sizeof(fd_pubkey_t) );
  ctx.id_keyswitch->failover = 1UL;
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( ctx.id_keyswitch->state==FD_KEYSWITCH_STATE_SWITCH_PENDING );
  fd_votor_loop_handle_skip_timeout( ctx.votor, 8UL );
  FD_TEST( fd_votor_loop_metrics( ctx.votor ).vote_events_cnt==4UL );
  fd_vote_t vote;
  uchar reason;
  while( fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) );
  during_housekeeping( &ctx );
  FD_TEST( ctx.id_keyswitch->state==FD_KEYSWITCH_STATE_COMPLETED );
  FD_TEST( !ctx.vote_authority && ctx.id_keyswitch->result==77UL );
  FD_TEST( fd_votor_loop_failover_get_vote_bound( ctx.votor )==7UL && ctx.failover_last_leader_slot==4UL );
  fd_votor_loop_handle_skip_timeout( ctx.votor, 8UL );
  FD_TEST( !fd_votor_loop_metrics( ctx.votor ).vote_events_cnt );

  /* A promotion with an adopted history. */
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_UNLOCKED );
  ctx.keyswitch_state            = FD_KEYSWITCH_STATE_UNLOCKED;
  ctx.highest_vote_or_lead_slot  = 0UL;
  update_own_bls_key( &ctx );
  fd_votor_hist_t hist = { .anchor=0UL, .last_leader_slot=20UL, .vote_bound=39UL, .rec_cnt=1UL,
                           .rec={{ .slot=41UL, .flags=FD_VOTOR_HIST_FLAG_VOTED | FD_VOTOR_HIST_FLAG_VOTED_NOTAR }} };
  uchar req[ FD_VOTOR_HIST_SER_MAX ];
  ulong sz;
  FD_TEST( !fd_votor_hist_ser( &hist, req, sizeof(req), &sz ) );
  FD_TEST( failover_adopt_hist( &ctx, &ctx.id_key, req, sz ).result==FD_VOTOR_ADOPT_SUCCESS );
  failover_switched( &ctx );
  FD_TEST( ctx.vote_authority && ctx.installed_by_failover );
  /* An epoch update while halted must leave the FINAL for unhalt. */
  ctx.keyswitch_state = FD_KEYSWITCH_STATE_COMPLETED;
  fd_votor_pool_event_t event = { .kind = FD_VOTOR_POOL_EVENT_CERT_CREATED,
                           .cert_created = { .kind = FD_CERT_KIND_NOTAR, .notar = { .slot=41UL } } };
  fd_votor_loop_handle_pool_event( ctx.votor, &event, 0L );
  update_own_bls_key( &ctx );
  FD_TEST( !fd_votor_loop_metrics( ctx.votor ).vote_events_cnt );
  /* The file a restart reads covers the adopted tip, the live floor does
     not: the adopted slots are refused one by one, so the taker votes on
     in the tip's window. */
  FD_TEST( ctx.highest_vote_or_lead_slot==41UL );
  uchar bls_keys[2][ FD_BLS_PUB_COMPRESSED_SZ ];
  memcpy( bls_keys[0], bls_key, FD_BLS_PUB_COMPRESSED_SZ );
  memcpy( bls_keys[1], bls_key, FD_BLS_PUB_COMPRESSED_SZ );
  bls_pubkey_client_init( ctx.keyguard_client, bls_keys, 2UL ); /* the unhalt reloads the identity's key twice below */
  ctx.vote_history_slot = 0UL;
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_UNHALT_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( ctx.id_keyswitch->state==FD_KEYSWITCH_STATE_COMPLETED && ctx.keyswitch_state==FD_KEYSWITCH_STATE_UNLOCKED );
  FD_TEST( ctx.vote_history_slot==0UL );
  FD_TEST( fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) && vote.kind==FD_VOTE_KIND_FINAL && fd_vote_slot( &vote )==41UL );
  /* An operator switch keeps the floor past every slot the old identity voted in. */
  ctx.installed_by_failover = 0;
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_UNHALT_PENDING );
  ctx.keyswitch_state = FD_KEYSWITCH_STATE_COMPLETED;
  during_housekeeping( &ctx );
  FD_TEST( ctx.vote_history_slot==fd_first_slot_in_window( 41UL )+FD_VOTOR_SLOTS_PER_WINDOW );

  /* An operator installs an identity whose vote bound is in the last window. */
  fd_pubkey_t target = { .ul = { 7UL } };
  ulong bound = ULONG_MAX-1UL;
  FD_TEST( failover_adopt_hist( &ctx, &target, (uchar const *)&bound, sizeof(bound) ).result==FD_VOTOR_ADOPT_SUCCESS );
  fd_memcpy( ctx.id_keyswitch->bytes, target.uc, sizeof(target) );
  ctx.id_keyswitch->failover = 0UL;
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( ctx.highest_vote_or_lead_slot==bound );
  bls_pubkey_client_init( ctx.keyguard_client, bls_keys, 1UL );
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_UNHALT_PENDING );
  during_housekeeping( &ctx );

  FD_TEST( ctx.vote_history_slot==ULONG_MAX );

  /* The next switch must carry the same floor before unhalt. */
  fd_memcpy( ctx.id_keyswitch->bytes, epoch_info->validators[0].id_key, sizeof(target) );
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  during_housekeeping( &ctx );
  FD_TEST( ctx.id_keyswitch->state==FD_KEYSWITCH_STATE_COMPLETED && ctx.vote_history_slot==ULONG_MAX );

  hist_teardown( &ctx );
}

static void
test_operator_switch_votes( void ) {
  operator_switch( 0, 1UL, 0 ); /* staked, no adoption */
  operator_switch( 1, 1UL, 1 ); /* staked, by set-identity */
  operator_switch( 1, 0UL, 1 ); /* back to the boot key, by set-identity */
}

/* Test that an adoption is rejected while this machine votes as an
   identity failover handed it and taken once it stands by again. */

static void
test_adopt_refused_while_voting( void ) {
  static fd_votor_tile_t ctx;
  hist_setup( &ctx );
  ctx.vote_authority        = 1;
  ctx.installed_by_failover = 1;

  static uchar          reply_mem[ 512 ] __attribute__((aligned(FD_CHUNK_SZ)));
  static fd_frag_meta_t mcache[ 8 ];
  fd_frag_meta_t * mcaches[] = { mcache };
  ulong seqs[] = { 0UL }, depths[] = { 8UL };
  ulong cr_avail = 64UL, min_cr_avail = 64UL;
  int   reliable = 0;
  fd_stem_context_t stem[ 1 ] = {{
    .mcaches=mcaches, .seqs=seqs, .depths=depths,
    .cr_avail=&cr_avail, .min_cr_avail=&min_cr_avail,
    .cr_decrement_amount=1UL, .out_reliable=&reliable
  }};
  ctx.failov_out_idx    = 0UL;
  ctx.failov_out_mem    = reply_mem;
  ctx.failov_out_chunk0 = 0UL;
  ctx.failov_out_wmark  = 4UL;
  ctx.failov_out_chunk  = 0UL;
  ctx.in_kind[ 0 ]      = IN_KIND_FAILOV;
  fd_memcpy( ctx.adopt_req, ctx.id_key.uc, sizeof(fd_pubkey_t) );
  FD_STORE( ulong, ctx.adopt_req+FD_VOTOR_ADOPT_REQ_HDR_SZ, 9UL ); /* empty history, no vote at or below slot 9 */
  ctx.adopt_req_sz = FD_VOTOR_ADOPT_REQ_HDR_SZ+FD_VOTOR_ADOPT_EMPTY_SZ;

  after_frag( &ctx, 0UL, 0UL, 901UL, ctx.adopt_req_sz, 0UL, 0UL, stem );
  fd_votor_adopt_result_t const * reply = fd_chunk_to_laddr_const( reply_mem, mcache[0].chunk );
  FD_TEST( seqs[0]==1UL && mcache[0].sig==901UL );
  FD_TEST( reply->result==FD_VOTOR_ADOPT_ERR_INVALID && !fd_votor_loop_failover_has_staged_hist( ctx.votor ) );
  FD_TEST( fd_votor_loop_failover_get_vote_bound( ctx.votor )==ULONG_MAX );

  /* An identity the operator installed that is ranked is refused the
     same way: adopting would unrank it. */
  ctx.installed_by_failover = 0;
  FD_STORE( ulong, ctx.adopt_req+FD_VOTOR_ADOPT_REQ_HDR_SZ, 9UL );
  ctx.adopt_req_sz = FD_VOTOR_ADOPT_REQ_HDR_SZ+FD_VOTOR_ADOPT_EMPTY_SZ;
  after_frag( &ctx, 0UL, 1UL, 904UL, ctx.adopt_req_sz, 0UL, 0UL, stem );
  reply = fd_chunk_to_laddr_const( reply_mem, mcache[1].chunk );
  FD_TEST( seqs[0]==2UL && mcache[1].sig==904UL );
  FD_TEST( reply->result==FD_VOTOR_ADOPT_ERR_INVALID && !fd_votor_loop_failover_has_staged_hist( ctx.votor ) && ctx.vote_authority );
  FD_TEST( fd_votor_loop_failover_get_vote_bound( ctx.votor )==ULONG_MAX );
  /* And one is refused while an identity switch is in progress. */
  ctx.vote_authority  = 0;
  ctx.keyswitch_state = FD_KEYSWITCH_STATE_SWITCH_PENDING;
  after_frag( &ctx, 0UL, 1UL, 905UL, ctx.adopt_req_sz, 0UL, 0UL, stem );
  reply = fd_chunk_to_laddr_const( reply_mem, mcache[2].chunk );
  FD_TEST( seqs[0]==3UL && mcache[2].sig==905UL );
  FD_TEST( reply->result==FD_VOTOR_ADOPT_ERR_INVALID && !fd_votor_loop_failover_has_staged_hist( ctx.votor ) );
  ctx.keyswitch_state = FD_KEYSWITCH_STATE_UNLOCKED;
  /* Also while the admin tile's switch request waits for replay to catch
     up, before this tile halted for it. */
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
  after_frag( &ctx, 0UL, 1UL, 906UL, ctx.adopt_req_sz, 0UL, 0UL, stem );
  reply = fd_chunk_to_laddr_const( reply_mem, mcache[3].chunk );
  FD_TEST( seqs[0]==4UL && mcache[3].sig==906UL );
  FD_TEST( reply->result==FD_VOTOR_ADOPT_ERR_INVALID && !fd_votor_loop_failover_has_staged_hist( ctx.votor ) );
  /* And between the switch and its UNHALT, when the operator's key is
     installed with authority that an adoption would take away. */
  ctx.keyswitch_state = FD_KEYSWITCH_STATE_COMPLETED;
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_UNHALT_PENDING );
  ctx.vote_authority = 1;
  after_frag( &ctx, 0UL, 1UL, 907UL, ctx.adopt_req_sz, 0UL, 0UL, stem );
  reply = fd_chunk_to_laddr_const( reply_mem, mcache[4].chunk );
  FD_TEST( seqs[0]==5UL && mcache[4].sig==907UL );
  FD_TEST( reply->result==FD_VOTOR_ADOPT_ERR_INVALID && !fd_votor_loop_failover_has_staged_hist( ctx.votor ) && ctx.vote_authority );
  ctx.vote_authority  = 0;
  ctx.keyswitch_state = FD_KEYSWITCH_STATE_UNLOCKED;
  fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_UNLOCKED );
  seqs[0] = 1UL; /* the capacity and success steps below keep their frame slots */

  /* A client that stands by keeps the rank it would get back if the
     imported slots cannot fit. */
  fd_votor_hist_t hist = { .anchor = 12UL, .last_leader_slot = 80UL, .vote_bound = 83UL, .rec_cnt = FD_VOTOR_HIST_MAX };
  ctx.highest_completed_slot = hist.anchor;
  for( ulong i=0UL; i<hist.rec_cnt; i++ ) {
    hist.rec[ i ].slot  = 32UL+i;
    hist.rec[ i ].flags = FD_VOTOR_HIST_FLAG_VOTED;
  }
  FD_TEST( !fd_votor_hist_ser( &hist, ctx.adopt_req+FD_VOTOR_ADOPT_REQ_HDR_SZ, FD_VOTOR_HIST_SER_MAX, &ctx.adopt_req_sz ) );
  ctx.adopt_req_sz += FD_VOTOR_ADOPT_REQ_HDR_SZ;
  ulong free = fd_votor_loop_metrics( ctx.votor ).slot_state_pool_free;
  ctx.vote_authority = 0; /* no authority, so the guard above stays out of the way and the capacity error is what is tested */
  after_frag( &ctx, 0UL, 1UL, 902UL, ctx.adopt_req_sz, 0UL, 0UL, stem );
  reply = fd_chunk_to_laddr_const( reply_mem, mcache[1].chunk );
  FD_TEST( seqs[0]==2UL && mcache[1].sig==902UL );
  FD_TEST( reply->result==FD_VOTOR_ADOPT_ERR_CAPACITY && !fd_votor_loop_failover_has_staged_hist( ctx.votor ) );
  FD_TEST( !ctx.vote_authority );
  FD_TEST( ctx.failover_last_leader_slot==ULONG_MAX );
  FD_TEST( fd_votor_loop_failover_get_vote_bound( ctx.votor )==ULONG_MAX );
  FD_TEST( fd_votor_loop_metrics( ctx.votor ).highest_final_slot==0UL );
  FD_TEST( fd_votor_loop_metrics( ctx.votor ).slot_state_pool_free==free );

  ctx.vote_authority = 0;
  FD_STORE( ulong, ctx.adopt_req+FD_VOTOR_ADOPT_REQ_HDR_SZ, 9UL );
  ctx.adopt_req_sz = FD_VOTOR_ADOPT_REQ_HDR_SZ+FD_VOTOR_ADOPT_EMPTY_SZ;
  after_frag( &ctx, 0UL, 2UL, 903UL, ctx.adopt_req_sz, 0UL, 0UL, stem );
  reply = fd_chunk_to_laddr_const( reply_mem, mcache[2].chunk );
  FD_TEST( seqs[0]==3UL && mcache[2].sig==903UL );
  FD_TEST( reply->result==FD_VOTOR_ADOPT_SUCCESS && fd_votor_loop_failover_has_staged_hist( ctx.votor ) );
  FD_TEST( fd_votor_loop_failover_get_vote_bound( ctx.votor )==ULONG_MAX );
  FD_TEST( reply->vote_bound==11UL && fd_votor_loop_failover_get_staged_vote_bound( ctx.votor )==11UL );

  /* An old controller request arrives after the new unranked identity
     unhalted. The next operator epoch may already be known on the link. */
  ctx.failover_epoch = 7UL;
  ctx.vote_authority = 1;
  fd_memset( ctx.id_key.uc, 0x77, 32UL );
  for( ulong epoch=6UL; epoch<=8UL; epoch++ ) {
    FD_STORE( ulong, ctx.adopt_req+sizeof(fd_pubkey_t), epoch );
    ulong seq = seqs[0];
    after_frag( &ctx, 0UL, seq, 908UL, ctx.adopt_req_sz, 0UL, 0UL, stem );
    reply = fd_chunk_to_laddr_const( reply_mem, mcache[seq%8UL].chunk );
    FD_TEST( seqs[0]==seq+1UL );
    FD_TEST( reply->result==(epoch<7UL ? FD_VOTOR_ADOPT_ERR_INVALID : FD_VOTOR_ADOPT_SUCCESS) );
    FD_TEST( ctx.vote_authority==(epoch<7UL) );
  }

  /* A previous vote in the last window must still bind the new identity. */
  hist = (fd_votor_hist_t){ .last_leader_slot=ULONG_MAX, .vote_bound=ULONG_MAX, .rec_cnt=1UL,
                            .rec={{ .slot=ULONG_MAX-1UL, .flags=FD_VOTOR_HIST_FLAG_VOTED }} };
  FD_TEST( !fd_votor_loop_failover_stage_hist( ctx.votor, &hist, 0 ) );
  fd_votor_loop_failover_finish_hist( ctx.votor, 1 );
  ulong seq = seqs[0];
  after_frag( &ctx, 0UL, seq, 909UL, ctx.adopt_req_sz, 0UL, 0UL, stem );
  reply = fd_chunk_to_laddr_const( reply_mem, mcache[seq%8UL].chunk );
  FD_TEST( seqs[0]==seq+1UL && reply->result==FD_VOTOR_ADOPT_SUCCESS && reply->vote_bound==ULONG_MAX-1UL );

  hist_teardown( &ctx );
}

/* Test that the exporter's floors and dropped votes reach the adopter
   as the history's vote bound without changing the exporter's own
   consensus state. */

static void
test_export_leaves_consensus_alone( void ) {
  static fd_votor_tile_t ctx;
  hist_setup( &ctx );

  static uchar          hist_mem[ 5UL*sizeof(fd_votor_hist_msg_t) ] __attribute__((aligned(FD_CHUNK_SZ)));
  ulong                 hist_chunks = ( sizeof(fd_votor_hist_msg_t)+FD_CHUNK_SZ-1UL )/FD_CHUNK_SZ;
  static fd_frag_meta_t mcache[ 8 ];
  fd_frag_meta_t * mcaches[] = { mcache };
  ulong seqs[] = { 0UL }, depths[] = { 8UL };
  ulong cr_avail = 64UL, min_cr_avail = 64UL;
  int   reliable = 0;
  fd_stem_context_t stem[ 1 ] = {{
    .mcaches=mcaches, .seqs=seqs, .depths=depths,
    .cr_avail=&cr_avail, .min_cr_avail=&min_cr_avail,
    .cr_decrement_amount=1UL, .out_reliable=&reliable
  }};
  ctx.hist_out_idx    = 0UL;
  ctx.hist_out_mem    = hist_mem;
  ctx.hist_out_chunk0 = 0UL;
  ctx.hist_out_wmark  = 3UL*hist_chunks; /* four frames */
  ctx.hist_out_chunk  = 0UL;

  /* A notar vote the tile built and sent.  The root counts as voted, so
     the history holds it and slot 1. */
  fd_block_info_t block = {0};
  memset( &block.hash, 1, sizeof(fd_block_hash_t) );
  fd_votor_loop_process_replay( ctx.votor, 1UL, &block );
  uchar reason;
  FD_TEST( fd_votor_loop_poll_vote( ctx.votor, &ctx.scratch.vote, &reason ) && fd_vote_slot( &ctx.scratch.vote )==1UL );
  failover_after_vote( &ctx, stem, 1UL, 1 );
  fd_votor_hist_msg_t const * msg = fd_chunk_to_laddr_const( hist_mem, mcache[ 0 ].chunk );
  FD_TEST( seqs[0]==1UL && msg->has_vote && msg->vote_slot==1UL && msg->hist.rec_cnt==2UL );
  FD_TEST( msg->replay_slot==0UL );
  FD_TEST( msg->hist.vote_bound==ULONG_MAX && fd_votor_loop_failover_get_vote_bound( ctx.votor )==ULONG_MAX );
  FD_TEST( ctx.last_vote_slot==1UL && ctx.highest_unsent_slot==ULONG_MAX );

  /* A vote in slot 21 the tile did not send: the exported bound covers
     its window, the library keeps no bound and no unsent mark. */
  failover_after_vote( &ctx, stem, 21UL, 0 );
  msg = fd_chunk_to_laddr_const( hist_mem, mcache[ 1 ].chunk );
  FD_TEST( seqs[0]==2UL && !msg->has_vote && msg->hist.vote_bound==23UL );
  FD_TEST( ctx.last_vote_slot==1UL && ctx.highest_unsent_slot==21UL );
  FD_TEST( fd_votor_loop_failover_get_vote_bound( ctx.votor )==ULONG_MAX );
  fd_votor_hist_t local;
  FD_TEST( !fd_votor_loop_failover_hist_export( ctx.votor, ULONG_MAX, &local ) );
  FD_TEST( local.rec_cnt==2UL && local.rec[ 1 ].slot==1UL && ( local.rec[ 1 ].flags & FD_VOTOR_HIST_FLAG_VOTED_NOTAR ) && !( local.rec[ 1 ].flags & FD_VOTOR_HIST_FLAG_BAD_WINDOW ) );

  /* The restart and catch-up floors raise the exported bound the same
     way, and only the highest window counts. */
  ctx.vote_history_slot = 30UL; /* its window is 28..31 */
  failover_after_leader( &ctx, stem );
  msg = fd_chunk_to_laddr_const( hist_mem, mcache[ 2 ].chunk );
  FD_TEST( seqs[0]==3UL && msg->hist.vote_bound==31UL );
  ctx.catchup_vote_slot = 9UL;
  failover_after_leader( &ctx, stem );
  msg = fd_chunk_to_laddr_const( hist_mem, mcache[ 3 ].chunk );
  FD_TEST( seqs[0]==4UL && msg->hist.vote_bound==31UL );
  FD_TEST( fd_votor_loop_failover_get_vote_bound( ctx.votor )==ULONG_MAX );

  ctx.vote_history_slot = ULONG_MAX;
  failover_after_leader( &ctx, stem );
  msg = fd_chunk_to_laddr_const( hist_mem, mcache[ 4 ].chunk );
  FD_TEST( seqs[0]==5UL && msg->hist.vote_bound==ULONG_MAX-1UL );

  uchar req[ FD_VOTOR_HIST_SER_MAX ];
  ulong sz;
  FD_TEST( !fd_votor_hist_ser( &msg->hist, req, sizeof(req), &sz ) );
  static fd_replay_message_t replay;
  replay.root_advanced.slot = 1UL;
  ctx.in_kind[ 0 ] = IN_KIND_REPLAY;
  ctx.in[ 0 ].mem  = (fd_wksp_t *)fd_type_pun( &replay );
  for( ulong seq=0UL; seq<2UL; seq++ ) {
    FD_TEST( !before_frag( &ctx, 0UL, seq, REPLAY_SIG_ROOT_ADVANCED ) );
    during_frag( &ctx, 0UL, seq, REPLAY_SIG_ROOT_ADVANCED, 0UL, sizeof(replay.root_advanced), 0UL );
    after_frag( &ctx, 0UL, seq, REPLAY_SIG_ROOT_ADVANCED, sizeof(replay.root_advanced), 0UL, 0UL, stem );
    FD_TEST( seqs[0]==6UL && ctx.replay_in_seq==seq+1UL );
  }
  msg = fd_chunk_to_laddr_const( hist_mem, mcache[ 5 ].chunk );
  FD_TEST( !msg->has_vote && msg->replay_slot==1UL && msg->root_slot==1UL );

  hist_teardown( &ctx );
  hist_setup( &ctx );
  fd_votor_adopt_result_t reply = failover_adopt_hist( &ctx, &ctx.id_key, req, sz );
  FD_TEST( reply.result==FD_VOTOR_ADOPT_SUCCESS && reply.vote_bound==ULONG_MAX-1UL );
  failover_switched( &ctx );
  FD_TEST( fd_votor_loop_failover_get_vote_bound( ctx.votor )==ULONG_MAX-1UL );

  hist_teardown( &ctx );
  FD_LOG_NOTICE(( "pass: test_export_leaves_consensus_alone" ));
}

/* test_gui_batching: gui_msg is a no-op without a votor_gui link,
   records carry the voter's stake from the slot's epoch, and gui_publish
   publishes a batch only when half full or FD_VOTOR_GUI_FLUSH_NS old. */

static void
test_gui_batching( void ) {
  static fd_votor_tile_t ctx[1];
  memset( ctx, 0, sizeof(fd_votor_tile_t) );
  fd_vote_stake_weight_t stakes[ TEST_VOTER_MAX ];
  build_stakes( stakes, 3UL, 10UL );
  fd_epoch_info_t * epoch_info = test_epoch( stakes, 3UL, 1 );
  ctx->prev_epoch_info = ctx->curr_epoch_info = ctx->next_epoch_info = epoch_info;
  ctx->next_epoch_slot = ULONG_MAX;

  gui_msg( ctx, FD_VOTOR_GUI_REC_KIND_VOTE, FD_VOTE_KIND_NOTAR, 5UL, 0, 1L );
  FD_TEST( !ctx->gui.rec_cnt ); /* no votor_gui link */

  fd_frag_meta_t * mcache = fd_mcache_join( fd_mcache_new( reward_mcache_mem, 128UL, 0UL, 0UL ) );
  FD_TEST( mcache );
  ctx->gui.out = (fd_votor_out_ctx_t){
    .idx    = 0UL,
    .mem    = reward_out_mem,
    .chunk0 = 0UL,
    .chunk  = 0UL,
    .wmark  = ( sizeof(reward_out_mem) - fd_ulong_align_up( FD_VOTOR_GUI_MTU, 2UL*FD_CHUNK_SZ ) ) >> FD_CHUNK_LG_SZ,
  };
  fd_frag_meta_t *  mcaches[1]      = { mcache };
  ulong             seqs[1]         = { 0UL };
  ulong             depths[1]       = { 128UL };
  ulong             cr_avail[1]     = { ULONG_MAX };
  ulong             min_cr_avail[1] = { ULONG_MAX };
  int               reliable[1]     = { 1 };
  fd_stem_context_t stem[1]         = {{ .mcaches = mcaches, .seqs = seqs, .depths = depths, .cr_avail = cr_avail, .min_cr_avail = min_cr_avail, .out_reliable = reliable }};

  long t0 = 1000L;
  gui_msg( ctx, FD_VOTOR_GUI_REC_KIND_VOTE, FD_VOTE_KIND_NOTAR, 5UL, 2, t0 );
  gui_msg( ctx, FD_VOTOR_GUI_REC_KIND_VOTE_CAST, FD_VOTE_KIND_FINAL, 5UL, 2, t0+1L );
  FD_TEST( ctx->gui.rec_cnt==2UL );
  FD_TEST( ctx->gui.rec[ 0 ].stake==epoch_info->validators[ 2 ].stake && ctx->gui.rec[ 0 ].stake && ctx->gui.rec[ 0 ].total_stake==33UL && ctx->gui.rec[ 0 ].rank==2 );
  FD_TEST( ctx->gui.rec[ 1 ].stake==ctx->gui.rec[ 0 ].stake && ctx->gui.rec[ 1 ].total_stake==33UL );

  gui_publish( ctx, stem, t0+FD_VOTOR_GUI_FLUSH_NS-1L );
  FD_TEST( !seqs[ 0 ] && ctx->gui.rec_cnt==2UL ); /* too young */
  gui_publish( ctx, stem, t0+FD_VOTOR_GUI_FLUSH_NS );
  FD_TEST( seqs[ 0 ]==1UL && !ctx->gui.rec_cnt );
  fd_frag_meta_t const * meta = mcache + fd_mcache_line_idx( 0UL, 128UL );
  FD_TEST( meta->sz==2UL*sizeof(fd_votor_gui_rec_t) );
  fd_votor_gui_rec_t const * recs = fd_chunk_to_laddr_const( reward_out_mem, meta->chunk );
  FD_TEST( recs[ 0 ].kind==FD_VOTOR_GUI_REC_KIND_VOTE && recs[ 0 ].ts_ns==t0 );
  FD_TEST( recs[ 1 ].kind==FD_VOTOR_GUI_REC_KIND_VOTE_CAST && recs[ 1 ].sub==FD_VOTE_KIND_FINAL );

  /* Half full publishes regardless of age. */
  for( ulong i=0UL; i<FD_VOTOR_GUI_REC_MAX/2UL; i++ ) gui_msg( ctx, FD_VOTOR_GUI_REC_KIND_VOTE, FD_VOTE_KIND_SKIP, 6UL, 1, t0+2L );
  gui_publish( ctx, stem, t0+2L );
  FD_TEST( seqs[ 0 ]==2UL && !ctx->gui.rec_cnt );

  /* Overflow is dropped, not written. */
  for( ulong i=0UL; i<FD_VOTOR_GUI_REC_MAX+3UL; i++ ) gui_msg( ctx, FD_VOTOR_GUI_REC_KIND_VOTE, FD_VOTE_KIND_SKIP, 6UL, 1, t0+3L );
  FD_TEST( ctx->gui.rec_cnt==FD_VOTOR_GUI_REC_MAX );
  gui_publish( ctx, stem, t0+3L );
  FD_TEST( seqs[ 0 ]==3UL && fd_mcache_line_idx( 2UL, 128UL )[ mcache ].sz==FD_VOTOR_GUI_MTU );
}

static void
test_catchup_publishes_history( void ) {
  static fd_votor_tile_t ctx;
  fd_epoch_info_t * epoch_info = hist_setup( &ctx );
  ctx.peers           = epoch_ctx.peers;
  ctx.shred_version   = 1;
  ctx.vote_authority  = 1;
  ctx.next_epoch_slot = ctx.epoch_slot_cnt = 64UL;
  ctx.catchup_slot    = 56UL; /* already saw a non-final cert here; only the vote bound will change */
  ctx.in_kind[ 0 ]    = IN_KIND_NET;
  fd_clock_tile_init( ctx.clock );

  fd_vote_final_t votes[ 3 ];
  for( ushort rank=0; rank<3; rank++ ) {
    fd_bls_sec_t sec;
    voter_sec( &sec, 2UL-rank );
    votes[rank] = fd_vote_construct_final( sec_sign_fn, &sec, epoch_info->validators[rank].bls_key, 56UL, rank, ctx.shred_version ).final;
  }
  fd_cert_t cert = cert_build_final( votes, 3UL, epoch_info );
  uchar cert_buf[ FD_CERT_SER_MAX ];
  ulong cert_sz = fd_cert_ser( &cert, cert_buf );

  /* Loop the certificate through the tile's normal packet receive path. */
  fd_aio_t aio;
  ctx.quic_server = test_quic( quic_server_scratch, sizeof(quic_server_scratch), FD_QUIC_ROLE_SERVER, &ctx, fd_aio_join( fd_aio_new( &aio, NULL, drop_aio_send ) ) );
  ctx.quic_server->config.max_datagram_frame_size = 1280UL;
  ctx.quic_server->cb.datagram_rx = quic_server_datagram_rx;
  ctx.quic_server->cb.quic_ctx    = &ctx;
  fd_quic_get_state( ctx.quic_server )->now = fd_clock_tile_now( ctx.clock );
  ulong conn_id = 1UL;
  fd_quic_conn_id_t cid = fd_quic_conn_id_new( &conn_id, sizeof(conn_id) );
  uint ip = FD_IP4_ADDR( 127, 0, 0, 1 );
  fd_quic_conn_t * conn = fd_quic_conn_create( ctx.quic_server, conn_id, &cid, ip, (ushort)9000, ip, (ushort)9001, 1 );
  FD_TEST( conn );
  conn->state                    = FD_QUIC_CONN_STATE_ACTIVE;
  conn->handshake_complete       = 1;
  conn->established              = 1;
  conn->keys_avail               = 1U<<fd_quic_enc_level_appdata_id;
  conn->tx_max_datagram_sz       = 1280U;
  conn->tx_max_datagram_frame_sz = 1280UL;
  fd_quic_conn_set_context( conn, epoch_info->validators[1].id_key );

  static fd_votor_hist_msg_t hist __attribute__((aligned(FD_CHUNK_SZ)));
  static fd_frag_meta_t mcache[ 8 ];
  fd_frag_meta_t * mcaches[] = { mcache };
  ulong seq = 0UL, depth = 8UL, cr = 1UL, min_cr = 1UL;
  int reliable = 1;
  fd_stem_context_t stem = { .mcaches=mcaches, .seqs=&seq, .depths=&depth, .cr_avail=&cr, .min_cr_avail=&min_cr, .cr_decrement_amount=1UL, .out_reliable=&reliable };
  ctx.hist_out_mem = &hist;
  ctx.hist_out_idx = 0UL;
  ulong sig = fd_disco_netmux_sig( 0U, (ushort)0, 0U, DST_PROTO_VOTOR_SERVER, FD_NETMUX_SIG_MIN_HDR_SZ );
  fd_ip4_udp_hdrs_t * hdr = fd_type_pun( ctx.net_buf );
  for( ulong i=0UL; i<2UL; i++ ) {
    ulong pkt_sz = fd_quic_conn_tx_dgram( conn, ctx.net_buf+sizeof(*hdr), sizeof(ctx.net_buf)-sizeof(*hdr), cert_buf, cert_sz, NULL );
    FD_TEST( pkt_sz );
    fd_ip4_udp_hdr_init( hdr, pkt_sz, ip, (ushort)9000 );
    hdr->ip4->daddr     = ip;
    hdr->udp->net_dport = fd_ushort_bswap( (ushort)9001 );
    after_frag( &ctx, 0UL, i, sig, sizeof(*hdr)+pkt_sz, 0UL, 0UL, &stem );
    FD_TEST( ctx.metrics.datagram_rx[ FD_METRICS_ENUM_DATAGRAM_RX_RESULT_V_CERT_IDX ]==i+1UL );
    FD_TEST( ctx.catchup_vote_slot==49UL );
    FD_TEST( seq==1UL && !hist.has_vote && hist.hist.vote_bound==51UL );
  }
  ctx.id_keyswitch->failover = 1;
  failover_switched( &ctx );
  FD_TEST( !ctx.vote_authority && ctx.id_keyswitch->result==seq );
  fd_quic_delete( fd_quic_leave( fd_quic_fini( ctx.quic_server ) ) );
  hist_teardown( &ctx );
}

static void
test_pruned_vote_not_sent( int failover ) {
  static fd_votor_tile_t ctx;
  static uchar           peers_mem   [ 1UL<<20 ] __attribute__((aligned(128)));
  static uchar           mleaders_mem[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
  static fd_aio_t        aio_mem[1];
  static uchar           hist_mem[ 64UL*(sizeof(fd_votor_hist_msg_t)+FD_CHUNK_SZ) ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  static fd_frag_meta_t  net_mcache [ 128 ];
  static fd_frag_meta_t  hist_mcache[ 128 ];
  static uchar           net_mem[ 1UL<<16 ] __attribute__((aligned(FD_CHUNK_ALIGN)));

  fd_epoch_info_t * epoch_info = hist_setup( &ctx );
  fd_votor_pool_delete( fd_votor_pool_leave( ctx.pool ) );
  FD_TEST( fd_votor_pool_footprint( 24UL, QUIC_DGRAM_BURST )<=sizeof(pool_scratch) );
  ctx.pool = fd_votor_pool_join( fd_votor_pool_new( pool_scratch, 24UL, QUIC_DGRAM_BURST, 42UL ) );
  FD_TEST( ctx.pool );
  fd_votor_pool_from_genesis ( ctx.pool, &(fd_block_id_t){ .slot = 0UL } );
  fd_votor_pool_advance_epoch( ctx.pool, epoch_info, 0UL, 0UL );
  ctx.failover_enabled = failover;
  ctx.vote_authority   = 1;
  ctx.shred_version    = 1;
  ctx.slot_max         = 24UL;
  ctx.next_epoch_info  = ctx.curr_epoch_info;
  ctx.next_epoch_slot  = ULONG_MAX;
  ctx.next_leader_slot = ULONG_MAX;
  ctx.standstill_slot  = ULONG_MAX;
  ctx.standstill_ts    = LONG_MAX;
  ctx.conn_ahead_slot  = ULONG_MAX;
  for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) ctx.reward_votes[ i ].slot = ULONG_MAX;
  for( ulong i=0UL; i<FD_VOTOR_SLOTS_PER_WINDOW; i++ ) ctx.reward_certs[ i ] = (reward_cert_t){ .slot = ULONG_MAX };
  ctx.mleaders   = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders_mem ) );
  ctx.peers      = peers_join( peers_new( peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
  ctx.reconn_prq = reconn_prq_join( reconn_prq_new( reconn_prq_mem, RECONN_MAX ) );
  FD_TEST( ctx.mleaders && ctx.peers && ctx.reconn_prq );
  fd_aio_t * aio = fd_aio_join( fd_aio_new( aio_mem, NULL, drop_aio_send ) );
  ctx.quic_client = test_quic( quic_client_scratch, sizeof(quic_client_scratch), FD_QUIC_ROLE_CLIENT, &ctx, aio );
  ctx.quic_server = test_quic( quic_server_scratch, sizeof(quic_server_scratch), FD_QUIC_ROLE_SERVER, &ctx, aio );
  fd_clock_tile_init( ctx.clock );

  fd_frag_meta_t * votor_mcache = fd_mcache_join( fd_mcache_new( reward_mcache_mem, 128UL, 0UL, 0UL ) );
  FD_TEST( votor_mcache );
  fd_frag_meta_t * mcaches[ 3 ] = { votor_mcache, net_mcache, hist_mcache };
  ulong seqs[ 3 ] = { 0UL, 0UL, 0UL }, depths[ 3 ] = { 128UL, 128UL, 128UL };
  ulong cr[ 3 ] = { ULONG_MAX, ULONG_MAX, ULONG_MAX }, min_cr[ 3 ] = { ULONG_MAX, ULONG_MAX, ULONG_MAX };
  int   reliable[ 3 ] = { 0, 0, 0 };
  fd_stem_context_t stem[ 1 ] = {{ .mcaches=mcaches, .seqs=seqs, .depths=depths, .cr_avail=cr, .min_cr_avail=min_cr,
                                   .cr_decrement_amount=1UL, .out_reliable=reliable }};
  ctx.votor_out_mem    = reward_out_mem;
  ctx.votor_out_chunk0 = 0UL;
  ctx.votor_out_chunk  = 0UL;
  ctx.votor_out_wmark  = REWARD_OUT_WMARK;
  ctx.net_out_mem      = net_mem;
  ctx.net_out_chunk0   = 0UL;
  ctx.net_out_chunk    = 0UL;
  ctx.net_out_wmark    = 0UL;
  ctx.hist_out_idx     = failover ? 2UL : ULONG_MAX;
  ctx.hist_out_mem     = (fd_wksp_t *)hist_mem;
  ctx.hist_out_chunk0  = 0UL;
  ctx.hist_out_chunk   = 0UL;
  ctx.hist_out_wmark   = 62UL*( ( sizeof(fd_votor_hist_msg_t)+FD_CHUNK_SZ-1UL )/FD_CHUNK_SZ );

  fd_block_info_t block = {0};
  memset( &block.hash, 1, sizeof(fd_block_hash_t) );
  fd_votor_loop_process_replay( ctx.votor, 1UL, &block );
  FD_TEST( fd_votor_loop_metrics( ctx.votor ).vote_events_cnt==1UL );
  fd_bls_set_t bad[ fd_bls_set_word_cnt ];
  fd_cert_t final = { .kind = FD_CERT_KIND_FINAL, .final = { .slot = 12UL, .shred_version = 1 } };
  FD_TEST( fd_votor_pool_add_cert( ctx.pool, &final, 1, bad )==FD_VOTOR_POOL_SUCCESS );

  ctx.gui.out.mem = net_mem;
  int cast_pruned_vote = 0;
  for( ulong i=0UL; i<64UL && ( fd_votor_loop_metrics( ctx.votor ).vote_events_cnt || fd_votor_pool_metrics( ctx.pool ).pool_events_cnt ); i++ ) {
    int poll_in = 1, busy = 0;
    after_credit( &ctx, stem, &poll_in, &busy );
    for( ulong j=0UL; j<ctx.gui.rec_cnt; j++ ) {
      fd_votor_gui_rec_t const * rec = &ctx.gui.rec[ j ];
      if( rec->kind==FD_VOTOR_GUI_REC_KIND_VOTE_CAST && rec->slot==1UL ) cast_pruned_vote = 1;
    }
    ctx.gui.rec_cnt = 0UL; /* Consume before the next call can flush. */
  }
  FD_TEST( cast_pruned_vote==!failover );
  FD_TEST( !fd_votor_loop_metrics( ctx.votor ).vote_events_cnt );
  FD_TEST( fd_votor_loop_metrics( ctx.votor ).highest_final_slot==12UL );
  FD_TEST( 1UL<fd_votor_hist_first_slot( 12UL ) );

  if( failover ) {
    FD_TEST( ctx.last_vote_slot==ULONG_MAX && ctx.highest_unsent_slot==1UL );
    FD_TEST( ctx.highest_vote_or_lead_slot>=1UL );
    for( ulong s=0UL; s<seqs[ 2 ]; s++ ) {
      fd_votor_hist_msg_t const * msg = fd_chunk_to_laddr_const( hist_mem, hist_mcache[ s%128UL ].chunk );
      FD_TEST( !( msg->has_vote && msg->vote_slot==ULONG_MAX ) );
      FD_TEST( !msg->has_vote );
    }
    FD_TEST( seqs[ 2 ]>=1UL );
    fd_votor_hist_msg_t const * last = fd_chunk_to_laddr_const( hist_mem, hist_mcache[ ( seqs[ 2 ]-1UL )%128UL ].chunk );
    FD_TEST( last->hist.vote_bound!=ULONG_MAX && last->hist.vote_bound>=1UL );
  } else {
    FD_TEST( ctx.highest_unsent_slot==ULONG_MAX );
    FD_TEST( !seqs[ 2 ] );
  }

  fd_quic_delete( fd_quic_leave( fd_quic_fini( ctx.quic_client ) ) );
  fd_quic_delete( fd_quic_leave( fd_quic_fini( ctx.quic_server ) ) );
  reconn_prq_delete( reconn_prq_leave( ctx.reconn_prq ) );
  peers_delete( peers_leave( ctx.peers ) );
  hist_teardown( &ctx );
}

static void
test_takeover_bound( void ) {
  static fd_votor_tile_t ctx;
  fd_epoch_info_t * epoch = hist_setup( &ctx );
  fd_votor_pool_delete( fd_votor_pool_leave( ctx.pool ) );
  ctx.pool = fd_votor_pool_join( fd_votor_pool_new( pool_scratch, 24UL, QUIC_DGRAM_BURST, 42UL ) );
  FD_TEST( ctx.pool );
  fd_votor_pool_from_genesis( ctx.pool, &(fd_block_id_t){ .slot = 0UL } );
  fd_votor_pool_advance_epoch( ctx.pool, epoch, 0UL, 0UL );
  epoch->validators[ 1 ].stake = 4UL;
  epoch->validators[ 2 ].stake = 4UL;
  epoch->total_stake           = 20UL;
  ctx.peers                  = epoch_ctx.peers;
  ctx.mleaders               = epoch_ctx.mleaders;
  ctx.next_epoch_slot        = ULONG_MAX;
  ctx.epoch_slot_cnt         = 64UL;
  ctx.shred_version          = 1;
  ctx.highest_completed_slot = ULONG_MAX;
  fd_votor_loop_set_bls_key( ctx.votor, 0UL, NULL );

  uchar req[ FD_VOTOR_HIST_SER_MAX ];
  FD_STORE( ulong, req, ULONG_MAX );
  FD_TEST( failover_adopt_hist( &ctx, &ctx.id_key, req, FD_VOTOR_ADOPT_EMPTY_SZ ).result==FD_VOTOR_ADOPT_ERR_UNREPLAYED );
  static fd_replay_message_t replay;
  fd_replay_slot_completed_t * block = &replay.slot_completed;
  handle_replay( &ctx, REPLAY_SIG_SLOT_COMPLETED, &replay );
  FD_TEST( ctx.highest_completed_slot==0UL && failover_consensus_bound( &ctx )==3UL );

  block->slot                       = 4UL;
  block->parent_slot                = 2UL;
  block->block_id.uc[ 0 ]           = 0xd4;
  block->footer.has_fast_final_cert = 1;
  fd_bls_agg_t agg = {0};
  for( ulong rank=0UL; rank<3UL; rank++ ) {
    fd_bls_sig_t sig = reward_vote_sig( epoch, rank, FD_VOTE_KIND_NOTAR, 3UL, &fd_block_hash_null );
    agg_add( &agg, rank, &sig );
  }
  FD_TEST( fd_block_footer_cert_from_agg( &block->footer.fast_final_cert, 3UL, fd_block_hash_null.uc, &agg ) );
  handle_replay( &ctx, REPLAY_SIG_SLOT_COMPLETED, &replay );
  FD_TEST( ctx.highest_completed_slot==0UL && fd_votor_pool_highest_parent_ready( ctx.pool )==4UL );

  block->parent_slot                = 3UL;
  block->block_id                   = (fd_hash_t){0};
  block->footer.has_fast_final_cert = 0;
  handle_replay( &ctx, REPLAY_SIG_SLOT_COMPLETED, &replay );
  FD_TEST( ctx.highest_completed_slot==4UL );

  fd_pubkey_t small_id;
  memcpy( small_id.uc, epoch->validators[ 2 ].id_key, sizeof(fd_pubkey_t) );
  ulong far    = fd_multi_epoch_leaders_get_next_slot( ctx.mleaders, 36UL, &small_id );
  ulong uncert = fd_multi_epoch_leaders_get_next_slot( ctx.mleaders,  8UL, &small_id );
  FD_TEST( far!=ULONG_MAX && uncert!=ULONG_MAX );
  block->root_slot                     = 3UL;
  block->footer                        = (fd_block_footer_t){ .has_skip_reward_cert=1, .has_notar_reward_cert=1 };
  block->footer.skip_reward_cert.slot  = far-FD_VOTOR_REWARD_SLOT_DELTA;
  block->footer.notar_reward_cert.slot = far-FD_VOTOR_REWARD_SLOT_DELTA;
  fd_bls_set_insert( block->footer.skip_reward_cert.signer_set,  2UL );
  fd_bls_set_insert( block->footer.notar_reward_cert.signer_set, 2UL );
  struct { ulong slot; ulong parent; } const ignored[] = {
    { far, 4UL }, { far+1UL, far }, { uncert, 4UL }, { 5UL, 2UL }, { 6UL, 4UL }
  };
  for( ulong idx=0UL; idx<sizeof(ignored)/sizeof(ignored[0]); idx++ ) {
    block->slot        = ignored[ idx ].slot;
    block->parent_slot = ignored[ idx ].parent;
    handle_replay( &ctx, REPLAY_SIG_SLOT_COMPLETED, &replay );
    FD_TEST( ctx.highest_completed_slot==4UL && ctx.root_slot==3UL );
    memset( &block->footer, 0, sizeof(block->footer) );
  }

  fd_votor_hist_t hist = { .anchor=20UL, .last_leader_slot=ULONG_MAX, .vote_bound=ULONG_MAX, .rec_cnt=1UL,
                           .rec={{ .slot=20UL, .flags=FD_VOTOR_HIST_FLAG_VOTED }} };
  ulong sz;
  FD_TEST( !fd_votor_hist_ser( &hist, req, sizeof(req), &sz ) );
  FD_TEST( failover_adopt_hist( &ctx, &ctx.id_key, req, sz ).result==FD_VOTOR_ADOPT_ERR_UNREPLAYED_ROOT );

  FD_STORE( ulong, req, ctx.highest_completed_slot );
  fd_votor_adopt_result_t result = failover_adopt_hist( &ctx, &ctx.id_key, req, FD_VOTOR_ADOPT_EMPTY_SZ );
  FD_TEST( result.result==FD_VOTOR_ADOPT_SUCCESS && result.vote_bound==7UL );
  ctx.id_keyswitch->failover = 1UL;
  failover_switched( &ctx );
  FD_TEST( ctx.vote_authority && next_window( failover_leader_floor( &ctx ) )==8UL );
  fd_votor_loop_set_bls_key( ctx.votor, 0UL, epoch->validators[ 0 ].bls_key );
  fd_vote_t vote;
  uchar reason;
  fd_votor_loop_handle_skip_timeout( ctx.votor, 4UL );
  FD_TEST( !fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) );
  fd_votor_loop_handle_skip_timeout( ctx.votor, 8UL );
  FD_TEST( fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) && fd_vote_slot( &vote )==8UL );

  /* Pool finality ahead of Replay's root still rejects dead-fork parents
     below root_slot and hash mismatches at the finalized slot itself. */
  fd_block_hash_t hash_12;
  memset( hash_12.uc, 0x12, sizeof(hash_12) );
  agg = (fd_bls_agg_t){0};
  for( ulong rank=0UL; rank<3UL; rank++ ) {
    fd_bls_sig_t sig = reward_vote_sig( epoch, rank, FD_VOTE_KIND_NOTAR, 12UL, &hash_12 );
    agg_add( &agg, rank, &sig );
  }
  memset( &replay, 0, sizeof(replay) );
  replay.slot_dead.footer.has_fast_final_cert = 1;
  FD_TEST( fd_block_footer_cert_from_agg( &replay.slot_dead.footer.fast_final_cert, 12UL, hash_12.uc, &agg ) );
  handle_replay( &ctx, REPLAY_SIG_SLOT_DEAD, &replay );
  FD_TEST( fd_votor_pool_finalized_slot( ctx.pool )==12UL && ctx.highest_completed_slot==4UL );

  memset( &replay, 0, sizeof(replay) );
  block->slot             = 8UL;
  block->parent_slot      = 2UL;
  block->root_slot        = 3UL;
  block->block_id.uc[ 0 ] = 0xd8;
  handle_replay( &ctx, REPLAY_SIG_SLOT_COMPLETED, &replay );
  FD_TEST( ctx.highest_completed_slot==4UL );

  block->slot             = 12UL;
  block->parent_slot      = 4UL;
  block->block_id.uc[ 0 ] = 0xdc;
  handle_replay( &ctx, REPLAY_SIG_SLOT_COMPLETED, &replay );
  FD_TEST( ctx.highest_completed_slot==4UL );

  memcpy( block->block_id.uc, hash_12.uc, sizeof(hash_12) );
  handle_replay( &ctx, REPLAY_SIG_SLOT_COMPLETED, &replay );
  FD_TEST( ctx.highest_completed_slot==12UL );

  memset( &replay, 0, sizeof(replay) );
  block->root_slot                     = 3UL;
  block->slot                          = 24UL;
  block->parent_slot                   = 12UL;
  block->footer                        = (fd_block_footer_t){ .has_skip_reward_cert=1, .has_notar_reward_cert=1 };
  block->footer.skip_reward_cert.slot  = 16UL;
  block->footer.notar_reward_cert.slot = 16UL;
  fd_bls_set_insert( block->footer.skip_reward_cert.signer_set,  1UL );
  fd_bls_set_insert( block->footer.notar_reward_cert.signer_set, 2UL );
  ctx.epoch_slot_cnt = 16UL;
  FD_TEST( !failover_reward_quorum( &ctx, block ) );
  ctx.epoch_slot_cnt = 17UL;
  FD_TEST( failover_reward_quorum( &ctx, block ) );
  ctx.next_epoch_slot = 16UL;
  FD_TEST( !failover_reward_quorum( &ctx, block ) );
  ctx.next_epoch_slot = 20UL;
  handle_replay( &ctx, REPLAY_SIG_SLOT_COMPLETED, &replay );
  FD_TEST( ctx.highest_completed_slot==24UL );
  FD_STORE( ulong, req, ULONG_MAX );
  result = failover_adopt_hist( &ctx, &ctx.id_key, req, FD_VOTOR_ADOPT_EMPTY_SZ );
  FD_TEST( result.result==FD_VOTOR_ADOPT_SUCCESS && result.vote_bound==27UL );
  ctx.catchup_slot = 32UL;
  result = failover_adopt_hist( &ctx, &ctx.id_key, req, FD_VOTOR_ADOPT_EMPTY_SZ );
  FD_TEST( result.result==FD_VOTOR_ADOPT_SUCCESS && result.vote_bound==35UL && ctx.highest_completed_slot==24UL );

  ulong own = fd_multi_epoch_leaders_get_next_slot( ctx.mleaders, 36UL, &ctx.id_key );
  FD_TEST( own!=ULONG_MAX );
  memset( &replay, 0, sizeof(replay) );
  block->slot        = own;
  block->parent_slot = own-1UL;
  block->root_slot   = 3UL;
  handle_replay( &ctx, REPLAY_SIG_SLOT_COMPLETED, &replay );
  FD_TEST( ctx.highest_completed_slot==24UL );
  result = failover_adopt_hist( &ctx, &ctx.id_key, req, FD_VOTOR_ADOPT_EMPTY_SZ );
  FD_TEST( result.result==FD_VOTOR_ADOPT_SUCCESS && result.vote_bound==failover_window_bound( own ) );
  failover_switched( &ctx );
  FD_TEST( find_next_leader_slot( &ctx, 0UL )>=next_window( own ) );

  ulong dead_own = fd_multi_epoch_leaders_get_next_slot( ctx.mleaders, next_window( own ), &ctx.id_key );
  FD_TEST( dead_own!=ULONG_MAX );
  memset( &replay, 0, sizeof(replay) );
  replay.slot_dead.slot = dead_own;
  handle_replay( &ctx, REPLAY_SIG_SLOT_DEAD, &replay );
  result = failover_adopt_hist( &ctx, &ctx.id_key, req, FD_VOTOR_ADOPT_EMPTY_SZ );
  FD_TEST( result.result==FD_VOTOR_ADOPT_SUCCESS && result.vote_bound==failover_window_bound( dead_own ) );
  failover_switched( &ctx );
  FD_TEST( find_next_leader_slot( &ctx, 0UL )>=next_window( dead_own ) );
  hist_teardown( &ctx );

  /* A standby that has not voted past its boot root adopts a cooperative
     history without silencing the rest of its boot window, while real
     local votes past the boot root still fence the window. */
  epoch = hist_setup( &ctx );
  fd_votor_pool_delete( fd_votor_pool_leave( ctx.pool ) );
  fd_votor_loop_delete( fd_votor_loop_leave( ctx.votor ) );
  ctx.pool  = fd_votor_pool_join( fd_votor_pool_new( pool_scratch, TEST_POOL_SLOT_MAX, QUIC_DGRAM_BURST, 42UL ) );
  ctx.votor = fd_votor_loop_join( fd_votor_loop_new( votor_scratch, 64UL, 42UL ) );
  FD_TEST( ctx.pool && ctx.votor );
  fd_votor_pool_advance_epoch( ctx.pool, epoch, 0UL, 0UL );
  fd_votor_loop_advance_epoch( ctx.votor, 400000000L, 0UL, 0UL, NULL );
  ctx.boot_block_id          = (fd_block_id_t){ .slot = ULONG_MAX };
  ctx.highest_completed_slot = ULONG_MAX;
  ctx.shred_version          = 0;
  FD_TEST( failover_consensus_bound( &ctx )==ULONG_MAX );
  memset( &replay, 0, sizeof(replay) );
  block->slot        = 101UL;
  block->parent_slot = 100UL;
  handle_replay( &ctx, REPLAY_SIG_SLOT_COMPLETED, &replay );
  FD_TEST( ctx.boot_block_id.slot==101UL && ctx.highest_completed_slot==101UL );
  fd_votor_loop_init( ctx.votor, &ctx.boot_block_id, 0L, 400000000L, (ushort)1, capture_sign_bls, NULL );
  ctx.init = 1;

  hist = (fd_votor_hist_t){ .anchor=101UL, .last_leader_slot=ULONG_MAX, .vote_bound=ULONG_MAX, .rec_cnt=1UL,
                            .rec={{ .slot=102UL, .flags=FD_VOTOR_HIST_FLAG_VOTED | FD_VOTOR_HIST_FLAG_VOTED_NOTAR }} };
  FD_TEST( !fd_votor_hist_ser( &hist, req, sizeof(req), &sz ) );
  result = failover_adopt_hist( &ctx, &ctx.id_key, req, sz );
  FD_TEST( result.result==FD_VOTOR_ADOPT_SUCCESS && result.vote_bound==ULONG_MAX );
  ctx.id_keyswitch->failover = 1UL;
  failover_switched( &ctx );
  fd_votor_loop_set_bls_key( ctx.votor, 0UL, epoch->validators[ 0 ].bls_key );
  fd_votor_pool_event_t notar_102 = { .kind = FD_VOTOR_POOL_EVENT_CERT_CREATED,
                                      .cert_created = { .kind = FD_CERT_KIND_NOTAR, .notar = { .slot=102UL } } };
  fd_votor_loop_handle_pool_event( ctx.votor, &notar_102, 0L );
  FD_TEST( fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) && vote.kind==FD_VOTE_KIND_FINAL && fd_vote_slot( &vote )==102UL );
  fd_votor_loop_handle_skip_timeout( ctx.votor, 103UL );
  FD_TEST( fd_votor_loop_poll_vote( ctx.votor, &vote, &reason ) && vote.kind==FD_VOTE_KIND_SKIP && fd_vote_slot( &vote )==103UL );

  fd_pubkey_t other = { .ul = { 9UL } };
  result = failover_adopt_hist( &ctx, &other, req, sz );
  FD_TEST( result.result==FD_VOTOR_ADOPT_SUCCESS && result.vote_bound==103UL );
  hist_teardown( &ctx );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  FD_TEST( contact_infos_footprint( CONTACT_INFOS_LG_SLOT_CNT )<=sizeof(contact_infos_mem) && peers_footprint( PEERS_LG_SLOT_CNT )<=sizeof(peers_mem) );

  test_epoch_resets_total_stake();
  test_quic_client_ack_range();
  test_net_rx_proto();
  test_gui_batching();
  test_epoch_bls_keys();
  test_load_keys( 0 );
  test_load_keys( 1 );
  test_auth_vtr_keyswitch_add( 0 );
  test_auth_vtr_keyswitch_add( 1 );
  test_auth_vtr_keyswitch_rejected();
  test_auth_vtr_keyswitch_refreshes_epochs();
  test_auth_vtr_keyswitch_clear();
  test_id_keyswitch();
  test_replay_before_epoch();
  test_votor_wfs_disabled();
  test_votor_wfs_shred_version_is_config();
  test_votor_wfs_match_signal_last();
  test_votor_wfs_match_all_orders();
  test_votor_wfs_noop();
  test_votor_wfs_error_holds();
  test_votor_wfs_done_before_epoch();
  test_votor_wfs_keyswitch_during_wait();
  test_votor_wfs_parent_ready_survives_wait();
  test_votor_wfs_standstill_from_resume( 1 );
  test_votor_wfs_standstill_from_resume( 0 );
  test_sign_bls_request();
  test_connect_peer();
  test_server_conn_slots();
  test_conn_final_backoff();
  test_connect_fail_keeps_backoff();
  test_gossip_connects_new_address();
  test_gossip_before_stake();
  test_reconnect();
  test_conn_ahead();
  test_park();
  test_standstill();
  test_leader_window_superseded();
  test_optimistic_leader();
  test_write_vote_history();
  test_boot_vote_history_floor();
  test_reward_certs();
  test_history_raises_the_leader_floor();
  test_operator_switch_after_adoption( 0 );
  test_operator_switch_after_adoption( 1 );
  test_failover_off();
  test_switch_runs_the_failover_rule();
  test_operator_switch_votes();
  test_adopt_refused_while_voting();
  test_export_leaves_consensus_alone();
  test_takeover_bound();
  test_catchup_publishes_history();
  test_pruned_vote_not_sent( 1 );
  test_pruned_vote_not_sent( 0 );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
