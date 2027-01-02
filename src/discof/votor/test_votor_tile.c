#define FD_TILE_TEST 1
#include "fd_votor_tile.c"
#include "../../choreo/votor/fd_votor_pool.c" /* the pool's private slot state */
#include "../../choreo/votor/test_fd_cert_builder.h"

#include <stdlib.h>

#define TEST_VOTER_MAX (4UL)

static uchar test_metrics_mem[ FD_METRICS_FOOTPRINT( 1UL ) ] __attribute__((aligned(FD_METRICS_ALIGN)));

static void
test_metrics_reset( void ) {
  fd_metrics_register( fd_metrics_join( fd_metrics_new( test_metrics_mem, 1UL ) ) );
}

/* votor_quic_ep_fini finalizes all conns and releases ep resources. */

static void
votor_quic_ep_fini( fd_votor_tile_t * ctx,
                    votor_quic_ep_t * ep ) {
  if( !ep ) return;
  if( ep->conn_pool ) {
    for( uint i=0U; i<ep->limits.conn_cnt; i++ ) {
      if( ep->conn_pool[ i ].state != FD_SLOW_CONN_STATE_INVALID ) {
        votor_quic_finalize_conn( ctx, ep, &ep->conn_pool[ i ] );
      }
    }
  }
  fd_wheel_fini( &ep->wheel );
  if( ep->is_server ) {
    if( ep->odcid_map ) fd_slow_odcid_map_delete( fd_slow_odcid_map_leave( ep->odcid_map ) );
    fd_slow_retry_fini( ep->retry );
  }
  fd_slow_tls_fini( ep->tls );
  fd_chacha_rng_delete( fd_chacha_rng_leave( ep->rng ) );
  if( ep->inflight_pool ) fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( ep->inflight_pool ) );
  if( ep->ip_guard )      fd_slow_ip_guard_delete( ep->ip_guard );
  if( ep->qos )           fd_slow_qos_delete( ep->qos );
}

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
  static uchar peers_mem        [ 1UL<<21 ] __attribute__((aligned(128)));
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
static fd_slow_conn_t  ack_conn[ 2 ];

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

  quic_client_ack_range( ctx, &ack_conn[ 1 ], 0UL, 20UL );
  FD_TEST( rv->slot==100UL );

  quic_client_ack_range( ctx, &ack_conn[ 0 ], 8UL, 11UL );
  FD_TEST( rv->slot==100UL );

  quic_client_ack_range( ctx, &ack_conn[ 0 ], 7UL, 7UL );
  FD_TEST( rv->slot==ULONG_MAX );

  quic_client_ack_range( ctx, &ack_conn[ 0 ], 0UL, 20UL );
  FD_TEST( rv->slot==ULONG_MAX );

  /* Every send is matched, the first as well as the last of a full
     window. */

  for( ulong k=0UL; k<2UL; k++ ) {
    rv->slot   = 100UL;
    rv->tx_cnt = REWARD_VOTE_TX_MAX;
    for( ulong j=0UL; j<REWARD_VOTE_TX_MAX; j++ ) rv->pkt_num[ j ] = 100UL+j;
    ulong acked = k ? 100UL+REWARD_VOTE_TX_MAX-1UL : 100UL;
    quic_client_ack_range( ctx, &ack_conn[ 0 ], acked, acked );
    FD_TEST( rv->slot==ULONG_MAX );
  }

  /* A new vote in the same entry does not inherit the stale sends. */

  rv->slot   = 100UL+REWARD_VOTE_MAX;
  rv->tx_cnt = 0UL;
  quic_client_ack_range( ctx, &ack_conn[ 0 ], 0UL, 20UL );
  FD_TEST( rv->slot==100UL+REWARD_VOTE_MAX );

  /* An entry whose conn was cleared on reconnect is ignored. */

  rv->tx_cnt = 1UL;
  rv->conn   = NULL;
  quic_client_ack_range( ctx, &ack_conn[ 0 ], 0UL, 20UL );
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

static votor_quic_limits_t const test_slow_limits = {
  .conn_cnt                    = 4U,
  .handshake_cnt               = 4U,
  .max_hs_per_ip               = 4U,
  .inflight_page_cnt           = 16U,
  .max_inflight_pages_per_conn = 4U,
  .rx_hs_ring_cnt              = 32UL,
  .rx_init_ring_cnt            = 32UL,
};

static uchar quic_client_scratch[ 8UL<<20 ] __attribute__((aligned(4096)));
static uchar quic_server_scratch[ 8UL<<20 ] __attribute__((aligned(4096)));

static votor_quic_ep_t *
test_slow_with_limits( uchar *                     mem,
                       ulong                       mem_sz,
                       votor_quic_limits_t const * limits,
                       int                         is_server,
                       fd_votor_tile_t *           ctx ) {
  FD_TEST( votor_quic_ep_footprint( limits, is_server )<=mem_sz );
  uchar pub[ 32 ];
  if( ctx ) memcpy( pub, ctx->id_key.uc, sizeof(fd_pubkey_t) );
  else      memset( pub, 1, sizeof(fd_pubkey_t) );
  uchar seed[ 32 ] = { 1, 2, 3, 4 };
  fd_tls_sign_t signer = { .ctx = ctx, .sign_fn = quic_sign };
  long now = ctx ? fd_clock_tile_now( ctx->clock ) : 1000L;
  votor_quic_ep_t * ep = votor_quic_ep_init(
      mem, limits, is_server, 0 /* retry_enabled */,
      signer, pub, seed, now );
  FD_TEST( ep );
  return ep;
}

static votor_quic_ep_t *
test_slow( uchar *           mem,
           ulong             mem_sz,
           int               is_server,
           fd_votor_tile_t * ctx ) {
  return test_slow_with_limits( mem, mem_sz, &test_slow_limits, is_server, ctx );
}

/* Fabricates a connection slot directly inside ep->conn_pool
   for unit tests that inspect admission / keyswitch / datagram RX
   without running a full wire handshake. */

static fd_slow_conn_t *
test_slow_conn_create( votor_quic_ep_t * ep,
                       ulong             our_cid_unused,
                       uint              peer_ip4,
                       ushort            peer_port,
                       uint              self_ip4,
                       ushort            self_port,
                       uchar             state,
                       long              now ) {
  (void)our_cid_unused;
  fd_slow_conn_t * conn = votor_quic_conn_alloc( ep, peer_ip4, peer_port, self_ip4, self_port, now );
  FD_TEST( conn );
  conn->peer_cid.len = (uchar)FD_SLOW_CID_SZ;
  FD_STORE( ulong, conn->peer_cid.buf, conn->our_cid );
  conn->state = (uchar)(state & 0x7U);
  if( ep->is_server ) FD_MCNT_INC( VOTOR, SERVER_CONN_CREATED, 1UL );
  else                FD_MCNT_INC( VOTOR, CLIENT_CONN_CREATED, 1UL );
  return conn;
}

static void
test_net_rx_proto( void ) {
  test_metrics_reset();
  static fd_votor_tile_t ctx;
  memset( &ctx, 0, sizeof(ctx) );
  ctx.id_key.uc[ 0 ] = 1;
  ctx.in_kind[ 0 ] = IN_KIND_NET;
  ctx.curr_epoch_info = &epoch_info_mem;
  fd_clock_tile_init( ctx.clock );

  ctx.quic_client = test_slow( quic_client_scratch, sizeof(quic_client_scratch), 0, &ctx );
  ctx.quic_server = test_slow( quic_server_scratch, sizeof(quic_server_scratch), 1, &ctx );

  ulong client_sig = fd_disco_netmux_sig( 0U, (ushort)0, 0U, DST_PROTO_VOTOR_CLIENT, FD_NETMUX_SIG_MIN_HDR_SZ );
  ulong server_sig = fd_disco_netmux_sig( 0U, (ushort)0, 0U, DST_PROTO_VOTOR_SERVER, FD_NETMUX_SIG_MIN_HDR_SZ );
  ulong other_sig  = fd_disco_netmux_sig( 0U, (ushort)0, 0U, DST_PROTO_TPU_QUIC,     FD_NETMUX_SIG_MIN_HDR_SZ );
  FD_TEST( !before_frag( &ctx, 0UL, 0UL, client_sig ) );
  FD_TEST( !before_frag( &ctx, 0UL, 0UL, server_sig ) );
  FD_TEST(  before_frag( &ctx, 0UL, 0UL, other_sig  ) );

  /* Frames below the 71B Ethernet floor (42B hdr + 29B QUIC min) drop
     early in after_frag before touching IPv4/UDP/qos. */
  fd_ip4_udp_hdrs_t * hdr = fd_type_pun( ctx.net_buf );
  fd_ip4_udp_hdr_init( hdr, FD_SLOW_QOS_1RTT_MIN_SZ - 1UL, FD_IP4_ADDR( 127, 0, 0, 1 ), (ushort)9000 );
  hdr->ip4->daddr     = FD_IP4_ADDR( 127, 0, 0, 2 );
  hdr->udp->net_dport = fd_ushort_bswap( (ushort)9001 );
  memset( ctx.net_buf + sizeof(fd_ip4_udp_hdrs_t), 0, FD_SLOW_QOS_1RTT_MIN_SZ );
  after_frag( &ctx, 0UL, 0UL, client_sig, sizeof(fd_ip4_udp_hdrs_t) + FD_SLOW_QOS_1RTT_MIN_SZ - 1UL, 0UL, 0UL, NULL );
  FD_TEST( FD_MCNT_GET( VOTOR, CLIENT_PKT_DROPPED_NET_HEADER_INVALID ) == 1UL );
  FD_TEST( ctx.quic_client->qos->metrics.hdr_invalid_drop_cnt == 0UL );

  /* The signature selects the QUIC instance without consulting UDP ports. */
  fd_ip4_udp_hdr_init( hdr, FD_SLOW_QOS_1RTT_MIN_SZ, FD_IP4_ADDR( 127, 0, 0, 1 ), (ushort)9000 );
  hdr->ip4->daddr     = FD_IP4_ADDR( 127, 0, 0, 2 );
  hdr->udp->net_dport = fd_ushort_bswap( (ushort)9001 );
  after_frag( &ctx, 0UL, 1UL, client_sig, sizeof(fd_ip4_udp_hdrs_t) + FD_SLOW_QOS_1RTT_MIN_SZ, 0UL, 0UL, NULL );
  FD_TEST( FD_MCNT_GET( VOTOR, CLIENT_PKT_RX ) == 2UL );
  FD_TEST( ctx.quic_client->qos->metrics.hdr_invalid_drop_cnt == 1UL );
  FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_RX ) == 0UL );
  FD_TEST( ctx.quic_server->qos->metrics.hdr_invalid_drop_cnt == 0UL );
  after_frag( &ctx, 0UL, 2UL, server_sig, sizeof(fd_ip4_udp_hdrs_t) + FD_SLOW_QOS_1RTT_MIN_SZ, 0UL, 0UL, NULL );
  FD_TEST( FD_MCNT_GET( VOTOR, CLIENT_PKT_RX ) == 2UL );
  FD_TEST( ctx.quic_client->qos->metrics.hdr_invalid_drop_cnt == 1UL );
  FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_RX ) == 1UL );
  FD_TEST( ctx.quic_server->qos->metrics.hdr_invalid_drop_cnt == 1UL );

  quic_client_metrics_write( &ctx );
  quic_server_metrics_write( &ctx );
  FD_TEST( FD_MCNT_GET( VOTOR, CLIENT_PKT_DROPPED_HEADER_INVALID ) == 1UL );
  FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_DROPPED_HEADER_INVALID ) == 1UL );
  FD_TEST( ctx.quic_client->qos->metrics.hdr_invalid_drop_cnt == 0UL );
  FD_TEST( ctx.quic_server->qos->metrics.hdr_invalid_drop_cnt == 0UL );
  FD_TEST( FD_MGAUGE_GET( VOTOR, CLIENT_CONN_FREE ) == (ulong)test_slow_limits.conn_cnt );
  FD_TEST( FD_MGAUGE_GET( VOTOR, SERVER_CONN_CAPACITY ) == (ulong)test_slow_limits.conn_cnt );

  votor_quic_ep_fini( &ctx, ctx.quic_client );
  votor_quic_ep_fini( &ctx, ctx.quic_server );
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
  static uchar           peers_mem        [ 1UL<<21 ] __attribute__((aligned(128)));
  static uchar           contact_infos_mem[ 1UL<<22 ] __attribute__((aligned(128)));
  static uchar           mleaders_mem[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
  static fd_keyswitch_t  av_keyswitch_mem[1];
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

  ctx.quic_client = test_slow( quic_client_scratch, sizeof(quic_client_scratch), 0, &ctx );
  ctx.quic_server = test_slow( quic_server_scratch, sizeof(quic_server_scratch), 1, &ctx );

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
  static uchar           peers_mem        [ 1UL<<21 ] __attribute__((aligned(128)));
  static uchar           contact_infos_mem[ 1UL<<22 ] __attribute__((aligned(128)));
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

  ctx.quic_client = test_slow( quic_client_scratch, sizeof(quic_client_scratch), 0, &ctx );
  ctx.quic_server = test_slow( quic_server_scratch, sizeof(quic_server_scratch), 1, &ctx );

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
  static uchar           peers_mem        [ 1UL<<21 ] __attribute__((aligned(128)));
  static uchar           contact_infos_mem[ 1UL<<22 ] __attribute__((aligned(128)));
  static uchar           reconn_mem[ 1UL<<19 ] __attribute__((aligned(128)));
  static uchar           mleaders_mem[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));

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

  ctx.quic_client = test_slow( quic_client_scratch, sizeof(quic_client_scratch), 0, &ctx );
  ctx.quic_server = test_slow( quic_server_scratch, sizeof(quic_server_scratch), 1, &ctx );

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
  static uchar           peers_mem        [ 1UL<<21 ] __attribute__((aligned(128)));
  static uchar           contact_infos_mem[ 1UL<<22 ] __attribute__((aligned(128)));
  static uchar           mleaders_mem[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
  static fd_keyswitch_t  av_keyswitch_mem[1];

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
  ctx.quic_client = test_slow( quic_client_scratch, sizeof(quic_client_scratch), 0, &ctx );
  ctx.quic_server = test_slow( quic_server_scratch, sizeof(quic_server_scratch), 1, &ctx );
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
  fd_slow_conn_t * old_conn = peer->tx_conn;
  FD_TEST( old_conn );
  ctx.reward_votes[ 1UL ].slot = 1UL;

  /* The peer's established inbound conn survives the switch, since it
     identifies the peer, not us.  Inbound conns still in a handshake
     state are not rx_conns until they go active, and would complete as
     the old identity. */

  long ks_init_now = fd_clock_tile_now( ctx.clock );
  fd_slow_conn_t * rx_conn = test_slow_conn_create( ctx.quic_server, 1UL, ci->ip4, (ushort)9002, ctx.src_ip_addr, (ushort)9001, FD_SLOW_CONN_STATE_ACTIVE,      ks_init_now );
  fd_slow_conn_t * hs_conn = test_slow_conn_create( ctx.quic_server, 2UL, ci->ip4, (ushort)9003, ctx.src_ip_addr, (ushort)9001, FD_SLOW_CONN_STATE_HANDSHAKING, ks_init_now );
  FD_TEST( rx_conn && hs_conn );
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
  /* before_frag keeps IN_KIND_NET open during keyswitch so 1-RTT votes/certs
     on surviving conns are preserved; after_frag drops Long Headers only. */
  FD_TEST( !before_frag( &ctx, 0UL, 0UL, net_sig ) );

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
  FD_TEST( !memcmp( ctx.quic_client->tls->tls.cert_public_key, new_id.uc, sizeof(fd_pubkey_t) ) );
  FD_TEST( !memcmp( ctx.quic_server->tls->tls.cert_public_key, new_id.uc, sizeof(fd_pubkey_t) ) );
  FD_TEST( !peer->tx_conn && peer->rx_conn[ 0 ]==rx_conn && ctx.reward_votes[ 1UL ].slot==ULONG_MAX );
  FD_TEST( rx_conn->state==FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( hs_conn->state==FD_SLOW_CONN_STATE_CLOSING );
  /* 1-RTT packets remain admitted by before_frag during keyswitch;
     Long Header packets are filtered in after_frag. */
  FD_TEST( !before_frag( &ctx, 0UL, 0UL, net_sig ) );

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
  FD_TEST( fd_pubkey_eq( conn_peer_key( &ctx, peer->tx_conn ), &peer_id ) );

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

static uchar          peers_mem        [ 1UL<<21 ] __attribute__((aligned(128)));
static uchar          contact_infos_mem[ 1UL<<22 ] __attribute__((aligned(128)));
static uchar          reconn_prq_mem   [ 1UL<<19 ] __attribute__((aligned(128)));
static uchar          quic_mem         [ 1UL<<24 ] __attribute__((aligned(4096)));

static void
test_peer_reset( peer_t * peer,
                 ushort   curr_rank,
                 ushort   next_rank ) {
  peer->prev_rank      = USHORT_MAX;
  peer->curr_rank      = curr_rank;
  peer->next_rank      = next_rank;
  peer->tx_conn        = NULL;
  memset( peer->rx_conn, 0, sizeof(peer->rx_conn) );
  peer->ban_ts         = 0L;
  peer->conn_ts        = 0L;
  peer->conn_backoff   = 0L;
  peer->reconn_pending = 0;
}

static peer_t *
test_peer( fd_votor_tile_t * ctx,
           uchar             id,
           ushort            curr_rank ) {
  fd_pubkey_t id_key = {0}; id_key.uc[ 0 ] = id;
  peer_t * peer = peers_insert( ctx->peers, id_key );
  test_peer_reset( peer, curr_rank, USHORT_MAX );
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

/* test_ctx_new sets up the peer, contact info and reconnect state of ctx,
   with us (id 1) ranked, and a client slow with conn_cnt conns. */

static void
test_ctx_new( fd_votor_tile_t * ctx,
              ulong             conn_cnt ) {
  memset( ctx, 0, sizeof(fd_votor_tile_t) );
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

  votor_quic_limits_t limits = {
    .conn_cnt                    = (uint)conn_cnt,
    .handshake_cnt               = (uint)conn_cnt,
    .max_hs_per_ip               = 4U,
    .inflight_page_cnt           = 16U,
    .max_inflight_pages_per_conn = 4U,
    .rx_hs_ring_cnt              = 32UL,
    .rx_init_ring_cnt            = 32UL,
  };
  ctx->quic_client = test_slow_with_limits( quic_mem, sizeof(quic_mem), &limits, 0, ctx );
}

static void
test_ctx_delete( fd_votor_tile_t * ctx ) {
  votor_quic_ep_fini( ctx, ctx->quic_client );
  fd_votor_pool_delete( fd_votor_pool_leave( ctx->pool ) );
  reconn_prq_delete( reconn_prq_leave( ctx->reconn_prq ) );
  contact_infos_delete( contact_infos_leave( ctx->contact_infos ) );
  peers_delete( peers_leave( ctx->peers ) );
}

/* test_drop_conn forgets peer's tx conn as if we closed it ourselves. */

static void
test_drop_conn( fd_votor_tile_t * ctx,
                peer_t *          peer ) {
  votor_conn_meta( ctx, peer->tx_conn )->has_peer = 0U;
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
    if( other->tx_conn ) test_drop_conn( &ctx, other );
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
  FD_TEST( other->tx_conn->hs_idx!=FD_SLOW_IDX_NULL );
  fd_tls_estate_cli_t const * hs = &ctx.quic_client->hs_pool[ other->tx_conn->hs_idx ].tls.estate.cli;
  FD_TEST( hs->server_pubkey_pin && hs->server_pubkey_len==32UL && fd_memeq( hs->server_pubkey, other->id_key.uc, 32UL ) );

  /* An existing conn holds off a second connect. */
  fd_slow_conn_t * conn = other->tx_conn;
  quic_client_connect( &ctx, other, ci, now+1L ); FD_TEST( other->tx_conn==conn && other->conn_ts==now );

  test_ctx_delete( &ctx );
}

/* A new inbound conn from an authenticated peer takes a free slot.
   When both slots are taken, it replaces the same peer's oldest
   rx_conn (smallest last_rx_ts) instead of rejecting with
   TOO_MANY_CONNECTIONS.  A closed incumbent frees its slot. */

static void
test_server_conn_slots( void ) {
  static fd_votor_tile_t ctx;
  test_ctx_new( &ctx, 4UL );
  ctx.quic_server = test_slow( quic_server_scratch, sizeof(quic_server_scratch), 1, &ctx );
  long now = fd_clock_tile_now( ctx.clock );
  peer_t * peer = test_peer( &ctx, 2, 0 );

  fd_slow_conn_t * conn[ 4 ];
  for( ulong i=0UL; i<4UL; i++ ) {
    conn[ i ] = test_slow_conn_create( ctx.quic_server, i+1UL, FD_IP4_ADDR( 10, 0, 0, 2 ), (ushort)( 9000+i ), FD_IP4_ADDR( 127, 0, 0, 1 ), (ushort)8000, FD_SLOW_CONN_STATE_ACTIVE, now );
    FD_TEST( conn[ i ] );
  }

  /* Before epoch information arrives an unknown peer is kept.  Once
     admission is known, reject it with the protocol's close code. */
  uchar unknown_pk[ 32 ]; memset( unknown_pk, 0xff, 32UL );
  ctx.curr_epoch_info = NULL;
  quic_server_conn_hs_complete( &ctx, conn[ 2 ], unknown_pk );
  FD_TEST( conn[ 2 ]->state==FD_SLOW_CONN_STATE_ACTIVE && conn_peer_key( &ctx, conn[ 2 ] ) );
  quic_server_conn_final( &ctx, conn[ 2 ] );
  ctx.curr_epoch_info = &epoch_info_mem;
  quic_server_conn_hs_complete( &ctx, conn[ 2 ], unknown_pk );
  FD_TEST( conn[ 2 ]->state==FD_SLOW_CONN_STATE_CLOSING && !conn_peer_key( &ctx, conn[ 2 ] ) );
  FD_TEST( conn[ 2 ]->close_err_code==QUIC_CLOSE_CODE_NOT_ADMITTED );
  FD_TEST( !peer->rx_conn[ 0 ] && !peer->rx_conn[ 1 ] );
  votor_quic_finalize_conn( &ctx, ctx.quic_server, conn[ 2 ] );
  conn[ 2 ] = test_slow_conn_create( ctx.quic_server, 3UL, FD_IP4_ADDR( 10, 0, 0, 2 ), (ushort)9002, FD_IP4_ADDR( 127, 0, 0, 1 ), (ushort)8000, FD_SLOW_CONN_STATE_ACTIVE, now );
  FD_TEST( conn[ 2 ] );

  /* Fill both slots: conn[0] is older than conn[1]. */
  conn[ 0 ]->last_rx_ts = now;
  conn[ 1 ]->last_rx_ts = now + 1000L;
  conn[ 2 ]->last_rx_ts = now + 2000L;
  quic_server_conn_hs_complete( &ctx, conn[ 0 ], peer->id_key.uc );
  quic_server_conn_hs_complete( &ctx, conn[ 1 ], peer->id_key.uc );
  FD_TEST( peer->rx_conn[ 0 ]==conn[ 0 ] && peer->rx_conn[ 1 ]==conn[ 1 ] );

  /* Third mTLS conn from same peer replaces oldest incumbent (conn[0]). */
  uint free_before = ctx.quic_server->conn_free_cnt;
  quic_server_conn_hs_complete( &ctx, conn[ 2 ], peer->id_key.uc );
  FD_TEST( peer->rx_conn[ 0 ]==conn[ 2 ] && peer->rx_conn[ 1 ]==conn[ 1 ] );
  FD_TEST( ctx.quic_server->conn_free_cnt==free_before+1U && !ctx.quic_server->conn_closing_cnt );
  FD_TEST( conn[ 1 ]->state==FD_SLOW_CONN_STATE_ACTIVE && conn[ 2 ]->state==FD_SLOW_CONN_STATE_ACTIVE );

  /* Fourth conn when slot 1 (conn[1]) is oldest replaces slot 1. */
  conn[ 3 ]->last_rx_ts = now + 3000L;
  quic_server_conn_hs_complete( &ctx, conn[ 3 ], peer->id_key.uc );
  FD_TEST( peer->rx_conn[ 0 ]==conn[ 2 ] && peer->rx_conn[ 1 ]==conn[ 3 ] );
  FD_TEST( ctx.quic_server->conn_free_cnt==free_before+2U && !ctx.quic_server->conn_closing_cnt );
  FD_TEST( conn[ 2 ]->state==FD_SLOW_CONN_STATE_ACTIVE && conn[ 3 ]->state==FD_SLOW_CONN_STATE_ACTIVE );

  /* Closing conn[2] frees slot 0. */
  quic_server_conn_final( &ctx, conn[ 2 ] );
  FD_TEST( !peer->rx_conn[ 0 ] && peer->rx_conn[ 1 ]==conn[ 3 ] );

  votor_quic_ep_fini( &ctx, ctx.quic_server );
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
  fd_slow_conn_t conn[1];
  memset( conn, 0, sizeof(conn) );
  conn_attach_peer( &ctx, conn, &other->id_key );
  conn->rtt.smoothed_rtt      = 50000000L;
  conn->rtt.rttvar            =  5000000L;
  conn->peer_max_ack_delay_ns = 25000000L;
  long pto = 95000000L; /* 50 ms + 4*5 ms + 25 ms */

  long t      = fd_clock_tile_now( ctx.clock );
  long expect = pto;
  for( ulong i=0UL; i<16UL; i++ ) {
    other->tx_conn = conn; other->conn_ts = t;
    quic_client_conn_final( &ctx, conn );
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
  quic_client_conn_final( &ctx, conn );
  FD_TEST( other->conn_backoff==QUIC_CLIENT_CONN_BACKOFF_MAX_NS );
  reconn_prq_remove_min( ctx.reconn_prq ); other->reconn_pending = 0;
  other->tx_conn = conn;
  quic_client_conn_hs_complete( &ctx, conn, other->id_key.uc );
  FD_TEST( other->tx_conn==conn && other->conn_backoff==0L );
  quic_client_conn_final( &ctx, conn );
  FD_TEST( other->conn_backoff==pto && ctx.reconn_prq[ 0 ].timeout==other->conn_ts+pto );

  /* A second close while a reconnect is queued does not queue another. */
  other->tx_conn = conn;
  quic_client_conn_final( &ctx, conn );
  FD_TEST( reconn_prq_cnt( ctx.reconn_prq )==1UL );

  /* A conn we closed ourselves (context cleared) queues nothing. */
  reconn_prq_remove_all( ctx.reconn_prq ); other->reconn_pending = 0;
  votor_conn_meta( &ctx, conn )->has_peer = 0U;
  quic_client_conn_final( &ctx, conn );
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
  long t0 = fd_clock_tile_now( ctx.clock ) + 10L*1000L*1000L*1000L;
  fd_clock_tile_set( ctx.clock, t0 );
  peer_t * other = test_peer( &ctx, 2, 0 );
  memcpy( msg.origin, other->id_key.uc, sizeof(fd_pubkey_t) );
  fd_gossip_socket_t * sock = &msg.contact_info->value->sockets[ FD_GOSSIP_CONTACT_INFO_SOCKET_ALPENGLOW ];
  sock->ip4  = FD_IP4_ADDR( 10, 0, 0, 1 );
  sock->port = fd_ushort_bswap( 8000 );

  /* First address (conn_ts == 0) connects at once. */
  other->conn_backoff = QUIC_CLIENT_CONN_BACKOFF_MAX_NS;
  handle_gossip( &ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO, &msg );
  FD_TEST( contact_infos_query( ctx.contact_infos, other->id_key, NULL ) );
  FD_TEST( other->tx_conn && other->conn_backoff==0L );

  /* A refresh of the same address connects nothing, even without a conn,
     and keeps the backoff. */
  test_drop_conn( &ctx, other );
  other->conn_backoff = QUIC_CLIENT_CONN_BACKOFF_MAX_NS;
  handle_gossip( &ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO, &msg );
  FD_TEST( !other->tx_conn && other->conn_backoff==QUIC_CLIENT_CONN_BACKOFF_MAX_NS );

  /* Rapid address flip within QUIC_CLIENT_CONN_BACKOFF_MIN_NS defers via
     reconn_prq instead of dialing immediately and leaking CLOSING conns. */
  ulong created_before = FD_MCNT_GET( VOTOR, CLIENT_CONN_CREATED );
  sock->port = fd_ushort_bswap( 8001 );
  handle_gossip( &ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO, &msg );
  FD_TEST( !other->tx_conn && other->reconn_pending && reconn_prq_cnt( ctx.reconn_prq )==1UL );
  FD_TEST( other->conn_backoff >= QUIC_CLIENT_CONN_BACKOFF_MIN_NS );
  FD_TEST( FD_MCNT_GET( VOTOR, CLIENT_CONN_CREATED )==created_before );
  /* Additional rapid flips within the same 1s window do not create conns or queue duplicates. */
  for( ushort p=8002; p<8010; p++ ) {
    sock->port = fd_ushort_bswap( p );
    handle_gossip( &ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO, &msg );
  }
  FD_TEST( !other->tx_conn && reconn_prq_cnt( ctx.reconn_prq )==1UL );
  FD_TEST( FD_MCNT_GET( VOTOR, CLIENT_CONN_CREATED )==created_before );

  /* Once QUIC_CLIENT_CONN_BACKOFF_MIN_NS elapses, a changed address connects immediately. */
  t0 = other->conn_ts + QUIC_CLIENT_CONN_BACKOFF_MIN_NS + 10L*1000L*1000L;
  fd_clock_tile_set( ctx.clock, t0 );
  reconn_prq_remove_all( ctx.reconn_prq ); other->reconn_pending = 0;
  sock->port = fd_ushort_bswap( 8011 );
  handle_gossip( &ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO, &msg );
  FD_TEST( other->tx_conn && other->conn_backoff==0L );

  /* A removal keeps a peer's address and leaves the conn up. */
  handle_gossip( &ctx, FD_GOSSIP_UPDATE_TAG_CONTACT_INFO_REMOVE, &msg );
  FD_TEST( contact_infos_query( ctx.contact_infos, other->id_key, NULL )->removed && other->tx_conn );
  t0 = other->conn_ts + QUIC_CLIENT_CONN_BACKOFF_MIN_NS + 10L*1000L*1000L;
  fd_clock_tile_set( ctx.clock, t0 );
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
  test_drop_conn( &ctx, a ); a->conn_backoff = 0L;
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

static uchar park_quic_mem [ 2 ][ 1UL<<20 ] __attribute__((aligned(4096)));
static uchar park_votor_mem[ 1UL<<20 ] __attribute__((aligned(128)));
static uchar park_peers_mem[ 1UL<<21 ] __attribute__((aligned(128)));

static void
park_sign( void *         ctx,
           fd_bls_sig_t * sig,
           uchar const *  public_key,
           uchar const *  payload,
           ulong          payload_sz ) {
  (void)ctx; (void)public_key; (void)payload; (void)payload_sz;
  memset( sig, 0, sizeof(fd_bls_sig_t) );
}

static votor_quic_ep_t *
park_slow( void * mem,
           int    is_server ) {
  return test_slow( mem, sizeof(park_quic_mem[0]), is_server, NULL );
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
  ctx->quic_client = park_slow( park_quic_mem[ 0 ], 0 );
  ctx->quic_server = park_slow( park_quic_mem[ 1 ], 1 );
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
  ctx->quic_client = park_slow( park_quic_mem[ 0 ], 0 );
  ctx->quic_server = park_slow( park_quic_mem[ 1 ], 1 );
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
  ctx->quic_client = park_slow( park_quic_mem[ 0 ], 0 );
  ctx->quic_server = park_slow( park_quic_mem[ 1 ], 1 );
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
  static uchar           peers_mem[ 1UL<<21 ] __attribute__((aligned(128)));
  static uchar           mleaders_mem[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
  static fd_keyswitch_t  av_keyswitch_mem[1];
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
  ctx.quic_client = test_slow( quic_client_scratch, sizeof(quic_client_scratch), 0, &ctx );
  ctx.quic_server = test_slow( quic_server_scratch, sizeof(quic_server_scratch), 1, &ctx );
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
  FD_TEST( !ctx.highest_completed_slot && ctx.root_slot==ULONG_MAX );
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

  votor_quic_ep_fini( &ctx, ctx.quic_client );
  votor_quic_ep_fini( &ctx, ctx.quic_server );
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
  static uchar           peers_mem[ 1UL<<21 ] __attribute__((aligned(128)));
  static uchar           mleaders_mem[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
  static fd_keyswitch_t  av_keyswitch_mem[1];
  fd_epoch_info_t * epoch_info = hist_setup( &ctx );
  uchar bls_key[ FD_BLS_PUB_COMPRESSED_SZ ]; memcpy( bls_key, epoch_info->validators[0].bls_key, FD_BLS_PUB_COMPRESSED_SZ );
  init_keys( &ctx, auth_vtr_mem, &bls_key, 1UL );
  ctx.vote_authority = 1;
  ctx.hist_seq       = 77UL;
  ctx.mleaders = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders_mem ) );
  ctx.peers    = peers_join( peers_new( peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
  FD_TEST( ctx.mleaders && ctx.peers );
  ctx.quic_client = test_slow( quic_client_scratch, sizeof(quic_client_scratch), 0, &ctx );
  ctx.quic_server = test_slow( quic_server_scratch, sizeof(quic_server_scratch), 1, &ctx );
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
  FD_TEST( fd_votor_loop_failover_get_staged_vote_bound( ctx.votor )==9UL );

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
  ctx.quic_server = test_slow_with_limits( quic_server_scratch, sizeof(quic_server_scratch), &test_slow_limits, 1, &ctx );
  long now = fd_clock_tile_now( ctx.clock );
  ulong conn_id = 1UL;
  uint ip = FD_IP4_ADDR( 127, 0, 0, 1 );
  fd_slow_conn_t * conn = test_slow_conn_create( ctx.quic_server, conn_id, ip, (ushort)9000, ip, (ushort)9001, FD_SLOW_CONN_STATE_ACTIVE, now );
  FD_TEST( conn );
  uchar test_secret[ 32 ] = { 0x42 };
  fd_slow_conn_set_app_keys( conn, test_secret, test_secret );
  conn->hs_confirmed    = 1U;
  conn->rx_max_dgram_sz = 1280UL;
  conn->tx_max_dgram_sz = 1280UL;
  conn_attach_peer( &ctx, conn, fd_type_pun_const( epoch_info->validators[1].id_key ) );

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
    fd_slow_tx_pkt_t txp;
    FD_TEST( fd_slow_tx_pkt_begin( &txp, ctx.net_buf+sizeof(*hdr), sizeof(ctx.net_buf)-sizeof(*hdr), conn, NULL, FD_SLOW_ENC_APP ) );
    FD_TEST( fd_slow_tx_pkt_dgram( &txp, cert_buf, cert_sz, 0 ) );
    ulong pkt_sz = fd_slow_tx_pkt_finish( &txp, 0UL );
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
  votor_quic_ep_fini( &ctx, ctx.quic_server );
  hist_teardown( &ctx );
}

static void
test_pruned_vote_not_sent( int failover ) {
  static fd_votor_tile_t ctx;
  static uchar           peers_mem   [ 1UL<<21 ] __attribute__((aligned(128)));
  static uchar           mleaders_mem[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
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
  ctx.quic_client = test_slow( quic_client_scratch, sizeof(quic_client_scratch), 0, &ctx );
  ctx.quic_server = test_slow( quic_server_scratch, sizeof(quic_server_scratch), 1, &ctx );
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

  votor_quic_ep_fini( &ctx, ctx.quic_client );
  votor_quic_ep_fini( &ctx, ctx.quic_server );
  reconn_prq_delete( reconn_prq_leave( ctx.reconn_prq ) );
  peers_delete( peers_leave( ctx.peers ) );
  hist_teardown( &ctx );
}

/* End-to-end fd_slow Votor tests:
   1. Full Retry + mutual TLS ("alpenglow-v1", req_client_cert=1,
      server_pubkey_pin=1) + zero-copy Tango dcache TX sink
      (votor_slow_tx_acquire/commit) + RFC 9221 DATAGRAM vote TX/RX +
      tx_ack_range reward-vote ACK clearing.
   2. Two-tier 1-RTT-first RX scheduling under Initial flood + O(1)
      per-IPv4 HS anti-squatting (fd_slow_ip_guard). */

struct test_e2e_signer {
  uchar priv[ 32 ];
  uchar pub [ 32 ];
};

static void
test_e2e_ed25519_sign( void *      ctx,
                       uchar       sig[ FD_ED25519_SIG_SZ ],
                       uchar const msg[ FD_TLS_CV_SIGN_SZ ] ) {
  struct test_e2e_signer const * s = ctx;
  fd_sha512_t sha[1];
  fd_ed25519_sign( sig, msg, FD_TLS_CV_SIGN_SZ, s->pub, s->priv, sha );
}

static void
test_votor_tx_flush( fd_votor_tile_t *   ctx,
                     fd_stem_context_t * stem ) {
  ctx->stem = stem;
  votor_net_tx_flush( ctx, stem );
  ctx->stem = NULL;
}

static void
test_votor_service_and_flush( fd_votor_tile_t *   ctx,
                              votor_quic_ep_t *   ep,
                              fd_stem_context_t * stem,
                              int                 do_lh,
                              int                 do_timers,
                              long                now ) {
  ctx->stem = stem;
  if( do_lh     ) while( votor_quic_ep_service_lh( ctx, ep, now ) ) {}
  if( do_timers ) votor_quic_ep_service_timers( ctx, ep, now );
  votor_net_tx_flush( ctx, stem );
  ctx->stem = NULL;
}

struct e2e_pair {
  fd_votor_tile_t        cli_ctx;
  fd_votor_tile_t        srv_ctx;
  uchar                  cli_peers_mem [ 1UL<<21 ] __attribute__((aligned(128)));
  uchar                  srv_peers_mem [ 1UL<<21 ] __attribute__((aligned(128)));
  uchar                  cli_reconn_mem[ 1UL<<19 ] __attribute__((aligned(128)));
  uchar                  srv_reconn_mem[ 1UL<<19 ] __attribute__((aligned(128)));
  uchar                  cli_net_mem   [ 1UL<<19 ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  uchar                  srv_net_mem   [ 1UL<<19 ] __attribute__((aligned(FD_CHUNK_ALIGN)));
  fd_frag_meta_t         cli_votor_mc  [ 128 ]     __attribute__((aligned(128)));
  fd_frag_meta_t         cli_net_mc    [ 128 ]     __attribute__((aligned(128)));
  fd_frag_meta_t         srv_votor_mc  [ 128 ]     __attribute__((aligned(128)));
  fd_frag_meta_t         srv_net_mc    [ 128 ]     __attribute__((aligned(128)));

  struct test_e2e_signer cli_signer[ 3 ];
  struct test_e2e_signer srv_signer;
  fd_epoch_info_t *      epoch_info;
  peer_t *               cli_peer;
  peer_t *               srv_peers[ 3 ];
  votor_quic_limits_t    lim;

  uint                   cli_ip;
  uint                   srv_ip;
  ushort                 cli_port;
  ushort                 srv_port;

  fd_frag_meta_t *       cli_mcs[ 2 ];
  fd_frag_meta_t *       srv_mcs[ 2 ];
  ulong                  cli_seqs[ 2 ];
  ulong                  srv_seqs[ 2 ];
  ulong                  depths[ 2 ];
  ulong                  cr[ 2 ];
  ulong                  min_cr[ 2 ];
  int                    rel[ 2 ];
  fd_stem_context_t      cli_stem[ 1 ];
  fd_stem_context_t      srv_stem[ 1 ];

  ulong                  cli_rd;
  ulong                  srv_rd;
  ulong                  cli_sig;
  ulong                  srv_sig;
  long                   now;
};

static struct e2e_pair g_e2e;

static void
e2e_pair_init( struct e2e_pair * p,
               uint              n_cli_signers,
               uint              conn_cnt,
               int               retry ) {
  FD_TEST( n_cli_signers >= 1U );
  FD_TEST( n_cli_signers <= 3U );
  memset( p, 0, sizeof(*p) );
  fd_clock_tile_init( p->cli_ctx.clock );
  fd_clock_tile_init( p->srv_ctx.clock );
  p->now = fd_clock_tile_now( p->cli_ctx.clock );

  fd_sha512_t sha[ 1 ];
  uchar srv_priv = retry ? 0x22U : 0x71U;
  uchar cli_base = retry ? 0x11U : 0x81U;
  memset( p->srv_signer.priv, (int)srv_priv, 32UL );
  fd_ed25519_public_from_private( p->srv_signer.pub, p->srv_signer.priv, sha );
  for( uint i=0U; i<n_cli_signers; i++ ) {
    memset( p->cli_signer[ i ].priv, (int)( cli_base + i ), 32UL );
    fd_ed25519_public_from_private( p->cli_signer[ i ].pub, p->cli_signer[ i ].priv, sha );
  }
  memcpy( p->cli_ctx.id_key.uc, p->cli_signer[ 0 ].pub, 32UL );
  memcpy( p->srv_ctx.id_key.uc, p->srv_signer.pub,      32UL );

  ulong n_voters = 1UL + (ulong)n_cli_signers;
  fd_vote_stake_weight_t stakes[ 4 ];
  build_stakes( stakes, n_voters, 10UL );
  for( uint i=0U; i<n_cli_signers; i++ ) {
    memcpy( stakes[ n_cli_signers - 1U - i ].id_key.uc, p->cli_signer[ i ].pub, 32UL );
  }
  memcpy( stakes[ n_cli_signers ].id_key.uc, p->srv_signer.pub, 32UL );
  p->epoch_info = test_epoch( stakes, n_voters, 1 );

  p->cli_ctx.curr_epoch_info = p->srv_ctx.curr_epoch_info = p->epoch_info;
  p->cli_ctx.next_epoch_info = p->srv_ctx.next_epoch_info = p->epoch_info;
  p->cli_ctx.curr_epoch_slot = p->srv_ctx.curr_epoch_slot = 0UL;
  p->cli_ctx.next_epoch_slot = p->srv_ctx.next_epoch_slot = 64UL;
  p->cli_ctx.epoch_slot_cnt  = p->srv_ctx.epoch_slot_cnt  = 64UL;
  p->cli_ctx.shred_version   = p->srv_ctx.shred_version   = 7;
  p->cli_ctx.ns_per_slot     = p->srv_ctx.ns_per_slot     = 400000000L;
  p->cli_ctx.init            = p->srv_ctx.init            = 1;
  p->cli_ctx.in_kind[ 0 ]    = p->srv_ctx.in_kind[ 0 ]    = IN_KIND_NET;

  ulong seed = retry ? 42UL : 77UL;
  p->cli_ctx.peers      = peers_join( peers_new( p->cli_peers_mem, PEERS_LG_SLOT_CNT, seed ) );
  p->srv_ctx.peers      = peers_join( peers_new( p->srv_peers_mem, PEERS_LG_SLOT_CNT, seed ) );
  p->cli_ctx.reconn_prq = reconn_prq_join( reconn_prq_new( p->cli_reconn_mem, RECONN_MAX ) );
  p->srv_ctx.reconn_prq = reconn_prq_join( reconn_prq_new( p->srv_reconn_mem, RECONN_MAX ) );
  p->srv_ctx.pool       = test_pool( p->epoch_info, 0UL );
  for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) {
    p->cli_ctx.reward_votes[ i ].slot = ULONG_MAX;
    p->srv_ctx.reward_votes[ i ].slot = ULONG_MAX;
  }
  for( ulong i=0UL; i<FD_VOTOR_SLOTS_PER_WINDOW; i++ ) {
    p->cli_ctx.reward_certs[ i ].slot = ULONG_MAX;
    p->srv_ctx.reward_certs[ i ].slot = ULONG_MAX;
  }

  peer_t * cli_self = peers_insert( p->cli_ctx.peers, p->cli_ctx.id_key );
  test_peer_reset( cli_self, 1, 1 );
  p->cli_peer = peers_insert( p->cli_ctx.peers, p->srv_ctx.id_key );
  test_peer_reset( p->cli_peer, 0, 0 );
  peer_t * srv_self = peers_insert( p->srv_ctx.peers, p->srv_ctx.id_key );
  test_peer_reset( srv_self, 0, 0 );
  for( uint i=0U; i<n_cli_signers; i++ ) {
    fd_pubkey_t pk;
    memcpy( pk.uc, p->cli_signer[ i ].pub, 32UL );
    p->srv_peers[ i ] = peers_insert( p->srv_ctx.peers, pk );
    test_peer_reset( p->srv_peers[ i ], (ushort)( 1U + i ), (ushort)( 1U + i ) );
  }

  p->cli_ip   = retry ? FD_IP4_ADDR( 10,  0, 0, 1 ) : FD_IP4_ADDR( 10, 88, 0, 1 );
  p->srv_ip   = retry ? FD_IP4_ADDR( 10,  0, 0, 2 ) : FD_IP4_ADDR( 10, 88, 0, 2 );
  p->cli_port = retry ? 9100 : 9300;
  p->srv_port = retry ? 9200 : 9400;
  p->cli_ctx.src_ip_addr             = p->cli_ip;
  p->cli_ctx.client_udp_port = p->cli_port;
  p->srv_ctx.src_ip_addr             = p->srv_ip;
  p->srv_ctx.server_udp_port = p->srv_port;
  fd_ip4_udp_hdr_init( p->cli_ctx.hdr, FD_NET_MTU, p->cli_ip, p->cli_port );
  fd_ip4_udp_hdr_init( p->srv_ctx.hdr, FD_NET_MTU, p->srv_ip, p->srv_port );

  ulong net_wmark = ( sizeof(p->cli_net_mem) - FD_NET_MTU ) >> FD_CHUNK_LG_SZ;
  p->cli_ctx.net_out_mem   = p->cli_net_mem;
  p->cli_ctx.net_out_wmark = net_wmark;
  p->srv_ctx.net_out_mem   = p->srv_net_mem;
  p->srv_ctx.net_out_wmark = net_wmark;

  p->cli_mcs[ 0 ] = p->cli_votor_mc;
  p->cli_mcs[ 1 ] = p->cli_net_mc;
  p->srv_mcs[ 0 ] = p->srv_votor_mc;
  p->srv_mcs[ 1 ] = p->srv_net_mc;
  p->depths [ 0 ] = 128UL;
  p->depths [ 1 ] = 128UL;
  p->cr     [ 0 ] = ULONG_MAX;
  p->cr     [ 1 ] = ULONG_MAX;
  p->min_cr [ 0 ] = ULONG_MAX;
  p->min_cr [ 1 ] = ULONG_MAX;
  *p->cli_stem = (fd_stem_context_t){ .mcaches=p->cli_mcs, .seqs=p->cli_seqs, .depths=p->depths, .cr_avail=p->cr, .min_cr_avail=p->min_cr, .out_reliable=p->rel };
  *p->srv_stem = (fd_stem_context_t){ .mcaches=p->srv_mcs, .seqs=p->srv_seqs, .depths=p->depths, .cr_avail=p->cr, .min_cr_avail=p->min_cr, .out_reliable=p->rel };

  p->lim                    = test_slow_limits;
  p->lim.conn_cnt           = conn_cnt;
  p->lim.handshake_cnt      = conn_cnt;
  p->lim.max_hs_per_ip = 4U;

  uchar cli_seed[ 32 ] = { retry ? 0xA1U : 0xC1U };
  uchar srv_seed[ 32 ] = { retry ? 0xB2U : 0xD2U };
  fd_tls_sign_t cli_tls_signer = { .ctx = &p->cli_signer[ 0 ], .sign_fn = test_e2e_ed25519_sign };
  fd_tls_sign_t srv_tls_signer = { .ctx = &p->srv_signer,      .sign_fn = test_e2e_ed25519_sign };

  FD_TEST( votor_quic_ep_footprint( &p->lim, 0 ) <= sizeof(quic_client_scratch) );
  FD_TEST( votor_quic_ep_footprint( &p->lim, 1 ) <= sizeof(quic_server_scratch) );
  p->cli_ctx.quic_client = votor_quic_ep_init( quic_client_scratch, &p->lim, 0, 0,     cli_tls_signer, p->cli_signer[ 0 ].pub, cli_seed, p->now );
  p->srv_ctx.quic_server = votor_quic_ep_init( quic_server_scratch, &p->lim, 1, retry, srv_tls_signer, p->srv_signer.pub,      srv_seed, p->now );
  FD_TEST( p->cli_ctx.quic_client );
  FD_TEST( p->srv_ctx.quic_server );

  p->cli_sig = fd_disco_netmux_sig( 0U, (ushort)0, 0U, DST_PROTO_VOTOR_CLIENT, FD_NETMUX_SIG_MIN_HDR_SZ );
  p->srv_sig = fd_disco_netmux_sig( 0U, (ushort)0, 0U, DST_PROTO_VOTOR_SERVER, FD_NETMUX_SIG_MIN_HDR_SZ );
}

static void
e2e_pair_fini( struct e2e_pair * p ) {
  votor_quic_ep_fini( &p->cli_ctx, p->cli_ctx.quic_client );
  votor_quic_ep_fini( &p->srv_ctx, p->srv_ctx.quic_server );
  fd_votor_pool_delete( fd_votor_pool_leave( p->srv_ctx.pool ) );
  reconn_prq_delete( reconn_prq_leave( p->cli_ctx.reconn_prq ) );
  reconn_prq_delete( reconn_prq_leave( p->srv_ctx.reconn_prq ) );
  peers_delete( peers_leave( p->cli_ctx.peers ) );
  peers_delete( peers_leave( p->srv_ctx.peers ) );
}

static void
e2e_pump_round( struct e2e_pair * p,
                long              now ) {
  while( p->cli_rd < p->cli_seqs[ OUT_IDX_NET ] ) {
    fd_frag_meta_t const * m = &p->cli_net_mc[ p->cli_rd & 127UL ];
    fd_memcpy( p->srv_ctx.net_buf, fd_chunk_to_laddr_const( p->cli_net_mem, m->chunk ), m->sz );
    after_frag( &p->srv_ctx, 0UL, p->cli_rd++, p->srv_sig, m->sz, 0UL, 0UL, p->srv_stem );
  }
  test_votor_service_and_flush( &p->srv_ctx, p->srv_ctx.quic_server, p->srv_stem, 1, 1, now );

  while( p->srv_rd < p->srv_seqs[ OUT_IDX_NET ] ) {
    fd_frag_meta_t const * m = &p->srv_net_mc[ p->srv_rd & 127UL ];
    fd_memcpy( p->cli_ctx.net_buf, fd_chunk_to_laddr_const( p->srv_net_mem, m->chunk ), m->sz );
    after_frag( &p->cli_ctx, 0UL, p->srv_rd++, p->cli_sig, m->sz, 0UL, 0UL, p->cli_stem );
  }
  test_votor_service_and_flush( &p->cli_ctx, p->cli_ctx.quic_client, p->cli_stem, 1, 1, now );
}

static void
test_slow_mtls_dgram_ack_e2e( void ) {
  test_metrics_reset();
  struct e2e_pair * p = &g_e2e;
  e2e_pair_init( p, 1U, 16U, 1 );

  /* Connect client to server via quic_client_connect with server pubkey pin. */
  contact_info_t ci = { .id_key = p->srv_ctx.id_key, .ip4 = p->srv_ip, .port = p->srv_port };
  p->cli_ctx.stem = p->cli_stem;
  quic_client_connect( &p->cli_ctx, p->cli_peer, &ci, p->now );
  test_votor_tx_flush( &p->cli_ctx, p->cli_stem );
  FD_TEST( p->cli_peer->tx_conn );
  FD_TEST( p->cli_seqs[ OUT_IDX_NET ] > 0UL );

  /* Pump packets between cli_net_mc -> srv after_frag and srv_net_mc -> cli after_frag
     until Retry + mTLS handshake completes. */
  for( ulong iter=0UL; iter<32UL; iter++ ) {
    e2e_pump_round( p, p->now );
    if( p->cli_peer->tx_conn->state == FD_SLOW_CONN_STATE_ACTIVE && p->srv_peers[ 0 ]->rx_conn[ 0 ] ) break;
  }
  FD_TEST( p->srv_ctx.quic_server->retry->slots[ p->srv_ctx.quic_server->retry->cur_slot ].bloom_cnt == 1UL );
  FD_TEST( FD_MCNT_GET( VOTOR, CLIENT_CONN_RETRY_REJECTED ) == 0UL );
  FD_TEST( FD_MCNT_GET( VOTOR, SERVER_CONN_RETRY_REJECTED ) == 0UL );
  FD_TEST( p->cli_peer->tx_conn->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( p->srv_peers[ 0 ]->rx_conn[ 0 ] );
  FD_TEST( p->srv_peers[ 0 ]->rx_conn[ 0 ]->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( fd_pubkey_eq( conn_peer_key( &p->srv_ctx, p->srv_peers[ 0 ]->rx_conn[ 0 ] ), &p->cli_ctx.id_key ) );
  FD_TEST( p->cli_peer->conn_backoff == 0L );

  /* Send a real BLS-signed vote via quic_client_datagram_tx and track it
     in reward_votes. */
  fd_bls_sec_t cli_bls_sec;
  voter_sec( &cli_bls_sec, 0UL ); /* stakes[0] is rank 1 */
  fd_block_hash_t bhash;
  memset( &bhash, 0x55, sizeof(bhash) );
  fd_vote_t vote = fd_vote_construct_notar( sec_sign_bls, &cli_bls_sec, p->epoch_info->validators[ 1 ].bls_key, 1UL, &bhash, 1, 7 );
  uchar vote_ser[ FD_VOTE_SER_MAX ];
  ulong vote_sz = fd_vote_ser( &vote, vote_ser );

  ulong pkt_num = quic_client_datagram_tx( &p->cli_ctx, p->cli_stem, p->cli_peer->tx_conn, vote_ser, vote_sz, p->now );
  FD_TEST( pkt_num!=ULONG_MAX );
  reward_vote_t * rv = &p->cli_ctx.reward_votes[ 1UL%REWARD_VOTE_MAX ];
  rv->slot         = 1UL;
  rv->conn         = p->cli_peer->tx_conn;
  rv->tx_cnt       = 1UL;
  rv->pkt_num[ 0 ] = pkt_num;
  rv->vote         = vote;

  /* Deliver the 1-RTT vote datagram to server: executes immediately
     inline inside after_frag without calling votor_quic_ep_service_lh. */
  FD_TEST( p->cli_rd < p->cli_seqs[ OUT_IDX_NET ] );
  fd_frag_meta_t const * vm = &p->cli_net_mc[ p->cli_rd & 127UL ];
  fd_memcpy( p->srv_ctx.net_buf, fd_chunk_to_laddr_const( p->cli_net_mem, vm->chunk ), vm->sz );
  after_frag( &p->srv_ctx, 0UL, p->cli_rd++, p->srv_sig, vm->sz, 0UL, 0UL, p->srv_stem );
  FD_TEST( p->srv_ctx.metrics.datagram_rx[ FD_METRICS_ENUM_DATAGRAM_RX_RESULT_V_VOTE_IDX ]==1UL );
  FD_TEST( p->srv_ctx.metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SUCCESS_IDX ]==1UL );

  /* Advance server past ack_delay_ns (2 ms) so server transmits ACK, then
     deliver ACK to client and verify quic_client_ack_range clears rv! */
  long ack_now = fd_clock_tile_now( p->srv_ctx.clock ) + 10L*1000L*1000L;
  test_votor_service_and_flush( &p->srv_ctx, p->srv_ctx.quic_server, p->srv_stem, 0, 1, ack_now );
  FD_TEST( p->srv_rd < p->srv_seqs[ OUT_IDX_NET ] );
  while( p->srv_rd < p->srv_seqs[ OUT_IDX_NET ] ) {
    fd_frag_meta_t const * am = &p->srv_net_mc[ p->srv_rd & 127UL ];
    fd_memcpy( p->cli_ctx.net_buf, fd_chunk_to_laddr_const( p->srv_net_mem, am->chunk ), am->sz );
    after_frag( &p->cli_ctx, 0UL, p->srv_rd++, p->cli_sig, am->sz, 0UL, 0UL, p->cli_stem );
  }
  FD_TEST( rv->slot==ULONG_MAX ); /* reward vote ACKed via pull-iterated ACK ranges */

  /* Two-tier 1-RTT-first RX priority + O(1) per-IPv4 HS anti-squatting:
     Flood server with 16 bogus 1200B Initial packets from ONE rogue IPv4,
     then send a 1-RTT consensus vote datagram from our established peer.
     Verify:
     (a) All 16 Initials are deferred to init_ring (NOT processed inline),
     (b) The 1-RTT vote executes IMMEDIATELY inline in after_frag BEFORE
         any Initial is drained, and
     (c) After draining all 16 Initials, ip_guard caps the rogue IPv4 at
         max_hs_per_ip (4) without exhausting the 16-slot HS pool! */
  uchar bogus_init[ 1200 ];
  memset( bogus_init, 0, sizeof(bogus_init) );
  bogus_init[ 0 ] = 0xc3U; /* Long Header, Fixed Bit=1, Initial */
  bogus_init[ 4 ] = 0x01U; /* QUIC v1 */
  bogus_init[ 5 ] = 0x08U; /* 8B DCID */
  bogus_init[ 14 ] = 0x08U; /* 8B SCID */
  uint rogue_ip = FD_IP4_ADDR( 198, 51, 100, 99 );

  /* Disable Retry for the ip_guard squatting check so Initials hit ip_guard directly */
  p->srv_ctx.quic_server->retry_enabled = 0U;
  for( ulong k=0UL; k<16UL; k++ ) {
    FD_STORE( ulong, bogus_init + 6, 0x1000UL + k );
    FD_STORE( ulong, bogus_init + 15, 0x2000UL + k );
    fd_ip4_udp_hdrs_t * h = fd_type_pun( p->srv_ctx.net_buf );
    fd_ip4_udp_hdr_init( h, sizeof(bogus_init), rogue_ip, (ushort)( 40000U + k ) );
    h->ip4->daddr     = p->srv_ip;
    h->udp->net_dport = fd_ushort_bswap( p->srv_port );
    fd_memcpy( p->srv_ctx.net_buf + sizeof(*h), bogus_init, sizeof(bogus_init) );
    after_frag( &p->srv_ctx, 0UL, 100UL + k, p->srv_sig, sizeof(*h) + sizeof(bogus_init), 0UL, 0UL, p->srv_stem );
  }
  FD_TEST( fd_slow_qos_cnt( p->srv_ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL )==16UL );

  /* Now send a second 1-RTT vote datagram (slot 2) while 16 Initials sit in init_ring! */
  fd_vote_t vote2 = fd_vote_construct_notar( sec_sign_bls, &cli_bls_sec, p->epoch_info->validators[ 1 ].bls_key, 2UL, &bhash, 1, 7 );
  ulong vote2_sz = fd_vote_ser( &vote2, vote_ser );
  ulong pkt_num2 = quic_client_datagram_tx( &p->cli_ctx, p->cli_stem, p->cli_peer->tx_conn, vote_ser, vote2_sz, ack_now );
  FD_TEST( pkt_num2!=ULONG_MAX );
  fd_frag_meta_t const * vm2 = &p->cli_net_mc[ p->cli_rd & 127UL ];
  fd_memcpy( p->srv_ctx.net_buf, fd_chunk_to_laddr_const( p->cli_net_mem, vm2->chunk ), vm2->sz );
  after_frag( &p->srv_ctx, 0UL, p->cli_rd++, p->srv_sig, vm2->sz, 0UL, 0UL, p->srv_stem );
  /* 1-RTT vote processed IMMEDIATELY inline while all 16 Initials are STILL parked! */
  FD_TEST( p->srv_ctx.metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SUCCESS_IDX ]==2UL );
  FD_TEST( fd_slow_qos_cnt( p->srv_ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL )==16UL );

  /* Drain the 16 Initials; verify O(1) ip_guard prevents the rogue IP from exceeding max_hs_per_ip! */
  p->srv_ctx.stem = p->srv_stem;
  while( votor_quic_ep_service_lh( &p->srv_ctx, p->srv_ctx.quic_server, ack_now ) ) {}
  p->srv_ctx.stem = NULL;
  FD_TEST( fd_slow_ip_guard_ip_cnt( p->srv_ctx.quic_server->ip_guard, rogue_ip ) <= p->lim.max_hs_per_ip );

  e2e_pair_fini( p );
  FD_LOG_NOTICE(( "pass, test_slow_mtls_dgram_ack_e2e" ));
}

/* Targeted security regression tests for fd_votor_tile QUIC endpoints:
   1. Parked Long Headers are NEVER drained during keyswitch or before
      curr_epoch_info, and next_deadline handles the 0L pending-LH
      sentinel cleanly without calling wallclock_to_tickcount(0L) or
      busy-spinning while halted.
   2. Dialing > FD_VOTOR_NET_BURST (40) peers with stem==NULL defers
      overflow peers to reconn_prq so after_credit dials them on the
      very next tick without stalling until hs_ttl_ns.
   3. Fragmented IPv4 packets, wrong EtherType, and zero src/dst IP or
      UDP port are rejected in after_frag before votor_quic_ep_rx_pkt.
   4. quic_server_conn_hs_complete closes unauthenticated conns with
      QUIC_CLOSE_CODE_NOT_ADMITTED instead of leaking an active slot. */

static void
test_slow_security_regressions( void ) {
  /* 1 & 3 & 4: Keyswitch parked-LH suppression, next_deadline 0L guard,
     fragmented IPv4 / zero dst_port / wrong EtherType drops, and
     unauthenticated server conn close. */
  {
    test_metrics_reset();
    static fd_votor_tile_t ctx;
    static uchar           peers_mem_r[ 1UL<<21 ] __attribute__((aligned(128)));
    static uchar           reconn_mem_r[ 1UL<<19 ] __attribute__((aligned(128)));
    memset( &ctx, 0, sizeof(ctx) );
    fd_clock_tile_init( ctx.clock );
    ctx.id_key.uc[ 0 ] = 1;
    ctx.in_kind[ 0 ]   = IN_KIND_NET;
    ctx.peers          = peers_join( peers_new( peers_mem_r, PEERS_LG_SLOT_CNT, 42UL ) );
    ctx.reconn_prq     = reconn_prq_join( reconn_prq_new( reconn_mem_r, RECONN_MAX ) );
    ctx.quic_client    = test_slow( quic_client_scratch, sizeof(quic_client_scratch), 0, &ctx );
    ctx.quic_server    = test_slow( quic_server_scratch, sizeof(quic_server_scratch), 1, &ctx );
    ctx.curr_epoch_info = &epoch_info_mem;
    ulong srv_sig = fd_disco_netmux_sig( 0U, (ushort)0, 0U, DST_PROTO_VOTOR_SERVER, FD_NETMUX_SIG_MIN_HDR_SZ );

    /* Prepare a valid 1200B Initial datagram */
    uchar init_pay[ 1200 ];
    memset( init_pay, 0, sizeof(init_pay) );
    init_pay[ 0 ]  = 0xc3U; /* Long Header, Fixed Bit=1, Initial */
    init_pay[ 4 ]  = 0x01U; /* QUIC v1 */
    init_pay[ 5 ]  = 0x08U;
    init_pay[ 14 ] = 0x08U;
    fd_ip4_udp_hdrs_t * hdr = fd_type_pun( ctx.net_buf );

    /* (3a) Fragmented IPv4 (MF bit set) must be dropped in after_frag */
    fd_ip4_udp_hdr_init( hdr, sizeof(init_pay), FD_IP4_ADDR( 10, 0, 0, 2 ), 9000 );
    hdr->ip4->daddr        = FD_IP4_ADDR( 10, 0, 0, 1 );
    hdr->ip4->net_frag_off = fd_ushort_bswap( FD_IP4_HDR_FRAG_OFF_MF );
    hdr->udp->net_dport    = fd_ushort_bswap( (ushort)9001 );
    fd_memcpy( ctx.net_buf + sizeof(*hdr), init_pay, sizeof(init_pay) );
    after_frag( &ctx, 0UL, 0UL, srv_sig, sizeof(*hdr) + sizeof(init_pay), 0UL, 0UL, NULL );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_DROPPED_NET_HEADER_INVALID )==1UL );
    FD_TEST( fd_slow_qos_cnt( ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL )==0UL );

    /* (3b) Non-zero fragment offset must be dropped */
    hdr->ip4->net_frag_off = fd_ushort_bswap( (ushort)1 );
    after_frag( &ctx, 0UL, 1UL, srv_sig, sizeof(*hdr) + sizeof(init_pay), 0UL, 0UL, NULL );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_DROPPED_NET_HEADER_INVALID )==2UL );
    FD_TEST( fd_slow_qos_cnt( ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL )==0UL );

    /* (3c) Zero dst_port must be dropped */
    fd_ip4_udp_hdr_init( hdr, sizeof(init_pay), FD_IP4_ADDR( 10, 0, 0, 2 ), 9000 );
    hdr->ip4->daddr     = FD_IP4_ADDR( 10, 0, 0, 1 );
    hdr->udp->net_dport = 0;
    after_frag( &ctx, 0UL, 2UL, srv_sig, sizeof(*hdr) + sizeof(init_pay), 0UL, 0UL, NULL );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_DROPPED_NET_HEADER_INVALID )==3UL );
    FD_TEST( fd_slow_qos_cnt( ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL )==0UL );

    /* (3d) Zero dst_ip4 must be dropped */
    hdr->ip4->daddr     = 0U;
    hdr->udp->net_dport = fd_ushort_bswap( (ushort)9001 );
    after_frag( &ctx, 0UL, 3UL, srv_sig, sizeof(*hdr) + sizeof(init_pay), 0UL, 0UL, NULL );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_DROPPED_NET_HEADER_INVALID )==4UL );
    FD_TEST( fd_slow_qos_cnt( ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL )==0UL );

    /* (3e) Wrong EtherType must be dropped */
    hdr->ip4->daddr    = FD_IP4_ADDR( 10, 0, 0, 1 );
    hdr->eth->net_type = fd_ushort_bswap( (ushort)0x0806 );
    after_frag( &ctx, 0UL, 4UL, srv_sig, sizeof(*hdr) + sizeof(init_pay), 0UL, 0UL, NULL );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_DROPPED_NET_HEADER_INVALID )==5UL );
    FD_TEST( fd_slow_qos_cnt( ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL )==0UL );

    /* (3f) Bogon source IPv4s: 0/8, 224/3, saddr == daddr, 127/8 -> non-127/8 */
    uint const bogon_src[ 4 ] = {
      FD_IP4_ADDR(   0, 1, 2, 3 ),
      FD_IP4_ADDR( 224, 0, 0, 1 ),
      FD_IP4_ADDR(  10, 0, 0, 1 ),
      FD_IP4_ADDR( 127, 0, 0, 2 ),
    };
    for( ulong bi=0UL; bi<4UL; bi++ ) {
      fd_ip4_udp_hdr_init( hdr, sizeof(init_pay), bogon_src[ bi ], 9000 );
      hdr->ip4->daddr     = FD_IP4_ADDR( 10, 0, 0, 1 );
      hdr->udp->net_dport = fd_ushort_bswap( (ushort)9001 );
      fd_memcpy( ctx.net_buf + sizeof(*hdr), init_pay, sizeof(init_pay) );
      after_frag( &ctx, 0UL, 100UL + bi, srv_sig, sizeof(*hdr) + sizeof(init_pay), 0UL, 0UL, NULL );
      FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_DROPPED_NET_HEADER_INVALID )==6UL + bi );
      FD_TEST( fd_slow_qos_cnt( ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL )==0UL );
    }

    /* Now enqueue a valid Initial packet into server qos */
    fd_ip4_udp_hdr_init( hdr, sizeof(init_pay), FD_IP4_ADDR( 10, 0, 0, 2 ), 9000 );
    hdr->ip4->daddr     = FD_IP4_ADDR( 10, 0, 0, 1 );
    hdr->udp->net_dport = fd_ushort_bswap( (ushort)9001 );
    fd_memcpy( ctx.net_buf + sizeof(*hdr), init_pay, sizeof(init_pay) );
    after_frag( &ctx, 0UL, 5UL, srv_sig, sizeof(*hdr) + sizeof(init_pay), 0UL, 0UL, NULL );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_DROPPED_NET_HEADER_INVALID )==9UL );
    FD_TEST( fd_slow_qos_cnt( ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL )==1UL );

    /* (1a) Active tile with parked LH: next_deadline returns immediate
       tickcount (near fd_tickcount(), NOT bogus wallclock_to_tickcount(0L)) */
    long t_before = fd_tickcount();
    long dl_active = next_deadline( &ctx );
    long t_after  = fd_tickcount();
    FD_TEST( dl_active >= t_before );
    FD_TEST( dl_active <= t_after );

    /* (1b) Halted for keyswitch: next_deadline ignores parked LH (returns
       LONG_MAX, no busy spin) and after_credit must not drain it even
       when stem->caught_up == 1. */
    fd_stem_context_t lh_stem = { .caught_up = 1 };
    ctx.keyswitch_state = FD_KEYSWITCH_STATE_SWITCH_PENDING;
    FD_TEST( next_deadline( &ctx ) == LONG_MAX );
    int poll_in = 1;
    int busy    = 0;
    after_credit( &ctx, &lh_stem, &poll_in, &busy );
    FD_TEST( fd_slow_qos_cnt( ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL )==1UL );

    /* (1c) Before curr_epoch_info: parked LH also not drained & no spin */
    ctx.keyswitch_state = FD_KEYSWITCH_STATE_UNLOCKED;
    ctx.curr_epoch_info = NULL;
    FD_TEST( next_deadline( &ctx )==LONG_MAX );
    after_credit( &ctx, &lh_stem, &poll_in, &busy );
    FD_TEST( fd_slow_qos_cnt( ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL )==1UL );

    /* (1c2) While stem->caught_up == 0, even after 100+ incoming packets,
       after_credit drains zero Long Header packets (overflow drop-tails
       at init_cap == 32). */
    ctx.curr_epoch_info = &epoch_info_mem;
    lh_stem.caught_up   = 0;
    for( ulong k=0UL; k<104UL; k++ ) {
      after_frag( &ctx, 0UL, 6UL + k, srv_sig, sizeof(*hdr) + sizeof(init_pay), 0UL, 0UL, NULL );
      after_credit( &ctx, &lh_stem, &poll_in, &busy );
    }
    ulong init_cap = ctx.quic_server->qos->ring[ FD_SLOW_QOS_TIER_INITIAL ].slot_cnt;
    FD_TEST( fd_slow_qos_cnt( ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL )==init_cap );
    FD_TEST( ctx.quic_server->qos->metrics.ring_full_cnt[ FD_SLOW_QOS_TIER_INITIAL ]==105UL - init_cap );

    /* (1d) Once stem->caught_up == 1, after_credit drains exactly 1 LH
       packet per call. */
    lh_stem.caught_up = 1;
    after_credit( &ctx, &lh_stem, &poll_in, &busy );
    FD_TEST( fd_slow_qos_cnt( ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL )==init_cap - 1UL );

    after_credit( &ctx, &lh_stem, &poll_in, &busy );
    FD_TEST( fd_slow_qos_cnt( ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL )==init_cap - 2UL );

    /* (4) Unauthenticated server conn_hs_complete closes with NOT_ADMITTED */
    fd_slow_conn_t * unauth = test_slow_conn_create( ctx.quic_server, 99UL, FD_IP4_ADDR( 10, 0, 0, 2 ), 9002, FD_IP4_ADDR( 10, 0, 0, 1 ), 9001, FD_SLOW_CONN_STATE_ACTIVE, fd_clock_tile_now( ctx.clock ) );
    quic_server_conn_hs_complete( &ctx, unauth, NULL );
    FD_TEST( unauth->state == FD_SLOW_CONN_STATE_CLOSING );
    FD_TEST( unauth->close_err_code == QUIC_CLOSE_CODE_NOT_ADMITTED );
    FD_TEST( !conn_peer_key( &ctx, unauth ) );

    votor_quic_ep_fini( &ctx, ctx.quic_client );
    votor_quic_ep_fini( &ctx, ctx.quic_server );
    reconn_prq_delete( reconn_prq_leave( ctx.reconn_prq ) );
    peers_delete( peers_leave( ctx.peers ) );
  }

  /* 2: Dialing more peers than net_tx[] has room for while stem==NULL (as in
     handle_epoch / keyswitch unhalt) defers overflow peers to reconn_prq,
     and after_credit dials them over the next ticks. */
  {
    test_metrics_reset();
    static fd_votor_tile_t ctx;
    static uchar           peers_mem_r[ 1UL<<21 ] __attribute__((aligned(128)));
    static uchar           ci_mem_r   [ 1UL<<22 ] __attribute__((aligned(128)));
    static uchar           reconn_mem_r[ 1UL<<19 ] __attribute__((aligned(128)));
    static uchar           net_mem_r  [ 128UL * FD_NET_MTU ] __attribute__((aligned(FD_CHUNK_ALIGN)));
    static fd_frag_meta_t  votor_mc[ 128 ];
    static fd_frag_meta_t  net_mc  [ 128 ];

    memset( &ctx, 0, sizeof(ctx) );
    fd_clock_tile_init( ctx.clock );
    ctx.peers         = peers_join( peers_new( peers_mem_r, PEERS_LG_SLOT_CNT, 42UL ) );
    ctx.contact_infos = contact_infos_join( contact_infos_new( ci_mem_r, CONTACT_INFOS_LG_SLOT_CNT, 42UL ) );
    ctx.reconn_prq    = reconn_prq_join( reconn_prq_new( reconn_mem_r, RECONN_MAX ) );
    ctx.pool          = fd_votor_pool_join( fd_votor_pool_new( pool_scratch, FD_VOTOR_SLOTS_PER_WINDOW+FD_VOTOR_REWARD_SLOT_DELTA, QUIC_DGRAM_BURST, 42UL ) );
    fd_votor_pool_from_genesis( ctx.pool, &(fd_block_id_t){ .slot = 0UL } );
    ctx.id_key.uc[ 0 ]          = 1;
    ctx.src_ip_addr             = FD_IP4_ADDR( 10, 0, 0, 1 );
    ctx.client_udp_port = 9100;
    fd_ip4_udp_hdr_init( ctx.hdr, FD_NET_MTU, ctx.src_ip_addr, ctx.client_udp_port );
    ctx.net_out_mem    = net_mem_r;
    ctx.net_out_chunk0 = 0UL;
    ctx.net_out_chunk  = 0UL;
    ctx.net_out_wmark  = ( sizeof(net_mem_r) - FD_NET_MTU ) >> FD_CHUNK_LG_SZ;

    ulong const n_peers = FD_VOTOR_NET_BURST + 10UL; /* 50 peers */
    votor_quic_limits_t lim = {
      .conn_cnt                    = 64U,
      .handshake_cnt               = 64U,
      .max_hs_per_ip               = 4U,
      .inflight_page_cnt           = 128U,
      .max_inflight_pages_per_conn = 4U,
      .rx_hs_ring_cnt              = 32UL,
      .rx_init_ring_cnt            = 32UL,
    };
    ctx.quic_client = test_slow_with_limits( quic_mem, sizeof(quic_mem), &lim, 0, &ctx );
    ctx.quic_server = ctx.quic_client;

    test_peer( &ctx, 1, 0 ); /* self */
    long now = fd_clock_tile_now( ctx.clock );
    ctx.stem = NULL; /* simulate handle_epoch during_frag / keyswitch unhalt */
    for( ulong i=0UL; i<n_peers; i++ ) {
      peer_t * p = test_peer( &ctx, (uchar)( 2UL + i ), (ushort)( 1UL + i ) );
      contact_info_t * ci = test_ci( &ctx, p, (ushort)( 8000U + i ) );
      quic_client_connect( &ctx, p, ci, now );
    }
    /* Dials that fit whole are queued in net_tx[]; the rest are deferred in reconn_prq. */
    ulong const n_dialed = FD_VOTOR_NET_BURST/QUIC_CLIENT_DIAL_PKT_CNT;
    FD_TEST( ctx.net_tx_cnt == FD_VOTOR_NET_BURST );
    FD_TEST( reconn_prq_cnt( ctx.reconn_prq ) == n_peers-n_dialed );
    FD_TEST( FD_MCNT_GET( VOTOR, CLIENT_PKT_TX ) == FD_VOTOR_NET_BURST );

    /* Each after_credit dials at most QUIC_CLIENT_RECONN_PER_TICK_MAX
       deferred peers; the first also flushes the buffered packets. */
    fd_frag_meta_t * mcs[ 2 ]    = { votor_mc, net_mc };
    ulong            seqs[ 2 ]   = { 0UL, 0UL };
    ulong            depths[ 2 ] = { 128UL, 128UL };
    ulong            cr[ 2 ]     = { ULONG_MAX, ULONG_MAX };
    ulong            min_cr[ 2 ] = { ULONG_MAX, ULONG_MAX };
    int              rel[ 2 ]    = { 0, 0 };
    fd_stem_context_t stem[ 1 ] = {{ .mcaches=mcs, .seqs=seqs, .depths=depths, .cr_avail=cr, .min_cr_avail=min_cr, .out_reliable=rel }};
    int poll_in = 1;
    int busy    = 0;
    for( ulong dialed=n_dialed; dialed<n_peers; ) {
      dialed = fd_ulong_min( dialed+QUIC_CLIENT_RECONN_PER_TICK_MAX, n_peers );
      after_credit( &ctx, stem, &poll_in, &busy );
      FD_TEST( ctx.net_tx_cnt==0UL );
      FD_TEST( reconn_prq_cnt( ctx.reconn_prq )==n_peers-dialed );
      FD_TEST( seqs[ OUT_IDX_NET ]==dialed*QUIC_CLIENT_DIAL_PKT_CNT );
      FD_TEST( FD_MCNT_GET( VOTOR, CLIENT_PKT_TX )==dialed*QUIC_CLIENT_DIAL_PKT_CNT );
    }

    votor_quic_ep_fini( &ctx, ctx.quic_client );
    fd_votor_pool_delete( fd_votor_pool_leave( ctx.pool ) );
    reconn_prq_delete( reconn_prq_leave( ctx.reconn_prq ) );
    contact_infos_delete( contact_infos_leave( ctx.contact_infos ) );
    peers_delete( peers_leave( ctx.peers ) );
  }

  FD_LOG_NOTICE(( "pass, test_slow_security_regressions" ));
}

/* Helper to encrypt and deliver a 1-RTT packet containing 1 DATAGRAM
   (or 1 PING when data == NULL) to srv_ctx via after_frag. */
static void
test_rl_deliver_1rtt( fd_votor_tile_t * srv_ctx,
                      fd_slow_conn_t *  tx_conn,
                      uint              src_ip,
                      ushort            src_port,
                      uint              dst_ip,
                      ushort            dst_port,
                      uchar const *     data,
                      ulong             data_sz,
                      int               corrupt_tag,
                      ulong             seq ) {
  fd_ip4_udp_hdrs_t * hdr = fd_type_pun( srv_ctx->net_buf );
  fd_slow_tx_pkt_t txp;
  FD_TEST( fd_slow_tx_pkt_begin( &txp, srv_ctx->net_buf+sizeof(*hdr), sizeof(srv_ctx->net_buf)-sizeof(*hdr), tx_conn, NULL, FD_SLOW_ENC_APP ) );
  if( data ) FD_TEST( fd_slow_tx_pkt_dgram( &txp, data, data_sz, 0 ) );
  else       FD_TEST( fd_slow_tx_pkt_ping( &txp ) );
  ulong pkt_sz = fd_slow_tx_pkt_finish( &txp, 0UL );
  FD_TEST( pkt_sz );
  if( corrupt_tag ) srv_ctx->net_buf[ sizeof(*hdr) + pkt_sz - 1UL ] ^= 0xffU;

  fd_ip4_udp_hdr_init( hdr, pkt_sz, src_ip, src_port );
  hdr->ip4->daddr     = dst_ip;
  hdr->udp->net_dport = fd_ushort_bswap( dst_port );
  ulong srv_sig = fd_disco_netmux_sig( 0U, (ushort)0, 0U, DST_PROTO_VOTOR_SERVER, FD_NETMUX_SIG_MIN_HDR_SZ );
  after_frag( srv_ctx, 0UL, seq, srv_sig, sizeof(*hdr)+pkt_sz, 0UL, 0UL, NULL );
}

/* Post-AEAD per-connection incoming message rate limiter tests:
   (a) A spamming authenticated validator hits the post-AEAD DATAGRAM
       rate limit after VOTOR_RX_DGRAM_RL_BURST (128) and excess
       datagrams (valid votes and BAD_SIZE/BAD_ENCODING junk) are
       dropped before fd_vote_de, while sub-quantum 100 us steps refill
       at 2 ms without starving.
   (b) An honest validator on a separate connection delivers all of its
       votes unthrottled while the spammer is exhausted at 0 tokens.
   (c) Spoofed / unauthenticated packets bearing the honest validator's
       exact 8-byte DCID (both off-path wrong IP/port and same IP/port
       with forged ciphertext/tag failing AEAD) do not drain the honest
       validator's token bucket.
   (d) An authenticated 1-RTT PING flood hits the per-conn packet rate
       limit (VOTOR_RX_PKT_RL_BURST) and drops excess packets before
       frame parsing. */

static void
test_votor_rx_rate_limit( void ) {
  test_metrics_reset();
  static fd_votor_tile_t srv_ctx;
  static uchar           srv_peers_mem[ 1UL<<21 ] __attribute__((aligned(128)));
  static uchar           srv_reconn_mem[ 1UL<<19 ] __attribute__((aligned(128)));

  memset( &srv_ctx, 0, sizeof(srv_ctx) );
  fd_clock_tile_init( srv_ctx.clock );
  long t0 = fd_clock_tile_now( srv_ctx.clock ) + 10L*1000L*1000L*1000L; /* +10s forward anchor */
  fd_clock_tile_set( srv_ctx.clock, t0 );

  /* 3 voters: stakes[2]=rank 0 (server), stakes[1]=rank 1 (honest), stakes[0]=rank 2 (spammer) */
  fd_vote_stake_weight_t stakes[ 3 ];
  build_stakes( stakes, 3UL, 10UL );
  fd_epoch_info_t * epoch_info = test_epoch( stakes, 3UL, 1 );
  memcpy( srv_ctx.id_key.uc, epoch_info->validators[ 0 ].id_key, sizeof(fd_pubkey_t) );

  srv_ctx.curr_epoch_info = epoch_info;
  srv_ctx.next_epoch_info = epoch_info;
  srv_ctx.curr_epoch_slot = 0UL;
  srv_ctx.next_epoch_slot = 64UL;
  srv_ctx.epoch_slot_cnt  = 64UL;
  srv_ctx.shred_version   = 7;
  srv_ctx.ns_per_slot     = 400000000L;
  srv_ctx.init            = 1;
  srv_ctx.in_kind[ 0 ]    = IN_KIND_NET;
  srv_ctx.peers           = peers_join( peers_new( srv_peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
  srv_ctx.reconn_prq      = reconn_prq_join( reconn_prq_new( srv_reconn_mem, RECONN_MAX ) );
  ulong rl_slot_max = 16UL + FD_VOTOR_REWARD_SLOT_DELTA;
  FD_TEST( fd_votor_pool_footprint( rl_slot_max, QUIC_DGRAM_BURST )<=sizeof(pool_scratch) );
  srv_ctx.pool            = fd_votor_pool_join( fd_votor_pool_new( pool_scratch, rl_slot_max, QUIC_DGRAM_BURST, 42UL ) );
  FD_TEST( srv_ctx.pool );
  fd_votor_pool_from_genesis( srv_ctx.pool, &(fd_block_id_t){ .slot = 0UL } );
  fd_votor_pool_advance_epoch( srv_ctx.pool, epoch_info, 0UL, 0UL );
  for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) srv_ctx.reward_votes[ i ].slot = ULONG_MAX;
  for( ulong i=0UL; i<FD_VOTOR_SLOTS_PER_WINDOW; i++ ) srv_ctx.reward_certs[ i ].slot = ULONG_MAX;

  for( ushort rank=0; rank<3; rank++ ) {
    fd_pubkey_t pk;
    memcpy( pk.uc, epoch_info->validators[ rank ].id_key, sizeof(fd_pubkey_t) );
    peer_t * p = peers_insert( srv_ctx.peers, pk );
    test_peer_reset( p, rank, rank );
  }

  srv_ctx.quic_server = test_slow( quic_server_scratch, sizeof(quic_server_scratch), 1, &srv_ctx );

  uint   srv_ip    = FD_IP4_ADDR( 10, 0, 0, 1 );
  uint   spam_ip   = FD_IP4_ADDR( 10, 0, 0, 10 );
  uint   honest_ip = FD_IP4_ADDR( 10, 0, 0, 11 );
  ushort srv_port  = 9200;
  ushort peer_port = 9100;
  ulong  spam_cid  = 0x1111222233334444UL;
  ulong  honest_cid = 0x5555666677778888UL;

  uchar spam_sec[ 32 ]   = { 0xAA };
  uchar honest_sec[ 32 ] = { 0xBB };

  fd_slow_conn_t * spam_conn = test_slow_conn_create(
      srv_ctx.quic_server, spam_cid, spam_ip, peer_port, srv_ip, srv_port, FD_SLOW_CONN_STATE_ACTIVE, t0 );
  fd_slow_conn_t * honest_conn = test_slow_conn_create(
      srv_ctx.quic_server, honest_cid, honest_ip, peer_port, srv_ip, srv_port, FD_SLOW_CONN_STATE_ACTIVE, t0 );
  fd_slow_conn_set_app_keys( spam_conn,   spam_sec,   spam_sec   );
  fd_slow_conn_set_app_keys( honest_conn, honest_sec, honest_sec );
  spam_conn->hs_confirmed   = 1U;
  honest_conn->hs_confirmed = 1U;
  quic_server_conn_hs_complete( &srv_ctx, spam_conn,   epoch_info->validators[ 2 ].id_key );
  quic_server_conn_hs_complete( &srv_ctx, honest_conn, epoch_info->validators[ 1 ].id_key );
  FD_TEST( conn_peer_key( &srv_ctx, spam_conn   ) );
  FD_TEST( conn_peer_key( &srv_ctx, honest_conn ) );

  /* Separate client-side TX conn structs to encrypt valid 1-RTT packets */
  fd_slow_conn_t spam_tx[ 1 ];
  fd_slow_conn_t honest_tx[ 1 ];
  fd_slow_conn_cfg_t tx_cfg = {
    .is_server       = 0,
    .rx_max_dgram_sz = 1280UL,
    .idle_timeout_ns = 5000000000L,
    .hs_ttl_ns       = FD_SLOW_IP_GUARD_DEFAULT_HS_TTL_NS,
  };
  fd_slow_conn_init( spam_tx,   1UL, srv_ip, srv_port, spam_ip,   peer_port, &tx_cfg, t0 );
  fd_slow_conn_init( honest_tx, 2UL, srv_ip, srv_port, honest_ip, peer_port, &tx_cfg, t0 );
  spam_tx->peer_cid.len = FD_SLOW_CID_SZ;
  FD_STORE( ulong, spam_tx->peer_cid.buf, spam_conn->our_cid );
  honest_tx->peer_cid.len = FD_SLOW_CID_SZ;
  FD_STORE( ulong, honest_tx->peer_cid.buf, honest_conn->our_cid );
  spam_tx->state          = FD_SLOW_CONN_STATE_ACTIVE;
  spam_tx->hs_confirmed   = 1U;
  honest_tx->state        = FD_SLOW_CONN_STATE_ACTIVE;
  honest_tx->hs_confirmed = 1U;
  fd_slow_conn_set_app_keys( spam_tx,   spam_sec,   spam_sec   );
  fd_slow_conn_set_app_keys( honest_tx, honest_sec, honest_sec );

  /* Build real BLS-signed votes for spammer (rank 2 = stakes[0]) and honest (rank 1 = stakes[1]) */
  fd_bls_sec_t spam_bls;
  fd_bls_sec_t honest_bls;
  voter_sec( &spam_bls,   0UL );
  voter_sec( &honest_bls, 1UL );
  fd_block_hash_t bhash;
  memset( &bhash, 0x33, sizeof(bhash) );

  fd_vote_t spam_v1 = fd_vote_construct_notar( sec_sign_bls, &spam_bls, epoch_info->validators[ 2 ].bls_key, 1UL, &bhash, 2, 7 );
  uchar spam_v1_ser[ FD_VOTE_SER_MAX ];
  ulong spam_v1_sz = fd_vote_ser( &spam_v1, spam_v1_ser );

  fd_vote_t spam_v2 = fd_vote_construct_notar( sec_sign_bls, &spam_bls, epoch_info->validators[ 2 ].bls_key, 2UL, &bhash, 2, 7 );
  uchar spam_v2_ser[ FD_VOTE_SER_MAX ];
  ulong spam_v2_sz = fd_vote_ser( &spam_v2, spam_v2_ser );

  uchar bad_sz_vote [ 4 ] = { 0x01, FD_VOTE_SERDE_TAG_NOTAR, 0xde, 0xad };
  uchar bad_enc_vote[ 4 ] = { 0x00, FD_VOTE_SERDE_TAG_NOTAR, 0xde, 0xad };

  /* (a) Spammer sends VOTOR_RX_DGRAM_RL_BURST (512) + 32 = 544 authenticated
     DATAGRAMs in one burst (484 valid votes + 14 BAD_SIZE + 14 BAD_ENCODING
     junk + 32 excess valid slot-2 votes).  First 512 pass; final 32 are
     dropped before fd_vote_de. */
  FD_TEST( VOTOR_RX_DGRAM_RL_BURST == 512U );
  FD_TEST( VOTOR_RX_PKT_RL_BURST   == 512U );
  fd_pubkey_t spam_pk;
  fd_pubkey_t honest_pk;
  memcpy( spam_pk.uc,   epoch_info->validators[ 2 ].id_key, sizeof(fd_pubkey_t) );
  memcpy( honest_pk.uc, epoch_info->validators[ 1 ].id_key, sizeof(fd_pubkey_t) );
  peer_t * spam_peer   = peers_query( srv_ctx.peers, spam_pk,   NULL );
  peer_t * honest_peer = peers_query( srv_ctx.peers, honest_pk, NULL );
  FD_TEST( spam_peer );
  FD_TEST( honest_peer );

  ulong seq = 0UL;
  for( ulong i=0UL; i<484UL; i++ ) {
    fd_clock_tile_set( srv_ctx.clock, t0 );
    test_rl_deliver_1rtt( &srv_ctx, spam_tx, spam_ip, peer_port, srv_ip, srv_port, spam_v1_ser, spam_v1_sz, 0, seq++ );
  }
  for( ulong i=0UL; i<14UL; i++ ) {
    fd_clock_tile_set( srv_ctx.clock, t0 );
    test_rl_deliver_1rtt( &srv_ctx, spam_tx, spam_ip, peer_port, srv_ip, srv_port, bad_sz_vote, sizeof(bad_sz_vote), 0, seq++ );
    test_rl_deliver_1rtt( &srv_ctx, spam_tx, spam_ip, peer_port, srv_ip, srv_port, bad_enc_vote, sizeof(bad_enc_vote), 0, seq++ );
  }
  FD_TEST( srv_ctx.metrics.datagram_rx[ FD_METRICS_ENUM_DATAGRAM_RX_RESULT_V_VOTE_IDX ]==512UL );
  FD_TEST( srv_ctx.metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SUCCESS_IDX ]==1UL );
  FD_TEST( srv_ctx.metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_BAD_SIZE_IDX ]==14UL );
  FD_TEST( srv_ctx.metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_BAD_ENCODING_IDX ]==14UL );
  FD_TEST( FD_MCNT_GET( VOTOR, SERVER_DATAGRAM_RATE_LIMIT_DROPPED )==0UL );

  ulong acked_pn = spam_conn->ack_rx.largest_rx_pn;
  FD_TEST( acked_pn==spam_tx->tx_pktnum-1UL );

  /* Refill pkt_rl so DATAGRAM drops are isolated from pkt_rl */
  spam_peer->pkt_rl.tokens = VOTOR_RX_PKT_RL_BURST;
  for( ulong i=0UL; i<32UL; i++ ) {
    fd_clock_tile_set( srv_ctx.clock, t0 );
    test_rl_deliver_1rtt( &srv_ctx, spam_tx, spam_ip, peer_port, srv_ip, srv_port, spam_v2_ser, spam_v2_sz, 0, seq++ );
  }
  FD_TEST( FD_MCNT_GET( VOTOR, SERVER_DATAGRAM_RATE_LIMIT_DROPPED )==32UL );
  FD_TEST( spam_conn->ack_rx.largest_rx_pn==acked_pn ); /* rate limited DATAGRAMs are not acknowledged */
  FD_TEST( srv_ctx.metrics.datagram_rx[ FD_METRICS_ENUM_DATAGRAM_RX_RESULT_V_VOTE_IDX ]==512UL ); /* dropped before quic_server_datagram_rx / fd_vote_de */
  FD_TEST( srv_ctx.metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SUCCESS_IDX ]==1UL );

  /* Verify tight-polling refill accuracy: sub-quantum 100 us steps before
     VOTOR_RX_DGRAM_RL_NS_PER_TOKEN all drop; crossing 2.0 ms refills 1
     token and succeeds. */
  long rl_base = spam_peer->dgram_rl.ts;
  long cur_t   = fd_clock_tile_now( srv_ctx.clock );
  ulong sub_drops = 0UL;
  while( cur_t + 150000L < rl_base + VOTOR_RX_DGRAM_RL_NS_PER_TOKEN ) {
    cur_t += 100000L; /* 100 us forward step */
    fd_clock_tile_set( srv_ctx.clock, cur_t );
    test_rl_deliver_1rtt( &srv_ctx, spam_tx, spam_ip, peer_port, srv_ip, srv_port, spam_v2_ser, spam_v2_sz, 0, seq++ );
    sub_drops++;
  }
  FD_TEST( sub_drops>=5UL );
  FD_TEST( FD_MCNT_GET( VOTOR, SERVER_DATAGRAM_RATE_LIMIT_DROPPED )==32UL+sub_drops );
  FD_TEST( srv_ctx.metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SUCCESS_IDX ]==1UL );

  cur_t = rl_base + VOTOR_RX_DGRAM_RL_NS_PER_TOKEN;
  fd_clock_tile_set( srv_ctx.clock, cur_t );
  test_rl_deliver_1rtt( &srv_ctx, spam_tx, spam_ip, peer_port, srv_ip, srv_port, spam_v2_ser, spam_v2_sz, 0, seq++ );
  FD_TEST( FD_MCNT_GET( VOTOR, SERVER_DATAGRAM_RATE_LIMIT_DROPPED )==32UL+sub_drops );
  FD_TEST( srv_ctx.metrics.datagram_rx[ FD_METRICS_ENUM_DATAGRAM_RX_RESULT_V_VOTE_IDX ]==513UL );
  FD_TEST( srv_ctx.metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SUCCESS_IDX ]==2UL );
  FD_TEST( spam_conn->ack_rx.largest_rx_pn==spam_tx->tx_pktnum-1UL );

  /* (b) Honest validator B on a separate conn delivers all of its votes
     unthrottled while spammer A sits at 0 tokens. */
  FD_TEST( spam_peer->dgram_rl.tokens==0U );
  for( ulong s=1UL; s<=10UL; s++ ) {
    fd_vote_t hv = fd_vote_construct_notar( sec_sign_bls, &honest_bls, epoch_info->validators[ 1 ].bls_key, s, &bhash, 1, 7 );
    uchar hv_ser[ FD_VOTE_SER_MAX ];
    ulong hv_sz = fd_vote_ser( &hv, hv_ser );
    test_rl_deliver_1rtt( &srv_ctx, honest_tx, honest_ip, peer_port, srv_ip, srv_port, hv_ser, hv_sz, 0, seq++ );
  }
  FD_TEST( srv_ctx.metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SUCCESS_IDX ]==2UL+10UL );
  FD_TEST( FD_MCNT_GET( VOTOR, SERVER_DATAGRAM_RATE_LIMIT_DROPPED )==32UL+sub_drops );
  FD_TEST( honest_peer->dgram_rl.tokens >= VOTOR_RX_DGRAM_RL_BURST - 10U );
  FD_TEST( honest_peer->dgram_rl.tokens <  VOTOR_RX_DGRAM_RL_BURST );

  /* (c) Spoofed / unauthenticated packets bearing honest validator B's
     exact 8-byte DCID must not drain honest validator B's token bucket
     (neither off-path wrong IP/port nor same IP/port forged ciphertext
     failing AEAD). */
  uint save_dgram_tok = honest_peer->dgram_rl.tokens;
  long save_dgram_ts  = honest_peer->dgram_rl.ts;
  uint save_pkt_tok   = honest_peer->pkt_rl.tokens;
  long save_pkt_ts    = honest_peer->pkt_rl.ts;
  uint attacker_ip    = FD_IP4_ADDR( 198, 51, 100, 77 );

  for( ulong i=0UL; i<250UL; i++ ) {
    /* Off-path spoofed IP/port with honest_cid */
    test_rl_deliver_1rtt( &srv_ctx, honest_tx, attacker_ip, 55555, srv_ip, srv_port, spam_v1_ser, spam_v1_sz, 1, seq++ );
    /* Same IP/port forged AEAD tag with honest_cid */
    test_rl_deliver_1rtt( &srv_ctx, honest_tx, honest_ip, peer_port, srv_ip, srv_port, spam_v1_ser, spam_v1_sz, 1, seq++ );
  }
  FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_DROPPED_SRC_IP_MISMATCH )==250UL );
  FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_DROPPED_DECRYPT_FAILED )==250UL );
  FD_TEST( honest_peer->dgram_rl.tokens == save_dgram_tok );
  FD_TEST( honest_peer->dgram_rl.ts     == save_dgram_ts );
  FD_TEST( honest_peer->pkt_rl.tokens   == save_pkt_tok );
  FD_TEST( honest_peer->pkt_rl.ts       == save_pkt_ts );

  /* Honest validator's next real vote still succeeds unthrottled. */
  fd_vote_t hv11 = fd_vote_construct_notar( sec_sign_bls, &honest_bls, epoch_info->validators[ 1 ].bls_key, 11UL, &bhash, 1, 7 );
  uchar hv11_ser[ FD_VOTE_SER_MAX ];
  ulong hv11_sz = fd_vote_ser( &hv11, hv11_ser );
  test_rl_deliver_1rtt( &srv_ctx, honest_tx, honest_ip, peer_port, srv_ip, srv_port, hv11_ser, hv11_sz, 0, seq++ );
  FD_TEST( srv_ctx.metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SUCCESS_IDX ]==2UL+11UL );
  FD_TEST( FD_MCNT_GET( VOTOR, SERVER_DATAGRAM_RATE_LIMIT_DROPPED )==32UL+sub_drops );

  /* (d) Authenticated 1-RTT PING flood hits per-peer packet rate limit
     (VOTOR_RX_PKT_RL_BURST) and drops excess packets before frame parsing. */
  uint  rem_pkts   = spam_peer->pkt_rl.tokens;
  ulong pn_before  = spam_conn->ack_rx.largest_rx_pn;
  ulong ping_total = (ulong)rem_pkts + 64UL;
  for( ulong i=0UL; i<ping_total; i++ ) {
    fd_clock_tile_set( srv_ctx.clock, cur_t );
    test_rl_deliver_1rtt( &srv_ctx, spam_tx, spam_ip, peer_port, srv_ip, srv_port, NULL, 0UL, 0, seq++ );
  }
  ulong ping_accepted = spam_conn->ack_rx.largest_rx_pn - pn_before;
  ulong ping_dropped  = FD_MCNT_GET( VOTOR, SERVER_PKT_RATE_LIMIT_DROPPED );
  FD_TEST( ping_accepted + ping_dropped == ping_total );
  FD_TEST( ping_dropped >= 32UL );

  /* (e) Opening a 2nd concurrent rx_conn for the same peer shares peer->pkt_rl
     and peer->dgram_rl (cannot double rate or reset exhausted tokens). */
  fd_slow_conn_t * spam_conn2 = test_slow_conn_create(
      srv_ctx.quic_server, 0x9999UL, spam_ip, (ushort)( peer_port + 1U ), srv_ip, srv_port, FD_SLOW_CONN_STATE_ACTIVE, cur_t );
  fd_slow_conn_set_app_keys( spam_conn2, spam_sec, spam_sec );
  spam_conn2->hs_confirmed = 1U;
  quic_server_conn_hs_complete( &srv_ctx, spam_conn2, epoch_info->validators[ 2 ].id_key );
  FD_TEST( spam_peer->rx_conn[ 0 ] == spam_conn );
  FD_TEST( spam_peer->rx_conn[ 1 ] == spam_conn2 );
  FD_TEST( spam_peer->pkt_rl.tokens   == 0U );
  FD_TEST( spam_peer->dgram_rl.tokens == 0U );

  fd_slow_conn_t spam_tx2[ 1 ];
  fd_slow_conn_init( spam_tx2, 3UL, srv_ip, srv_port, spam_ip, (ushort)( peer_port + 1U ), &tx_cfg, cur_t );
  spam_tx2->peer_cid.len = FD_SLOW_CID_SZ;
  FD_STORE( ulong, spam_tx2->peer_cid.buf, spam_conn2->our_cid );
  spam_tx2->state        = FD_SLOW_CONN_STATE_ACTIVE;
  spam_tx2->hs_confirmed = 1U;
  fd_slow_conn_set_app_keys( spam_tx2, spam_sec, spam_sec );

  ulong drops_before_c2 = FD_MCNT_GET( VOTOR, SERVER_PKT_RATE_LIMIT_DROPPED );
  for( ulong i=0UL; i<16UL; i++ ) {
    fd_clock_tile_set( srv_ctx.clock, cur_t );
    test_rl_deliver_1rtt( &srv_ctx, spam_tx2, spam_ip, (ushort)( peer_port + 1U ), srv_ip, srv_port, spam_v2_ser, spam_v2_sz, 0, seq++ );
  }
  FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_RATE_LIMIT_DROPPED ) == drops_before_c2 + 16UL );

  /* (f) quic_client outbound conns are also protected by pkt_rl against
     1-RTT control floods. */
  srv_ctx.quic_client = test_slow( quic_client_scratch, sizeof(quic_client_scratch), 0, &srv_ctx );
  fd_slow_conn_t * cli_conn = test_slow_conn_create(
      srv_ctx.quic_client, 0xAAAAUL, spam_ip, srv_port, srv_ip, peer_port, FD_SLOW_CONN_STATE_ACTIVE, cur_t );
  fd_slow_conn_set_app_keys( cli_conn, spam_sec, spam_sec );
  cli_conn->hs_confirmed = 1U;
  conn_attach_peer( &srv_ctx, cli_conn, &spam_pk );

  fd_slow_conn_t cli_peer_tx[ 1 ];
  fd_slow_conn_cfg_t srv_tx_cfg = tx_cfg;
  srv_tx_cfg.is_server = 1;
  fd_slow_conn_init( cli_peer_tx, 4UL, srv_ip, peer_port, spam_ip, srv_port, &srv_tx_cfg, cur_t );
  cli_peer_tx->peer_cid.len = FD_SLOW_CID_SZ;
  FD_STORE( ulong, cli_peer_tx->peer_cid.buf, cli_conn->our_cid );
  cli_peer_tx->state        = FD_SLOW_CONN_STATE_ACTIVE;
  cli_peer_tx->hs_confirmed = 1U;
  fd_slow_conn_set_app_keys( cli_peer_tx, spam_sec, spam_sec );

  ulong cli_sig = fd_disco_netmux_sig( 0U, (ushort)0, 0U, DST_PROTO_VOTOR_CLIENT, FD_NETMUX_SIG_MIN_HDR_SZ );
  for( ulong i=0UL; i<16UL; i++ ) {
    fd_clock_tile_set( srv_ctx.clock, cur_t );
    fd_ip4_udp_hdrs_t * hdr = fd_type_pun( srv_ctx.net_buf );
    fd_slow_tx_pkt_t txp;
    FD_TEST( fd_slow_tx_pkt_begin( &txp, srv_ctx.net_buf+sizeof(*hdr), sizeof(srv_ctx.net_buf)-sizeof(*hdr), cli_peer_tx, NULL, FD_SLOW_ENC_APP ) );
    FD_TEST( fd_slow_tx_pkt_ping( &txp ) );
    ulong pkt_sz = fd_slow_tx_pkt_finish( &txp, 0UL );
    FD_TEST( pkt_sz );
    fd_ip4_udp_hdr_init( hdr, pkt_sz, spam_ip, srv_port );
    hdr->ip4->daddr     = srv_ip;
    hdr->udp->net_dport = fd_ushort_bswap( peer_port );
    after_frag( &srv_ctx, 0UL, seq++, cli_sig, sizeof(*hdr)+pkt_sz, 0UL, 0UL, NULL );
  }
  FD_TEST( FD_MCNT_GET( VOTOR, CLIENT_PKT_RATE_LIMIT_DROPPED ) == 16UL );
  FD_TEST( cli_conn->ack_rx.ack_needed == FD_SLOW_ACK_NONE );

  votor_quic_ep_fini( &srv_ctx, srv_ctx.quic_client );
  votor_quic_ep_fini( &srv_ctx, srv_ctx.quic_server );
  fd_votor_pool_delete( fd_votor_pool_leave( srv_ctx.pool ) );
  reconn_prq_delete( reconn_prq_leave( srv_ctx.reconn_prq ) );
  peers_delete( peers_leave( srv_ctx.peers ) );
  FD_LOG_NOTICE(( "pass, test_votor_rx_rate_limit" ));
}

/* Verify votor_quic_ep dead-peer detection, client 1-RTT PING keepalive
   liveness, dedicated server handshake headroom, and protection against
   evicting mTLS-authenticated staked validators or live client tx_conns. */
static void
test_votor_keepalive_liveness_and_mtls_protection( void ) {
  test_metrics_reset();
  FD_TEST( QUIC_SERVER_CONN_MAX == FD_VOTOR_VAT_MAX * QUIC_SERVER_CONN_PER_PEER_MAX + QUIC_SERVER_HANDSHAKE_MAX );
  FD_TEST( quic_server_limits.conn_cnt == (uint)QUIC_SERVER_CONN_MAX );
  FD_TEST( quic_server_limits.handshake_cnt == (uint)QUIC_SERVER_HANDSHAKE_MAX );

  struct e2e_pair * p = &g_e2e;
  e2e_pair_init( p, 3U, 2U, 0 );
  long now = p->now;

  fd_slow_conn_t * c0 = votor_quic_ep_connect( &p->cli_ctx, p->cli_ctx.quic_client, p->srv_ip, p->srv_port, p->cli_ip, p->cli_port, p->srv_signer.pub, now );
  FD_TEST( c0 != NULL );
  conn_attach_peer( &p->cli_ctx, c0, &p->cli_peer->id_key );
  p->cli_peer->tx_conn = c0;
  test_votor_tx_flush( &p->cli_ctx, p->cli_stem );

  for( ulong iter=0UL; iter<24UL; iter++ ) {
    e2e_pump_round( p, now );
    if( c0->state == FD_SLOW_CONN_STATE_ACTIVE && c0->hs_confirmed && p->srv_peers[ 0 ]->rx_conn[ 0 ] ) break;
  }

  FD_TEST( c0->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( c0->idle_timeout_ns == QUIC_IDLE_TIMEOUT_NS );
  FD_TEST( c0->peer_idle_timeout_ns == QUIC_IDLE_TIMEOUT_NS );
  FD_TEST( c0->keepalive_interval_ns == QUIC_CLIENT_KEEPALIVE_NS );
  FD_TEST( p->srv_peers[ 0 ]->rx_conn[ 0 ] );
  FD_TEST( p->srv_peers[ 0 ]->rx_conn[ 0 ]->state == FD_SLOW_CONN_STATE_ACTIVE );

  /* Advance 12 s in 250 ms steps: client keepalive PINGs keep live idle
     validator connection alive well past the 5 s idle timeout. */
  ulong cli_tx_before = FD_MCNT_GET( VOTOR, CLIENT_PKT_TX );
  for( uint step=0U; step<48U; step++ ) {
    now += 250000000L;
    test_votor_service_and_flush( &p->cli_ctx, p->cli_ctx.quic_client, p->cli_stem, 0, 1, now );

    while( p->cli_rd < p->cli_seqs[ OUT_IDX_NET ] ) {
      fd_frag_meta_t const * m = &p->cli_net_mc[ p->cli_rd & 127UL ];
      uchar const * l2 = fd_chunk_to_laddr_const( p->cli_net_mem, m->chunk );
      fd_ip4_udp_hdrs_t const * h = (fd_ip4_udp_hdrs_t const *)l2;
      ulong hdr_sz = sizeof(fd_ip4_udp_hdrs_t);
      ulong pay_sz = m->sz - hdr_sz;
      uchar rx_buf[ FD_NET_MTU ];
      FD_TEST( pay_sz <= FD_NET_MTU );
      fd_memcpy( rx_buf, l2 + hdr_sz, pay_sz );
      votor_quic_ep_rx_pkt( &p->srv_ctx, p->srv_ctx.quic_server,
                            h->ip4->saddr, fd_ushort_bswap( h->udp->net_sport ),
                            h->ip4->daddr, fd_ushort_bswap( h->udp->net_dport ),
                            rx_buf, pay_sz, now );
      p->cli_rd++;
    }
    test_votor_service_and_flush( &p->srv_ctx, p->srv_ctx.quic_server, p->srv_stem, 0, 1, now );

    while( p->srv_rd < p->srv_seqs[ OUT_IDX_NET ] ) {
      fd_frag_meta_t const * m = &p->srv_net_mc[ p->srv_rd & 127UL ];
      uchar const * l2 = fd_chunk_to_laddr_const( p->srv_net_mem, m->chunk );
      fd_ip4_udp_hdrs_t const * h = (fd_ip4_udp_hdrs_t const *)l2;
      ulong hdr_sz = sizeof(fd_ip4_udp_hdrs_t);
      ulong pay_sz = m->sz - hdr_sz;
      uchar rx_buf[ FD_NET_MTU ];
      FD_TEST( pay_sz <= FD_NET_MTU );
      fd_memcpy( rx_buf, l2 + hdr_sz, pay_sz );
      votor_quic_ep_rx_pkt( &p->cli_ctx, p->cli_ctx.quic_client,
                            h->ip4->saddr, fd_ushort_bswap( h->udp->net_sport ),
                            h->ip4->daddr, fd_ushort_bswap( h->udp->net_dport ),
                            rx_buf, pay_sz, now );
      p->srv_rd++;
    }
  }

  FD_TEST( c0->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( p->srv_peers[ 0 ]->rx_conn[ 0 ] );
  FD_TEST( p->srv_peers[ 0 ]->rx_conn[ 0 ]->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( FD_MCNT_GET( VOTOR, CLIENT_CONN_TIMED_OUT ) == 0UL );
  FD_TEST( FD_MCNT_GET( VOTOR, SERVER_CONN_TIMED_OUT ) == 0UL );
  FD_TEST( FD_MCNT_GET( VOTOR, CLIENT_PKT_TX ) - cli_tx_before >= 4UL );
  FD_TEST( p->srv_peers[ 0 ]->rx_conn[ 0 ]->ack_rx.largest_rx_pn >= 4UL );

  /* Connect second staked client c1 to fill the 2-slot mTLS server pool */
  static uchar cli1_scratch[ 1UL<<20 ] __attribute__((aligned(128)));
  static uchar cli2_scratch[ 1UL<<20 ] __attribute__((aligned(128)));
  fd_tls_sign_t cli1_tls = { .ctx = &p->cli_signer[ 1 ], .sign_fn = test_e2e_ed25519_sign };
  fd_tls_sign_t cli2_tls = { .ctx = &p->cli_signer[ 2 ], .sign_fn = test_e2e_ed25519_sign };
  uchar seed1[ 32 ] = { 0xE1 };
  uchar seed2[ 32 ] = { 0xE2 };
  FD_TEST( votor_quic_ep_footprint( &p->lim, 0 )<=sizeof(cli1_scratch) );
  FD_TEST( votor_quic_ep_footprint( &p->lim, 0 )<=sizeof(cli2_scratch) );
  votor_quic_ep_t * ep1 = votor_quic_ep_init( cli1_scratch, &p->lim, 0, 0, cli1_tls, p->cli_signer[ 1 ].pub, seed1, now );
  votor_quic_ep_t * ep2 = votor_quic_ep_init( cli2_scratch, &p->lim, 0, 0, cli2_tls, p->cli_signer[ 2 ].pub, seed2, now );
  FD_TEST( ep1 );
  FD_TEST( ep2 );

  fd_slow_conn_t * c1 = votor_quic_ep_connect( &p->cli_ctx, ep1, p->srv_ip, p->srv_port, p->cli_ip, (ushort)( p->cli_port + 1U ), p->srv_signer.pub, now );
  FD_TEST( c1 != NULL );
  test_votor_tx_flush( &p->cli_ctx, p->cli_stem );
  for( ulong iter=0UL; iter<24UL; iter++ ) {
    while( p->cli_rd < p->cli_seqs[ OUT_IDX_NET ] ) {
      fd_frag_meta_t const * m = &p->cli_net_mc[ p->cli_rd & 127UL ];
      uchar const * l2 = fd_chunk_to_laddr_const( p->cli_net_mem, m->chunk );
      fd_ip4_udp_hdrs_t const * h = (fd_ip4_udp_hdrs_t const *)l2;
      ulong hdr_sz = sizeof(fd_ip4_udp_hdrs_t);
      ulong pay_sz = m->sz - hdr_sz;
      uchar rx_buf[ FD_NET_MTU ];
      FD_TEST( pay_sz <= FD_NET_MTU );
      fd_memcpy( rx_buf, l2 + hdr_sz, pay_sz );
      votor_quic_ep_rx_pkt( &p->srv_ctx, p->srv_ctx.quic_server,
                            h->ip4->saddr, fd_ushort_bswap( h->udp->net_sport ),
                            h->ip4->daddr, fd_ushort_bswap( h->udp->net_dport ),
                            rx_buf, pay_sz, now );
      p->cli_rd++;
    }
    test_votor_service_and_flush( &p->srv_ctx, p->srv_ctx.quic_server, p->srv_stem, 1, 1, now );

    while( p->srv_rd < p->srv_seqs[ OUT_IDX_NET ] ) {
      fd_frag_meta_t const * m = &p->srv_net_mc[ p->srv_rd & 127UL ];
      uchar const * l2 = fd_chunk_to_laddr_const( p->srv_net_mem, m->chunk );
      fd_ip4_udp_hdrs_t const * h = (fd_ip4_udp_hdrs_t const *)l2;
      ulong hdr_sz = sizeof(fd_ip4_udp_hdrs_t);
      ulong pay_sz = m->sz - hdr_sz;
      uchar rx_buf[ FD_NET_MTU ];
      FD_TEST( pay_sz <= FD_NET_MTU );
      fd_memcpy( rx_buf, l2 + hdr_sz, pay_sz );
      votor_quic_ep_rx_pkt( &p->cli_ctx, ep1,
                            h->ip4->saddr, fd_ushort_bswap( h->udp->net_sport ),
                            h->ip4->daddr, fd_ushort_bswap( h->udp->net_dport ),
                            rx_buf, pay_sz, now );
      p->srv_rd++;
    }
    test_votor_service_and_flush( &p->cli_ctx, ep1, p->cli_stem, 1, 1, now );
    if( c1->state == FD_SLOW_CONN_STATE_ACTIVE && p->srv_peers[ 1 ]->rx_conn[ 0 ] ) break;
  }

  FD_TEST( p->srv_ctx.quic_server->conn_free_cnt == 0U );

  /* Third Initial arriving at a full mTLS quic_server MUST NOT evict
     either established staked validator. */
  fd_slow_conn_t * c2 = votor_quic_ep_connect( &p->cli_ctx, ep2, p->srv_ip, p->srv_port, p->cli_ip, (ushort)( p->cli_port + 2U ), p->srv_signer.pub, now );
  FD_TEST( c2 != NULL );
  test_votor_tx_flush( &p->cli_ctx, p->cli_stem );
  while( p->cli_rd < p->cli_seqs[ OUT_IDX_NET ] ) {
    fd_frag_meta_t const * m = &p->cli_net_mc[ p->cli_rd & 127UL ];
    uchar const * l2 = fd_chunk_to_laddr_const( p->cli_net_mem, m->chunk );
    fd_ip4_udp_hdrs_t const * h = (fd_ip4_udp_hdrs_t const *)l2;
    ulong hdr_sz = sizeof(fd_ip4_udp_hdrs_t);
    ulong pay_sz = m->sz - hdr_sz;
    uchar rx_buf[ FD_NET_MTU ];
    FD_TEST( pay_sz <= FD_NET_MTU );
    fd_memcpy( rx_buf, l2 + hdr_sz, pay_sz );
    votor_quic_ep_rx_pkt( &p->srv_ctx, p->srv_ctx.quic_server,
                          h->ip4->saddr, fd_ushort_bswap( h->udp->net_sport ),
                          h->ip4->daddr, fd_ushort_bswap( h->udp->net_dport ),
                          rx_buf, pay_sz, now );
    p->cli_rd++;
  }
  test_votor_service_and_flush( &p->srv_ctx, p->srv_ctx.quic_server, p->srv_stem, 1, 0, now );

  FD_TEST( FD_MCNT_GET( VOTOR, SERVER_CONN_NO_SLOT_REJECTED ) >= 1UL );
  FD_TEST( p->srv_peers[ 0 ]->rx_conn[ 0 ] != NULL );
  FD_TEST( p->srv_peers[ 0 ]->rx_conn[ 0 ]->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( p->srv_peers[ 1 ]->rx_conn[ 0 ] != NULL );
  FD_TEST( p->srv_peers[ 1 ]->rx_conn[ 0 ]->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( p->srv_peers[ 2 ]->rx_conn[ 0 ] == NULL );

  /* Full quic_client pool MUST NOT evict live staked tx_conns */
  fd_slow_conn_t * c_extra = votor_quic_ep_connect( &p->cli_ctx, p->cli_ctx.quic_client, p->srv_ip, (ushort)( p->srv_port + 1U ), p->cli_ip, p->cli_port, p->srv_signer.pub, now );
  FD_TEST( c_extra != NULL );
  FD_TEST( p->cli_ctx.quic_client->conn_free_cnt == 0U );
  FD_TEST( votor_quic_ep_connect( &p->cli_ctx, p->cli_ctx.quic_client, p->srv_ip, (ushort)( p->srv_port + 2U ), p->cli_ip, p->cli_port, p->srv_signer.pub, now ) == NULL );
  FD_TEST( FD_MCNT_GET( VOTOR, CLIENT_CONN_NO_SLOT_REJECTED ) >= 1UL );
  FD_TEST( c0->state == FD_SLOW_CONN_STATE_ACTIVE );

  /* Dead/partitioned peer detection: stop forwarding packets and advance
     past 5 s idle timeout -> client finalizes tx_conn and schedules
     reconn_prq, and server reaps zombie rx_conn slots. */
  now += QUIC_IDLE_TIMEOUT_NS + 1000000000L;
  test_votor_service_and_flush( &p->cli_ctx, p->cli_ctx.quic_client, p->cli_stem, 0, 1, now );
  test_votor_service_and_flush( &p->srv_ctx, p->srv_ctx.quic_server, p->srv_stem, 0, 1, now );

  FD_TEST( FD_MCNT_GET( VOTOR, CLIENT_CONN_TIMED_OUT ) >= 1UL );
  FD_TEST( p->cli_peer->tx_conn == NULL );
  FD_TEST( p->cli_peer->reconn_pending == 1 );
  FD_TEST( reconn_prq_cnt( p->cli_ctx.reconn_prq ) >= 1UL );
  FD_TEST( FD_MCNT_GET( VOTOR, SERVER_CONN_TIMED_OUT ) >= 2UL );
  FD_TEST( p->srv_peers[ 0 ]->rx_conn[ 0 ] == NULL );
  FD_TEST( p->srv_peers[ 1 ]->rx_conn[ 0 ] == NULL );

  votor_quic_ep_fini( &p->cli_ctx, ep2 );
  votor_quic_ep_fini( &p->cli_ctx, ep1 );
  e2e_pair_fini( p );
  FD_LOG_NOTICE(( "pass, test_votor_keepalive_liveness_and_mtls_protection" ));
}

/* Wave 3 Votor consensus hardening tests:
   (a) Distinct client IPs can handshake without gossip contact info.
   (b) Two-phase Retry Bloom avoids poisoning on bad-AEAD Initials, and
       FD_SLOW_RETRY_ERR_EXPIRED drops silently with zero TX reflection.
   (c) Keyswitch preserves 1-RTT consensus votes on surviving rx_conns
       while dropping Long Headers in after_frag and flushing parked LH
       qos rings on SWITCH_PENDING. */

struct test_counting_signer {
  uchar priv[ 32 ];
  uchar pub [ 32 ];
  ulong sign_cnt;
};

static void
test_counting_ed25519_sign( void *      ctx,
                            uchar       sig[ FD_ED25519_SIG_SZ ],
                            uchar const msg[ FD_TLS_CV_SIGN_SZ ] ) {
  struct test_counting_signer * s = ctx;
  s->sign_cnt++;
  fd_sha512_t sha[ 1 ];
  fd_ed25519_sign( sig, msg, FD_TLS_CV_SIGN_SZ, s->pub, s->priv, sha );
}

/* test_rx_lh_dgram delivers a copy of a Long Header datagram to ep. */

static void
test_rx_lh_dgram( fd_votor_tile_t * ctx,
                  votor_quic_ep_t * ep,
                  uint              src_ip4,
                  ushort            src_port,
                  uint              dst_ip4,
                  ushort            dst_port,
                  uchar const *     dgram,
                  ulong             dgram_sz,
                  long              now ) {
  uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  FD_TEST( dgram_sz<=sizeof(buf) );
  fd_memcpy( buf, dgram, dgram_sz );
  uint tier = votor_quic_ep_rx_pkt( ctx, ep, src_ip4, src_port, dst_ip4, dst_port, buf, dgram_sz, now );
  FD_TEST( tier==FD_SLOW_QOS_TIER_INITIAL || tier==FD_SLOW_QOS_TIER_HANDSHAKE );
  FD_TEST( votor_quic_ep_service_lh( ctx, ep, now ) );
}

/* test_build_client_initial writes the Initial packets of a ClientHello,
   each padded to FD_SLOW_MTU_MIN bytes. */

static void
test_build_client_initial( uchar                 out[ QUIC_CLIENT_DIAL_PKT_CNT ][ FD_SLOW_MTU_MIN ],
                           ulong                 odcid_u,
                           uchar const *         opt_tok,
                           ulong                 opt_tok_len,
                           ulong                 rscid_u,
                           fd_slow_tls_t const * cli_tls,
                           long                  now ) {
  fd_slow_conn_t c;
  fd_slow_hs_t   h;
  fd_memset( &c, 0, sizeof(c) );
  fd_memset( &h, 0, sizeof(h) );
  fd_slow_conn_cfg_t cfg = {
    .is_server       = 0,
    .rx_max_dgram_sz = 1280UL,
    .idle_timeout_ns = 5000000000L,
    .hs_ttl_ns       = FD_SLOW_IP_GUARD_DEFAULT_HS_TTL_NS,
  };
  fd_slow_conn_init( &c, odcid_u ^ 0x55555555UL, 0x0a000001U, 9400, 0x0a000002U, 9300, &cfg, now );
  uchar odcid[ FD_SLOW_CID_SZ ];
  FD_STORE( ulong, odcid, odcid_u );
  FD_TEST( fd_slow_hs_client_init( &c, &h, cli_tls, odcid, NULL, 2000000L, now ) == 0 );
  c.hs_idx = 0U;
  if( opt_tok && opt_tok_len ) {
    FD_TEST( opt_tok_len <= FD_SLOW_RETRY_TOKEN_CAP );
    fd_memcpy( h.retry_token, opt_tok, opt_tok_len );
    h.retry_token_len = (ushort)(opt_tok_len & 0x3ffUL);
    c.peer_cid.len    = FD_SLOW_CID_SZ;
    FD_STORE( ulong, c.peer_cid.buf, rscid_u );
    fd_slow_hs_derive_init_keys( &h, c.peer_cid.buf, c.peer_cid.len, 0 );
  }
  uchar inf_mem[ 4096 ] __attribute__((aligned(128)));
  FD_TEST( fd_slow_inflight_pool_footprint( 2UL ) <= sizeof(inf_mem) );
  fd_slow_inflight_page_t * inf_pool = fd_slow_inflight_pool_join( fd_slow_inflight_pool_new( inf_mem, 2UL ) );
  FD_TEST( inf_pool );
  for( ulong i=0UL; i<QUIC_CLIENT_DIAL_PKT_CNT; i++ ) {
    FD_TEST( fd_slow_hs_tx_pkt( &c, &h, out[ i ], FD_SLOW_MTU_MIN, inf_pool, 2U, now, NULL )==FD_SLOW_MTU_MIN );
  }
  FD_TEST( !fd_slow_tls_tx_has_pending( &h.tls, FD_SLOW_ENC_INITIAL ) );
  fd_slow_hs_fini( &h, inf_pool, &c.cc );
  fd_slow_conn_fini( &c, inf_pool );
  fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( inf_pool ) );
}

static void
test_votor_wave3_hardening( void ) {
  /* Verify raised production handshake and QoS ring capacities */
  FD_TEST( quic_client_limits.handshake_cnt   == 2048U  );
  FD_TEST( quic_client_limits.rx_hs_ring_cnt  == 2048UL );
  FD_TEST( quic_client_limits.rx_init_ring_cnt== 2048UL );
  FD_TEST( quic_server_limits.rx_hs_ring_cnt  == 2048UL );
  FD_TEST( quic_server_limits.rx_init_ring_cnt== 2048UL );

  /* (a) & (b): Independent client IPs + 2-phase Retry + silent ERR_EXPIRED */
  {
    test_metrics_reset();
    static fd_votor_tile_t ctx;
    static uchar           srv_scratch[ 1UL<<22 ] __attribute__((aligned(4096)));
    static uchar           cli_scratch[ 1UL<<21 ] __attribute__((aligned(4096)));
    static uchar           peers_m    [ 1UL<<21 ] __attribute__((aligned(128)));
    static uchar           ci_m       [ 1UL<<22 ] __attribute__((aligned(128)));
    static uchar           reconn_m   [ 1UL<<18 ] __attribute__((aligned(128)));

    memset( &ctx, 0, sizeof(ctx) );
    fd_clock_tile_init( ctx.clock );
    long now = fd_clock_tile_now( ctx.clock ) + 10L*1000L*1000L*1000L;
    fd_clock_tile_set( ctx.clock, now );

    ctx.peers         = peers_join( peers_new( peers_m, PEERS_LG_SLOT_CNT, 42UL ) );
    ctx.contact_infos = contact_infos_join( contact_infos_new( ci_m, CONTACT_INFOS_LG_SLOT_CNT, 42UL ) );
    ctx.reconn_prq    = reconn_prq_join( reconn_prq_new( reconn_m, RECONN_MAX ) );
    ctx.curr_epoch_info = &epoch_info_mem;

    struct test_counting_signer srv_sig = {0};
    struct test_counting_signer cli_sig = {0};
    fd_sha512_t sha[ 1 ];
    memset( srv_sig.priv, 0x41, 32UL );
    fd_ed25519_public_from_private( srv_sig.pub, srv_sig.priv, sha );
    memset( cli_sig.priv, 0x42, 32UL );
    fd_ed25519_public_from_private( cli_sig.pub, cli_sig.priv, sha );
    memcpy( ctx.id_key.uc, srv_sig.pub, 32UL );

    votor_quic_limits_t lim = {
      .conn_cnt                    = 64U,
      .handshake_cnt               = 32U,
      .max_hs_per_ip               = 4U,
      .inflight_page_cnt           = 128U,
      .max_inflight_pages_per_conn = 4U,
      .rx_hs_ring_cnt              = 32UL,
      .rx_init_ring_cnt            = 32UL,
    };
    uchar seed_s[ 32 ] = { 0x31 };
    uchar seed_c[ 32 ] = { 0x32 };
    fd_tls_sign_t s_fn = { .ctx = &srv_sig, .sign_fn = test_counting_ed25519_sign };
    fd_tls_sign_t c_fn = { .ctx = &cli_sig, .sign_fn = test_counting_ed25519_sign };

    FD_TEST( votor_quic_ep_footprint( &lim, 1 )<=sizeof(srv_scratch) );
    FD_TEST( votor_quic_ep_footprint( &lim, 0 )<=sizeof(cli_scratch) );
    ctx.quic_server = votor_quic_ep_init( srv_scratch, &lim, 1, 0 /* retry off for (a) */, s_fn, srv_sig.pub, seed_s, now );
    ctx.quic_client = votor_quic_ep_init( cli_scratch, &lim, 0, 0, c_fn, cli_sig.pub, seed_c, now );
    FD_TEST( ctx.quic_server );
    FD_TEST( ctx.quic_client );

    uint srv_ip    = FD_IP4_ADDR( 10, 77, 0, 1 );
    /* Distinct /32s on the same subnet need no gossip entries. */
    uchar init_buf[ QUIC_CLIENT_DIAL_PKT_CNT ][ FD_SLOW_MTU_MIN ];
    for( uint i=0U; i<12U; i++ ) {
      uint  client_ip = FD_IP4_ADDR( 198, 51, 100, (uchar)( 1U + i ) );
      test_build_client_initial( init_buf, 0x1000UL + i, NULL, 0UL, 0UL, ctx.quic_client->tls, now );
      for( ulong j=0UL; j<QUIC_CLIENT_DIAL_PKT_CNT; j++ ) {
        test_rx_lh_dgram( &ctx, ctx.quic_server, client_ip, (ushort)( 50000U + i ), srv_ip, 9400, init_buf[ j ], FD_SLOW_MTU_MIN, now );
      }
    }
    FD_TEST( ctx.quic_server->hs_active_cnt == 12U );
    FD_TEST( srv_sig.sign_cnt == 12UL );

    /* Advance past hs_ttl_ns so all handshakes time out. */
    now += QUIC_HS_TTL_NS + 1000000000L;
    fd_clock_tile_set( ctx.clock, now );
    votor_quic_ep_service_timers( &ctx, ctx.quic_server, now );
    FD_TEST( ctx.quic_server->hs_active_cnt == 0U );

    /* (b) Two-phase Retry Bloom + silent ERR_EXPIRED */
    ctx.quic_server->retry_enabled = 1U;
    uint   c_ip   = FD_IP4_ADDR( 10, 77, 0, 100 );
    ushort c_port = 52000;
    ulong  odcid  = 0xabcdef0123456789UL;
    ulong  rscid  = 0x1122334455667788UL;
    uchar  odcid_b[ FD_SLOW_CID_SZ ];
    FD_STORE( ulong, odcid_b, odcid );
    uchar  tok[ FD_SLOW_RETRY_TOKEN_SZ ];
    fd_slow_retry_bind_t bind1 = { .ip4 = c_ip, .port = c_port, .rscid = rscid };
    FD_TEST( fd_slow_retry_token_mint( ctx.quic_server->retry, tok, &bind1, odcid_b, FD_SLOW_CID_SZ, now, QUIC_RETRY_TTL_NS ) == FD_SLOW_RETRY_TOKEN_SZ );

    /* Build valid post-Retry Initial, corrupt ciphertext -> trial_initial fails,
       Retry Bloom MUST NOT be committed. */
    test_build_client_initial( init_buf, odcid, tok, sizeof(tok), rscid, ctx.quic_client->tls, now );
    uchar bad_init[ FD_SLOW_MTU_MIN ];
    fd_memcpy( bad_init, init_buf[ 0 ], sizeof(bad_init) );
    bad_init[ sizeof(bad_init) - 1UL ] ^= 0xffU;
    test_rx_lh_dgram( &ctx, ctx.quic_server, c_ip, c_port, srv_ip, 9400, bad_init, sizeof(bad_init), now );
    FD_TEST( ctx.quic_server->retry->slots[ ctx.quic_server->retry->cur_slot ].bloom_cnt == 0UL );

    /* Genuine Initial with the same token still succeeds and commits Bloom */
    test_rx_lh_dgram( &ctx, ctx.quic_server, c_ip, c_port, srv_ip, 9400, init_buf[ 0 ], FD_SLOW_MTU_MIN, now );
    FD_TEST( ctx.quic_server->retry->slots[ ctx.quic_server->retry->cur_slot ].bloom_cnt == 1UL );

    /* Expired Retry token drops silently with ZERO TX packets */
    uchar exp_tok[ FD_SLOW_RETRY_TOKEN_SZ ];
    ulong rscid2 = 0x2233445566778899UL;
    fd_slow_retry_bind_t bind2 = { .ip4 = c_ip, .port = (ushort)( c_port + 1U ), .rscid = rscid2 };
    FD_TEST( fd_slow_retry_token_mint( ctx.quic_server->retry, exp_tok, &bind2, odcid_b, FD_SLOW_CID_SZ, now, 1000000L ) == FD_SLOW_RETRY_TOKEN_SZ );
    test_build_client_initial( init_buf, odcid, exp_tok, sizeof(exp_tok), rscid2, ctx.quic_client->tls, now );
    ulong tx_before = FD_MCNT_GET( VOTOR, SERVER_PKT_TX );
    test_rx_lh_dgram( &ctx, ctx.quic_server, c_ip, (ushort)( c_port + 1U ), srv_ip, 9400, init_buf[ 0 ], FD_SLOW_MTU_MIN, now + 2000000L );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_CONN_RETRY_EXPIRED_REJECTED ) == 1UL );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_TX ) == tx_before );

    votor_quic_ep_fini( &ctx, ctx.quic_client );
    votor_quic_ep_fini( &ctx, ctx.quic_server );
    reconn_prq_delete( reconn_prq_leave( ctx.reconn_prq ) );
    contact_infos_delete( contact_infos_leave( ctx.contact_infos ) );
    peers_delete( peers_leave( ctx.peers ) );
  }

  /* (c) Keyswitch 1-RTT preservation & parked LH qos flush on SWITCH_PENDING */
  {
    static fd_votor_tile_t ctx;
    static uchar           peers_m[ 1UL<<21 ] __attribute__((aligned(128)));
    static uchar           reconn_m[ 1UL<<18 ] __attribute__((aligned(128)));
    static uchar           mleaders_m[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
    static fd_keyswitch_t  av_ks[ 1 ];
    memset( &ctx, 0, sizeof(ctx) );
    fd_clock_tile_init( ctx.clock );
    long now = fd_clock_tile_now( ctx.clock ) + 10L*1000L*1000L*1000L;
    fd_clock_tile_set( ctx.clock, now );

    fd_vote_stake_weight_t stakes[ 3 ];
    build_stakes( stakes, 3UL, 10UL );
    fd_epoch_info_t * epoch_info = test_epoch( stakes, 3UL, 1 );
    memcpy( ctx.id_key.uc, epoch_info->validators[ 0 ].id_key, sizeof(fd_pubkey_t) );
    ctx.curr_epoch_info = epoch_info;
    ctx.next_epoch_info = epoch_info;
    ctx.curr_epoch_slot = 0UL;
    ctx.next_epoch_slot = 64UL;
    ctx.epoch_slot_cnt  = 64UL;
    ctx.shred_version   = 7;
    ctx.ns_per_slot     = 400000000L;
    ctx.init            = 1;
    ctx.in_kind[ 0 ]    = IN_KIND_NET;
    ctx.peers           = peers_join( peers_new( peers_m, PEERS_LG_SLOT_CNT, 42UL ) );
    ctx.reconn_prq      = reconn_prq_join( reconn_prq_new( reconn_m, RECONN_MAX ) );
    ctx.mleaders        = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders_m ) );
    ulong smax = 16UL + FD_VOTOR_REWARD_SLOT_DELTA;
    ctx.pool            = fd_votor_pool_join( fd_votor_pool_new( pool_scratch, smax, QUIC_DGRAM_BURST, 42UL ) );
    ctx.votor           = fd_votor_loop_join( fd_votor_loop_new( votor_scratch, smax, 42UL ) );
    fd_votor_pool_from_genesis( ctx.pool, &(fd_block_id_t){ .slot = 0UL } );
    fd_votor_pool_advance_epoch( ctx.pool, epoch_info, 0UL, 0UL );
    fd_votor_loop_init( ctx.votor, &(fd_block_id_t){ .slot = 0UL }, now, ctx.ns_per_slot, 7, capture_sign_bls, NULL );
    fd_votor_loop_advance_epoch( ctx.votor, ctx.ns_per_slot, 0UL,  0UL, NULL );
    fd_votor_loop_advance_epoch( ctx.votor, ctx.ns_per_slot, 0UL, 64UL, NULL );
    ctx.auth_vtr_keyswitch = fd_keyswitch_join( fd_keyswitch_new( av_ks, FD_KEYSWITCH_STATE_UNLOCKED ) );
    ctx.id_keyswitch       = fd_keyswitch_join( fd_keyswitch_new( id_keyswitch_mem, FD_KEYSWITCH_STATE_LOCKED ) );
    for( ulong i=0UL; i<REWARD_VOTE_MAX; i++ ) ctx.reward_votes[ i ].slot = ULONG_MAX;
    for( ulong i=0UL; i<FD_VOTOR_SLOTS_PER_WINDOW; i++ ) ctx.reward_certs[ i ].slot = ULONG_MAX;
    for( ushort r=0; r<3; r++ ) {
      fd_pubkey_t pk;
      memcpy( pk.uc, epoch_info->validators[ r ].id_key, sizeof(fd_pubkey_t) );
      peer_t * p = peers_insert( ctx.peers, pk );
      test_peer_reset( p, r, r );
    }

    ctx.quic_client = test_slow( quic_client_scratch, sizeof(quic_client_scratch), 0, &ctx );
    ctx.quic_server = test_slow( quic_server_scratch, sizeof(quic_server_scratch), 1, &ctx );

    uint srv_ip = FD_IP4_ADDR( 10, 99, 0, 1 );
    uint peer_ip = FD_IP4_ADDR( 10, 99, 0, 2 );
    uchar app_sec[ 32 ] = { 0xCC };
    fd_slow_conn_t * rx_c = test_slow_conn_create( ctx.quic_server, 0x7777UL, peer_ip, 9100, srv_ip, 9200, FD_SLOW_CONN_STATE_ACTIVE, now );
    fd_slow_conn_set_app_keys( rx_c, app_sec, app_sec );
    rx_c->hs_confirmed = 1U;
    quic_server_conn_hs_complete( &ctx, rx_c, epoch_info->validators[ 1 ].id_key );

    fd_slow_conn_t tx_c[ 1 ];
    fd_slow_conn_cfg_t tx_cfg = {
      .is_server       = 0,
      .rx_max_dgram_sz = 1280UL,
      .idle_timeout_ns = 5000000000L,
      .hs_ttl_ns       = FD_SLOW_IP_GUARD_DEFAULT_HS_TTL_NS,
    };
    fd_slow_conn_init( tx_c, 1UL, srv_ip, 9200, peer_ip, 9100, &tx_cfg, now );
    tx_c->peer_cid.len = FD_SLOW_CID_SZ;
    FD_STORE( ulong, tx_c->peer_cid.buf, rx_c->our_cid );
    tx_c->state        = FD_SLOW_CONN_STATE_ACTIVE;
    tx_c->hs_confirmed = 1U;
    fd_slow_conn_set_app_keys( tx_c, app_sec, app_sec );

    /* Park a Long Header Initial before SWITCH_PENDING */
    uchar init_pay[ 1200 ];
    memset( init_pay, 0, sizeof(init_pay) );
    init_pay[  0 ] = 0xc3U;
    init_pay[  4 ] = 0x01U;
    init_pay[  5 ] = 0x08U;
    init_pay[ 14 ] = 0x08U;
    ulong srv_sig_net = fd_disco_netmux_sig( 0U, (ushort)0, 0U, DST_PROTO_VOTOR_SERVER, FD_NETMUX_SIG_MIN_HDR_SZ );
    fd_ip4_udp_hdrs_t * hdr = fd_type_pun( ctx.net_buf );
    fd_ip4_udp_hdr_init( hdr, sizeof(init_pay), peer_ip, 9101 );
    hdr->ip4->daddr     = srv_ip;
    hdr->udp->net_dport = fd_ushort_bswap( 9200 );
    fd_memcpy( ctx.net_buf + sizeof(*hdr), init_pay, sizeof(init_pay) );
    after_frag( &ctx, 0UL, 0UL, srv_sig_net, sizeof(*hdr) + sizeof(init_pay), 0UL, 0UL, NULL );
    FD_TEST( fd_slow_qos_cnt( ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL ) == 1UL );

    /* Enter SWITCH_PENDING -> COMPLETED (halted until UNHALT_PENDING) */
    ctx.vote_history_fd_dir = -1;
    ctx.replay_in_seq = 1UL;
    ctx.id_keyswitch->param = 1UL;
    memcpy( ctx.id_keyswitch->bytes, epoch_info->validators[ 2 ].id_key, sizeof(fd_pubkey_t) );
    fd_keyswitch_state( ctx.id_keyswitch, FD_KEYSWITCH_STATE_SWITCH_PENDING );
    during_housekeeping( &ctx );
    FD_TEST( ctx.keyswitch_state == FD_KEYSWITCH_STATE_COMPLETED );
    FD_TEST( rx_c->state == FD_SLOW_CONN_STATE_ACTIVE );
    /* Parked LH qos ring was flushed on SWITCH_PENDING */
    FD_TEST( fd_slow_qos_cnt( ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL ) == 0UL );
    /* before_frag keeps IN_KIND_NET open during keyswitch */
    FD_TEST( !before_frag( &ctx, 0UL, 1UL, srv_sig_net ) );

    /* New Long Header Initial arriving during keyswitch is dropped in after_frag */
    fd_ip4_udp_hdr_init( hdr, sizeof(init_pay), peer_ip, 9102 );
    hdr->ip4->daddr     = srv_ip;
    hdr->udp->net_dport = fd_ushort_bswap( 9200 );
    fd_memcpy( ctx.net_buf + sizeof(*hdr), init_pay, sizeof(init_pay) );
    after_frag( &ctx, 0UL, 1UL, srv_sig_net, sizeof(*hdr) + sizeof(init_pay), 0UL, 0UL, NULL );
    FD_TEST( fd_slow_qos_cnt( ctx.quic_server->qos, FD_SLOW_QOS_TIER_INITIAL ) == 0UL );

    /* Valid 1-RTT consensus vote on surviving rx_conn is still delivered */
    fd_bls_sec_t p1_bls;
    voter_sec( &p1_bls, 1UL );
    fd_block_hash_t bh;
    memset( &bh, 0x55, sizeof(bh) );
    fd_vote_t v = fd_vote_construct_notar( sec_sign_bls, &p1_bls, epoch_info->validators[ 1 ].bls_key, 1UL, &bh, 1, 7 );
    uchar v_ser[ FD_VOTE_SER_MAX ];
    ulong v_sz = fd_vote_ser( &v, v_ser );
    test_rl_deliver_1rtt( &ctx, tx_c, peer_ip, 9100, srv_ip, 9200, v_ser, v_sz, 0, 2UL );
    FD_TEST( ctx.metrics.vote_rx[ FD_METRICS_ENUM_VOTE_RX_RESULT_V_SUCCESS_IDX ] == 1UL );

    votor_quic_ep_fini( &ctx, ctx.quic_client );
    votor_quic_ep_fini( &ctx, ctx.quic_server );
    fd_votor_loop_delete( fd_votor_loop_leave( ctx.votor ) );
    fd_votor_pool_delete( fd_votor_pool_leave( ctx.pool ) );
    fd_multi_epoch_leaders_delete( fd_multi_epoch_leaders_leave( ctx.mleaders ) );
    reconn_prq_delete( reconn_prq_leave( ctx.reconn_prq ) );
    peers_delete( peers_leave( ctx.peers ) );
  }

  FD_LOG_NOTICE(( "pass, test_votor_wave3_hardening" ));
}

static void
test_votor_pkt_retransmitted_metric( void ) {
  FD_TEST( sizeof(fd_slow_conn_t) == 832UL );

  /* 1. Amp-blocked & pto_cnt > MAX unsent PTO MUST NOT increment
        pkt_retx_by_lvl_cnt; actual PTO CRYPTO retx DOES increment. */
  {
    test_metrics_reset();
    struct e2e_pair * p = &g_e2e;
    e2e_pair_init( p, 1U, 16U, 0 /* retry=0 */ );
    long now = p->now;

    contact_info_t ci = { .id_key = p->srv_ctx.id_key, .ip4 = p->srv_ip, .port = p->srv_port };
    p->cli_ctx.stem = p->cli_stem;
    quic_client_connect( &p->cli_ctx, p->cli_peer, &ci, now );
    test_votor_tx_flush( &p->cli_ctx, p->cli_stem );
    votor_quic_ep_t * srv = p->srv_ctx.quic_server;

    /* Deliver ClientHello to server -> first-time Initial + Handshake TX */
    while( p->cli_rd < p->cli_seqs[ OUT_IDX_NET ] ) {
      fd_frag_meta_t const * m = &p->cli_net_mc[ p->cli_rd & 127UL ];
      fd_memcpy( p->srv_ctx.net_buf, fd_chunk_to_laddr_const( p->cli_net_mem, m->chunk ), m->sz );
      after_frag( &p->srv_ctx, 0UL, p->cli_rd++, p->srv_sig, m->sz, 0UL, 0UL, p->srv_stem );
    }
    test_votor_service_and_flush( &p->srv_ctx, srv, p->srv_stem, 1, 1, now );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_RETRANSMITTED_INITIAL   ) == 0UL );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_RETRANSMITTED_HANDSHAKE ) == 0UL );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_RETRANSMITTED_APP       ) == 0UL );
    FD_TEST( FD_MCNT_GET( VOTOR, CLIENT_PKT_RETRANSMITTED_INITIAL   ) == 0UL );

    fd_slow_conn_t * sc = NULL;
    for( uint i=0U; i<srv->limits.conn_cnt; i++ ) {
      if( srv->conn_pool[ i ].state == FD_SLOW_CONN_STATE_HANDSHAKING ) { sc = &srv->conn_pool[ i ]; break; }
    }
    FD_TEST( sc != NULL && sc->hs_idx != FD_SLOW_IDX_NULL );
    fd_slow_hs_t * shs = &srv->hs_pool[ sc->hs_idx ];
    FD_TEST( !shs->addr_validated );

    /* Exhaust anti-amplification budget; PTO timer must NOT send or increment */
    ulong saved_tx_unval = shs->tx_bytes_unval;
    long  pto_dl         = fd_slow_conn_next_pto_deadline( sc, shs, srv->inflight_pool );
    FD_TEST( pto_dl != LONG_MAX );
    shs->tx_bytes_unval  = 3UL * shs->rx_bytes_unval;
    now = pto_dl + 10000000L;
    test_votor_service_and_flush( &p->srv_ctx, srv, p->srv_stem, 0, 1, now );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_RETRANSMITTED_INITIAL   ) == 0UL );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_RETRANSMITTED_HANDSHAKE ) == 0UL );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_RETRANSMITTED_APP       ) == 0UL );

    /* Restore budget; advance past PTO -> server retransmits CRYPTO and increments */
    shs->tx_bytes_unval = saved_tx_unval;
    pto_dl = fd_slow_conn_next_pto_deadline( sc, shs, srv->inflight_pool );
    FD_TEST( pto_dl != LONG_MAX );
    /* Re-arm PTO timer by delivering an expired timer pass at pto_dl */
    fd_slow_timer_arm( &srv->wheel, sc, FD_SLOW_TIMER_PTO_LOSS, fd_long_max( now, pto_dl ) );
    now = fd_long_max( now, pto_dl ) + 10000000L;
    test_votor_service_and_flush( &p->srv_ctx, srv, p->srv_stem, 0, 1, now );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_RETRANSMITTED_INITIAL   ) +
             FD_MCNT_GET( VOTOR, SERVER_PKT_RETRANSMITTED_HANDSHAKE ) >= 1UL );
    ulong init_before = FD_MCNT_GET( VOTOR, SERVER_PKT_RETRANSMITTED_INITIAL   );
    ulong hs_before   = FD_MCNT_GET( VOTOR, SERVER_PKT_RETRANSMITTED_HANDSHAKE );

    /* Unsent PTO timeout (pto_cnt == FD_SLOW_PTO_CNT_MAX) must NOT increment */
    sc->cc.pto_cnt = FD_SLOW_PTO_CNT_MAX;
    pto_dl = fd_slow_conn_next_pto_deadline( sc, shs, srv->inflight_pool );
    FD_TEST( pto_dl != LONG_MAX );
    now = pto_dl + 10000000L;
    test_votor_service_and_flush( &p->srv_ctx, srv, p->srv_stem, 0, 1, now );
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_INVALID );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_RETRANSMITTED_INITIAL   ) == init_before );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_RETRANSMITTED_HANDSHAKE ) == hs_before   );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_RETRANSMITTED_APP       ) == 0UL         );

    e2e_pair_fini( p );
  }

  /* 2. Complete handshake, drop server's first HANDSHAKE_DONE -> PTO retx
        increments APP; bare client 1-RTT PING PTO probe does NOT. */
  {
    test_metrics_reset();
    struct e2e_pair * p = &g_e2e;
    e2e_pair_init( p, 1U, 16U, 0 /* retry=0 */ );
    long now = p->now;

    contact_info_t ci = { .id_key = p->srv_ctx.id_key, .ip4 = p->srv_ip, .port = p->srv_port };
    p->cli_ctx.stem = p->cli_stem;
    quic_client_connect( &p->cli_ctx, p->cli_peer, &ci, now );
    test_votor_tx_flush( &p->cli_ctx, p->cli_stem );
    votor_quic_ep_t * srv = p->srv_ctx.quic_server;
    votor_quic_ep_t * cli = p->cli_ctx.quic_client;

    /* Pump until server enters ACTIVE (and sends first-time HANDSHAKE_DONE),
       then drop server's queued HANDSHAKE_DONE packets before client sees them. */
    for( ulong iter=0UL; iter<16UL; iter++ ) {
      while( p->cli_rd < p->cli_seqs[ OUT_IDX_NET ] ) {
        fd_frag_meta_t const * m = &p->cli_net_mc[ p->cli_rd & 127UL ];
        fd_memcpy( p->srv_ctx.net_buf, fd_chunk_to_laddr_const( p->cli_net_mem, m->chunk ), m->sz );
        after_frag( &p->srv_ctx, 0UL, p->cli_rd++, p->srv_sig, m->sz, 0UL, 0UL, p->srv_stem );
      }
      test_votor_service_and_flush( &p->srv_ctx, srv, p->srv_stem, 1, 1, now );
      if( p->srv_peers[ 0 ]->rx_conn[ 0 ] &&
          p->srv_peers[ 0 ]->rx_conn[ 0 ]->state == FD_SLOW_CONN_STATE_ACTIVE ) {
        break;
      }
      while( p->srv_rd < p->srv_seqs[ OUT_IDX_NET ] ) {
        fd_frag_meta_t const * m = &p->srv_net_mc[ p->srv_rd & 127UL ];
        fd_memcpy( p->cli_ctx.net_buf, fd_chunk_to_laddr_const( p->srv_net_mem, m->chunk ), m->sz );
        after_frag( &p->cli_ctx, 0UL, p->srv_rd++, p->cli_sig, m->sz, 0UL, 0UL, p->cli_stem );
      }
      test_votor_service_and_flush( &p->cli_ctx, cli, p->cli_stem, 1, 1, now );
    }
    fd_slow_conn_t * sc = p->srv_peers[ 0 ]->rx_conn[ 0 ];
    fd_slow_conn_t * cc = p->cli_peer->tx_conn;
    FD_TEST( sc && sc->state == FD_SLOW_CONN_STATE_ACTIVE && sc->ctrl_has_hs_done == 1U );
    FD_TEST( cc && cc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_RETRANSMITTED_APP ) == 0UL ); /* first TX */

    /* Drop server's first HANDSHAKE_DONE */
    p->srv_rd = p->srv_seqs[ OUT_IDX_NET ];

    /* Advance past server 1-RTT PTO -> retransmits HANDSHAKE_DONE */
    long srv_pto = fd_slow_conn_next_pto_deadline( sc, NULL, srv->inflight_pool );
    FD_TEST( srv_pto != LONG_MAX );
    now = srv_pto + 10000000L;
    test_votor_service_and_flush( &p->srv_ctx, srv, p->srv_stem, 0, 1, now );
    FD_TEST( FD_MCNT_GET( VOTOR, SERVER_PKT_RETRANSMITTED_APP ) == 1UL );

    /* Deliver retransmitted HANDSHAKE_DONE and let client confirm + ACK it */
    e2e_pump_round( p, now );
    now += 100000000L;
    test_votor_service_and_flush( &p->cli_ctx, cli, p->cli_stem, 0, 1, now );
    e2e_pump_round( p, now );
    FD_TEST( cc->hs_confirmed == 1U && sc->hs_done_acked == 1U );

    /* Client sends a 1-RTT DATAGRAM that gets dropped; client 1-RTT PTO fires
       a bare PING probe -> MUST NOT increment client APP retx counter. */
    uchar dgram[ 32 ];
    fd_memset( dgram, 0x42, sizeof(dgram) );
    FD_TEST( votor_quic_ep_send_dgram( &p->cli_ctx, cli, cc, dgram, sizeof(dgram), now ) != FD_SLOW_PN_NONE );
    test_votor_tx_flush( &p->cli_ctx, p->cli_stem );
    p->cli_rd = p->cli_seqs[ OUT_IDX_NET ]; /* drop datagram */
    long cli_pto = fd_slow_conn_next_pto_deadline( cc, NULL, cli->inflight_pool );
    FD_TEST( cli_pto != LONG_MAX );
    now = cli_pto + 10000000L;
    test_votor_service_and_flush( &p->cli_ctx, cli, p->cli_stem, 0, 1, now );
    FD_TEST( FD_MCNT_GET( VOTOR, CLIENT_PKT_RETRANSMITTED_APP ) == 0UL );

    e2e_pair_fini( p );
  }

  FD_LOG_NOTICE(( "pass, test_votor_pkt_retransmitted_metric" ));
}

static void
test_votor_key_limit( void ) {
  test_metrics_reset();
  struct e2e_pair * p = &g_e2e;
  e2e_pair_init( p, 1U, 16U, 0 /* retry=0 */ );
  long now = p->now;

  contact_info_t ci = { .id_key = p->srv_ctx.id_key, .ip4 = p->srv_ip, .port = p->srv_port };
  p->cli_ctx.stem = p->cli_stem;
  quic_client_connect( &p->cli_ctx, p->cli_peer, &ci, now );
  test_votor_tx_flush( &p->cli_ctx, p->cli_stem );
  votor_quic_ep_t * srv = p->srv_ctx.quic_server;
  votor_quic_ep_t * cli = p->cli_ctx.quic_client;
  for( ulong i=0UL; i<8UL; i++ ) {
    e2e_pump_round( p, now );
    now += 30000000L;
    test_votor_service_and_flush( &p->srv_ctx, srv, p->srv_stem, 1, 1, now );
    test_votor_service_and_flush( &p->cli_ctx, cli, p->cli_stem, 1, 1, now );
  }
  fd_slow_conn_t * cc = p->cli_peer->tx_conn;
  fd_slow_conn_t * sc = p->srv_peers[ 0 ]->rx_conn[ 0 ];
  FD_TEST( cc && cc->state == FD_SLOW_CONN_STATE_ACTIVE && cc->hs_confirmed );
  FD_TEST( sc && sc->state == FD_SLOW_CONN_STATE_ACTIVE && sc->hs_confirmed );

  /* Datagram send */
  uchar dgram[ 32 ] = {0};
  cc->key_update_in_flight = 1U;
  cc->tx_key.aead_cnt      = FD_SLOW_AEAD_CONF_LIMIT - 1UL;
  FD_TEST( votor_quic_ep_send_dgram( &p->cli_ctx, cli, cc, dgram, sizeof(dgram), now ) == FD_SLOW_PN_NONE );
  FD_TEST( cc->state          == FD_SLOW_CONN_STATE_CLOSING );
  FD_TEST( cc->close_err_code == FD_SLOW_ERR_AEAD_LIMIT_REACHED );

  /* ACK timer */
  fd_slow_ack_recv( &sc->ack_rx, sc->ack_rx.largest_rx_pn + 1UL, now, 1, 25000000L );
  FD_TEST( sc->ack_rx.ack_needed == FD_SLOW_ACK_DELAYED );
  sc->key_update_in_flight = 1U;
  sc->tx_key.aead_cnt      = FD_SLOW_AEAD_CONF_LIMIT - 1UL;
  fd_slow_timer_sync( &srv->wheel, sc, NULL, srv->inflight_pool );
  now += 30000000L;
  test_votor_service_and_flush( &p->srv_ctx, srv, p->srv_stem, 0, 1, now );
  FD_TEST( sc->state          == FD_SLOW_CONN_STATE_CLOSING );
  FD_TEST( sc->close_err_code == FD_SLOW_ERR_AEAD_LIMIT_REACHED );
  FD_TEST( fd_wheel_next_deadline( &srv->wheel ) > now );

  e2e_pair_fini( p );
  FD_LOG_NOTICE(( "pass, test_votor_key_limit" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  test_metrics_reset();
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
  test_catchup_publishes_history();
  test_pruned_vote_not_sent( 1 );
  test_pruned_vote_not_sent( 0 );
  test_slow_mtls_dgram_ack_e2e();
  test_slow_security_regressions();
  test_votor_rx_rate_limit();
  test_votor_keepalive_liveness_and_mtls_protection();
  test_votor_wave3_hardening();
  test_votor_pkt_retransmitted_metric();
  test_votor_key_limit();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
