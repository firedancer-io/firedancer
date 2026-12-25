/* fuzz_votor_quic is a stateful fuzz target for the votor tile's QUIC
   receive path (backed by waltz/slow primitives).

   The input is one selector byte (which ranked voter the conn belongs
   to) followed by the raw contents of a UDP datagram (in encrypted
   form).  A custom mutator temporarily removes the encryption before
   calling the generic libFuzzer mutator, so mutated inputs reach the
   frame handlers instead of failing decryption.

   The goal is to cover the whole votor QUIC receive path from raw
   packets: votor_quic_ep_rx_pkt decrypts and demuxes 1-RTT packets
   inline (and queues Long Headers for votor_quic_ep_service) into
   DATAGRAM frames, each delivered to quic_server_datagram_rx, which
   decodes the vote or cert, checks the sender/rank/ban/shred-version/
   slot gates, and admits it to the consensus pool, emitting cert/event/
   repair and ban/reconnect follow-ups.  Because a packet can coalesce
   many frames, this also drives the QUIC_DGRAM_BURST fan-out that sizes
   the pool's event arrays.  Single target, non-differential; the oracle
   is ASAN/UBSAN plus in-code asserts (FD_TEST / FD_LOG_ERR /
   FD_LOG_CRIT / pool bounds / zero connection or handshake leaks). */

#if !FD_HAS_HOSTED
#error "This target requires FD_HAS_HOSTED"
#endif

#define FD_TILE_TEST 1
#include "fd_votor_tile.c"

#include "../../util/sanitize/fd_fuzz.h"

#include <assert.h>
#include <stdlib.h>

#define FUZZ_VOTER_CNT       (4UL)
#define FUZZ_ROOT_SLOT       (0UL)
#define FUZZ_SLOTS_PER_EPOCH (32UL) /* curr epoch [0,32), next [32,64) */
#define FUZZ_CLIENT_IP4      FD_IP4_ADDR( 127, 0, 0, 2 )
#define FUZZ_SERVER_IP4      FD_IP4_ADDR( 127, 0, 0, 1 )
#define FUZZ_CLIENT_PORT     ((ushort)8000)
#define FUZZ_SERVER_PORT     ((ushort)8001)
#define FUZZ_CONN_CID        (ULONG_MAX)

#define FUZZ_SLOT_MAX  (FD_VOTOR_SLOTS_PER_WINDOW+FD_VOTOR_REWARD_SLOT_DELTA) /* smallest pool fd_votor_pool_footprint accepts */

/* Pool event-queue capacity, for the burst-bound oracle below.  Mirrors
   POOL_EVENT_MAX in fd_votor_pool.c (private there) and must stay in
   sync.  The queue counts past capacity on overflow (only the ring
   index wraps), so a pool_events_cnt above this is a real overflow of
   the burst sizing. */
#define FUZZ_POOL_EVENT_MAX                                                                            \
  ( FUZZ_SLOT_MAX                                                                                      \
  + 3UL*( (FUZZ_SLOT_MAX+FD_VOTOR_SLOTS_PER_WINDOW-1UL)/FD_VOTOR_SLOTS_PER_WINDOW + QUIC_DGRAM_BURST ) \
  +     ( (FUZZ_SLOT_MAX+FD_VOTOR_SLOTS_PER_WINDOW-1UL)/FD_VOTOR_SLOTS_PER_WINDOW + QUIC_DGRAM_BURST ) \
  + 4UL*QUIC_DGRAM_BURST )

/* Reused across inputs; heap-allocated once in LLVMFuzzerInitialize at
   the tile's production footprints so burst admission matches prod. */
static void *              slow_mem;
static void *              pool_mem;
static void *              peers_mem;
static void *              reconn_prq_mem;
static fd_epoch_info_t     epoch_info_mem[2]; /* curr, next */
static fd_votor_tile_t     g_ctx[1];
static votor_quic_ep_t *   g_slow;
static fd_slow_conn_t *    g_fuzz_conn;
static long                g_clock = 1000L*1000L*1000L*1000L;

/* votor_out sink: the cert SLOT_TOO_NEW branch publishes a repair frag. */
static uchar               votor_out_mem   [ 1UL<<16 ] __attribute__((aligned(FD_CHUNK_ALIGN)));
static uchar               votor_mcache_mem[ FD_MCACHE_FOOTPRINT( 128UL, 0UL ) ] __attribute__((aligned(FD_MCACHE_ALIGN)));
static fd_frag_meta_t *    votor_mcache;
static void *              votor_mem;   /* fd_votor_loop_t backing (built once) */

/* Dummy BLS signer for fd_votor_loop_init.  The receive path never
   signs (it only calls fd_votor_loop_advance_cert_wmark), so this is
   only here to satisfy the init signature. */
static void
fuzz_sign_vote( void *         ctx,
                fd_bls_sig_t * sig,
                uchar const *  public_key,
                uchar const *  payload,
                ulong          payload_sz ) {
  (void)ctx;
  (void)public_key;
  (void)payload;
  (void)payload_sz;
  memset( sig, 0, sizeof(fd_bls_sig_t) );
}

/* Ed25519 TLS signer so an Initial with a valid ClientHello can run the
   server handshake to CertificateVerify without a NULL sign_fn call. */
struct fuzz_ed25519_signer {
  uchar priv[ 32 ];
  uchar pub [ 32 ];
};
static struct fuzz_ed25519_signer g_tls_signer;

static void
fuzz_tls_sign( void *      ctx,
               uchar       sig[ FD_ED25519_SIG_SZ ],
               uchar const msg[ FD_TLS_CV_SIGN_SZ ] ) {
  struct fuzz_ed25519_signer const * s = ctx;
  fd_sha512_t sha[1];
  fd_ed25519_sign( sig, msg, FD_TLS_CV_SIGN_SZ, s->pub, s->priv, sha );
}

/* Zero-key crypto glue: lets a seed be written as a plaintext packet
   (marked by an all-zero GCM tag), and lets the custom mutator decrypt
   under all-zero keys, mutate plaintext frames, and re-encrypt. */

static fd_slow_key_t g_zero_key;

static ulong
guess_packet_size( uchar const * data,
                   ulong         size,
                   ulong *       pn_off ) {
  if( FD_UNLIKELY( size < 1UL ) ) return 0UL;
  uchar h0 = data[ 0 ];
  if( fd_slow_h0_hdr_form( h0 ) ) {
    switch( fd_slow_h0_long_packet_type( h0 ) ) {
    case FD_SLOW_PKT_INITIAL: {
      fd_slow_initial_pkt_t p;
      ulong rc = fd_slow_parse_initial( &p, data, size );
      if( !rc ) return 0UL;
      *pn_off = p.pktnum_off;
      return rc;
    }
    case FD_SLOW_PKT_HANDSHAKE: {
      fd_slow_handshake_pkt_t p;
      ulong rc = fd_slow_parse_handshake( &p, data, size );
      if( !rc ) return 0UL;
      *pn_off = p.pktnum_off;
      return rc;
    }
    default:
      return 0UL;
    }
  } else {
    ulong pnoff = 0UL;
    ulong rc = fd_slow_parse_1rtt( data, size, FD_SLOW_CID_SZ, &pnoff );
    if( !rc ) return 0UL;
    *pn_off = pnoff;
    return rc;
  }
}

static ulong
decrypt_packet( uchar * const data,
                ulong   const size ) {
  ulong pkt_num_pnoff = 0UL;
  ulong total_len = guess_packet_size( data, size, &pkt_num_pnoff );
  if( !total_len || total_len > size ) return 0UL;
  ulong hdr_sz = fd_slow_pkt_decrypt_hdr( data, total_len, pkt_num_pnoff, g_zero_key.hp );
  if( !hdr_sz ) return 0UL;
  uint  pkt_number_sz = (uint)fd_slow_h0_pktnum_len( data[ 0 ] ) + 1U;
  ulong pkt_number = 0UL;
  for( uint j=0U; j<pkt_number_sz; j++ ) pkt_number = ( pkt_number << 8 ) | (ulong)data[ pkt_num_pnoff + j ];
  fd_slow_key_t k = g_zero_key;
  ulong dec_sz = fd_slow_pkt_decrypt_key( data, total_len, pkt_num_pnoff, pkt_number, &k );
  if( !dec_sz ) return 0UL;
  return total_len;
}

static int
decrypt_payload( uchar * data,
                 ulong   size ) {
  if( size < FD_SLOW_TAG_SZ ) return 0;
  uint mask = 0U;
  for( ulong j=0UL; j<15UL; j++ ) mask |= data[ size - 16UL + j ];
  mask |= data[ size - 1UL ] & ~7U;
  if( !mask ) return 1;
  uchar * cur_ptr = data;
  ulong   cur_sz  = size;
  do {
    ulong sz = decrypt_packet( cur_ptr, cur_sz );
    if( !sz ) return 0;
    assert( sz <= cur_sz );
    cur_ptr += sz;
    cur_sz  -= sz;
  } while( cur_sz );
  return 1;
}

static ulong
encrypt_packet( uchar * const data,
                ulong   const size ) {
  uchar out[ FD_NET_MTU ];
  ulong pkt_num_pnoff = 0UL;
  ulong total_len = guess_packet_size( data, size, &pkt_num_pnoff );
  if( ( total_len < FD_SLOW_TAG_SZ ) |
      ( total_len > size           ) |
      ( total_len > sizeof(out)    ) )
    return size;
  ulong pkt_number_sz = ( (ulong)data[ 0 ] & 0x03UL ) + 1UL;
  ulong hdr_sz        = pkt_num_pnoff + pkt_number_sz;
  if( ( total_len          < hdr_sz              ) |
      ( total_len - hdr_sz < FD_SLOW_TAG_SZ      ) |
      ( pkt_num_pnoff + 20UL > total_len         ) )
    return size;
  ulong pkt_number = 0UL;
  for( ulong j=0UL; j<pkt_number_sz; j++ )
    pkt_number = ( pkt_number << 8 ) | (ulong)data[ pkt_num_pnoff + j ];
  fd_slow_key_t k = g_zero_key;
  ulong enc_sz = fd_slow_pkt_encrypt_key( data, total_len - FD_SLOW_TAG_SZ, out, sizeof(out), hdr_sz, pkt_number, &k );
  if( !enc_sz ) return size;
  assert( enc_sz == total_len );
  fd_memcpy( data, out, enc_sz );
  return enc_sz;
}

static void
encrypt_payload( uchar * data,
                 ulong   size ) {
  uchar * cur_ptr = data;
  ulong   cur_sz  = size;
  while( cur_sz ) {
    ulong sz = encrypt_packet( cur_ptr, cur_sz );
    assert( sz );
    assert( sz <= cur_sz );
    cur_ptr += sz;
    cur_sz  -= sz;
  }
}

/* data[0] is the sender selector, the QUIC packet starts at data+1. */
ulong
LLVMFuzzerCustomMutator( uchar * data,
                         ulong   data_sz,
                         ulong   max_sz,
                         uint    seed ) {
  int ok = data_sz>1UL && decrypt_payload( data+1, data_sz-1UL );
  data_sz = LLVMFuzzerMutate( data, data_sz, max_sz );
  if( ok && data_sz>1UL ) encrypt_payload( data+1, data_sz-1UL );
  (void)seed;
  return data_sz;
}

/* Build FUZZ_VOTER_CNT voters with real BLS keys so handle_epoch keeps
   them (it drops voters whose compressed BLS key fails to deserialize). */
static void
fuzz_build_stakes( fd_vote_stake_weight_t * out,
                   ulong                    cnt ) {
  for( ulong i=0UL; i<cnt; i++ ) {
    memset( &out[i], 0, sizeof(fd_vote_stake_weight_t) );
    out[i].stake            = 1000UL + i;
    out[i].id_key.uc  [ 0 ] = (uchar)( i + 1UL );
    out[i].vote_key.uc[ 0 ] = (uchar)( i + 0x80UL );
    fd_bls_sec_t sec;
    memset( &sec, (int)( i*7UL + 1UL ), FD_BLS_SEC_SZ );
    fd_bls_pub_t pub;
    fd_bls_sec_to_pub( &sec, &pub );
    fd_bls_pub_compress( &pub, out[i].bls_key );
  }
}

int
LLVMFuzzerInitialize( int *    pargc,
                      char *** pargv ) {
  putenv( "FD_LOG_BACKTRACE=0" );
  setenv( "FD_LOG_PATH", "", 0 );
  fd_boot( pargc, pargv );
  atexit( fd_halt );
# ifndef FD_DEBUG_MODE
  fd_log_level_core_set( 3 ); /* abort on ERR and above (warnings, e.g. ban_peer, are expected) */
# endif

  /* Initialize all-zero raw AEAD + HP keys */
  memset( &g_zero_key, 0, sizeof(g_zero_key) );

  ulong fp = votor_quic_ep_footprint( &quic_server_limits, 1 );
  FD_TEST( fp );
  slow_mem = aligned_alloc( votor_quic_ep_align(), fd_ulong_align_up( fp, votor_quic_ep_align() ) );
  fp = fd_votor_pool_footprint( FUZZ_SLOT_MAX, QUIC_DGRAM_BURST );
  FD_TEST( fp );
  pool_mem = aligned_alloc( fd_votor_pool_align(), fd_ulong_align_up( fp, fd_votor_pool_align() ) );
  votor_mem = aligned_alloc( fd_votor_loop_align(), fd_ulong_align_up( fd_votor_loop_footprint( FUZZ_SLOT_MAX ), fd_votor_loop_align() ) );
  peers_mem = aligned_alloc( peers_align(), fd_ulong_align_up( peers_footprint( PEERS_LG_SLOT_CNT ), peers_align() ) );
  reconn_prq_mem = aligned_alloc( reconn_prq_align(), fd_ulong_align_up( reconn_prq_footprint( RECONN_MAX ), reconn_prq_align() ) );
  FD_TEST( slow_mem );
  FD_TEST( pool_mem );
  FD_TEST( votor_mem );
  FD_TEST( peers_mem );
  FD_TEST( reconn_prq_mem );

  /* Rank the voters once, the way the tile does: two epoch messages
     through handle_epoch on a scratch tile, whose epoch infos every
     input then starts from. */
  static fd_votor_tile_t epoch_ctx[1];
  static uchar           mleaders_mem[ FD_MULTI_EPOCH_LEADERS_FOOTPRINT ] __attribute__((aligned(FD_MULTI_EPOCH_LEADERS_ALIGN)));
  static uchar           epoch_msg_mem[ FD_EPOCH_INFO_MSG_HEADER_SZ+FUZZ_VOTER_CNT*sizeof(fd_vote_stake_weight_t) ] __attribute__((aligned(8)));
  void * contact_infos_mem = aligned_alloc( contact_infos_align(), fd_ulong_align_up( contact_infos_footprint( CONTACT_INFOS_LG_SLOT_CNT ), contact_infos_align() ) );
  FD_TEST( contact_infos_mem );
  epoch_ctx->peers            = peers_join( peers_new( peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
  epoch_ctx->contact_infos    = contact_infos_join( contact_infos_new( contact_infos_mem, CONTACT_INFOS_LG_SLOT_CNT, 42UL ) );
  epoch_ctx->mleaders         = fd_multi_epoch_leaders_join( fd_multi_epoch_leaders_new( mleaders_mem ) );
  epoch_ctx->pool             = fd_votor_pool_join( fd_votor_pool_new( pool_mem, FUZZ_SLOT_MAX, QUIC_DGRAM_BURST, 42UL ) );
  epoch_ctx->votor            = fd_votor_loop_join( fd_votor_loop_new( votor_mem, FUZZ_SLOT_MAX, 42UL ) );
  epoch_ctx->next_epoch_slot  = ULONG_MAX;
  epoch_ctx->next_leader_slot = ULONG_MAX;
  FD_TEST( epoch_ctx->peers );
  FD_TEST( epoch_ctx->contact_infos );
  FD_TEST( epoch_ctx->mleaders );
  FD_TEST( epoch_ctx->pool );
  FD_TEST( epoch_ctx->votor );
  fd_epoch_info_msg_t * epoch_msg = fd_type_pun( epoch_msg_mem );
  for( ulong epoch=0UL; epoch<2UL; epoch++ ) {
    *epoch_msg = (fd_epoch_info_msg_t){ .epoch = epoch, .staked_vote_cnt = FUZZ_VOTER_CNT, .start_slot = FUZZ_ROOT_SLOT+epoch*FUZZ_SLOTS_PER_EPOCH, .slot_cnt = FUZZ_SLOTS_PER_EPOCH, .ns_per_slot = 400000000UL };
    epoch_msg->features.geo_aware_leader_schedule = FD_FEATURE_DISABLED;
    fuzz_build_stakes( fd_epoch_info_msg_stake_weights( epoch_msg ), FUZZ_VOTER_CNT );
    handle_epoch( epoch_ctx, epoch_msg );
  }
  epoch_info_mem[0] = *epoch_ctx->curr_epoch_info;
  epoch_info_mem[1] = *epoch_ctx->next_epoch_info;
  free( contact_infos_mem );
  votor_mcache = fd_mcache_join( fd_mcache_new( votor_mcache_mem, 128UL, 0UL, 0UL ) );
  FD_TEST( votor_mcache );

  /* Build the QUIC server once; rebuilding its large footprint
     per input dominated runtime.  Per input we only reset pool/peers/ctx
     and create/free one conn on this persistent instance. */
  memset( g_tls_signer.priv, 0x77, sizeof(g_tls_signer.priv) );
  fd_sha512_t sha[1];
  fd_ed25519_public_from_private( g_tls_signer.pub, g_tls_signer.priv, sha );

  uchar fuzz_seed[ 32 ] = { 0x0F, 0x22, 0x33, 0x44 };
  fd_tls_sign_t signer = { .ctx = &g_tls_signer, .sign_fn = fuzz_tls_sign };
  g_slow = votor_quic_ep_init(
      slow_mem, &quic_server_limits, 1 /* is_server */, 0 /* retry_enabled */,
      signer, g_tls_signer.pub, fuzz_seed, 1 /* tx_discard */, g_clock );
  FD_TEST( g_slow );
  return 0;
}

/* Drain pool events as after_credit does, so ParentReady advances the
   vote lookahead bound. */
static void
fuzz_drain( fd_votor_tile_t * ctx ) {
  fd_votor_pool_event_t ev;
  while( fd_votor_pool_poll_pool_event( ctx->pool, &ev ) ) {
    if( ev.kind==FD_VOTOR_POOL_EVENT_PARENT_READY )
      ctx->highest_parent_ready_slot = fd_ulong_max( ctx->highest_parent_ready_slot, ev.parent_ready.slot );
  }
  fd_block_id_t repair;
  while( fd_votor_pool_poll_repair_event( ctx->pool, &repair ) ) {
    /* drain */
  }
}

/* (Re)build the tile ctx and a fresh pool/peers for one input, leaving
   an established server conn whose context is a ranked voter's identity
   (so the receive path's peers_query resolves a sender). */
static void
fuzz_ctx_reset( uint sender_sel ) {
  fd_votor_tile_t * ctx = g_ctx;
  memset( ctx, 0, sizeof(fd_votor_tile_t) );
  fd_clock_tile_init( ctx->clock );
  fd_clock_tile_set( ctx->clock, g_clock );

  /* Our identity is not one of the voters, so votes are never self-votes. */
  memset( ctx->id_key.uc, 0xEE, sizeof(fd_pubkey_t) );

  /* The same voters in curr and next epoch.  The tile only sets init
     once the next epoch is known, so both are always present. */
  ctx->curr_epoch_info = &epoch_info_mem[0];
  ctx->next_epoch_info = &epoch_info_mem[1];
  ctx->curr_epoch_slot = FUZZ_ROOT_SLOT;
  ctx->next_epoch_slot = FUZZ_ROOT_SLOT+FUZZ_SLOTS_PER_EPOCH;
  ctx->epoch_slot_cnt  = FUZZ_SLOTS_PER_EPOCH;
  FD_TEST( ctx->curr_epoch_info->validator_cnt );

  /* Peers: one per ranked voter, as handle_epoch inserts them. */
  ctx->peers = peers_join( peers_new( peers_mem, PEERS_LG_SLOT_CNT, 42UL ) );
  FD_TEST( ctx->peers );
  for( ulong rank=0UL; rank<ctx->curr_epoch_info->validator_cnt; rank++ ) {
    fd_pubkey_t id;
    memcpy( id.uc, ctx->curr_epoch_info->validators[ rank ].id_key, sizeof(fd_pubkey_t) );
    peer_t * peer = peers_insert( ctx->peers, id );
    peer->prev_rank      = USHORT_MAX;
    peer->curr_rank      = (ushort)rank;
    peer->next_rank      = (ushort)rank;
    peer->allowed_ip4    = 0U;
    peer->tx_conn        = NULL;
    memset( peer->rx_conn, 0, sizeof(peer->rx_conn) );
    peer->rl_init        = 0;
    peer->ban_ts         = 0L;
    peer->conn_ts        = 0L;
    peer->conn_backoff   = 0L;
    peer->reconn_pending = 0;
  }

  /* Pool rooted at FUZZ_ROOT_SLOT, current epoch advanced. */
  ctx->pool = fd_votor_pool_join( fd_votor_pool_new( pool_mem, FUZZ_SLOT_MAX, QUIC_DGRAM_BURST, 42UL ) );
  FD_TEST( ctx->pool );
  fd_votor_pool_from_genesis( ctx->pool, &(fd_block_id_t){ .slot = FUZZ_ROOT_SLOT } );
  fd_votor_pool_advance_epoch( ctx->pool, ctx->curr_epoch_info, USHORT_MAX, ctx->curr_epoch_slot );
  fd_votor_pool_advance_epoch( ctx->pool, ctx->next_epoch_info, USHORT_MAX, ctx->next_epoch_slot );
  fuzz_drain( ctx ); /* genesis ParentReady sets highest_parent_ready_slot */

  /* reconn_prq: ban_peer -> reconn_prq_insert needs it (a bad-rank vote
     bans the sender and schedules a reconnect). */
  ctx->reconn_prq = reconn_prq_join( reconn_prq_new( reconn_prq_mem, RECONN_MAX ) );
  FD_TEST( ctx->reconn_prq );

  ctx->shred_version = 42;
  ctx->ns_per_slot   = 400L*1000L*1000L;
  ctx->slot_max      = FUZZ_SLOT_MAX; /* cert SLOT_TOO_NEW branch looks back slot_max */
  ctx->init          = 1;
  for( ulong i=0UL; i<FD_VOTOR_SLOTS_PER_WINDOW; i++ ) ctx->reward_certs[ i ].slot = ULONG_MAX;

  /* fd_votor_loop: the cert catchup branch of the receive path calls
     fd_votor_loop_advance_cert_wmark on it. */
  ctx->votor = fd_votor_loop_join( fd_votor_loop_new( votor_mem, FUZZ_SLOT_MAX, 42UL ) );
  FD_TEST( ctx->votor );
  fd_votor_loop_init( ctx->votor, &(fd_block_id_t){ .slot = FUZZ_ROOT_SLOT }, g_clock, ctx->ns_per_slot, ctx->shred_version, fuzz_sign_vote, ctx );

  static ulong             seqs[1];
  static ulong             depths[1]       = { 128UL };
  static ulong             cr_avail[1]     = { ULONG_MAX };
  static ulong             min_cr_avail[1] = { ULONG_MAX };
  static int               reliable[1];
  static fd_frag_meta_t *  mcaches[1];
  static fd_stem_context_t stem[1];
  mcaches[0] = votor_mcache;
  *stem = (fd_stem_context_t){ .mcaches = mcaches, .seqs = seqs, .depths = depths, .cr_avail = cr_avail, .min_cr_avail = min_cr_avail, .out_reliable = reliable };
  ctx->stem             = stem;
  ctx->votor_out_mem    = votor_out_mem;
  ctx->votor_out_chunk0 = 0UL;
  ctx->votor_out_chunk  = 0UL;
  ctx->votor_out_wmark  = ( sizeof(votor_out_mem) - fd_ulong_align_up( sizeof(fd_votor_msg_t), 2UL*FD_CHUNK_SZ ) ) >> FD_CHUNK_LG_SZ;

  /* Reuse the persistent fd_slow server (built once in init). */
  ctx->quic_server = g_slow;

  /* Fabricate an established 1-RTT server conn with all-zero keys. */
  FD_TEST( g_slow->conn_free_head != FD_SLOW_IDX_NULL );
  uint idx = g_slow->conn_free_head;
  fd_slow_conn_t * conn = &g_slow->conn_pool[ idx ];
  g_slow->conn_free_head = conn->free_next;
  g_slow->conn_free_cnt--;

  fd_slow_conn_init( conn, idx, FUZZ_CONN_CID,
                     FUZZ_CLIENT_IP4, FUZZ_CLIENT_PORT,
                     FUZZ_SERVER_IP4, FUZZ_SERVER_PORT,
                     1,
                     0UL, 0UL, 0UL,
                     g_slow->max_dgram_frame_sz,
                     g_slow->idle_timeout_ns,
                     g_clock );
  fd_memset( &g_slow->meta_pool[ idx ], 0, sizeof(votor_conn_meta_t) );
  votor_rx_rl_init( &g_slow->meta_pool[ idx ].dgram_rl, VOTOR_RX_DGRAM_RL_BURST, g_clock );
  votor_rx_rl_init( &g_slow->meta_pool[ idx ].pkt_rl,   VOTOR_RX_PKT_RL_BURST,   g_clock );
  conn->peer_cid.len = (uchar)FD_SLOW_CID_SZ;
  conn->state        = FD_SLOW_CONN_STATE_ACTIVE;
  conn->hs_confirmed = 1U;
  conn->has_app_keys = 1U;
  conn->tx_key       = g_zero_key;
  conn->rx_key       = g_zero_key;
  ulong h    = fd_slow_cid_hash( &g_slow->cid_map, FUZZ_CONN_CID );
  ulong slot = h & (ulong)g_slow->cid_map.tbl_mask;
  FD_TEST( g_slow->cid_map.tbl[ slot ].idx == FD_SLOW_IDX_NULL );
  g_slow->cid_map.tbl[ slot ] = (fd_slow_cid_entry_t){ .idx = idx, .tag = (uint)( h >> 32 ) };
  conn->in_cid_map = 1U;
  g_fuzz_conn = conn;

  /* Run the tile's real conn_hs_complete with voter sender_sel as the
     authenticated client key, so conn->app_ctx, peer->rx_conn, and
     meta_pool match a real mTLS handshake. */
  ulong rank = (ulong)sender_sel % ctx->curr_epoch_info->validator_cnt;
  quic_server_conn_hs_complete( g_ctx, conn, ctx->curr_epoch_info->validators[ rank ].id_key, 1 );
  FD_TEST( conn->app_ctx );
}

/* Per-input teardown of the pool/peers.  All conns were already freed
   by the idle/drain timeout sweep in LLVMFuzzerTestOneInput; g_slow survives. */
static void
fuzz_ctx_delete( void ) {
  fd_votor_tile_t * ctx = g_ctx;
  fd_votor_pool_delete( fd_votor_pool_leave( ctx->pool ) );
  peers_delete( peers_leave( ctx->peers ) );
  reconn_prq_delete( reconn_prq_leave( ctx->reconn_prq ) );
}

int
LLVMFuzzerTestOneInput( uchar const * data,
                        ulong         size ) {
  /* data[0] selects the sender identity; the rest is the raw UDP payload. */
  ulong hdr_sz = sizeof(fd_ip4_udp_hdrs_t);
  if( FD_UNLIKELY( !size || hdr_sz + size - 1UL > FD_NET_MTU ) ) return -1;
  uchar const * udp_payload    = data + 1UL;
  ulong         udp_payload_sz = size - 1UL;

  fuzz_ctx_reset( data[ 0 ] );

  uchar pkt[ FD_NET_MTU + FD_SLOW_BUF_PAD ];
  fd_memcpy( pkt, udp_payload, udp_payload_sz );
  fd_memset( pkt + udp_payload_sz, 0, FD_SLOW_BUF_PAD );

  /* If the QUIC payload is authored as plaintext (all-zero GCM tag tail),
     re-encrypt it with the zero keys so fd_slow's real crypto decrypts it.
     Convert on a scratch copy so an encrypted packet that fails zero-key
     auth still reaches fd_slow unmodified. */
  uchar conv[ FD_NET_MTU ];
  fd_memcpy( conv, pkt, udp_payload_sz );
  if( decrypt_payload( conv, udp_payload_sz ) ) {
    encrypt_payload( conv, udp_payload_sz );
    fd_memcpy( pkt, conv, udp_payload_sz );
  }

  votor_quic_ep_rx_pkt( g_ctx, g_slow, FUZZ_CLIENT_IP4, FUZZ_CLIENT_PORT, FUZZ_SERVER_IP4, FUZZ_SERVER_PORT, pkt, udp_payload_sz, g_clock );
  votor_quic_ep_service_lh( g_ctx, g_slow, g_slow->max_long_hdr_per_tick, g_clock );
  votor_quic_ep_service_timers( g_ctx, g_slow, g_clock );

  /* Burst-bound oracle: this packet's DATAGRAM frames each drive an
     fd_votor_pool add, and nothing drains the event queue mid-packet,
     so its depth is the whole QUIC_DGRAM_BURST fan-out. */
  FD_TEST( fd_votor_pool_metrics( g_ctx->pool ).pool_events_cnt<=FUZZ_POOL_EVENT_MAX );

  /* Tear down the fabricated conn (if still open) and advance the clock
     past handshake TTL and drain duration so votor_quic_ep finalizes
     every conn (including any opened by a fuzzed Initial) and releases
     all ip_guard slots. */
  if( g_fuzz_conn->state != FD_SLOW_CONN_STATE_INVALID &&
      g_fuzz_conn->state <  FD_SLOW_CONN_STATE_CLOSING ) {
    votor_quic_ep_close_conn( g_ctx, g_slow, g_fuzz_conn, 0UL, 0, g_clock );
  }
  long now = fd_clock_tile_now( g_ctx->clock );
  if( now > g_clock ) g_clock = now;
  long cleanup_span = fd_long_max( g_slow->hs_ttl_ns, FD_SLOW_MAX_DRAIN_NS );
  if( g_slow->idle_timeout_ns > cleanup_span ) cleanup_span = g_slow->idle_timeout_ns;
  g_clock += 2L * cleanup_span;
  fd_clock_tile_set( g_ctx->clock, g_clock );
  while( votor_quic_ep_next_wakeup( g_slow, 1 ) <= g_clock ) {
    votor_quic_ep_service_lh( g_ctx, g_slow, g_slow->max_long_hdr_per_tick, g_clock );
    votor_quic_ep_service_timers( g_ctx, g_slow, g_clock );
  }
  FD_TEST( g_slow->conn_free_cnt == g_slow->limits.conn_cnt );
  FD_TEST( fd_slow_ip_guard_active_cnt( g_slow->ip_guard ) == 0U );
  FD_TEST( g_slow->offlist_hs_cnt == 0U );

  fuzz_ctx_delete();
  return 0;
}
