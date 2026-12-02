/* test_rserve_tile drives rserve's request path with signed requests,
   with fd_stem_publish mocked to capture sent packets.  Covers the
   Alpenglow metadata requests end to end and the shared validation. */

#include "../../disco/topo/fd_topo.h" /* pulls in fd_stem.h so the static inline parses */

static uchar * test_out_mem;
static uchar   pub_data[ 2048 ];
static ulong   pub_sz;
static ulong   pub_cnt;

static void
test_stem_publish( ulong chunk,
                   ulong sz ) {
  FD_TEST( sz<=sizeof(pub_data) );
  fd_memcpy( pub_data, fd_chunk_to_laddr( test_out_mem, chunk ), sz );
  pub_sz = sz;
  pub_cnt++;
}

#define fd_stem_publish( stem, out_idx, sig, chunk, sz, ctl, tsorig, tspub )             \
  do { (void)(stem); (void)(out_idx); (void)(sig); (void)(ctl); (void)(tsorig);          \
       (void)(tspub); test_stem_publish( (chunk), (sz) ); } while(0)

#define FD_RSERVE_URING_WJOB_MAX (32UL)
#include "fd_rserve_tile.c"

#include <unistd.h>
#include "../../ballet/sha256/fd_sha256.h"

#define PING_MAX (16UL)
#define BLK_MAX  (4UL)

static uchar rserve_mem [ 1UL<<16 ] __attribute__((aligned(128)));
static uchar blockdb_mem[ 1UL<<20 ] __attribute__((aligned(FD_BLOCKDB_ALIGN)));
static uchar out_mem    [ 1UL<<16 ] __attribute__((aligned(FD_CHUNK_ALIGN)));
static uchar ring_mem   [ 1UL<<18 ] __attribute__((aligned(4096)));
static uchar iobuf_mem  [ FD_RSERVE_IOBUF_SZ ] __attribute__((aligned(4096)));

static uchar       client_priv[ 32 ];
static fd_pubkey_t client_pub;
static fd_pubkey_t server_pub;

static uint   const CLIENT_IP   = 0x0A000002U;
static ushort const CLIENT_PORT = 9001;

static fd_sha512_t sha[1];

static void
setup( ctx_t * ctx,
       int     with_blockdb ) {
  memset( ctx, 0, sizeof(ctx_t) );
  uchar secret[ 32 ] = {0};
  FD_TEST( fd_rserve_footprint( PING_MAX )<=sizeof(rserve_mem) );
  ctx->rserve = fd_rserve_join( fd_rserve_new( rserve_mem, PING_MAX, 1UL, secret ) );
  FD_TEST( ctx->rserve );
  if( with_blockdb ) {
    FD_TEST( fd_blockdb_footprint( BLK_MAX )<=sizeof(blockdb_mem) );
    ctx->blockdb = fd_blockdb_join( fd_blockdb_new( blockdb_mem, BLK_MAX, 2UL ) );
    FD_TEST( ctx->blockdb );
  }
  ctx->store           = NULL; /* legacy lookups miss */
  ctx->disk_fd         = -1;
  ctx->ring->ioring_fd = -1;
  rserve_uring_pools_init( ctx, iobuf_mem );
  ctx->max_shreds_per_block = FD_SHRED_BLK_MAX;
  ctx->identity_public_key  = server_pub;
  fd_sha512_new( ctx->sha512 );

  test_out_mem        = out_mem;
  ctx->net_out_idx    = 0U;
  ctx->net_out_mem    = (fd_wksp_t *)out_mem;
  ctx->net_out_chunk0 = 0UL;
  ctx->net_out_wmark  = (sizeof(out_mem)>>FD_CHUNK_LG_SZ)-(2048UL>>FD_CHUNK_LG_SZ)-1UL;
  ctx->net_out_chunk  = 0UL;
  fd_ip4_udp_hdr_init( ctx->serve_hdr, FD_RSERVE_MAX_PACKET_SIZE, 0, 8700 );
  pub_cnt = 0UL;
}

/* ping_cache_add marks the client as having completed a ping, as
   handle_pong does. */

static void
ping_cache_add( ctx_t * ctx ) {
  fd_rserve_t * rserve = ctx->rserve;
  ping_cache_entry_t * entry = ping_pool_ele_acquire( rserve->ping_pool );
  memset( &entry->key, 0, sizeof(ping_cache_key_t) );
  entry->key.pubkey = client_pub;
  entry->key.ip4    = CLIENT_IP;
  entry->key.port   = CLIENT_PORT;
  entry->timestamp  = (ulong)fd_log_wallclock();
  ping_map_ele_insert( rserve->ping_map, entry, rserve->ping_pool );
  ping_dlist_ele_push_tail( rserve->ping_dlist, entry, rserve->ping_pool );
}

/* The client's requests are serialized into req, signed, and return
   their wire size. */

static uchar                  req[ FD_REPAIR_SER_MAX ];
static fd_ed25519_sig_t const sig_null;

static ulong
sign( ulong sz ) {
  uchar preimage[ FD_REPAIR_SIG_SER_MAX ];
  ulong preimage_sz = fd_repair_req_sig_ser( req, sz, preimage );
  fd_ed25519_sign( req+sizeof(uint), preimage, preimage_sz, client_pub.uc, client_priv, sha );
  return sz;
}

static ulong
window_index( ulong ts, uint nonce, ulong slot, ulong shred_idx ) {
  return sign( fd_repair_req_window_index_ser( &(fd_repair_shred_t){ .slot = slot, .shred_idx = shred_idx }, sig_null, &client_pub, &server_pub, ts, nonce, req ) );
}

static ulong
highest_window_index( ulong ts, uint nonce, ulong slot, ulong shred_idx ) {
  return sign( fd_repair_req_highest_window_index_ser( &(fd_repair_highest_shred_t){ .slot = slot, .shred_idx = shred_idx }, sig_null, &client_pub, &server_pub, ts, nonce, req ) );
}

static ulong
orphan( ulong ts, uint nonce, ulong slot ) {
  return sign( fd_repair_req_orphan_ser( &(fd_repair_orphan_t){ .slot = slot }, sig_null, &client_pub, &server_pub, ts, nonce, req ) );
}

static ulong
parent_and_fec_set_count( fd_pubkey_t const * to, ulong ts, uint nonce, ulong slot, fd_hash_t const * block_id ) {
  return sign( fd_repair_req_parent_and_fec_set_count_ser( &(fd_repair_parent_fec_set_count_t){ .slot = slot, .block_id = *block_id }, sig_null, &client_pub, to, ts, nonce, req ) );
}

static ulong
fec_set_root( ulong ts, uint nonce, ulong slot, fd_hash_t const * block_id, uint fec_set_idx ) {
  return sign( fd_repair_req_fec_set_root_ser( &(fd_repair_fec_set_root_t){ .slot = slot, .block_id = *block_id, .fec_set_idx = fec_set_idx }, sig_null, &client_pub, &server_pub, ts, nonce, req ) );
}

static ulong
window_index_for_block_id( ulong ts, uint nonce, ulong slot, fd_hash_t const * block_id, uint shred_idx ) {
  return sign( fd_repair_req_window_index_for_block_id_ser( &(fd_repair_shred_for_block_id_t){ .slot = slot, .shred_idx = shred_idx, .block_id = *block_id }, sig_null, &client_pub, &server_pub, ts, nonce, req ) );
}

static void
drain_uring( ctx_t * ctx ) {
  if( ctx->ring->ioring_fd>=0 && ctx->cur_wjob_idx!=UINT_MAX ) {
    rserve_flush_cur_wjob( ctx, 1 );
  }
  for(;;) {
    int charge = 0;
    int poll_in = 1;
    before_credit( ctx, NULL, &charge );
    if( ctx->ring->ioring_fd>=0 && (rserve_sq_pending( ctx->ring->sq ) || ctx->uring_inflight) ) {
      rserve_uring_submit( ctx, ctx->uring_inflight ? 1U : 0U );
      rserve_reap_cqes( ctx );
    }
    after_credit( ctx, NULL, &poll_in, &charge );
    if( !ctx->uring_inflight && !ctx->rbusy_cnt && ctx->rd_done_head==ctx->rd_done_tail &&
        (ctx->ring->ioring_fd<0 || !rserve_sq_pending( ctx->ring->sq )) ) break;
  }
}

/* request sends payload to rserve from the client address and returns
   the response payload size, or 0 if nothing was sent. */

static ulong
request( ctx_t *       ctx,
         uchar const * payload,
         ulong         payload_sz ) {
  fd_ip4_hdr_t ip4[1] = {{ .saddr = CLIENT_IP, .daddr = 0x0A000001U }};
  fd_udp_hdr_t udp[1] = {{ .net_sport = CLIENT_PORT }};
  ulong before = pub_cnt;
  handle_net_request( ctx, NULL, payload, payload_sz, udp, ip4 );
  drain_uring( ctx );
  if( pub_cnt==before ) return 0UL;
  FD_TEST( pub_cnt==before+1UL );
  FD_TEST( pub_sz>sizeof(fd_ip4_udp_hdrs_t) );
  return pub_sz-sizeof(fd_ip4_udp_hdrs_t);
}

static uchar const *
response( void ) {
  return pub_data+sizeof(fd_ip4_udp_hdrs_t);
}

/* A 3 FEC set block whose block id is computed independently. */

#define FEC_CNT (3U)
static ulong     blk_slot   = 500UL;
static ulong     blk_parent = 499UL;
static fd_hash_t blk_parent_id;
static fd_hash_t blk_id;
static uchar     blk_roots[ FEC_CNT ][ FD_SHRED_MERKLE_NODE_SZ ];

static void
make_block( void ) {
  memset( blk_parent_id.uc, 0x55, sizeof(fd_hash_t) );
  static uchar tree_mem[ FD_BMTREE_COMMIT_FOOTPRINT( 0UL ) ] __attribute__((aligned(FD_BMTREE_COMMIT_ALIGN)));
  fd_bmtree_commit_t * tree = fd_bmtree_commit_init( tree_mem, FD_SHRED_MERKLE_NODE_SZ, FD_BMTREE_LONG_PREFIX_SZ, 0UL );
  fd_bmtree_node_t leaf[1];
  for( uint k=0U; k<FEC_CNT; k++ ) {
    memset( leaf->hash, (int)(0xA0+k), sizeof(leaf->hash) );
    memcpy( blk_roots[ k ], leaf->hash, FD_SHRED_MERKLE_NODE_SZ );
    fd_bmtree_commit_append( tree, leaf, 1UL );
  }
  uint cnt = FEC_CNT;
  fd_sha256_t s[1];
  fd_sha256_init  ( s );
  fd_sha256_append( s, &blk_parent,        sizeof(ulong)     );
  fd_sha256_append( s, blk_parent_id.uc,   sizeof(fd_hash_t) );
  fd_sha256_append( s, &cnt,               sizeof(uint)      );
  fd_sha256_fini  ( s, leaf->hash );
  fd_bmtree_commit_append( tree, leaf, 1UL );
  memcpy( blk_id.uc, fd_bmtree_commit_fini( tree ), sizeof(fd_hash_t) );
}

static ulong
now_ms( void ) {
  return (ulong)FD_NANOSEC_TO_MILLI( fd_log_wallclock() );
}

static void
test_meta_requests( void ) {
  static ctx_t ctx[1];
  setup( ctx, 1 );
  ping_cache_add( ctx );
  FD_TEST( fd_blockdb_insert( ctx->blockdb, blk_slot, &blk_id, blk_parent, &blk_parent_id, FEC_CNT, (uchar const *)blk_roots ) );

  uint      fec_set_cnt;
  ulong     parent_slot;
  fd_hash_t parent_block_id;
  uchar     root[ FD_SHRED_MERKLE_NODE_SZ ];
  uchar     proof[ FD_REPAIR_PROOF_MAX ];
  ulong     proof_sz;
  uint      nonce;

  /* ParentAndFecSetCount */
  ulong sz = request( ctx, req, parent_and_fec_set_count( &server_pub, now_ms(), 7U, blk_slot, &blk_id ) );
  FD_TEST( sz );
  FD_TEST( fd_repair_res_parent_fec_set_count_de( response(), sz, &fec_set_cnt, &parent_slot, &parent_block_id, proof, &proof_sz, &nonce )==sz );
  FD_TEST( nonce==7U );
  FD_TEST( fec_set_cnt==FEC_CNT );
  FD_TEST( parent_slot==blk_parent );
  FD_TEST( fd_hash_eq( &parent_block_id, &blk_parent_id ) );
  FD_TEST( !fd_repair_res_parent_fec_set_count_verify( fec_set_cnt, parent_slot, &parent_block_id, proof, proof_sz, &blk_id ) );
  FD_TEST( ctx->metrics->sent_pkt_types[ FD_METRICS_ENUM_REPAIR_RESPONSE_TYPE_V_PARENT_FEC_SET_COUNT_IDX ]==1UL );
  FD_TEST( ctx->metrics->received_request_count[ FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_PARENT_FEC_SET_COUNT_IDX ]==1UL );

  /* FecSetRoot for every FEC set */
  for( uint k=0U; k<FEC_CNT; k++ ) {
    sz = request( ctx, req, fec_set_root( now_ms(), 100U+k, blk_slot, &blk_id, k*FD_FEC_SHRED_CNT ) );
    FD_TEST( sz );
    FD_TEST( fd_repair_res_fec_set_root_de( response(), sz, root, proof, &proof_sz, &nonce )==sz );
    FD_TEST( nonce==100U+k );
    FD_TEST( !memcmp( root, blk_roots[ k ], FD_SHRED_MERKLE_NODE_SZ ) );
    FD_TEST( !fd_repair_res_fec_set_root_verify( root, proof, proof_sz, &blk_id, k*FD_FEC_SHRED_CNT, FEC_CNT ) );
  }
  FD_TEST( ctx->metrics->sent_pkt_types[ FD_METRICS_ENUM_REPAIR_RESPONSE_TYPE_V_FEC_SET_ROOT_IDX ]==FEC_CNT );

  /* Unaligned and out of range FEC set indices are rejected */
  FD_TEST( !request( ctx, req, fec_set_root( now_ms(), 1U, blk_slot, &blk_id, FD_FEC_SHRED_CNT+1U ) ) );
  FD_TEST( !request( ctx, req, fec_set_root( now_ms(), 1U, blk_slot, &blk_id, FEC_CNT*FD_FEC_SHRED_CNT ) ) );
  FD_TEST( ctx->metrics->dropped[ FD_METRICS_ENUM_REQUEST_DROP_REASON_V_FEC_SET_INDEX_INVALID_IDX ]==2UL );

  /* Unknown blocks miss: other block id, or right block id in another slot */
  fd_hash_t other = blk_id; other.uc[ 5 ] ^= 1;
  FD_TEST( !request( ctx, req, parent_and_fec_set_count( &server_pub, now_ms(), 1U, blk_slot, &other ) ) );
  FD_TEST( !request( ctx, req, fec_set_root( now_ms(), 1U, blk_slot+1UL, &blk_id, 0U ) ) );
  FD_TEST( ctx->metrics->unanswered[ FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_PARENT_FEC_SET_COUNT_IDX ]==1UL );
  FD_TEST( ctx->metrics->unanswered[ FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_FEC_SET_ROOT_IDX        ]==1UL );

  /* Tampered after signing */
  sz = fec_set_root( now_ms(), 1U, blk_slot, &blk_id, 0U );
  FD_STORE( uint, req+sz-sizeof(uint), FD_FEC_SHRED_CNT );
  FD_TEST( !request( ctx, req, sz ) );
  FD_TEST( ctx->metrics->dropped[ FD_METRICS_ENUM_REQUEST_DROP_REASON_V_SIGNATURE_FAILED_IDX ]==1UL );

  /* Addressed to someone else */
  fd_pubkey_t someone = server_pub; someone.uc[ 0 ] ^= 1;
  FD_TEST( !request( ctx, req, parent_and_fec_set_count( &someone, now_ms(), 1U, blk_slot, &blk_id ) ) );
  FD_TEST( ctx->metrics->dropped[ FD_METRICS_ENUM_REQUEST_DROP_REASON_V_WRONG_RECIPIENT_IDX ]==1UL );

  /* Wrong size */
  sz = parent_and_fec_set_count( &server_pub, now_ms(), 1U, blk_slot, &blk_id );
  FD_TEST( !request( ctx, req, sz-1UL ) );
  FD_TEST( ctx->metrics->received_malformed_count[ FD_METRICS_ENUM_REQUEST_MALFORMED_REASON_V_WRONG_SIZE_IDX ]==1UL );

  /* Stale timestamp */
  FD_TEST( !request( ctx, req, parent_and_fec_set_count( &server_pub, now_ms()-FD_RSERVE_SIGNED_REPAIR_WINDOW-1000UL, 1U, blk_slot, &blk_id ) ) );
  FD_TEST( ctx->metrics->dropped[ FD_METRICS_ENUM_REQUEST_DROP_REASON_V_TIMESTAMP_SKEW_IDX ]==1UL );

  FD_LOG_NOTICE(( "pass: test_meta_requests" ));
}

/* Legacy requests still pass signature verification with the
   generalized signable size, then miss in the (absent) store. */

static void
test_legacy_sigverify( void ) {
  static ctx_t ctx[1];
  setup( ctx, 1 );
  ping_cache_add( ctx );

  FD_TEST( !request( ctx, req, window_index        ( now_ms(), 1U, 10UL, 3UL ) ) );
  FD_TEST( !request( ctx, req, highest_window_index( now_ms(), 1U, 10UL, 3UL ) ) );
  FD_TEST( !request( ctx, req, orphan              ( now_ms(), 1U, 10UL      ) ) );

  FD_TEST( ctx->metrics->dropped[ FD_METRICS_ENUM_REQUEST_DROP_REASON_V_SIGNATURE_FAILED_IDX ]==0UL );
  FD_TEST( ctx->metrics->disk_read[ FD_METRICS_ENUM_DISK_READ_RESULT_V_MISS_IDX ]==3UL );
  FD_LOG_NOTICE(( "pass: test_legacy_sigverify" ));
}

/* Without a blockdb, block id requests are dropped as unknown before
   any signature work. */

static void
test_no_blockdb( void ) {
  static ctx_t ctx[1];
  setup( ctx, 0 );
  ping_cache_add( ctx );

  FD_TEST( !request( ctx, req, parent_and_fec_set_count ( &server_pub, now_ms(), 1U, blk_slot, &blk_id ) ) );
  FD_TEST( !request( ctx, req, fec_set_root             ( now_ms(), 1U, blk_slot, &blk_id, 0U ) ) );
  FD_TEST( !request( ctx, req, window_index_for_block_id( now_ms(), 1U, blk_slot, &blk_id, 0U ) ) );
  FD_TEST( ctx->metrics->received_malformed_count[ FD_METRICS_ENUM_REQUEST_MALFORMED_REASON_V_UNKNOWN_TAG_IDX ]==3UL );
  FD_LOG_NOTICE(( "pass: test_no_blockdb" ));
}

/* ShredForBlockId against a real store.  An alternate version of shred
   33 is stored first, so it owns (slot,idx) and legacy requests serve
   it, while ShredForBlockId serves the block's own version. */

#define TEST_STORE_PATH "/tmp/test_rserve_tile_store.db"

static fd_shred_t *
make_shred( uchar buf[ FD_SHRED_MAX_SZ ],
            ulong slot,
            uint  idx,
            uchar marker ) {
  fd_memset( buf, 0, FD_SHRED_MAX_SZ );
  fd_shred_t * shred = fd_type_pun( buf );
  shred->variant   = fd_shred_variant( FD_SHRED_TYPE_LEGACY_DATA, 0 );
  shred->slot      = slot;
  shred->idx       = idx;
  shred->data.size = (ushort)(FD_SHRED_DATA_HEADER_SZ+1UL);
  buf[ FD_SHRED_DATA_HEADER_SZ ] = marker;
  return shred;
}

/* insert stores shred under a root whose first FD_SHRED_MERKLE_NODE_SZ
   bytes are root20. */

static void
insert( ctx_t *       ctx,
        fd_shred_t *  shred,
        uchar const * root20 ) {
  fd_hash_t root;
  memset( root.uc, 0x77, sizeof(fd_hash_t) );
  memcpy( root.uc, root20, FD_SHRED_MERKLE_NODE_SZ );
  rserve_shred_insert( ctx, shred, &root );
}

/* check_shred checks a response of sz bytes is shred (slot, idx) with
   marker, followed by nonce. */

static void
check_shred( ulong sz,
             ulong slot,
             uint  idx,
             uchar marker,
             uint  nonce ) {
  uchar const * res = response();
  fd_shred_t const * shred = fd_type_pun_const( res );
  FD_TEST( sz==fd_shred_sz( shred )+sizeof(uint) );
  FD_TEST( shred->slot==slot && shred->idx==idx && res[ FD_SHRED_DATA_HEADER_SZ ]==marker );
  FD_TEST( FD_LOAD( uint, res+sz-sizeof(uint) )==nonce );
}

static void
test_shred_for_block_id( fd_wksp_t * wksp ) {
  static ctx_t ctx[1];
  setup( ctx, 1 );
  ping_cache_add( ctx );
  FD_TEST( fd_blockdb_insert( ctx->blockdb, blk_slot, &blk_id, blk_parent, &blk_parent_id, FEC_CNT, (uchar const *)blk_roots ) );

  ulong  footprint = fd_store_footprint( 8UL, 31840UL, 1UL, 0UL, 0UL, 1UL );
  void * store_mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), footprint, 1UL );
  FD_TEST( store_mem );
  ctx->store = fd_store_join( fd_store_new( store_mem, 8UL, 31840UL, 1UL, 0UL, 0UL, FD_SHRED_BLK_MAX, 42UL, 1UL ) );
  FD_TEST( ctx->store );
  ctx->store->disk_max_shreds = 16UL;
  ctx->disk_fd = fd_store_file_create( TEST_STORE_PATH, ctx->store->wire_off, ctx->store->disk_max_shreds );
  FD_TEST( ctx->disk_fd>=0 );
  FD_TEST( fd_io_uring_shmem_footprint( FD_RSERVE_URING_SQ_DEPTH, FD_RSERVE_URING_CQ_DEPTH )<=sizeof(ring_mem) );
  rserve_uring_setup( ctx, ring_mem, iobuf_mem );
  rserve_uring_pools_init( ctx, iobuf_mem );

  uchar buf[ FD_SHRED_MAX_SZ ];
  uchar alt_root[ FD_SHRED_MERKLE_NODE_SZ ];
  memset( alt_root, 0xEE, sizeof(alt_root) );
  insert( ctx, make_shred( buf, blk_slot, 33U, 0xEEU ), alt_root );
  insert( ctx, make_shred( buf, blk_slot,  0U, 0x00U ), blk_roots[ 0 ] );
  insert( ctx, make_shred( buf, blk_slot, 33U, 0x21U ), blk_roots[ 1 ] );
  insert( ctx, make_shred( buf, blk_slot, 95U, 0x5FU ), blk_roots[ 2 ] );
  /* Leave the write batch unflushed and verify a BUSY read flushes it
     urgently and does not exhaust retries before the write completes. */
  fd_ip4_hdr_t ip4_busy[1] = {{ .saddr = CLIENT_IP, .daddr = 0x0A000001U }};
  fd_udp_hdr_t udp_busy[1] = {{ .net_sport = CLIENT_PORT }};
  ulong sz0 = window_index_for_block_id( now_ms(), 200U, blk_slot, &blk_id, 0U );
  handle_net_request( ctx, NULL, req, sz0, udp_busy, ip4_busy );
  FD_TEST( ctx->cur_wjob_idx==UINT_MAX && ctx->wjob_inflight==1U );
  FD_TEST( ctx->uring_urgent_submit && ctx->rbusy_cnt==1U );
  for( uint i=0U; i<20U; i++ ) {
    FD_TEST( !rserve_maybe_retry_busy_reads( ctx, fd_tickcount() ) );
  }
  FD_TEST( ctx->rbusy_cnt==1U && ctx->metrics->disk_read[ FD_METRICS_ENUM_DISK_READ_RESULT_V_BUSY_IDX ]==0UL );
  FD_TEST( prevent_park( ctx ) || next_deadline( ctx )!=LONG_MAX );
  drain_uring( ctx );
  FD_TEST( pub_cnt==1UL );
  check_shred( pub_sz-sizeof(fd_ip4_udp_hdrs_t), blk_slot, 0U, 0x00U, 200U );

  /* Remaining FEC sets' shreds are served by root */
  uint const idxs   [ 2 ] = { 33U, 95U };
  uchar const marks [ 2 ] = { 0x21U, 0x5FU };
  for( ulong i=0UL; i<2UL; i++ ) {
    ulong sz = request( ctx, req, window_index_for_block_id( now_ms(), 201U+(uint)i, blk_slot, &blk_id, idxs[ i ] ) );
    FD_TEST( sz );
    check_shred( sz, blk_slot, idxs[ i ], marks[ i ], 201U+(uint)i );
  }
  FD_TEST( ctx->metrics->sent_pkt_types        [ FD_METRICS_ENUM_REPAIR_RESPONSE_TYPE_V_WINDOW_INDEX_FOR_BLOCK_ID_IDX ]==3UL );
  FD_TEST( ctx->metrics->received_request_count[ FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_WINDOW_INDEX_FOR_BLOCK_ID_IDX  ]==3UL );

  /* The legacy request gets the alternate version */
  ulong sz = request( ctx, req, window_index( now_ms(), 9U, blk_slot, 33UL ) );
  FD_TEST( sz );
  check_shred( sz, blk_slot, 33U, 0xEEU, 9U );

  /* A shred of the block that isn't stored misses */
  ulong read_miss = ctx->metrics->disk_read[ FD_METRICS_ENUM_DISK_READ_RESULT_V_MISS_IDX ];
  FD_TEST( !request( ctx, req, window_index_for_block_id( now_ms(), 1U, blk_slot, &blk_id, 1U ) ) );
  FD_TEST( ctx->metrics->disk_read[ FD_METRICS_ENUM_DISK_READ_RESULT_V_MISS_IDX ]==read_miss+1UL );

  /* An unknown block misses */
  fd_hash_t other = blk_id; other.uc[ 3 ] ^= 1;
  FD_TEST( !request( ctx, req, window_index_for_block_id( now_ms(), 1U, blk_slot, &other, 0U ) ) );
  FD_TEST( ctx->metrics->unanswered[ FD_METRICS_ENUM_REPAIR_REQUEST_TYPE_V_WINDOW_INDEX_FOR_BLOCK_ID_IDX ]==2UL );

  /* Past the end of the block */
  FD_TEST( !request( ctx, req, window_index_for_block_id( now_ms(), 1U, blk_slot, &blk_id, FEC_CNT*FD_FEC_SHRED_CNT ) ) );
  FD_TEST( ctx->metrics->dropped[ FD_METRICS_ENUM_REQUEST_DROP_REASON_V_SHRED_INDEX_INVALID_IDX ]==1UL );

  /* Tampered after signing */
  sz = window_index_for_block_id( now_ms(), 1U, blk_slot, &blk_id, 0U );
  FD_STORE( uint, req+FD_REPAIR_HEADER_SER_SZ+sizeof(ulong), 95U );
  FD_TEST( !request( ctx, req, sz ) );
  FD_TEST( ctx->metrics->dropped[ FD_METRICS_ENUM_REQUEST_DROP_REASON_V_SIGNATURE_FAILED_IDX ]==1UL );

  /* Wrong size */
  sz = window_index_for_block_id( now_ms(), 1U, blk_slot, &blk_id, 0U );
  FD_TEST( !request( ctx, req, sz-1UL ) );
  FD_TEST( ctx->metrics->received_malformed_count[ FD_METRICS_ENUM_REQUEST_MALFORMED_REASON_V_WRONG_SIZE_IDX ]==1UL );

  /* Exercise async multi-hop ORPHAN walk through io_uring. */
  for( ulong s=600UL; s<=602UL; s++ ) {
    fd_shred_t * sh = make_shred( buf, s, 7U, (uchar)(s-600UL+0x40U) );
    sh->data.parent_off = (ushort)(s==600UL ? 0U : 1U);
    sh->data.flags      = FD_SHRED_DATA_FLAG_SLOT_COMPLETE;
    uchar r20[ FD_SHRED_MERKLE_NODE_SZ ];
    memset( r20, (int)(s & 0xFFUL), sizeof(r20) );
    insert( ctx, sh, r20 );
  }
  drain_uring( ctx );
  FD_TEST( ctx->metrics->disk_inserted==7UL );

  fd_ip4_hdr_t ip4[1] = {{ .saddr = CLIENT_IP, .daddr = 0x0A000001U }};
  fd_udp_hdr_t udp[1] = {{ .net_sport = CLIENT_PORT }};
  ulong before_orphan = pub_cnt;
  handle_net_request( ctx, NULL, req, orphan( now_ms(), 333U, 602UL ), udp, ip4 );
  drain_uring( ctx );
  FD_TEST( pub_cnt==before_orphan+3UL );
  check_shred( pub_sz-sizeof(fd_ip4_udp_hdrs_t), 600UL, 7U, 0x40U, 333U );

  fd_io_uring_fini( ctx->ring );
  close( ctx->disk_fd );
  FD_TEST( !unlink( TEST_STORE_PATH ) );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( ctx->store ) ) );
  FD_LOG_NOTICE(( "pass: test_shred_for_block_id" ));
}

static void
test_uring_burst_writes( fd_wksp_t * wksp ) {
  static ctx_t ctx[1];
  setup( ctx, 0 );

  ulong const max_shreds = 4096UL;
  ulong  footprint = fd_store_footprint( 8UL, 31840UL, 1UL, 0UL, 0UL, 1UL );
  void * store_mem = fd_wksp_alloc_laddr( wksp, fd_store_align(), footprint, 1UL );
  FD_TEST( store_mem );
  ctx->store = fd_store_join( fd_store_new( store_mem, 8UL, 31840UL, 1UL, 0UL, 0UL, FD_SHRED_BLK_MAX, 43UL, 1UL ) );
  FD_TEST( ctx->store );
  ctx->store->disk_max_shreds = max_shreds;
  ctx->disk_fd = fd_store_file_create( TEST_STORE_PATH, ctx->store->wire_off, ctx->store->disk_max_shreds );
  FD_TEST( ctx->disk_fd>=0 );
  FD_TEST( fd_io_uring_shmem_footprint( FD_RSERVE_URING_SQ_DEPTH, FD_RSERVE_URING_CQ_DEPTH )<=sizeof(ring_mem) );
  rserve_uring_setup( ctx, ring_mem, iobuf_mem );
  rserve_uring_pools_init( ctx, iobuf_mem );

  uchar buf[ FD_SHRED_MAX_SZ ];
  ulong const total = 2048UL;
  for( ulong i=0UL; i<total; i++ ) {
    uchar r20[ FD_SHRED_MERKLE_NODE_SZ ];
    memset( r20, 0, sizeof(r20) );
    FD_STORE( ulong, r20, i+1UL );
    insert( ctx, make_shred( buf, 700UL + (i>>6), (uint)(i & 63UL), (uchar)(i & 0xFFUL) ), r20 );
  }
  drain_uring( ctx );
  FD_TEST( ctx->metrics->disk_write_failed==0UL );
  FD_TEST( ctx->metrics->disk_inserted==total );

  fd_io_uring_fini( ctx->ring );
  close( ctx->disk_fd );
  FD_TEST( !unlink( TEST_STORE_PATH ) );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( ctx->store ) ) );
  FD_LOG_NOTICE(( "pass: test_uring_burst_writes" ));
}

static fd_store_fec_t *
insert_fec_payload( fd_store_t *     store,
                    fd_store_map_t * map,
                    int              disk_fd,
                    ulong            id,
                    uchar            marker,
                    ulong            sz ) {
  uint    data_idx;
  uchar * data = fd_store_fec_data_reserve( store, disk_fd, &data_idx, NULL );
  FD_TEST( data );
  fd_memset( data, marker, sz );
  ushort           shred_sz[ FD_FEC_SHRED_CNT ] = { (ushort)sz };
  fd_hash_t        mr  = { .ul = { 0x900UL + id } };
  fd_store_fec_t * fec = NULL;
  FD_TEST( !fd_store_insert( store, map, &mr, 100UL + id, 0UL, data_idx, (uint)sz, shred_sz, &fec ) && fec );
  return fec;
}

static void
test_uring_fec_spills( fd_wksp_t * wksp ) {
  static ctx_t ctx[1];
  setup( ctx, 0 );

  ulong const fec_max      = 8UL;
  ulong const fec_data_max = 128UL;
  ulong const cache_bytes  = 4UL * fd_store_payload_slot_sz( fec_data_max );
  ulong       footprint    = fd_store_footprint( fec_max, fec_data_max, 1UL, cache_bytes, 0UL, 1UL );
  void *      store_mem    = fd_wksp_alloc_laddr( wksp, fd_store_align(), footprint, 1UL );
  FD_TEST( store_mem );
  ctx->store = fd_store_join( fd_store_new( store_mem, fec_max, fec_data_max, 1UL, cache_bytes, 0UL, FD_SHRED_BLK_MAX, 44UL, 1UL ) );
  FD_TEST( ctx->store );
  ctx->store->disk_max_shreds = 16UL;
  ctx->disk_fd = fd_store_file_create( TEST_STORE_PATH, ctx->store->wire_off, ctx->store->disk_max_shreds );
  FD_TEST( ctx->disk_fd>=0 );
  FD_TEST( fd_io_uring_shmem_footprint( FD_RSERVE_URING_SQ_DEPTH, FD_RSERVE_URING_CQ_DEPTH )<=sizeof(ring_mem) );
  rserve_uring_setup( ctx, ring_mem, iobuf_mem );
  rserve_uring_pools_init( ctx, iobuf_mem );

  fd_store_map_t map[1];
  FD_TEST( fd_store_map_ljoin( ctx->store, map ) );

  /* Fill all 4 RAM cache slots so before_credit spills 2 victims via io_uring. */
  fd_store_fec_t * fecs[ 6 ];
  for( ulong i=0UL; i<4UL; i++ ) {
    fecs[ i ] = insert_fec_payload( ctx->store, map, ctx->disk_fd, i, (uchar)(0x10U + i), fec_data_max );
  }
  FD_TEST( ctx->store->cache_free_cnt==0UL );

  int charge = 0;
  before_credit( ctx, NULL, &charge );
  FD_TEST( charge );
  drain_uring( ctx );
  FD_TEST( ctx->store->cache_free_cnt==2UL );
  FD_TEST( ctx->store->cache_spilling_cnt==0U );
  FD_TEST( !ctx->store->cache_preevict_active );
  FD_TEST( ctx->spill_free_cnt==FD_RSERVE_URING_SPILL_MAX );
  FD_TEST( ctx->metrics->fec_preevict_write_cnt==2UL );
  FD_TEST( ctx->metrics->fec_preevict_write_bytes==2UL*fec_data_max );
  FD_TEST( fecs[ 0 ]->data_state==FD_STORE_FEC_DATA_DISK );
  FD_TEST( fecs[ 1 ]->data_state==FD_STORE_FEC_DATA_DISK );

  for( ulong i=0UL; i<2UL; i++ ) {
    fd_store_fec_data_view_t view[1];
    FD_TEST( !fd_store_fec_data_view( ctx->store, ctx->disk_fd, fecs[ i ], view ) );
    FD_TEST( fecs[ i ]->data_sz==fec_data_max );
    for( ulong b=0UL; b<fec_data_max; b++ ) FD_TEST( view->data[ b ]==(uchar)(0x10U + i) );
    fd_store_fec_data_view_release( ctx->store, view );
  }

  /* Refill cache, stage a spill SQE for fecs[2], pin fecs[2] before
     completion, and verify drain_uring keeps fecs[2] in RAM while
     spilling replacements to reach target. */
  fecs[ 4 ] = insert_fec_payload( ctx->store, map, ctx->disk_fd, 4UL, 0x14U, fec_data_max );
  fecs[ 5 ] = insert_fec_payload( ctx->store, map, ctx->disk_fd, 5UL, 0x15U, fec_data_max );
  FD_TEST( ctx->store->cache_free_cnt==0UL );

  uint sidx = ctx->spill_free[ --ctx->spill_free_cnt ];
  rserve_spill_job_t * sjob = &ctx->spill_jobs[ sidx ];
  FD_TEST( fd_store_fec_spill_prep( ctx->store, &sjob->op )==1 );
  sjob->written_bytes = 0U;
  rserve_submit_spill_sqe( ctx, sidx );
  FD_TEST( fecs[ 2 ]->data_state==FD_STORE_FEC_DATA_SPILLING );
  FD_TEST( ctx->store->cache_spilling_cnt==1U );

  fd_store_fec_data_view_t pinned[1];
  FD_TEST( !fd_store_fec_data_view( ctx->store, ctx->disk_fd, fecs[ 2 ], pinned ) );
  FD_TEST( pinned->data[ 0 ]==0x12U );

  do {
    drain_uring( ctx );
  } while( ctx->store->cache_preevict_active );
  FD_TEST( fecs[ 2 ]->data_state==FD_STORE_FEC_DATA_RAM_READY );
  FD_TEST( fecs[ 3 ]->data_state==FD_STORE_FEC_DATA_DISK );
  FD_TEST( fecs[ 4 ]->data_state==FD_STORE_FEC_DATA_DISK );
  FD_TEST( ctx->store->cache_free_cnt==2UL );
  FD_TEST( ctx->store->cache_spilling_cnt==0U );
  FD_TEST( !ctx->store->cache_preevict_active );
  FD_TEST( ctx->spill_free_cnt==FD_RSERVE_URING_SPILL_MAX );
  FD_TEST( ctx->metrics->fec_preevict_write_cnt==5UL );
  FD_TEST( ctx->metrics->fec_preevict_write_bytes==5UL*fec_data_max );
  fd_store_fec_data_view_release( ctx->store, pinned );

  for( ulong i=3UL; i<=4UL; i++ ) {
    fd_store_fec_data_view_t view[1];
    FD_TEST( !fd_store_fec_data_view( ctx->store, ctx->disk_fd, fecs[ i ], view ) );
    FD_TEST( fecs[ i ]->data_sz==fec_data_max );
    for( ulong b=0UL; b<fec_data_max; b++ ) FD_TEST( view->data[ b ]==(uchar)(0x10U + i) );
    fd_store_fec_data_view_release( ctx->store, view );
  }

  fd_io_uring_fini( ctx->ring );
  close( ctx->disk_fd );
  FD_TEST( !unlink( TEST_STORE_PATH ) );
  fd_wksp_free_laddr( fd_store_delete( fd_store_leave( ctx->store ) ) );
  FD_LOG_NOTICE(( "pass: test_uring_fec_spills" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  fd_sha512_new( sha );
  for( ulong i=0UL; i<32UL; i++ ) client_priv[ i ] = (uchar)(i+1UL);
  fd_ed25519_public_from_private( client_pub.uc, client_priv, sha );
  memset( server_pub.uc, 0x99, sizeof(fd_pubkey_t) );

  char const * _page_sz = fd_env_strip_cmdline_cstr ( &argc, &argv, "--page-sz",  NULL, "gigantic"               );
  ulong        page_cnt = fd_env_strip_cmdline_ulong( &argc, &argv, "--page-cnt", NULL, 1UL                      );
  ulong        numa_idx = fd_env_strip_cmdline_ulong( &argc, &argv, "--numa-idx", NULL, fd_shmem_numa_idx( 0UL ) );
  fd_wksp_t * wksp = fd_wksp_new_anonymous( fd_cstr_to_shmem_page_sz( _page_sz ), page_cnt, fd_shmem_cpu_idx( numa_idx ), "wksp", 0UL );
  FD_TEST( wksp );

  make_block();
  test_meta_requests     ();
  test_legacy_sigverify  ();
  test_no_blockdb        ();
  test_shred_for_block_id( wksp );
  test_uring_burst_writes( wksp );
  test_uring_fec_spills  ( wksp );

  fd_wksp_delete_anonymous( wksp );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
