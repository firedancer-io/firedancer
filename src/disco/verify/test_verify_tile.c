/* test_verify_tile.c injects mock inputs into the verify tile.
   Uses libc malloc instead of wksp alloc for better memory sanitization
   check accuracy. */

#define FD_TILE_TEST
#include "fd_verify_tile.c"
#include "../topo/fd_topob.h"
#include "../quic/fd_tpu.h"
#include "../../ballet/hex/fd_hex.h"
#include <stdlib.h>
#include <unistd.h>

#define TCACHE_DEPTH (128UL)

static void
test_seccomp( void ) {
  int   out_fds[2];
  ulong nfds = populate_allowed_fds( NULL, NULL, 2UL, out_fds );
  FD_TEST( nfds>=1 && nfds<=2 );
  FD_TEST( out_fds[0]==STDERR_FILENO );
  if( nfds==2 ) FD_TEST( out_fds[1]==fd_log_private_logfile_fd() );

  struct sock_filter filter[ 32 ];
  populate_allowed_seccomp( NULL, NULL, 32UL, filter );
}

#define TEST_ALLOC_MAX (64UL)
static void * test_allocs[ TEST_ALLOC_MAX ];
static ulong  test_alloc_cnt;

static void *
test_malloc( ulong align, ulong sz ) {
  FD_TEST( test_alloc_cnt<TEST_ALLOC_MAX );
  void * p = aligned_alloc( align, sz );
  FD_TEST( p );
  test_allocs[ test_alloc_cnt ] = p;
  test_alloc_cnt++;
  return p;
}

static void
test_free_all( void ) {
  while( test_alloc_cnt ) free( test_allocs[ --test_alloc_cnt ] );
}

static void
mock_link_create( fd_topo_t *  topo,
                  char const * name ) {
#define LINK_DEPTH (16UL)
  fd_topo_link_t * link = fd_topob_link( topo, name, "wksp", LINK_DEPTH, 0UL, 0UL );
  ulong data_sz = fd_dcache_req_data_sz( sizeof(fd_tpu_msg_t), LINK_DEPTH, 1UL, 1 );
  link->mcache  = fd_mcache_join( fd_mcache_new( test_malloc( fd_mcache_align(), fd_mcache_footprint( LINK_DEPTH, 0UL ) ), LINK_DEPTH, 0UL, 0UL ) );
  link->dcache  = fd_dcache_join( fd_dcache_new( test_malloc( fd_dcache_align(), fd_dcache_footprint( data_sz, 0UL ) ), data_sz, 0UL ) );
}

static fd_topo_t *
mock_topo_create( void ) {
  fd_topo_t * topo = fd_topob_new( test_malloc( alignof(fd_topo_t), sizeof(fd_topo_t) ), "verify-test" );

  fd_topo_wksp_t * wksp = fd_topob_wksp( topo, "wksp" );
  wksp->wksp = NULL;

  fd_topo_tile_t * verify = fd_topob_tile( topo, "verify", "wksp", "wksp", 0UL, 0, 0, 0 );
  verify->verify.tcache_depth = TCACHE_DEPTH;

  fd_verify_ctx_t * ctx = test_malloc( scratch_align(), scratch_footprint( verify ) );
  topo->objs[ verify->tile_obj_id ].offset = (ulong)ctx;

  mock_link_create( topo, "quic_verify"  );
  mock_link_create( topo, "bundle_verif" );

  /* Declare link ins in opposite order than IN_KIND_* to check for in
     idx confusion */
#define IN_IDX_BUNDLE 0
#define IN_IDX_QUIC   1
  fd_topob_tile_in( topo, "verify", 0UL, "wksp", "bundle_verif", 0UL, 0, 1 );
  fd_topob_tile_in( topo, "verify", 0UL, "wksp", "quic_verify",  0UL, 0, 1 );

#define OUT_DEPTH (16UL)
#define OUT_BURST (FD_VERIFY_BATCH_TXN_MAX) /* STEM_BURST */
  fd_topo_link_t * out = fd_topob_link( topo, "verify_dedup", "wksp", OUT_DEPTH, FD_TPU_PARSED_MTU, OUT_BURST );
  ulong out_data_sz = fd_dcache_req_data_sz( FD_TPU_PARSED_MTU, OUT_DEPTH, OUT_BURST, 1 );
  out->mcache = fd_mcache_join( fd_mcache_new( test_malloc( fd_mcache_align(), fd_mcache_footprint( OUT_DEPTH, 0UL ) ), OUT_DEPTH, 0UL, 0UL ) );
  out->dcache = fd_dcache_join( fd_dcache_new( test_malloc( fd_dcache_align(), fd_dcache_footprint( out_data_sz, 0UL ) ), out_data_sz, 0UL ) );
  fd_topob_tile_out( topo, "verify", 0UL, "verify_dedup", 0UL );

  return topo;
}

static void
test_load_balance( void ) {
  test_free_all();
  fd_topo_t *       topo = mock_topo_create();
  fd_topo_tile_t *  tile = &topo->tiles[ fd_topo_find_tile( topo, "verify", 0UL ) ];
  privileged_init( topo, tile );
  unprivileged_init( topo, tile );
  fd_verify_ctx_t * ctx  = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  /* Tile should accept all traffic if it's the only tile */
  ctx->round_robin_idx = 0UL;
  ctx->round_robin_cnt = 1UL;
  FD_TEST( before_frag( ctx, IN_IDX_BUNDLE, 0UL, 0UL )==0 );
  FD_TEST( before_frag( ctx, IN_IDX_BUNDLE, 1UL, 0UL )==0 );
  FD_TEST( before_frag( ctx, IN_IDX_BUNDLE, 0UL, 1UL )==0 );
  FD_TEST( before_frag( ctx, IN_IDX_BUNDLE, 1UL, 1UL )==0 );
  FD_TEST( before_frag( ctx, IN_IDX_QUIC,   0UL, 0UL )==0 );
  FD_TEST( before_frag( ctx, IN_IDX_QUIC,   1UL, 0UL )==0 );

  /* Tile 0 should accept all bundle traffic */
  ctx->round_robin_idx = 0UL;
  ctx->round_robin_cnt = 4UL;
  FD_TEST( before_frag( ctx, IN_IDX_BUNDLE, 0UL, 1UL )==0 );
  FD_TEST( before_frag( ctx, IN_IDX_BUNDLE, 1UL, 1UL )==0 );

  /* Tile 0 should load balance other traffic */
  FD_TEST( before_frag( ctx, IN_IDX_BUNDLE, 0UL, 0UL )==0 );
  FD_TEST( before_frag( ctx, IN_IDX_BUNDLE, 1UL, 0UL )==1 );
  FD_TEST( before_frag( ctx, IN_IDX_BUNDLE, 2UL, 0UL )==1 );
  FD_TEST( before_frag( ctx, IN_IDX_QUIC,   0UL, 0UL )==0 );
  FD_TEST( before_frag( ctx, IN_IDX_QUIC,   1UL, 0UL )==1 );
  FD_TEST( before_frag( ctx, IN_IDX_QUIC,   2UL, 0UL )==1 );
}

/* Batching tests: transactions go through the frag callbacks as the
   stem would run them, and the published frags are read back. */

#define KEY_CNT (FD_TXN_SIG_MAX)
static uchar         test_private_key[ KEY_CNT ][ 32 ];
static uchar         test_public_key [ KEY_CNT ][ 32 ];
static fd_sha512_t   test_sha_mem[1];
static fd_sha512_t * test_sha;
static ulong         test_nonce;

/* A legacy transaction with sig_cnt signers and one instruction carrying
   data_sz bytes of data, unique through a fresh nonce in its blockhash.
   Signature bad_sig (ULONG_MAX for none) is corrupted.  Returns the
   payload size. */
static ulong
txn_build( uchar * out,
           ulong   sig_cnt,
           ulong   data_sz,
           ulong   bad_sig ) {
  ulong nonce = ++test_nonce;
  ulong i = 0UL;
  out[ i++ ] = (uchar)sig_cnt;
  ulong sig_off = i;  i += 64UL*sig_cnt;
  ulong msg_off = i;
  out[ i++ ] = (uchar)sig_cnt;      /* signed */
  out[ i++ ] = 0;                   /* read-only signed */
  out[ i++ ] = 1;                   /* read-only unsigned: the program */
  out[ i++ ] = (uchar)(sig_cnt+1UL);
  for( ulong j=0UL; j<sig_cnt; j++ ) { memcpy( out+i, test_public_key[ j ], 32UL ); i += 32UL; }
  memset( out+i, 0xaa, 32UL );      i += 32UL;
  memset( out+i, 0, 32UL );  FD_STORE( ulong, out+i, nonce );  i += 32UL;
  out[ i++ ] = 1;                   /* instruction count */
  out[ i++ ] = (uchar)sig_cnt;      /* program id */
  out[ i++ ] = 0;                   /* account count */
  if( data_sz<0x80UL ) {
    out[ i++ ] = (uchar)data_sz;
  } else {
    out[ i++ ] = (uchar)((data_sz&0x7fUL)|0x80UL);
    out[ i++ ] = (uchar)(data_sz>>7);
  }
  memset( out+i, (int)(uchar)nonce, data_sz );  i += data_sz;
  for( ulong j=0UL; j<sig_cnt; j++ ) {
    fd_ed25519_sign( out+sig_off+64UL*j, out+msg_off, i-msg_off, test_public_key[ j ], test_private_key[ j ], test_sha );
  }
  if( bad_sig<sig_cnt ) out[ sig_off+64UL*bad_sig ] ^= 1;
  return i;
}

typedef struct {
  fd_verify_ctx_t *  ctx;
  fd_stem_context_t  stem[1];
  fd_frag_meta_t *   out_mcache;
  fd_topo_link_t *   in_link[ 4 ];
  ulong              in_seq[ 4 ];
} test_env_t;

static fd_frag_meta_t *  test_out_mcaches[1];
static ulong             test_out_seqs[1];
static ulong             test_out_depths[1];
static ulong             test_cr_avail[1];
static ulong             test_min_cr_avail;
static int               test_out_reliable[1];
static fd_stem_tile_in_t test_stem_in[ 4 ];

static void
test_env_init( test_env_t * env ) {
  test_free_all();
  memset( env, 0, sizeof(test_env_t) );
  fd_topo_t *      topo = mock_topo_create();
  fd_topo_tile_t * tile = &topo->tiles[ fd_topo_find_tile( topo, "verify", 0UL ) ];
  privileged_init( topo, tile );
  unprivileged_init( topo, tile );
  fd_verify_ctx_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  env->ctx = ctx;

  /* The batching tests below collect full batches whatever group the
     verifier of this build wants */
  FD_TEST( ctx->batch.sig_max==FD_ED25519_VERIFIER_GROUP );
  ctx->batch.sig_max = FD_VERIFY_BATCH_SIG_MAX;

  /* Out chunks are counted from the out dcache so they fit a frag */
  fd_topo_link_t * out = &topo->links[ tile->out_link_id[ 0 ] ];
  ctx->out_mem    = (fd_wksp_t *)out->dcache;
  ctx->out[ 0 ].chunk0 = fd_dcache_compact_chunk0( ctx->out_mem, out->dcache );
  ctx->out[ 0 ].wmark  = fd_dcache_compact_wmark ( ctx->out_mem, out->dcache, out->mtu );
  ctx->out[ 0 ].chunk  = ctx->out[ 0 ].chunk0;
  env->out_mcache = out->mcache;

  for( ulong i=0UL; i<tile->in_cnt; i++ ) {
    env->in_link[ i ] = &topo->links[ tile->in_link_id[ i ] ];
    test_stem_in[ i ] = (fd_stem_tile_in_t){
      .mcache = env->in_link[ i ]->mcache,
      .depth  = (uint)env->in_link[ i ]->depth,
      .idx    = (uint)i,
      .seq    = 0UL,
    };
  }

  test_out_mcaches[0]  = out->mcache;
  test_out_seqs[0]     = 0UL;
  test_out_depths[0]   = OUT_DEPTH;
  test_cr_avail[0]     = ULONG_MAX;
  test_min_cr_avail    = ULONG_MAX;
  test_out_reliable[0] = 0;
  *env->stem = (fd_stem_context_t){
    .mcaches             = test_out_mcaches,
    .seqs                = test_out_seqs,
    .depths              = test_out_depths,
    .cr_avail            = test_cr_avail,
    .min_cr_avail        = &test_min_cr_avail,
    .cr_decrement_amount = 1U,
    .caught_up           = 1,
    .out_reliable        = test_out_reliable,
    .in                  = test_stem_in,
  };
}

static ulong
pub_cnt( test_env_t const * env ) {
  return env->stem->seqs[0];
}

/* Runs a transaction through the tile from input in_idx */
static void
feed( test_env_t *  env,
      ulong         in_idx,
      uchar const * payload,
      ulong         payload_sz,
      ulong         bundle_id ) {
  fd_verify_ctx_t * ctx = env->ctx;
  fd_txn_m_t * m = (fd_txn_m_t *)env->in_link[ in_idx ]->dcache;
  memset( m, 0, sizeof(fd_txn_m_t) );
  m->payload_sz               = (ushort)payload_sz;
  m->block_engine.bundle_id   = bundle_id;
  memcpy( fd_txn_m_payload( m ), payload, payload_sz );

  ulong seq   = env->in_seq[ in_idx ]++;
  ulong sig   = !!bundle_id;
  ulong chunk = fd_laddr_to_chunk( ctx->in[ in_idx ].mem, m );
  ulong sz    = sizeof(fd_txn_m_t)+payload_sz;
  FD_TEST( !before_frag( ctx, in_idx, seq, sig ) );
  during_frag( ctx, in_idx, seq, sig, chunk, sz, 0UL );
  after_frag( ctx, in_idx, seq, sig, sz, 0UL, 0UL, env->stem );
  test_stem_in[ in_idx ].seq = env->in_seq[ in_idx ];
}

/* The out frag of sequence number seq carries the parsed payload */
static void
check_frag( test_env_t const * env,
            ulong              seq,
            uchar const *      payload,
            ulong              payload_sz ) {
  fd_frag_meta_t const * meta = env->out_mcache + fd_mcache_line_idx( seq, OUT_DEPTH );
  FD_TEST( meta->seq==seq );
  fd_txn_m_t const * m = fd_chunk_to_laddr_const( env->ctx->out_mem, meta->chunk );
  FD_TEST( m->payload_sz==payload_sz );
  FD_TEST( !memcmp( fd_txn_m_payload_const( m ), payload, payload_sz ) );
  FD_TEST( m->txn_t_sz );
  FD_TEST( fd_txn_m_txn_t_const( m )->signature_cnt==payload[ 0 ] );
  FD_TEST( meta->sz==fd_txn_m_realized_footprint( m, 1, 0 ) );
}

static ulong
result_cnt( test_env_t const * env,
            ulong              idx ) {
  return env->ctx->metrics.verify_tile_result[ idx ];
}

#define RES_SUCCESS   FD_METRICS_ENUM_VERIFY_RESULT_V_SUCCESS_IDX
#define RES_SIGFAIL   FD_METRICS_ENUM_VERIFY_RESULT_V_SIGNATURE_FAILED_IDX
#define RES_DUP       FD_METRICS_ENUM_VERIFY_RESULT_V_DUPLICATE_IDX
#define RES_PARSEFAIL FD_METRICS_ENUM_VERIFY_RESULT_V_PARSE_FAILED_IDX
#define RES_PEERFAIL  FD_METRICS_ENUM_VERIFY_RESULT_V_BUNDLE_PEER_FAILED_IDX

/* A batch is held until it has FD_VERIFY_BATCH_SIG_MAX signatures, then
   published in arrival order */
static void
test_batch_full( void ) {
  test_env_t env[1]; test_env_init( env );
  static uchar txn[ FD_VERIFY_BATCH_TXN_MAX ][ FD_TPU_MTU ];
  ulong        txn_sz[ FD_VERIFY_BATCH_TXN_MAX ];
  for( ulong i=0UL; i<FD_VERIFY_BATCH_TXN_MAX; i++ ) {
    txn_sz[ i ] = txn_build( txn[ i ], 1UL, 16UL*i, ULONG_MAX );
    feed( env, IN_IDX_QUIC, txn[ i ], txn_sz[ i ], 0UL );
    FD_TEST( pub_cnt( env )==(i+1UL<FD_VERIFY_BATCH_TXN_MAX ? 0UL : FD_VERIFY_BATCH_TXN_MAX) );
  }
  for( ulong i=0UL; i<FD_VERIFY_BATCH_TXN_MAX; i++ ) check_frag( env, i, txn[ i ], txn_sz[ i ] );
  FD_TEST( result_cnt( env, RES_SUCCESS )==FD_VERIFY_BATCH_TXN_MAX );
  FD_TEST( !env->ctx->batch.txn_cnt );
}

/* A partial batch is flushed by after_credit once the stem is caught
   up, and held while it is not */
static void
test_idle_flush( void ) {
  test_env_t env[1]; test_env_init( env );
  env->stem->caught_up = 0;
  uchar txn[ FD_TPU_MTU ];
  ulong txn_sz = txn_build( txn, 1UL, 0UL, ULONG_MAX );
  feed( env, IN_IDX_QUIC, txn, txn_sz, 0UL );
  FD_TEST( !pub_cnt( env ) );

  int charge_busy = 0;
  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  FD_TEST( !pub_cnt( env ) && !charge_busy );

  env->stem->caught_up = 1;
  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  FD_TEST( pub_cnt( env )==1UL && charge_busy );
  check_frag( env, 0UL, txn, txn_sz );

  charge_busy = 0;
  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  FD_TEST( pub_cnt( env )==1UL && !charge_busy );
}

/* A pending fragment holds the batch only up to the age bound */
static void
test_age_flush( void ) {
  test_env_t env[1]; test_env_init( env );
  env->stem->caught_up = 0;
  uchar txn[ FD_TPU_MTU ];
  ulong txn_sz = txn_build( txn, 1UL, 0UL, ULONG_MAX );
  feed( env, IN_IDX_QUIC, txn, txn_sz, 0UL );
  int charge_busy = 0;
  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  FD_TEST( !pub_cnt( env ) && !charge_busy );

  env->stem->now = env->ctx->batch.txn[ 0 ].enq_tick+env->ctx->batch.max_age_ticks;
  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  FD_TEST( pub_cnt( env )==1UL && charge_busy );
  check_frag( env, 0UL, txn, txn_sz );
}

/* A fragment rejected before it is queued does not flush the batch */
static void
test_rejected_frag_hold( void ) {
  test_env_t env[1]; test_env_init( env );
  static uchar a[ FD_TPU_MTU ], b[ FD_TPU_MTU ], bad[ 64 ];
  ulong a_sz = txn_build( a, 1UL, 0UL, ULONG_MAX );
  ulong b_sz = txn_build( b, 1UL, 0UL, ULONG_MAX );
  memset( bad, 0xff, sizeof(bad) );

  feed( env, IN_IDX_QUIC, a, a_sz, 0UL );
  int charge_busy = 0;
  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  FD_TEST( pub_cnt( env )==1UL );

  feed( env, IN_IDX_QUIC, b, b_sz, 0UL );
  feed( env, IN_IDX_QUIC, bad, sizeof(bad), 0UL );
  FD_TEST( pub_cnt( env )==1UL && env->ctx->batch.txn_cnt==1UL );
  FD_TEST( result_cnt( env, RES_PARSEFAIL )==1UL );
  feed( env, IN_IDX_QUIC, a, a_sz, 0UL );
  FD_TEST( pub_cnt( env )==1UL && env->ctx->batch.txn_cnt==1UL );
  FD_TEST( result_cnt( env, RES_DUP )==1UL );

  charge_busy = 0;
  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  FD_TEST( pub_cnt( env )==2UL && !env->ctx->batch.txn_cnt && charge_busy );
  check_frag( env, 0UL, a, a_sz );
  check_frag( env, 1UL, b, b_sz );
  FD_TEST( result_cnt( env, RES_SUCCESS )==2UL );
}

/* Within one batch: invalid signatures are dropped, a duplicate is
   published once, and the published ones are contiguous */
static void
test_batch_mixed( void ) {
  test_env_t env[1]; test_env_init( env );
  static uchar a[ FD_TPU_MTU ], b[ FD_TPU_MTU ], c[ FD_TPU_MTU ], d[ FD_TPU_MTU ];
  ulong a_sz = txn_build( a, 1UL, 100UL, ULONG_MAX );
  ulong b_sz = txn_build( b, 1UL, 100UL, 0UL       );
  ulong c_sz = txn_build( c, 3UL, 200UL, ULONG_MAX );
  ulong d_sz = txn_build( d, 2UL,  50UL, 1UL       );
  feed( env, IN_IDX_QUIC, a, a_sz, 0UL );
  feed( env, IN_IDX_QUIC, b, b_sz, 0UL );
  feed( env, IN_IDX_QUIC, c, c_sz, 0UL );
  feed( env, IN_IDX_QUIC, a, a_sz, 0UL );
  FD_TEST( !pub_cnt( env ) );
  feed( env, IN_IDX_QUIC, d, d_sz, 0UL ); /* the eighth signature */
  FD_TEST( pub_cnt( env )==2UL );
  check_frag( env, 0UL, a, a_sz );
  check_frag( env, 1UL, c, c_sz );
  fd_frag_meta_t const * f0 = env->out_mcache + fd_mcache_line_idx( 0UL, OUT_DEPTH );
  fd_frag_meta_t const * f1 = env->out_mcache + fd_mcache_line_idx( 1UL, OUT_DEPTH );
  FD_TEST( f1->chunk==fd_dcache_compact_next( f0->chunk, f0->sz, env->ctx->out[ 0 ].chunk0, env->ctx->out[ 0 ].wmark ) );
  FD_TEST( env->ctx->out[ 0 ].chunk==fd_dcache_compact_next( f1->chunk, f1->sz, env->ctx->out[ 0 ].chunk0, env->ctx->out[ 0 ].wmark ) );
  FD_TEST( result_cnt( env, RES_SUCCESS )==2UL );
  FD_TEST( result_cnt( env, RES_SIGFAIL )==2UL );
  FD_TEST( result_cnt( env, RES_DUP     )==1UL );

  /* a published transaction is a duplicate before it is queued */
  feed( env, IN_IDX_QUIC, a, a_sz, 0UL );
  FD_TEST( result_cnt( env, RES_DUP )==2UL && !env->ctx->batch.txn_cnt );
}

/* A transaction's signatures may span two verify calls */
#define PENDING( env ) ((env)->ctx->batch.lane_tail-(env)->ctx->batch.lane_done)
static void
test_multisig( void ) {
  test_env_t env[1]; test_env_init( env );
  static uchar a[ FD_TPU_MTU ], b[ FD_TPU_MTU ], c[ FD_TPU_MTU ], d[ FD_TPU_MTU ], e[ FD_TPU_MTU ], f[ FD_TPU_MTU ], g[ FD_TPU_MTU ];
  ulong a_sz = txn_build( a, 7UL, 0UL, ULONG_MAX );
  ulong b_sz = txn_build( b, FD_TXN_SIG_MAX, 0UL, ULONG_MAX );
  ulong c_sz = txn_build( c, 2UL, 0UL, ULONG_MAX );
  ulong d_sz = txn_build( d, FD_TXN_SIG_MAX, 0UL, 3UL );
  ulong e_sz = txn_build( e, 7UL, 0UL, ULONG_MAX );
  ulong f_sz = txn_build( f, 1UL, 0UL, ULONG_MAX );
  ulong g_sz = txn_build( g, 2UL, 0UL, ULONG_MAX );

  /* 7 wait; a 12 fills two calls: 3 of the 12 wait */
  feed( env, IN_IDX_QUIC, a, a_sz, 0UL );
  FD_TEST( !pub_cnt( env ) && PENDING( env )==7UL );
  feed( env, IN_IDX_QUIC, b, b_sz, 0UL );
  FD_TEST( pub_cnt( env )==1UL && env->ctx->batch.txn_cnt==1UL && PENDING( env )==3UL );
  check_frag( env, 0UL, a, a_sz );

  /* 3+2 wait; a 7 finishes the 12 and the 2; a 1 waits behind it */
  feed( env, IN_IDX_QUIC, c, c_sz, 0UL );
  FD_TEST( pub_cnt( env )==1UL && PENDING( env )==5UL );
  feed( env, IN_IDX_QUIC, e, e_sz, 0UL );
  FD_TEST( pub_cnt( env )==3UL && env->ctx->batch.txn_cnt==1UL && PENDING( env )==4UL );
  feed( env, IN_IDX_QUIC, f, f_sz, 0UL );
  FD_TEST( pub_cnt( env )==3UL && env->ctx->batch.txn_cnt==2UL && PENDING( env )==5UL );
  check_frag( env, 1UL, b, b_sz );
  check_frag( env, 2UL, c, c_sz );

  /* a failing 12 waits on its last 3 until a flush drops it */
  feed( env, IN_IDX_QUIC, g, g_sz, 0UL );
  FD_TEST( pub_cnt( env )==3UL && PENDING( env )==7UL );
  feed( env, IN_IDX_QUIC, d, d_sz, 0UL );
  FD_TEST( pub_cnt( env )==6UL && env->ctx->batch.txn_cnt==1UL && PENDING( env )==3UL );
  check_frag( env, 3UL, e, e_sz );
  check_frag( env, 4UL, f, f_sz );
  check_frag( env, 5UL, g, g_sz );
  int charge_busy = 0;
  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  FD_TEST( pub_cnt( env )==6UL && !env->ctx->batch.txn_cnt && charge_busy );
  FD_TEST( result_cnt( env, RES_SUCCESS )==6UL && result_cnt( env, RES_SIGFAIL )==1UL );
}

/* Bundle transactions are queued like the others, exempt from dedup,
   and published in arrival order over the rejected ones */
static void
test_bundle_order( void ) {
  test_env_t env[1]; test_env_init( env );
  static uchar v1[ FD_TPU_MTU ], x[ FD_TPU_MTU ], v2[ FD_TPU_MTU ], bd[ FD_TPU_MTU ];
  ulong v1_sz = txn_build( v1, 1UL, 300UL, ULONG_MAX );
  ulong x_sz  = txn_build( x,  1UL, 300UL, 0UL       );
  ulong v2_sz = txn_build( v2, 1UL, 300UL, ULONG_MAX );
  ulong bd_sz = txn_build( bd, 2UL, 300UL, ULONG_MAX );
  feed( env, IN_IDX_QUIC,   v1, v1_sz, 0UL );
  feed( env, IN_IDX_QUIC,   x,  x_sz,  0UL );
  feed( env, IN_IDX_BUNDLE, v2, v2_sz, 0UL );
  feed( env, IN_IDX_BUNDLE, bd, bd_sz, 7UL );
  feed( env, IN_IDX_BUNDLE, bd, bd_sz, 7UL ); /* not a duplicate */
  FD_TEST( !pub_cnt( env ) && env->ctx->batch.txn_cnt==5UL );
  int charge_busy = 0;
  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  FD_TEST( pub_cnt( env )==4UL && !env->ctx->bundle_failed && env->ctx->bundle_id==7UL );
  check_frag( env, 0UL, v1, v1_sz );
  check_frag( env, 1UL, v2, v2_sz );
  check_frag( env, 2UL, bd, bd_sz );
  check_frag( env, 3UL, bd, bd_sz );
  fd_txn_m_t const * m = fd_chunk_to_laddr_const( env->ctx->out_mem, (env->out_mcache + fd_mcache_line_idx( 2UL, OUT_DEPTH ))->chunk );
  FD_TEST( m->block_engine.bundle_id==7UL );
  FD_TEST( result_cnt( env, RES_SUCCESS )==4UL && result_cnt( env, RES_SIGFAIL )==1UL && !result_cnt( env, RES_DUP ) );

  /* a bundle transaction that fails drops the members after it, in the
     same batch or a later one, not the ones before it */
  static uchar y[ FD_TPU_MTU ], bd2[ FD_TPU_MTU ];
  ulong y_sz   = txn_build( y,   2UL, 10UL, 1UL       );
  ulong bd2_sz = txn_build( bd2, 1UL, 10UL, ULONG_MAX );
  feed( env, IN_IDX_BUNDLE, bd2, bd2_sz, 8UL );
  feed( env, IN_IDX_BUNDLE, y,   y_sz,   8UL );
  feed( env, IN_IDX_BUNDLE, bd2, bd2_sz, 8UL );
  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  FD_TEST( pub_cnt( env )==5UL && env->ctx->bundle_failed && env->ctx->bundle_id==8UL );
  check_frag( env, 4UL, bd2, bd2_sz );
  FD_TEST( result_cnt( env, RES_SIGFAIL )==2UL && result_cnt( env, RES_PEERFAIL )==1UL );
  /* a later member of the failed bundle is dropped without queueing */
  feed( env, IN_IDX_BUNDLE, bd2, bd2_sz, 8UL );
  FD_TEST( !env->ctx->batch.txn_cnt && result_cnt( env, RES_PEERFAIL )==2UL );
  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  FD_TEST( pub_cnt( env )==5UL && result_cnt( env, RES_PEERFAIL )==2UL );

  /* an unparsed one flushes the members queued ahead of it, then fails
     its bundle */
  static uchar v3[ FD_TPU_MTU ], bad[ 64 ];
  ulong v3_sz = txn_build( v3, 1UL, 10UL, ULONG_MAX );
  memset( bad, 0xff, sizeof(bad) );
  feed( env, IN_IDX_QUIC,   v3,  v3_sz,  0UL );
  feed( env, IN_IDX_BUNDLE, bd2, bd2_sz, 9UL );
  feed( env, IN_IDX_BUNDLE, bad, sizeof(bad), 9UL );
  FD_TEST( pub_cnt( env )==7UL && env->ctx->bundle_failed && env->ctx->bundle_id==9UL && result_cnt( env, RES_PARSEFAIL )==1UL );
  check_frag( env, 5UL, v3,  v3_sz  );
  check_frag( env, 6UL, bd2, bd2_sz );
  feed( env, IN_IDX_BUNDLE, bd2, bd2_sz, 9UL );
  feed( env, IN_IDX_BUNDLE, bad, sizeof(bad), 9UL );
  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  FD_TEST( pub_cnt( env )==7UL && result_cnt( env, RES_PEERFAIL )==4UL && result_cnt( env, RES_PARSEFAIL )==1UL );

  /* the next bundle starts clean */
  feed( env, IN_IDX_BUNDLE, bd2, bd2_sz, 10UL );
  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  FD_TEST( pub_cnt( env )==8UL && !env->ctx->bundle_failed && env->ctx->bundle_id==10UL );
  check_frag( env, 7UL, bd2, bd2_sz );
}

/* Transactions from the wire: invalid_same_1sig has the signature of
   valid_1sig over zeroed accounts, invalid_1sig_same_64bit one matching
   it in the low 64 bits only, invalid_2sigs a replaced second
   signature. */

static char * vec_valid_1sig[] = {
  "01",
  "fd5dd258de925a158adf344fede5089121bf6eceb8339cebc707d5f47ab16986803c667a12693265dcdf2d89cd5ddf5da636f6c01d2cf1e64eb662304da78f00",
  "01000104",
  "be5b54cdb01762497c7fd98bfcaaec1d2a2cad1c2bb5134857b68f0214935ebb",
  "39b50f550575dc96d25125430d6a1aa7483b458f5786ef9e7e605ead7d7b9a13",
  "62e658c293c604459865e83503e2d1987f4dc07210e3a777477ee13843fcd265",
  "0863ba8dd9c4c2fb174a05cba27e2a2cd623573d79e90b35b579fc0d00000000",
  "f270416e4022a36d79c23416f8c483693b5da245ec40d4b3049ff5ab11e7d009",
  "01",
  "030302010001",
  "00", // CloseContextState
};

static char * vec_invalid_same_1sig[] = {
  "01",
  "fd5dd258de925a158adf344fede5089121bf6eceb8339cebc707d5f47ab16986803c667a12693265dcdf2d89cd5ddf5da636f6c01d2cf1e64eb662304da78f00",
  "01000104",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "f270416e4022a36d79c23416f8c483693b5da245ec40d4b3049ff5ab11e7d009",
  "01",
  "030302010001",
  "00",
};

static char * vec_invalid_1sig_same_64bit[] = {
  "01",
  "fd5dd258de925a15000000000000000000000000b8339cebc707d5f47ab16986803c667a12693265dcdf2d89cd5ddf5da636f6c01d2cf1e64eb662304da78f00",
  "01000104",
  "be5b54cdb01762497c7fd98bfcaaec1d2a2cad1c2bb5134857b68f0214935ebb",
  "39b50f550575dc96d25125430d6a1aa7483b458f5786ef9e7e605ead7d7b9a13",
  "62e658c293c604459865e83503e2d1987f4dc07210e3a777477ee13843fcd265",
  "0863ba8dd9c4c2fb174a05cba27e2a2cd623573d79e90b35b579fc0d00000000",
  "f270416e4022a36d79c23416f8c483693b5da245ec40d4b3049ff5ab11e7d009",
  "01",
  "030302010001",
  "00", // CloseContextState
};

static char * vec_valid_2sigs[] = {
  "02",
  "50e91db2a2c889fec7f7a92cfdfc4735c20722e58cedeec048e1de80dec5937e31c46b37efea6f6cf91241b48c84d11a12aaf6864990f3ae0de975487ef7fd0c",
  "f23b8becca7c2771e45a87677c2cdaff4bfc331d2456faab48ebe893c7a879609c157380319935d8df8816a6f5c9852342bec49fc997546c1040443755e26d00",
  "02000204",
  "be5b54cdb01762497c7fd98bfcaaec1d2a2cad1c2bb5134857b68f0214935ebb",
  "0d55cec08108e1c2d7df2abe179cbd3ea581e4933d8d620f0f0730ab5c4ae244",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0863ba8dd9c4c2fb174a05cba27e2a2cd623573d79e90b35b579fc0d00000000",
  "417b7e47ddaf7b8b35ebc59dd92b26c0224bbd3b3018fff36470eaefd5e645a3",
  "02",
  "0202000134",
  "0000000030b11e0000000000a1000000000000000863ba8dd9c4c2fb174a05cba27e2a2cd623573d79e90b35b579fc0d00000000",
  "03020100c102",
  "0b", // VerifyCiphertextCommitmentEquality
  "a0d0383c8e276e1748ac744b7106b4ea8ae1de3fc3879e59a01124209f4a6c05",
  "62afc0e4f37af5a857e4223b5a4ad9244e03af05f2945224ffbac7772bcbd053",
  "2647444d6b3edeb2d4cfeedef404f203f8ad1f2d5a64530ad890bffab4861a66",
  "52461434fb059f202ef7bd99c98b52c1cd891e2e5327635cd9559a7776cb451c",
  "fa12dc19b4339808c62d57ef8ae419e51dfac6a9b0b28f8e11ee29a1dc3fcf6d",
  "9cd922081d9832ab12fbdd69fb0a01e21a0748a347e56881872d71372edf544d",
  "aa1e3e4ff64d6a95ed20c68ce3d0f08a5420ad223c9f0a3c2ab2269f13ff9a0c",
  "7f81fa6227fc794e16a42c6f45d9ca7fac9087400babaeef2e5dae1b935fc507",
  "16df6090d8845eadb2827f764b1fd880e84e7706577c8200668506280104a60e",
  "2a30d4e6de4995c74462c83e1d3e86dca53bb8b3c6b56fd769172fa4fc2a450e",
};

static char * vec_invalid_2sigs[] = {
  "02",
  "50e91db2a2c889fec7f7a92cfdfc4735c20722e58cedeec048e1de80dec5937e31c46b37efea6f6cf91241b48c84d11a12aaf6864990f3ae0de975487ef7fd0c",
  "0000000000000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  "02000204",
  "be5b54cdb01762497c7fd98bfcaaec1d2a2cad1c2bb5134857b68f0214935ebb",
  "0d55cec08108e1c2d7df2abe179cbd3ea581e4933d8d620f0f0730ab5c4ae244",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0863ba8dd9c4c2fb174a05cba27e2a2cd623573d79e90b35b579fc0d00000000",
  "417b7e47ddaf7b8b35ebc59dd92b26c0224bbd3b3018fff36470eaefd5e645a3",
  "02",
  "0202000134",
  "0000000030b11e0000000000a1000000000000000863ba8dd9c4c2fb174a05cba27e2a2cd623573d79e90b35b579fc0d00000000",
  "03020100c102",
  "0b",
  "a0d0383c8e276e1748ac744b7106b4ea8ae1de3fc3879e59a01124209f4a6c05",
  "62afc0e4f37af5a857e4223b5a4ad9244e03af05f2945224ffbac7772bcbd053",
  "2647444d6b3edeb2d4cfeedef404f203f8ad1f2d5a64530ad890bffab4861a66",
  "52461434fb059f202ef7bd99c98b52c1cd891e2e5327635cd9559a7776cb451c",
  "fa12dc19b4339808c62d57ef8ae419e51dfac6a9b0b28f8e11ee29a1dc3fcf6d",
  "9cd922081d9832ab12fbdd69fb0a01e21a0748a347e56881872d71372edf544d",
  "aa1e3e4ff64d6a95ed20c68ce3d0f08a5420ad223c9f0a3c2ab2269f13ff9a0c",
  "7f81fa6227fc794e16a42c6f45d9ca7fac9087400babaeef2e5dae1b935fc507",
  "16df6090d8845eadb2827f764b1fd880e84e7706577c8200668506280104a60e",
  "2a30d4e6de4995c74462c83e1d3e86dca53bb8b3c6b56fd769172fa4fc2a450e",
};

static ulong
vec_load( uchar * out,
          char ** hex,
          ulong   line_cnt ) {
  ulong sz = 0UL;
  for( ulong i=0UL; i<line_cnt; i++ ) {
    ulong n = strlen( hex[ i ] )/2UL;
    FD_TEST( fd_hex_decode( out+sz, hex[ i ], n )==n );
    sz += n;
  }
  return sz;
}

#define VEC_LOAD( out, vec ) vec_load( out, vec, sizeof(vec)/sizeof(vec[0]) )

/* Feeds one transaction, flushes, and returns its result metric */
static ulong
feed_one( test_env_t *  env,
          ulong         in_idx,
          uchar const * payload,
          ulong         payload_sz,
          ulong         bundle_id ) {
  ulong before[ FD_METRICS_ENUM_VERIFY_RESULT_CNT ];
  memcpy( before, env->ctx->metrics.verify_tile_result, sizeof(before) );
  feed( env, in_idx, payload, payload_sz, bundle_id );
  int charge_busy = 0;
  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  ulong res = ULONG_MAX;
  for( ulong i=0UL; i<FD_METRICS_ENUM_VERIFY_RESULT_CNT; i++ ) {
    if( env->ctx->metrics.verify_tile_result[ i ]!=before[ i ] ) { FD_TEST( res==ULONG_MAX ); res = i; }
  }
  FD_TEST( res!=ULONG_MAX );
  return res;
}

/* Dedup records published transactions only, skips bundles, and keys
   on the full signature */
static void
test_wire_vectors( void ) {
  test_env_t env[1]; test_env_init( env );
  static uchar v1[ FD_TPU_MTU ], v2[ FD_TPU_MTU ], i1[ FD_TPU_MTU ], i64[ FD_TPU_MTU ], i2[ FD_TPU_MTU ];
  ulong v1_sz  = VEC_LOAD( v1,  vec_valid_1sig );
  ulong v2_sz  = VEC_LOAD( v2,  vec_valid_2sigs );
  ulong i1_sz  = VEC_LOAD( i1,  vec_invalid_same_1sig );
  ulong i64_sz = VEC_LOAD( i64, vec_invalid_1sig_same_64bit );
  ulong i2_sz  = VEC_LOAD( i2,  vec_invalid_2sigs );

  FD_TEST( feed_one( env, IN_IDX_QUIC,   v2, v2_sz, 0UL )==RES_SUCCESS );
  check_frag( env, 0UL, v2, v2_sz );
  FD_TEST( feed_one( env, IN_IDX_QUIC,   v2, v2_sz, 0UL )==RES_DUP     );
  FD_TEST( feed_one( env, IN_IDX_QUIC,   v2, v2_sz, 0UL )==RES_DUP     );
  FD_TEST( feed_one( env, IN_IDX_BUNDLE, v2, v2_sz, 1UL )==RES_SUCCESS );
  check_frag( env, 1UL, v2, v2_sz );
  FD_TEST( feed_one( env, IN_IDX_QUIC,   v1, v1_sz, 0UL )==RES_SUCCESS );
  check_frag( env, 2UL, v1, v1_sz );
  FD_TEST( feed_one( env, IN_IDX_QUIC,   v1, v1_sz, 0UL )==RES_DUP     );
  FD_TEST( feed_one( env, IN_IDX_QUIC,   v1, v1_sz, 0UL )==RES_DUP     );

  /* its first signature is the published one's */
  FD_TEST( feed_one( env, IN_IDX_QUIC,   i2, i2_sz, 0UL )==RES_DUP     );

  /* a rejected transaction is not recorded */
  test_env_init( env );
  FD_TEST( feed_one( env, IN_IDX_QUIC,   i2, i2_sz, 0UL )==RES_SIGFAIL );
  FD_TEST( feed_one( env, IN_IDX_QUIC,   i2, i2_sz, 0UL )==RES_SIGFAIL );

  /* a rejected transaction carrying a valid one's signature does not
     make the valid one a duplicate */
  test_env_init( env );
  FD_TEST( feed_one( env, IN_IDX_QUIC,   i1, i1_sz, 0UL )==RES_SIGFAIL );
  FD_TEST( feed_one( env, IN_IDX_QUIC,   v1, v1_sz, 0UL )==RES_SUCCESS );
  check_frag( env, 0UL, v1, v1_sz );

  /* the other way round it is a duplicate */
  test_env_init( env );
  FD_TEST( feed_one( env, IN_IDX_QUIC,   v1, v1_sz, 0UL )==RES_SUCCESS );
  FD_TEST( feed_one( env, IN_IDX_QUIC,   i1, i1_sz, 0UL )==RES_DUP     );

  /* a bundle transaction is neither checked nor recorded */
  test_env_init( env );
  FD_TEST( feed_one( env, IN_IDX_BUNDLE, v1, v1_sz, 1UL )==RES_SUCCESS );
  FD_TEST( feed_one( env, IN_IDX_QUIC,   i1, i1_sz, 0UL )==RES_SIGFAIL );
  FD_TEST( feed_one( env, IN_IDX_QUIC,   v1, v1_sz, 0UL )==RES_SUCCESS );
  FD_TEST( feed_one( env, IN_IDX_BUNDLE, i1, i1_sz, 2UL )==RES_SIGFAIL );
  FD_TEST( feed_one( env, IN_IDX_BUNDLE, v1, v1_sz, 3UL )==RES_SUCCESS );

  /* only the low 64 bits of the signature match */
  test_env_init( env );
  FD_TEST( feed_one( env, IN_IDX_QUIC,   v1,  v1_sz,  0UL )==RES_SUCCESS );
  FD_TEST( feed_one( env, IN_IDX_QUIC,   i64, i64_sz, 0UL )==RES_SIGFAIL );
}

/* A long run of rejected transactions never overwrites a published
   frag the consumer has not read yet */
static void
test_stalled_consumer( void ) {
  test_env_t env[1]; test_env_init( env );
  static uchar expect   [ OUT_DEPTH ][ FD_TPU_MTU ];
  static ulong expect_sz[ OUT_DEPTH ];
  static uchar txn[ FD_TPU_MTU ];
  ulong seq_cons = 0UL;
  ulong seq_pub  = 0UL;
  for( ulong i=0UL; i<2048UL; i++ ) {
    /* the stem runs the tile only with a burst of credits left */
    while( pub_cnt( env )-seq_cons>OUT_DEPTH-OUT_BURST ) {
      check_frag( env, seq_cons, expect[ seq_cons%OUT_DEPTH ], expect_sz[ seq_cons%OUT_DEPTH ] );
      seq_cons++;
    }
    int   valid  = !(i%64UL);
    ulong txn_sz = txn_build( txn, 1UL+i%3UL, 800UL, valid ? ULONG_MAX : 0UL );
    if( valid ) {
      memcpy( expect[ seq_pub%OUT_DEPTH ], txn, txn_sz );
      expect_sz[ seq_pub%OUT_DEPTH ] = txn_sz;
      seq_pub++;
    }
    feed( env, IN_IDX_QUIC, txn, txn_sz, 0UL );
    for( ulong s=seq_cons; s<pub_cnt( env ); s++ ) check_frag( env, s, expect[ s%OUT_DEPTH ], expect_sz[ s%OUT_DEPTH ] );
  }
  int charge_busy = 0;
  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  FD_TEST( pub_cnt( env )==seq_pub );
  for( ulong s=seq_cons; s<seq_pub; s++ ) check_frag( env, s, expect[ s%OUT_DEPTH ], expect_sz[ s%OUT_DEPTH ] );
  FD_TEST( result_cnt( env, RES_SUCCESS )==seq_pub );
}

/* res_check checks the verify result counts since the last check */
static ulong res_seen[ FD_METRICS_ENUM_VERIFY_RESULT_CNT ];

static void
res_reset( void ) {
  memset( res_seen, 0, sizeof(res_seen) );
}

static void
res_check( test_env_t const * env,
           ulong              success,
           ulong              peer_failed,
           ulong              parse_failed,
           ulong              duplicate,
           ulong              sig_failed ) {
  ulong want[ FD_METRICS_ENUM_VERIFY_RESULT_CNT ] = {0};
  want[ RES_SUCCESS   ] = success;
  want[ RES_PEERFAIL  ] = peer_failed;
  want[ RES_PARSEFAIL ] = parse_failed;
  want[ RES_DUP       ] = duplicate;
  want[ RES_SIGFAIL   ] = sig_failed;
  for( ulong i=0UL; i<FD_METRICS_ENUM_VERIFY_RESULT_CNT; i++ ) {
    ulong got = result_cnt( env, i );
    if( FD_UNLIKELY( got-res_seen[ i ]!=want[ i ] ) ) FD_LOG_ERR(( "result %lu: got %lu want %lu", i, got-res_seen[ i ], want[ i ] ));
    res_seen[ i ] = got;
  }
}

/* flush runs after_credit with no fragment pending, which flushes */
static void
flush( test_env_t * env ) {
  int charge_busy = 0;
  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  FD_TEST( !env->ctx->batch.txn_cnt );
}

/* A bad signature in each position of a full batch drops only its
   transaction, and partial batches of every size are held while a
   fragment is pending and flushed once none is */
static void
test_batch_positions( void ) {
  test_env_t env[1]; test_env_init( env ); res_reset();
  static uchar txn[ FD_VERIFY_BATCH_TXN_MAX ][ FD_TPU_MTU ];
  ulong        txn_sz[ FD_VERIFY_BATCH_TXN_MAX ];
  ulong        seq = 0UL;

  for( ulong bad=0UL; bad<FD_VERIFY_BATCH_TXN_MAX; bad++ ) {
    for( ulong i=0UL; i<FD_VERIFY_BATCH_TXN_MAX; i++ ) {
      txn_sz[ i ] = txn_build( txn[ i ], 1UL, 8UL*i, i==bad ? 0UL : ULONG_MAX );
      feed( env, IN_IDX_QUIC, txn[ i ], txn_sz[ i ], 0UL );
    }
    FD_TEST( !env->ctx->batch.txn_cnt );
    for( ulong i=0UL; i<FD_VERIFY_BATCH_TXN_MAX; i++ ) if( i!=bad ) check_frag( env, seq++, txn[ i ], txn_sz[ i ] );
    FD_TEST( pub_cnt( env )==seq );
    res_check( env, FD_VERIFY_BATCH_TXN_MAX-1UL, 0UL, 0UL, 0UL, 1UL );
  }

  for( ulong n=1UL; n<FD_VERIFY_BATCH_TXN_MAX; n++ ) {
    for( ulong i=0UL; i<n; i++ ) {
      txn_sz[ i ] = txn_build( txn[ i ], 1UL, 0UL, ULONG_MAX );
      feed( env, IN_IDX_QUIC, txn[ i ], txn_sz[ i ], 0UL );
    }
    env->stem->caught_up = 0;
    int charge_busy = 0;
    after_credit( env->ctx, env->stem, NULL, &charge_busy );
    FD_TEST( env->ctx->batch.txn_cnt==n && !charge_busy && pub_cnt( env )==seq );
    env->stem->caught_up = 1;
    after_credit( env->ctx, env->stem, NULL, &charge_busy );
    FD_TEST( !env->ctx->batch.txn_cnt && charge_busy );
    for( ulong i=0UL; i<n; i++ ) check_frag( env, seq++, txn[ i ], txn_sz[ i ] );
    FD_TEST( pub_cnt( env )==seq );
    res_check( env, n, 0UL, 0UL, 0UL, 0UL );
  }
}

/* One stem iteration publishes at most STEM_BURST.  Each iteration
   starts with OUT_BURST credits on a reliable out, so publishing more
   fails the test. */
static void
test_burst( void ) {
  test_env_t env[1]; test_env_init( env ); res_reset();
  test_out_reliable[0] = 1;
  static uchar txn[ FD_VERIFY_BATCH_TXN_MAX ][ FD_TPU_MTU ];
  ulong        txn_sz[ FD_VERIFY_BATCH_TXN_MAX ];
  ulong        seq = 0UL;

# define ITER_BEGIN() do { test_cr_avail[0] = OUT_BURST; test_min_cr_avail = OUT_BURST; } while(0)
# define QUEUE( n ) do {                                             \
    for( ulong i=0UL; i<(n); i++ ) {                                 \
      ITER_BEGIN();                                                  \
      txn_sz[ i ] = txn_build( txn[ i ], 1UL, 0UL, ULONG_MAX );      \
      feed( env, IN_IDX_QUIC, txn[ i ], txn_sz[ i ], 0UL );          \
    }                                                                \
    FD_TEST( env->ctx->batch.txn_cnt==(n) && pub_cnt( env )==seq );  \
  } while(0)
  ulong const last = FD_VERIFY_BATCH_TXN_MAX-1UL;

  /* 7 wait, the eighth fills the call: 8 go out */
  QUEUE( last );
  ITER_BEGIN();
  txn_sz[ last ] = txn_build( txn[ last ], 1UL, 0UL, ULONG_MAX );
  feed( env, IN_IDX_QUIC, txn[ last ], txn_sz[ last ], 0UL );
  FD_TEST( !env->ctx->batch.txn_cnt && test_cr_avail[0]==OUT_BURST-FD_VERIFY_BATCH_TXN_MAX );
  for( ulong i=0UL; i<FD_VERIFY_BATCH_TXN_MAX; i++ ) check_frag( env, seq++, txn[ i ], txn_sz[ i ] );
  res_check( env, FD_VERIFY_BATCH_TXN_MAX, 0UL, 0UL, 0UL, 0UL );

  /* 7 wait, a 12 finishes them: 7 go out */
  QUEUE( last );
  ITER_BEGIN();
  txn_sz[ last ] = txn_build( txn[ last ], FD_TXN_SIG_MAX, 0UL, ULONG_MAX );
  feed( env, IN_IDX_QUIC, txn[ last ], txn_sz[ last ], 0UL );
  FD_TEST( env->ctx->batch.txn_cnt==1UL && test_cr_avail[0]==OUT_BURST-last );
  for( ulong i=0UL; i<last; i++ ) check_frag( env, seq++, txn[ i ], txn_sz[ i ] );
  res_check( env, last, 0UL, 0UL, 0UL, 0UL );

  /* 4 more wait behind it, the fifth fills the call: 6 go out */
  for( ulong i=0UL; i<5UL; i++ ) {
    ITER_BEGIN();
    txn_sz[ i ] = txn_build( txn[ i ], 1UL, 0UL, ULONG_MAX );
    feed( env, IN_IDX_QUIC, txn[ i ], txn_sz[ i ], 0UL );
  }
  FD_TEST( !env->ctx->batch.txn_cnt && test_cr_avail[0]==OUT_BURST-6UL );
  check_frag( env, seq++, txn[ last ], txn_sz[ last ] );
  for( ulong i=0UL; i<5UL; i++ ) check_frag( env, seq++, txn[ i ], txn_sz[ i ] );
  res_check( env, 6UL, 0UL, 0UL, 0UL, 0UL );

  /* idle flush, then a frag in the same iteration: 8 go out */
  QUEUE( last );
  ITER_BEGIN();
  flush( env );
  txn_sz[ last ] = txn_build( txn[ last ], FD_VERIFY_BATCH_SIG_MAX, 0UL, ULONG_MAX );
  feed( env, IN_IDX_QUIC, txn[ last ], txn_sz[ last ], 0UL );
  FD_TEST( !env->ctx->batch.txn_cnt && test_cr_avail[0]==OUT_BURST-FD_VERIFY_BATCH_TXN_MAX );
  for( ulong i=0UL; i<FD_VERIFY_BATCH_TXN_MAX; i++ ) check_frag( env, seq++, txn[ i ], txn_sz[ i ] );
  res_check( env, FD_VERIFY_BATCH_TXN_MAX, 0UL, 0UL, 0UL, 0UL );

  /* an unparsed bundle transaction flushes the ones ahead of it */
  static uchar bad[ 64 ];
  memset( bad, 0xff, sizeof(bad) );
  QUEUE( last );
  ITER_BEGIN();
  feed( env, IN_IDX_BUNDLE, bad, sizeof(bad), 5UL );
  FD_TEST( !env->ctx->batch.txn_cnt && test_cr_avail[0]==OUT_BURST-last );
  for( ulong i=0UL; i<last; i++ ) check_frag( env, seq++, txn[ i ], txn_sz[ i ] );
  res_check( env, last, 0UL, 1UL, 0UL, 0UL );

# undef QUEUE
# undef ITER_BEGIN
  test_out_reliable[0] = 0;
}

/* The frontrun vectors (PR #1068) queued in one batch: an invalid
   transaction carrying a valid one's first signature never dedups the
   valid one, whichever comes first */
static void
test_wire_vectors_batched( void ) {
  test_env_t env[1]; test_env_init( env ); res_reset();
  static uchar v1[ FD_TPU_MTU ], i1[ FD_TPU_MTU ], v2[ FD_TPU_MTU ], i2[ FD_TPU_MTU ];
  ulong v1_sz = VEC_LOAD( v1, vec_valid_1sig );
  ulong i1_sz = VEC_LOAD( i1, vec_invalid_same_1sig );
  ulong v2_sz = VEC_LOAD( v2, vec_valid_2sigs );
  ulong i2_sz = VEC_LOAD( i2, vec_invalid_2sigs );

  feed( env, IN_IDX_QUIC, i1, i1_sz, 0UL );
  feed( env, IN_IDX_QUIC, v1, v1_sz, 0UL );
  FD_TEST( env->ctx->batch.txn_cnt==2UL );
  flush( env );
  FD_TEST( pub_cnt( env )==1UL );
  check_frag( env, 0UL, v1, v1_sz );
  res_check( env, 1UL, 0UL, 0UL, 0UL, 1UL );

  test_env_init( env ); res_reset();
  feed( env, IN_IDX_QUIC, v1, v1_sz, 0UL );
  feed( env, IN_IDX_QUIC, i1, i1_sz, 0UL ); /* not yet recorded: queued, fails its signature */
  FD_TEST( env->ctx->batch.txn_cnt==2UL );
  flush( env );
  FD_TEST( pub_cnt( env )==1UL );
  check_frag( env, 0UL, v1, v1_sz );
  res_check( env, 1UL, 0UL, 0UL, 0UL, 1UL );

  /* the same with two signers, the second signature replaced */
  test_env_init( env ); res_reset();
  feed( env, IN_IDX_QUIC, i2, i2_sz, 0UL );
  feed( env, IN_IDX_QUIC, v2, v2_sz, 0UL );
  feed( env, IN_IDX_QUIC, i2, i2_sz, 0UL );
  FD_TEST( env->ctx->batch.txn_cnt==3UL );
  flush( env );
  FD_TEST( pub_cnt( env )==1UL );
  check_frag( env, 0UL, v2, v2_sz );
  res_check( env, 1UL, 0UL, 0UL, 0UL, 2UL );
  feed( env, IN_IDX_QUIC, i2, i2_sz, 0UL ); /* recorded now: a duplicate */
  res_check( env, 0UL, 0UL, 0UL, 1UL, 0UL );
}

/* Bundles: all or nothing in arrival order, interleaved with other
   transactions in one batch and across flushes */
static void
test_bundles( void ) {
  test_env_t env[1]; test_env_init( env ); res_reset();
  static uchar t[ 8 ][ FD_TPU_MTU ], bad[ 64 ];
  ulong        t_sz[ 8 ];
  ulong        seq = 0UL;
  memset( bad, 0xff, sizeof(bad) );

# define MAKE( i, sig_cnt, bad_sig ) t_sz[ i ] = txn_build( t[ i ], (sig_cnt), 0UL, (bad_sig) )
# define FEED( i, bundle_id )        feed( env, (bundle_id) ? IN_IDX_BUNDLE : IN_IDX_QUIC, t[ i ], t_sz[ i ], (bundle_id) )
# define OUT( i )                    check_frag( env, seq++, t[ i ], t_sz[ i ] )
# define OK                          ULONG_MAX

  /* member 2 of 3 has a bad signature */
  MAKE( 0, 1UL, OK ); MAKE( 1, 2UL, 1UL ); MAKE( 2, 1UL, OK );
  FEED( 0, 100UL ); FEED( 1, 100UL ); FEED( 2, 100UL );
  flush( env );
  OUT( 0 ); FD_TEST( pub_cnt( env )==seq );
  res_check( env, 1UL, 1UL, 0UL, 0UL, 1UL );

  /* member 2 of 3 does not parse */
  MAKE( 0, 1UL, OK ); MAKE( 2, 1UL, OK );
  FEED( 0, 101UL );
  feed( env, IN_IDX_BUNDLE, bad, sizeof(bad), 101UL );
  FEED( 2, 101UL );
  flush( env );
  OUT( 0 ); FD_TEST( pub_cnt( env )==seq );
  res_check( env, 1UL, 1UL, 1UL, 0UL, 0UL );

  /* member 1 does not parse */
  MAKE( 1, 1UL, OK );
  feed( env, IN_IDX_BUNDLE, bad, sizeof(bad), 102UL );
  FEED( 1, 102UL );
  flush( env );
  FD_TEST( pub_cnt( env )==seq );
  res_check( env, 0UL, 1UL, 1UL, 0UL, 0UL );

  /* unparsed members of distinct bundles each fail only themselves */
  for( ulong i=0UL; i<FD_VERIFY_BATCH_TXN_MAX; i++ ) feed( env, IN_IDX_BUNDLE, bad, sizeof(bad), 103UL+i );
  FD_TEST( !env->ctx->batch.txn_cnt && pub_cnt( env )==seq );
  res_check( env, 0UL, 0UL, FD_VERIFY_BATCH_TXN_MAX, 0UL, 0UL );

  /* interleaved with other transactions in one batch: arrival order */
  MAKE( 0, 1UL, OK ); MAKE( 1, 2UL, OK ); MAKE( 2, 1UL, OK ); MAKE( 3, 1UL, OK ); MAKE( 4, 1UL, OK );
  FEED( 0, 0UL ); FEED( 1, 200UL ); FEED( 2, 0UL ); FEED( 3, 200UL ); FEED( 4, 0UL );
  FD_TEST( env->ctx->batch.txn_cnt==5UL );
  flush( env );
  OUT( 0 ); OUT( 1 ); OUT( 2 ); OUT( 3 ); OUT( 4 ); FD_TEST( pub_cnt( env )==seq );
  res_check( env, 5UL, 0UL, 0UL, 0UL, 0UL );

  /* a failed bundle interleaved: the other transactions go out */
  MAKE( 0, 1UL, OK ); MAKE( 1, 1UL, 0UL ); MAKE( 2, 1UL, OK ); MAKE( 3, 1UL, OK ); MAKE( 4, 1UL, OK );
  FEED( 0, 0UL ); FEED( 1, 201UL ); FEED( 2, 0UL ); FEED( 3, 201UL ); FEED( 4, 0UL );
  flush( env );
  OUT( 0 ); OUT( 2 ); OUT( 4 ); FD_TEST( pub_cnt( env )==seq );
  res_check( env, 3UL, 1UL, 0UL, 0UL, 1UL );

  /* an unparsed member between others: the batch ahead goes out, the
     bad signature after it is the next transaction's alone */
  MAKE( 0, 1UL, OK ); MAKE( 1, 2UL, OK ); MAKE( 3, 1UL, 0UL ); MAKE( 4, 1UL, OK ); MAKE( 5, 1UL, OK );
  FEED( 0, 0UL ); FEED( 1, 202UL );
  feed( env, IN_IDX_BUNDLE, bad, sizeof(bad), 202UL );
  FEED( 3, 0UL ); FEED( 4, 202UL ); FEED( 5, 0UL );
  flush( env );
  OUT( 0 ); OUT( 1 ); OUT( 5 ); FD_TEST( pub_cnt( env )==seq );
  res_check( env, 3UL, 1UL, 1UL, 0UL, 1UL );

  /* two consecutive bundles in one batch, the first fails */
  MAKE( 0, 1UL, 0UL ); MAKE( 1, 1UL, OK ); MAKE( 2, 1UL, OK ); MAKE( 3, 2UL, OK );
  FEED( 0, 300UL ); FEED( 1, 300UL ); FEED( 2, 301UL ); FEED( 3, 301UL );
  flush( env );
  OUT( 2 ); OUT( 3 ); FD_TEST( pub_cnt( env )==seq );
  res_check( env, 2UL, 1UL, 0UL, 0UL, 1UL );

  /* the same across a flush */
  MAKE( 0, 1UL, OK ); MAKE( 1, 1UL, 0UL ); MAKE( 2, 1UL, OK );
  FEED( 0, 302UL ); FEED( 1, 302UL );
  flush( env );
  FEED( 2, 303UL );
  flush( env );
  OUT( 0 ); OUT( 2 ); FD_TEST( pub_cnt( env )==seq );
  res_check( env, 2UL, 0UL, 0UL, 0UL, 1UL );

  /* bundle state carries across a flush */
  MAKE( 0, 1UL, 0UL ); MAKE( 1, 1UL, OK );
  FEED( 0, 304UL ); flush( env );
  FEED( 1, 304UL ); flush( env );
  FD_TEST( pub_cnt( env )==seq );
  res_check( env, 0UL, 1UL, 0UL, 0UL, 1UL );

# undef MAKE
# undef FEED
# undef OUT
# undef OK
}

/* Builds a V2 transaction with no instructions.  Signer i is the
   Ed25519 test key i where schemes[i] is Ed25519 and the ML-DSA public
   key {0x10+i}*1312 at its largest off curve bump otherwise.  tag makes
   the message unique. */
static ulong
txn_build_v2( uchar *       buf,
              uchar const * schemes,
              ulong         signer_cnt,
              uchar         tag ) {
  static uchar mldsa_public_key[ FD_MLDSA44_PUBKEY_SZ ];
  uchar bump[ FD_TXN_SIG_MAX ] = {0};
  uchar * p = buf;
  *p++ = (uchar)0x82;
  *p++ = (uchar)signer_cnt;
  *p++ = (uchar)0;
  *p++ = (uchar)1;
  FD_STORE( uint, p, 0U );  p += 4UL;
  memset( p, tag, 32UL );   p += 32UL;
  *p++ = (uchar)0;
  *p++ = (uchar)(signer_cnt+1UL);
  for( ulong i=0UL; i<signer_cnt; i++ ) {
    if( schemes[ i ]==FD_TXN_SIG_SCHEME_ED25519 ) {
      memcpy( p, test_public_key[ i ], 32UL );
    } else {
      memset( mldsa_public_key, (int)(0x10UL+i), FD_MLDSA44_PUBKEY_SZ );
      bump[ i ] = 255;
      while( !fd_txn_v2_signer_addr( FD_TXN_SIG_SCHEME_MLDSA44, bump[ i ], mldsa_public_key, FD_MLDSA44_PUBKEY_SZ, p ) ) bump[ i ]--;
    }
    p += 32UL;
  }
  memset( p, 0, 32UL );     p += 32UL;
  ulong msg_sz = (ulong)(p-buf);
  for( ulong i=0UL; i<signer_cnt; i++ ) {
    *p++ = schemes[ i ];
    if( schemes[ i ]==FD_TXN_SIG_SCHEME_ED25519 ) {
      fd_ed25519_sign( p, buf, msg_sz, test_public_key[ i ], test_private_key[ i ], test_sha );
      p += 64UL;
    } else {
      *p++ = bump[ i ];
      memset( p, (int)(0x10UL+i), FD_MLDSA44_PUBKEY_SZ ); p += FD_MLDSA44_PUBKEY_SZ;
      memset( p, (int)((0x60UL+i)^tag), FD_MLDSA44_SIG_SZ ); p += FD_MLDSA44_SIG_SZ;
    }
  }
  return (ulong)(p-buf);
}

static void
check_frag_v2( test_env_t const * env,
               ulong              seq,
               uchar const *      payload,
               ulong              payload_sz ) {
  fd_frag_meta_t const * meta = env->out_mcache + fd_mcache_line_idx( seq, OUT_DEPTH );
  FD_TEST( meta->seq==seq );
  fd_txn_m_t const * m = fd_chunk_to_laddr_const( env->ctx->out_mem, meta->chunk );
  FD_TEST( m->payload_sz==payload_sz );
  FD_TEST( !memcmp( fd_txn_m_payload_const( m ), payload, payload_sz ) );
  FD_TEST( m->txn_t_sz );
  FD_TEST( fd_txn_m_txn_t_const( m )->transaction_version==FD_TXN_V2 );
}

/* V2 transactions: Ed25519 typed signatures are batched like any
   other, the rest are verified on arrival */
static void
test_v2( void ) {
  test_env_t env[1]; test_env_init( env );
  uchar const E = FD_TXN_SIG_SCHEME_ED25519;
  uchar const M = FD_TXN_SIG_SCHEME_MLDSA44;
  static uchar a[ FD_TPU_MTU ], b[ FD_TPU_MTU ], c[ FD_TPU_MTU ], d[ FD_TPU_MTU ], e[ FD_TPU_MTU ], f[ FD_TPU_MTU ];
  int charge_busy = 0;

  /* ML-DSA only: nothing to batch, published at once */
  uchar s_mm[2] = { M, M };
  ulong a_sz = txn_build_v2( a, s_mm, 2UL, 1 );
  feed( env, IN_IDX_QUIC, a, a_sz, 0UL );
  FD_TEST( pub_cnt( env )==1UL && !env->ctx->batch.txn_cnt && !PENDING( env ) );
  check_frag_v2( env, 0UL, a, a_sz );

  /* and deduplicated by its first signature */
  feed( env, IN_IDX_QUIC, a, a_sz, 0UL );
  FD_TEST( pub_cnt( env )==1UL && result_cnt( env, RES_DUP )==1UL );

  /* Ed25519 only: two lanes wait for the flush */
  uchar s_ee[2] = { E, E };
  ulong b_sz = txn_build_v2( b, s_ee, 2UL, 2 );
  feed( env, IN_IDX_QUIC, b, b_sz, 0UL );
  FD_TEST( pub_cnt( env )==1UL && PENDING( env )==2UL );

  /* Mixed: one lane, queued behind */
  uchar s_me[2] = { M, E };
  ulong c_sz = txn_build_v2( c, s_me, 2UL, 3 );
  feed( env, IN_IDX_QUIC, c, c_sz, 0UL );
  FD_TEST( pub_cnt( env )==1UL && PENDING( env )==3UL && env->ctx->batch.txn_cnt==2UL );

  /* ML-DSA only behind pending transactions keeps arrival order */
  ulong d_sz = txn_build_v2( d, s_mm, 2UL, 4 );
  feed( env, IN_IDX_QUIC, d, d_sz, 0UL );
  FD_TEST( pub_cnt( env )==1UL && PENDING( env )==3UL && env->ctx->batch.txn_cnt==3UL );

  /* A bad Ed25519 typed signature fails in the batch */
  uchar s_em[2] = { E, M };
  ulong e_sz = txn_build_v2( e, s_em, 2UL, 5 );
  e[ e_sz-3734UL-64UL ] ^= (uchar)1;
  feed( env, IN_IDX_QUIC, e, e_sz, 0UL );
  FD_TEST( pub_cnt( env )==1UL && PENDING( env )==4UL && env->ctx->batch.txn_cnt==4UL );

  /* A typed signer whose address does not derive from its key is
     dropped on arrival */
  ulong f_sz = txn_build_v2( f, s_em, 2UL, 6 );
  f[ f_sz-3734UL+2UL ] ^= (uchar)1;
  feed( env, IN_IDX_QUIC, f, f_sz, 0UL );
  FD_TEST( pub_cnt( env )==1UL && PENDING( env )==4UL && env->ctx->batch.txn_cnt==4UL );
  FD_TEST( result_cnt( env, RES_SIGFAIL )==1UL );

  after_credit( env->ctx, env->stem, NULL, &charge_busy );
  FD_TEST( pub_cnt( env )==4UL && !env->ctx->batch.txn_cnt && charge_busy );
  check_frag_v2( env, 1UL, b, b_sz );
  check_frag_v2( env, 2UL, c, c_sz );
  check_frag_v2( env, 3UL, d, d_sz );
  FD_TEST( result_cnt( env, RES_SUCCESS )==4UL && result_cnt( env, RES_SIGFAIL )==2UL && result_cnt( env, RES_DUP )==1UL );

  /* Truncated typed signature */
  feed( env, IN_IDX_QUIC, c, c_sz-1UL, 0UL );
  FD_TEST( pub_cnt( env )==4UL && result_cnt( env, RES_PARSEFAIL )==1UL );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_seccomp();
  test_load_balance();

  test_sha = fd_sha512_join( fd_sha512_new( test_sha_mem ) );
  FD_TEST( test_sha );
  for( ulong k=0UL; k<KEY_CNT; k++ ) {
    memset( test_private_key[ k ], (int)(k+1UL), 32UL );
    FD_TEST( fd_ed25519_public_from_private( test_public_key[ k ], test_private_key[ k ], test_sha ) );
  }
  test_batch_full();
  test_idle_flush();
  test_age_flush();
  test_rejected_frag_hold();
  test_batch_mixed();
  test_multisig();
  test_bundle_order();
  test_wire_vectors();
  test_stalled_consumer();
  test_batch_positions();
  test_burst();
  test_v2();
  test_wire_vectors_batched();
  test_bundles();
  test_free_all();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
