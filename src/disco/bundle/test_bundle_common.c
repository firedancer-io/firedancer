#include "../fd_txn_m.h"
#include "fd_bundle_auth.h"
#include "fd_bundle_tile_private.h"
#include "../../waltz/grpc/fd_grpc_client_private.h"
#include "../waker/fd_waker.h"
#include <sys/socket.h>
#include <unistd.h>

/* Util for creating a mock bundle topology. */

struct test_bundle_env {
  fd_stem_context_t stem[1];
  ulong             stem_seqs    [1];
  ulong             stem_depths  [1];
  ulong             stem_cr_avail[1];
  ulong             stem_min_cr_avail[1];
  int               out_reliable [1];
  fd_frag_meta_t *  out_mcache;
  uchar *           out_dcache;
  int               server_sock;
  ulong             waker_fseq[ FD_FSEQ_FOOTPRINT/sizeof(ulong) ] __attribute__((aligned(FD_FSEQ_ALIGN)));

  fd_bundle_tile_t   state[1];
  fd_bundle_client_t jito[1];
};

typedef struct test_bundle_env test_bundle_env_t;

static inline ulong
published_txn_cnt( test_bundle_env_t const * env ) {
  return env->stem_seqs[ 0 ];
}

static inline fd_txn_m_t const *
published_txn( test_bundle_env_t const *  env,
               ulong                      seq,
               fd_frag_meta_t const **    opt_meta ) {
  FD_TEST( seq<published_txn_cnt( env ) );
  fd_frag_meta_t const * meta = env->out_mcache + fd_mcache_line_idx( seq, env->stem_depths[ 0 ] );
  FD_TEST( meta->seq==seq );
  if( opt_meta ) *opt_meta = meta;
  return (fd_txn_m_t const *)fd_chunk_to_laddr( env->out_dcache, meta->chunk );
}

static test_bundle_env_t *
test_bundle_env_create( test_bundle_env_t * env,
                        fd_wksp_t *         wksp ) {
  fd_memset( env, 0, sizeof(test_bundle_env_t) );

  ulong const mcache_depth = 128UL;
  void * mcache_mem = fd_wksp_alloc_laddr( wksp, fd_mcache_align(), fd_mcache_footprint( mcache_depth, 0UL ), 1UL );
  FD_TEST( mcache_mem );
  fd_frag_meta_t * mcache = fd_mcache_join( fd_mcache_new( mcache_mem, 128UL, 0UL, 0UL ) );
  FD_TEST( mcache );

  ulong const mtu = FD_TPU_PARSED_MTU;
  ulong const dcache_data_sz = fd_dcache_req_data_sz( mtu, mcache_depth, 1UL, 1 );
  void * dcache_mem = fd_wksp_alloc_laddr( wksp, fd_dcache_align(), fd_dcache_footprint( dcache_data_sz, 0UL ), 1UL );
  FD_TEST( dcache_mem );
  void * dcache = fd_dcache_join( fd_dcache_new( dcache_mem, dcache_data_sz, 0UL ) );
  FD_TEST( dcache );

  /* Create a fake stem context */
  env->out_mcache       = mcache;
  env->out_dcache       = dcache;
  env->stem_seqs    [0] = 0UL;
  env->stem_depths  [0] = mcache_depth;
  env->stem_cr_avail[0] = ULONG_MAX;
  env->stem_min_cr_avail[0] = 0UL;
  env->out_reliable [0] = 1;
  *env->stem = (fd_stem_context_t) {
    .mcaches  = &env->out_mcache,
    .seqs         = env->stem_seqs,
    .depths       = env->stem_depths,
    .cr_avail     = env->stem_cr_avail,
    .min_cr_avail = env->stem_min_cr_avail,
    .cr_decrement_amount = 1UL,
    .out_reliable = env->out_reliable,
  };
  env->server_sock = -1;

  fd_bundle_tile_t * state = env->state;
  state->stem = env->stem;
  state->verify_out = (fd_bundle_out_ctx_t) {
    .mem    = dcache,
    .chunk0 = 0UL,
    .chunk  = 0UL,
    .wmark  = fd_dcache_compact_wmark( dcache, dcache, FD_TPU_PARSED_MTU ),
    .idx    = 0UL,
  };

  state->waker_fseq      = fd_fseq_join( fd_fseq_new( env->waker_fseq, 0UL ) );
  FD_TEST( state->waker_fseq );
  /* fd_waker_install pins the outer/inner epoll fds process-wide, so
     install once and let every env share client 0 */
  static int waker_installed = 0;
  if( !waker_installed ) { fd_waker_install( 1UL ); waker_installed = 1; }
  state->waker_client_idx = 0UL;
  state->grpc_buf_max     = 16384UL + sizeof(fd_h2_frame_hdr_t);

  state->adns_mem = fd_wksp_alloc_laddr( wksp, fd_adns_align(), fd_adns_footprint( FD_BUNDLE_DNS_REQ_MAX ), 1UL );
  FD_TEST( state->adns_mem );
  state->adns = fd_adns_join( fd_adns_new( state->adns_mem, FD_BUNDLE_DNS_REQ_MAX, FD_WAKER_INNER_FD( state->waker_client_idx ) ) );
  FD_TEST( state->adns );

  fd_bundle_client_t * jito = env->jito;
  state->jito                = jito;
  state->leader_state->slot  = ULONG_MAX;
  jito->grpc.ctx             = state;
  jito->grpc.sock.fd         = -1;
  jito->grpc.grpc_client_mem = fd_wksp_alloc_laddr( wksp, fd_grpc_client_align(), fd_grpc_client_footprint( state->grpc_buf_max, state->grpc_buf_max ), 1UL );
  FD_TEST( jito->grpc.grpc_client_mem );
  jito->grpc.grpc_client     = fd_grpc_client_new( jito->grpc.grpc_client_mem, &fd_bundle_client_grpc_callbacks, jito->grpc.grpc_metrics, jito, state->grpc_buf_max, state->grpc_buf_max, 1UL );
  fd_h2_conn_t * h2_conn = fd_grpc_client_h2_conn( jito->grpc.grpc_client );
  h2_conn->flags = 0;
  /* Clamp max_frame_size to buffer capacity so oversized frames are
     rejected by the H2 layer before filling the rx buffer. */
  h2_conn->self_settings.max_frame_size = (uint)( state->grpc_buf_max - sizeof(fd_h2_frame_hdr_t) );
  /* Verify invariant: buffer can hold any valid frame (header + max payload) */
  FD_TEST( h2_conn->self_settings.max_frame_size + sizeof(fd_h2_frame_hdr_t) <= state->grpc_buf_max );

  FD_TEST( fd_rng_new( state->rng, 0U, 0UL ) );
  long ka_interval = (long)1e9;
  long ka_timeout  = (long)1e9;
  long now = fd_bundle_now( state );
  FD_TEST( fd_keepalive_init( jito->grpc.keepalive, state->rng, ka_interval, ka_timeout, now ) );
  FD_TEST( jito->grpc.keepalive->ts_next_tx >= now + (jito->grpc.keepalive->interval>>1) );

  return env;
}

FD_FN_UNUSED static void
test_bundle_env_init_results( test_bundle_env_t * env,
                              fd_wksp_t *         wksp ) {
  ulong sz = FD_BUNDLE_RESULT_MAX*sizeof(fd_bundle_result_t);
  env->state->results = fd_wksp_alloc_laddr( wksp, alignof(fd_bundle_result_t), sz, 1UL );
  FD_TEST( env->state->results );
  fd_memset( env->state->results, 0, sz );
}

FD_FN_UNUSED static void
test_bundle_env_mock_conn_empty( test_bundle_env_t * env ) {
  fd_bundle_tile_t *   ctx  = env->state;
  fd_bundle_client_t * jito = ctx->jito;
  long const ts_start = fd_bundle_now( ctx );
  fd_rng_new( ctx->rng, 42U, 42UL );
  jito->grpc.sock.connected        = 1;
  jito->auther.state               = FD_BUNDLE_AUTH_STATE_DONE_WAIT;
  jito->grpc.keepalive->ts_last_tx = ts_start;
  jito->grpc.keepalive->ts_last_rx = ts_start;
  fd_rng_new( ctx->rng, 42U, 42UL );
  FD_TEST( !fd_keepalive_is_timeout( jito->grpc.keepalive, ts_start ) );
  FD_TEST( !fd_keepalive_should_tx ( jito->grpc.keepalive, ts_start ) );

  int sockpair[2] = { -1, -1 };
  FD_TEST( 0==socketpair( AF_UNIX, SOCK_STREAM, 0, sockpair ) );
  env->server_sock   = sockpair[0];
  jito->grpc.sock.fd = sockpair[1];
}

FD_FN_UNUSED static void
test_bundle_env_mock_h2_hs( fd_bundle_tile_t * ctx ) {
  fd_bundle_client_t * jito = ctx->jito;
  jito->grpc.grpc_client->h2_hs_done = 1;
  FD_TEST( !fd_grpc_client_request_is_blocked( jito->grpc.grpc_client ) );
  long const ts_start = fd_bundle_now( ctx );
  FD_TEST( !fd_bundle_sock_should_stall( &jito->grpc.sock, ts_start ) );
}

FD_FN_UNUSED static void
test_bundle_env_mock_builder_info( fd_bundle_tile_t * ctx ) {
  fd_bundle_client_t * jito = ctx->jito;
  jito->builder.avail       = 1;
  jito->builder.valid_until = fd_bundle_now( ctx ) + (long)( 60e9 * 5. );
  /* FIXME actually fill it in ... */
}

FD_FN_UNUSED static void
test_bundle_env_mock_builder_info_req( fd_bundle_tile_t * ctx ) {
  fd_bundle_client_t * jito = ctx->jito;
  jito->builder.wait = 1;

  fd_grpc_h2_stream_t * stream = fd_grpc_client_stream_acquire( jito->grpc.grpc_client, FD_BUNDLE_CLIENT_REQ_Bundle_GetBlockBuilderFeeInfo );
  FD_TEST( stream );
  stream->hdrs.h2_status     = 200;
  stream->hdrs.is_grpc_proto = 1;
}

FD_FN_UNUSED static void
test_bundle_env_mock_bundle_stream( fd_bundle_tile_t * ctx ) {
  fd_bundle_client_t * jito = ctx->jito;
  jito->bundles = FD_BUNDLE_SUB_LIVE;

  fd_grpc_h2_stream_t * stream = fd_grpc_client_stream_acquire( jito->grpc.grpc_client, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribeBundles );
  FD_TEST( stream );
  stream->hdrs.h2_status     = 200;
  stream->hdrs.is_grpc_proto = 1;
}

FD_FN_UNUSED static void
test_bundle_env_mock_packet_stream( fd_bundle_tile_t * ctx ) {
  fd_bundle_client_t * jito = ctx->jito;
  jito->packets = FD_BUNDLE_SUB_LIVE;

  fd_grpc_h2_stream_t * stream = fd_grpc_client_stream_acquire( jito->grpc.grpc_client, FD_BUNDLE_CLIENT_REQ_Bundle_SubscribePackets );
  FD_TEST( stream );
  stream->hdrs.h2_status     = 200;
  stream->hdrs.is_grpc_proto = 1;
}

FD_FN_UNUSED static void
test_bundle_env_mock_conn( test_bundle_env_t * env ) {
  test_bundle_env_mock_conn_empty( env );

  fd_bundle_tile_t * ctx = env->state;
  test_bundle_env_mock_h2_hs( ctx );
  test_bundle_env_mock_builder_info( ctx );
  test_bundle_env_mock_bundle_stream( ctx );
  test_bundle_env_mock_packet_stream( ctx );

  FD_TEST( fd_bundle_client_status( ctx->jito )==2 );
  FD_TEST( fd_h2_rbuf_free_sz( ctx->jito->grpc.grpc_client->frame_tx )>=2048UL );
}

static void
test_bundle_env_destroy( test_bundle_env_t * env ) {
  if( env && env->server_sock>=0 ) {
    FD_TEST( 0==close( env->server_sock ) );
    env->server_sock = -1;
  }
  if( env && env->state->jito->grpc.sock.fd>=0 ) {
    FD_TEST( 0==close( env->state->jito->grpc.sock.fd ) );
    env->state->jito->grpc.sock.fd = -1;
  }
  fd_wksp_free_laddr( fd_adns_delete( fd_adns_leave( env->state->adns ) ) );
  fd_wksp_free_laddr( fd_mcache_delete( fd_mcache_leave( env->out_mcache ) ) );
  fd_wksp_free_laddr( fd_dcache_delete( fd_dcache_leave( env->out_dcache ) ) );
  fd_wksp_free_laddr( env->state->jito->grpc.grpc_client_mem );
  fd_wksp_free_laddr( env->state->results );
  fd_memset( env, 0, sizeof(test_bundle_env_t) );
}
