/* test_quic_tile.c -- end-to-end tests for fd_quic_tile

   Exercises scratch footprint, privileged and unprivileged init,
   seccomp, metrics_write, QUIC v1 handshakes with Retry, TPU fast-path
   and fragmented reassembly, connection-close cleanup, legacy TPU/UDP,
   malformed packet rejection, 1-RTT priority under Initial floods,
   per-IPv4 handshake caps, and LRU eviction. */

#define _GNU_SOURCE
#include "fd_quic_tile.c"
#include "../topo/fd_topob.h"
#include "../metrics/fd_metrics.h"
#include "../../util/wksp/fd_wksp.h"
#include "../../waltz/tls/fd_tls.h"
#include "../../waltz/slow/test_slow_harness.h"

#include <stdlib.h>
#include <unistd.h>

#define TEST_LINK_DEPTH (64UL)
#define TEST_REASM_CNT  (32UL)
#define TEST_CONN_CNT   (64UL)
#define TEST_HS_CNT     (16UL)

/* Helper: wrap a raw UDP payload in Ethernet + IPv4 + UDP headers */
static ulong
build_eth_ip4_udp( uchar *       out,
                   ulong         out_max,
                   uint          src_ip4,
                   ushort        src_port,
                   uint          dst_ip4,
                   ushort        dst_port,
                   uchar const * payload,
                   ulong         payload_sz ) {
  ulong total = FD_QUIC_TX_HDR_SZ + payload_sz;
  FD_TEST( total <= out_max );

  fd_memset( out, 0, 12UL );
  FD_STORE( ushort, out + offsetof( fd_eth_hdr_t, net_type ), fd_ushort_bswap( FD_ETH_HDR_TYPE_IP ) );

  fd_ip4_hdr_t ip4 = {
    .verihl       = FD_IP4_VERIHL( 4, 5 ),
    .tos          = 0U,
    .net_tot_len  = fd_ushort_bswap( (ushort)( sizeof(fd_ip4_hdr_t) + sizeof(fd_udp_hdr_t) + payload_sz ) ),
    .net_id       = 0U,
    .net_frag_off = fd_ushort_bswap( FD_IP4_HDR_FRAG_OFF_DF ),
    .ttl          = 64U,
    .protocol     = FD_IP4_HDR_PROTOCOL_UDP,
    .check        = 0U,
    .saddr        = src_ip4,
    .daddr        = dst_ip4,
  };
  ip4.check = fd_ip4_hdr_check_fast( &ip4 );
  fd_memcpy( out + sizeof(fd_eth_hdr_t), &ip4, sizeof(fd_ip4_hdr_t) );

  fd_udp_hdr_t udp = {
    .net_sport = fd_ushort_bswap( src_port ),
    .net_dport = fd_ushort_bswap( dst_port ),
    .net_len   = fd_ushort_bswap( (ushort)( sizeof(fd_udp_hdr_t) + payload_sz ) ),
    .check     = 0U,
  };
  fd_memcpy( out + sizeof(fd_eth_hdr_t) + sizeof(fd_ip4_hdr_t), &udp, sizeof(fd_udp_hdr_t) );

  if( payload_sz ) fd_memcpy( out + FD_QUIC_TX_HDR_SZ, payload, payload_sz );
  return total;
}

/* Test QUIC v1 client backed by slow_test_owned_ep_t */

static void
cli_ep_init( slow_test_owned_ep_t * cli,
             uchar                  seed_byte,
             long                   now ) {
  slow_test_cfg_t cfg = {
    .is_server                   = 0,
    .conn_cnt                    = 8U,
    .handshake_cnt               = 8U,
    .inflight_page_cnt           = 64U,
    .max_inflight_pages_per_conn = 32U,
    .idle_timeout_ns             = 30000000000L,
    .ack_delay_ns                = 25000000L,
    .initial_max_data            = 65536UL,
    .initial_max_stream_data_uni = 4096UL,
    .initial_max_streams_uni     = 16UL,
  };
  slow_test_owned_ep_create( cli, &cfg, 0x4200U + (uint)seed_byte, now );
}

static void
cli_ep_fini( slow_test_owned_ep_t * cli ) {
  slow_test_owned_ep_destroy( cli );
}

static fd_slow_conn_t *
cli_ep_connect( slow_test_owned_ep_t * cli,
                uint                   srv_ip4,
                ushort                 srv_port,
                uint                   cli_ip4,
                ushort                 cli_port,
                long                   now ) {
  return slow_test_ep_connect( &cli->ep, srv_ip4, srv_port, cli_ip4, cli_port, NULL, now );
}

static void
cli_ep_send_stream( slow_test_owned_ep_t * cli,
                    fd_slow_conn_t *       conn,
                    ulong                  stream_id,
                    ulong                  off,
                    uchar const *          data,
                    ulong                  sz,
                    int                    fin,
                    long                   now ) {
  FD_TEST( slow_test_ep_send_stream_frame( &cli->ep, conn, stream_id, off, data, sz, fin, NULL, now ) == SLOW_TEST_SEND_OK );
}

static ulong
cli_ep_send_uni_stream( slow_test_owned_ep_t * cli,
                        fd_slow_conn_t *       conn,
                        uchar const *          data,
                        ulong                  sz,
                        int                    fin,
                        long                   now ) {
  ulong sid = 0UL;
  FD_TEST( slow_test_ep_send_uni_stream( &cli->ep, conn, &sid, data, sz, fin, NULL, now ) == SLOW_TEST_SEND_OK );
  return sid;
}

static void
cli_ep_send_ping( slow_test_owned_ep_t * cli,
                  fd_slow_conn_t *       conn,
                  long                   now ) {
  FD_TEST( conn->state == FD_SLOW_CONN_STATE_ACTIVE );
  uchar            buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  fd_slow_tx_pkt_t pkt;
  FD_TEST( fd_slow_tx_1rtt_begin( &pkt, buf, sizeof(buf), conn, now ) );
  FD_TEST( fd_slow_tx_pkt_ping( &pkt ) > 0UL );
  ulong pkt_sz = fd_slow_tx_1rtt_finish( &pkt );
  FD_TEST( pkt_sz > 0UL );
  slow_test_emit_tx( &cli->ep, conn->self_ip4, conn->self_port, conn->peer_ip4, conn->peer_port, buf, pkt_sz );
}

static void
cli_ep_send_reset_stream( slow_test_owned_ep_t * cli,
                          fd_slow_conn_t *       conn,
                          ulong                  stream_id,
                          ulong                  err_code,
                          ulong                  final_sz,
                          long                   now ) {
  FD_TEST( conn->state == FD_SLOW_CONN_STATE_ACTIVE );
  uchar            buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  fd_slow_tx_pkt_t pkt;
  FD_TEST( fd_slow_tx_1rtt_begin( &pkt, buf, sizeof(buf), conn, now ) );
  ulong n = fd_slow_enc_reset_stream( pkt.buf + pkt.payload_off, fd_slow_tx_pkt_rem( &pkt ),
                                      stream_id, err_code, final_sz );
  FD_TEST( n > 0UL );
  pkt.payload_off  += n;
  pkt.ack_eliciting = 1U;
  ulong pkt_sz = fd_slow_tx_1rtt_finish( &pkt );
  FD_TEST( pkt_sz > 0UL );
  slow_test_emit_tx( &cli->ep, conn->self_ip4, conn->self_port, conn->peer_ip4, conn->peer_port, buf, pkt_sz );
}

static void
cli_ep_close_conn( slow_test_owned_ep_t * cli,
                   fd_slow_conn_t *       conn,
                   ulong                  err_code,
                   int                    is_app,
                   long                   now ) {
  slow_test_ep_close_conn( &cli->ep, conn, err_code, is_app, now );
}

/* Tile test harness wrapping a real anonymous wksp, topo, links, and stem */
struct tile_harness {
  fd_wksp_t *       wksp;
  fd_topo_t *       topo;
  fd_topo_tile_t *  tile;
  fd_quic_ctx_t *   ctx;

  fd_frag_meta_t *  net_in_mcache;
  void *            net_in_dcache;

  fd_frag_meta_t *  verify_out_mcache;
  void *            verify_out_dcache;

  fd_frag_meta_t *  net_out_mcache;
  void *            net_out_dcache;

  fd_frag_meta_t *  out_mcaches[ 2 ];
  ulong             out_depths [ 2 ];
  ulong             out_seqs   [ 2 ];
  int               out_rel    [ 2 ];
  ulong             cr_avail   [ 2 ];
  ulong             min_cr_avail;
  fd_stem_context_t stem;

  ulong             net_out_rd_seq;
  ulong             verify_out_rd_seq;
  ulong             net_in_chunk;
  ulong             net_in_chunk0;
  ulong             net_in_wmark;
  ulong             net_in_seq;
};

static void
tile_harness_init_keylog( struct tile_harness * th,
                          int                   retry,
                          uint                  conn_cnt,
                          uint                  hs_cnt,
                          char const *          opt_keylog_path ) {
  fd_memset( th, 0, sizeof(*th) );

  th->wksp = fd_wksp_new_anonymous( FD_SHMEM_NORMAL_PAGE_SZ, 65536UL, 0UL, "quic_tile_test", 0UL );
  FD_TEST( th->wksp );

  th->topo = aligned_alloc( alignof(fd_topo_t), sizeof(fd_topo_t) );
  FD_TEST( th->topo );
  fd_topob_new( th->topo, "quic-tile-test" );

  fd_topo_wksp_t * tw = fd_topob_wksp( th->topo, "wksp" );
  tw->wksp = th->wksp;

  fd_topo_tile_t * tile = fd_topob_tile( th->topo, "quic", "wksp", "wksp", 0UL, 0, 0, 0 );
  tile->quic.reasm_cnt                  = (uint)TEST_REASM_CNT;
  tile->quic.out_depth                  = (uint)TEST_LINK_DEPTH;
  tile->quic.max_concurrent_connections = conn_cnt;
  tile->quic.max_concurrent_handshakes  = hs_cnt;
  tile->quic.ack_delay_millis           = 25U;
  tile->quic.retry                      = retry;
  if( opt_keylog_path ) {
    fd_cstr_fini( fd_cstr_append_cstr_safe( fd_cstr_init( tile->quic.key_log_path ), opt_keylog_path, sizeof(tile->quic.key_log_path) ) );
  } else {
    tile->quic.key_log_path[ 0 ] = '\0';
  }
  th->tile = tile;

  ulong fp = scratch_footprint( tile );
  FD_TEST( fp > sizeof(fd_quic_ctx_t) );
  void * tile_mem = fd_wksp_alloc_laddr( th->wksp, scratch_align(), fp, 1UL );
  FD_TEST( tile_mem );
  th->topo->objs[ tile->tile_obj_id ].offset    = fd_wksp_gaddr_fast( th->wksp, tile_mem );
  th->topo->objs[ tile->tile_obj_id ].footprint = fp;

  /* net_quic input link */
  fd_topo_link_t * net_in = fd_topob_link( th->topo, "net_quic", "wksp", TEST_LINK_DEPTH, FD_NET_MTU, 1UL );
  ulong net_in_data_sz = fd_dcache_req_data_sz( FD_NET_MTU, TEST_LINK_DEPTH, 1UL, 1 );
  void * net_in_m_mem  = fd_wksp_alloc_laddr( th->wksp, fd_mcache_align(), fd_mcache_footprint( TEST_LINK_DEPTH, 0UL ), 1UL );
  void * net_in_d_mem  = fd_wksp_alloc_laddr( th->wksp, fd_dcache_align(), fd_dcache_footprint( net_in_data_sz, 0UL ), 1UL );
  net_in->mcache = fd_mcache_join( fd_mcache_new( net_in_m_mem, TEST_LINK_DEPTH, 0UL, 0UL ) );
  net_in->dcache = fd_dcache_join( fd_dcache_new( net_in_d_mem, net_in_data_sz, 0UL ) );
  FD_TEST( net_in->mcache );
  FD_TEST( net_in->dcache );
  th->topo->objs[ net_in->dcache_obj_id ].wksp_id = tw->id;
  th->topo->objs[ net_in->dcache_obj_id ].offset  = fd_wksp_gaddr_fast( th->wksp, net_in_d_mem );
  fd_topob_tile_in( th->topo, "quic", 0UL, "wksp", "net_quic", 0UL, 0, 1 );
  th->net_in_mcache = net_in->mcache;
  th->net_in_dcache = net_in->dcache;
  th->net_in_chunk0 = fd_dcache_compact_chunk0( th->wksp, net_in->dcache );
  th->net_in_wmark  = fd_dcache_compact_wmark ( th->wksp, net_in->dcache, FD_NET_MTU );
  th->net_in_chunk  = th->net_in_chunk0;

  /* quic_verify output link */
  fd_topo_link_t * ver_out = fd_topob_link( th->topo, "quic_verify", "wksp", TEST_LINK_DEPTH, sizeof(fd_tpu_msg_t), TEST_REASM_CNT );
  ulong ver_data_sz = fd_tpu_reasm_req_data_sz( TEST_LINK_DEPTH, TEST_REASM_CNT );
  void * ver_m_mem  = fd_wksp_alloc_laddr( th->wksp, fd_mcache_align(), fd_mcache_footprint( TEST_LINK_DEPTH, 0UL ), 1UL );
  void * ver_d_mem  = fd_wksp_alloc_laddr( th->wksp, fd_dcache_align(), fd_dcache_footprint( ver_data_sz, 0UL ), 1UL );
  ver_out->mcache = fd_mcache_join( fd_mcache_new( ver_m_mem, TEST_LINK_DEPTH, 0UL, 0UL ) );
  ver_out->dcache = fd_dcache_join( fd_dcache_new( ver_d_mem, ver_data_sz, 0UL ) );
  FD_TEST( ver_out->mcache );
  FD_TEST( ver_out->dcache );
  th->topo->objs[ ver_out->dcache_obj_id ].wksp_id = tw->id;
  th->topo->objs[ ver_out->dcache_obj_id ].offset  = fd_wksp_gaddr_fast( th->wksp, ver_d_mem );
  fd_topob_tile_out( th->topo, "quic", 0UL, "quic_verify", 0UL );
  th->verify_out_mcache = ver_out->mcache;
  th->verify_out_dcache = ver_out->dcache;

  /* quic_net output link */
  fd_topo_link_t * net_out = fd_topob_link( th->topo, "quic_net", "wksp", TEST_LINK_DEPTH, FD_NET_MTU, 1UL );
  ulong net_out_data_sz = fd_dcache_req_data_sz( FD_NET_MTU, TEST_LINK_DEPTH, 1UL, 1 );
  void * net_out_m_mem  = fd_wksp_alloc_laddr( th->wksp, fd_mcache_align(), fd_mcache_footprint( TEST_LINK_DEPTH, 0UL ), 1UL );
  void * net_out_d_mem  = fd_wksp_alloc_laddr( th->wksp, fd_dcache_align(), fd_dcache_footprint( net_out_data_sz, 0UL ), 1UL );
  net_out->mcache = fd_mcache_join( fd_mcache_new( net_out_m_mem, TEST_LINK_DEPTH, 0UL, 0UL ) );
  net_out->dcache = fd_dcache_join( fd_dcache_new( net_out_d_mem, net_out_data_sz, 0UL ) );
  FD_TEST( net_out->mcache );
  FD_TEST( net_out->dcache );
  th->topo->objs[ net_out->dcache_obj_id ].wksp_id = tw->id;
  th->topo->objs[ net_out->dcache_obj_id ].offset  = fd_wksp_gaddr_fast( th->wksp, net_out_d_mem );
  fd_topob_tile_out( th->topo, "quic", 0UL, "quic_net", 0UL );
  th->net_out_mcache = net_out->mcache;
  th->net_out_dcache = net_out->dcache;

  /* Run tile init */
  privileged_init( th->topo, th->tile );
  unprivileged_init( th->topo, th->tile );
  th->ctx = fd_topo_obj_laddr( th->topo, th->tile->tile_obj_id );

  /* Verify slow_seed was explicitly wiped during unprivileged_init */
  uchar zeros[ 32 ];
  fd_memset( zeros, 0, sizeof(zeros) );
  FD_TEST( fd_memeq( th->ctx->slow_seed, zeros, sizeof(zeros) ) );

  /* Setup stem context */
  th->out_mcaches[ OUT_IDX_VERIFY ] = th->verify_out_mcache;
  th->out_mcaches[ OUT_IDX_NET    ] = th->net_out_mcache;
  th->out_depths [ OUT_IDX_VERIFY ] = TEST_LINK_DEPTH;
  th->out_depths [ OUT_IDX_NET    ] = TEST_LINK_DEPTH;
  th->out_seqs   [ OUT_IDX_VERIFY ] = 0UL;
  th->out_seqs   [ OUT_IDX_NET    ] = 0UL;
  th->out_rel    [ OUT_IDX_VERIFY ] = 0;
  th->out_rel    [ OUT_IDX_NET    ] = 0;
  th->cr_avail   [ OUT_IDX_VERIFY ] = TEST_LINK_DEPTH;
  th->cr_avail   [ OUT_IDX_NET    ] = TEST_LINK_DEPTH;
  th->min_cr_avail                  = TEST_LINK_DEPTH;

  th->stem.mcaches             = th->out_mcaches;
  th->stem.depths              = th->out_depths;
  th->stem.seqs                = th->out_seqs;
  th->stem.out_reliable        = th->out_rel;
  th->stem.cr_avail            = th->cr_avail;
  th->stem.min_cr_avail        = &th->min_cr_avail;
  th->stem.cr_decrement_amount = 0U;
  th->stem.caught_up           = 1;
  th->ctx->stem                = &th->stem;
}

static void
tile_harness_init_ex( struct tile_harness * th,
                      int                   retry,
                      uint                  conn_cnt,
                      uint                  hs_cnt ) {
  tile_harness_init_keylog( th, retry, conn_cnt, hs_cnt, NULL );
}

static void
tile_harness_init( struct tile_harness * th,
                   int                   retry ) {
  tile_harness_init_ex( th, retry, (uint)TEST_CONN_CNT, (uint)TEST_HS_CNT );
}

static void
quic_ctx_fini( fd_quic_ctx_t * ctx ) {
  if( !ctx ) return;
  if( ctx->conn_pool ) {
    for( uint i=0U; i<ctx->conn_cnt; i++ ) {
      if( ctx->conn_pool[ i ].conn->state != FD_SLOW_CONN_STATE_INVALID ) {
        quic_finalize_conn( ctx, &ctx->conn_pool[ i ], 0 );
      }
    }
  }
  fd_wheel_delete( ctx->wheel );
  fd_slow_cid_map_fini( ctx->cid_map );
  fd_slow_odcid_map_fini( ctx->odcid_map );
  fd_slow_retry_fini( ctx->retry );
  fd_slow_tls_fini( ctx->tls );
  fd_chacha_rng_delete( fd_chacha_rng_leave( ctx->rng ) );
  if( ctx->inflight_pool ) fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( ctx->inflight_pool ) );
  if( ctx->ip_guard )      fd_slow_ip_guard_delete( ctx->ip_guard );
  if( ctx->qos )           fd_slow_qos_delete( ctx->qos );
  if( ctx->keylog_stream.wbuf ) {
    (void)fd_io_buffered_ostream_flush( &ctx->keylog_stream );
    fd_io_buffered_ostream_fini( &ctx->keylog_stream );
    ctx->keylog_stream.wbuf = NULL;
  }
  if( ctx->keylog_fd >= 0 ) {
    close( ctx->keylog_fd );
    ctx->keylog_fd = -1;
  }
  fd_memzero_explicit( ctx->keylog_buf,   sizeof(ctx->keylog_buf)   );
  fd_memzero_explicit( ctx->tls_priv_key, sizeof(ctx->tls_priv_key) );
  fd_memzero_explicit( ctx->slow_seed,    sizeof(ctx->slow_seed)    );
}

static void
tile_harness_fini( struct tile_harness * th ) {
  if( th->ctx ) quic_ctx_fini( th->ctx );
  free( th->topo );
  fd_wksp_delete_anonymous( th->wksp );
}

/* Inject one Ethernet frame into the tile via before_frag -> during_frag -> after_frag */
static void
tile_inject_eth( struct tile_harness * th,
                 uchar const *         frame,
                 ulong                 frame_sz,
                 ulong                 proto,
                 uint                  sig_ip,
                 ushort                sig_port,
                 ulong                 hdr_sz ) {
  uchar * dst = fd_chunk_to_laddr( th->wksp, th->net_in_chunk );
  fd_memcpy( dst, frame, frame_sz );
  ulong sig = fd_disco_netmux_sig( sig_ip, sig_port, sig_ip, proto, hdr_sz );
  ulong seq = th->net_in_seq++;

  FD_TEST( before_frag( th->ctx, 0UL, seq, sig ) == 0 );
  during_frag( th->ctx, 0UL, seq, sig, th->net_in_chunk, frame_sz, 0UL );
  after_frag( th->ctx, 0UL, seq, sig, frame_sz, 0UL, 0UL, &th->stem );

  th->net_in_chunk = fd_dcache_compact_next( th->net_in_chunk, FD_NET_MTU, th->net_in_chunk0, th->net_in_wmark );
}

static void
tile_inject_udp( struct tile_harness * th,
                 ulong                 proto,
                 uint                  src_ip4,
                 ushort                src_port,
                 uint                  dst_ip4,
                 ushort                dst_port,
                 uchar const *         payload,
                 ulong                 payload_sz ) {
  uchar eth[ FD_NET_MTU ];
  ulong eth_sz = build_eth_ip4_udp( eth, sizeof(eth), src_ip4, src_port, dst_ip4, dst_port, payload, payload_sz );
  tile_inject_eth( th, eth, eth_sz, proto, src_ip4, src_port, FD_QUIC_TX_HDR_SZ );
}

/* Deliver all queued client TX packets into the tile */
static ulong
pump_cli_to_tile( struct tile_harness *  th,
                  slow_test_owned_ep_t * cli ) {
  ulong cnt = 0UL;
  slow_test_pkt_t p;
  while( slow_test_tx_q_pop( &cli->tx_q, &p ) ) {
    tile_inject_udp( th, DST_PROTO_TPU_QUIC, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz );
    cnt++;
  }
  return cnt;
}

/* Drain all packets published on quic_net, validate Eth+IPv4+UDP headers,
   and feed QUIC payloads into composable test client (if non-NULL) */
static ulong
pump_tile_to_cli( struct tile_harness *  th,
                  slow_test_owned_ep_t * cli,
                  long                   now ) {
  ulong cnt = 0UL;
  while( th->net_out_rd_seq < th->out_seqs[ OUT_IDX_NET ] ) {
    fd_frag_meta_t const * m = &th->net_out_mcache[ fd_mcache_line_idx( th->net_out_rd_seq, TEST_LINK_DEPTH ) ];
    FD_TEST( fd_disco_netmux_sig_proto( m->sig ) == DST_PROTO_OUTGOING );
    FD_TEST( m->sz >= FD_QUIC_TX_HDR_SZ );

    uchar const * l2       = fd_chunk_to_laddr_const( th->ctx->net_out_mem, m->chunk );
    ushort        eth_type = fd_ushort_bswap( FD_LOAD( ushort, l2 + offsetof( fd_eth_hdr_t, net_type ) ) );
    FD_TEST( eth_type == FD_ETH_HDR_TYPE_IP );

    fd_ip4_hdr_t ip4;
    fd_memcpy( &ip4, l2 + sizeof(fd_eth_hdr_t), sizeof(fd_ip4_hdr_t) );
    FD_TEST( FD_IP4_GET_VERSION( ip4 ) == 4U );
    FD_TEST( FD_IP4_GET_LEN( ip4 ) == sizeof(fd_ip4_hdr_t) );
    FD_TEST( ip4.protocol == FD_IP4_HDR_PROTOCOL_UDP );
    FD_TEST( fd_ip4_hdr_check_fast( &ip4 ) == 0U );

    fd_udp_hdr_t udp;
    fd_memcpy( &udp, l2 + sizeof(fd_eth_hdr_t) + sizeof(fd_ip4_hdr_t), sizeof(fd_udp_hdr_t) );
    ulong udp_len = (ulong)fd_ushort_bswap( udp.net_len );
    FD_TEST( udp_len >= sizeof(fd_udp_hdr_t) );
    FD_TEST( FD_QUIC_TX_HDR_SZ + (udp_len - sizeof(fd_udp_hdr_t)) == m->sz );

    uchar const * quic_buf = l2 + FD_QUIC_TX_HDR_SZ;
    ulong         quic_sz  = udp_len - sizeof(fd_udp_hdr_t);

    if( cli ) {
      ulong closed_before = cli->ep.metrics.conn_closed_cnt;
      slow_test_ep_rx_pkt( &cli->ep, ip4.saddr, fd_ushort_bswap( udp.net_sport ),
                           ip4.daddr, fd_ushort_bswap( udp.net_dport ), quic_buf, quic_sz, now );
      slow_test_ep_service_lh( &cli->ep, 64UL, now );
      FD_TEST( cli->ep.metrics.conn_closed_cnt == closed_before );
    }
    th->net_out_rd_seq++;
    cnt++;
  }
  return cnt;
}

static void
test_seccomp_and_metrics( struct tile_harness * th ) {
  int out_fds[ 4 ];
  ulong nfds = populate_allowed_fds( th->topo, th->tile, 4UL, out_fds );
  FD_TEST( nfds >= 1UL );
  FD_TEST( nfds <= 3UL );
  FD_TEST( out_fds[ 0 ] == STDERR_FILENO );

  struct sock_filter filter[ 64 ];
  ulong instrs = populate_allowed_seccomp( th->topo, th->tile, 64UL, filter );
  FD_TEST( instrs > 0UL );
  FD_TEST( instrs <= 64UL );

  void * metric_mem = aligned_alloc( FD_METRICS_ALIGN, FD_METRICS_FOOTPRINT( 1UL ) );
  FD_TEST( metric_mem );
  ulong * metrics = fd_metrics_join( fd_metrics_new( metric_mem, 1UL ) );
  FD_TEST( metrics );
  fd_metrics_register( metrics );

  metrics_write( th->ctx );

  ulong conn_cap   = FD_MGAUGE_GET( QUIC, CONN_CAPACITY );
  ulong conn_free  = FD_MGAUGE_GET( QUIC, CONN_FREE );
  ulong conn_hs    = FD_MGAUGE_GET( QUIC, CONN_USED_HANDSHAKE );
  ulong conn_act   = FD_MGAUGE_GET( QUIC, CONN_USED_ACTIVE );
  ulong conn_close = FD_MGAUGE_GET( QUIC, CONN_USED_CLOSING );
  FD_TEST( conn_cap == TEST_CONN_CNT );
  FD_TEST( conn_hs + conn_act + conn_close + conn_free == conn_cap );

  fd_metrics_base_tl = NULL;
  free( fd_metrics_delete( fd_metrics_leave( metrics ) ) );
}

/* check_conn_used checks the ConnUsed gauges at time now. */

static void
check_conn_used( fd_quic_ctx_t * ctx,
                 ulong           handshake,
                 ulong           active,
                 ulong           closing ) {
  void * mmem = aligned_alloc( FD_METRICS_ALIGN, FD_METRICS_FOOTPRINT( 1UL ) );
  FD_TEST( mmem );
  ulong * mm = fd_metrics_join( fd_metrics_new( mmem, 1UL ) );
  fd_metrics_register( mm );
  metrics_write( ctx );
  FD_TEST( FD_MGAUGE_GET( QUIC, CONN_USED_HANDSHAKE ) == handshake );
  FD_TEST( FD_MGAUGE_GET( QUIC, CONN_USED_ACTIVE    ) == active    );
  FD_TEST( FD_MGAUGE_GET( QUIC, CONN_USED_CLOSING   ) == closing   );
  fd_metrics_base_tl = NULL;
  free( fd_metrics_delete( fd_metrics_leave( mm ) ) );
}

static void
test_e2e_retry_and_tpu_reasm( void ) {
  FD_LOG_NOTICE(( "test_e2e_retry_and_tpu_reasm" ));

  struct tile_harness th;
  tile_harness_init( &th, 1 /* retry=1 */ );
  FD_TEST( th.ctx->retry_enabled == 1U );

  test_seccomp_and_metrics( &th );

  long now = th.ctx->now;
  slow_test_owned_ep_t cli;
  cli_ep_init( &cli, 0x01U, now );

  uint   cli_ip4  = FD_IP4_ADDR( 198, 51, 100, 10 );
  ushort cli_port = 40001U;
  uint   srv_ip4  = FD_IP4_ADDR( 203, 0, 113, 1 );
  ushort srv_port = 8009U;

  fd_slow_conn_t * conn = cli_ep_connect( &cli, srv_ip4, srv_port, cli_ip4, cli_port, now );
  FD_TEST( conn != NULL );

  /* Drive handshake through tile with strict 1-RTT-first scheduling until
     both client and server have completed handshake (server frees HS state). */
  int charge_busy = 0;
  int poll_in     = 1;
  for( ulong round=0UL; round<16UL && (!cli.ep.rec.hs_complete_cnt || th.ctx->ip_guard->active_cnt != 0UL || cli.tx_q.cnt); round++ ) {
    now += 1000000L; /* +1 ms */
    th.ctx->now = now;

    ulong sent = pump_cli_to_tile( &th, &cli );
    if( round == 0UL ) {
      /* Both ClientHello packets must defer into qos during after_frag */
      FD_TEST( sent == 2UL );
      FD_TEST( fd_slow_qos_has_pending_lh( th.ctx->qos ) );
      FD_TEST( th.ctx->metrics.retry_tx_cnt == 0UL );
      FD_TEST( th.ctx->metrics.conn_retry_cnt == 0UL );
      FD_TEST( next_deadline( th.ctx ) != LONG_MAX );
    }

    th.stem.caught_up = 1;
    charge_busy = 0;
    after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );

    pump_tile_to_cli( &th, &cli, now );
  }

  FD_TEST( cli.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( conn->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( th.ctx->metrics.retry_tx_cnt == 2UL ); /* one per ClientHello packet */
  FD_TEST( th.ctx->metrics.conn_retry_cnt == 1UL );
  FD_TEST( th.ctx->conn_cnt - th.ctx->conn_free_cnt == 1UL );
  FD_TEST( th.ctx->ip_guard->active_cnt == 0UL );

  /* 1) Fast-path single-packet TPU transaction executes inline in after_frag */
  uchar txn1[ 250 ];
  for( ulong i=0UL; i<sizeof(txn1); i++ ) txn1[ i ] = (uchar)( i ^ 0xA5U );
  (void)cli_ep_send_uni_stream( &cli, conn, txn1, sizeof(txn1), 1, now );
  FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );

  /* Verify delivery without calling after_credit */
  FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == 1UL );
  FD_TEST( th.ctx->metrics.txns_received_quic_fast == 1UL );
  {
    fd_frag_meta_t const * m = &th.verify_out_mcache[ fd_mcache_line_idx( 0UL, TEST_LINK_DEPTH ) ];
    fd_tpu_msg_t const * msg = fd_chunk_to_laddr_const( th.ctx->verify_out_mem, m->chunk );
    FD_TEST( msg->hdr.payload_sz  == sizeof(txn1) );
    FD_TEST( msg->hdr.source_ipv4 == cli_ip4 );
    FD_TEST( msg->hdr.source_tpu  == FD_TXN_M_TPU_SOURCE_QUIC );
    FD_TEST( fd_memeq( msg->payload, txn1, sizeof(txn1) ) );
  }

  /* 2) Multi-packet fragmented TPU transaction via fd_tpu_reasm */
  uchar txn2[ 1100 ];
  for( ulong i=0UL; i<sizeof(txn2); i++ ) txn2[ i ] = (uchar)( (i * 7UL) & 0xffUL );
  ulong frag_sid = cli_ep_send_uni_stream( &cli, conn, txn2, 600UL, 0, now );
  FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
  FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == 1UL );
  FD_TEST( th.ctx->metrics.reasm_started == 1UL );
  FD_TEST( th.ctx->metrics.reasm_active  == 1L );

  cli_ep_send_stream( &cli, conn, frag_sid, 600UL, txn2 + 600UL, 500UL, 1, now );
  FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
  FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == 2UL );
  FD_TEST( th.ctx->metrics.reasm_active == 0L );
  FD_TEST( th.ctx->metrics.txns_received_quic_frag == 1UL );
  {
    fd_frag_meta_t const * m = &th.verify_out_mcache[ fd_mcache_line_idx( 1UL, TEST_LINK_DEPTH ) ];
    fd_tpu_msg_t const * msg = fd_chunk_to_laddr_const( th.ctx->verify_out_mem, m->chunk );
    FD_TEST( msg->hdr.payload_sz  == sizeof(txn2) );
    FD_TEST( msg->hdr.source_ipv4 == cli_ip4 );
    FD_TEST( msg->hdr.source_tpu  == FD_TXN_M_TPU_SOURCE_QUIC );
    FD_TEST( fd_memeq( msg->payload, txn2, sizeof(txn2) ) );
  }

  /* 3) Legacy TPU/UDP packet */
  uchar udp_txn[ 200 ];
  fd_memset( udp_txn, 0x3C, sizeof(udp_txn) );
  tile_inject_udp( &th, DST_PROTO_TPU_UDP, cli_ip4, 55555U, srv_ip4, 8003U, udp_txn, sizeof(udp_txn) );
  FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == 3UL );
  FD_TEST( th.ctx->metrics.txns_received_udp == 1UL );

  /* 4) Malformed Eth/IPv4/UDP packets must be counted & dropped safely */
  uchar bad_eth[ 30 ];
  fd_memset( bad_eth, 0, sizeof(bad_eth) );
  tile_inject_eth( &th, bad_eth, sizeof(bad_eth), DST_PROTO_TPU_QUIC, cli_ip4, 1234U, FD_QUIC_TX_HDR_SZ );
  FD_TEST( th.ctx->metrics.pkt_net_hdr_err_cnt == 1UL );

  /* Wrong EtherType (non-IPv4) */
  uchar bad_type_eth[ FD_NET_MTU ];
  ulong bad_type_sz = build_eth_ip4_udp( bad_type_eth, sizeof(bad_type_eth), cli_ip4, 1234U, srv_ip4, srv_port, txn1, 64UL );
  FD_STORE( ushort, bad_type_eth + offsetof( fd_eth_hdr_t, net_type ), fd_ushort_bswap( FD_ETH_HDR_TYPE_ARP ) );
  tile_inject_eth( &th, bad_type_eth, bad_type_sz, DST_PROTO_TPU_QUIC, cli_ip4, 1234U, FD_QUIC_TX_HDR_SZ );
  FD_TEST( th.ctx->metrics.pkt_net_hdr_err_cnt == 2UL );

  /* Zero source IP (0.0.0.0) */
  tile_inject_udp( &th, DST_PROTO_TPU_QUIC, 0U, 1234U, srv_ip4, srv_port, txn1, 64UL );
  FD_TEST( th.ctx->metrics.pkt_net_hdr_err_cnt == 3UL );

  /* Zero source port */
  tile_inject_udp( &th, DST_PROTO_TPU_QUIC, cli_ip4, 0U, srv_ip4, srv_port, txn1, 64UL );
  FD_TEST( th.ctx->metrics.pkt_net_hdr_err_cnt == 4UL );

  /* Fragmented IPv4 packet (MF bit set) */
  uchar bad_frag_eth[ FD_NET_MTU ];
  ulong bad_frag_sz = build_eth_ip4_udp( bad_frag_eth, sizeof(bad_frag_eth), cli_ip4, 1234U, srv_ip4, srv_port, txn1, 64UL );
  FD_STORE( ushort, bad_frag_eth + sizeof(fd_eth_hdr_t) + offsetof( fd_ip4_hdr_t, net_frag_off ),
            fd_ushort_bswap( FD_IP4_HDR_FRAG_OFF_MF ) );
  tile_inject_eth( &th, bad_frag_eth, bad_frag_sz, DST_PROTO_TPU_QUIC, cli_ip4, 1234U, FD_QUIC_TX_HDR_SZ );
  FD_TEST( th.ctx->metrics.pkt_net_hdr_err_cnt == 5UL );

  /* Zero destination IP (0.0.0.0) and zero destination port */
  tile_inject_udp( &th, DST_PROTO_TPU_QUIC, cli_ip4, 1234U, 0U, srv_port, txn1, 64UL );
  FD_TEST( th.ctx->metrics.pkt_net_hdr_err_cnt == 6UL );

  tile_inject_udp( &th, DST_PROTO_TPU_QUIC, cli_ip4, 1234U, srv_ip4, 0U, txn1, 64UL );
  FD_TEST( th.ctx->metrics.pkt_net_hdr_err_cnt == 7UL );

  /* Short Initial (<1200B) increments UNDERSIZE only, not HEADER_INVALID */
  uchar short_init[ 64 ];
  fd_memset( short_init, 0, sizeof(short_init) );
  short_init[ 0 ]  = 0xc0U;
  FD_STORE( uint, short_init + 1UL, fd_uint_bswap( FD_SLOW_QUIC_V1 ) );
  short_init[ 5 ]  = 8U;
  short_init[ 14 ] = 8U;
  tile_inject_udp( &th, DST_PROTO_TPU_QUIC, cli_ip4, 5555U, srv_ip4, srv_port, short_init, sizeof(short_init) );
  {
    void * mmem = aligned_alloc( FD_METRICS_ALIGN, FD_METRICS_FOOTPRINT( 1UL ) );
    FD_TEST( mmem );
    ulong * mm = fd_metrics_join( fd_metrics_new( mmem, 1UL ) );
    fd_metrics_register( mm );
    metrics_write( th.ctx );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_UNDERSIZE      ) == 1UL );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_HEADER_INVALID ) == 0UL );
    FD_TEST( FD_MCNT_GET( QUIC, INITIAL_PKT_RX_NONE        ) == 2UL );
    FD_TEST( FD_MCNT_GET( QUIC, INITIAL_PKT_RX_RETRY_TOKEN ) >= 1UL );
    FD_TEST( FD_MCNT_GET( QUIC, INITIAL_PKT_RX_OTHER       ) == 0UL );
    FD_TEST( FD_MCNT_GET( QUIC, INITIAL_PKT_RX_NONE ) +
             FD_MCNT_GET( QUIC, INITIAL_PKT_RX_RETRY_TOKEN ) == th.ctx->qos->init_head );
    FD_TEST( FD_MCNT_GET( QUIC, RETRY_PKT_TX               ) == 2UL );
    FD_TEST( FD_MCNT_GET( QUIC, CONN_RETRIED               ) == 1UL );

    /* Unsupported QUIC version Long Header increments VERSION_UNSUPPORTED, not HEADER_INVALID */
    uchar bad_ver[ 64 ];
    fd_memset( bad_ver, 0, sizeof(bad_ver) );
    bad_ver[ 0 ] = 0xc0U;
    FD_STORE( uint, bad_ver + 1UL, fd_uint_bswap( 0x6b3343cfU ) ); /* QUIC v2 */
    tile_inject_udp( &th, DST_PROTO_TPU_QUIC, cli_ip4, 5555U, srv_ip4, srv_port, bad_ver, sizeof(bad_ver) );
    metrics_write( th.ctx );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_VERSION_UNSUPPORTED ) == 1UL );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_HEADER_INVALID      ) == 0UL );

    fd_metrics_base_tl = NULL;
    free( fd_metrics_delete( fd_metrics_leave( mm ) ) );
  }

  /* 5) Start an incomplete fragmented reassembly, close conn, verify CLOSING and finalize abandons it */
  (void)cli_ep_send_uni_stream( &cli, conn, txn2, 300UL, 0, now );
  FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
  FD_TEST( th.ctx->metrics.reasm_active == 1L );

  check_conn_used( th.ctx, 0UL, 1UL, 0UL );

  cli_ep_close_conn( &cli, conn, 0UL, 0, now );
  FD_TEST( pump_cli_to_tile( &th, &cli ) >= 1UL );
  check_conn_used( th.ctx, 0UL, 0UL, 1UL );

  /* Advance time past drain period so server finalizes connection via wheel timer */
  now += 5000000000L; /* +5 s */
  th.ctx->now = now;
  (void)quic_service_timers( th.ctx, now );
  FD_TEST( th.ctx->metrics.reasm_active == 0L );
  FD_TEST( th.ctx->metrics.reasm_abandoned == 1UL );
  FD_TEST( th.ctx->conn_cnt - th.ctx->conn_free_cnt == 0UL );
  FD_TEST( th.ctx->conn_free_cnt == TEST_CONN_CNT );

  test_seccomp_and_metrics( &th );

  cli_ep_fini( &cli );
  tile_harness_fini( &th );
}

static void
test_1rtt_priority_and_ip_guard( void ) {
  FD_LOG_NOTICE(( "test_1rtt_priority_and_ip_guard" ));

  struct tile_harness th;
  tile_harness_init( &th, 0 /* retry=0 */ );
  FD_TEST( th.ctx->retry_enabled == 0U );

  long now = th.ctx->now;
  slow_test_owned_ep_t legit_cli;
  cli_ep_init( &legit_cli, 0x02U, now );

  uint   legit_ip4 = FD_IP4_ADDR( 198, 51, 100, 20 );
  uint   atk_ip4   = FD_IP4_ADDR( 10,  99,   0,  1 );
  uint   srv_ip4   = FD_IP4_ADDR( 203,  0, 113,  1 );
  ushort srv_port  = 8009U;

  /* Establish legitimate client first (binary Retry OFF => 0 extra RTTs) */
  fd_slow_conn_t * conn = cli_ep_connect( &legit_cli, srv_ip4, srv_port, legit_ip4, 41000U, now );
  FD_TEST( conn != NULL );

  int charge_busy = 0;
  int poll_in     = 1;
  for( ulong r=0UL; r<16UL && (!legit_cli.ep.rec.hs_complete_cnt || th.ctx->ip_guard->active_cnt != 0UL || legit_cli.tx_q.cnt || fd_slow_qos_has_pending_lh( th.ctx->qos )); r++ ) {
    now += 1000000L;
    th.ctx->now = now;
    pump_cli_to_tile( &th, &legit_cli );
    th.stem.caught_up = 1;
    after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    pump_tile_to_cli( &th, &legit_cli, now );
  }
  FD_TEST( legit_cli.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( th.ctx->metrics.conn_retry_cnt == 0UL );

  /* 70B Ethernet frame (28B UDP payload < 29B universal floor) drops
     immediately in after_frag before touching IPv4/UDP/qos */
  {
    ulong err_before    = th.ctx->metrics.pkt_net_hdr_err_cnt;
    ulong filter_before = th.ctx->qos->metrics.filter_drop_cnt;
    uchar short_pay[ FD_SLOW_QOS_1RTT_MIN_SZ - 1UL ];
    fd_memset( short_pay, 0x43, sizeof(short_pay) );
    uchar eth[ FD_NET_MTU ];
    ulong eth_sz = build_eth_ip4_udp(
        eth, sizeof(eth), atk_ip4, 55555U, srv_ip4, srv_port, short_pay, sizeof(short_pay) );
    FD_TEST( eth_sz == FD_QUIC_TX_HDR_SZ + FD_SLOW_QOS_1RTT_MIN_SZ - 1UL );
    tile_inject_eth( &th, eth, eth_sz, DST_PROTO_TPU_QUIC, atk_ip4, 55555U, FD_QUIC_TX_HDR_SZ );
    FD_TEST( th.ctx->metrics.pkt_net_hdr_err_cnt == err_before + 1UL );
    FD_TEST( th.ctx->qos->metrics.filter_drop_cnt == filter_before );
  }

  /* Build a valid-looking 1200B Initial datagram from attacker IP */
  uchar atk_init[ 1200 ];
  fd_memset( atk_init, 0, sizeof(atk_init) );
  atk_init[ 0 ]  = 0xc0U; /* Long Header, Initial, Fixed Bit=1 */
  FD_STORE( uint, atk_init + 1UL, fd_uint_bswap( FD_SLOW_QUIC_V1 ) );
  atk_init[ 5 ]  = 8U;    /* dcid_len */
  atk_init[ 14 ] = 8U;    /* scid_len */

  /* Interleave 40 attacker Initials with 10 legitimate 1-RTT txns without calling after_credit */
  ulong init_deq_before = th.ctx->qos->init_head;
  uchar txn[ 200 ];
  fd_memset( txn, 0x5A, sizeof(txn) );

  for( ulong k=0UL; k<10UL; k++ ) {
    for( ulong f=0UL; f<4UL; f++ ) {
      FD_STORE( ulong, atk_init + 6UL, 0x11110000UL + k * 10UL + f );
      tile_inject_udp( &th, DST_PROTO_TPU_QUIC, atk_ip4, (ushort)( 50000U + k * 4U + f ),
                       srv_ip4, srv_port, atk_init, sizeof(atk_init) );
    }

    (void)cli_ep_send_uni_stream( &legit_cli, conn, txn, sizeof(txn), 1, now );
    FD_TEST( pump_cli_to_tile( &th, &legit_cli ) == 1UL );
  }

  /* All 10 legitimate 1-RTT transactions deliver immediately with zero Initials drained */
  FD_TEST( th.ctx->metrics.txns_received_quic_fast == 10UL );
  FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == 10UL );
  FD_TEST( th.ctx->qos->init_head == init_deq_before );
  FD_TEST( fd_slow_qos_init_cnt( th.ctx->qos ) == 40UL );

  /* Inject 80 additional attacker Initials (120+ total incoming packets since
     last LH drain) while stem.caught_up == 0: after_credit must drain ZERO
     Long Header packets until stem.caught_up == 1. */
  th.stem.caught_up = 0;
  for( ulong k=0UL; k<80UL; k++ ) {
    FD_STORE( ulong, atk_init + 6UL, 0x22220000UL + k );
    tile_inject_udp( &th, DST_PROTO_TPU_QUIC, atk_ip4, (ushort)( 51000U + k ),
                     srv_ip4, srv_port, atk_init, sizeof(atk_init) );
    charge_busy = 0;
    after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    FD_TEST( charge_busy == 0 );
  }
  FD_TEST( th.ctx->qos->init_head == init_deq_before );
  FD_TEST( fd_slow_qos_init_cnt( th.ctx->qos ) == 120UL );

  /* Once stem.caught_up == 1, after_credit drains exactly 1 LH packet per call */
  th.stem.caught_up = 1;
  charge_busy       = 0;
  after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
  FD_TEST( charge_busy == 1 );
  FD_TEST( fd_slow_qos_init_cnt( th.ctx->qos ) == 119UL );

  charge_busy = 0;
  after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
  FD_TEST( charge_busy == 1 );
  FD_TEST( fd_slow_qos_init_cnt( th.ctx->qos ) == 118UL );

  /* Drain remaining dummy Initials from queue */
  while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
    after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
  }
  pump_tile_to_cli( &th, NULL, now );

  /* Per-IPv4 handshake anti-squatting: 6 authentic ClientHellos (2 Initials
     each) from one IPv4 are capped at FD_SLOW_IP_GUARD_DEFAULT_PER_IP (4),
     rejecting 2. */
  slow_test_owned_ep_t atk_cli;
  cli_ep_init( &atk_cli, 0x03U, now );
  for( uint i=0U; i<6U; i++ ) {
    FD_TEST( cli_ep_connect( &atk_cli, srv_ip4, srv_port, atk_ip4, (ushort)( 60000U + i ), now ) != NULL );
  }
  FD_TEST( pump_cli_to_tile( &th, &atk_cli ) == 12UL );
  while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
    th.stem.caught_up = 1;
    after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
  }
  pump_tile_to_cli( &th, NULL, now );

  FD_TEST( fd_slow_ip_guard_ip_cnt( th.ctx->ip_guard, atk_ip4 ) == FD_SLOW_IP_GUARD_DEFAULT_PER_IP );
  FD_TEST( th.ctx->metrics.hs_err_peer_limit_cnt == 4UL );

  /* Established TPU connections are not rate-limited: send 24 1-RTT txns
     back-to-back in the same nanosecond. */
  for( ulong b=0UL; b<24UL; b++ ) {
    (void)cli_ep_send_uni_stream( &legit_cli, conn, txn, sizeof(txn), 1, now );
    FD_TEST( pump_cli_to_tile( &th, &legit_cli ) == 1UL );
  }
  FD_TEST( th.ctx->metrics.txns_received_quic_fast == 34UL );
  FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == 34UL );

  /* Legitimate new client from a different IPv4 still connects cleanly despite attacker squatting */
  slow_test_owned_ep_t legit_cli2;
  cli_ep_init( &legit_cli2, 0x04U, now );
  uint legit_ip4_2 = FD_IP4_ADDR( 198, 51, 100, 21 );
  fd_slow_conn_t * conn2 = cli_ep_connect( &legit_cli2, srv_ip4, srv_port, legit_ip4_2, 42000U, now );
  FD_TEST( conn2 != NULL );
  for( ulong r=0UL; r<16UL && (!legit_cli2.ep.rec.hs_complete_cnt || legit_cli2.tx_q.cnt); r++ ) {
    now += 1000000L;
    th.ctx->now = now;
    pump_cli_to_tile( &th, &legit_cli2 );
    th.stem.caught_up = 1;
    after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    pump_tile_to_cli( &th, &legit_cli2, now );
  }
  FD_TEST( legit_cli2.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( conn2->state == FD_SLOW_CONN_STATE_ACTIVE );

  cli_ep_fini( &legit_cli2 );
  cli_ep_fini( &atk_cli );
  cli_ep_fini( &legit_cli );
  tile_harness_fini( &th );
}

static void
drive_cli_hs( struct tile_harness *  th,
              slow_test_owned_ep_t * cli,
              fd_slow_conn_t *       conn,
              long *                 now_p ) {
  int charge_busy = 0;
  int poll_in     = 1;
  for( ulong r=0UL; r<20UL && (conn->state != FD_SLOW_CONN_STATE_ACTIVE || th->ctx->ip_guard->active_cnt != 0UL || cli->tx_q.cnt); r++ ) {
    *now_p += 1000000L;
    th->ctx->now = *now_p;
    pump_cli_to_tile( th, cli );
    th->stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th->ctx->qos ) ) {
      after_credit( th->ctx, &th->stem, &poll_in, &charge_busy );
    }
    quic_service_timers( th->ctx, *now_p );
    pump_tile_to_cli( th, cli, *now_p );
  }
}

static void
test_lru_eviction_and_no_default_idle( void ) {
  FD_LOG_NOTICE(( "test_lru_eviction_and_no_default_idle" ));

  /* 1. Protocol idle timeout disabled + Retry ON + conn_cnt == 4:
     verify established conns do not time out after 60 s idle, enter
     Probation FIFO, PING never promotes/refreshes, txn publish promotes
     to Main LRU, Retry blocks unauthenticated Initials from evicting,
     and validated 5th conn evicts oldest Probation FIFO with immediate
     CONNECTION_CLOSE + finalize. */
  {
    struct tile_harness th;
    tile_harness_init_ex( &th, 1 /* retry */, 4U /* conn_cnt */, 2U /* hs_cnt */ );

    long   now      = th.ctx->now;
    uint   srv_ip4  = FD_IP4_ADDR( 203, 0, 113, 10 );
    ushort srv_port = 8009U;

    slow_test_owned_ep_t cli;
    fd_slow_conn_t *     c[ 6 ];
    cli_ep_init( &cli, 0x21U, now );

    /* Establish 4 connections C0..C3 filling the 4-slot table */
    for( uint i=0U; i<4U; i++ ) {
      uint cip = FD_IP4_ADDR( 198, 51, 100, (uchar)( 10U + i ) );
      c[ i ] = cli_ep_connect( &cli, srv_ip4, srv_port, cip, (ushort)( 41000U + i ), now );
      FD_TEST( c[ i ] != NULL );
      drive_cli_hs( &th, &cli, c[ i ], &now );
      FD_TEST( c[ i ]->state == FD_SLOW_CONN_STATE_ACTIVE );
    }

    FD_TEST( th.ctx->conn_free_cnt == 0U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB    ].cnt == 4U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN    ].cnt == 0U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_CLOSING ].cnt == 0U );
    FD_TEST( th.ctx->ip_guard->active_cnt == 0UL );
    FD_TEST( th.ctx->metrics.conn_lru_evicted_cnt == 0UL );

    /* Flush each client's delayed ACK for server's HANDSHAKE_DONE so
       server clears HANDSHAKE_DONE inline PTO timers, then verify
       wheel is completely empty, 0 inflight pages held, and survives 60 s idle. */
    now += 100000000L;
    th.ctx->now = now;
    for( uint i=0U; i<4U; i++ ) {
      if( fd_slow_ack_should_send( &c[ i ]->ack_rx, now ) ) {
        slow_test_tx_1rtt_ctrl( &cli.ep, c[ i ], now );
      }
    }
    pump_cli_to_tile( &th, &cli );
    quic_service_timers( th.ctx, now );
    pump_tile_to_cli( &th, &cli, now );
    FD_TEST( fd_wheel_cnt( th.ctx->wheel ) == 0UL );
    for( uint i=0U; i<4U; i++ ) {
      FD_TEST( th.ctx->conn_pool[ i ].conn->idle_timeout_ns == 0L );
      FD_TEST( th.ctx->conn_pool[ i ].conn->inflight_page_cnt == 0U );
    }

    now += 60000000000L;
    th.ctx->now = now;
    quic_service_timers( th.ctx, now );
    FD_TEST( th.ctx->metrics.conn_timeout_cnt == 0UL );
    FD_TEST( th.ctx->conn_cnt - th.ctx->conn_free_cnt == 4UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 4U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt == 0U );

    /* Record which server pool slot belongs to C0 vs C1 */
    uint c0_srv_idx = th.ctx->evict[ FD_QUIC_EVICT_PROB ].tail;
    uint c1_srv_idx = th.ctx->conn_pool[ c0_srv_idx ].lru_prev;
    FD_TEST( c1_srv_idx != FD_SLOW_IDX_NULL );

    /* Control-only 1-RTT PING on C0 MUST NOT promote C0 out of Probation
       or reorder Probation FIFO */
    cli_ep_send_ping( &cli, c[ 0 ], now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    pump_tile_to_cli( &th, &cli, now );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 4U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt == 0U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].tail == c0_srv_idx );

    /* Publish 1-RTT TPU txn on C0 -> promotes C0 to Main LRU MRU, C1 becomes prob tail */
    uchar txn[ 200 ];
    fd_memset( txn, 0x42, sizeof(txn) );
    (void)cli_ep_send_uni_stream( &cli, c[ 0 ], txn, sizeof(txn), 1, now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    FD_TEST( th.ctx->metrics.txns_received_quic_fast == 1UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt == 1U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 3U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].head == c0_srv_idx );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].tail == c1_srv_idx );

    /* Promote C2 to Main LRU as well so Main = [C2 (MRU), C0 (LRU)], Prob = [C3, C1] */
    (void)cli_ep_send_uni_stream( &cli, c[ 2 ], txn, sizeof(txn), 1, now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt == 2U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 2U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].tail == c0_srv_idx );

    /* Control-only PING on C0 (Main LRU tail) MUST NOT refresh Main LRU */
    cli_ep_send_ping( &cli, c[ 0 ], now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    pump_tile_to_cli( &th, &cli, now );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].tail == c0_srv_idx );

    /* Unauthenticated Initial (no Retry token) from a 5th IP gets stateless
       Retry and MUST NOT evict any established connection */
    slow_test_owned_ep_t spoof_cli;
    cli_ep_init( &spoof_cli, 0x22U, now );
    uint spoof_ip = FD_IP4_ADDR( 198, 51, 100, 99 );
    FD_TEST( cli_ep_connect( &spoof_cli, srv_ip4, srv_port, spoof_ip, 49000U, now ) != NULL );
    FD_TEST( pump_cli_to_tile( &th, &spoof_cli ) == 2UL );
    int charge_busy = 0;
    int poll_in     = 1;
    th.stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
      after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    }
    pump_tile_to_cli( &th, NULL, now );
    FD_TEST( th.ctx->metrics.retry_tx_cnt == 10UL );
    FD_TEST( th.ctx->metrics.conn_retry_cnt == 4UL );
    FD_TEST( th.ctx->metrics.conn_lru_evicted_cnt == 0UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 2U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt == 2U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].tail == c1_srv_idx );
    cli_ep_fini( &spoof_cli );

    /* Validated 5th client C4 completes Retry + handshake -> evicts C1 (oldest
       Probation FIFO), sends CONNECTION_CLOSE, and frees slot immediately
       (no 3 s drain hold) while C0, C2, C3, and C4 remain ACTIVE */
    uint c4_ip = FD_IP4_ADDR( 198, 51, 100, 50 );
    c[ 4 ] = cli_ep_connect( &cli, srv_ip4, srv_port, c4_ip, 41004U, now );
    FD_TEST( c[ 4 ] != NULL );
    drive_cli_hs( &th, &cli, c[ 4 ], &now );
    FD_TEST( c[ 4 ]->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( c[ 1 ]->state == FD_SLOW_CONN_STATE_DRAINING ); /* received CONNECTION_CLOSE */
    FD_TEST( th.ctx->metrics.conn_lru_evicted_cnt == 1UL );
    FD_TEST( th.ctx->conn_free_cnt == 0U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_CLOSING ].cnt == 0U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB    ].cnt == 2U ); /* C3, C4 */
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN    ].cnt == 2U ); /* C2, C0 */

    /* C0 and C4 both deliver 1-RTT TPU transactions (C4 promotes to Main) */
    ulong txns_before = th.ctx->metrics.txns_received_quic_fast;
    (void)cli_ep_send_uni_stream( &cli, c[ 0 ], txn, sizeof(txn), 1, now );
    (void)cli_ep_send_uni_stream( &cli, c[ 4 ], txn, sizeof(txn), 1, now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 2UL );
    FD_TEST( th.ctx->metrics.txns_received_quic_fast == txns_before + 2UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 1U ); /* C3 */
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt == 3U ); /* C4, C0, C2 */

    /* Put C0 (Main) into DRAINING via peer CONNECTION_CLOSE and verify a
       validated 6th client C5 evicts DRAINING C0 AHEAD of Probation C3 */
    cli_ep_close_conn( &cli, c[ 0 ], 0UL, 0, now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) >= 1UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_CLOSING ].cnt == 1U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN    ].cnt == 2U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB    ].cnt == 1U );

    uint c5_ip = FD_IP4_ADDR( 198, 51, 100, 51 );
    c[ 5 ] = cli_ep_connect( &cli, srv_ip4, srv_port, c5_ip, 41005U, now );
    FD_TEST( c[ 5 ] != NULL );
    drive_cli_hs( &th, &cli, c[ 5 ], &now );
    FD_TEST( c[ 5 ]->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( c[ 3 ]->state == FD_SLOW_CONN_STATE_ACTIVE ); /* Probation C3 spared */
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_CLOSING ].cnt == 0U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB    ].cnt == 2U ); /* C3, C5 */
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN    ].cnt == 2U ); /* C4, C2 */
    FD_TEST( th.ctx->metrics.conn_lru_evicted_cnt == 2UL );

    cli_ep_fini( &cli );
    tile_harness_fini( &th );
  }

  /* 2. In-flight handshake slots must never be evicted by LRU: when all
     conn slots hold active handshakes (evictable == 0), a new Initial is
     rejected without eviction. */
  {
    struct tile_harness th;
    tile_harness_init_ex( &th, 0 /* retry=0 */, 2U /* conn_cnt */, 2U /* hs_cnt */ );

    long   now      = th.ctx->now;
    uint   srv_ip4  = FD_IP4_ADDR( 203, 0, 113, 11 );
    ushort srv_port = 8009U;
    slow_test_owned_ep_t cli;
    cli_ep_init( &cli, 0x23U, now );

    /* Send 3 ClientHellos from 3 distinct /24s without completing any handshake */
    for( uint i=0U; i<3U; i++ ) {
      uint cip = FD_IP4_ADDR( 198, 51, (uchar)( 10U + i ), 1 );
      FD_TEST( cli_ep_connect( &cli, srv_ip4, srv_port, cip, (ushort)( 42000U + i ), now ) != NULL );
    }
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 6UL );
    int charge_busy = 0;
    int poll_in     = 1;
    th.stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
      after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    }
    pump_tile_to_cli( &th, NULL, now );

    FD_TEST( th.ctx->ip_guard->active_cnt == 2UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB    ].cnt == 0U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN    ].cnt == 0U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_CLOSING ].cnt == 0U );
    FD_TEST( th.ctx->metrics.conn_lru_evicted_cnt == 0UL );
    FD_TEST( th.ctx->metrics.hs_err_pool_full_cnt == 2UL );

    cli_ep_fini( &cli );
    tile_harness_fini( &th );
  }

  /* 3. With retry_enabled == 0 and a full table of established conns,
     spoofed-IP Initials (no Retry token) must receive a stateless Retry
     and MUST NOT evict established conns, while a real client echoing
     the Retry token (addr_validated == 1) evicts the oldest Probation/Main. */
  {
    struct tile_harness th;
    tile_harness_init_ex( &th, 0 /* retry=0 */, 2U /* conn_cnt */, 2U /* hs_cnt */ );

    long   now      = th.ctx->now;
    uint   srv_ip4  = FD_IP4_ADDR( 203, 0, 113, 12 );
    ushort srv_port = 8009U;
    slow_test_owned_ep_t cli;
    fd_slow_conn_t *     c[ 3 ];
    cli_ep_init( &cli, 0x24U, now );

    for( uint i=0U; i<2U; i++ ) {
      uint cip = FD_IP4_ADDR( 198, 51, 101, (uchar)( 10U + i ) );
      c[ i ] = cli_ep_connect( &cli, srv_ip4, srv_port, cip, (ushort)( 43000U + i ), now );
      FD_TEST( c[ i ] != NULL );
      drive_cli_hs( &th, &cli, c[ i ], &now );
      FD_TEST( c[ i ]->state == FD_SLOW_CONN_STATE_ACTIVE );
    }
    FD_TEST( th.ctx->conn_free_cnt == 0U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 2U );
    FD_TEST( th.ctx->metrics.retry_tx_cnt == 0UL );
    FD_TEST( th.ctx->metrics.conn_retry_cnt == 0UL );

    /* Spoofed-IP Initial (no Retry token) gets stateless Retry, zero eviction */
    slow_test_owned_ep_t spoof_cli;
    cli_ep_init( &spoof_cli, 0x25U, now );
    FD_TEST( cli_ep_connect( &spoof_cli, srv_ip4, srv_port, FD_IP4_ADDR( 198, 51, 101, 99 ), 49100U, now ) != NULL );
    FD_TEST( pump_cli_to_tile( &th, &spoof_cli ) == 2UL );
    int charge_busy = 0;
    int poll_in     = 1;
    th.stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
      after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    }
    pump_tile_to_cli( &th, NULL, now );
    FD_TEST( th.ctx->metrics.retry_tx_cnt == 2UL );
    FD_TEST( th.ctx->metrics.conn_retry_cnt == 0UL );
    FD_TEST( th.ctx->metrics.conn_lru_evicted_cnt == 0UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 2U );
    cli_ep_fini( &spoof_cli );

    /* Real client completes the forced Retry and evicts Probation tail */
    c[ 2 ] = cli_ep_connect( &cli, srv_ip4, srv_port, FD_IP4_ADDR( 198, 51, 101, 50 ), 43002U, now );
    FD_TEST( c[ 2 ] != NULL );
    drive_cli_hs( &th, &cli, c[ 2 ], &now );
    FD_TEST( c[ 2 ]->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( th.ctx->metrics.retry_tx_cnt == 4UL );
    FD_TEST( th.ctx->metrics.conn_retry_cnt == 1UL );
    FD_TEST( th.ctx->metrics.conn_lru_evicted_cnt == 1UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 2U );

    cli_ep_fini( &cli );
    tile_harness_fini( &th );
  }
}

static void
test_inline_hs_reasm_cap_retry_and_bogon( void ) {
  FD_LOG_NOTICE(( "test_inline_hs_reasm_cap_retry_and_bogon" ));

  /* 1. Inline Handshake + immediate 1-RTT ordering (both back-to-back
     and coalesced in a single datagram) while stem.caught_up == 0 and
     init_ring is flooded, plus static max stream/data limits. */
  {
    struct tile_harness th;
    tile_harness_init( &th, 0 /* retry=0 */ );
    FD_TEST( th.ctx->qos->init_cap == 4096UL );

    long   now      = th.ctx->now;
    uint   srv_ip4  = FD_IP4_ADDR( 203, 0, 113, 20 );
    ushort srv_port = 8009U;

    slow_test_owned_ep_t cli;
    cli_ep_init( &cli, 0x31U, now );
    uint cli_ip4 = FD_IP4_ADDR( 198, 51, 100, 30 );

    fd_slow_conn_t * conn = cli_ep_connect( &cli, srv_ip4, srv_port, cli_ip4, 44001U, now );
    FD_TEST( conn != NULL );

    /* Drain only the client's ClientHello so server sends Initial+Handshake */
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 2UL );
    int charge_busy = 0;
    int poll_in     = 1;
    th.stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
      after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    }
    pump_tile_to_cli( &th, &cli, now );

    /* Client is now ACTIVE with Handshake(Finished) queued in cli.tx_q */
    FD_TEST( conn->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( conn->tx_max_streams_uni == FD_SLOW_STATIC_STREAMS_MAX );
    FD_TEST( conn->tx_max_data == FD_SLOW_VARINT_MAX );
    FD_TEST( cli.tx_q.cnt > 0UL );

    /* Queue an immediate 1-RTT transaction right behind Handshake(Finished) */
    uchar txn[ 220 ];
    fd_memset( txn, 0x6B, sizeof(txn) );
    (void)cli_ep_send_uni_stream( &cli, conn, txn, sizeof(txn), 1, now );

    /* Simulate Initial flood with stem.caught_up == 0 (after_credit NOT called) */
    th.stem.caught_up = 0;
    ulong hs_enq_before = th.ctx->qos->hs_tail;
    FD_TEST( pump_cli_to_tile( &th, &cli ) >= 2UL );

    /* Handshake(Finished) executed inline in after_frag (never touched hs_ring)
       so the immediately following 1-RTT txn decrypted & published with 0 drops. */
    FD_TEST( th.ctx->qos->hs_tail == hs_enq_before );
    FD_TEST( th.ctx->ip_guard->active_cnt == 0UL );
    FD_TEST( th.ctx->metrics.txns_received_quic_fast == 1UL );
    FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == 1UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt == 1U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 0U );

    /* Drain any leftover Initial ACK from conn, then test coalesced
       [Handshake(Finished), 1-RTT(txn)] in ONE UDP datagram. */
    th.stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
      after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    }
    pump_tile_to_cli( &th, &cli, now );

    fd_slow_conn_t * conn2 = cli_ep_connect( &cli, srv_ip4, srv_port, FD_IP4_ADDR( 198, 51, 100, 31 ), 44002U, now );
    FD_TEST( conn2 != NULL );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 2UL );
    th.stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
      after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    }
    pump_tile_to_cli( &th, &cli, now );
    FD_TEST( conn2->state == FD_SLOW_CONN_STATE_ACTIVE );

    /* Extract conn2's Handshake(Finished) packet (skipping any Initial ACK) */
    slow_test_pkt_t hs_pkt;
    int             found_hs = 0;
    slow_test_pkt_t q_pkt;
    while( slow_test_tx_q_pop( &cli.tx_q, &q_pkt ) ) {
      if( fd_slow_qos_classify( q_pkt.buf, q_pkt.sz, 1 ) == FD_SLOW_QOS_TIER_HANDSHAKE ) {
        hs_pkt   = q_pkt;
        found_hs = 1;
        break;
      }
    }
    FD_TEST( found_hs );
    (void)cli_ep_send_uni_stream( &cli, conn2, txn, sizeof(txn), 1, now );
    FD_TEST( cli.tx_q.cnt == 1UL );
    slow_test_pkt_t rtt_pkt;
    FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &rtt_pkt ) );

    uchar coal[ FD_SLOW_UDP_PAYLOAD_MAX ];
    FD_TEST( hs_pkt.sz + rtt_pkt.sz <= sizeof(coal) );
    fd_memcpy( coal, hs_pkt.buf, hs_pkt.sz );
    fd_memcpy( coal + hs_pkt.sz, rtt_pkt.buf, rtt_pkt.sz );
    th.stem.caught_up = 0;
    tile_inject_udp( &th, DST_PROTO_TPU_QUIC, hs_pkt.src_ip4, hs_pkt.src_port,
                     srv_ip4, srv_port, coal, hs_pkt.sz + rtt_pkt.sz );
    FD_TEST( th.ctx->qos->hs_tail == hs_enq_before );
    FD_TEST( th.ctx->ip_guard->active_cnt == 0UL );
    FD_TEST( th.ctx->metrics.txns_received_quic_fast == 2UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt == 2U );

    /* Also verify a spoofed [Handshake, Initial] coalesced datagram never
       admits an Initial inline in after_frag (cannot bypass init_ring). */
    {
      uchar fake_hs[ 40 ];
      fd_memset( fake_hs, 0, sizeof(fake_hs) );
      fake_hs[ 0 ] = 0xe0U; /* Handshake Long Header */
      FD_STORE( uint, fake_hs + 1UL, fd_uint_bswap( FD_SLOW_QUIC_V1 ) );
      fake_hs[ 5 ] = 8U;
      fake_hs[ 14 ] = 8U;
      fake_hs[ 23 ] = 16U; /* 1-byte varint length = 16 -> total 40 B */

      fd_slow_conn_t * conn3 = cli_ep_connect( &cli, srv_ip4, srv_port, FD_IP4_ADDR( 198, 51, 100, 32 ), 44003U, now );
      FD_TEST( conn3 != NULL );
      FD_TEST( cli.tx_q.cnt == 2UL );
      slow_test_pkt_t init_pkt;
      FD_TEST( slow_test_tx_q_pop( &cli.tx_q, &init_pkt ) );
      slow_test_tx_q_init( &cli.tx_q );

      uchar spoof[ FD_SLOW_UDP_PAYLOAD_MAX ];
      FD_TEST( sizeof(fake_hs) + init_pkt.sz <= sizeof(spoof) );
      fd_memcpy( spoof, fake_hs, sizeof(fake_hs) );
      fd_memcpy( spoof + sizeof(fake_hs), init_pkt.buf, init_pkt.sz );
      ulong created_before = th.ctx->metrics.conn_created_cnt;
      tile_inject_udp( &th, DST_PROTO_TPU_QUIC, init_pkt.src_ip4, init_pkt.src_port,
                       srv_ip4, srv_port, spoof, sizeof(fake_hs) + init_pkt.sz );
      FD_TEST( th.ctx->metrics.conn_created_cnt == created_before );
    }

    /* Static max limits: send 1200 streams on conn -> zero 1-RTT
       inflight pages allocated. */
    for( ulong s=0UL; s<1200UL; s++ ) {
      (void)cli_ep_send_uni_stream( &cli, conn, txn, sizeof(txn), 1, now );
      FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
      pump_tile_to_cli( &th, &cli, now );
    }
    FD_TEST( th.ctx->metrics.txns_received_quic_fast == 1202UL );
    for( uint i=0U; i<th.ctx->conn_cnt; i++ ) {
      fd_slow_conn_t * sc = th.ctx->conn_pool[ i ].conn;
      if( sc->state == FD_SLOW_CONN_STATE_ACTIVE ) {
        FD_TEST( sc->inflight_page_cnt == 0U );
      }
    }

    cli_ep_fini( &cli );
    tile_harness_fini( &th );
  }

  /* 2. Per-conn 4-slot tpu_reasm cap, publish_fast unaffected by unrelated
     stuck slot, RESET_STREAM cancellation, and finalize BUSY cleanup. */
  {
    struct tile_harness th;
    tile_harness_init( &th, 0 /* retry=0 */ );

    long   now      = th.ctx->now;
    uint   srv_ip4  = FD_IP4_ADDR( 203, 0, 113, 21 );
    ushort srv_port = 8009U;

    slow_test_owned_ep_t cli;
    cli_ep_init( &cli, 0x32U, now );
    fd_slow_conn_t * c0 = cli_ep_connect( &cli, srv_ip4, srv_port, FD_IP4_ADDR( 198, 51, 100, 40 ), 45001U, now );
    fd_slow_conn_t * c1 = cli_ep_connect( &cli, srv_ip4, srv_port, FD_IP4_ADDR( 198, 51, 100, 41 ), 45002U, now );
    drive_cli_hs( &th, &cli, c0, &now );
    drive_cli_hs( &th, &cli, c1, &now );

    uchar frag[ 300 ];
    fd_memset( frag, 0x7A, sizeof(frag) );

    /* C1 opens 1 incomplete stream */
    ulong c1_sid = cli_ep_send_uni_stream( &cli, c1, frag, sizeof(frag), 0, now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    FD_TEST( th.ctx->metrics.reasm_active == 1L );

    /* C0 opens 4 incomplete streams (fills its 4-slot per-conn cap) */
    ulong c0_sids[ 5 ];
    for( uint k=0U; k<4U; k++ ) {
      c0_sids[ k ] = cli_ep_send_uni_stream( &cli, c0, frag, sizeof(frag), 0, now );
      FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    }
    FD_TEST( th.ctx->metrics.reasm_active == 5L );
    FD_TEST( th.ctx->metrics.reasm_overrun == 0UL );

    /* Single-packet txn on C0 still takes publish_fast despite 4 stuck slots */
    (void)cli_ep_send_uni_stream( &cli, c0, frag, 200UL, 1, now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    FD_TEST( th.ctx->metrics.txns_received_quic_fast == 1UL );
    FD_TEST( th.ctx->metrics.reasm_active == 5L );

    /* C0 opens a 5th incomplete stream -> evicts C0's OWN oldest (c0_sids[0]),
       leaving C1's incomplete stream intact. */
    c0_sids[ 4 ] = cli_ep_send_uni_stream( &cli, c0, frag, sizeof(frag), 0, now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    FD_TEST( th.ctx->metrics.reasm_active == 5L );
    FD_TEST( th.ctx->metrics.reasm_overrun == 1UL );

    /* Find server conn_uid for C0 and C1 */
    fd_tpu_conn_t * srv_c0 = tpu_cid_map_query( th.ctx->cid_map, th.ctx->conn_pool, FD_LOAD( ulong, c0->peer_cid.buf ) );
    fd_tpu_conn_t * srv_c1 = tpu_cid_map_query( th.ctx->cid_map, th.ctx->conn_pool, FD_LOAD( ulong, c1->peer_cid.buf ) );
    FD_TEST( srv_c0 );
    FD_TEST( srv_c1 );
    FD_TEST( srv_c0->reasm_cnt == 4U );
    FD_TEST( srv_c1->reasm_cnt == 1U );
    ulong c0_uid = fd_slow_conn_uid( srv_c0->conn );
    ulong c1_uid = fd_slow_conn_uid( srv_c1->conn );
    FD_TEST( fd_tpu_reasm_query( th.ctx->reasm, c0_uid, c0_sids[ 0 ] ) == NULL );
    FD_TEST( fd_tpu_reasm_query( th.ctx->reasm, c0_uid, c0_sids[ 4 ] ) != NULL );
    FD_TEST( fd_tpu_reasm_query( th.ctx->reasm, c1_uid, c1_sid ) != NULL );

    /* RESET_STREAM on c0_sids[1] cancels its BUSY reasm slot */
    cli_ep_send_reset_stream( &cli, c0, c0_sids[ 1 ], 0UL, sizeof(frag), now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    FD_TEST( srv_c0->reasm_cnt == 3U );
    FD_TEST( th.ctx->metrics.reasm_active == 4L );
    FD_TEST( th.ctx->metrics.reasm_abandoned == 1UL );
    FD_TEST( fd_tpu_reasm_query( th.ctx->reasm, c0_uid, c0_sids[ 1 ] ) == NULL );

    /* Finalizing C0 cancels all 3 remaining BUSY slots in ctx->reasm (no leak). */
    quic_finalize_conn( th.ctx, srv_c0, 0 );
    FD_TEST( srv_c0->reasm_cnt == 0U );
    FD_TEST( th.ctx->metrics.reasm_active == 1L );
    FD_TEST( th.ctx->metrics.reasm_abandoned == 4UL );
    for( uint k=2U; k<5U; k++ ) {
      FD_TEST( fd_tpu_reasm_query( th.ctx->reasm, c0_uid, c0_sids[ k ] ) == NULL );
    }
    FD_TEST( fd_tpu_reasm_query( th.ctx->reasm, c1_uid, c1_sid ) != NULL );

    /* Retransmitting C1's partial stream (c1_sid) as a single complete
       offset=0, fin=1 frame must reuse the BUSY reasm slot, produce
       exactly 1 publish with the complete payload, and leave 0 BUSY
       tpu_reasm slots. */
    uchar retx_txn[ 450 ];
    fd_memcpy( retx_txn, frag, sizeof(frag) );
    for( ulong i=sizeof(frag); i<sizeof(retx_txn); i++ ) retx_txn[ i ] = (uchar)( i & 0xffU );
    ulong seq_before = th.out_seqs[ OUT_IDX_VERIFY ];
    cli_ep_send_stream( &cli, c1, c1_sid, 0UL, retx_txn, sizeof(retx_txn), 1, now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == seq_before + 1UL );
    FD_TEST( srv_c1->reasm_cnt == 0U );
    FD_TEST( th.ctx->metrics.reasm_active == 0L );
    {
      fd_frag_meta_t const * m = &th.verify_out_mcache[ fd_mcache_line_idx( seq_before, TEST_LINK_DEPTH ) ];
      fd_tpu_msg_t const * msg = fd_chunk_to_laddr_const( th.ctx->verify_out_mem, m->chunk );
      FD_TEST( msg->hdr.payload_sz == sizeof(retx_txn) );
      FD_TEST( fd_memeq( msg->payload, retx_txn, sizeof(retx_txn) ) );

      fd_tpu_reasm_slot_t const * all_slots = fd_tpu_reasm_slots_laddr_const( th.ctx->reasm );
      for( uint j=0U; j<th.ctx->reasm->slot_cnt; j++ ) {
        FD_TEST( all_slots[ j ].k.state != FD_TPU_REASM_STATE_BUSY );
      }
    }

    cli_ep_fini( &cli );
    tile_harness_fini( &th );
  }

  /* 3. Two-phase Retry Bloom + silent drop of expired tokens + bogon source IP filter */
  {
    struct tile_harness th;
    tile_harness_init( &th, 1 /* retry=1 */ );

    long   now      = th.ctx->now;
    uint   srv_ip4  = FD_IP4_ADDR( 203, 0, 113, 22 );
    ushort srv_port = 8009U;

    /* Bogon source IPs: 0.0.0.0/8 and 224.0.0.0/3 are dropped */
    uint bogons[ 4 ] = {
      FD_IP4_ADDR(   0,   1,   2,   3 ),
      FD_IP4_ADDR( 224,   0,   0,   1 ),
      FD_IP4_ADDR( 240,   0,   0,   1 ),
      FD_IP4_ADDR( 255, 255, 255, 255 ),
    };
    uchar dummy[ 64 ];
    fd_memset( dummy, 0x41, sizeof(dummy) );
    ulong hdr_err_before = th.ctx->metrics.pkt_net_hdr_err_cnt;
    ulong tx_before      = th.ctx->metrics.net_tx_pkt_cnt;
    for( uint i=0U; i<4U; i++ ) {
      tile_inject_udp( &th, DST_PROTO_TPU_QUIC, bogons[ i ], (ushort)( 40000U + i ),
                       srv_ip4, srv_port, dummy, sizeof(dummy) );
    }
    FD_TEST( th.ctx->metrics.pkt_net_hdr_err_cnt == hdr_err_before + 4UL );
    FD_TEST( th.ctx->metrics.net_tx_pkt_cnt == tx_before );
    FD_TEST( !fd_slow_qos_has_pending_lh( th.ctx->qos ) );

    /* Loopback (127/8) and saddr == daddr self-TX pass the bogon filter */
    {
      uint  lo_ip          = FD_IP4_ADDR( 127, 0, 0, 1 );
      ulong no_conn_before = th.ctx->metrics.pkt_no_conn_cnt[ FD_SLOW_ENC_APP ];
      tile_inject_udp( &th, DST_PROTO_TPU_QUIC, lo_ip,   40010U, lo_ip,   srv_port, dummy, sizeof(dummy) );
      tile_inject_udp( &th, DST_PROTO_TPU_QUIC, srv_ip4, 40011U, srv_ip4, srv_port, dummy, sizeof(dummy) );
      FD_TEST( th.ctx->metrics.pkt_net_hdr_err_cnt == hdr_err_before + 4UL );
      FD_TEST( th.ctx->metrics.pkt_no_conn_cnt[ FD_SLOW_ENC_APP ] == no_conn_before + 2UL );
    }

    /* 2-phase Retry Bloom: valid token with corrupt Initial ciphertext MUST NOT
       commit Bloom bits; valid Initial with the same token still succeeds;
       replaying the committed token fails with REPLAY. */
    slow_test_owned_ep_t cli;
    cli_ep_init( &cli, 0x33U, now );
    uint   cip   = FD_IP4_ADDR( 198, 51, 100, 60 );
    ushort cport = 46001U;
    fd_slow_conn_t * conn = cli_ep_connect( &cli, srv_ip4, srv_port, cip, cport, now );
    FD_TEST( conn != NULL );

    /* Round 1: Initial -> server sends Retry -> client builds Initial with Retry token */
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 2UL );
    int charge_busy = 0;
    int poll_in     = 1;
    th.stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
      after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    }
    pump_tile_to_cli( &th, &cli, now );
    FD_TEST( th.ctx->metrics.retry_tx_cnt == 2UL );
    FD_TEST( th.ctx->metrics.conn_retry_cnt == 0UL );
    FD_TEST( cli.tx_q.cnt == 2UL );

    /* Save the client's valid Retry-token Initial */
    slow_test_pkt_t valid_init = cli.tx_q.pkts[ 0 ];
    slow_test_pkt_t bad_init   = valid_init;
    bad_init.buf[ bad_init.sz - 1UL ] ^= 0xffU; /* corrupt AEAD tag so trial_initial fails */

    tile_inject_udp( &th, DST_PROTO_TPU_QUIC, bad_init.src_ip4, bad_init.src_port,
                     srv_ip4, srv_port, bad_init.buf, bad_init.sz );
    th.stem.caught_up = 1;
    after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    FD_TEST( th.ctx->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_INITIAL ] == 1UL );
    FD_TEST( th.ctx->retry->slots[ th.ctx->retry->cur_slot ].bloom_cnt == 0UL ); /* Bloom NOT committed */
    FD_TEST( th.ctx->metrics.conn_created_cnt == 0UL );

    /* Now send the genuine Initial carrying the exact same token -> succeeds & commits Bloom */
    drive_cli_hs( &th, &cli, conn, &now );
    FD_TEST( conn->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( th.ctx->retry->slots[ th.ctx->retry->cur_slot ].bloom_cnt == 1UL );
    FD_TEST( th.ctx->metrics.conn_created_cnt == 1UL );

    /* Close/finalize conn so cid_map/odcid_map don't match, then replay valid_init -> REPLAY */
    fd_tpu_conn_t * srv_c = tpu_cid_map_query( th.ctx->cid_map, th.ctx->conn_pool, FD_LOAD( ulong, conn->peer_cid.buf ) );
    FD_TEST( srv_c != NULL );
    quic_finalize_conn( th.ctx, srv_c, 0 );
    tile_inject_udp( &th, DST_PROTO_TPU_QUIC, valid_init.src_ip4, valid_init.src_port,
                     srv_ip4, srv_port, valid_init.buf, valid_init.sz );
    th.stem.caught_up = 1;
    after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    FD_TEST( th.ctx->metrics.conn_err_retry_replay_cnt == 1UL );

    /* Expired Retry token -> silently dropped with ZERO TX (no INVALID_TOKEN / HKDF) */
    fd_slow_conn_t * conn_exp = cli_ep_connect( &cli, srv_ip4, srv_port, FD_IP4_ADDR( 198, 51, 100, 61 ), 46002U, now );
    FD_TEST( conn_exp != NULL );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 2UL );
    th.stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
      after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    }
    pump_tile_to_cli( &th, &cli, now );
    FD_TEST( cli.tx_q.cnt == 2UL );

    /* Advance past 30 s token TTL (without exceeding 60 s rotation) */
    now += FD_QUIC_RETRY_TTL_NS + 1000000000L;
    th.ctx->now = now;
    ulong tx_before_exp = th.ctx->metrics.net_tx_pkt_cnt;
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 2UL );
    th.stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
      after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    }
    FD_TEST( th.ctx->metrics.conn_err_retry_expired_cnt == 2UL );
    FD_TEST( th.ctx->metrics.net_tx_pkt_cnt == tx_before_exp ); /* silent drop */

    cli_ep_fini( &cli );
    tile_harness_fini( &th );
  }
}

static int
test_tile_hex_eq( char const *  hex64,
                  uchar const * raw32 ) {
  static char const lut[] = "0123456789abcdef";
  for( ulong i=0UL; i<32UL; i++ ) {
    if( hex64[ 2UL*i ] != lut[ raw32[ i ] >> 4 ] ||
        hex64[ 2UL*i + 1UL ] != lut[ raw32[ i ] & 0xfU ] ) {
      return 0;
    }
  }
  return 1;
}

static int
test_tile_is_lower_hex_64( char const * s ) {
  for( ulong i=0UL; i<64UL; i++ ) {
    char c = s[ i ];
    if( !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) ) return 0;
  }
  return 1;
}

static void
test_ssl_key_log_file( void ) {
  char path[] = "/tmp/fd_quic_keylog_test_XXXXXX";
  int  tmp_fd = mkstemp( path );
  FD_TEST( tmp_fd >= 0 );
  close( tmp_fd );

  struct tile_harness th;
  tile_harness_init_keylog( &th, 0 /* retry */, 16U, 16U, path );
  FD_TEST( th.ctx->keylog_fd >= 0 );
  FD_TEST( th.ctx->keylog_stream.wbuf == (uchar *)th.ctx->keylog_buf );

  /* Verify keylog file descriptor is permitted by seccomp */
  int fds[ 4 ];
  ulong fd_cnt = populate_allowed_fds( th.topo, th.tile, 4UL, fds );
  int found_kl_fd = 0;
  for( ulong i=0UL; i<fd_cnt; i++ ) {
    if( fds[ i ] == th.ctx->keylog_fd ) found_kl_fd = 1;
  }
  FD_TEST( found_kl_fd );
  struct sock_filter bpf[ 128 ];
  FD_TEST( populate_allowed_seccomp( th.topo, th.tile, 128UL, bpf ) > 0UL );

  /* Run 8 handshakes to overflow the 4 KiB buffer and leave a partial tail */
  enum { N_HS = 8U };
  uchar expected_cr[ N_HS ][ 32 ];
  long   now      = th.ctx->now;
  uint   srv_ip4  = FD_IP4_ADDR( 203, 0, 113, 33 );
  ushort srv_port = 9007U;

  for( uint i=0U; i<N_HS; i++ ) {
    slow_test_owned_ep_t cli;
    cli_ep_init( &cli, (uchar)(0x50U + i), now );
    uint   cip   = FD_IP4_ADDR( 198, 51, 100, (uchar)(10U + i) );
    ushort cport = (ushort)(47000U + i);
    fd_slow_conn_t * conn = cli_ep_connect( &cli, srv_ip4, srv_port, cip, cport, now );
    FD_TEST( conn != NULL );
    FD_TEST( conn->hs_idx != FD_SLOW_IDX_NULL );
    fd_memcpy( expected_cr[ i ], cli.ep.hs_pool[ conn->hs_idx ].tls.estate.base.client_random, 32UL );
    drive_cli_hs( &th, &cli, conn, &now );
    FD_TEST( conn->state == FD_SLOW_CONN_STATE_ACTIVE );
    cli_ep_fini( &cli );
  }

  /* Trigger periodic flush in during_housekeeping for the buffered tail */
  FD_TEST( th.ctx->keylog_stream.wbuf_used > 0UL );
  th.ctx->keylog_next_flush = 0L;
  during_housekeeping( th.ctx );
  FD_TEST( th.ctx->keylog_stream.wbuf_used == 0UL );

  tile_harness_fini( &th );

  /* Verify all 32 NSS SSLKEYLOGFILE lines on disk */
  int rfd = open( path, O_RDONLY );
  FD_TEST( rfd >= 0 );
  char buf[ N_HS * FD_SLOW_KEYLOG_FMT_MAX + 64UL ];
  long nread = read( rfd, buf, sizeof(buf) );
  close( rfd );
  unlink( path );

  FD_TEST( nread == (long)(N_HS * FD_SLOW_KEYLOG_FMT_MAX) );
  static char const * const exp_labels[ 4 ] = {
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET ",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET ",
    "CLIENT_TRAFFIC_SECRET_0 ",
    "SERVER_TRAFFIC_SECRET_0 "
  };
  char zeros64[ 64 ];
  fd_memset( zeros64, '0', sizeof(zeros64) );

  char const * p = buf;
  for( uint h=0U; h<N_HS; h++ ) {
    char sec_hex[ 4 ][ 64 ];
    for( uint k=0U; k<4U; k++ ) {
      ulong lsz = strlen( exp_labels[ k ] );
      FD_TEST( memcmp( p, exp_labels[ k ], lsz ) == 0 );
      char const * cr_p = p + lsz;
      FD_TEST( test_tile_is_lower_hex_64( cr_p ) );
      FD_TEST( test_tile_hex_eq( cr_p, expected_cr[ h ] ) );
      FD_TEST( cr_p[ 64 ] == ' ' );
      char const * sec_p = cr_p + 65UL;
      FD_TEST( test_tile_is_lower_hex_64( sec_p ) );
      FD_TEST( memcmp( sec_p, zeros64, 64UL ) != 0 );
      FD_TEST( sec_p[ 64 ] == '\n' );
      fd_memcpy( sec_hex[ k ], sec_p, 64UL );
      p = sec_p + 65UL;
    }
    for( uint a=0U; a<4U; a++ ) {
      for( uint b=a+1U; b<4U; b++ ) {
        FD_TEST( memcmp( sec_hex[ a ], sec_hex[ b ], 64UL ) != 0 );
      }
    }
  }
  FD_TEST( (long)(p - buf) == nread );
}

static void
test_gap_skip_ack_and_conn_close_drain( void ) {
  FD_LOG_NOTICE(( "test_gap_skip_ack_and_conn_close_drain" ));

  struct tile_harness th;
  tile_harness_init( &th, 0 /* retry=0 */ );

  long   now      = th.ctx->now;
  uint   srv_ip4  = FD_IP4_ADDR( 203, 0, 113, 44 );
  ushort srv_port = 8009U;

  slow_test_owned_ep_t cli;
  cli_ep_init( &cli, 0x61U, now );
  fd_slow_conn_t * c = cli_ep_connect( &cli, srv_ip4, srv_port, FD_IP4_ADDR( 198, 51, 100, 77 ), 48001U, now );
  FD_TEST( c != NULL );
  drive_cli_hs( &th, &cli, c, &now );
  FD_TEST( c->state == FD_SLOW_CONN_STATE_ACTIVE );

  /* Flush delayed ACK for HANDSHAKE_DONE */
  now += 100000000L;
  th.ctx->now = now;
  if( fd_slow_ack_should_send( &c->ack_rx, now ) ) {
    slow_test_tx_1rtt_ctrl( &cli.ep, c, now );
  }
  pump_cli_to_tile( &th, &cli );
  quic_service_timers( th.ctx, now );
  pump_tile_to_cli( &th, &cli, now );

  fd_tpu_conn_t * srv_c = tpu_cid_map_query( th.ctx->cid_map, th.ctx->conn_pool, FD_LOAD( ulong, c->peer_cid.buf ) );
  FD_TEST( srv_c != NULL );

  /* 1. Out-of-order stream fragment (FD_TPU_REASM_ERR_SKIP) suppresses ACK */
  uchar payload[ 900 ];
  for( ulong i=0UL; i<sizeof(payload); i++ ) payload[ i ] = (uchar)( (i * 3UL + 1UL) & 0xffUL );

  ulong sid = cli_ep_send_uni_stream( &cli, c, payload, 300UL, 0, now );
  FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );

  now += 100000000L;
  th.ctx->now = now;
  quic_service_timers( th.ctx, now );
  pump_tile_to_cli( &th, &cli, now );
  FD_TEST( srv_c->conn->ack_rx.ack_needed == FD_SLOW_ACK_NONE );

  ulong pn_before  = srv_c->conn->ack_rx.largest_rx_pn;
  ulong gap_before = th.ctx->metrics.frag_gap_cnt;
  ulong ver_before = th.out_seqs[ OUT_IDX_VERIFY ];
  ulong tx_before  = th.ctx->metrics.net_tx_pkt_cnt;

  cli_ep_send_stream( &cli, c, sid, 600UL, payload + 600UL, 300UL, 1, now );
  FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
  FD_TEST( th.ctx->metrics.frag_gap_cnt == gap_before + 1UL );
  FD_TEST( srv_c->conn->ack_rx.largest_rx_pn == pn_before );
  FD_TEST( srv_c->conn->ack_rx.ack_needed == FD_SLOW_ACK_NONE );
  FD_TEST( th.ctx->metrics.net_tx_pkt_cnt == tx_before );
  FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == ver_before );

  /* Fill missing middle fragment and retransmit tail fragment -> publishes */
  cli_ep_send_stream( &cli, c, sid, 300UL, payload + 300UL, 300UL, 0, now );
  cli_ep_send_stream( &cli, c, sid, 600UL, payload + 600UL, 300UL, 1, now );
  FD_TEST( pump_cli_to_tile( &th, &cli ) == 2UL );
  FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == ver_before + 1UL );
  FD_TEST( srv_c->conn->ack_rx.largest_rx_pn > pn_before );
  {
    fd_frag_meta_t const * m = &th.verify_out_mcache[ fd_mcache_line_idx( ver_before, TEST_LINK_DEPTH ) ];
    fd_tpu_msg_t const * msg = fd_chunk_to_laddr_const( th.ctx->verify_out_mem, m->chunk );
    FD_TEST( msg->hdr.payload_sz == sizeof(payload) );
    FD_TEST( fd_memeq( msg->payload, payload, sizeof(payload) ) );
  }

  /* 2. CONNECTION_CLOSE enters DRAINING immediately and skips trailing frames */
  uchar trail_txn[ 200 ];
  fd_memset( trail_txn, 0x9E, sizeof(trail_txn) );
  ulong ver_before_cc  = th.out_seqs[ OUT_IDX_VERIFY ];
  ulong fast_before_cc = th.ctx->metrics.txns_received_quic_fast;
  ulong srx_before_cc  = th.ctx->metrics.stream_rx_event_cnt;
  ulong closed_before  = th.ctx->metrics.conn_closed_cnt;
  ulong aborted_before = th.ctx->metrics.conn_aborted_cnt;

  uchar            cc_buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  fd_slow_tx_pkt_t cc_pkt;
  FD_TEST( fd_slow_tx_1rtt_begin( &cc_pkt, cc_buf, sizeof(cc_buf), c, now ) );
  FD_TEST( fd_slow_tx_pkt_conn_close( &cc_pkt, FD_SLOW_ERR_NO_ERROR, 0UL, 0 ) > 0UL );
  FD_TEST( fd_slow_tx_pkt_stream( &cc_pkt, c->tx_next_uni_stream_id, 0UL, trail_txn, sizeof(trail_txn), 1, 1 ) > 0UL );
  ulong cc_sz = fd_slow_tx_1rtt_finish( &cc_pkt );
  FD_TEST( cc_sz > 0UL );
  slow_test_emit_tx( &cli.ep, c->self_ip4, c->self_port, c->peer_ip4, c->peer_port, cc_buf, cc_sz );

  FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
  FD_TEST( srv_c->conn->state == FD_SLOW_CONN_STATE_DRAINING );
  FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_CLOSING ].cnt == 1U );
  FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == ver_before_cc );
  FD_TEST( th.ctx->metrics.txns_received_quic_fast == fast_before_cc );
  FD_TEST( th.ctx->metrics.stream_rx_event_cnt == srx_before_cc );

  now += 5000000000L;
  th.ctx->now = now;
  quic_service_timers( th.ctx, now );
  FD_TEST( th.ctx->metrics.conn_closed_cnt  == closed_before + 1UL );
  FD_TEST( th.ctx->metrics.conn_aborted_cnt == aborted_before );
  FD_TEST( th.ctx->conn_free_cnt == th.ctx->conn_cnt );

  cli_ep_fini( &cli );
  tile_harness_fini( &th );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_tempo_set_tick_per_ns( 1UL, 0UL );

  test_e2e_retry_and_tpu_reasm();
  test_1rtt_priority_and_ip_guard();
  test_lru_eviction_and_no_default_idle();
  test_inline_hs_reasm_cap_retry_and_bogon();
  test_ssl_key_log_file();
  test_gap_skip_ack_and_conn_close_drain();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
