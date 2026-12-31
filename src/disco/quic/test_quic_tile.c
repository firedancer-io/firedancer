/* test_quic_tile.c provides end-to-end tests for fd_quic_tile,
   covering init, handshakes, Retry, TPU reassembly, QoS, and eviction. */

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

  fd_ip4_udp_hdrs_t hdrs[ 1 ];
  fd_ip4_udp_hdr_init( hdrs, payload_sz, src_ip4, src_port );
  hdrs->ip4->net_id    = 0U;
  hdrs->ip4->daddr     = dst_ip4;
  hdrs->ip4->check     = fd_ip4_hdr_check_fast( hdrs->ip4 );
  hdrs->udp->net_dport = fd_ushort_bswap( dst_port );
  fd_memcpy( out, hdrs, sizeof(hdrs) );
  if( payload_sz ) fd_memcpy( out + FD_QUIC_TX_HDR_SZ, payload, payload_sz );
  return total;
}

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
  FD_TEST( slow_test_ep_send_stream_frame( &cli->ep, conn, stream_id, off, data, sz, fin, 0, NULL, now ) == SLOW_TEST_SEND_OK );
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
                  fd_slow_conn_t *       conn ) {
  FD_TEST( conn->state == FD_SLOW_CONN_STATE_ACTIVE );
  uchar            buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  fd_slow_tx_pkt_t pkt;
  FD_TEST( fd_slow_tx_1rtt_begin( &pkt, buf, sizeof(buf), conn ) );
  FD_TEST( fd_slow_tx_pkt_ping( &pkt ) > 0UL );
  ulong pkt_sz = fd_slow_tx_pkt_finish( &pkt, 0UL );
  FD_TEST( pkt_sz > 0UL );
  slow_test_emit_tx( &cli->ep, conn->self_ip4, conn->self_port, conn->peer_ip4, conn->peer_port, buf, pkt_sz );
}

static void
cli_ep_send_reset_stream( slow_test_owned_ep_t * cli,
                          fd_slow_conn_t *       conn,
                          ulong                  stream_id,
                          ulong                  err_code,
                          ulong                  final_sz ) {
  FD_TEST( conn->state == FD_SLOW_CONN_STATE_ACTIVE );
  uchar            buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  fd_slow_tx_pkt_t pkt;
  FD_TEST( fd_slow_tx_1rtt_begin( &pkt, buf, sizeof(buf), conn ) );
  ulong n = fd_slow_enc_reset_stream( pkt.buf + pkt.payload_off, fd_slow_tx_pkt_rem( &pkt ),
                                      stream_id, err_code, final_sz );
  FD_TEST( n > 0UL );
  pkt.payload_off  += n;
  pkt.ack_eliciting = 1U;
  ulong pkt_sz = fd_slow_tx_pkt_finish( &pkt, 0UL );
  FD_TEST( pkt_sz > 0UL );
  slow_test_emit_tx( &cli->ep, conn->self_ip4, conn->self_port, conn->peer_ip4, conn->peer_port, buf, pkt_sz );
}

/* Test harness wrapping an anonymous workspace, topology, links, and stem. */
struct tile_harness {
  ulong *           metrics;
  fd_wksp_t *       wksp;
  fd_topo_t *       topo;
  fd_topo_tile_t *  tile;
  fd_quic_ctx_t *   ctx;

  fd_frag_meta_t *  verify_out_mcache;

  fd_frag_meta_t *  net_out_mcache;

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
  th->net_in_chunk0 = fd_dcache_compact_chunk0( th->wksp, net_in->dcache );
  th->net_in_wmark  = fd_dcache_compact_wmark ( th->wksp, net_in->dcache, FD_NET_MTU );
  th->net_in_chunk  = th->net_in_chunk0;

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

  void * metrics_mem = aligned_alloc( FD_METRICS_ALIGN, FD_METRICS_FOOTPRINT( 1UL ) );
  FD_TEST( metrics_mem );
  th->metrics = fd_metrics_register( fd_metrics_join( fd_metrics_new( metrics_mem, 1UL ) ) );

  privileged_init( th->topo, th->tile );
  unprivileged_init( th->topo, th->tile );
  th->ctx = fd_topo_obj_laddr( th->topo, th->tile->tile_obj_id );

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
    for( ulong i=0UL; i<quic_conn_pool_max( ctx->conn_pool ); i++ ) {
      if( ctx->conn_pool[ i ].conn->state != FD_SLOW_CONN_STATE_INVALID ) {
        quic_conn_free( ctx, &ctx->conn_pool[ i ] );
      }
    }
  }
  fd_wheel_fini( ctx->wheel );
  fd_slow_odcid_map_delete( fd_slow_odcid_map_leave( ctx->odcid_map ) );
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
}

static void
tile_harness_fini( struct tile_harness * th ) {
  if( th->ctx ) quic_ctx_fini( th->ctx );
  fd_metrics_base_tl = NULL;
  fd_metrics_tl      = NULL;
  free( fd_metrics_delete( fd_metrics_leave( th->metrics ) ) );
  free( th->topo );
  fd_wksp_delete_anonymous( th->wksp );
}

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
  after_frag( th->ctx, 0UL, seq, sig, frame_sz, 0UL, fd_frag_meta_ts_comp( fd_tickcount() ), &th->stem );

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

/* pump_tile_to_cli drains quic_net, checks L2-L4 headers, and feeds cli if given. */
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

  metrics_write( th->ctx );

  ulong conn_cap   = FD_MGAUGE_GET( QUIC, CONN_CAPACITY );
  ulong conn_free  = FD_MGAUGE_GET( QUIC, CONN_FREE );
  ulong conn_hs    = FD_MGAUGE_GET( QUIC, CONN_USED_HANDSHAKE );
  ulong conn_act   = FD_MGAUGE_GET( QUIC, CONN_USED_ACTIVE );
  ulong conn_close = FD_MGAUGE_GET( QUIC, CONN_USED_CLOSE_PENDING );
  FD_TEST( conn_cap == TEST_CONN_CNT );
  FD_TEST( conn_hs + conn_act + conn_close + conn_free == conn_cap );
}

/* handshaking_conn returns the first conn in the handshake, or NULL. */

static fd_tpu_conn_t *
handshaking_conn( fd_quic_ctx_t * ctx ) {
  for( ulong i=0UL; i<quic_conn_pool_max( ctx->conn_pool ); i++ ) {
    if( ctx->conn_pool[ i ].conn->state == FD_SLOW_CONN_STATE_HANDSHAKING ) return &ctx->conn_pool[ i ];
  }
  return NULL;
}

static void
check_conn_used( fd_quic_ctx_t * ctx,
                 ulong           handshake,
                 ulong           active,
                 ulong           closing ) {
  metrics_write( ctx );
  FD_TEST( FD_MGAUGE_GET( QUIC, CONN_USED_HANDSHAKE ) == handshake );
  FD_TEST( FD_MGAUGE_GET( QUIC, CONN_USED_ACTIVE    ) == active    );
  FD_TEST( FD_MGAUGE_GET( QUIC, CONN_USED_CLOSE_PENDING   ) == closing   );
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

  /* Drive the handshake until both sides complete and server releases HS state. */
  int charge_busy = 0;
  int poll_in     = 1;
  for( ulong round=0UL; round<16UL && (!cli.ep.rec.hs_complete_cnt || fd_slow_ip_guard_active_cnt( th.ctx->ip_guard ) != 0U || cli.tx_q.cnt); round++ ) {
    now += 1000000L; /* +1 ms */
    th.ctx->now = now;

    ulong sent = pump_cli_to_tile( &th, &cli );
    if( round == 0UL ) {
      /* Both ClientHello packets must defer into qos during after_frag */
      FD_TEST( sent == 2UL );
      FD_TEST( fd_slow_qos_has_pending_lh( th.ctx->qos ) );
      FD_TEST( FD_MCNT_GET( QUIC, RETRY_PKT_TX ) == 0UL );
      FD_TEST( FD_MCNT_GET( QUIC, CONN_RETRIED ) == 0UL );
      FD_TEST( next_deadline( th.ctx ) != LONG_MAX );
    }

    th.stem.caught_up = 1;
    charge_busy = 0;
    after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );

    pump_tile_to_cli( &th, &cli, now );
  }

  FD_TEST( cli.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( conn->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( FD_MCNT_GET( QUIC, RETRY_PKT_TX ) == 2UL ); /* one per ClientHello packet */
  FD_TEST( FD_MCNT_GET( QUIC, CONN_RETRIED ) == 1UL );
  FD_TEST( FD_MCNT_GET( QUIC, HANDSHAKE_COMPLETED ) == 1UL );
  FD_TEST( FD_MCNT_GET( QUIC, FRAME_PARSE_FAILED ) == 0UL );
  FD_TEST( quic_conn_pool_used( th.ctx->conn_pool ) == 1UL );
  FD_TEST( fd_slow_ip_guard_active_cnt( th.ctx->ip_guard ) == 0U );

  /* 1) Fast-path single-packet TPU transaction executes inline in after_frag */
  uchar txn1[ 250 ];
  for( ulong i=0UL; i<sizeof(txn1); i++ ) txn1[ i ] = (uchar)( i ^ 0xA5U );
  (void)cli_ep_send_uni_stream( &cli, conn, txn1, sizeof(txn1), 1, now );
  FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );

  FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == 1UL );
  FD_TEST( FD_MCNT_GET( QUIC, TXN_RX_QUIC_FAST ) == 1UL );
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
  FD_TEST( FD_MCNT_GET( QUIC, TXN_REASSEMBLY_STARTED ) == 1UL );
  FD_TEST( th.ctx->reasm_active  == 1UL );

  cli_ep_send_stream( &cli, conn, frag_sid, 600UL, txn2 + 600UL, 500UL, 1, now );
  FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
  FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == 2UL );
  FD_TEST( th.ctx->reasm_active == 0UL );
  FD_TEST( FD_MCNT_GET( QUIC, TXN_RX_QUIC_FRAG ) == 1UL );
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
  FD_TEST( FD_MCNT_GET( QUIC, TXN_RX_UDP ) == 1UL );
  ulong delay_cnt = 0UL;
  for( ulong b=0UL; b<fd_histf_bucket_cnt( th.ctx->ingest_delay ); b++ ) delay_cnt += fd_histf_cnt( th.ctx->ingest_delay, b );
  FD_TEST( delay_cnt == 3UL ); /* fast, fragmented, UDP */

  /* 4) Malformed Eth/IPv4/UDP packets are counted and dropped. */
  uchar bad_eth[ 30 ];
  fd_memset( bad_eth, 0, sizeof(bad_eth) );
  tile_inject_eth( &th, bad_eth, sizeof(bad_eth), DST_PROTO_TPU_QUIC, cli_ip4, 1234U, FD_QUIC_TX_HDR_SZ );
  FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_NET_HEADER_INVALID ) == 1UL );

  /* Wrong EtherType (non-IPv4) */
  uchar bad_type_eth[ FD_NET_MTU ];
  ulong bad_type_sz = build_eth_ip4_udp( bad_type_eth, sizeof(bad_type_eth), cli_ip4, 1234U, srv_ip4, srv_port, txn1, 64UL );
  FD_STORE( ushort, bad_type_eth + offsetof( fd_eth_hdr_t, net_type ), fd_ushort_bswap( FD_ETH_HDR_TYPE_ARP ) );
  tile_inject_eth( &th, bad_type_eth, bad_type_sz, DST_PROTO_TPU_QUIC, cli_ip4, 1234U, FD_QUIC_TX_HDR_SZ );
  FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_NET_HEADER_INVALID ) == 2UL );

  /* Zero source IP (0.0.0.0) */
  tile_inject_udp( &th, DST_PROTO_TPU_QUIC, 0U, 1234U, srv_ip4, srv_port, txn1, 64UL );
  FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_NET_HEADER_INVALID ) == 3UL );

  /* Zero source port */
  tile_inject_udp( &th, DST_PROTO_TPU_QUIC, cli_ip4, 0U, srv_ip4, srv_port, txn1, 64UL );
  FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_NET_HEADER_INVALID ) == 4UL );

  /* Fragmented IPv4 packet (MF bit set) */
  uchar bad_frag_eth[ FD_NET_MTU ];
  ulong bad_frag_sz = build_eth_ip4_udp( bad_frag_eth, sizeof(bad_frag_eth), cli_ip4, 1234U, srv_ip4, srv_port, txn1, 64UL );
  FD_STORE( ushort, bad_frag_eth + sizeof(fd_eth_hdr_t) + offsetof( fd_ip4_hdr_t, net_frag_off ),
            fd_ushort_bswap( FD_IP4_HDR_FRAG_OFF_MF ) );
  tile_inject_eth( &th, bad_frag_eth, bad_frag_sz, DST_PROTO_TPU_QUIC, cli_ip4, 1234U, FD_QUIC_TX_HDR_SZ );
  FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_NET_HEADER_INVALID ) == 5UL );

  /* Zero destination IP (0.0.0.0) and zero destination port */
  tile_inject_udp( &th, DST_PROTO_TPU_QUIC, cli_ip4, 1234U, 0U, srv_port, txn1, 64UL );
  FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_NET_HEADER_INVALID ) == 6UL );

  tile_inject_udp( &th, DST_PROTO_TPU_QUIC, cli_ip4, 1234U, srv_ip4, 0U, txn1, 64UL );
  FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_NET_HEADER_INVALID ) == 7UL );

  /* Short Initial (<1200B) increments UNDERSIZE only, not HEADER_INVALID */
  uchar short_init[ 64 ];
  fd_memset( short_init, 0, sizeof(short_init) );
  short_init[ 0 ]  = 0xc0U;
  FD_STORE( uint, short_init + 1UL, fd_uint_bswap( FD_SLOW_QUIC_V1 ) );
  short_init[ 5 ]  = 8U;
  short_init[ 14 ] = 8U;
  tile_inject_udp( &th, DST_PROTO_TPU_QUIC, cli_ip4, 5555U, srv_ip4, srv_port, short_init, sizeof(short_init) );
  {
    metrics_write( th.ctx );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_UNDERSIZE      ) == 1UL );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_HEADER_INVALID ) == 0UL );
    FD_TEST( FD_MCNT_GET( QUIC, INITIAL_RX_INITIAL ) == 2UL );
    FD_TEST( FD_MCNT_GET( QUIC, INITIAL_RX_RETRIED ) >= 1UL );
    FD_TEST( FD_MCNT_GET( QUIC, INITIAL_RX_INITIAL ) +
             FD_MCNT_GET( QUIC, INITIAL_RX_RETRIED ) == th.ctx->qos->ring[ FD_SLOW_QOS_TIER_INITIAL ].head );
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

  }

  /* 5) Closing a conn with an incomplete reassembly abandons it on finalize. */
  (void)cli_ep_send_uni_stream( &cli, conn, txn2, 300UL, 0, now );
  FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
  FD_TEST( th.ctx->reasm_active == 1UL );

  check_conn_used( th.ctx, 0UL, 1UL, 0UL );

  slow_test_ep_close_conn( &cli.ep, conn, 0UL, 0, now );
  FD_TEST( pump_cli_to_tile( &th, &cli ) >= 1UL );
  check_conn_used( th.ctx, 0UL, 0UL, 1UL );

  /* Advance past drain period so the timer wheel finalizes the connection. */
  now += 5000000000L; /* +5 s */
  th.ctx->now = now;
  (void)quic_service_timers( th.ctx );
  FD_TEST( th.ctx->reasm_active == 0UL );
  FD_TEST( FD_MCNT_GET( QUIC, TXN_REASSEMBLY_ABANDONED ) == 1UL );
  FD_TEST( quic_conn_pool_used( th.ctx->conn_pool ) == 0UL );
  FD_TEST( quic_conn_pool_free( th.ctx->conn_pool ) == TEST_CONN_CNT );

  test_seccomp_and_metrics( &th );

  slow_test_owned_ep_destroy( &cli );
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

  /* Establish a legitimate client with Retry disabled. */
  fd_slow_conn_t * conn = cli_ep_connect( &legit_cli, srv_ip4, srv_port, legit_ip4, 41000U, now );
  FD_TEST( conn != NULL );

  int charge_busy = 0;
  int poll_in     = 1;
  for( ulong r=0UL; r<16UL && (!legit_cli.ep.rec.hs_complete_cnt || fd_slow_ip_guard_active_cnt( th.ctx->ip_guard ) != 0U || legit_cli.tx_q.cnt || fd_slow_qos_has_pending_lh( th.ctx->qos )); r++ ) {
    now += 1000000L;
    th.ctx->now = now;
    pump_cli_to_tile( &th, &legit_cli );
    th.stem.caught_up = 1;
    after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    pump_tile_to_cli( &th, &legit_cli, now );
  }
  FD_TEST( legit_cli.ep.rec.hs_complete_cnt == 1UL );
  FD_TEST( FD_MCNT_GET( QUIC, CONN_RETRIED ) == 0UL );

  /* Frames below the 29B UDP floor drop in after_frag before qos ingest. */
  {
    ulong err_before     = FD_MCNT_GET( QUIC, PKT_DROPPED_UNDERSIZE );
    ulong invalid_before = th.ctx->qos->metrics.hdr_invalid_drop_cnt;
    uchar short_pay[ FD_SLOW_QOS_1RTT_MIN_SZ - 1UL ];
    fd_memset( short_pay, 0x43, sizeof(short_pay) );
    uchar eth[ FD_NET_MTU ];
    ulong eth_sz = build_eth_ip4_udp(
        eth, sizeof(eth), atk_ip4, 55555U, srv_ip4, srv_port, short_pay, sizeof(short_pay) );
    FD_TEST( eth_sz == FD_QUIC_TX_HDR_SZ + FD_SLOW_QOS_1RTT_MIN_SZ - 1UL );
    tile_inject_eth( &th, eth, eth_sz, DST_PROTO_TPU_QUIC, atk_ip4, 55555U, FD_QUIC_TX_HDR_SZ );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_UNDERSIZE ) == err_before + 1UL );
    FD_TEST( th.ctx->qos->metrics.hdr_invalid_drop_cnt == invalid_before );
  }

  /* Build a valid-looking 1200B Initial datagram from attacker IP */
  uchar atk_init[ 1200 ];
  fd_memset( atk_init, 0, sizeof(atk_init) );
  atk_init[ 0 ]  = 0xc0U; /* Long Header, Initial, Fixed Bit=1 */
  FD_STORE( uint, atk_init + 1UL, fd_uint_bswap( FD_SLOW_QUIC_V1 ) );
  atk_init[ 5 ]  = 8U;    /* dcid_len */
  atk_init[ 14 ] = 8U;    /* scid_len */

  /* Interleave 40 attacker Initials with 10 legitimate 1-RTT txns without calling after_credit */
  ulong init_deq_before = th.ctx->qos->ring[ FD_SLOW_QOS_TIER_INITIAL ].head;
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

  FD_TEST( FD_MCNT_GET( QUIC, TXN_RX_QUIC_FAST ) == 10UL );
  FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == 10UL );
  FD_TEST( th.ctx->qos->ring[ FD_SLOW_QOS_TIER_INITIAL ].head == init_deq_before );
  FD_TEST( fd_slow_qos_cnt( th.ctx->qos, FD_SLOW_QOS_TIER_INITIAL ) == 40UL );

  /* While RX is not caught up, after_credit drains no deferred Long Headers. */
  th.stem.caught_up = 0;
  for( ulong k=0UL; k<80UL; k++ ) {
    FD_STORE( ulong, atk_init + 6UL, 0x22220000UL + k );
    tile_inject_udp( &th, DST_PROTO_TPU_QUIC, atk_ip4, (ushort)( 51000U + k ),
                     srv_ip4, srv_port, atk_init, sizeof(atk_init) );
    charge_busy = 0;
    after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    FD_TEST( charge_busy == 0 );
  }
  FD_TEST( th.ctx->qos->ring[ FD_SLOW_QOS_TIER_INITIAL ].head == init_deq_before );
  FD_TEST( fd_slow_qos_cnt( th.ctx->qos, FD_SLOW_QOS_TIER_INITIAL ) == 120UL );

  /* Once caught up, after_credit drains one Long Header packet per call. */
  th.stem.caught_up = 1;
  charge_busy       = 0;
  after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
  FD_TEST( charge_busy == 1 );
  FD_TEST( fd_slow_qos_cnt( th.ctx->qos, FD_SLOW_QOS_TIER_INITIAL ) == 119UL );

  charge_busy = 0;
  after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
  FD_TEST( charge_busy == 1 );
  FD_TEST( fd_slow_qos_cnt( th.ctx->qos, FD_SLOW_QOS_TIER_INITIAL ) == 118UL );

  while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
    after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
  }
  pump_tile_to_cli( &th, NULL, now );

  /* Six ClientHellos from one IPv4 hit the per-IP cap (4), rejecting two. */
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
  FD_TEST( FD_MCNT_GET( QUIC, HANDSHAKE_DROPPED_PEER_LIMIT ) == 4UL );

  /* Established TPU connections are not rate-limited across back-to-back txns. */
  for( ulong b=0UL; b<24UL; b++ ) {
    (void)cli_ep_send_uni_stream( &legit_cli, conn, txn, sizeof(txn), 1, now );
    FD_TEST( pump_cli_to_tile( &th, &legit_cli ) == 1UL );
  }
  FD_TEST( FD_MCNT_GET( QUIC, TXN_RX_QUIC_FAST ) == 34UL );
  FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == 34UL );

  /* A client from another IPv4 still connects despite the attacker squatting. */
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

  slow_test_owned_ep_destroy( &legit_cli2 );
  slow_test_owned_ep_destroy( &atk_cli );
  slow_test_owned_ep_destroy( &legit_cli );
  tile_harness_fini( &th );
}

static void
drive_cli_hs( struct tile_harness *  th,
              slow_test_owned_ep_t * cli,
              fd_slow_conn_t *       conn,
              long *                 now_p ) {
  int charge_busy = 0;
  int poll_in     = 1;
  for( ulong r=0UL; r<20UL && (conn->state != FD_SLOW_CONN_STATE_ACTIVE || fd_slow_ip_guard_active_cnt( th->ctx->ip_guard ) != 0U || cli->tx_q.cnt); r++ ) {
    *now_p += 1000000L;
    th->ctx->now = *now_p;
    pump_cli_to_tile( th, cli );
    th->stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th->ctx->qos ) ) {
      after_credit( th->ctx, &th->stem, &poll_in, &charge_busy );
    }
    quic_service_timers( th->ctx );
    pump_tile_to_cli( th, cli, *now_p );
  }
}

static void
test_lru_eviction_and_no_default_idle( void ) {
  FD_LOG_NOTICE(( "test_lru_eviction_and_no_default_idle" ));

  /* 1. With idle timeout disabled and Retry enabled on a 4-slot table,
     verify 60 s idle survival, Probation/Main eviction order, and Retry gating. */
  {
    struct tile_harness th;
    tile_harness_init_ex( &th, 1 /* retry */, 4U /* conn_cnt */, 2U /* hs_cnt */ );

    long   now      = th.ctx->now;
    uint   srv_ip4  = FD_IP4_ADDR( 203, 0, 113, 10 );
    ushort srv_port = 8009U;

    slow_test_owned_ep_t cli;
    fd_slow_conn_t *     c[ 6 ];
    cli_ep_init( &cli, 0x21U, now );

    for( uint i=0U; i<4U; i++ ) {
      uint cip = FD_IP4_ADDR( 198, 51, 100, (uchar)( 10U + i ) );
      c[ i ] = cli_ep_connect( &cli, srv_ip4, srv_port, cip, (ushort)( 41000U + i ), now );
      FD_TEST( c[ i ] != NULL );
      drive_cli_hs( &th, &cli, c[ i ], &now );
      FD_TEST( c[ i ]->state == FD_SLOW_CONN_STATE_ACTIVE );
    }

    FD_TEST( quic_conn_pool_free( th.ctx->conn_pool ) == 0UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB    ].cnt == 4U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN    ].cnt == 0U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_CLOSING ].cnt == 0U );
    FD_TEST( fd_slow_ip_guard_active_cnt( th.ctx->ip_guard ) == 0U );
    FD_TEST( FD_MCNT_GET( QUIC, CONN_EVICTED ) == 0UL );

    /* Flush HANDSHAKE_DONE ACKs so timers and inflight pages drain before checking 60 s idle. */
    now += 100000000L;
    th.ctx->now = now;
    for( uint i=0U; i<4U; i++ ) {
      if( fd_slow_ack_should_send( &c[ i ]->ack_rx, now ) ) {
        slow_test_tx_1rtt_ctrl( &cli.ep, c[ i ], now );
      }
    }
    pump_cli_to_tile( &th, &cli );
    quic_service_timers( th.ctx );
    pump_tile_to_cli( &th, &cli, now );
    FD_TEST( fd_wheel_cnt( th.ctx->wheel ) == 0UL );
    for( uint i=0U; i<4U; i++ ) {
      FD_TEST( th.ctx->conn_pool[ i ].conn->idle_timeout_ns == 0L );
      FD_TEST( th.ctx->conn_pool[ i ].conn->inflight_page_cnt == 0U );
    }

    now += 60000000000L;
    th.ctx->now = now;
    quic_service_timers( th.ctx );
    FD_TEST( FD_MCNT_GET( QUIC, CONN_TIMED_OUT ) == 0UL );
    FD_TEST( quic_conn_pool_used( th.ctx->conn_pool ) == 4UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 4U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt == 0U );

    uint c0_srv_idx = (uint)quic_conn_dlist_idx_peek_tail( th.ctx->evict[ FD_QUIC_EVICT_PROB ].list, th.ctx->conn_pool );
    uint c1_srv_idx = th.ctx->conn_pool[ c0_srv_idx ].lru_prev;
    FD_TEST( c1_srv_idx != FD_SLOW_IDX_NULL );

    /* Control-only PING on C0 must not promote or reorder Probation FIFO. */
    cli_ep_send_ping( &cli, c[ 0 ] );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    pump_tile_to_cli( &th, &cli, now );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 4U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt == 0U );
    FD_TEST( (uint)quic_conn_dlist_idx_peek_tail( th.ctx->evict[ FD_QUIC_EVICT_PROB ].list, th.ctx->conn_pool ) == c0_srv_idx );

    /* Publishing a txn on C0 promotes it to Main LRU; C1 becomes Probation tail. */
    uchar txn[ 200 ];
    fd_memset( txn, 0x42, sizeof(txn) );
    (void)cli_ep_send_uni_stream( &cli, c[ 0 ], txn, sizeof(txn), 1, now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    FD_TEST( FD_MCNT_GET( QUIC, TXN_RX_QUIC_FAST ) == 1UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt == 1U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 3U );
    FD_TEST( (uint)quic_conn_dlist_idx_peek_head( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].list, th.ctx->conn_pool ) == c0_srv_idx );
    FD_TEST( (uint)quic_conn_dlist_idx_peek_tail( th.ctx->evict[ FD_QUIC_EVICT_PROB ].list, th.ctx->conn_pool ) == c1_srv_idx );

    /* Promote C2 to Main LRU so Main is [C2, C0] and Probation is [C3, C1]. */
    (void)cli_ep_send_uni_stream( &cli, c[ 2 ], txn, sizeof(txn), 1, now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt == 2U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 2U );
    FD_TEST( (uint)quic_conn_dlist_idx_peek_tail( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].list, th.ctx->conn_pool ) == c0_srv_idx );

    /* Control-only PING on C0 must not refresh its Main LRU position. */
    cli_ep_send_ping( &cli, c[ 0 ] );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    pump_tile_to_cli( &th, &cli, now );
    FD_TEST( (uint)quic_conn_dlist_idx_peek_tail( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].list, th.ctx->conn_pool ) == c0_srv_idx );

    /* Unauthenticated Initial from a 5th IP gets Retry without evicting. */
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
    FD_TEST( FD_MCNT_GET( QUIC, RETRY_PKT_TX ) == 10UL );
    FD_TEST( FD_MCNT_GET( QUIC, CONN_RETRIED ) == 4UL );
    FD_TEST( FD_MCNT_GET( QUIC, CONN_EVICTED ) == 0UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 2U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt == 2U );
    FD_TEST( (uint)quic_conn_dlist_idx_peek_tail( th.ctx->evict[ FD_QUIC_EVICT_PROB ].list, th.ctx->conn_pool ) == c1_srv_idx );
    slow_test_owned_ep_destroy( &spoof_cli );

    /* Validated C4 evicts oldest Probation slot C1 immediately with CONNECTION_CLOSE. */
    uint c4_ip = FD_IP4_ADDR( 198, 51, 100, 50 );
    c[ 4 ] = cli_ep_connect( &cli, srv_ip4, srv_port, c4_ip, 41004U, now );
    FD_TEST( c[ 4 ] != NULL );
    drive_cli_hs( &th, &cli, c[ 4 ], &now );
    FD_TEST( c[ 4 ]->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( c[ 1 ]->state == FD_SLOW_CONN_STATE_DRAINING ); /* received CONNECTION_CLOSE */
    FD_TEST( FD_MCNT_GET( QUIC, CONN_EVICTED ) == 1UL );
    FD_TEST( quic_conn_pool_free( th.ctx->conn_pool ) == 0UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_CLOSING ].cnt == 0U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB    ].cnt == 2U ); /* C3, C4 */
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN    ].cnt == 2U ); /* C2, C0 */

    /* C0 and C4 both deliver 1-RTT TPU transactions (C4 promotes to Main) */
    ulong txns_before = FD_MCNT_GET( QUIC, TXN_RX_QUIC_FAST );
    (void)cli_ep_send_uni_stream( &cli, c[ 0 ], txn, sizeof(txn), 1, now );
    (void)cli_ep_send_uni_stream( &cli, c[ 4 ], txn, sizeof(txn), 1, now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 2UL );
    FD_TEST( FD_MCNT_GET( QUIC, TXN_RX_QUIC_FAST ) == txns_before + 2UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 1U ); /* C3 */
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt == 3U ); /* C4, C0, C2 */

    /* Move C0 to DRAINING and verify validated C5 evicts it ahead of Probation C3. */
    slow_test_ep_close_conn( &cli.ep, c[ 0 ], 0UL, 0, now );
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
    FD_TEST( FD_MCNT_GET( QUIC, CONN_EVICTED ) == 2UL );

    slow_test_owned_ep_destroy( &cli );
    tile_harness_fini( &th );
  }

  /* 2. Active handshake slots are never evicted; a full table rejects new Initials. */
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

    FD_TEST( fd_slow_ip_guard_active_cnt( th.ctx->ip_guard ) == 2U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB    ].cnt == 0U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN    ].cnt == 0U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_CLOSING ].cnt == 0U );
    FD_TEST( FD_MCNT_GET( QUIC, CONN_EVICTED ) == 0UL );
    FD_TEST( FD_MCNT_GET( QUIC, HANDSHAKE_DROPPED_POOL_FULL ) == 2UL );

    slow_test_owned_ep_destroy( &cli );
    tile_harness_fini( &th );
  }

  /* 3. With Retry off and a full table, unvalidated Initials get a forced
     Retry without eviction; a validated client evicts the Probation tail. */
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
    FD_TEST( quic_conn_pool_free( th.ctx->conn_pool ) == 0UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 2U );
    FD_TEST( FD_MCNT_GET( QUIC, RETRY_PKT_TX ) == 0UL );
    FD_TEST( FD_MCNT_GET( QUIC, CONN_RETRIED ) == 0UL );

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
    FD_TEST( FD_MCNT_GET( QUIC, RETRY_PKT_TX ) == 2UL );
    FD_TEST( FD_MCNT_GET( QUIC, CONN_RETRIED ) == 0UL );
    FD_TEST( FD_MCNT_GET( QUIC, CONN_EVICTED ) == 0UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 2U );
    slow_test_owned_ep_destroy( &spoof_cli );

    /* Real client completes the forced Retry and evicts Probation tail */
    c[ 2 ] = cli_ep_connect( &cli, srv_ip4, srv_port, FD_IP4_ADDR( 198, 51, 101, 50 ), 43002U, now );
    FD_TEST( c[ 2 ] != NULL );
    drive_cli_hs( &th, &cli, c[ 2 ], &now );
    FD_TEST( c[ 2 ]->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( FD_MCNT_GET( QUIC, RETRY_PKT_TX ) == 4UL );
    FD_TEST( FD_MCNT_GET( QUIC, CONN_RETRIED ) == 1UL );
    FD_TEST( FD_MCNT_GET( QUIC, CONN_EVICTED ) == 1UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 2U );

    slow_test_owned_ep_destroy( &cli );
    tile_harness_fini( &th );
  }
}

static void
test_hs_qos_reasm_cap_retry_and_bogon( void ) {
  FD_LOG_NOTICE(( "test_hs_qos_reasm_cap_retry_and_bogon" ));

  /* 1. Verify Handshake packets defer while RX is behind (separate and
     coalesced with 1-RTT), plus static flow-control limits. */
  {
    struct tile_harness th;
    tile_harness_init( &th, 0 /* retry=0 */ );
    FD_TEST( th.ctx->qos->ring[ FD_SLOW_QOS_TIER_INITIAL ].slot_cnt == 4096UL );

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

    FD_TEST( conn->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( conn->tx_max_streams_uni == FD_SLOW_STATIC_STREAMS_MAX );
    FD_TEST( conn->tx_max_data == FD_SLOW_VARINT_MAX );
    FD_TEST( cli.tx_q.cnt > 0UL );

    /* Queue an immediate 1-RTT transaction right behind Handshake(Finished) */
    uchar txn[ 220 ];
    fd_memset( txn, 0x6B, sizeof(txn) );
    (void)cli_ep_send_uni_stream( &cli, conn, txn, sizeof(txn), 1, now );

    /* Inject with RX behind and without calling after_credit. */
    th.stem.caught_up = 0;
    ulong hs_enq_before = th.ctx->qos->ring[ FD_SLOW_QOS_TIER_HANDSHAKE ].tail;
    FD_TEST( pump_cli_to_tile( &th, &cli ) >= 2UL );

    /* Finished is queued, and the trailing 1-RTT txn waits behind it. */
    FD_TEST( th.ctx->qos->ring[ FD_SLOW_QOS_TIER_HANDSHAKE ].tail > hs_enq_before );
    FD_TEST( fd_slow_ip_guard_active_cnt( th.ctx->ip_guard ) == 1U );
    FD_TEST( FD_MCNT_GET( QUIC, TXN_RX_QUIC_FAST ) == 0UL );

    /* Once Finished is served, the queued txn and later ones publish. */
    th.stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
      after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    }
    FD_TEST( fd_slow_ip_guard_active_cnt( th.ctx->ip_guard ) == 0U );
    FD_TEST( FD_MCNT_GET( QUIC, TXN_RX_QUIC_FAST ) == 1UL );
    (void)cli_ep_send_uni_stream( &cli, conn, txn, sizeof(txn), 1, now );
    th.stem.caught_up = 0;
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    FD_TEST( FD_MCNT_GET( QUIC, TXN_RX_QUIC_FAST ) == 2UL );
    FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == 2UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt == 1U );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_PROB ].cnt == 0U );

    /* Test coalesced Handshake and 1-RTT in one datagram. */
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
    hs_enq_before = th.ctx->qos->ring[ FD_SLOW_QOS_TIER_HANDSHAKE ].tail;
    tile_inject_udp( &th, DST_PROTO_TPU_QUIC, hs_pkt.src_ip4, hs_pkt.src_port,
                     srv_ip4, srv_port, coal, hs_pkt.sz + rtt_pkt.sz );
    FD_TEST( th.ctx->qos->ring[ FD_SLOW_QOS_TIER_HANDSHAKE ].tail == hs_enq_before + 1UL );
    FD_TEST( FD_MCNT_GET( QUIC, TXN_RX_QUIC_FAST ) == 2UL );
    th.stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
      after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    }
    FD_TEST( fd_slow_ip_guard_active_cnt( th.ctx->ip_guard ) == 0U );
    FD_TEST( FD_MCNT_GET( QUIC, TXN_RX_QUIC_FAST ) == 3UL );
    FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_MAIN ].cnt == 2U );

    /* An Initial coalesced behind a Handshake packet must not skip the
       Initial queue.  Excess Handshake datagrams are shed. */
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
      ulong created_before = FD_MCNT_GET( QUIC, CONN_CREATED );
      tile_inject_udp( &th, DST_PROTO_TPU_QUIC, init_pkt.src_ip4, init_pkt.src_port,
                       srv_ip4, srv_port, spoof, sizeof(fake_hs) + init_pkt.sz );
      th.stem.caught_up = 1;
      while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
        after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
      }
      FD_TEST( FD_MCNT_GET( QUIC, CONN_CREATED ) == created_before );

      th.stem.caught_up = 0;
      FD_TEST( th.ctx->qos->metrics.ring_full_cnt[ FD_SLOW_QOS_TIER_HANDSHAKE ] == 0UL );
      for( ulong i=0UL; i<th.ctx->qos->ring[ FD_SLOW_QOS_TIER_HANDSHAKE ].slot_cnt+3UL; i++ ) {
        tile_inject_udp( &th, DST_PROTO_TPU_QUIC, init_pkt.src_ip4, init_pkt.src_port,
                         srv_ip4, srv_port, fake_hs, sizeof(fake_hs) );
      }
      FD_TEST( th.ctx->qos->metrics.ring_full_cnt[ FD_SLOW_QOS_TIER_HANDSHAKE ] == 3UL );
      th.stem.caught_up = 1;
      while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
        after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
      }
    }

    /* Sending 1200 streams under static limits allocates no 1-RTT inflight pages. */
    for( ulong s=0UL; s<1200UL; s++ ) {
      (void)cli_ep_send_uni_stream( &cli, conn, txn, sizeof(txn), 1, now );
      FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
      pump_tile_to_cli( &th, &cli, now );
    }
    FD_TEST( FD_MCNT_GET( QUIC, TXN_RX_QUIC_FAST ) == 1203UL );
    for( ulong i=0UL; i<quic_conn_pool_max( th.ctx->conn_pool ); i++ ) {
      fd_slow_conn_t * sc = th.ctx->conn_pool[ i ].conn;
      if( sc->state == FD_SLOW_CONN_STATE_ACTIVE ) {
        FD_TEST( sc->inflight_page_cnt == 0U );
      }
    }

    slow_test_owned_ep_destroy( &cli );
    tile_harness_fini( &th );
  }

  /* 2. Per-conn reassembly cap, fast-path isolation, RESET_STREAM, and finalize cleanup. */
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

    ulong c1_sid = cli_ep_send_uni_stream( &cli, c1, frag, sizeof(frag), 0, now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    FD_TEST( th.ctx->reasm_active == 1UL );

    /* C0 opens 4 incomplete streams (fills its 4-slot per-conn cap) */
    ulong c0_sids[ 5 ];
    for( uint k=0U; k<4U; k++ ) {
      c0_sids[ k ] = cli_ep_send_uni_stream( &cli, c0, frag, sizeof(frag), 0, now );
      FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    }
    FD_TEST( th.ctx->reasm_active == 5UL );
    FD_TEST( FD_MCNT_GET( QUIC, TXN_REASSEMBLY_CONN_LIMIT_EVICTED ) == 0UL );

    /* Single-packet txn on C0 still takes publish_fast despite 4 stuck slots */
    (void)cli_ep_send_uni_stream( &cli, c0, frag, 200UL, 1, now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    FD_TEST( FD_MCNT_GET( QUIC, TXN_RX_QUIC_FAST ) == 1UL );
    FD_TEST( th.ctx->reasm_active == 5UL );

    /* C0's 5th incomplete stream evicts its own oldest slot and leaves C1 intact. */
    c0_sids[ 4 ] = cli_ep_send_uni_stream( &cli, c0, frag, sizeof(frag), 0, now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    FD_TEST( th.ctx->reasm_active == 5UL );
    FD_TEST( FD_MCNT_GET( QUIC, TXN_REASSEMBLY_CONN_LIMIT_EVICTED ) == 1UL );

    fd_tpu_conn_t * srv_c0 = quic_conn_query( th.ctx, FD_LOAD( ulong, c0->peer_cid.buf ) );
    fd_tpu_conn_t * srv_c1 = quic_conn_query( th.ctx, FD_LOAD( ulong, c1->peer_cid.buf ) );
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
    cli_ep_send_reset_stream( &cli, c0, c0_sids[ 1 ], 0UL, sizeof(frag) );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    FD_TEST( srv_c0->reasm_cnt == 3U );
    FD_TEST( th.ctx->reasm_active == 4UL );
    FD_TEST( FD_MCNT_GET( QUIC, TXN_REASSEMBLY_ABANDONED ) == 1UL );
    FD_TEST( fd_tpu_reasm_query( th.ctx->reasm, c0_uid, c0_sids[ 1 ] ) == NULL );

    /* Finalizing C0 cancels all 3 remaining BUSY slots in ctx->reasm (no leak). */
    quic_conn_free( th.ctx, srv_c0 );
    FD_TEST( srv_c0->reasm_cnt == 0U );
    FD_TEST( th.ctx->reasm_active == 1UL );
    FD_TEST( FD_MCNT_GET( QUIC, TXN_REASSEMBLY_ABANDONED ) == 4UL );
    for( uint k=2U; k<5U; k++ ) {
      FD_TEST( fd_tpu_reasm_query( th.ctx->reasm, c0_uid, c0_sids[ k ] ) == NULL );
    }
    FD_TEST( fd_tpu_reasm_query( th.ctx->reasm, c1_uid, c1_sid ) != NULL );

    /* Retransmitting C1's partial stream as a complete frame reuses and finishes its slot. */
    uchar retx_txn[ 450 ];
    fd_memcpy( retx_txn, frag, sizeof(frag) );
    for( ulong i=sizeof(frag); i<sizeof(retx_txn); i++ ) retx_txn[ i ] = (uchar)( i & 0xffU );
    ulong seq_before = th.out_seqs[ OUT_IDX_VERIFY ];
    cli_ep_send_stream( &cli, c1, c1_sid, 0UL, retx_txn, sizeof(retx_txn), 1, now );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
    FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == seq_before + 1UL );
    FD_TEST( srv_c1->reasm_cnt == 0U );
    FD_TEST( th.ctx->reasm_active == 0UL );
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

    slow_test_owned_ep_destroy( &cli );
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
    ulong hdr_err_before = FD_MCNT_GET( QUIC, PKT_DROPPED_NET_HEADER_INVALID );
    ulong tx_before      = FD_MCNT_GET( QUIC, PKT_TX );
    for( uint i=0U; i<4U; i++ ) {
      tile_inject_udp( &th, DST_PROTO_TPU_QUIC, bogons[ i ], (ushort)( 40000U + i ),
                       srv_ip4, srv_port, dummy, sizeof(dummy) );
    }
    FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_NET_HEADER_INVALID ) == hdr_err_before + 4UL );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_TX ) == tx_before );
    FD_TEST( !fd_slow_qos_has_pending_lh( th.ctx->qos ) );

    /* Loopback and self-addressed packets pass the bogon filter. */
    {
      uint  lo_ip          = FD_IP4_ADDR( 127, 0, 0, 1 );
      ulong no_conn_before = FD_MCNT_GET( QUIC, PKT_DROPPED_NO_CONN );
      tile_inject_udp( &th, DST_PROTO_TPU_QUIC, lo_ip,   40010U, lo_ip,   srv_port, dummy, sizeof(dummy) );
      tile_inject_udp( &th, DST_PROTO_TPU_QUIC, srv_ip4, 40011U, srv_ip4, srv_port, dummy, sizeof(dummy) );
      FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_NET_HEADER_INVALID ) == hdr_err_before + 4UL );
      FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_NO_CONN ) == no_conn_before + 2UL );
    }

    /* Two-phase Retry Bloom: corrupt ciphertext must not commit the token,
       a valid Initial with that token succeeds, and a replay is rejected. */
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
    FD_TEST( FD_MCNT_GET( QUIC, RETRY_PKT_TX ) == 2UL );
    FD_TEST( FD_MCNT_GET( QUIC, CONN_RETRIED ) == 0UL );
    FD_TEST( cli.tx_q.cnt == 2UL );

    slow_test_pkt_t valid_init = cli.tx_q.pkts[ 0 ];
    slow_test_pkt_t bad_init   = valid_init;
    bad_init.buf[ bad_init.sz - 1UL ] ^= 0xffU; /* corrupt AEAD tag so trial_initial fails */

    tile_inject_udp( &th, DST_PROTO_TPU_QUIC, bad_init.src_ip4, bad_init.src_port,
                     srv_ip4, srv_port, bad_init.buf, bad_init.sz );
    th.stem.caught_up = 1;
    after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_DECRYPT_FAILED ) == 1UL );
    FD_TEST( th.ctx->retry->slots[ th.ctx->retry->cur_slot ].bloom_cnt == 0UL ); /* Bloom not committed */
    FD_TEST( FD_MCNT_GET( QUIC, CONN_CREATED ) == 0UL );

    /* Genuine Initial with the same token succeeds and commits the Bloom filter. */
    drive_cli_hs( &th, &cli, conn, &now );
    FD_TEST( conn->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( th.ctx->retry->slots[ th.ctx->retry->cur_slot ].bloom_cnt == 1UL );
    FD_TEST( FD_MCNT_GET( QUIC, CONN_CREATED ) == 1UL );

    /* Finalize conn so CID maps miss, then replay valid_init and expect REPLAY. */
    fd_tpu_conn_t * srv_c = quic_conn_query( th.ctx, FD_LOAD( ulong, conn->peer_cid.buf ) );
    FD_TEST( srv_c != NULL );
    quic_conn_free( th.ctx, srv_c );
    tile_inject_udp( &th, DST_PROTO_TPU_QUIC, valid_init.src_ip4, valid_init.src_port,
                     srv_ip4, srv_port, valid_init.buf, valid_init.sz );
    th.stem.caught_up = 1;
    after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    FD_TEST( FD_MCNT_GET( QUIC, CONN_RETRY_REJECTED ) == 1UL );

    /* Expired Retry token is dropped silently without transmitting. */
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
    ulong tx_before_exp = FD_MCNT_GET( QUIC, PKT_TX );
    FD_TEST( pump_cli_to_tile( &th, &cli ) == 2UL );
    th.stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
      after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    }
    FD_TEST( FD_MCNT_GET( QUIC, CONN_RETRY_EXPIRED_REJECTED ) == 2UL );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_TX ) == tx_before_exp ); /* silent drop */

    slow_test_owned_ep_destroy( &cli );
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
    slow_test_owned_ep_destroy( &cli );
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
  quic_service_timers( th.ctx );
  pump_tile_to_cli( &th, &cli, now );

  fd_tpu_conn_t * srv_c = quic_conn_query( th.ctx, FD_LOAD( ulong, c->peer_cid.buf ) );
  FD_TEST( srv_c != NULL );

  /* 1. Out-of-order stream fragment (FD_TPU_REASM_ERR_SKIP) suppresses ACK */
  uchar payload[ 900 ];
  for( ulong i=0UL; i<sizeof(payload); i++ ) payload[ i ] = (uchar)( (i * 3UL + 1UL) & 0xffUL );

  ulong sid = cli_ep_send_uni_stream( &cli, c, payload, 300UL, 0, now );
  FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );

  now += 100000000L;
  th.ctx->now = now;
  quic_service_timers( th.ctx );
  pump_tile_to_cli( &th, &cli, now );
  FD_TEST( srv_c->conn->ack_rx.ack_needed == FD_SLOW_ACK_NONE );

  ulong pn_before  = srv_c->conn->ack_rx.largest_rx_pn;
  ulong gap_before = FD_MCNT_GET( QUIC, TXN_REASSEMBLY_GAP_DROPPED );
  ulong ver_before = th.out_seqs[ OUT_IDX_VERIFY ];
  ulong tx_before  = FD_MCNT_GET( QUIC, PKT_TX );

  cli_ep_send_stream( &cli, c, sid, 600UL, payload + 600UL, 300UL, 1, now );
  FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
  FD_TEST( FD_MCNT_GET( QUIC, TXN_REASSEMBLY_GAP_DROPPED ) == gap_before + 1UL );
  FD_TEST( srv_c->conn->ack_rx.largest_rx_pn == pn_before );
  FD_TEST( srv_c->conn->ack_rx.ack_needed == FD_SLOW_ACK_NONE );
  FD_TEST( FD_MCNT_GET( QUIC, PKT_TX ) == tx_before );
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
  ulong fast_before_cc = FD_MCNT_GET( QUIC, TXN_RX_QUIC_FAST );
  ulong srx_before_cc  = FD_MCNT_GET( QUIC, STREAM_RX_BYTES );
  ulong closed_before  = FD_MCNT_GET( QUIC, CONN_CLOSED );
  ulong aborted_before = FD_MCNT_GET( QUIC, CONN_ABORTED );

  uchar            cc_buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  fd_slow_tx_pkt_t cc_pkt;
  FD_TEST( fd_slow_tx_1rtt_begin( &cc_pkt, cc_buf, sizeof(cc_buf), c ) );
  FD_TEST( fd_slow_tx_pkt_conn_close( &cc_pkt, FD_SLOW_ERR_NO_ERROR, 0UL, 0 ) > 0UL );
  FD_TEST( fd_slow_tx_pkt_stream( &cc_pkt, c->tx_next_uni_stream_id, 0UL, trail_txn, sizeof(trail_txn), 1, 1 ) > 0UL );
  ulong cc_sz = fd_slow_tx_pkt_finish( &cc_pkt, 0UL );
  FD_TEST( cc_sz > 0UL );
  slow_test_emit_tx( &cli.ep, c->self_ip4, c->self_port, c->peer_ip4, c->peer_port, cc_buf, cc_sz );

  FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
  FD_TEST( srv_c->conn->state == FD_SLOW_CONN_STATE_DRAINING );
  FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_CLOSING ].cnt == 1U );
  FD_TEST( th.out_seqs[ OUT_IDX_VERIFY ] == ver_before_cc );
  FD_TEST( FD_MCNT_GET( QUIC, TXN_RX_QUIC_FAST ) == fast_before_cc );
  FD_TEST( FD_MCNT_GET( QUIC, STREAM_RX_BYTES ) == srx_before_cc );

  now += 5000000000L;
  th.ctx->now = now;
  quic_service_timers( th.ctx );
  FD_TEST( FD_MCNT_GET( QUIC, CONN_CLOSED )  == closed_before + 1UL );
  FD_TEST( FD_MCNT_GET( QUIC, CONN_ABORTED ) == aborted_before );
  FD_TEST( quic_conn_pool_free( th.ctx->conn_pool ) == quic_conn_pool_max( th.ctx->conn_pool ) );

  slow_test_owned_ep_destroy( &cli );
  tile_harness_fini( &th );
}

static void
test_key_limit( void ) {
  FD_LOG_NOTICE(( "test_key_limit" ));

  struct tile_harness th;
  tile_harness_init( &th, 0 /* retry=0 */ );

  long   now      = th.ctx->now;
  uint   srv_ip4  = FD_IP4_ADDR( 203, 0, 113, 45 );
  uint   cli_ip4  = FD_IP4_ADDR( 198, 51, 100, 78 );
  ushort srv_port = 8009U;
  ushort cli_port = 48002U;

  slow_test_owned_ep_t cli;
  cli_ep_init( &cli, 0x62U, now );
  fd_slow_conn_t * c = cli_ep_connect( &cli, srv_ip4, srv_port, cli_ip4, cli_port, now );
  FD_TEST( c != NULL );
  drive_cli_hs( &th, &cli, c, &now );
  FD_TEST( c->state == FD_SLOW_CONN_STATE_ACTIVE );
  fd_tpu_conn_t * srv_c = quic_conn_query( th.ctx, FD_LOAD( ulong, c->peer_cid.buf ) );
  FD_TEST( srv_c != NULL );

  /* Flush delayed ACKs */
  now += 100000000L;
  th.ctx->now = now;
  slow_test_ep_service_timers( &cli.ep, now );
  pump_cli_to_tile( &th, &cli );
  quic_service_timers( th.ctx );
  pump_tile_to_cli( &th, &cli, now );
  FD_TEST( srv_c->conn->ack_rx.ack_needed == FD_SLOW_ACK_NONE );

  /* Exhaust key with an unacknowledged key update */
  FD_TEST( slow_test_ep_key_update( &cli.ep, c ) == 0 );
  cli_ep_send_ping( &cli, c );
  FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
  FD_TEST( srv_c->conn->key_update_in_flight == 1U );
  srv_c->conn->tx_key.aead_cnt = FD_SLOW_AEAD_CONF_LIMIT - 1UL;

  ulong aborted_before = FD_MCNT_GET( QUIC, CONN_ABORTED );
  cli_ep_send_ping( &cli, c );
  FD_TEST( pump_cli_to_tile( &th, &cli ) == 1UL );
  now += 100000000L;
  th.ctx->now = now;
  quic_service_timers( th.ctx );
  FD_TEST( srv_c->conn->state          == FD_SLOW_CONN_STATE_CLOSING );
  FD_TEST( srv_c->conn->close_err_code == FD_SLOW_ERR_AEAD_LIMIT_REACHED );
  FD_TEST( th.ctx->evict[ FD_QUIC_EVICT_CLOSING ].cnt == 1U );
  pump_tile_to_cli( &th, &cli, now );
  FD_TEST( c->state          == FD_SLOW_CONN_STATE_DRAINING );
  FD_TEST( c->close_err_code == FD_SLOW_ERR_AEAD_LIMIT_REACHED );

  /* No timer spin while closing */
  ulong tx_closed = FD_MCNT_GET( QUIC, PKT_TX );
  ulong fired     = 0UL;
  for( ulong i=0UL; i<4000UL; i++ ) {
    now += 1000000L;
    th.ctx->now = now;
    fired += quic_service_timers( th.ctx );
  }
  FD_TEST( fired == 1UL );
  FD_TEST( FD_MCNT_GET( QUIC, PKT_TX       ) == tx_closed );
  FD_TEST( FD_MCNT_GET( QUIC, CONN_ABORTED ) == aborted_before + 1UL );
  FD_TEST( quic_conn_pool_free( th.ctx->conn_pool ) == quic_conn_pool_max( th.ctx->conn_pool ) );

  slow_test_owned_ep_destroy( &cli );
  tile_harness_fini( &th );
}

static void
test_pkt_retransmitted_metric( void ) {
  FD_LOG_NOTICE(( "test_pkt_retransmitted_metric" ));

  FD_TEST( sizeof(fd_slow_conn_t) == 832UL );

  struct tile_harness th;
  tile_harness_init( &th, 0 /* retry=0 */ );

  long   now      = th.ctx->now;
  uint   srv_ip4  = FD_IP4_ADDR( 203, 0, 113, 55 );
  ushort srv_port = 8009U;

  /* 1. Amp-blocked PTOs and unsent PTO timeouts must not count as retransmissions. */
  {
    slow_test_owned_ep_t cli;
    cli_ep_init( &cli, 0x71U, now );
    fd_slow_conn_t * cc = cli_ep_connect( &cli, srv_ip4, srv_port, FD_IP4_ADDR( 198, 51, 100, 81 ), 49001U, now );
    FD_TEST( cc != NULL );

    FD_TEST( pump_cli_to_tile( &th, &cli ) == 2UL );
    int charge_busy = 0, poll_in = 1;
    th.stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
      after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    }
    /* First-time Initial + Handshake TX must not count as retransmissions */
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_INITIAL ) == 0UL );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_HANDSHAKE ) == 0UL );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_APP ) == 0UL );

    fd_tpu_conn_t * sc_tpu = handshaking_conn( th.ctx );
    FD_TEST( sc_tpu != NULL );
    fd_slow_conn_t * sc  = sc_tpu->conn;
    FD_TEST( sc->hs_idx != FD_SLOW_IDX_NULL );
    fd_slow_hs_t *   shs = &th.ctx->hs_pool[ sc->hs_idx ];
    FD_TEST( !shs->addr_validated );

    /* Exhaust anti-amplification budget so lost CRYPTO flush is blocked and uncounted. */
    ulong saved_tx_unval = shs->tx_bytes_unval;
    shs->tx_bytes_unval  = 3UL * shs->rx_bytes_unval;
    fd_slow_tls_tx_mark_lost( &shs->tls, FD_SLOW_ENC_HANDSHAKE, 0UL, (ulong)shs->tls.tx[ FD_SLOW_ENC_HANDSHAKE ].sent_off );
    FD_TEST( fd_slow_tls_tx_retx_rem( &shs->tls, FD_SLOW_ENC_HANDSHAKE ) > 0UL );
    ulong amp_before = FD_MCNT_GET( QUIC, PKT_AMPLIFICATION_BLOCKED );
    quic_conn_flush( th.ctx, sc_tpu );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_AMPLIFICATION_BLOCKED ) > amp_before );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_INITIAL ) == 0UL );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_HANDSHAKE ) == 0UL );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_APP ) == 0UL );

    /* Restore budget at max PTO count so the next PTO times out without sending. */
    shs->tx_bytes_unval = saved_tx_unval;
    shs->tls.tx[ FD_SLOW_ENC_HANDSHAKE ].retx_lo = 0U;
    shs->tls.tx[ FD_SLOW_ENC_HANDSHAKE ].retx_hi = 0U;
    sc->cc.pto_cnt = FD_SLOW_PTO_CNT_MAX;
    long pto_dl = fd_slow_conn_next_pto_deadline( sc, shs, th.ctx->inflight_pool );
    FD_TEST( pto_dl != LONG_MAX );
    quic_sync_timers( th.ctx, sc );
    ulong to_before = FD_MCNT_GET( QUIC, CONN_TIMED_OUT );
    now = pto_dl + 10000000L;
    th.ctx->now = now;
    (void)quic_service_timers( th.ctx );
    FD_TEST( FD_MCNT_GET( QUIC, CONN_TIMED_OUT ) == to_before + 1UL );
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_INVALID );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_INITIAL ) == 0UL );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_HANDSHAKE ) == 0UL );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_APP ) == 0UL );

    pump_tile_to_cli( &th, NULL, now );
    slow_test_owned_ep_destroy( &cli );
  }

  /* 2. Verify Handshake CRYPTO and 1-RTT HANDSHAKE_DONE retransmissions
     increment their per-level counters, while initial TX and PING probes do not. */
  {
    slow_test_owned_ep_t cli;
    cli_ep_init( &cli, 0x72U, now );
    fd_slow_conn_t * cc = cli_ep_connect( &cli, srv_ip4, srv_port, FD_IP4_ADDR( 198, 51, 100, 82 ), 49002U, now );
    FD_TEST( cc != NULL );

    FD_TEST( pump_cli_to_tile( &th, &cli ) == 2UL );
    int charge_busy = 0, poll_in = 1;
    th.stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
      after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    }

    fd_tpu_conn_t * sc_tpu = handshaking_conn( th.ctx );
    FD_TEST( sc_tpu != NULL );
    fd_slow_conn_t * sc  = sc_tpu->conn;
    fd_slow_hs_t *   shs = &th.ctx->hs_pool[ sc->hs_idx ];
    FD_TEST( (shs->has_keys & (1U<<FD_SLOW_ENC_HANDSHAKE)) && shs->tx_pn[ FD_SLOW_ENC_HANDSHAKE ] >= 1UL );

    /* Deliver only the server Initial so the client derives Handshake keys without finishing. */
    ulong delivered_init = 0UL;
    while( th.net_out_rd_seq < th.out_seqs[ OUT_IDX_NET ] ) {
      fd_frag_meta_t const * m  = &th.net_out_mcache[ fd_mcache_line_idx( th.net_out_rd_seq, TEST_LINK_DEPTH ) ];
      uchar const *          l2 = fd_chunk_to_laddr_const( th.ctx->net_out_mem, m->chunk );
      fd_ip4_hdr_t           ip4;
      fd_udp_hdr_t           udp;
      fd_memcpy( &ip4, l2 + sizeof(fd_eth_hdr_t), sizeof(fd_ip4_hdr_t) );
      fd_memcpy( &udp, l2 + sizeof(fd_eth_hdr_t) + sizeof(fd_ip4_hdr_t), sizeof(fd_udp_hdr_t) );
      uchar const * qbuf = l2 + FD_QUIC_TX_HDR_SZ;
      ulong         qsz  = (ulong)fd_ushort_bswap( udp.net_len ) - sizeof(fd_udp_hdr_t);
      if( (qbuf[ 0 ] & 0xf0U) == 0xc0U ) { /* Initial only */
        slow_test_ep_rx_pkt( &cli.ep, ip4.saddr, fd_ushort_bswap( udp.net_sport ),
                             ip4.daddr, fd_ushort_bswap( udp.net_dport ), qbuf, qsz, now );
        slow_test_ep_service_lh( &cli.ep, 16UL, now );
        delivered_init++;
      }
      th.net_out_rd_seq++;
    }
    FD_TEST( delivered_init >= 1UL );
    fd_slow_hs_t * chs = &cli.ep.hs_pool[ cc->hs_idx ];
    FD_TEST( chs->has_keys & (1U<<FD_SLOW_ENC_HANDSHAKE) );

    /* Insert 3 synthetic Handshake PINGs so ACKing them triggers packet-threshold loss on PN 0. */
    ulong base_pn = shs->tx_pn[ FD_SLOW_ENC_HANDSHAKE ];
    for( ulong k=0UL; k<FD_SLOW_INFLIGHT_PKT_THRESHOLD; k++ ) {
      ulong pn = base_pn + k;
      FD_TEST( fd_slow_inflight_insert(
          &shs->inflight[ FD_SLOW_ENC_HANDSHAKE ], th.ctx->inflight_pool,
          &shs->inflight_page_cnt[ FD_SLOW_ENC_HANDSHAKE ], FD_QUIC_INFLIGHT_PAGES_PER_SPACE,
          pn, now, 64U, FD_SLOW_INFLIGHT_TYPE_PING ) != NULL );
      fd_slow_cc_on_sent( &sc->cc, 64UL );
    }
    shs->tx_pn[ FD_SLOW_ENC_HANDSHAKE ] = base_pn + FD_SLOW_INFLIGHT_PKT_THRESHOLD;

    /* Build an encrypted client Handshake ACK covering the synthetic PINGs, omitting PN 0. */
    fd_slow_ack_t synth_ack;
    fd_slow_ack_init( &synth_ack );
    for( ulong k=0UL; k<FD_SLOW_INFLIGHT_PKT_THRESHOLD; k++ ) {
      fd_slow_ack_recv( &synth_ack, base_pn + k, now, 1, 0L );
    }
    uchar            ack_pkt_buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
    fd_slow_tx_pkt_t ack_pkt;
    FD_TEST( fd_slow_tx_pkt_begin( &ack_pkt, ack_pkt_buf, sizeof(ack_pkt_buf), cc, chs, FD_SLOW_ENC_HANDSHAKE ) );
    FD_TEST( fd_slow_tx_pkt_ack( &ack_pkt, &synth_ack, now, FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT, 4U ) > 0UL );
    ulong ack_pkt_sz = fd_slow_tx_pkt_finish( &ack_pkt, 0UL );
    FD_TEST( ack_pkt_sz > 0UL );

    /* Inject the Handshake ACK to trigger CRYPTO loss and retransmission. */
    tile_inject_udp( &th, DST_PROTO_TPU_QUIC, cc->self_ip4, cc->self_port, srv_ip4, srv_port, ack_pkt_buf, ack_pkt_sz );
    th.stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
      after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    }
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_HANDSHAKE ) >= 1UL );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_INITIAL ) == 0UL );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_APP ) == 0UL );
    ulong hs_retx_cnt = FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_HANDSHAKE );

    /* Complete the handshake while holding back HANDSHAKE_DONE to test its retransmission. */
    pump_tile_to_cli( &th, &cli, now );
    FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( pump_cli_to_tile( &th, &cli ) >= 1UL );
    th.stem.caught_up = 1;
    while( fd_slow_qos_has_pending_lh( th.ctx->qos ) ) {
      after_credit( th.ctx, &th.stem, &poll_in, &charge_busy );
    }
    FD_TEST( sc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( sc->ctrl_pn != FD_SLOW_PN_NONE && sc->ctrl_has_hs_done == 1U );
    /* First-time HANDSHAKE_DONE TX must not increment the APP retx counter. */
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_APP ) == 0UL );

    /* Drop the first HANDSHAKE_DONE packet. */
    pump_tile_to_cli( &th, NULL, now );

    /* Advance past 1-RTT PTO -> server retransmits HANDSHAKE_DONE */
    long app_pto = fd_slow_conn_next_pto_deadline( sc, NULL, th.ctx->inflight_pool );
    FD_TEST( app_pto != LONG_MAX );
    now = app_pto + 10000000L;
    th.ctx->now = now;
    (void)quic_service_timers( th.ctx );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_APP ) == 1UL );

    /* Drop again, then trigger packet-threshold loss on ctrl_pn via 3 ACKed 1-RTT PINGs. */
    pump_tile_to_cli( &th, NULL, now );
    ulong lost_ctrl_pn = sc->ctrl_pn;
    FD_TEST( lost_ctrl_pn != FD_SLOW_PN_NONE );
    ulong p_base = sc->tx_pktnum;
    for( ulong k=0UL; k<FD_SLOW_INFLIGHT_PKT_THRESHOLD; k++ ) {
      sc->send_ping = 1U;
      quic_tx_1rtt_ctrl( th.ctx, sc_tpu );
    }
    pump_tile_to_cli( &th, NULL, now );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_APP ) == 1UL );

    fd_slow_ack_t app_ack;
    fd_slow_ack_init( &app_ack );
    for( ulong k=0UL; k<FD_SLOW_INFLIGHT_PKT_THRESHOLD; k++ ) {
      fd_slow_ack_recv( &app_ack, p_base + k, now, 1, 0L );
    }
    uchar            a1_buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
    fd_slow_tx_pkt_t a1_pkt;
    FD_TEST( fd_slow_tx_1rtt_begin( &a1_pkt, a1_buf, sizeof(a1_buf), cc ) );
    FD_TEST( fd_slow_tx_pkt_ack( &a1_pkt, &app_ack, now, FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT, 4U ) > 0UL );
    ulong a1_sz = fd_slow_tx_pkt_finish( &a1_pkt, 0UL );
    FD_TEST( a1_sz > 0UL );
    tile_inject_udp( &th, DST_PROTO_TPU_QUIC, cc->self_ip4, cc->self_port, srv_ip4, srv_port, a1_buf, a1_sz );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_APP ) == 2UL );
    FD_TEST( sc->ctrl_pn > lost_ctrl_pn );

    pump_tile_to_cli( &th, &cli, now );
    now += 100000000L;
    th.ctx->now = now;
    if( fd_slow_ack_should_send( &cc->ack_rx, now ) ) slow_test_tx_1rtt_ctrl( &cli.ep, cc, now );
    pump_cli_to_tile( &th, &cli );
    FD_TEST( sc->hs_done_acked == 1U && sc->ctrl_pn == FD_SLOW_PN_NONE );

    /* Bare 1-RTT PING PTO probe must not increment the APP retx counter. */
    sc->send_ping = 1U;
    quic_tx_1rtt_ctrl( th.ctx, sc_tpu );
    quic_sync_timers( th.ctx, sc );
    pump_tile_to_cli( &th, NULL, now );
    long ping_pto = fd_slow_conn_next_pto_deadline( sc, NULL, th.ctx->inflight_pool );
    FD_TEST( ping_pto != LONG_MAX );
    now = ping_pto + 10000000L;
    th.ctx->now = now;
    (void)quic_service_timers( th.ctx );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_APP ) == 2UL );

    metrics_write( th.ctx );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_INITIAL   ) == 0UL         );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_HANDSHAKE ) == hs_retx_cnt );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RETRANSMITTED_APP       ) == 2UL         );

    slow_test_owned_ep_destroy( &cli );
  }

  tile_harness_fini( &th );
}

/* metrics_write moves drop counts out of the QoS queue.  Calling it again
   must not count them twice. */

static void
test_metrics_write_twice( void ) {
  FD_LOG_NOTICE(( "test_metrics_write_twice" ));

  struct tile_harness th;
  tile_harness_init( &th, 0 /* retry */ );

  uint  cli_ip4     = FD_IP4_ADDR( 198, 51, 100, 7 );
  uint  srv_ip4     = FD_IP4_ADDR( 203, 0, 113, 10 );
  uchar pkt[ 1473 ] = { 0xc0, 0, 0, 0, 1 }; /* Initial */
  tile_inject_udp( &th, DST_PROTO_TPU_QUIC, cli_ip4, 40000U, srv_ip4, 8009U, pkt, 64UL );
  tile_inject_udp( &th, DST_PROTO_TPU_QUIC, cli_ip4, 40000U, srv_ip4, 8009U, pkt, sizeof(pkt) );

  for( ulong i=0UL; i<2UL; i++ ) {
    metrics_write( th.ctx );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_RX                     ) == 2UL );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_UNDERSIZE      ) == 1UL );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_OVERSIZE       ) == 1UL );
    FD_TEST( FD_MCNT_GET( QUIC, PKT_DROPPED_HEADER_INVALID ) == 0UL );
  }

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
  test_hs_qos_reasm_cap_retry_and_bogon();
  test_ssl_key_log_file();
  test_gap_skip_ack_and_conn_close_drain();
  test_key_limit();
  test_pkt_retransmitted_metric();
  test_metrics_write_twice();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
