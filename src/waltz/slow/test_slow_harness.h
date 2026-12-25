#ifndef HEADER_fd_src_waltz_slow_test_slow_harness_h
#define HEADER_fd_src_waltz_slow_test_slow_harness_h

/* test_slow_harness.h composes fd_slow primitives (fd_slow_conn,
   fd_slow_tx, fd_slow_tls, fd_slow_qos, fd_slow_ip_guard,
   fd_slow_retry, fd_slow_inflight, fd_wheel) for src/waltz/slow/ unit
   tests and fuzzers.  Not exported in Local.mk. */

#include <stdlib.h>

#include "fd_slow_conn.h"
#include "fd_slow_tx.h"
#include "fd_slow_qos.h"
#include "fd_slow_ip_guard.h"
#include "fd_slow_retry.h"
#include "fd_wheel.h"
#include "test_slow_enc.h"
#include "../tls/test_tls_helper.h"

static inline uint
slow_test_ip4( uchar a,
               uchar b,
               uchar c,
               uchar d ) {
  return (uint)a | ((uint)b << 8) | ((uint)c << 16) | ((uint)d << 24);
}

/* Send return codes */
#define SLOW_TEST_SEND_OK            ( 0)
#define SLOW_TEST_SEND_ERR_INVAL     (-1)
#define SLOW_TEST_SEND_ERR_STATE     (-2)
#define SLOW_TEST_SEND_ERR_FLOW_CTRL (-3)
#define SLOW_TEST_SEND_ERR_CWND      (-4)
#define SLOW_TEST_SEND_ERR_TX_FULL   (-5)
#define SLOW_TEST_SEND_ERR_AEAD      (-6)

/* Bounded virtual UDP packet queue ***********************************/

struct slow_test_pkt {
  uint   src_ip4;
  ushort src_port;
  uint   dst_ip4;
  ushort dst_port;
  ulong  sz;
  uchar  buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
};

typedef struct slow_test_pkt slow_test_pkt_t;

#define SLOW_TEST_TX_Q_CAP (256UL)

struct slow_test_tx_q {
  slow_test_pkt_t pkts[ SLOW_TEST_TX_Q_CAP ];
  ulong           cnt;
  ulong           tx_seq;
  ulong           drop_next_mask;
  ulong           total_tx_bytes;
  uint            filter_ips[ 4 ];
  uint            filter_ip_cnt;
};

typedef struct slow_test_tx_q slow_test_tx_q_t;

static inline void
slow_test_tx_q_init( slow_test_tx_q_t * q ) {
  fd_memset( q, 0, sizeof(*q) );
}

static inline void
slow_test_tx_q_push( slow_test_tx_q_t * q,
                     uint               src_ip4,
                     ushort             src_port,
                     uint               dst_ip4,
                     ushort             dst_port,
                     uchar const *      buf,
                     ulong              sz ) {
  FD_TEST( sz <= FD_SLOW_UDP_PAYLOAD_MAX );
  q->total_tx_bytes += sz;
  ulong seq = q->tx_seq++;
  if( seq < 64UL && (q->drop_next_mask & (1UL << seq)) ) return;
  if( q->filter_ip_cnt ) {
    int ok = 0;
    for( uint i=0U; i<q->filter_ip_cnt; i++ ) {
      if( q->filter_ips[ i ] == dst_ip4 ) {
        ok = 1;
        break;
      }
    }
    if( !ok ) return;
  }
  if( q->cnt >= SLOW_TEST_TX_Q_CAP ) return;
  slow_test_pkt_t * p = &q->pkts[ q->cnt++ ];
  p->src_ip4  = src_ip4;
  p->src_port = src_port;
  p->dst_ip4  = dst_ip4;
  p->dst_port = dst_port;
  p->sz       = sz;
  if( sz ) fd_memcpy( p->buf, buf, sz );
}

static inline int
slow_test_tx_q_take_at( slow_test_tx_q_t * q,
                        ulong              idx,
                        slow_test_pkt_t *  out ) {
  if( !q->cnt ) return 0;
  idx %= q->cnt;
  *out = q->pkts[ idx ];
  for( ulong i=idx; i + 1UL < q->cnt; i++ ) q->pkts[ i ] = q->pkts[ i + 1UL ];
  q->cnt--;
  return 1;
}

static inline int
slow_test_tx_q_pop( slow_test_tx_q_t * q,
                    slow_test_pkt_t *  out ) {
  return slow_test_tx_q_take_at( q, 0UL, out );
}

/* Endpoint config, metrics, and event recorder ***********************/

struct slow_test_cfg {
  int           is_server;
  int           retry_enabled;   /* binary Retry: 0=OFF, 1=ON */
  int           req_client_cert;
  int           has_client_cert;

  uint          conn_cnt;
  uint          handshake_cnt;
  uint          max_hs_per_ip;
  uint          max_hs_per_slash24;
  uint          inflight_page_cnt;
  uint          max_inflight_pages_per_conn;
  ulong         rx_hs_ring_cnt;
  ulong         rx_init_ring_cnt;

  long          idle_timeout_ns;
  long          keepalive_ns;
  long          ack_delay_ns;
  long          retry_ttl_ns;
  long          retry_rotate_ns;
  long          hs_ttl_ns;
  long          per_ip_evict_min_age_ns;
  long          unverified_ttl_ns;
  ulong         max_long_hdr_per_tick;
  uint          timer_budget_per_tick;

  ulong         initial_max_data;
  ulong         initial_max_stream_data_uni;
  ulong         initial_max_streams_uni;
  ulong         max_dgram_frame_sz;

  fd_tls_sign_t signer;
  uchar         identity_pubkey[ 32 ];
  uchar         alpn[ 32 ];
  ulong         alpn_sz;
  uchar         seed[ 32 ];
};

typedef struct slow_test_cfg slow_test_cfg_t;

struct slow_test_metrics {
  ulong conn_created_cnt;
  ulong conn_active_cnt;
  ulong conn_closed_cnt;
  ulong conn_timeout_cnt;
  ulong conn_retry_cnt;
  ulong conn_err_retry_fail_cnt;
  ulong conn_err_retry_expired_cnt;
  ulong conn_err_retry_replay_cnt;

  ulong hs_created_cnt;
  ulong hs_active_cnt;
  ulong hs_evicted_cnt;
  ulong hs_err_ip_limit_cnt;
  ulong hs_err_subnet_limit_cnt;
  ulong hs_err_full_cnt;

  ulong pkt_rx_cnt;
  ulong pkt_rx_byte_cnt;
  ulong pkt_tx_cnt;
  ulong pkt_tx_byte_cnt;
  ulong pkt_dup_cnt;
  ulong pkt_wrong_src_cnt;
  ulong pkt_no_key_cnt[ 3 ];
  ulong pkt_retransmissions_cnt;
  ulong keepalive_ping_tx_cnt;
  ulong ping_rx_cnt;

  ulong key_update_tx_cnt;
  ulong key_update_rx_cnt;
  ulong key_update_err_cnt;
  ulong aead_limit_err_cnt;
  ulong amplification_blocked_cnt;
};

typedef struct slow_test_metrics slow_test_metrics_t;

struct slow_test_rec {
  ulong            conn_new_cnt;
  ulong            hs_complete_cnt;
  ulong            conn_final_cnt;
  ulong            stream_rx_cnt;
  ulong            stream_fin_cnt;
  ulong            stream_rx_bytes;
  ulong            dgram_rx_cnt;
  ulong            dgram_rx_bytes;
  ulong            ack_range_cnt;
  ulong            ack_pn_hi;
  ulong            pkt_acked_cnt;
  fd_slow_conn_t * last_conn;
  uchar            peer_pubkey[ 32 ];
  int              has_peer_pubkey;
  uchar            stream_buf[ 1024 ];
  uchar            last_dgram[ 1280 ];
  ulong            last_dgram_sz;
  volatile uchar   sink;
};

typedef struct slow_test_rec slow_test_rec_t;

/* Endpoint state *****************************************************/

struct slow_test_ep;
typedef struct slow_test_ep slow_test_ep_t;

struct slow_test_ep {
  slow_test_cfg_t           cfg;
  slow_test_metrics_t       metrics;
  slow_test_rec_t           rec;
  slow_test_tx_q_t *        tx_q;        /* NULL => discard sink */

  int                       ban_on_new;  /* test hook: close immediately on server admit */
  long                      last_retry_rotate_ts;

  /* Optional hooks for impaired-network and recovery test harnesses */
  ulong                     hs_tx_mtu;
  int                       pto_abort_enabled;
  void *                    hook_ctx;
  void (* on_tx_pkt)( void * ctx, slow_test_ep_t * ep,
                      uint self_ip4, ushort self_port,
                      uint peer_ip4, ushort peer_port,
                      uchar const * buf, ulong sz,
                      int ack_only, int has_hs_done );
  void (* on_stream_rx)( void * ctx, slow_test_ep_t * ep,
                         fd_slow_conn_t * conn, ulong sid, ulong off,
                         uchar const * data, ulong sz, int fin );
  void (* on_dgram_rx)( void * ctx, slow_test_ep_t * ep,
                        fd_slow_conn_t * conn, uchar const * data, ulong sz );
  void (* on_1rtt_acked)( void * ctx, slow_test_ep_t * ep,
                          fd_slow_conn_t * conn, fd_slow_inflight_t const * ele );
  void (* on_1rtt_lost)( void * ctx, slow_test_ep_t * ep,
                         fd_slow_conn_t * conn, fd_slow_inflight_t const * ele );
  void (* on_post_flush)( void * ctx, slow_test_ep_t * ep,
                          fd_slow_conn_t * conn, long now );
  void (* on_timer_fire)( void * ctx, slow_test_ep_t * ep, uint kind );

  fd_chacha_rng_t           rng[ 1 ];
  fd_slow_tls_t             tls[ 1 ];
  fd_slow_retry_t           retry[ 1 ];
  fd_wheel_t                wheel;

  fd_slow_conn_t *          conn_pool;
  fd_slow_hs_t *            hs_pool;
  fd_slow_inflight_page_t * inflight_pool;
  fd_wheel_timer_t *        timer_pool;
  fd_slow_ip_guard_t *      ip_guard;
  fd_slow_qos_t *           qos;

  fd_slow_cid_map_t         cid_map;
  fd_slow_odcid_map_t       odcid_map;

  uint                      conn_free_head;
  uint                      conn_free_cnt;
  uint                      hs_free_head;
  uint                      cid_tbl_cnt;
  ulong                     odcid_ele_max;
};

static inline uint
slow_test_pow2_u32( uint v ) {
  uint p = 8U;
  while( p < v && p < (1U << 28) ) p <<= 1;
  return p;
}

static inline void
slow_test_cfg_defaults( slow_test_cfg_t * cfg ) {
  if( !cfg->conn_cnt )                    cfg->conn_cnt                    = 8U;
  if( !cfg->handshake_cnt )               cfg->handshake_cnt               = 4U;
  if( !cfg->max_hs_per_ip )               cfg->max_hs_per_ip               = 4U;
  if( !cfg->max_hs_per_slash24 )          cfg->max_hs_per_slash24          = 8U;
  if( !cfg->inflight_page_cnt )           cfg->inflight_page_cnt           = 64U;
  if( !cfg->max_inflight_pages_per_conn ) cfg->max_inflight_pages_per_conn = 32U;
  if( !cfg->rx_hs_ring_cnt )              cfg->rx_hs_ring_cnt              = 64UL;
  if( !cfg->rx_init_ring_cnt )            cfg->rx_init_ring_cnt            = 64UL;

  if( cfg->idle_timeout_ns < 0L )         cfg->idle_timeout_ns             = 0L;
  if( cfg->keepalive_ns < 0L )            cfg->keepalive_ns                = 0L;
  if( cfg->ack_delay_ns <= 0L )           cfg->ack_delay_ns                =    25000000L;
  if( cfg->retry_ttl_ns <= 0L )           cfg->retry_ttl_ns                = 30000000000L;
  if( cfg->retry_rotate_ns <= 0L )        cfg->retry_rotate_ns             = 60000000000L;
  if( cfg->hs_ttl_ns <= 0L )              cfg->hs_ttl_ns                   =  5000000000L;
  if( cfg->per_ip_evict_min_age_ns <= 0L ) cfg->per_ip_evict_min_age_ns    =   200000000L;
  if( cfg->unverified_ttl_ns <= 0L )      cfg->unverified_ttl_ns           =  2000000000L;
  if( !cfg->max_long_hdr_per_tick )       cfg->max_long_hdr_per_tick       = 64UL;
  if( !cfg->timer_budget_per_tick )       cfg->timer_budget_per_tick       = 64U;

  if( !cfg->initial_max_data )            cfg->initial_max_data            = 65536UL;
  if( !cfg->initial_max_stream_data_uni ) cfg->initial_max_stream_data_uni =  4096UL;
  if( !cfg->initial_max_streams_uni )     cfg->initial_max_streams_uni     =    16UL;
  if( !cfg->alpn_sz ) {
    cfg->alpn_sz = fd_slow_alpn_from_cstr( cfg->alpn, sizeof(cfg->alpn), "solana-tpu" );
  }
}

static inline ulong
slow_test_ep_align( void ) {
  ulong a = 64UL;
  if( alignof(fd_slow_conn_t)       > a ) a = alignof(fd_slow_conn_t);
  if( alignof(fd_slow_hs_t)         > a ) a = alignof(fd_slow_hs_t);
  if( fd_slow_inflight_pool_align() > a ) a = fd_slow_inflight_pool_align();
  if( fd_slow_odcid_map_align()     > a ) a = fd_slow_odcid_map_align();
  if( fd_slow_ip_guard_align()      > a ) a = fd_slow_ip_guard_align();
  if( fd_slow_qos_align()           > a ) a = fd_slow_qos_align();
  return a;
}

static inline ulong
slow_test_ep_footprint( slow_test_cfg_t const * cfg_in ) {
  slow_test_cfg_t cfg = *cfg_in;
  slow_test_cfg_defaults( &cfg );
  uint  cid_b     = slow_test_pow2_u32( cfg.conn_cnt * 2U );
  ulong odcid_max = fd_slow_odcid_map_ele_max_est( cfg.handshake_cnt );
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_conn_t), (ulong)cfg.conn_cnt * sizeof(fd_slow_conn_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_hs_t),   (ulong)cfg.handshake_cnt * sizeof(fd_slow_hs_t) );
  l = FD_LAYOUT_APPEND( l, fd_slow_inflight_pool_align(), fd_slow_inflight_pool_footprint( cfg.inflight_page_cnt ) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_wheel_timer_t), (ulong)cfg.conn_cnt * FD_SLOW_TIMER_PER_CONN * sizeof(fd_wheel_timer_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_cid_entry_t), (ulong)cid_b * sizeof(fd_slow_cid_entry_t) );
  l = FD_LAYOUT_APPEND( l, fd_slow_odcid_map_align(), fd_slow_odcid_map_footprint( odcid_max ) );
  l = FD_LAYOUT_APPEND( l, fd_slow_ip_guard_align(), fd_slow_ip_guard_footprint( cfg.handshake_cnt ) );
  l = FD_LAYOUT_APPEND( l, fd_slow_qos_align(), fd_slow_qos_footprint( cfg.rx_hs_ring_cnt, cfg.rx_init_ring_cnt ) );
  return FD_LAYOUT_FINI( l, slow_test_ep_align() );
}

static inline void
slow_test_ep_init_mem( slow_test_ep_t *        ep,
                       void *                  mem,
                       ulong                   mem_sz,
                       slow_test_cfg_t const * cfg_in,
                       slow_test_tx_q_t *      tx_q,
                       long                    now ) {
  fd_memset( ep, 0, sizeof(*ep) );
  ep->cfg  = *cfg_in;
  slow_test_cfg_defaults( &ep->cfg );
  ep->tx_q = tx_q;

  ulong need = slow_test_ep_footprint( &ep->cfg );
  FD_TEST( mem );
  FD_TEST( mem_sz >= need );
  fd_memset( mem, 0, need );

  ep->cid_tbl_cnt   = slow_test_pow2_u32( ep->cfg.conn_cnt * 2U );
  ep->odcid_ele_max = fd_slow_odcid_map_ele_max_est( ep->cfg.handshake_cnt );

  FD_SCRATCH_ALLOC_INIT( l, mem );
  ep->conn_pool     = (fd_slow_conn_t *)         FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_conn_t), (ulong)ep->cfg.conn_cnt * sizeof(fd_slow_conn_t) );
  ep->hs_pool       = (fd_slow_hs_t *)           FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_hs_t),   (ulong)ep->cfg.handshake_cnt * sizeof(fd_slow_hs_t) );
  void * inf_mem    =                            FD_SCRATCH_ALLOC_APPEND( l, fd_slow_inflight_pool_align(), fd_slow_inflight_pool_footprint( ep->cfg.inflight_page_cnt ) );
  ep->timer_pool    = (fd_wheel_timer_t *)       FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_wheel_timer_t), (ulong)ep->cfg.conn_cnt * FD_SLOW_TIMER_PER_CONN * sizeof(fd_wheel_timer_t) );
  fd_slow_cid_entry_t * cid_tbl = (fd_slow_cid_entry_t *)FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_cid_entry_t), (ulong)ep->cid_tbl_cnt * sizeof(fd_slow_cid_entry_t) );
  void * odcid_mem  =                            FD_SCRATCH_ALLOC_APPEND( l, fd_slow_odcid_map_align(), fd_slow_odcid_map_footprint( ep->odcid_ele_max ) );
  void * ipg_mem    =                            FD_SCRATCH_ALLOC_APPEND( l, fd_slow_ip_guard_align(), fd_slow_ip_guard_footprint( ep->cfg.handshake_cnt ) );
  void * qos_mem    =                            FD_SCRATCH_ALLOC_APPEND( l, fd_slow_qos_align(), fd_slow_qos_footprint( ep->cfg.rx_hs_ring_cnt, ep->cfg.rx_init_ring_cnt ) );
  FD_TEST( FD_SCRATCH_ALLOC_FINI( l, slow_test_ep_align() ) <= (ulong)mem + mem_sz );

  /* Seed deterministic ChaCha20 CSPRNG */
  FD_TEST( fd_chacha_rng_join( fd_chacha_rng_new( ep->rng, FD_CHACHA_RNG_MODE_SHIFT ) ) == ep->rng );
  fd_chacha_rng_init( ep->rng, ep->cfg.seed, FD_CHACHA_RNG_ALGO_CHACHA20 );

  /* Initialize TLS endpoint */
  fd_slow_tls_cfg_t tcfg;
  fd_memset( &tcfg, 0, sizeof(tcfg) );
  tcfg.rng             = ep->rng;
  tcfg.signer          = ep->cfg.signer;
  fd_memcpy( tcfg.cert_public_key, ep->cfg.identity_pubkey, 32UL );
  tcfg.alpn            = ep->cfg.alpn;
  tcfg.alpn_sz         = ep->cfg.alpn_sz;
  tcfg.has_cert        = (ep->cfg.is_server || ep->cfg.has_client_cert) ? 1U : 0U;
  tcfg.req_client_cert = (ep->cfg.is_server && ep->cfg.req_client_cert) ? 1U : 0U;
  FD_TEST( fd_slow_tls_init( ep->tls, &tcfg ) == ep->tls );

  /* Initialize Retry token engine */
  uchar rsec[ FD_SLOW_RETRY_SECRET_SZ ];
  uchar riv [ FD_SLOW_RETRY_IV_SZ ];
  for( ulong i=0UL; i<sizeof(rsec); i++ ) rsec[ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
  for( ulong i=0UL; i<sizeof(riv);  i++ ) riv [ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
  uint  r_nonce = (uint)fd_chacha_rng_ulong( ep->rng );
  ulong r_bk0   = fd_chacha_rng_ulong( ep->rng );
  ulong r_bk1   = fd_chacha_rng_ulong( ep->rng );
  FD_TEST( fd_slow_retry_init( ep->retry, rsec, riv, r_nonce, r_bk0, r_bk1 ) == ep->retry );
  fd_memzero_explicit( rsec, sizeof(rsec) );
  fd_memzero_explicit( riv,  sizeof(riv)  );
  ep->last_retry_rotate_ts = now;

  /* Initialize timer wheel, inflight pool, keyed maps, ip_guard, qos */
  FD_TEST( fd_wheel_new( &ep->wheel, ep->timer_pool, now ) == &ep->wheel );
  ep->inflight_pool = fd_slow_inflight_pool_join( fd_slow_inflight_pool_new( inf_mem, ep->cfg.inflight_page_cnt ) );
  FD_TEST( ep->inflight_pool != NULL );

  fd_slow_cid_map_init( &ep->cid_map, cid_tbl, ep->cid_tbl_cnt, ep->rng );
  ulong od_seed = fd_chacha_rng_ulong( ep->rng );
  FD_TEST( fd_slow_odcid_map_init( &ep->odcid_map, odcid_mem, ep->odcid_ele_max,
                                   fd_slow_odcid_map_probe_max_default( ep->odcid_ele_max ),
                                   od_seed ) == &ep->odcid_map );

  fd_slow_ip_guard_cfg_t ipg_cfg = {
    .max_hs                  = ep->cfg.handshake_cnt,
    .max_hs_per_ip           = ep->cfg.max_hs_per_ip,
    .max_hs_per_slash24      = ep->cfg.max_hs_per_slash24,
    .per_ip_evict_min_age_ns = ep->cfg.per_ip_evict_min_age_ns,
    .unverified_ttl_ns       = ep->cfg.unverified_ttl_ns,
    .hs_ttl_ns               = ep->cfg.hs_ttl_ns
  };
  ulong ipg_k0 = fd_chacha_rng_ulong( ep->rng );
  ulong ipg_k1 = fd_chacha_rng_ulong( ep->rng );
  ep->ip_guard = fd_slow_ip_guard_new( ipg_mem, &ipg_cfg, ipg_k0, ipg_k1 );
  FD_TEST( ep->ip_guard != NULL );

  ep->qos = fd_slow_qos_new( qos_mem, ep->cfg.rx_hs_ring_cnt, ep->cfg.rx_init_ring_cnt,
                             ep->cfg.max_long_hdr_per_tick, ep->cfg.is_server );
  FD_TEST( ep->qos != NULL );

  /* Populate conn & hs free lists */
  ep->conn_free_head = 0U;
  ep->conn_free_cnt  = ep->cfg.conn_cnt;
  for( uint i=0U; i<ep->cfg.conn_cnt; i++ ) {
    ep->conn_pool[ i ].conn_idx  = i;
    ep->conn_pool[ i ].hs_idx    = FD_SLOW_IDX_NULL;
    ep->conn_pool[ i ].state     = FD_SLOW_CONN_STATE_INVALID;
    ep->conn_pool[ i ].free_next = (i + 1U < ep->cfg.conn_cnt) ? (i + 1U) : FD_SLOW_IDX_NULL;
  }

  ep->hs_free_head = 0U;
  for( uint i=0U; i<ep->cfg.handshake_cnt; i++ ) {
    ep->hs_pool[ i ].hs_idx    = i;
    ep->hs_pool[ i ].conn_idx  = FD_SLOW_IDX_NULL;
    ep->hs_pool[ i ].active    = 0U;
    ep->hs_pool[ i ].free_next = (i + 1U < ep->cfg.handshake_cnt) ? (i + 1U) : FD_SLOW_IDX_NULL;
  }
}

/* Internal helpers ***************************************************/

static inline void
slow_test_emit_tx_ex( slow_test_ep_t * ep,
                      uint             self_ip4,
                      ushort           self_port,
                      uint             peer_ip4,
                      ushort           peer_port,
                      uchar const *    buf,
                      ulong            sz,
                      int              ack_only,
                      int              has_hs_done ) {
  if( !sz ) return;
  ep->metrics.pkt_tx_cnt++;
  ep->metrics.pkt_tx_byte_cnt += sz;
  ep->rec.sink ^= buf[ 0 ] ^ buf[ sz - 1UL ];
  if( ep->on_tx_pkt ) {
    ep->on_tx_pkt( ep->hook_ctx, ep, self_ip4, self_port, peer_ip4, peer_port,
                   buf, sz, ack_only, has_hs_done );
  } else if( ep->tx_q ) {
    slow_test_tx_q_push( ep->tx_q, self_ip4, self_port, peer_ip4, peer_port, buf, sz );
  }
}

static inline void
slow_test_emit_tx( slow_test_ep_t * ep,
                   uint             self_ip4,
                   ushort           self_port,
                   uint             peer_ip4,
                   ushort           peer_port,
                   uchar const *    buf,
                   ulong            sz ) {
  slow_test_emit_tx_ex( ep, self_ip4, self_port, peer_ip4, peer_port, buf, sz, 0, 0 );
}

static inline fd_wheel_timer_t *
slow_test_timer_slot( slow_test_ep_t * ep,
                      uint             conn_idx,
                      uint             kind ) {
  return &ep->timer_pool[ (ulong)conn_idx * FD_SLOW_TIMER_PER_CONN + kind ];
}

static inline void
slow_test_arm_timer( slow_test_ep_t * ep,
                     fd_slow_conn_t * conn,
                     uint             kind,
                     long             deadline ) {
  fd_wheel_timer_t * t = slow_test_timer_slot( ep, conn->conn_idx, kind );
  uint armed = (kind == FD_SLOW_TIMER_PTO_LOSS) ? conn->timer_pto_armed :
               (kind == FD_SLOW_TIMER_ACK)      ? conn->timer_ack_armed :
                                                  conn->timer_idle_armed;
  if( armed && deadline != LONG_MAX &&
      (t->deadline == deadline || (kind == FD_SLOW_TIMER_IDLE && t->deadline <= deadline)) ) {
    return;
  }
  if( armed ) fd_wheel_remove( &ep->wheel, t );
  if( deadline == LONG_MAX ) {
    if( kind == FD_SLOW_TIMER_PTO_LOSS )      conn->timer_pto_armed  = 0U;
    else if( kind == FD_SLOW_TIMER_ACK )      conn->timer_ack_armed  = 0U;
    else                                      conn->timer_idle_armed = 0U;
    return;
  }
  t->deadline = deadline;
  fd_wheel_insert( &ep->wheel, t );
  if( kind == FD_SLOW_TIMER_PTO_LOSS )      conn->timer_pto_armed  = 1U;
  else if( kind == FD_SLOW_TIMER_ACK )      conn->timer_ack_armed  = 1U;
  else                                      conn->timer_idle_armed = 1U;
}

static inline void
slow_test_disarm_all_timers( slow_test_ep_t * ep,
                             fd_slow_conn_t * conn ) {
  slow_test_arm_timer( ep, conn, FD_SLOW_TIMER_PTO_LOSS, LONG_MAX );
  slow_test_arm_timer( ep, conn, FD_SLOW_TIMER_ACK,      LONG_MAX );
  slow_test_arm_timer( ep, conn, FD_SLOW_TIMER_IDLE,     LONG_MAX );
}

static inline void
slow_test_sync_timers( slow_test_ep_t * ep,
                       fd_slow_conn_t * conn,
                       long             now ) {
  if( conn->state == FD_SLOW_CONN_STATE_INVALID || conn->state == FD_SLOW_CONN_STATE_DEAD ) {
    slow_test_disarm_all_timers( ep, conn );
    return;
  }
  if( conn->state == FD_SLOW_CONN_STATE_CLOSING || conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
    slow_test_arm_timer( ep, conn, FD_SLOW_TIMER_PTO_LOSS, LONG_MAX );
    slow_test_arm_timer( ep, conn, FD_SLOW_TIMER_ACK,      LONG_MAX );
    slow_test_arm_timer( ep, conn, FD_SLOW_TIMER_IDLE,     conn->drain_deadline );
    return;
  }

  fd_slow_hs_t * hs = (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ep->hs_pool[ conn->hs_idx ] : NULL;

  /* IDLE / HS TTL / keepalive deadline */
  long idl = fd_slow_conn_next_idle_deadline( conn, hs, ep->cfg.hs_ttl_ns );
  slow_test_arm_timer( ep, conn, FD_SLOW_TIMER_IDLE, idl );

  /* Delayed ACK timer (1-RTT only) */
  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE ) {
    long adl = (conn->ack_rx.ack_needed == FD_SLOW_ACK_IMMEDIATE) ? now : conn->ack_rx.ack_deadline;
    slow_test_arm_timer( ep, conn, FD_SLOW_TIMER_ACK, adl );
  } else {
    slow_test_arm_timer( ep, conn, FD_SLOW_TIMER_ACK, LONG_MAX );
  }

  /* PTO / time-loss / rx_prev discard timer */
  long pdl = fd_slow_conn_next_pto_deadline( conn, hs, ep->inflight_pool, now );
  slow_test_arm_timer( ep, conn, FD_SLOW_TIMER_PTO_LOSS, pdl );
}

static inline void
slow_test_release_hs( slow_test_ep_t * ep,
                      fd_slow_conn_t * conn,
                      int              skip_ip_guard_release ) {
  if( conn->hs_idx == FD_SLOW_IDX_NULL ) return;
  uint hs_idx = conn->hs_idx;
  fd_slow_hs_t * hs = &ep->hs_pool[ hs_idx ];

  if( ep->cfg.is_server ) {
    fd_slow_odcid_map_remove_hs( &ep->odcid_map, conn, hs );
  }
  fd_slow_hs_fini( hs, ep->inflight_pool, &conn->cc );
  conn->hs_idx = FD_SLOW_IDX_NULL;
  if( ep->metrics.hs_active_cnt ) ep->metrics.hs_active_cnt--;

  if( ep->cfg.is_server ) {
    if( !skip_ip_guard_release ) {
      fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
    }
  } else {
    hs->free_next    = ep->hs_free_head;
    ep->hs_free_head = hs_idx;
  }
}

static inline void
slow_test_finalize_conn( slow_test_ep_t * ep,
                         fd_slow_conn_t * conn,
                         int              skip_ip_guard_release ) {
  if( conn->state == FD_SLOW_CONN_STATE_INVALID ) return;
  uint idx = conn->conn_idx;

  slow_test_disarm_all_timers( ep, conn );
  slow_test_release_hs( ep, conn, skip_ip_guard_release );
  if( conn->in_cid_map ) {
    fd_slow_cid_map_remove( &ep->cid_map, conn->conn_idx, conn->our_cid );
    conn->in_cid_map = 0U;
  }

  ep->rec.conn_final_cnt++;
  ep->metrics.conn_closed_cnt++;
  if( ep->metrics.conn_active_cnt ) ep->metrics.conn_active_cnt--;

  fd_slow_conn_fini( conn, ep->inflight_pool );
  conn->free_next    = ep->conn_free_head;
  ep->conn_free_head = idx;
  ep->conn_free_cnt++;
}

static inline void
slow_test_ep_close_conn( slow_test_ep_t * ep,
                         fd_slow_conn_t * conn,
                         ulong            err_code,
                         int              is_app,
                         long             now ) {
  if( !conn || conn->state == FD_SLOW_CONN_STATE_INVALID ||
      conn->state == FD_SLOW_CONN_STATE_CLOSING ||
      conn->state == FD_SLOW_CONN_STATE_DRAINING ||
      conn->state == FD_SLOW_CONN_STATE_DEAD ) return;

  fd_slow_hs_t * hs = (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ep->hs_pool[ conn->hs_idx ] : NULL;
  uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  int amp_blocked = 0;
  ulong sz = fd_slow_tx_conn_close( conn, hs, buf, sizeof(buf), err_code, 0UL, is_app, &amp_blocked );
  if( amp_blocked ) ep->metrics.amplification_blocked_cnt++;
  if( sz ) {
    slow_test_emit_tx( ep, conn->self_ip4, conn->self_port, conn->peer_ip4, conn->peer_port, buf, sz );
  }
  fd_slow_conn_enter_closing( conn, err_code, is_app, now );
  slow_test_sync_timers( ep, conn, now );
}

static inline void
slow_test_tx_1rtt_ctrl( slow_test_ep_t * ep,
                        fd_slow_conn_t * conn,
                        long             now ) {
  if( conn->state != FD_SLOW_CONN_STATE_ACTIVE ) return;
  int had_hsdone = (int)(conn->hs_done_queued && !conn->hs_done_acked);
  int had_other  = (int)(conn->send_retire_cid || conn->send_path_response || conn->send_ping);
  uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  uint prev_kp = conn->key_phase;
  ulong sz = fd_slow_tx_1rtt_ctrl( conn, buf, sizeof(buf), ep->inflight_pool,
                                   ep->cfg.max_inflight_pages_per_conn, now );
  if( conn->key_phase != prev_kp ) ep->metrics.key_update_tx_cnt++;
  if( sz ) {
    int ack_only = (!had_hsdone && !had_other);
    slow_test_emit_tx_ex( ep, conn->self_ip4, conn->self_port, conn->peer_ip4, conn->peer_port,
                          buf, sz, ack_only, had_hsdone );
  }
}

static inline void
slow_test_flush_hs_tx( slow_test_ep_t * ep,
                       fd_slow_conn_t * conn,
                       long             now ) {
  if( conn->hs_idx != FD_SLOW_IDX_NULL &&
      (conn->state == FD_SLOW_CONN_STATE_HANDSHAKING || conn->state == FD_SLOW_CONN_STATE_ACTIVE) ) {
    fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
    uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
    for( uint iter=0U; iter<16U; iter++ ) {
      ulong tx_cap = sizeof(buf);
      if( ep->hs_tx_mtu > 0UL && ep->hs_tx_mtu < tx_cap ) {
        int init_ready = hs->has_init_keys && !hs->init_discarded &&
                         (fd_slow_tls_tx_has_pending( &hs->tls, 0U ) ||
                          fd_slow_ack_should_send( &hs->ack_rx[ 0 ], now ) ||
                          hs->send_init_ping);
        if( !init_ready ) tx_cap = ep->hs_tx_mtu;
      }
      uint sent_before[ 2 ] = { hs->tls.tx[ 0 ].sent_off, hs->tls.tx[ 1 ].sent_off };
      uint retx_before[ 2 ] = { hs->tls.tx[ 0 ].retx_lo,  hs->tls.tx[ 1 ].retx_lo  };
      uint png_before [ 2 ] = { hs->send_init_ping,       hs->send_hs_ping         };
      int amp_blocked = 0;
      ulong sz = fd_slow_hs_tx_pkt( conn, hs, buf, tx_cap,
                                    ep->inflight_pool, ep->cfg.max_inflight_pages_per_conn,
                                    now, &amp_blocked );
      if( amp_blocked ) ep->metrics.amplification_blocked_cnt++;
      if( !sz ) break;
      uint lvl = (((buf[ 0 ] >> 4) & 3U) == 0U) ? 0U : 1U;
      int ack_only = (hs->tls.tx[ lvl ].sent_off == sent_before[ lvl ]) &&
                     (hs->tls.tx[ lvl ].retx_lo  == retx_before[ lvl ]) &&
                     (png_before[ lvl ] == ((lvl == 0U) ? hs->send_init_ping : hs->send_hs_ping));
      slow_test_emit_tx_ex( ep, conn->self_ip4, conn->self_port, conn->peer_ip4, conn->peer_port,
                            buf, sz, ack_only, 0 );
    }
  }

  /* Notify inline once on handshake completion */
  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && !conn->established_notified ) {
    conn->established_notified = 1U;
    ep->rec.hs_complete_cnt++;
    ep->rec.last_conn = conn;
    ep->rec.has_peer_pubkey = (int)conn->has_peer_pubkey;
    if( conn->has_peer_pubkey ) fd_memcpy( ep->rec.peer_pubkey, conn->peer_pubkey, 32UL );
  }

  /* Release HS immediately once confirmed and all HS TX is flushed */
  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->hs_confirmed && conn->hs_idx != FD_SLOW_IDX_NULL ) {
    fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
    if( !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_INITIAL ) &&
        !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_HANDSHAKE ) ) {
      slow_test_release_hs( ep, conn, 0 );
    }
  }

  /* Flush HANDSHAKE_DONE or any pending 1-RTT control frames */
  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && fd_slow_conn_ctrl_pending( conn ) ) {
    slow_test_tx_1rtt_ctrl( ep, conn, now );
  }

  if( ep->on_post_flush ) {
    ep->on_post_flush( ep->hook_ctx, ep, conn, now );
  }

  slow_test_sync_timers( ep, conn, now );
}

static inline ulong
slow_test_detect_1rtt_loss( slow_test_ep_t * ep,
                            fd_slow_conn_t * conn,
                            long             now ) {
  if( !ep->on_1rtt_lost ) {
    return fd_slow_conn_detect_loss( conn, ep->inflight_pool, now, NULL );
  }
  if( conn->largest_acked_pn == FD_SLOW_PN_NONE ) return 0UL;

  long loss_delay = fd_slow_loss_delay( &conn->rtt );
  fd_slow_inflight_loss_res_t lres;
  fd_slow_inflight_loss_res_init( &lres );

  fd_slow_inflight_t ele;
  while( fd_slow_inflight_loss_pop(
      &conn->inflight, ep->inflight_pool, &conn->inflight_page_cnt,
      conn->largest_acked_pn, now, loss_delay, &lres, &ele ) ) {
    ep->on_1rtt_lost( ep->hook_ctx, ep, conn, &ele );
  }
  fd_slow_conn_loss_finish( conn, &lres, now );

  lres.lost_cnt += fd_slow_conn_detect_ctrl_loss( conn, now );
  return lres.lost_cnt;
}

/* 1-RTT RX ***********************************************************/

static inline void
slow_test_rx_1rtt( slow_test_ep_t * ep,
                   uint             src_ip4,
                   ushort           src_port,
                   uchar const *    buf,
                   ulong            sz,
                   long             now ) {
  if( sz < 1UL + FD_SLOW_CID_SZ + 1UL + FD_SLOW_TAG_SZ ) return;
  ulong dcid = FD_LOAD( ulong, buf + 1UL );
  fd_slow_conn_t * conn = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, dcid );
  if( !conn ) return;

  /* 4-tuple pinning (RFC 9000 disable_active_migration) */
  if( FD_UNLIKELY( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) ) {
    ep->metrics.pkt_wrong_src_cnt++;
    return;
  }

  uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
  if( sz > sizeof(work) ) return;
  fd_memcpy( work, buf, sz );

  ulong         pn         = 0UL;
  uchar const * payload    = NULL;
  ulong         payload_sz = 0UL;

  int rc = fd_slow_conn_rx_1rtt( conn, work, sz, now, &pn, &payload, &payload_sz );
  if( rc == FD_SLOW_RX_OK_KEY_UPDATE ) {
    ep->metrics.key_update_rx_cnt++;
  } else if( rc != FD_SLOW_RX_OK ) {
    if( rc == FD_SLOW_RX_DROP_STATE ) {
      if( conn->state == FD_SLOW_CONN_STATE_HANDSHAKING ) ep->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_APP ]++;
    } else if( rc == FD_SLOW_RX_DROP_DUP ) {
      ep->metrics.pkt_dup_cnt++;
    } else if( rc == FD_SLOW_RX_ERR_KEY_UPDATE ) {
      ep->metrics.key_update_err_cnt++;
      slow_test_ep_close_conn( ep, conn, FD_SLOW_ERR_KEY_UPDATE_ERROR, 0, now );
    } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
      ep->metrics.aead_limit_err_cnt++;
      slow_test_ep_close_conn( ep, conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0, now );
    } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
      slow_test_ep_close_conn( ep, conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
    }
    return;
  }

  /* Decode frames inline */
  fd_slow_frame_iter_t it;
  fd_slow_frame_iter_init( &it, payload, payload_sz, FD_SLOW_ENC_APP, 0U );
  fd_slow_frame_t f;
  int   fr            = 0;
  int   ack_eliciting = 0;
  int   skip_ack      = 0;

  while( (fr = fd_slow_frame_iter_next( &it, &f )) > 0 ) {
    if( fd_slow_frame_is_ack_eliciting( f.type ) ) ack_eliciting = 1;

    switch( f.type ) {
    case FD_SLOW_FRAME_STREAM: {
      uint err = fd_slow_conn_rx_stream_check( conn, f.stream.stream_id, f.stream.off, f.stream.sz );
      if( err != FD_SLOW_ERR_NO_ERROR ) {
        slow_test_ep_close_conn( ep, conn, err, 0, now );
        return;
      }
      ep->rec.stream_rx_cnt++;
      if( f.stream.fin ) ep->rec.stream_fin_cnt++;
      ep->rec.stream_rx_bytes += f.stream.sz;
      if( f.stream.sz ) {
        ep->rec.sink ^= f.stream.data[ 0 ] ^ f.stream.data[ f.stream.sz - 1UL ];
        if( f.stream.off + f.stream.sz <= sizeof(ep->rec.stream_buf) ) {
          fd_memcpy( ep->rec.stream_buf + f.stream.off, f.stream.data, f.stream.sz );
        }
      }
      if( ep->on_stream_rx ) {
        ep->on_stream_rx( ep->hook_ctx, ep, conn, f.stream.stream_id,
                          f.stream.off, f.stream.data, f.stream.sz, f.stream.fin );
      }
      break;
    }

    case FD_SLOW_FRAME_DATAGRAM: {
      if( conn->rx_max_dgram_sz == 0UL || f.dgram.wire_sz > conn->rx_max_dgram_sz ) {
        slow_test_ep_close_conn( ep, conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
        return;
      }
      ep->rec.dgram_rx_cnt++;
      ep->rec.dgram_rx_bytes += f.dgram.sz;
      ep->rec.last_dgram_sz   = f.dgram.sz;
      if( f.dgram.sz ) {
        ep->rec.sink ^= f.dgram.data[ 0 ] ^ f.dgram.data[ f.dgram.sz - 1UL ];
        if( f.dgram.sz <= sizeof(ep->rec.last_dgram) ) {
          fd_memcpy( ep->rec.last_dgram, f.dgram.data, f.dgram.sz );
        }
      }
      if( ep->on_dgram_rx ) {
        ep->on_dgram_rx( ep->hook_ctx, ep, conn, f.dgram.data, f.dgram.sz );
      }
      break;
    }

    case FD_SLOW_FRAME_ACK: {
      if( FD_UNLIKELY( f.ack.largest_acked >= conn->tx_pktnum ) ) {
        slow_test_ep_close_conn( ep, conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
        return;
      }
      /* Iterate descending ACK ranges and pop matching inflight frames */
      fd_slow_inflight_ack_res_t ares;
      fd_slow_inflight_ack_res_init( &ares );

      fd_slow_ack_range_iter_t rit;
      fd_slow_ack_range_iter_init( &rit, &f.ack, FD_SLOW_ACK_RANGE_MAX );

      fd_slow_inflight_ack_cursor_t cur;
      fd_slow_inflight_ack_cursor_init( &cur, &conn->inflight );

      ulong lo = 0UL;
      ulong hi = 0UL;
      while( fd_slow_ack_range_iter_next( &rit, &lo, &hi ) ) {
        ep->rec.ack_range_cnt++;
        if( hi > ep->rec.ack_pn_hi ) ep->rec.ack_pn_hi = hi;

        fd_slow_inflight_t acked;
        while( fd_slow_inflight_ack_range_pop(
                   &cur, &conn->inflight, ep->inflight_pool,
                   &conn->inflight_page_cnt, lo, hi, &ares, &acked ) ) {
          ep->rec.pkt_acked_cnt++;
          if( ep->on_1rtt_acked ) ep->on_1rtt_acked( ep->hook_ctx, ep, conn, &acked );
        }
      }

      fd_slow_conn_ack_finish( conn, &f.ack, &ares, now );
      (void)slow_test_detect_1rtt_loss( ep, conn, now );
      break;
    }

    default: {
      if( f.type == FD_SLOW_FRAME_PING ) ep->metrics.ping_rx_cnt++;
      int frame_skip = 0;
      uint err = fd_slow_conn_rx_ctrl_frame( conn, &f, now, &frame_skip );
      if( err != FD_SLOW_ERR_NO_ERROR ) {
        slow_test_ep_close_conn( ep, conn, err, 0, now );
        return;
      }
      if( frame_skip ) skip_ack = 1;
      break;
    }
    }
  }

  if( FD_UNLIKELY( fr < 0 || it.err ) ) {
    slow_test_ep_close_conn( ep, conn, it.err ? it.err : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
    return;
  }

  if( conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
    slow_test_sync_timers( ep, conn, now );
    return;
  }

  if( !skip_ack ) {
    fd_slow_conn_rx_ack_record( conn, pn, now, ack_eliciting, ep->cfg.ack_delay_ns );
  }

  /* Release client HS immediately upon HANDSHAKE_DONE / 1-RTT confirmation */
  if( !conn->is_server && conn->hs_confirmed && conn->hs_idx != FD_SLOW_IDX_NULL ) {
    slow_test_release_hs( ep, conn, 0 );
  }

  /* Flush immediate ACK or pending control frames */
  if( fd_slow_conn_ctrl_pending( conn ) ) {
    slow_test_tx_1rtt_ctrl( ep, conn, now );
  }

  if( ep->on_post_flush ) {
    ep->on_post_flush( ep->hook_ctx, ep, conn, now );
  }

  slow_test_sync_timers( ep, conn, now );
}

/* Long-Header datagram processing ************************************/

static inline void
slow_test_process_lh_dgram( slow_test_ep_t * ep,
                            uint             src_ip4,
                            ushort           src_port,
                            uint             dst_ip4,
                            ushort           dst_port,
                            uchar const *    dgram,
                            ulong            dgram_sz,
                            long             now ) {
  int retry_sent_this_dgram = 0;
  int counted_dgram_rx      = 0;

  fd_slow_coalesce_t cit;
  fd_slow_coalesce_init( &cit, dgram, dgram_sz, FD_SLOW_CID_SZ );
  uchar const * pkt    = NULL;
  ulong         pkt_sz = 0UL;
  uint          ptype  = 0U;

  while( fd_slow_coalesce_next( &cit, &pkt, &pkt_sz, &ptype ) > 0 ) {
    /* Coalesced trailing 1-RTT packet */
    if( ptype == FD_SLOW_PKT_ONE_RTT ) {
      slow_test_rx_1rtt( ep, src_ip4, src_port, pkt, pkt_sz, now );
      break;
    }

    /* Retry packet (client only) */
    if( ptype == FD_SLOW_PKT_RETRY ) {
      if( ep->cfg.is_server ) continue;
      fd_slow_retry_pkt_t rp;
      if( !fd_slow_parse_retry( &rp, pkt, pkt_sz ) ) continue;
      if( rp.dcid_len != FD_SLOW_CID_SZ ) continue;
      ulong dcid = FD_LOAD( ulong, rp.dcid );
      fd_slow_conn_t * conn = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, dcid );
      if( !conn || conn->hs_idx == FD_SLOW_IDX_NULL ) continue;
      if( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) {
        ep->metrics.pkt_wrong_src_cnt++;
        continue;
      }
      fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
      int rrc = fd_slow_hs_rx_client_retry( conn, hs, pkt, pkt_sz, ep->inflight_pool );
      if( rrc == 0 ) {
        ep->metrics.conn_retry_cnt++;
        slow_test_flush_hs_tx( ep, conn, now );
      } else if( rrc < 0 ) {
        ep->metrics.conn_err_retry_fail_cnt++;
      }
      continue;
    }

    /* Initial packet */
    if( ptype == FD_SLOW_PKT_INITIAL ) {
      fd_slow_initial_pkt_t ipkt;
      if( !fd_slow_parse_initial( &ipkt, pkt, pkt_sz ) ) continue;

      /* Match existing conn by cid_map first, then odcid_map (covers pre- and post-Retry retx) */
      fd_slow_conn_t * conn = NULL;
      if( ipkt.dcid_len == FD_SLOW_CID_SZ ) {
        conn = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, FD_LOAD( ulong, ipkt.dcid ) );
      }
      if( !conn && ep->cfg.is_server ) {
        uint cidx = fd_slow_odcid_map_query_idx( &ep->odcid_map, src_ip4, src_port, ipkt.dcid, ipkt.dcid_len );
        if( cidx != FD_SLOW_IDX_NULL ) conn = &ep->conn_pool[ cidx ];
      }

      if( conn ) {
        if( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) {
          ep->metrics.pkt_wrong_src_cnt++;
          continue;
        }
        if( conn->hs_idx == FD_SLOW_IDX_NULL ) continue;
        fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
        uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
        if( pkt_sz > sizeof(work) ) continue;
        fd_memcpy( work, pkt, pkt_sz );
        ulong err_code  = 0UL;
        ulong err_ftype = 0UL;
        int rc = fd_slow_hs_rx_initial( conn, hs, &ipkt, work, pkt_sz, dgram_sz,
                                        &counted_dgram_rx, ep->inflight_pool, now,
                                        &err_code, &err_ftype );
        if( rc == FD_SLOW_RX_OK ) {
          slow_test_flush_hs_tx( ep, conn, now );
        } else if( rc == FD_SLOW_RX_DROP_DUP ) {
          ep->metrics.pkt_dup_cnt++;
        } else if( rc == FD_SLOW_RX_CLOSED ) {
          slow_test_sync_timers( ep, conn, now );
        } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
          ep->metrics.aead_limit_err_cnt++;
          slow_test_ep_close_conn( ep, conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0, now );
        } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
          slow_test_ep_close_conn( ep, conn, err_code, 0, now );
        }
        continue;
      }

      /* Brand-new server connection admission */
      if( !ep->cfg.is_server ) continue;
      if( dgram_sz < FD_SLOW_MTU_MIN ) continue; /* RFC 9000 §14.1 */

      int   addr_validated = 0;
      uchar tok_odcid[ FD_SLOW_CID_SZ_MAX ];
      ulong tok_odcid_len = 0UL;
      ulong opt_rscid     = 0UL;

      if( ipkt.token_len > 0UL ) {
        if( ipkt.dcid_len != FD_SLOW_CID_SZ ) {
          ep->metrics.conn_err_retry_fail_cnt++;
          return;
        }
        ulong pkt_dcid = FD_LOAD( ulong, ipkt.dcid );
        int trc = fd_slow_retry_token_verify(
            ep->retry, pkt + ipkt.token_off, ipkt.token_len,
            src_ip4, src_port, pkt_dcid, now, ep->cfg.retry_ttl_ns,
            tok_odcid, &tok_odcid_len, &opt_rscid );
        if( trc == FD_SLOW_RETRY_OK ) {
          addr_validated = 1;
        } else if( trc == FD_SLOW_RETRY_ERR_EXPIRED ) {
          ep->metrics.conn_err_retry_expired_cnt++;
          uchar cbuf[ FD_SLOW_UDP_PAYLOAD_MAX ];
          ulong scid = fd_chacha_rng_ulong( ep->rng );
          ulong csz  = fd_slow_tx_invalid_token( cbuf, sizeof(cbuf), &ipkt, scid );
          if( csz ) slow_test_emit_tx( ep, dst_ip4, dst_port, src_ip4, src_port, cbuf, csz );
          return;
        } else if( trc == FD_SLOW_RETRY_ERR_REPLAY ) {
          ep->metrics.conn_err_retry_replay_cnt++;
          return;
        } else {
          ep->metrics.conn_err_retry_fail_cnt++;
          return;
        }
      } else if( ep->cfg.retry_enabled ) {
        if( !retry_sent_this_dgram ) {
          ulong rscid = fd_chacha_rng_ulong( ep->rng );
          if( !rscid ) rscid = 1UL;
          uchar rscid_b[ FD_SLOW_CID_SZ ];
          FD_STORE( ulong, rscid_b, rscid );
          uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
          ulong tsz = fd_slow_retry_token_mint(
              ep->retry, tok, src_ip4, src_port, rscid, ipkt.dcid, ipkt.dcid_len,
              now, ep->cfg.retry_ttl_ns );
          if( tsz ) {
            uchar rbuf[ 512 ];
            ulong rsz = fd_slow_enc_retry_pkt(
                rbuf, sizeof(rbuf), ipkt.dcid, ipkt.dcid_len,
                ipkt.scid, ipkt.scid_len, rscid_b, FD_SLOW_CID_SZ, tok, tsz );
            if( rsz ) {
              slow_test_emit_tx( ep, dst_ip4, dst_port, src_ip4, src_port, rbuf, rsz );
              ep->metrics.conn_retry_cnt++;
              retry_sent_this_dgram = 1;
            }
          }
        }
        return;
      }

      /* Trial-decrypt BEFORE allocating conn/hs or evicting any victim */
      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
      if( pkt_sz > sizeof(work) ) continue;
      fd_memcpy( work, pkt, pkt_sz );
      ulong         pn         = 0UL;
      uchar const * payload    = NULL;
      ulong         payload_sz = 0UL;
      if( !fd_slow_hs_server_trial_initial( &ipkt, work, pkt_sz, &pn, &payload, &payload_sz ) ) {
        continue;
      }

      /* Admit handshake slot via ip_guard */
      uint hs_idx      = FD_SLOW_IP_GUARD_IDX_NULL;
      uint evicted_idx = FD_SLOW_IP_GUARD_IDX_NULL;
      int  admit = fd_slow_ip_guard_admit( ep->ip_guard, src_ip4, addr_validated, now, &hs_idx, &evicted_idx );
      if( admit != FD_SLOW_IP_GUARD_OK ) {
        if( admit == FD_SLOW_IP_GUARD_ERR_IP_LIMIT )          ep->metrics.hs_err_ip_limit_cnt++;
        else if( admit == FD_SLOW_IP_GUARD_ERR_SUBNET_LIMIT ) ep->metrics.hs_err_subnet_limit_cnt++;
        else                                                  ep->metrics.hs_err_full_cnt++;
        continue;
      }

      if( evicted_idx != FD_SLOW_IP_GUARD_IDX_NULL ) {
        fd_slow_hs_t * vhs = &ep->hs_pool[ evicted_idx ];
        if( vhs->active && vhs->conn_idx < ep->cfg.conn_cnt ) {
          ep->metrics.hs_evicted_cnt++;
          /* ip_guard already reused evicted_idx for the new admit */
          slow_test_finalize_conn( ep, &ep->conn_pool[ vhs->conn_idx ], 1 /* skip ip_guard release */ );
        }
      }

      if( ep->conn_free_head == FD_SLOW_IDX_NULL ) {
        fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
        ep->metrics.hs_err_full_cnt++;
        continue;
      }

      /* Allocate conn */
      uint cidx = ep->conn_free_head;
      conn = &ep->conn_pool[ cidx ];
      ep->conn_free_head = conn->free_next;
      ep->conn_free_cnt--;
      conn->free_next = FD_SLOW_IDX_NULL;

      ulong our_cid = 0UL;
      if( FD_UNLIKELY( fd_slow_cid_map_alloc( &ep->cid_map, ep->rng, cidx, &our_cid ) < 0 ) ) {
        conn->free_next    = ep->conn_free_head;
        ep->conn_free_head = cidx;
        ep->conn_free_cnt++;
        fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
        ep->metrics.hs_err_full_cnt++;
        continue;
      }

      fd_slow_conn_init(
          conn, cidx, our_cid, src_ip4, src_port, dst_ip4, dst_port, 1 /* is_server */,
          ep->cfg.initial_max_data, ep->cfg.initial_max_stream_data_uni,
          ep->cfg.initial_max_streams_uni, ep->cfg.max_dgram_frame_sz,
          ep->cfg.idle_timeout_ns, now );
      conn->in_cid_map = 1U;
      ep->metrics.conn_created_cnt++;
      ep->metrics.conn_active_cnt++;

      fd_slow_hs_t * hs = &ep->hs_pool[ hs_idx ];
      uchar const * odcid_p   = addr_validated ? tok_odcid     : ipkt.dcid;
      ulong         odcid_len = addr_validated ? tok_odcid_len : ipkt.dcid_len;
      if( fd_slow_hs_server_init(
              conn, hs, ep->tls, hs_idx, &ipkt, odcid_p, odcid_len,
              opt_rscid, addr_validated, dgram_sz, ep->cfg.ack_delay_ns, now ) < 0 ) {
        /* Tear down */
        fd_slow_cid_map_remove( &ep->cid_map, cidx, our_cid );
        conn->in_cid_map = 0U;
        ep->metrics.conn_active_cnt--;
        fd_slow_conn_fini( conn, ep->inflight_pool );
        conn->free_next    = ep->conn_free_head;
        ep->conn_free_head = cidx;
        ep->conn_free_cnt++;
        fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
        continue;
      }
      if( FD_UNLIKELY( fd_slow_odcid_map_insert_hs( &ep->odcid_map, conn, hs ) < 0 ) ) {
        fd_slow_hs_fini( hs, ep->inflight_pool, &conn->cc );
        conn->hs_idx = FD_SLOW_IDX_NULL;
        fd_slow_cid_map_remove( &ep->cid_map, cidx, our_cid );
        conn->in_cid_map = 0U;
        ep->metrics.conn_active_cnt--;
        fd_slow_conn_fini( conn, ep->inflight_pool );
        conn->free_next    = ep->conn_free_head;
        ep->conn_free_head = cidx;
        ep->conn_free_cnt++;
        fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
        ep->metrics.hs_err_full_cnt++;
        continue;
      }
      ep->metrics.hs_created_cnt++;
      ep->metrics.hs_active_cnt++;
      counted_dgram_rx = 1;

      ep->rec.conn_new_cnt++;
      ep->rec.last_conn = conn;
      if( ep->ban_on_new ) {
        slow_test_ep_close_conn( ep, conn, 5UL, 1, now );
        return;
      }

      ulong err_code  = 0UL;
      ulong err_ftype = 0UL;
      int rc = fd_slow_hs_rx_frames( conn, hs, FD_SLOW_ENC_INITIAL, pn, payload, payload_sz,
                                     ep->inflight_pool, now, &err_code, &err_ftype );
      if( rc == FD_SLOW_RX_OK ) {
        slow_test_flush_hs_tx( ep, conn, now );
      } else if( rc == FD_SLOW_RX_DROP_DUP ) {
        ep->metrics.pkt_dup_cnt++;
      } else if( rc == FD_SLOW_RX_CLOSED ) {
        slow_test_sync_timers( ep, conn, now );
      } else {
        slow_test_ep_close_conn( ep, conn, err_code ? err_code : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
      }
      continue;
    }

    /* Handshake packet */
    if( ptype == FD_SLOW_PKT_HANDSHAKE ) {
      fd_slow_handshake_pkt_t hpkt;
      if( !fd_slow_parse_handshake( &hpkt, pkt, pkt_sz ) ) continue;
      if( hpkt.dcid_len != FD_SLOW_CID_SZ ) continue;
      fd_slow_conn_t * conn = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, FD_LOAD( ulong, hpkt.dcid ) );
      if( !conn || conn->hs_idx == FD_SLOW_IDX_NULL ) continue;
      if( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) {
        ep->metrics.pkt_wrong_src_cnt++;
        continue;
      }
      fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
      int was_val = (int)hs->addr_validated;

      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
      if( pkt_sz > sizeof(work) ) continue;
      fd_memcpy( work, pkt, pkt_sz );
      ulong err_code  = 0UL;
      ulong err_ftype = 0UL;
      int rc = fd_slow_hs_rx_handshake( conn, hs, &hpkt, work, pkt_sz,
                                        ep->inflight_pool, now, &err_code, &err_ftype );
      if( ep->cfg.is_server && !was_val && hs->addr_validated ) {
        fd_slow_ip_guard_mark_verified( ep->ip_guard, conn->hs_idx, now );
      }
      if( rc == FD_SLOW_RX_OK ) {
        slow_test_flush_hs_tx( ep, conn, now );
      } else if( rc == FD_SLOW_RX_DROP_DUP ) {
        ep->metrics.pkt_dup_cnt++;
      } else if( rc == FD_SLOW_RX_CLOSED ) {
        slow_test_sync_timers( ep, conn, now );
      } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
        ep->metrics.aead_limit_err_cnt++;
        slow_test_ep_close_conn( ep, conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0, now );
      } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
        slow_test_ep_close_conn( ep, conn, err_code, 0, now );
      }
      continue;
    }
  }
}

/* Endpoint API *******************************************************/

static inline fd_slow_conn_t *
slow_test_ep_connect( slow_test_ep_t * ep,
                      uint             peer_ip4,
                      ushort           peer_port,
                      uint             self_ip4,
                      ushort           self_port,
                      uchar const *    opt_pin_pubkey,
                      long             now ) {
  if( ep->cfg.is_server ) return NULL;
  if( ep->conn_free_head == FD_SLOW_IDX_NULL || ep->hs_free_head == FD_SLOW_IDX_NULL ) return NULL;

  uint cidx = ep->conn_free_head;
  fd_slow_conn_t * conn = &ep->conn_pool[ cidx ];
  ep->conn_free_head = conn->free_next;
  ep->conn_free_cnt--;
  conn->free_next = FD_SLOW_IDX_NULL;

  uint hidx = ep->hs_free_head;
  fd_slow_hs_t * hs = &ep->hs_pool[ hidx ];
  ep->hs_free_head = hs->free_next;
  hs->free_next = FD_SLOW_IDX_NULL;

  ulong our_cid = 0UL;
  if( FD_UNLIKELY( fd_slow_cid_map_alloc( &ep->cid_map, ep->rng, cidx, &our_cid ) < 0 ) ) {
    conn->free_next    = ep->conn_free_head;
    ep->conn_free_head = cidx;
    ep->conn_free_cnt++;
    hs->free_next      = ep->hs_free_head;
    ep->hs_free_head   = hidx;
    return NULL;
  }

  uchar odcid[ FD_SLOW_CID_SZ ];
  for( ulong i=0UL; i<FD_SLOW_CID_SZ; i++ ) odcid[ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );

  fd_slow_conn_init(
      conn, cidx, our_cid, peer_ip4, peer_port, self_ip4, self_port, 0 /* is_server */,
      ep->cfg.initial_max_data, ep->cfg.initial_max_stream_data_uni,
      ep->cfg.initial_max_streams_uni, ep->cfg.max_dgram_frame_sz,
      ep->cfg.idle_timeout_ns, now );
  if( ep->cfg.keepalive_ns > 0L ) fd_slow_conn_set_keepalive( conn, ep->cfg.keepalive_ns, now );
  conn->in_cid_map = 1U;
  ep->metrics.conn_created_cnt++;
  ep->metrics.conn_active_cnt++;

  if( fd_slow_hs_client_init( conn, hs, ep->tls, hidx, odcid, opt_pin_pubkey, ep->cfg.ack_delay_ns, now ) < 0 ) {
    fd_slow_cid_map_remove( &ep->cid_map, cidx, our_cid );
    conn->in_cid_map = 0U;
    ep->metrics.conn_active_cnt--;
    fd_slow_conn_fini( conn, ep->inflight_pool );
    conn->free_next    = ep->conn_free_head;
    ep->conn_free_head = cidx;
    ep->conn_free_cnt++;
    hs->free_next      = ep->hs_free_head;
    ep->hs_free_head   = hidx;
    return NULL;
  }
  ep->metrics.hs_created_cnt++;
  ep->metrics.hs_active_cnt++;

  slow_test_flush_hs_tx( ep, conn, now );
  return conn;
}

static inline uint
slow_test_ep_rx_pkt( slow_test_ep_t * ep,
                     uint             src_ip4,
                     ushort           src_port,
                     uint             dst_ip4,
                     ushort           dst_port,
                     uchar const *    buf,
                     ulong            sz,
                     long             now ) {
  ep->metrics.pkt_rx_cnt++;
  ep->metrics.pkt_rx_byte_cnt += sz;
  uint tier = fd_slow_qos_ingest( ep->qos, src_ip4, src_port, dst_ip4, dst_port, buf, sz, now );
  if( tier == FD_SLOW_QOS_TIER_1RTT ) {
    slow_test_rx_1rtt( ep, src_ip4, src_port, buf, sz, now );
  }
  return tier;
}

static inline ulong
slow_test_ep_service_lh( slow_test_ep_t * ep,
                         ulong            max_pkts,
                         long             now ) {
  ulong done = 0UL;
  while( done < max_pkts ) {
    fd_slow_qos_slot_t const * sl = NULL;
    uint tier = FD_SLOW_QOS_TIER_DROP;
    if( ep->cfg.is_server ) {
      sl = fd_slow_qos_peek_lh( ep->qos );
      if( sl ) tier = (uint)sl->tier;
    } else {
      /* Client processes Server Initial (which derives HS keys) before Handshake */
      sl = fd_slow_qos_peek_tier( ep->qos, FD_SLOW_QOS_TIER_INITIAL );
      if( sl ) {
        tier = FD_SLOW_QOS_TIER_INITIAL;
      } else {
        sl = fd_slow_qos_peek_tier( ep->qos, FD_SLOW_QOS_TIER_HANDSHAKE );
        if( sl ) tier = FD_SLOW_QOS_TIER_HANDSHAKE;
      }
    }
    if( !sl ) break;

    uint   sip = sl->src_ip4;
    ushort sp  = sl->src_port;
    uint   dip = sl->dst_ip4;
    ushort dp  = sl->dst_port;
    ulong  sz  = (ulong)sl->sz;
    uchar  tmp[ FD_SLOW_UDP_PAYLOAD_MAX ];
    if( sz > sizeof(tmp) ) sz = sizeof(tmp);
    fd_memcpy( tmp, sl->buf, sz );
    fd_slow_qos_consume_lh( ep->qos, tier );

    slow_test_process_lh_dgram( ep, sip, sp, dip, dp, tmp, sz, now );
    done++;
  }
  return done;
}

static inline uint
slow_test_ep_service_timers( slow_test_ep_t * ep,
                             long             now ) {
  /* Auto-rotate Retry key if interval elapsed */
  if( ep->cfg.is_server && ep->cfg.retry_rotate_ns > 0L &&
      now >= ep->last_retry_rotate_ts + ep->cfg.retry_rotate_ns ) {
    uchar rsec[ FD_SLOW_RETRY_SECRET_SZ ];
    uchar riv [ FD_SLOW_RETRY_IV_SZ ];
    for( ulong i=0UL; i<sizeof(rsec); i++ ) rsec[ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
    for( ulong i=0UL; i<sizeof(riv);  i++ ) riv [ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
    fd_slow_retry_rotate_at( ep->retry, rsec, riv, (uint)fd_chacha_rng_ulong( ep->rng ),
                             fd_chacha_rng_ulong( ep->rng ), fd_chacha_rng_ulong( ep->rng ), now );
    fd_memzero_explicit( rsec, sizeof(rsec) );
    fd_memzero_explicit( riv,  sizeof(riv)  );
    ep->last_retry_rotate_ts = now;
  }

  /* Drain expired wheel timers */
  uint budget = ep->cfg.timer_budget_per_tick;
  uint fired  = 0U;
  fd_wheel_timer_t * t;
  while( fired < budget && (t = fd_wheel_pop_expired( &ep->wheel, now )) != NULL ) {
    fired++;
    uint slot_idx = (uint)( t - ep->timer_pool );
    uint cidx     = slot_idx / FD_SLOW_TIMER_PER_CONN;
    uint kind     = slot_idx % FD_SLOW_TIMER_PER_CONN;
    if( cidx >= ep->cfg.conn_cnt ) continue;
    fd_slow_conn_t * conn = &ep->conn_pool[ cidx ];
    if( kind == FD_SLOW_TIMER_PTO_LOSS )      conn->timer_pto_armed  = 0U;
    else if( kind == FD_SLOW_TIMER_ACK )      conn->timer_ack_armed  = 0U;
    else                                      conn->timer_idle_armed = 0U;

    if( conn->state == FD_SLOW_CONN_STATE_INVALID ) continue;
    if( ep->on_timer_fire ) ep->on_timer_fire( ep->hook_ctx, ep, kind );

    if( kind == FD_SLOW_TIMER_IDLE ) {
      if( conn->state == FD_SLOW_CONN_STATE_CLOSING || conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
        if( now >= conn->drain_deadline ) {
          slow_test_finalize_conn( ep, conn, 0 );
        } else {
          slow_test_sync_timers( ep, conn, now );
        }
      } else {
        int expired = (now >= conn->idle_deadline);
        if( !expired && conn->state == FD_SLOW_CONN_STATE_HANDSHAKING &&
            conn->hs_idx != FD_SLOW_IDX_NULL && ep->cfg.hs_ttl_ns > 0L ) {
          fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
          if( hs->birthtime <= LONG_MAX - ep->cfg.hs_ttl_ns && now >= hs->birthtime + ep->cfg.hs_ttl_ns ) {
            expired = 1;
          }
        }
        if( expired ) {
          ep->metrics.conn_timeout_cnt++;
          slow_test_finalize_conn( ep, conn, 0 );
        } else {
          if( fd_slow_conn_on_keepalive( conn, now ) ) {
            ep->metrics.keepalive_ping_tx_cnt++;
            slow_test_tx_1rtt_ctrl( ep, conn, now );
          }
          slow_test_sync_timers( ep, conn, now );
        }
      }
    } else if( kind == FD_SLOW_TIMER_ACK ) {
      if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE ) {
        slow_test_tx_1rtt_ctrl( ep, conn, now );
      }
      slow_test_sync_timers( ep, conn, now );
    } else if( kind == FD_SLOW_TIMER_PTO_LOSS ) {
      fd_slow_hs_t * hs = (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ep->hs_pool[ conn->hs_idx ] : NULL;
      ulong retx = 0UL;
      if( ep->on_1rtt_lost ) {
        long loss_delay = fd_slow_loss_delay( &conn->rtt );
        long d1_loss    = fd_slow_inflight_next_loss_ts(
            &conn->inflight, ep->inflight_pool, conn->largest_acked_pn, loss_delay );
        if( d1_loss != LONG_MAX ) {
          if( conn->has_rx_prev && now >= conn->rx_prev_discard_ts ) {
            fd_slow_conn_discard_prev_rx_key( conn );
          }
          int hs_loss = 0;
          if( hs ) {
            for( uint l=0U; l<2U; l++ ) {
              if( (l == 0U && hs->init_discarded) || (l == 1U && hs->hs_discarded) ) continue;
              if( fd_slow_inflight_next_loss_ts( &hs->inflight[ l ], ep->inflight_pool,
                                                 hs->largest_acked_pn[ l ], loss_delay ) != LONG_MAX ) {
                hs_loss = 1;
                break;
              }
            }
          }
          retx += slow_test_detect_1rtt_loss( ep, conn, now );
          if( hs_loss ) retx += fd_slow_conn_on_pto( conn, hs, ep->inflight_pool, now );
        } else {
          retx = fd_slow_conn_on_pto( conn, hs, ep->inflight_pool, now );
        }
      } else {
        retx = fd_slow_conn_on_pto( conn, hs, ep->inflight_pool, now );
      }
      ep->metrics.pkt_retransmissions_cnt += retx;
      if( ep->pto_abort_enabled && conn->cc.pto_cnt > FD_SLOW_PTO_CNT_MAX ) {
        ep->metrics.conn_timeout_cnt++;
        slow_test_finalize_conn( ep, conn, 0 );
      } else {
        slow_test_flush_hs_tx( ep, conn, now );
      }
    }
  }
  return fired;
}

static inline void
slow_test_ep_service( slow_test_ep_t * ep,
                      long             now ) {
  (void)slow_test_ep_service_lh( ep, ep->cfg.max_long_hdr_per_tick, now );
  (void)slow_test_ep_service_timers( ep, now );
}

static inline long
slow_test_ep_next_wakeup( slow_test_ep_t const * ep ) {
  if( fd_slow_qos_has_pending_lh( ep->qos ) ) return 0L;
  return fd_wheel_next_deadline( &ep->wheel );
}

static inline int
slow_test_ep_key_update( slow_test_ep_t * ep,
                         fd_slow_conn_t * conn,
                         long             now ) {
  int rc = fd_slow_conn_initiate_key_update( conn, now );
  if( rc == 0 ) ep->metrics.key_update_tx_cnt++;
  return rc;
}

static inline void
slow_test_ep_set_identity_pubkey( slow_test_ep_t * ep,
                                  uchar const      pubkey[ 32 ] ) {
  int regen = (ep->cfg.is_server || ep->cfg.has_client_cert) ? 1 : 0;
  fd_slow_tls_set_identity_pubkey( ep->tls, pubkey, regen );
}

/* Direct caller-buffer 1-RTT TX helpers ******************************/

static inline int
slow_test_ep_send_stream_frame_ex( slow_test_ep_t * ep,
                                   fd_slow_conn_t * conn,
                                   ulong            stream_id,
                                   ulong            off,
                                   uchar const *    data,
                                   ulong            sz,
                                   int              fin,
                                   int              is_retx,
                                   ulong *          opt_out_pn,
                                   long             now ) {
  if( !conn || (sz && !data) ) return SLOW_TEST_SEND_ERR_INVAL;
  if( conn->state != FD_SLOW_CONN_STATE_ACTIVE ) return SLOW_TEST_SEND_ERR_STATE;
  if( sz > FD_SLOW_UDP_PAYLOAD_MAX || off > ULONG_MAX - sz ) return SLOW_TEST_SEND_ERR_INVAL;

  /* Validate uni-stream direction matches our role */
  ulong expect_dir = conn->is_server ? 3UL : 2UL;
  if( (stream_id & 3UL) != expect_dir ) return SLOW_TEST_SEND_ERR_INVAL;
  if( !is_retx ) {
    ulong seq = stream_id >> 2;
    if( seq >= conn->tx_max_streams_uni ) return SLOW_TEST_SEND_ERR_FLOW_CTRL;
    if( off + sz > conn->tx_init_max_stream_data_uni ) return SLOW_TEST_SEND_ERR_FLOW_CTRL;
    if( conn->tx_data_sent > conn->tx_max_data || sz > conn->tx_max_data - conn->tx_data_sent ) {
      return SLOW_TEST_SEND_ERR_FLOW_CTRL;
    }
  }

  ulong max_pkt = conn->peer_max_udp_payload < FD_SLOW_UDP_PAYLOAD_MAX
                  ? conn->peer_max_udp_payload : FD_SLOW_UDP_PAYLOAD_MAX;
  if( !fd_slow_cc_can_send( &conn->cc, sz + 64UL ) ) return SLOW_TEST_SEND_ERR_CWND;

  /* Reserve inflight slot BEFORE encrypting so TX_FULL never leaks cwnd */
  ulong pn_save = conn->tx_pktnum;
  fd_slow_inflight_t * ele = fd_slow_inflight_insert(
      &conn->inflight, ep->inflight_pool,
      &conn->inflight_page_cnt, ep->cfg.max_inflight_pages_per_conn,
      pn_save, now, 0U, FD_SLOW_INFLIGHT_TYPE_STREAM,
      FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING );
  if( !ele ) return SLOW_TEST_SEND_ERR_TX_FULL;

  uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  fd_slow_tx_pkt_t pkt;
  uint prev_kp = conn->key_phase;
  if( !fd_slow_tx_1rtt_begin( &pkt, buf, max_pkt, conn, now ) ) {
    fd_slow_inflight_remove(
        &conn->inflight, ep->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return fd_slow_key_conf_limit_reached( &conn->tx_key )
           ? SLOW_TEST_SEND_ERR_AEAD : SLOW_TEST_SEND_ERR_STATE;
  }
  if( conn->key_phase != prev_kp ) ep->metrics.key_update_tx_cnt++;

  /* Piggyback ACK if pending and fits */
  if( conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE && fd_slow_tx_pkt_rem( &pkt ) > sz + 48UL ) {
    if( fd_slow_tx_pkt_ack( &pkt, &conn->ack_rx, now, 3U, 8U ) > 0UL ) {
      fd_slow_ack_on_ack_sent( &conn->ack_rx );
      if( conn->key_phase_updated && !conn->key_phase_ack_sent ) conn->key_phase_ack_sent = 1U;
    }
  }

  ulong fsz = fd_slow_tx_pkt_stream( &pkt, stream_id, off, data, sz, fin, 0 );
  if( !fsz ) {
    fd_slow_inflight_remove(
        &conn->inflight, ep->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return SLOW_TEST_SEND_ERR_INVAL;
  }

  ulong pkt_sz = fd_slow_tx_1rtt_finish( &pkt );
  if( !pkt_sz ) {
    fd_slow_inflight_remove(
        &conn->inflight, ep->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return SLOW_TEST_SEND_ERR_STATE;
  }

  ele->pkt_bytes        = (ushort)pkt_sz;
  ele->stream.stream_id = stream_id;
  ele->stream.off       = (uint)off;
  ele->stream.sz        = (ushort)sz;
  ele->stream.fin       = fin ? 1U : 0U;
  if( !is_retx ) conn->tx_data_sent += sz;
  fd_slow_cc_on_sent( &conn->cc, pkt_sz );
  fd_slow_conn_on_1rtt_tx( conn, now );
  conn->last_ae_tx_ts = now;
  if( opt_out_pn ) *opt_out_pn = pkt.pktnum;

  slow_test_emit_tx( ep, conn->self_ip4, conn->self_port, conn->peer_ip4, conn->peer_port, buf, pkt_sz );
  slow_test_sync_timers( ep, conn, now );
  return SLOW_TEST_SEND_OK;
}

static inline int
slow_test_ep_send_stream_frame( slow_test_ep_t * ep,
                                fd_slow_conn_t * conn,
                                ulong            stream_id,
                                ulong            off,
                                uchar const *    data,
                                ulong            sz,
                                int              fin,
                                ulong *          opt_out_pn,
                                long             now ) {
  return slow_test_ep_send_stream_frame_ex(
      ep, conn, stream_id, off, data, sz, fin, 0, opt_out_pn, now );
}

static inline int
slow_test_ep_send_uni_stream( slow_test_ep_t * ep,
                              fd_slow_conn_t * conn,
                              ulong *          opt_out_sid,
                              uchar const *    data,
                              ulong            sz,
                              int              fin,
                              ulong *          opt_out_pn,
                              long             now ) {
  if( !conn || (sz && !data) ) return SLOW_TEST_SEND_ERR_INVAL;
  if( conn->state != FD_SLOW_CONN_STATE_ACTIVE ) return SLOW_TEST_SEND_ERR_STATE;

  ulong sid = conn->tx_next_uni_stream_id;
  if( (sid >> 2) >= conn->tx_max_streams_uni ) return SLOW_TEST_SEND_ERR_FLOW_CTRL;

  int rc = slow_test_ep_send_stream_frame( ep, conn, sid, 0UL, data, sz, fin, opt_out_pn, now );
  if( rc == SLOW_TEST_SEND_OK ) {
    conn->tx_next_uni_stream_id += 4UL;
    if( opt_out_sid ) *opt_out_sid = sid;
  }
  return rc;
}

static inline int
slow_test_ep_send_dgram( slow_test_ep_t * ep,
                         fd_slow_conn_t * conn,
                         uchar const *    data,
                         ulong            sz,
                         ulong *          opt_out_pn,
                         long             now ) {
  if( !conn || (sz && !data) ) return SLOW_TEST_SEND_ERR_INVAL;
  if( conn->state != FD_SLOW_CONN_STATE_ACTIVE ) return SLOW_TEST_SEND_ERR_STATE;
  if( sz > FD_SLOW_UDP_PAYLOAD_MAX ) return SLOW_TEST_SEND_ERR_INVAL;
  if( conn->tx_max_dgram_sz == 0UL || sz + 1UL > conn->tx_max_dgram_sz ) return SLOW_TEST_SEND_ERR_INVAL;

  ulong max_pkt = conn->peer_max_udp_payload < FD_SLOW_UDP_PAYLOAD_MAX
                  ? conn->peer_max_udp_payload : FD_SLOW_UDP_PAYLOAD_MAX;
  if( !fd_slow_cc_can_send( &conn->cc, sz + 64UL ) ) return SLOW_TEST_SEND_ERR_CWND;

  ulong pn_save = conn->tx_pktnum;
  fd_slow_inflight_t * ele = fd_slow_inflight_insert(
      &conn->inflight, ep->inflight_pool,
      &conn->inflight_page_cnt, ep->cfg.max_inflight_pages_per_conn,
      pn_save, now, 0U, FD_SLOW_INFLIGHT_TYPE_DGRAM,
      FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING );
  if( !ele ) return SLOW_TEST_SEND_ERR_TX_FULL;

  uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  fd_slow_tx_pkt_t pkt;
  uint prev_kp = conn->key_phase;
  if( !fd_slow_tx_1rtt_begin( &pkt, buf, max_pkt, conn, now ) ) {
    fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return fd_slow_key_conf_limit_reached( &conn->tx_key ) ? SLOW_TEST_SEND_ERR_AEAD : SLOW_TEST_SEND_ERR_STATE;
  }
  if( conn->key_phase != prev_kp ) ep->metrics.key_update_tx_cnt++;

  if( conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE && fd_slow_tx_pkt_rem( &pkt ) > sz + 48UL ) {
    if( fd_slow_tx_pkt_ack( &pkt, &conn->ack_rx, now, 3U, 8U ) > 0UL ) {
      fd_slow_ack_on_ack_sent( &conn->ack_rx );
      if( conn->key_phase_updated && !conn->key_phase_ack_sent ) conn->key_phase_ack_sent = 1U;
    }
  }

  ulong fsz = fd_slow_tx_pkt_dgram( &pkt, data, sz, 0 );
  if( !fsz ) {
    fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return SLOW_TEST_SEND_ERR_INVAL;
  }

  ulong pkt_sz = fd_slow_tx_1rtt_finish( &pkt );
  if( !pkt_sz ) {
    fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return SLOW_TEST_SEND_ERR_STATE;
  }

  ele->pkt_bytes = (ushort)pkt_sz;
  fd_slow_cc_on_sent( &conn->cc, pkt_sz );
  fd_slow_conn_on_1rtt_tx( conn, now );
  conn->last_ae_tx_ts = now;
  if( opt_out_pn ) *opt_out_pn = pkt.pktnum;

  slow_test_emit_tx( ep, conn->self_ip4, conn->self_port, conn->peer_ip4, conn->peer_port, buf, pkt_sz );
  slow_test_sync_timers( ep, conn, now );
  return SLOW_TEST_SEND_OK;
}

static inline void
slow_test_ep_fini( slow_test_ep_t * ep ) {
  if( ep->conn_pool ) {
    for( uint i=0U; i<ep->cfg.conn_cnt; i++ ) {
      if( ep->conn_pool[ i ].state != FD_SLOW_CONN_STATE_INVALID ) {
        slow_test_finalize_conn( ep, &ep->conn_pool[ i ], 0 );
      }
    }
  }
  fd_wheel_delete( &ep->wheel );
  fd_slow_cid_map_fini( &ep->cid_map );
  fd_slow_odcid_map_fini( &ep->odcid_map );
  fd_slow_retry_fini( ep->retry );
  fd_slow_tls_fini( ep->tls );
  fd_chacha_rng_delete( fd_chacha_rng_leave( ep->rng ) );
  if( ep->inflight_pool ) fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( ep->inflight_pool ) );
  if( ep->ip_guard )      fd_slow_ip_guard_delete( ep->ip_guard );
  if( ep->qos )           fd_slow_qos_delete( ep->qos );
}

/* Heap-backed owned endpoint & paired pump helpers *******************/

struct slow_test_owned_ep {
  void *                 mem;
  slow_test_ep_t         ep;
  slow_test_tx_q_t       tx_q;
  fd_tls_test_sign_ctx_t sign[ 1 ];
};

typedef struct slow_test_owned_ep slow_test_owned_ep_t;

static inline void
slow_test_owned_ep_create( slow_test_owned_ep_t * t,
                           slow_test_cfg_t *      cfg,
                           uint                   seed,
                           long                   now ) {
  fd_memset( t, 0, sizeof(*t) );
  slow_test_tx_q_init( &t->tx_q );

  fd_rng_t _rng[ 1 ];
  fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, seed, 0UL ) );
  fd_tls_test_sign_ctx( t->sign, rng );
  cfg->signer = fd_tls_test_sign( t->sign );
  fd_memcpy( cfg->identity_pubkey, t->sign->public_key, 32UL );
  for( ulong i=0UL; i<32UL; i++ ) cfg->seed[ i ] = fd_rng_uchar( rng );
  fd_rng_delete( fd_rng_leave( rng ) );

  ulong fp = slow_test_ep_footprint( cfg );
  FD_TEST( fp > 0UL );
  FD_TEST( posix_memalign( &t->mem, slow_test_ep_align(), fp ) == 0 );
  slow_test_ep_init_mem( &t->ep, t->mem, fp, cfg, &t->tx_q, now );
}

static inline void
slow_test_owned_ep_destroy( slow_test_owned_ep_t * t ) {
  slow_test_ep_fini( &t->ep );
  free( t->mem );
  fd_memset( t, 0, sizeof(*t) );
}

static inline ulong
slow_test_pump_pair( slow_test_owned_ep_t * cli,
                     slow_test_owned_ep_t * srv,
                     long *                 now,
                     ulong                  rounds ) {
  ulong delivered = 0UL;
  slow_test_pkt_t p;
  for( ulong r=0UL; r<rounds; r++ ) {
    ulong any = 0UL;
    while( slow_test_tx_q_pop( &cli->tx_q, &p ) ) {
      slow_test_ep_rx_pkt( &srv->ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, *now );
      delivered++;
      any++;
    }
    slow_test_ep_service( &srv->ep, *now );
    *now += 1000000L; /* +1 ms */

    while( slow_test_tx_q_pop( &srv->tx_q, &p ) ) {
      slow_test_ep_rx_pkt( &cli->ep, p.src_ip4, p.src_port, p.dst_ip4, p.dst_port, p.buf, p.sz, *now );
      delivered++;
      any++;
    }
    slow_test_ep_service( &cli->ep, *now );
    *now += 1000000L; /* +1 ms */

    if( !any && !cli->tx_q.cnt && !srv->tx_q.cnt ) break;
  }
  return delivered;
}

#endif /* HEADER_fd_src_waltz_slow_test_slow_harness_h */
