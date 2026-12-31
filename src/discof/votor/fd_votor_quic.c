#include "fd_votor_quic_private.h"
#include "../../disco/metrics/fd_metrics.h"
#include "../../waltz/slow/fd_slow_tx.h"
#include "../../util/rng/fd_rng.h"

#define QUIC_ACK_DELAY_NS          (2L*1000L*1000L)        /* 2 ms */
#define QUIC_RETRY_ROTATE_NS       (60L*1000L*1000L*1000L) /* 60 s */
#define QUIC_HS_TX_BURST_MAX       (16U)                   /* packets per conn and flush */
#define QUIC_TIMER_BUDGET_PER_CALL (64U)

static inline void
votor_quic_cnt_inc( votor_quic_ep_t const * ep,
                    ulong                   cli_midx,
                    ulong                   srv_midx,
                    ulong                   delta ) {
  fd_metrics_tl[ ep->is_server ? srv_midx : cli_midx ] += delta;
}

/* votor_rx_rl_take takes a token out of rl.  Returns 1 on success, or 0
   if there is none.  Refills whole tokens and leaves the remaining time
   in rl->ts, so that frequent calls do not lose any. */

static inline int
votor_rx_rl_take( votor_rx_rl_t * rl,
                  uint            burst,
                  long            ns_per_token,
                  long            now ) {
  if( FD_UNLIKELY( now < rl->ts ) ) rl->ts = now;
  ulong refill = (ulong)( now - rl->ts ) / (ulong)ns_per_token;
  ulong tokens = (ulong)rl->tokens + refill;
  if( refill && tokens >= (ulong)burst ) rl->ts  = now;
  else                                   rl->ts += (long)( refill * (ulong)ns_per_token );
  rl->tokens = (uint)fd_ulong_min( tokens, (ulong)burst );
  if( FD_UNLIKELY( !rl->tokens ) ) return 0;
  rl->tokens--;
  return 1;
}

/* Construction *******************************************************/

FD_FN_CONST ulong
votor_quic_ep_align( void ) {
  ulong a = alignof(votor_quic_ep_t);
  a = fd_ulong_max( a, alignof(fd_slow_conn_t) );
  a = fd_ulong_max( a, alignof(fd_slow_hs_t) );
  a = fd_ulong_max( a, fd_slow_inflight_pool_align() );
  a = fd_ulong_max( a, fd_slow_odcid_map_align() );
  a = fd_ulong_max( a, fd_slow_ip_guard_align() );
  a = fd_ulong_max( a, fd_slow_qos_align() );
  return a;
}

FD_FN_PURE static inline uint
votor_quic_cid_tbl_cnt( votor_quic_limits_t const * lim ) {
  return fd_uint_max( fd_uint_pow2_up( lim->conn_cnt * 2U ), 8U );
}

FD_FN_PURE ulong
votor_quic_ep_footprint( votor_quic_limits_t const * lim,
                         int                         is_server ) {
  ulong conn_cnt     = (ulong)lim->conn_cnt;
  ulong hs_cnt       = (ulong)lim->handshake_cnt;
  ulong timer_cnt    = conn_cnt * FD_SLOW_TIMER_PER_CONN;
  ulong cid_tbl_cnt  = (ulong)votor_quic_cid_tbl_cnt( lim );
  ulong odcid_chains = fd_slow_odcid_map_chain_cnt_est( hs_cnt );
  ulong inflight_fp  = fd_slow_inflight_pool_footprint( lim->inflight_page_cnt );
  ulong qos_fp       = fd_slow_qos_footprint( lim->rx_hs_ring_cnt, lim->rx_init_ring_cnt );

  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(votor_quic_ep_t),      sizeof(votor_quic_ep_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_conn_t),       conn_cnt    * sizeof(fd_slow_conn_t) );
  l = FD_LAYOUT_APPEND( l, alignof(votor_conn_meta_t),    conn_cnt    * sizeof(votor_conn_meta_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_hs_t),         hs_cnt      * sizeof(fd_slow_hs_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_wheel_timer_t),     timer_cnt   * sizeof(fd_wheel_timer_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_cid_entry_t),  cid_tbl_cnt * sizeof(fd_slow_cid_entry_t) );
  l = FD_LAYOUT_APPEND( l, fd_slow_inflight_pool_align(), inflight_fp );
  l = FD_LAYOUT_APPEND( l, fd_slow_qos_align(),           qos_fp );
  if( is_server ) {
    l = FD_LAYOUT_APPEND( l, fd_slow_odcid_map_align(), fd_slow_odcid_map_footprint( odcid_chains ) );
    l = FD_LAYOUT_APPEND( l, fd_slow_ip_guard_align(),  fd_slow_ip_guard_footprint( lim->handshake_cnt ) );
  } else {
    l = FD_LAYOUT_APPEND( l, alignof(uint), hs_cnt * sizeof(uint) );
  }
  return FD_LAYOUT_FINI( l, votor_quic_ep_align() );
}

static void
votor_quic_tls_init( votor_quic_ep_t * ep,
                     fd_tls_sign_t     signer,
                     uchar const       identity_pubkey[ 32 ] ) {
  uchar alpn[ 32 ];
  fd_slow_tls_cfg_t cfg = {
    .rng             = ep->rng,
    .signer          = signer,
    .alpn            = alpn,
    .alpn_sz         = fd_slow_alpn_from_cstr( alpn, sizeof(alpn), "alpenglow-v1" ),
    .has_cert        = 1U,
    .req_client_cert = ep->is_server,
  };
  FD_TEST( cfg.alpn_sz );
  fd_memcpy( cfg.cert_public_key, identity_pubkey, 32UL );
  FD_TEST( fd_slow_tls_init( ep->tls, &cfg ) );
}

votor_quic_ep_t *
votor_quic_ep_init( void *                      mem,
                    votor_quic_limits_t const * lim,
                    int                         is_server,
                    int                         retry_enabled,
                    fd_tls_sign_t               signer,
                    uchar const                 identity_pubkey[ 32 ],
                    uchar const *               opt_seed,
                    long                        now ) {
  ulong conn_cnt     = (ulong)lim->conn_cnt;
  ulong hs_cnt       = (ulong)lim->handshake_cnt;
  ulong timer_cnt    = conn_cnt * FD_SLOW_TIMER_PER_CONN;
  uint  cid_tbl_cnt  = votor_quic_cid_tbl_cnt( lim );
  ulong odcid_chains = fd_slow_odcid_map_chain_cnt_est( hs_cnt );
  ulong inflight_fp  = fd_slow_inflight_pool_footprint( lim->inflight_page_cnt );
  ulong qos_fp       = fd_slow_qos_footprint( lim->rx_hs_ring_cnt, lim->rx_init_ring_cnt );
  ulong footprint    = votor_quic_ep_footprint( lim, is_server );
  fd_memset( mem, 0, footprint );

  FD_SCRATCH_ALLOC_INIT( l, mem );
# define ALLOC( align, sz ) FD_SCRATCH_ALLOC_APPEND( l, (align), (sz) )
  votor_quic_ep_t * ep = ALLOC( alignof(votor_quic_ep_t),      sizeof(votor_quic_ep_t) );
  ep->conn_pool        = ALLOC( alignof(fd_slow_conn_t),       conn_cnt  * sizeof(fd_slow_conn_t) );
  ep->meta_pool        = ALLOC( alignof(votor_conn_meta_t),    conn_cnt  * sizeof(votor_conn_meta_t) );
  ep->hs_pool          = ALLOC( alignof(fd_slow_hs_t),         hs_cnt    * sizeof(fd_slow_hs_t) );
  void * timer_mem     = ALLOC( alignof(fd_wheel_timer_t),     timer_cnt * sizeof(fd_wheel_timer_t) );
  void * cid_mem       = ALLOC( alignof(fd_slow_cid_entry_t),  cid_tbl_cnt * sizeof(fd_slow_cid_entry_t) );
  void * inflight_mem  = ALLOC( fd_slow_inflight_pool_align(), inflight_fp );
  void * qos_mem       = ALLOC( fd_slow_qos_align(),           qos_fp );
  void * odcid_mem     = NULL;
  void * guard_mem     = NULL;
  if( is_server ) {
    odcid_mem = ALLOC( fd_slow_odcid_map_align(), fd_slow_odcid_map_footprint( odcid_chains ) );
    guard_mem = ALLOC( fd_slow_ip_guard_align(),  fd_slow_ip_guard_footprint( lim->handshake_cnt ) );
  } else {
    ep->hs_free_next = ALLOC( alignof(uint), hs_cnt * sizeof(uint) );
  }
# undef ALLOC
  FD_TEST( FD_SCRATCH_ALLOC_FINI( l, votor_quic_ep_align() ) == (ulong)mem + footprint );

  ep->limits        = *lim;
  ep->is_server     = !!is_server;
  ep->retry_enabled = is_server && retry_enabled;

  uchar seed[ 32 ];
  if( opt_seed ) fd_memcpy( seed, opt_seed, sizeof(seed) );
  else           FD_TEST( fd_rng_secure( seed, sizeof(seed) ) );
  FD_TEST( fd_chacha_rng_join( fd_chacha_rng_new( ep->rng, FD_CHACHA_RNG_MODE_SHIFT ) ) );
  fd_chacha_rng_init( ep->rng, seed, FD_CHACHA_RNG_ALGO_CHACHA20 );
  fd_memzero_explicit( seed, sizeof(seed) );

  votor_quic_tls_init( ep, signer, identity_pubkey );
  fd_wheel_init( &ep->wheel, timer_mem, now );
  fd_slow_cid_map_init( &ep->cid_map, cid_mem, cid_tbl_cnt );
  fd_slow_inflight_pool_new( inflight_mem, lim->inflight_page_cnt );
  ep->inflight_pool = fd_slow_inflight_pool_join( inflight_mem );
  FD_TEST( ep->inflight_pool );
  ep->qos = fd_slow_qos_new( qos_mem, lim->rx_hs_ring_cnt, lim->rx_init_ring_cnt, is_server );
  FD_TEST( ep->qos );

  if( is_server ) {
    fd_slow_retry_secret_t secret;
    fd_slow_retry_secret_gen( &secret, ep->rng );
    fd_slow_retry_init( ep->retry, &secret, now );
    fd_memzero_explicit( &secret, sizeof(secret) );

    ulong odcid_seed = fd_chacha_rng_ulong( ep->rng );
    ep->odcid_map    = fd_slow_odcid_map_join( fd_slow_odcid_map_new( odcid_mem, odcid_chains, odcid_seed ) );
    FD_TEST( ep->odcid_map );

    fd_slow_ip_guard_cfg_t guard_cfg = fd_slow_ip_guard_cfg_default( lim->handshake_cnt );
    guard_cfg.max_hs_per_ip = lim->max_hs_per_ip;
    ulong k0 = fd_chacha_rng_ulong( ep->rng );
    ulong k1 = fd_chacha_rng_ulong( ep->rng );
    ep->ip_guard = fd_slow_ip_guard_new( guard_mem, &guard_cfg, k0, k1 );
    FD_TEST( ep->ip_guard );
  }

  ep->conn_free_head = FD_SLOW_IDX_NULL;
  ep->conn_free_cnt  = lim->conn_cnt;
  for( uint i=lim->conn_cnt; i; i-- ) {
    uint idx = i-1U;
    ep->conn_pool[ idx ].conn_idx  = idx;
    ep->conn_pool[ idx ].hs_idx    = FD_SLOW_IDX_NULL;
    ep->conn_pool[ idx ].state     = FD_SLOW_CONN_STATE_INVALID;
    ep->meta_pool[ idx ].free_next = ep->conn_free_head;
    ep->conn_free_head             = idx;
  }

  ep->hs_free_head = FD_SLOW_IDX_NULL;
  for( uint i=lim->handshake_cnt; i; i-- ) {
    uint idx = i-1U;
    ep->hs_pool[ idx ].conn_idx = FD_SLOW_IDX_NULL;
    if( is_server ) continue;
    ep->hs_free_next[ idx ] = ep->hs_free_head;
    ep->hs_free_head        = idx;
  }

  return ep;
}

/* Conn management ****************************************************/

static inline int
votor_quic_conn_is_closing( fd_slow_conn_t const * conn ) {
  return conn->state == FD_SLOW_CONN_STATE_CLOSING ||
         conn->state == FD_SLOW_CONN_STATE_DRAINING;
}

static inline fd_slow_hs_t *
votor_quic_conn_hs( votor_quic_ep_t *      ep,
                    fd_slow_conn_t const * conn ) {
  return (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ep->hs_pool[ conn->hs_idx ] : NULL;
}

/* votor_quic_conn_check_src returns 1 if a packet came from the peer
   address of conn.  Otherwise, counts a drop and returns 0.  (RFC 9000
   disable_active_migration) */

static inline int
votor_quic_conn_check_src( votor_quic_ep_t *      ep,
                           fd_slow_conn_t const * conn,
                           uint                   src_ip4,
                           ushort                 src_port ) {
  if( FD_LIKELY( conn->peer_ip4 == src_ip4 && conn->peer_port == src_port ) ) return 1;
  votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_DROPPED_SRC_IP_MISMATCH ),
                          MIDX( COUNTER, VOTOR, SERVER_PKT_DROPPED_SRC_IP_MISMATCH ), 1UL );
  return 0;
}

static void
votor_quic_sync_timers( votor_quic_ep_t * ep,
                        fd_slow_conn_t *  conn ) {
  fd_slow_timer_sync( &ep->wheel, conn, votor_quic_conn_hs( ep, conn ), ep->inflight_pool );
}

fd_slow_conn_t *
votor_quic_conn_alloc( votor_quic_ep_t * ep,
                       uint              peer_ip4,
                       ushort            peer_port,
                       uint              self_ip4,
                       ushort            self_port,
                       long              now ) {
  uint  idx     = ep->conn_free_head;
  ulong our_cid = 0UL;
  if( FD_UNLIKELY( idx == FD_SLOW_IDX_NULL ||
                   fd_slow_cid_map_alloc( &ep->cid_map, ep->rng, idx, &our_cid ) < 0 ) ) {
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_CONN_NO_SLOT_REJECTED ),
                            MIDX( COUNTER, VOTOR, SERVER_CONN_NO_SLOT_REJECTED ), 1UL );
    return NULL;
  }

  votor_conn_meta_t * meta = &ep->meta_pool[ idx ];
  ep->conn_free_head = meta->free_next;
  ep->conn_free_cnt--;
  *meta = (votor_conn_meta_t){ .free_next = FD_SLOW_IDX_NULL };

  /* Leaves all stream limits at zero, as votor only uses DATAGRAMs */
  fd_slow_conn_cfg_t cfg = {
    .is_server       = (int)ep->is_server,
    .rx_max_dgram_sz = ep->is_server ? QUIC_SERVER_DGRAM_FRAME_MAX : 0UL,
    .idle_timeout_ns = QUIC_IDLE_TIMEOUT_NS,
    .hs_ttl_ns       = QUIC_HS_TTL_NS,
  };
  fd_slow_conn_t * conn = &ep->conn_pool[ idx ];
  fd_slow_conn_init( conn, our_cid, peer_ip4, peer_port, self_ip4, self_port, &cfg, now );
  return conn;
}

/* votor_quic_attach_hs assigns a free handshake slot to conn. */

static fd_slow_hs_t *
votor_quic_attach_hs( votor_quic_ep_t * ep,
                      fd_slow_conn_t *  conn,
                      uint              hs_idx ) {
  conn->hs_idx = hs_idx;
  ep->hs_active_cnt++;
  return &ep->hs_pool[ hs_idx ];
}

/* votor_quic_release_hs frees the handshake state of conn, if any. */

static void
votor_quic_release_hs( votor_quic_ep_t * ep,
                       fd_slow_conn_t *  conn ) {
  fd_slow_hs_t * hs = votor_quic_conn_hs( ep, conn );
  if( !hs ) return;
  uint hs_idx = conn->hs_idx;

  if( ep->is_server ) fd_slow_odcid_map_ele_remove( ep->odcid_map, &hs->odcid_key, NULL, ep->hs_pool );
  fd_slow_hs_fini( hs, ep->inflight_pool, &conn->cc );
  conn->hs_idx = FD_SLOW_IDX_NULL;
  ep->hs_active_cnt--;
  if( votor_quic_conn_is_closing( conn ) ) ep->conn_closing_hs_cnt--;

  if( ep->is_server ) {
    fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
  } else {
    ep->hs_free_next[ hs_idx ] = ep->hs_free_head;
    ep->hs_free_head           = hs_idx;
  }
}

/* votor_quic_count_closing updates metrics after a conn entered closing
   or draining state. */

static void
votor_quic_count_closing( votor_quic_ep_t *      ep,
                          fd_slow_conn_t const * conn ) {
  ep->conn_closing_cnt++;
  if( conn->hs_idx != FD_SLOW_IDX_NULL ) ep->conn_closing_hs_cnt++;
  if( conn->close_err_code == FD_SLOW_ERR_NO_ERROR ) {
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_CONN_CLOSED ),
                            MIDX( COUNTER, VOTOR, SERVER_CONN_CLOSED ), 1UL );
  } else {
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_CONN_ABORTED ),
                            MIDX( COUNTER, VOTOR, SERVER_CONN_ABORTED ), 1UL );
  }
}

void
votor_quic_finalize_conn( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn ) {
  if( ep->is_server ) quic_server_conn_final( ctx, conn );
  else                quic_client_conn_final( ctx, conn );

  fd_slow_timer_disarm_all( &ep->wheel, conn );
  votor_quic_release_hs( ep, conn );
  if( votor_quic_conn_is_closing( conn ) ) ep->conn_closing_cnt--;
  fd_slow_cid_map_remove( &ep->cid_map, conn->conn_idx, conn->our_cid );
  fd_slow_conn_fini( conn, ep->inflight_pool );

  uint idx = conn->conn_idx;
  ep->meta_pool[ idx ] = (votor_conn_meta_t){ .free_next = ep->conn_free_head };
  ep->conn_free_head   = idx;
  ep->conn_free_cnt++;
}

/* TX *****************************************************************/

static void
votor_quic_tx_publish_conn( fd_votor_tile_t *      ctx,
                            votor_quic_ep_t *      ep,
                            fd_slow_conn_t const * conn,
                            ulong                  pkt_sz ) {
  votor_quic_tx_publish( ctx, ep, conn->peer_ip4, conn->peer_port, conn->self_ip4, conn->self_port, pkt_sz );
}

void
votor_quic_ep_close_conn( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn,
                          ulong             err_code,
                          int               is_app,
                          long              now ) {
  if( FD_UNLIKELY( votor_quic_conn_is_closing( conn ) ) ) return;

  uchar * buf = votor_quic_tx_buf( ctx, ep );
  if( FD_LIKELY( buf ) ) {
    int   amp_blocked = 0;
    ulong sz          = fd_slow_tx_conn_close( conn, votor_quic_conn_hs( ep, conn ), buf,
                                               FD_SLOW_UDP_PAYLOAD_MAX, err_code, 0UL, is_app, &amp_blocked );
    if( amp_blocked ) FD_MCNT_INC( VOTOR, SERVER_PKT_AMPLIFICATION_BLOCKED, 1UL );
    votor_quic_tx_publish_conn( ctx, ep, conn, sz );
  }
  fd_slow_conn_enter_closing( conn, err_code, now );
  votor_quic_count_closing( ep, conn );
  votor_quic_sync_timers( ep, conn );
}

static void
votor_quic_tx_1rtt_ctrl( fd_votor_tile_t * ctx,
                         votor_quic_ep_t * ep,
                         fd_slow_conn_t *  conn,
                         long              now ) {
  uchar * buf = votor_quic_tx_buf( ctx, ep );
  if( FD_UNLIKELY( !buf ) ) return;
  int   is_retx = 0;
  ulong sz      = fd_slow_tx_1rtt_ctrl( conn, buf, FD_SLOW_UDP_PAYLOAD_MAX, ep->inflight_pool,
                                        ep->limits.max_inflight_pages_per_conn, now, &is_retx );
  if( is_retx ) {
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_RETRANSMITTED_APP ),
                            MIDX( COUNTER, VOTOR, SERVER_PKT_RETRANSMITTED_APP ), 1UL );
  }
  votor_quic_tx_publish_conn( ctx, ep, conn, sz );
  if( FD_UNLIKELY( fd_slow_conn_tx_exhausted( conn ) ) ) votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0, now );
}

/* votor_quic_tx_hs sends the pending Initial and Handshake packets of a
   conn. */

static void
votor_quic_tx_hs( fd_votor_tile_t * ctx,
                  votor_quic_ep_t * ep,
                  fd_slow_conn_t *  conn,
                  fd_slow_hs_t *    hs,
                  long              now ) {
  for( uint iter=0U; iter<QUIC_HS_TX_BURST_MAX; iter++ ) {
    uchar * buf = votor_quic_tx_buf( ctx, ep );
    if( FD_UNLIKELY( !buf ) ) return;
    int   flags = 0;
    ulong sz    = fd_slow_hs_tx_pkt( conn, hs, buf, FD_SLOW_UDP_PAYLOAD_MAX, ep->inflight_pool,
                                     ep->limits.max_inflight_pages_per_conn, now, &flags );
    if( flags & FD_SLOW_HS_TX_AMP_BLOCKED ) FD_MCNT_INC( VOTOR, SERVER_PKT_AMPLIFICATION_BLOCKED, 1UL );
    if( !sz ) return;
    if( flags & FD_SLOW_HS_TX_RETX_INITIAL ) {
      votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_RETRANSMITTED_INITIAL ),
                              MIDX( COUNTER, VOTOR, SERVER_PKT_RETRANSMITTED_INITIAL ), 1UL );
    }
    if( flags & FD_SLOW_HS_TX_RETX_HANDSHAKE ) {
      votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_RETRANSMITTED_HANDSHAKE ),
                              MIDX( COUNTER, VOTOR, SERVER_PKT_RETRANSMITTED_HANDSHAKE ), 1UL );
    }
    votor_quic_tx_publish_conn( ctx, ep, conn, sz );
  }
}

/* votor_quic_conn_flush sends everything a conn has pending, reports a
   completed handshake to the tile, frees the handshake state once it is
   no longer needed, and rearms the timers. */

static void
votor_quic_conn_flush( fd_votor_tile_t * ctx,
                       votor_quic_ep_t * ep,
                       fd_slow_conn_t *  conn,
                       long              now ) {
  fd_slow_hs_t * hs = votor_quic_conn_hs( ep, conn );
  if( hs ) votor_quic_tx_hs( ctx, ep, conn, hs, now );

  votor_conn_meta_t * meta = &ep->meta_pool[ conn->conn_idx ];
  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && !meta->established_notified ) {
    uchar const * peer_pubkey = conn->has_peer_pubkey ? conn->peer_pubkey : NULL;
    meta->established_notified = 1U;
    if( ep->is_server ) quic_server_conn_hs_complete( ctx, conn, peer_pubkey );
    else                quic_client_conn_hs_complete( ctx, conn, peer_pubkey );
  }

  if( hs && fd_slow_hs_is_done( conn, hs ) ) votor_quic_release_hs( ep, conn );
  if( fd_slow_conn_ctrl_pending( conn ) ) votor_quic_tx_1rtt_ctrl( ctx, ep, conn, now );
  votor_quic_sync_timers( ep, conn );
}

ulong
votor_quic_ep_send_dgram( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn,
                          uchar const *     data,
                          ulong             sz,
                          long              now ) {
  uint max_pages = ep->limits.max_inflight_pages_per_conn;
  if( FD_UNLIKELY( conn->state != FD_SLOW_CONN_STATE_ACTIVE ||
                   sz >= conn->tx_max_dgram_sz || /* the limit includes the frame type */
                   !fd_slow_cc_can_send( &conn->cc, sz + 64UL ) ||
                   !fd_slow_inflight_avail( &conn->inflight, ep->inflight_pool, conn->inflight_page_cnt,
                                            max_pages, conn->tx_pktnum ) ) ) {
    return FD_SLOW_PN_NONE;
  }

  uchar * buf = votor_quic_tx_buf( ctx, ep );
  if( FD_UNLIKELY( !buf ) ) return FD_SLOW_PN_NONE;
  ulong            buf_max = fd_ulong_min( conn->peer_max_udp_payload, FD_SLOW_UDP_PAYLOAD_MAX );
  fd_slow_tx_pkt_t pkt;
  if( FD_UNLIKELY( !fd_slow_tx_1rtt_begin( &pkt, buf, buf_max, conn ) ) ) {
    if( fd_slow_conn_tx_exhausted( conn ) ) votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0, now );
    return FD_SLOW_PN_NONE;
  }

  /* Piggyback a pending ACK if there is space for both */
  int ack_sent = conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE &&
                 fd_slow_tx_pkt_rem( &pkt ) > sz + 48UL &&
                 fd_slow_tx_pkt_ack( &pkt, &conn->ack_rx, now, 3U, 8U );
  if( FD_UNLIKELY( !fd_slow_tx_pkt_dgram( &pkt, data, sz, 0 ) ) ) return FD_SLOW_PN_NONE;
  ulong pkt_sz = fd_slow_tx_1rtt_finish( &pkt, conn, ack_sent, now );
  if( FD_UNLIKELY( !pkt_sz ) ) return FD_SLOW_PN_NONE;

  fd_slow_inflight_insert( &conn->inflight, ep->inflight_pool, &conn->inflight_page_cnt, max_pages,
                           pkt.pktnum, now, (ushort)pkt_sz, FD_SLOW_INFLIGHT_TYPE_DGRAM );
  fd_slow_cc_on_sent( &conn->cc, pkt_sz );
  votor_quic_tx_publish_conn( ctx, ep, conn, pkt_sz );
  votor_quic_sync_timers( ep, conn );
  return pkt.pktnum;
}

fd_slow_conn_t *
votor_quic_ep_connect( fd_votor_tile_t * ctx,
                       votor_quic_ep_t * ep,
                       uint              peer_ip4,
                       ushort            peer_port,
                       uint              self_ip4,
                       ushort            self_port,
                       uchar const *     opt_pin_pubkey,
                       long              now ) {
  uint hs_idx = ep->hs_free_head;
  if( FD_UNLIKELY( hs_idx == FD_SLOW_IDX_NULL ) ) {
    FD_MCNT_INC( VOTOR, CLIENT_HANDSHAKE_POOL_FULL_REJECTED, 1UL );
    return NULL;
  }
  fd_slow_conn_t * conn = votor_quic_conn_alloc( ep, peer_ip4, peer_port, self_ip4, self_port, now );
  if( FD_UNLIKELY( !conn ) ) return NULL;
  fd_slow_conn_set_keepalive( conn, QUIC_CLIENT_KEEPALIVE_NS, now );

  ep->hs_free_head = ep->hs_free_next[ hs_idx ];
  fd_slow_hs_t * hs = votor_quic_attach_hs( ep, conn, hs_idx );
  uchar          odcid[ FD_SLOW_CID_SZ ];
  FD_STORE( ulong, odcid, fd_chacha_rng_ulong( ep->rng ) );
  if( FD_UNLIKELY( fd_slow_hs_client_init( conn, hs, ep->tls, odcid, opt_pin_pubkey,
                                           QUIC_ACK_DELAY_NS, now ) < 0 ) ) {
    votor_quic_finalize_conn( ctx, ep, conn );
    return NULL;
  }

  FD_MCNT_INC( VOTOR, CLIENT_CONN_CREATED, 1UL );
  votor_quic_conn_flush( ctx, ep, conn, now );
  return conn;
}

/* Shared RX error handling and 1-RTT RX ******************************/

/* votor_quic_rx_err counts a dropped packet, and closes the conn with
   err if rc is a connection error. */

static void
votor_quic_rx_err( fd_votor_tile_t *        ctx,
                   votor_quic_ep_t *        ep,
                   fd_slow_conn_t *         conn,
                   int                      rc,
                   fd_slow_rx_err_t const * err,
                   long                     now ) {
  switch( rc ) {
  case FD_SLOW_RX_DROP_STATE:
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_DROPPED_NO_KEY ),
                            MIDX( COUNTER, VOTOR, SERVER_PKT_DROPPED_NO_KEY ), 1UL );
    break;
  case FD_SLOW_RX_DROP_HDR:
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_DROPPED_HEADER_INVALID ),
                            MIDX( COUNTER, VOTOR, SERVER_PKT_DROPPED_HEADER_INVALID ), 1UL );
    break;
  case FD_SLOW_RX_DROP_DUP:
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_DROPPED_DUPLICATE ),
                            MIDX( COUNTER, VOTOR, SERVER_PKT_DROPPED_DUPLICATE ), 1UL );
    break;
  case FD_SLOW_RX_DROP_DECRYPT:
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_DROPPED_DECRYPT_FAILED ),
                            MIDX( COUNTER, VOTOR, SERVER_PKT_DROPPED_DECRYPT_FAILED ), 1UL );
    break;
  case FD_SLOW_RX_ERR_AEAD_LIMIT:
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_DROPPED_DECRYPT_FAILED ),
                            MIDX( COUNTER, VOTOR, SERVER_PKT_DROPPED_DECRYPT_FAILED ), 1UL );
    __attribute__((fallthrough));
  case FD_SLOW_RX_ERR_KEY_UPDATE:
  case FD_SLOW_RX_ERR_PROTOCOL:
    votor_quic_ep_close_conn( ctx, ep, conn, err->code, 0, now );
    break;
  }
}

/* votor_quic_rx_1rtt_frame processes one decoded 1-RTT frame, returning
   FD_SLOW_ERR_NO_ERROR on success or a QUIC transport error code.  Sets
   *skip_ack to 1 if the packet must not be acknowledged. */

static uint
votor_quic_rx_1rtt_frame( fd_votor_tile_t *       ctx,
                          votor_quic_ep_t *       ep,
                          fd_slow_conn_t *        conn,
                          fd_slow_frame_t const * f,
                          votor_rx_rl_t *         dgram_rl,
                          int *                   skip_ack,
                          long                    now ) {
  switch( f->type ) {
  case FD_SLOW_FRAME_DATAGRAM:
    /* RFC 9221 Section 3.  Clients do not accept any DATAGRAMs. */
    if( FD_UNLIKELY( !conn->rx_max_dgram_sz || f->dgram.wire_sz > conn->rx_max_dgram_sz ) ) {
      return FD_SLOW_ERR_PROTOCOL_VIOLATION;
    }
    if( FD_UNLIKELY( !votor_rx_rl_take( dgram_rl, VOTOR_RX_DGRAM_RL_BURST,
                                        VOTOR_RX_DGRAM_RL_NS_PER_TOKEN, now ) ) ) {
      /* Validators take the ACK of a reward vote as proof of delivery */
      FD_MCNT_INC( VOTOR, SERVER_DATAGRAM_RATE_LIMIT_DROPPED, 1UL );
      *skip_ack = 1;
      return FD_SLOW_ERR_NO_ERROR;
    }
    quic_server_datagram_rx( ctx, conn, f->dgram.data, f->dgram.sz );
    return FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_ACK:
    if( FD_UNLIKELY( fd_slow_conn_on_ack( conn, &f->ack, ep->inflight_pool, now ) < 0 ) ) {
      return FD_SLOW_ERR_PROTOCOL_VIOLATION;
    }
    (void)fd_slow_conn_detect_loss( conn, ep->inflight_pool, now );
    if( !ep->is_server ) {
      fd_slow_ack_range_iter_t it;
      fd_slow_ack_range_iter_init( &it, &f->ack, FD_SLOW_FRAME_ACK_RANGE_MAX );
      ulong lo = 0UL;
      ulong hi = 0UL;
      while( fd_slow_ack_range_iter_next( &it, &lo, &hi ) ) quic_client_ack_range( ctx, conn, lo, hi );
    }
    return FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_STREAM:
    return FD_SLOW_ERR_STREAM_LIMIT_ERROR;

  default: {
    int  frame_skip = 0;
    uint err        = fd_slow_conn_rx_ctrl_frame( conn, f, now, &frame_skip );
    *skip_ack |= frame_skip;
    return err;
  }
  }
}

/* votor_quic_rx_1rtt decrypts and processes a 1-RTT packet in place. */

static void
votor_quic_rx_1rtt( fd_votor_tile_t * ctx,
                    votor_quic_ep_t * ep,
                    fd_slow_conn_t *  conn,
                    uint              src_ip4,
                    ushort            src_port,
                    uchar *           buf,
                    ulong             sz,
                    long              now ) {
  if( FD_UNLIKELY( !conn ) ) {
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_DROPPED_NO_CONN ),
                            MIDX( COUNTER, VOTOR, SERVER_PKT_DROPPED_NO_CONN ), 1UL );
    return;
  }
  if( FD_UNLIKELY( !votor_quic_conn_check_src( ep, conn, src_ip4, src_port ) ) ) return;

  fd_slow_rx_err_t err = {0};
  fd_slow_rx_pkt_t pkt;
  int              rc  = fd_slow_conn_rx_1rtt( conn, buf, sz, now, &pkt, &err );
  if( FD_UNLIKELY( rc < 0 ) ) {
    /* Late 1-RTT packets on a closing conn are expected */
    if( rc == FD_SLOW_RX_DROP_STATE && votor_quic_conn_is_closing( conn ) ) return;
    votor_quic_rx_err( ctx, ep, conn, rc, &err, now );
    return;
  }

  /* Charge the peer only for authentic packets, so that others cannot
     use up its quota */
  votor_conn_meta_t * meta     = &ep->meta_pool[ conn->conn_idx ];
  votor_rx_rl_t *     pkt_rl   = &meta->pkt_rl;
  votor_rx_rl_t *     dgram_rl = &meta->dgram_rl;
  quic_conn_rx_rl( ctx, conn, &pkt_rl, &dgram_rl );
  if( FD_UNLIKELY( !votor_rx_rl_take( pkt_rl, VOTOR_RX_PKT_RL_BURST, VOTOR_RX_PKT_RL_NS_PER_TOKEN, now ) ) ) {
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_RATE_LIMIT_DROPPED ),
                            MIDX( COUNTER, VOTOR, SERVER_PKT_RATE_LIMIT_DROPPED ), 1UL );
    votor_quic_sync_timers( ep, conn ); /* the packet may have updated keys */
    return;
  }

  fd_slow_frame_iter_t it;
  fd_slow_frame_iter_init( &it, pkt.payload, pkt.payload_sz, FD_SLOW_ENC_APP, 0U );
  fd_slow_frame_t f;
  int             ack_eliciting = 0;
  int             skip_ack      = 0;
  while( fd_slow_frame_iter_next( &it, &f ) > 0 ) {
    ack_eliciting |= fd_slow_frame_is_ack_eliciting( f.type );

    uint err_code = votor_quic_rx_1rtt_frame( ctx, ep, conn, &f, dgram_rl, &skip_ack, now );
    if( FD_UNLIKELY( err_code != FD_SLOW_ERR_NO_ERROR ) ) {
      votor_quic_ep_close_conn( ctx, ep, conn, err_code, 0, now );
      return;
    }
    if( FD_UNLIKELY( conn->state == FD_SLOW_CONN_STATE_DRAINING ) ) { /* closed by peer */
      votor_quic_count_closing( ep, conn );
      votor_quic_sync_timers( ep, conn );
      return;
    }
    if( FD_UNLIKELY( conn->state == FD_SLOW_CONN_STATE_CLOSING ) ) return; /* closed by tile */
  }

  if( FD_UNLIKELY( it.err ) ) {
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_FRAME_PARSE_FAILED ),
                            MIDX( COUNTER, VOTOR, SERVER_FRAME_PARSE_FAILED ), 1UL );
    votor_quic_ep_close_conn( ctx, ep, conn, it.err, 0, now );
    return;
  }

  if( !skip_ack ) fd_slow_conn_rx_ack_record( conn, pkt.pn, now, ack_eliciting, QUIC_ACK_DELAY_NS );
  if( !ep->is_server && conn->hs_confirmed ) votor_quic_release_hs( ep, conn );
  if( fd_slow_conn_ctrl_pending( conn ) ) votor_quic_tx_1rtt_ctrl( ctx, ep, conn, now );
  votor_quic_sync_timers( ep, conn );
}

/* Long Header datagram processing ************************************/

/* The handlers below return the conn that needs a flush once the whole
   datagram is processed, or NULL.  sl is the datagram, and pkt a packet
   in it that is decrypted in place. */

/* votor_quic_conn_query returns the conn with local CID dcid, or NULL. */

static inline fd_slow_conn_t *
votor_quic_conn_query( votor_quic_ep_t *     ep,
                       fd_slow_cid_t const * dcid ) {
  if( FD_UNLIKELY( dcid->len != FD_SLOW_CID_SZ ) ) return NULL;
  return fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, FD_LOAD( ulong, dcid->buf ) );
}

/* votor_quic_hs_rx_finish handles the result rc of processing an Initial
   or Handshake packet. */

static fd_slow_conn_t *
votor_quic_hs_rx_finish( fd_votor_tile_t *        ctx,
                         votor_quic_ep_t *        ep,
                         fd_slow_conn_t *         conn,
                         int                      rc,
                         fd_slow_rx_err_t const * err,
                         long                     now ) {
  if( FD_UNLIKELY( rc == FD_SLOW_RX_CLOSED ) ) {
    votor_quic_count_closing( ep, conn );
  } else if( FD_UNLIKELY( rc != FD_SLOW_RX_OK ) ) {
    votor_quic_rx_err( ctx, ep, conn, rc, err, now );
    return NULL;
  }
  return conn;
}

/* votor_quic_rx_retry processes a Retry packet from a server. */

static fd_slow_conn_t *
votor_quic_rx_retry( votor_quic_ep_t *          ep,
                     fd_slow_qos_slot_t const * sl,
                     uchar const *              pkt,
                     ulong                      pkt_sz ) {
  fd_slow_long_pkt_t rpkt;
  if( FD_UNLIKELY( !fd_slow_parse_retry( &rpkt, pkt, pkt_sz ) ) ) return NULL;
  fd_slow_conn_t * conn = votor_quic_conn_query( ep, &rpkt.dcid );
  if( FD_UNLIKELY( !conn ) ) return NULL;
  fd_slow_hs_t * hs = votor_quic_conn_hs( ep, conn );
  if( FD_UNLIKELY( !hs || !votor_quic_conn_check_src( ep, conn, sl->src_ip4, sl->src_port ) ) ) return NULL;

  int rc = fd_slow_hs_rx_client_retry( conn, hs, pkt, pkt_sz, ep->inflight_pool );
  if( FD_UNLIKELY( rc ) ) {
    if( rc < 0 ) FD_MCNT_INC( VOTOR, CLIENT_CONN_RETRY_REJECTED, 1UL );
    return NULL;
  }
  return conn;
}

/* votor_quic_rx_hs_pkt processes a Handshake packet. */

static fd_slow_conn_t *
votor_quic_rx_hs_pkt( fd_votor_tile_t *          ctx,
                      votor_quic_ep_t *          ep,
                      fd_slow_qos_slot_t const * sl,
                      uchar *                    pkt,
                      ulong                      pkt_sz,
                      long                       now ) {
  fd_slow_long_pkt_t hpkt;
  if( FD_UNLIKELY( !fd_slow_parse_handshake( &hpkt, pkt, pkt_sz ) ) ) {
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_DROPPED_HEADER_INVALID ),
                            MIDX( COUNTER, VOTOR, SERVER_PKT_DROPPED_HEADER_INVALID ), 1UL );
    return NULL;
  }
  fd_slow_conn_t * conn = votor_quic_conn_query( ep, &hpkt.dcid );
  if( FD_UNLIKELY( !conn ) ) {
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_DROPPED_NO_CONN ),
                            MIDX( COUNTER, VOTOR, SERVER_PKT_DROPPED_NO_CONN ), 1UL );
    return NULL;
  }
  fd_slow_hs_t * hs = votor_quic_conn_hs( ep, conn );
  if( FD_UNLIKELY( !hs ) ) {
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_DROPPED_NO_KEY ),
                            MIDX( COUNTER, VOTOR, SERVER_PKT_DROPPED_NO_KEY ), 1UL );
    return NULL;
  }
  if( FD_UNLIKELY( !votor_quic_conn_check_src( ep, conn, sl->src_ip4, sl->src_port ) ) ) return NULL;

  int              was_validated = (int)hs->addr_validated;
  fd_slow_rx_err_t err           = {0};
  int              rc            = fd_slow_hs_rx_handshake( conn, hs, &hpkt, pkt,
                                                            ep->inflight_pool, now, &err );
  if( ep->is_server && !was_validated && hs->addr_validated ) {
    fd_slow_ip_guard_mark_verified( ep->ip_guard, conn->hs_idx, now );
  }
  return votor_quic_hs_rx_finish( ctx, ep, conn, rc, &err, now );
}

/* votor_quic_initial_conn returns the conn that an Initial packet
   belongs to, or NULL.  Clients that did not learn our CID yet are found
   by their original DCID. */

static fd_slow_conn_t *
votor_quic_initial_conn( votor_quic_ep_t *          ep,
                         fd_slow_qos_slot_t const * sl,
                         fd_slow_long_pkt_t const * ipkt ) {
  fd_slow_conn_t * conn = votor_quic_conn_query( ep, &ipkt->dcid );
  if( conn || !ep->is_server ) return conn;
  fd_slow_odcid_key_t  key = fd_slow_odcid_key( sl->src_ip4, sl->src_port, ipkt->dcid.buf, ipkt->dcid.len );
  fd_slow_hs_t const * hs  = fd_slow_odcid_map_ele_query_const( ep->odcid_map, &key, NULL, ep->hs_pool );
  return hs ? &ep->conn_pool[ hs->conn_idx ] : NULL;
}

/* votor_quic_rx_initial_existing processes an Initial packet that
   belongs to conn. */

static fd_slow_conn_t *
votor_quic_rx_initial_existing( fd_votor_tile_t *          ctx,
                                votor_quic_ep_t *          ep,
                                fd_slow_qos_slot_t const * sl,
                                fd_slow_conn_t *           conn,
                                fd_slow_long_pkt_t const * ipkt,
                                uchar *                    pkt,
                                ulong *                    dgram_credit,
                                long                       now ) {
  if( FD_UNLIKELY( !votor_quic_conn_check_src( ep, conn, sl->src_ip4, sl->src_port ) ) ) return NULL;
  fd_slow_hs_t * hs = votor_quic_conn_hs( ep, conn );
  if( FD_UNLIKELY( !hs ) ) {
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_DROPPED_NO_KEY ),
                            MIDX( COUNTER, VOTOR, SERVER_PKT_DROPPED_NO_KEY ), 1UL );
    return NULL;
  }

  fd_slow_rx_err_t err = {0};
  int              rc  = fd_slow_hs_rx_initial( conn, hs, ipkt, pkt, dgram_credit,
                                                ep->inflight_pool, now, &err );
  return votor_quic_hs_rx_finish( ctx, ep, conn, rc, &err, now );
}

/* votor_quic_retry_token_check validates the Retry token of an Initial
   packet.  Returns 1 and sets *odcid to the DCID that the client chose
   originally, or counts a rejection and returns 0. */

static int
votor_quic_retry_token_check( votor_quic_ep_t *          ep,
                              fd_slow_qos_slot_t const * sl,
                              fd_slow_long_pkt_t const * ipkt,
                              uchar const *              pkt,
                              fd_slow_cid_t *            odcid,
                              long                       now ) {
  int rc = FD_SLOW_RETRY_ERR_INVALID;
  if( FD_LIKELY( ipkt->dcid.len == FD_SLOW_CID_SZ ) ) {
    fd_slow_retry_bind_t bind = {
      .ip4   = sl->src_ip4,
      .port  = sl->src_port,
      .rscid = FD_LOAD( ulong, ipkt->dcid.buf ),
    };
    rc = fd_slow_retry_token_check( ep->retry, pkt + ipkt->token_off, ipkt->token_len, &bind, now,
                                    QUIC_RETRY_TTL_NS, odcid );
  }
  if( FD_LIKELY( rc == FD_SLOW_RETRY_OK ) ) return 1;
  FD_MCNT_INC( VOTOR, SERVER_CONN_RETRY_REJECTED, 1UL );
  if( rc == FD_SLOW_RETRY_ERR_EXPIRED ) FD_MCNT_INC( VOTOR, SERVER_CONN_RETRY_EXPIRED_REJECTED, 1UL );
  return 0;
}

/* votor_quic_retry_send answers an Initial packet with a stateless
   Retry. */

static void
votor_quic_retry_send( fd_votor_tile_t *          ctx,
                       votor_quic_ep_t *          ep,
                       fd_slow_qos_slot_t const * sl,
                       fd_slow_long_pkt_t const * ipkt,
                       long                       now ) {
  uchar * buf = votor_quic_tx_buf( ctx, ep );
  if( FD_UNLIKELY( !buf ) ) return;

  ulong rscid = fd_chacha_rng_ulong( ep->rng );
  if( FD_UNLIKELY( !rscid ) ) rscid = 1UL;
  fd_slow_retry_bind_t bind = { .ip4 = sl->src_ip4, .port = sl->src_port, .rscid = rscid };
  uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
  ulong tok_sz = fd_slow_retry_token_mint( ep->retry, tok, &bind, ipkt->dcid.buf, ipkt->dcid.len, now,
                                           QUIC_RETRY_TTL_NS );
  if( FD_UNLIKELY( !tok_sz ) ) return;
  ulong sz = fd_slow_enc_retry_pkt( buf, FD_SLOW_UDP_PAYLOAD_MAX, ipkt, (uchar const *)&rscid, sizeof(rscid),
                                    tok, tok_sz );
  if( FD_UNLIKELY( !sz ) ) return;
  votor_quic_tx_publish( ctx, ep, sl->src_ip4, sl->src_port, sl->dst_ip4, sl->dst_port, sz );
}

/* votor_quic_admission_check returns 1 if a new client at src_ip4 can
   get a conn.  Sets *hs_victim to the handshake slot to evict for it, or
   to FD_SLOW_IP_GUARD_IDX_NULL.  Otherwise, counts a drop and returns 0. */

static int
votor_quic_admission_check( votor_quic_ep_t * ep,
                            uint              src_ip4,
                            int               validated,
                            uint *            hs_victim,
                            long              now ) {
  *hs_victim = FD_SLOW_IP_GUARD_IDX_NULL;
  int rc = fd_slow_ip_guard_evict_victim( ep->ip_guard, src_ip4, validated, now, hs_victim );
  if( FD_UNLIKELY( rc < 0 ) ) {
    if( rc == FD_SLOW_IP_GUARD_ERR_POOL_FULL ) FD_MCNT_INC( VOTOR, SERVER_HANDSHAKE_DROPPED_POOL_FULL,  1UL );
    else                                       FD_MCNT_INC( VOTOR, SERVER_HANDSHAKE_DROPPED_PEER_LIMIT, 1UL );
    return 0;
  }
  if( FD_UNLIKELY( !ep->conn_free_cnt && *hs_victim == FD_SLOW_IP_GUARD_IDX_NULL ) ) {
    FD_MCNT_INC( VOTOR, SERVER_CONN_NO_SLOT_REJECTED, 1UL );
    return 0;
  }
  return 1;
}

/* votor_quic_admit_initial_conn creates a conn for the first Initial
   packet of a client.  odcid is only used if the packet has a valid
   token. */

static fd_slow_conn_t *
votor_quic_admit_initial_conn( fd_votor_tile_t *          ctx,
                               votor_quic_ep_t *          ep,
                               fd_slow_qos_slot_t const * sl,
                               fd_slow_long_pkt_t const * ipkt,
                               fd_slow_cid_t const *      odcid,
                               uchar *                    pkt,
                               ulong *                    dgram_credit,
                               long                       now ) {
  int  validated = !!ipkt->token_len;
  uint hs_victim;
  if( FD_UNLIKELY( !votor_quic_admission_check( ep, sl->src_ip4, validated, &hs_victim, now ) ) ) return NULL;

  /* Evict nothing before the packet is known to be good */
  fd_slow_rx_pkt_t hs_pkt;
  if( FD_UNLIKELY( !fd_slow_hs_server_trial_initial( ipkt, pkt, &hs_pkt ) ) ) {
    FD_MCNT_INC( VOTOR, SERVER_PKT_DROPPED_DECRYPT_FAILED, 1UL );
    return NULL;
  }

  if( hs_victim != FD_SLOW_IP_GUARD_IDX_NULL ) {
    FD_MCNT_INC( VOTOR, SERVER_HANDSHAKE_DROPPED_EVICTED, 1UL );
    votor_quic_finalize_conn( ctx, ep, &ep->conn_pool[ ep->hs_pool[ hs_victim ].conn_idx ] );
  }
  fd_slow_conn_t * conn = votor_quic_conn_alloc( ep, sl->src_ip4, sl->src_port,
                                                 sl->dst_ip4, sl->dst_port, now );
  if( FD_UNLIKELY( !conn ) ) return NULL;

  /* The guard has room now that the victim is gone */
  uint hs_idx;
  int  guard_rc = fd_slow_ip_guard_admit( ep->ip_guard, sl->src_ip4, validated, now, &hs_idx, NULL );
  FD_TEST( guard_rc==FD_SLOW_IP_GUARD_OK );
  fd_slow_hs_t * hs = votor_quic_attach_hs( ep, conn, hs_idx );
  if( FD_UNLIKELY( fd_slow_hs_server_init( conn, hs, ep->tls, ipkt, validated ? odcid : NULL,
                                           (ulong)sl->sz, QUIC_ACK_DELAY_NS, now ) < 0 ) ) {
    votor_quic_finalize_conn( ctx, ep, conn );
    return NULL;
  }
  fd_slow_odcid_map_ele_insert( ep->odcid_map, hs, ep->hs_pool );

  FD_MCNT_INC( VOTOR, SERVER_CONN_CREATED, 1UL );
  /* Spend the token only now, so that the client can retry with it if
     admission fails */
  if( validated ) fd_slow_retry_token_commit( ep->retry, pkt + ipkt->token_off );
  *dgram_credit = 0UL;

  fd_slow_rx_err_t err = {0};
  int              rc  = fd_slow_hs_rx_frames( conn, hs, FD_SLOW_ENC_INITIAL, &hs_pkt,
                                               ep->inflight_pool, now, &err );
  return votor_quic_hs_rx_finish( ctx, ep, conn, rc, &err, now );
}

/* votor_quic_rx_initial processes an Initial packet.  Sets *done to 1 if
   the rest of the datagram should be ignored. */

static fd_slow_conn_t *
votor_quic_rx_initial( fd_votor_tile_t *          ctx,
                       votor_quic_ep_t *          ep,
                       fd_slow_qos_slot_t const * sl,
                       uchar *                    pkt,
                       ulong                      pkt_sz,
                       ulong *                    dgram_credit,
                       int *                      done,
                       long                       now ) {
  fd_slow_long_pkt_t ipkt;
  if( FD_UNLIKELY( !fd_slow_parse_initial( &ipkt, pkt, pkt_sz ) ) ) {
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_DROPPED_HEADER_INVALID ),
                            MIDX( COUNTER, VOTOR, SERVER_PKT_DROPPED_HEADER_INVALID ), 1UL );
    return NULL;
  }
  fd_slow_conn_t * conn = votor_quic_initial_conn( ep, sl, &ipkt );
  if( conn ) return votor_quic_rx_initial_existing( ctx, ep, sl, conn, &ipkt, pkt, dgram_credit, now );

  if( FD_UNLIKELY( !ep->is_server ) ) {
    FD_MCNT_INC( VOTOR, CLIENT_PKT_DROPPED_NO_CONN, 1UL );
    return NULL;
  }
  if( FD_UNLIKELY( sl->sz < FD_SLOW_MTU_MIN ) ) {
    FD_MCNT_INC( VOTOR, SERVER_PKT_DROPPED_UNDERSIZE, 1UL );
    return NULL;
  }

  fd_slow_cid_t odcid = {0};
  if( ipkt.token_len ) {
    if( FD_UNLIKELY( !votor_quic_retry_token_check( ep, sl, &ipkt, pkt, &odcid, now ) ) ) {
      *done = 1;
      return NULL;
    }
  } else if( ep->retry_enabled ) {
    votor_quic_retry_send( ctx, ep, sl, &ipkt, now );
    *done = 1;
    return NULL;
  }
  return votor_quic_admit_initial_conn( ctx, ep, sl, &ipkt, &odcid, pkt, dgram_credit, now );
}

/* votor_quic_process_lh_dgram processes a queued datagram. */

static void
votor_quic_process_lh_dgram( fd_votor_tile_t *          ctx,
                             votor_quic_ep_t *          ep,
                             fd_slow_qos_slot_t const * sl,
                             long                       now ) {
  uchar buf[ FD_SLOW_QOS_SLOT_MTU ];
  fd_memcpy( buf, sl->buf, (ulong)sl->sz );
  fd_slow_coalesce_t cit;
  fd_slow_coalesce_init( &cit, buf, (ulong)sl->sz, FD_SLOW_CID_SZ );

  ulong            dgram_credit = (ulong)sl->sz; /* 0 once credited to an anti-amplification budget */
  fd_slow_conn_t * flush_conn   = NULL;          /* all packets share a DCID, and thus a conn */
  int              done         = 0;
  ulong            pkt_off      = 0UL;
  ulong            pkt_sz       = 0UL;
  uint             ptype        = 0U;
  int              cres         = 0;
  while( !done && (cres = fd_slow_coalesce_next( &cit, &pkt_off, &pkt_sz, &ptype )) > 0 ) {
    uchar *          pkt  = buf + pkt_off;
    fd_slow_conn_t * conn = NULL;
    switch( ptype ) {
    case FD_SLOW_PKT_INITIAL:
      /* Drop Initial packets coalesced behind a Handshake packet so they
         cannot bypass the Initial queue. */
      if( FD_UNLIKELY( ep->is_server && sl->tier != FD_SLOW_QOS_TIER_INITIAL ) ) {
        FD_MCNT_INC( VOTOR, SERVER_PKT_DROPPED_HEADER_INVALID, 1UL );
        break;
      }
      conn = votor_quic_rx_initial( ctx, ep, sl, pkt, pkt_sz, &dgram_credit, &done, now );
      break;
    case FD_SLOW_PKT_HANDSHAKE:
      conn = votor_quic_rx_hs_pkt( ctx, ep, sl, pkt, pkt_sz, now );
      break;
    case FD_SLOW_PKT_RETRY:
      if( !ep->is_server ) conn = votor_quic_rx_retry( ep, sl, pkt, pkt_sz );
      break;
    case FD_SLOW_PKT_ONE_RTT:
      /* Finish the handshake before accepting data */
      if( flush_conn ) votor_quic_conn_flush( ctx, ep, flush_conn, now );
      flush_conn = NULL;
      votor_quic_rx_1rtt( ctx, ep, fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, FD_LOAD( ulong, pkt + 1UL ) ),
                          sl->src_ip4, sl->src_port, pkt, pkt_sz, now );
      break;
    }
    if( conn ) flush_conn = conn;
  }

  if( flush_conn ) votor_quic_conn_flush( ctx, ep, flush_conn, now );
  if( FD_UNLIKELY( cres < 0 ) ) {
    votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_PKT_DROPPED_HEADER_INVALID ),
                            MIDX( COUNTER, VOTOR, SERVER_PKT_DROPPED_HEADER_INVALID ), 1UL );
  }
}

/* Service ************************************************************/

uint
votor_quic_ep_rx_pkt( fd_votor_tile_t * ctx,
                      votor_quic_ep_t * ep,
                      uint              src_ip4,
                      ushort            src_port,
                      uint              dst_ip4,
                      ushort            dst_port,
                      uchar *           buf,
                      ulong             sz,
                      long              now ) {
  uint tier = fd_slow_qos_ingest( ep->qos, src_ip4, src_port, dst_ip4, dst_port, buf, sz, now );
  if( FD_LIKELY( tier == FD_SLOW_QOS_TIER_1RTT ) ) {
    /* Peers may send 1-RTT right behind the Handshake packets that
       complete the handshake.  Queue it behind those to keep the order. */
    fd_slow_conn_t * conn = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, FD_LOAD( ulong, buf + 1UL ) );
    if( FD_UNLIKELY( conn && conn->state == FD_SLOW_CONN_STATE_HANDSHAKING ) ) {
      fd_slow_qos_push( ep->qos, FD_SLOW_QOS_TIER_HANDSHAKE, src_ip4, src_port, dst_ip4, dst_port, buf, sz, now );
      return FD_SLOW_QOS_TIER_HANDSHAKE;
    }
    votor_quic_rx_1rtt( ctx, ep, conn, src_ip4, src_port, buf, sz, now );
  }
  return tier;
}

int
votor_quic_ep_service_lh( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          long              now ) {
  /* Clients need the server's Initial packets to decrypt its Handshake
     packets */
  fd_slow_qos_slot_t const * sl = NULL;
  if( !ep->is_server ) sl = fd_slow_qos_peek_tier( ep->qos, FD_SLOW_QOS_TIER_INITIAL );
  if( !sl            ) sl = fd_slow_qos_peek_lh  ( ep->qos );
  if( !sl            ) return 0;

  votor_quic_process_lh_dgram( ctx, ep, sl, now );
  fd_slow_qos_consume_lh( ep->qos, (uint)sl->tier );
  return 1;
}

uint
votor_quic_ep_service_timers( fd_votor_tile_t * ctx,
                              votor_quic_ep_t * ep,
                              long              now ) {
  if( FD_UNLIKELY( ep->is_server && ( now >= ep->retry->last_rotate_ts + QUIC_RETRY_ROTATE_NS ||
                                      fd_slow_retry_needs_rotate( ep->retry, now ) ) ) ) {
    fd_slow_retry_secret_t secret;
    fd_slow_retry_secret_gen( &secret, ep->rng );
    fd_slow_retry_rotate( ep->retry, &secret, now );
    fd_memzero_explicit( &secret, sizeof(secret) );
  }

  uint               fired = 0U;
  fd_wheel_timer_t * t;
  while( fired < QUIC_TIMER_BUDGET_PER_CALL && (t = fd_wheel_pop_expired( &ep->wheel, now )) != NULL ) {
    fired++;
    fd_slow_conn_t * conn = &ep->conn_pool[ fd_slow_timer_conn_idx( &ep->wheel, t ) ];

    switch( fd_slow_timer_fired( &ep->wheel, conn, t ) ) {
    case FD_SLOW_TIMER_EXPIRE:
      if( now >= conn->expire_deadline ) {
        if( !votor_quic_conn_is_closing( conn ) ) {
          votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_CONN_TIMED_OUT ),
                                  MIDX( COUNTER, VOTOR, SERVER_CONN_TIMED_OUT ), 1UL );
        }
        votor_quic_finalize_conn( ctx, ep, conn );
      } else {
        if( fd_slow_conn_on_keepalive( conn, now ) ) votor_quic_tx_1rtt_ctrl( ctx, ep, conn, now );
        votor_quic_sync_timers( ep, conn );
      }
      break;
    case FD_SLOW_TIMER_ACK:
      votor_quic_tx_1rtt_ctrl( ctx, ep, conn, now );
      votor_quic_sync_timers( ep, conn );
      break;
    case FD_SLOW_TIMER_PTO_LOSS:
      (void)fd_slow_conn_on_pto( conn, votor_quic_conn_hs( ep, conn ), ep->inflight_pool, now );
      if( FD_UNLIKELY( conn->cc.pto_cnt > FD_SLOW_PTO_CNT_MAX ) ) {
        votor_quic_cnt_inc( ep, MIDX( COUNTER, VOTOR, CLIENT_CONN_TIMED_OUT ),
                                MIDX( COUNTER, VOTOR, SERVER_CONN_TIMED_OUT ), 1UL );
        votor_quic_finalize_conn( ctx, ep, conn );
      } else {
        votor_quic_conn_flush( ctx, ep, conn, now );
      }
      break;
    }
  }
  return fired;
}
