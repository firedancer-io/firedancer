#include "fd_votor_quic_private.h"
#include "../../waltz/slow/fd_slow_tx.h"
#include "../../util/rng/fd_rng.h"

/* O(1) integer token bucket advancing rl->ts strictly in whole
   ns_per_token quanta so tight polling preserves sub-quantum elapsed
   time.  Must only be called post-AEAD. */

static inline int
votor_rx_rl_take( votor_rx_rl_t * rl,
                  uint            burst,
                  long            ns_per_token,
                  long            now ) {
  if( FD_LIKELY( now > rl->ts ) ) {
    ulong elapsed = (ulong)now - (ulong)rl->ts;
    ulong add     = elapsed / (ulong)ns_per_token;
    if( add ) {
      ulong avail = (ulong)rl->tokens + add;
      if( avail >= (ulong)burst ) {
        rl->tokens = burst;
        rl->ts     = now;
      } else {
        rl->tokens = (uint)avail;
        rl->ts     = (long)( (ulong)rl->ts + add * (ulong)ns_per_token );
      }
    }
  } else if( FD_UNLIKELY( now < rl->ts ) ) {
    rl->ts = now;
  }
  if( FD_UNLIKELY( !rl->tokens ) ) return 0;
  rl->tokens--;
  return 1;
}

FD_FN_CONST ulong
votor_quic_ep_align( void ) {
  ulong a = alignof(votor_quic_ep_t);
  if( alignof(fd_slow_conn_t)       > a ) a = alignof(fd_slow_conn_t);
  if( alignof(fd_slow_hs_t)         > a ) a = alignof(fd_slow_hs_t);
  if( fd_slow_inflight_pool_align() > a ) a = fd_slow_inflight_pool_align();
  if( fd_slow_odcid_map_align()     > a ) a = fd_slow_odcid_map_align();
  if( fd_slow_ip_guard_align()      > a ) a = fd_slow_ip_guard_align();
  if( fd_slow_qos_align()           > a ) a = fd_slow_qos_align();
  return a;
}

FD_FN_PURE ulong
votor_quic_ep_footprint( votor_quic_limits_t const * lim,
                         int                         is_server ) {
  uint cid_b = fd_uint_max( fd_uint_pow2_up( lim->conn_cnt * 2U ), 8U );
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(votor_quic_ep_t),       sizeof(votor_quic_ep_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_conn_t),        (ulong)lim->conn_cnt * sizeof(fd_slow_conn_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_hs_t),          (ulong)lim->handshake_cnt * sizeof(fd_slow_hs_t) );
  l = FD_LAYOUT_APPEND( l, fd_slow_inflight_pool_align(),  fd_slow_inflight_pool_footprint( lim->inflight_page_cnt ) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_wheel_timer_t),      (ulong)lim->conn_cnt * FD_SLOW_TIMER_PER_CONN * sizeof(fd_wheel_timer_t) );
  l = FD_LAYOUT_APPEND( l, alignof(votor_conn_meta_t),     (ulong)lim->conn_cnt * sizeof(votor_conn_meta_t) );
  l = FD_LAYOUT_APPEND( l, alignof(fd_slow_cid_entry_t),   (ulong)cid_b * sizeof(fd_slow_cid_entry_t) );
  if( is_server ) {
    ulong odcid_max = fd_slow_odcid_map_ele_max_est( lim->handshake_cnt );
    l = FD_LAYOUT_APPEND( l, fd_slow_odcid_map_align(),    fd_slow_odcid_map_footprint( odcid_max ) );
    l = FD_LAYOUT_APPEND( l, fd_slow_ip_guard_align(),     fd_slow_ip_guard_footprint( lim->handshake_cnt ) );
  }
  l = FD_LAYOUT_APPEND( l, fd_slow_qos_align(),            fd_slow_qos_footprint( lim->rx_hs_ring_cnt, lim->rx_init_ring_cnt ) );
  return FD_LAYOUT_FINI( l, votor_quic_ep_align() );
}

votor_quic_ep_t *
votor_quic_ep_init( void *                      mem,
                    votor_quic_limits_t const * lim,
                    int                         is_server,
                    int                         retry_enabled,
                    fd_tls_sign_t               signer,
                    uchar const                 identity_pubkey[ 32 ],
                    uchar const *               opt_seed,
                    int                         tx_discard,
                    long                        now ) {
  ulong fp = votor_quic_ep_footprint( lim, is_server );
  fd_memset( mem, 0, fp );

  uint  cid_b     = fd_uint_max( fd_uint_pow2_up( lim->conn_cnt * 2U ), 8U );
  ulong odcid_max = is_server ? fd_slow_odcid_map_ele_max_est( lim->handshake_cnt ) : 0UL;

  FD_SCRATCH_ALLOC_INIT( l, mem );
  votor_quic_ep_t * ep   = (votor_quic_ep_t *)   FD_SCRATCH_ALLOC_APPEND( l, alignof(votor_quic_ep_t),      sizeof(votor_quic_ep_t) );
  ep->conn_pool          = (fd_slow_conn_t *)    FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_conn_t),       (ulong)lim->conn_cnt * sizeof(fd_slow_conn_t) );
  ep->hs_pool            = (fd_slow_hs_t *)      FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_hs_t),         (ulong)lim->handshake_cnt * sizeof(fd_slow_hs_t) );
  void * inf_mem         =                       FD_SCRATCH_ALLOC_APPEND( l, fd_slow_inflight_pool_align(), fd_slow_inflight_pool_footprint( lim->inflight_page_cnt ) );
  ep->timer_pool         = (fd_wheel_timer_t *)  FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_wheel_timer_t),     (ulong)lim->conn_cnt * FD_SLOW_TIMER_PER_CONN * sizeof(fd_wheel_timer_t) );
  ep->meta_pool          = (votor_conn_meta_t *)    FD_SCRATCH_ALLOC_APPEND( l, alignof(votor_conn_meta_t),   (ulong)lim->conn_cnt * sizeof(votor_conn_meta_t) );
  fd_slow_cid_entry_t * cid_tbl = (fd_slow_cid_entry_t *)FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_slow_cid_entry_t), (ulong)cid_b * sizeof(fd_slow_cid_entry_t) );
  void * odcid_mem       = NULL;
  void * ipg_mem         = NULL;
  if( is_server ) {
    odcid_mem            =                       FD_SCRATCH_ALLOC_APPEND( l, fd_slow_odcid_map_align(),     fd_slow_odcid_map_footprint( odcid_max ) );
    ipg_mem              =                       FD_SCRATCH_ALLOC_APPEND( l, fd_slow_ip_guard_align(),      fd_slow_ip_guard_footprint( lim->handshake_cnt ) );
  }
  void * qos_mem         =                       FD_SCRATCH_ALLOC_APPEND( l, fd_slow_qos_align(),           fd_slow_qos_footprint( lim->rx_hs_ring_cnt, lim->rx_init_ring_cnt ) );
  FD_TEST( FD_SCRATCH_ALLOC_FINI( l, votor_quic_ep_align() ) <= (ulong)mem + fp );

  ep->limits                  = *lim;
  ep->is_server               = (uint)(!!is_server) & 1U;
  ep->retry_enabled           = (uint)(!!(is_server && retry_enabled)) & 1U;
  ep->has_client_cert         = (uint)(!is_server) & 1U;
  ep->req_client_cert         = (uint)(!!is_server) & 1U;
  ep->tx_discard              = (uint)(!!tx_discard) & 1U;
  ep->idle_timeout_ns         = QUIC_IDLE_TIMEOUT_NS;
  ep->keepalive_ns            = is_server ? 0L : QUIC_CLIENT_KEEPALIVE_NS;
  ep->ack_delay_ns            = 2L*1000L*1000L;
  ep->retry_ttl_ns            = 30L*1000L*1000L*1000L;
  ep->retry_rotate_ns         = 60L*1000L*1000L*1000L;
  ep->hs_ttl_ns               = FD_SLOW_IP_GUARD_DEFAULT_HS_TTL_NS;
  ep->per_ip_evict_min_age_ns = FD_SLOW_IP_GUARD_DEFAULT_IP_EVICT_NS;
  ep->unverified_ttl_ns       = FD_SLOW_IP_GUARD_DEFAULT_UNVAL_TTL_NS;
  ep->max_dgram_frame_sz      = is_server ? 1280UL : 0UL;
  ep->max_long_hdr_per_tick   = 64UL;
  ep->timer_budget_per_tick   = 64U;
  fd_memcpy( ep->identity_pubkey, identity_pubkey, 32UL );

  uchar seed[ 32 ];
  if( opt_seed ) fd_memcpy( seed, opt_seed, 32UL );
  else           FD_TEST( fd_rng_secure( seed, sizeof(seed) ) );
  FD_TEST( fd_chacha_rng_join( fd_chacha_rng_new( ep->rng, FD_CHACHA_RNG_MODE_SHIFT ) ) == ep->rng );
  fd_chacha_rng_init( ep->rng, seed, FD_CHACHA_RNG_ALGO_CHACHA20 );
  fd_memzero_explicit( seed, sizeof(seed) );

  uchar alpn[ 32 ];
  ulong alpn_sz = fd_slow_alpn_from_cstr( alpn, sizeof(alpn), "alpenglow-v1" );
  FD_TEST( alpn_sz==13UL );
  fd_slow_tls_cfg_t tcfg;
  fd_memset( &tcfg, 0, sizeof(tcfg) );
  tcfg.rng             = ep->rng;
  tcfg.signer          = signer;
  fd_memcpy( tcfg.cert_public_key, identity_pubkey, 32UL );
  tcfg.alpn            = alpn;
  tcfg.alpn_sz         = alpn_sz;
  tcfg.has_cert        = (ep->is_server || ep->has_client_cert) ? 1U : 0U;
  tcfg.req_client_cert = (ep->is_server && ep->req_client_cert) ? 1U : 0U;
  FD_TEST( fd_slow_tls_init( ep->tls, &tcfg ) == ep->tls );

  if( is_server ) {
    uchar rsec[ FD_SLOW_RETRY_SECRET_SZ ], riv[ FD_SLOW_RETRY_IV_SZ ];
    for( ulong i=0UL; i<sizeof(rsec); i++ ) rsec[ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
    for( ulong i=0UL; i<sizeof(riv);  i++ ) riv [ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
    uint  r_nonce = (uint)fd_chacha_rng_ulong( ep->rng );
    ulong r_bk0   = fd_chacha_rng_ulong( ep->rng );
    ulong r_bk1   = fd_chacha_rng_ulong( ep->rng );
    FD_TEST( fd_slow_retry_init( ep->retry, rsec, riv, r_nonce, r_bk0, r_bk1 ) == ep->retry );
    fd_memzero_explicit( rsec, sizeof(rsec) );
    fd_memzero_explicit( riv,  sizeof(riv)  );
    ep->last_retry_rotate_ts = now;
  }

  FD_TEST( fd_wheel_new( &ep->wheel, ep->timer_pool, now ) == &ep->wheel );
  ep->inflight_pool = fd_slow_inflight_pool_join( fd_slow_inflight_pool_new( inf_mem, lim->inflight_page_cnt ) );
  FD_TEST( ep->inflight_pool != NULL );

  fd_slow_cid_map_init( &ep->cid_map, cid_tbl, cid_b, ep->rng );

  if( is_server ) {
    ulong od_seed = fd_chacha_rng_ulong( ep->rng );
    FD_TEST( fd_slow_odcid_map_init( &ep->odcid_map, odcid_mem, odcid_max,
                                     fd_slow_odcid_map_probe_max_default( odcid_max ),
                                     od_seed ) == &ep->odcid_map );

    fd_slow_ip_guard_cfg_t ipg_cfg = {
      .max_hs                  = lim->handshake_cnt,
      .max_hs_per_ip           = lim->max_hs_per_ip,
      .max_hs_per_slash24      = lim->max_hs_per_slash24,
      .per_ip_evict_min_age_ns = ep->per_ip_evict_min_age_ns,
      .unverified_ttl_ns       = ep->unverified_ttl_ns,
      .hs_ttl_ns               = ep->hs_ttl_ns
    };
    ulong ipg_k0 = fd_chacha_rng_ulong( ep->rng ), ipg_k1 = fd_chacha_rng_ulong( ep->rng );
    ep->ip_guard = fd_slow_ip_guard_new( ipg_mem, &ipg_cfg, ipg_k0, ipg_k1 );
    FD_TEST( ep->ip_guard != NULL );
  }

  ep->qos = fd_slow_qos_new( qos_mem, lim->rx_hs_ring_cnt, lim->rx_init_ring_cnt,
                             ep->max_long_hdr_per_tick, is_server );
  FD_TEST( ep->qos != NULL );

  ep->conn_free_head = 0U;
  ep->conn_free_cnt  = lim->conn_cnt;
  ep->lru_head       = FD_SLOW_IDX_NULL;
  ep->lru_tail       = FD_SLOW_IDX_NULL;
  ep->lru_cnt        = 0U;
  for( uint i=0U; i<lim->conn_cnt; i++ ) {
    ep->conn_pool[ i ].conn_idx  = i;
    ep->conn_pool[ i ].hs_idx    = FD_SLOW_IDX_NULL;
    ep->conn_pool[ i ].state     = FD_SLOW_CONN_STATE_INVALID;
    ep->conn_pool[ i ].free_next = (i + 1U < lim->conn_cnt) ? (i + 1U) : FD_SLOW_IDX_NULL;
    ep->meta_pool[ i ].lru_prev  = FD_SLOW_IDX_NULL;
    ep->meta_pool[ i ].lru_next  = FD_SLOW_IDX_NULL;
    ep->meta_pool[ i ].in_lru    = 0U;
  }

  ep->hs_free_head = 0U;
  for( uint i=0U; i<lim->handshake_cnt; i++ ) {
    ep->hs_pool[ i ].hs_idx    = i;
    ep->hs_pool[ i ].conn_idx  = FD_SLOW_IDX_NULL;
    ep->hs_pool[ i ].active    = 0U;
    ep->hs_pool[ i ].free_next = (i + 1U < lim->handshake_cnt) ? (i + 1U) : FD_SLOW_IDX_NULL;
  }

  return ep;
}

/* O(1) intrusive LRU cache list for established connections */

static inline void
votor_quic_lru_remove( votor_quic_ep_t * ep,
                       uint              idx ) {
  votor_conn_meta_t * meta = &ep->meta_pool[ idx ];
  if( !meta->in_lru ) return;
  uint prev = meta->lru_prev;
  uint next = meta->lru_next;
  if( prev != FD_SLOW_IDX_NULL ) ep->meta_pool[ prev ].lru_next = next;
  else                           ep->lru_head = next;
  if( next != FD_SLOW_IDX_NULL ) ep->meta_pool[ next ].lru_prev = prev;
  else                           ep->lru_tail = prev;
  meta->lru_prev = FD_SLOW_IDX_NULL;
  meta->lru_next = FD_SLOW_IDX_NULL;
  meta->in_lru   = 0U;
  ep->lru_cnt--;
}

static inline void
votor_quic_lru_touch( votor_quic_ep_t *      ep,
                      fd_slow_conn_t const * conn ) {
  if( FD_UNLIKELY( !ep->is_server || ep->req_client_cert ||
                   conn->state != FD_SLOW_CONN_STATE_ACTIVE ||
                   conn->hs_idx != FD_SLOW_IDX_NULL ) ) {
    return;
  }
  uint                idx  = conn->conn_idx;
  votor_conn_meta_t * meta = &ep->meta_pool[ idx ];
  if( meta->in_lru ) {
    if( ep->lru_head == idx ) return;
    votor_quic_lru_remove( ep, idx );
  }
  uint old_head  = ep->lru_head;
  meta->lru_prev = FD_SLOW_IDX_NULL;
  meta->lru_next = old_head;
  if( old_head != FD_SLOW_IDX_NULL ) ep->meta_pool[ old_head ].lru_prev = idx;
  else                               ep->lru_tail = idx;
  ep->lru_head = idx;
  meta->in_lru = 1U;
  ep->lru_cnt++;
}

static inline fd_wheel_timer_t *
votor_quic_timer_slot( votor_quic_ep_t * ep,
                       uint              conn_idx,
                       uint              kind ) {
  return &ep->timer_pool[ (ulong)conn_idx * FD_SLOW_TIMER_PER_CONN + kind ];
}

static void
votor_quic_arm_timer( votor_quic_ep_t * ep,
                      fd_slow_conn_t *  conn,
                      uint              kind,
                      long              deadline ) {
  uint armed = (kind == FD_SLOW_TIMER_PTO_LOSS) ? conn->timer_pto_armed :
               (kind == FD_SLOW_TIMER_ACK)      ? conn->timer_ack_armed :
                                                  conn->timer_idle_armed;
  if( FD_LIKELY( !armed && deadline == LONG_MAX ) ) return;
  fd_wheel_timer_t * t = votor_quic_timer_slot( ep, conn->conn_idx, kind );
  if( armed && deadline != LONG_MAX &&
      (t->deadline == deadline ||
       ((kind == FD_SLOW_TIMER_IDLE || kind == FD_SLOW_TIMER_PTO_LOSS) && t->deadline <= deadline)) ) {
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

static void
votor_quic_disarm_all_timers( votor_quic_ep_t * ep,
                              fd_slow_conn_t *  conn ) {
  votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_PTO_LOSS, LONG_MAX );
  votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_ACK,      LONG_MAX );
  votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_IDLE,     LONG_MAX );
}

static void
votor_quic_sync_timers( votor_quic_ep_t * ep,
                        fd_slow_conn_t *  conn,
                        long              now ) {
  if( conn->state == FD_SLOW_CONN_STATE_INVALID || conn->state == FD_SLOW_CONN_STATE_DEAD ) {
    votor_quic_disarm_all_timers( ep, conn );
    return;
  }
  if( conn->state == FD_SLOW_CONN_STATE_CLOSING || conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
    votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_PTO_LOSS, LONG_MAX );
    votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_ACK,      LONG_MAX );
    votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_IDLE,     conn->drain_deadline );
    return;
  }

  fd_slow_hs_t * hs = (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ep->hs_pool[ conn->hs_idx ] : NULL;

  long idl = fd_slow_conn_next_idle_deadline( conn, hs, ep->hs_ttl_ns );
  votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_IDLE, idl );

  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE ) {
    long adl = (conn->ack_rx.ack_needed == FD_SLOW_ACK_IMMEDIATE) ? now : conn->ack_rx.ack_deadline;
    votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_ACK, adl );
  } else {
    votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_ACK, LONG_MAX );
  }

  long pdl = fd_slow_conn_next_pto_deadline( conn, hs, ep->inflight_pool, now );
  votor_quic_arm_timer( ep, conn, FD_SLOW_TIMER_PTO_LOSS, pdl );
}

static void
votor_quic_release_hs( votor_quic_ep_t * ep,
                       fd_slow_conn_t *  conn,
                       int               skip_ip_guard_release ) {
  if( conn->hs_idx == FD_SLOW_IDX_NULL ) return;
  uint hs_idx = conn->hs_idx;
  fd_slow_hs_t * hs = &ep->hs_pool[ hs_idx ];

  if( ep->is_server ) {
    fd_slow_odcid_map_remove_hs( &ep->odcid_map, conn, hs );
  }
  fd_slow_hs_fini( hs, ep->inflight_pool, &conn->cc );
  conn->hs_idx = FD_SLOW_IDX_NULL;
  if( ep->metrics.hs_active_cnt ) ep->metrics.hs_active_cnt--;

  votor_conn_meta_t * meta = &ep->meta_pool[ conn->conn_idx ];
  if( meta->hs_offlist ) {
    meta->hs_offlist = 0U;
    if( ep->offlist_hs_cnt ) ep->offlist_hs_cnt--;
  }
  if( meta->closing_has_hs ) {
    meta->closing_has_hs = 0U;
    if( ep->metrics.conn_closing_hs_cnt ) ep->metrics.conn_closing_hs_cnt--;
  }

  if( ep->is_server ) {
    if( !skip_ip_guard_release && ep->ip_guard ) {
      fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
    }
  } else {
    hs->free_next    = ep->hs_free_head;
    ep->hs_free_head = hs_idx;
  }
}

static void
votor_quic_mark_closing( votor_quic_ep_t * ep,
                         fd_slow_conn_t *  conn ) {
  votor_conn_meta_t * meta = &ep->meta_pool[ conn->conn_idx ];
  if( !meta->in_closing ) {
    meta->in_closing = 1U;
    ep->metrics.conn_closing_cnt++;
    if( conn->hs_idx != FD_SLOW_IDX_NULL ) {
      meta->closing_has_hs = 1U;
      ep->metrics.conn_closing_hs_cnt++;
    }
    /* Graceful iff CONNECTION_CLOSE carried NO_ERROR (either side) */
    if( conn->close_err_code == 0UL ) ep->metrics.conn_closed_cnt++;
    else                              ep->metrics.conn_aborted_cnt++;
  }
}

void
votor_quic_finalize_conn( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn,
                          int               skip_ip_guard_release ) {
  if( conn->state == FD_SLOW_CONN_STATE_INVALID ) return;
  uint idx = conn->conn_idx;

  votor_quic_lru_remove( ep, idx );
  votor_quic_disarm_all_timers( ep, conn );
  votor_quic_release_hs( ep, conn, skip_ip_guard_release );
  if( ep->meta_pool[ idx ].in_closing ) {
    ep->meta_pool[ idx ].in_closing = 0U;
    if( ep->metrics.conn_closing_cnt ) ep->metrics.conn_closing_cnt--;
  }
  if( conn->in_cid_map ) {
    fd_slow_cid_map_remove( &ep->cid_map, conn->conn_idx, conn->our_cid );
    conn->in_cid_map = 0U;
  }

  if( FD_LIKELY( ctx ) ) {
    if( ep->is_server ) quic_server_conn_final( ctx, conn );
    else                quic_client_conn_final( ctx, conn );
  }
  fd_memset( &ep->meta_pool[ idx ], 0, sizeof(votor_conn_meta_t) );
  ep->meta_pool[ idx ].lru_prev = FD_SLOW_IDX_NULL;
  ep->meta_pool[ idx ].lru_next = FD_SLOW_IDX_NULL;

  fd_slow_conn_fini( conn, ep->inflight_pool );
  conn->free_next    = ep->conn_free_head;
  ep->conn_free_head = idx;
  ep->conn_free_cnt++;
}

void
votor_quic_ep_close_conn( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn,
                          ulong             err_code,
                          int               is_app,
                          long              now ) {
  if( !ep || !conn || conn->state == FD_SLOW_CONN_STATE_INVALID ||
      conn->state == FD_SLOW_CONN_STATE_CLOSING ||
      conn->state == FD_SLOW_CONN_STATE_DRAINING ||
      conn->state == FD_SLOW_CONN_STATE_DEAD ) return;

  fd_slow_hs_t * hs = (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ep->hs_pool[ conn->hs_idx ] : NULL;
  uchar fallback[ FD_SLOW_UDP_PAYLOAD_MAX ];
  ulong buf_max   = FD_SLOW_UDP_PAYLOAD_MAX;
  int   is_dcache = 0;
  uchar * tx_buf  = votor_quic_tx_buf_acquire( ctx, ep, fallback, &buf_max, &is_dcache );
  if( FD_LIKELY( tx_buf ) ) {
    int   amp_blocked = 0;
    ulong sz = fd_slow_tx_conn_close( conn, hs, tx_buf, buf_max, err_code, 0UL, is_app, &amp_blocked );
    if( amp_blocked ) ep->metrics.amplification_blocked_cnt++;
    if( sz ) {
      votor_quic_tx_buf_commit( ctx, ep, conn->peer_ip4, conn->peer_port, conn->self_ip4, conn->self_port, tx_buf, sz, is_dcache );
    }
  }
  votor_quic_lru_remove( ep, conn->conn_idx );
  fd_slow_conn_enter_closing( conn, err_code, is_app, now );
  votor_quic_mark_closing( ep, conn );
  votor_quic_sync_timers( ep, conn, now );
}

static void
votor_quic_tx_1rtt_ctrl( fd_votor_tile_t * ctx,
                         votor_quic_ep_t * ep,
                         fd_slow_conn_t *  conn,
                         long              now ) {
  if( conn->state != FD_SLOW_CONN_STATE_ACTIVE ) return;
  uchar fallback[ FD_SLOW_UDP_PAYLOAD_MAX ];
  ulong buf_max   = FD_SLOW_UDP_PAYLOAD_MAX;
  int   is_dcache = 0;
  uchar * tx_buf  = votor_quic_tx_buf_acquire( ctx, ep, fallback, &buf_max, &is_dcache );
  if( FD_UNLIKELY( !tx_buf ) ) return;

  ulong sz = fd_slow_tx_1rtt_ctrl( conn, tx_buf, buf_max, ep->inflight_pool,
                                   ep->limits.max_inflight_pages_per_conn, now );
  if( sz ) {
    votor_quic_tx_buf_commit( ctx, ep, conn->peer_ip4, conn->peer_port, conn->self_ip4, conn->self_port, tx_buf, sz, is_dcache );
    votor_quic_lru_touch( ep, conn );
  }
}

static void
votor_quic_flush_hs_tx( fd_votor_tile_t * ctx,
                        votor_quic_ep_t * ep,
                        fd_slow_conn_t *  conn,
                        long              now ) {
  if( conn->hs_idx != FD_SLOW_IDX_NULL &&
      (conn->state == FD_SLOW_CONN_STATE_HANDSHAKING || conn->state == FD_SLOW_CONN_STATE_ACTIVE) ) {
    fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
    uchar fallback[ FD_SLOW_UDP_PAYLOAD_MAX ];
    for( uint iter=0U; iter<16U; iter++ ) {
      ulong   buf_max   = FD_SLOW_UDP_PAYLOAD_MAX;
      int     is_dcache = 0;
      uchar * tx_buf    = votor_quic_tx_buf_acquire( ctx, ep, fallback, &buf_max, &is_dcache );
      if( FD_UNLIKELY( !tx_buf ) ) break;
      int   amp_blocked = 0;
      ulong sz = fd_slow_hs_tx_pkt( conn, hs, tx_buf, buf_max,
                                    ep->inflight_pool, ep->limits.max_inflight_pages_per_conn,
                                    now, &amp_blocked );
      if( amp_blocked ) ep->metrics.amplification_blocked_cnt++;
      if( !sz ) break;
      votor_quic_tx_buf_commit( ctx, ep, conn->peer_ip4, conn->peer_port, conn->self_ip4, conn->self_port, tx_buf, sz, is_dcache );
    }
  }

  /* Notify once on handshake completion */
  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && !conn->established_notified ) {
    conn->established_notified = 1U;
    if( FD_LIKELY( ctx ) ) {
      uchar const * pk = conn->has_peer_pubkey ? conn->peer_pubkey : NULL;
      if( ep->is_server ) quic_server_conn_hs_complete( ctx, conn, pk, (int)conn->has_peer_pubkey );
      else                quic_client_conn_hs_complete( ctx, conn, pk, (int)conn->has_peer_pubkey );
    }
  }

  /* Release HS immediately once confirmed and all HS TX is flushed */
  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->hs_confirmed && conn->hs_idx != FD_SLOW_IDX_NULL ) {
    fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
    if( !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_INITIAL ) &&
        !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_HANDSHAKE ) ) {
      votor_quic_release_hs( ep, conn, 0 );
      votor_quic_lru_touch( ep, conn );
    }
  }

  /* Flush HANDSHAKE_DONE or pending 1-RTT control frames */
  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && fd_slow_conn_ctrl_pending( conn ) ) {
    votor_quic_tx_1rtt_ctrl( ctx, ep, conn, now );
  }

  votor_quic_sync_timers( ep, conn, now );
}

/* 1-RTT packet RX directly in-place in caller's tail-padded buffer
   (requires at least FD_SLOW_BUF_PAD readable bytes past buf + sz) with
   post-AEAD per-connection token buckets. */

static void
votor_quic_rx_1rtt( fd_votor_tile_t * ctx,
                    votor_quic_ep_t * ep,
                    uint              src_ip4,
                    ushort            src_port,
                    uchar *           buf,
                    ulong             sz,
                    long              now ) {
  if( FD_UNLIKELY( sz < 1UL + FD_SLOW_CID_SZ + 1UL + FD_SLOW_TAG_SZ ) ) {
    ep->metrics.pkt_undersz_cnt++;
    return;
  }
  if( FD_UNLIKELY( sz > FD_SLOW_UDP_PAYLOAD_MAX ) ) {
    ep->metrics.pkt_oversz_cnt++;
    return;
  }

  ulong dcid = FD_LOAD( ulong, buf + 1UL );
  fd_slow_conn_t * conn = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, dcid );
  if( FD_UNLIKELY( !conn ) ) {
    ep->metrics.pkt_no_conn_cnt[ FD_SLOW_ENC_APP ]++;
    return;
  }

  /* 4-tuple pinning (RFC 9000 disable_active_migration) */
  if( FD_UNLIKELY( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) ) {
    ep->metrics.pkt_wrong_src_cnt++;
    return;
  }

  ulong         pn         = 0UL;
  uchar const * payload    = NULL;
  ulong         payload_sz = 0UL;

  int rc = fd_slow_conn_rx_1rtt( conn, buf, sz, now, &pn, &payload, &payload_sz );
  if( FD_UNLIKELY( rc != FD_SLOW_RX_OK && rc != FD_SLOW_RX_OK_KEY_UPDATE ) ) {
    if( rc == FD_SLOW_RX_DROP_STATE ) {
      if( conn->state == FD_SLOW_CONN_STATE_HANDSHAKING ) ep->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_APP ]++;
    } else if( rc == FD_SLOW_RX_DROP_HDR ) {
      ep->metrics.pkt_quic_hdr_err_cnt++;
    } else if( rc == FD_SLOW_RX_DROP_DUP ) {
      ep->metrics.pkt_dup_cnt++;
    } else if( rc == FD_SLOW_RX_DROP_DECRYPT ) {
      ep->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_APP ]++;
    } else if( rc == FD_SLOW_RX_ERR_KEY_UPDATE ) {
      votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_KEY_UPDATE_ERROR, 0, now );
    } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
      votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0, now );
    } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
      votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
    }
    return;
  }

  /* Debit per-peer RX rate limits strictly post-AEAD so forged packets
     bearing a validator's 8-byte DCID cannot drain its quota.  Applies
     to both quic_server and quic_client conns; falls back to per-conn
     meta only when peer is unavailable. */
  votor_conn_meta_t * meta     = &ep->meta_pool[ conn->conn_idx ];
  votor_rx_rl_t *     pkt_rl   = &meta->pkt_rl;
  votor_rx_rl_t *     dgram_rl = &meta->dgram_rl;
  if( FD_LIKELY( ctx ) ) quic_conn_rx_rl( ctx, conn, &pkt_rl, &dgram_rl, now );
  if( FD_UNLIKELY( !votor_rx_rl_take( pkt_rl, VOTOR_RX_PKT_RL_BURST, VOTOR_RX_PKT_RL_NS_PER_TOKEN, now ) ) ) {
    ep->metrics.pkt_rx_rl_drop_cnt++;
    /* A key update may have armed the previous key discard deadline */
    if( FD_UNLIKELY( conn->has_rx_prev && conn->rx_prev_discard_ts != LONG_MAX ) ) {
      votor_quic_sync_timers( ep, conn, now );
    }
    return;
  }

  fd_slow_frame_iter_t it;
  fd_slow_frame_iter_init( &it, payload, payload_sz, FD_SLOW_ENC_APP, 0U );
  fd_slow_frame_t f;
  int   fr            = 0;
  int   ack_eliciting = 0;
  int   skip_ack      = 0;

  while( (fr = fd_slow_frame_iter_next_padded( &it, &f )) > 0 ) {
    if( fd_slow_frame_is_ack_eliciting( f.type ) ) ack_eliciting = 1;
    if( FD_LIKELY( f.type < 32U ) ) ep->metrics.frame_rx_cnt[ f.type ]++;

    switch( f.type ) {
    case FD_SLOW_FRAME_DATAGRAM: {
      if( FD_UNLIKELY( conn->rx_max_dgram_sz == 0UL || f.dgram.wire_sz > conn->rx_max_dgram_sz ) ) {
        votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
        return;
      }
      ep->metrics.dgram_rx_cnt++;
      if( FD_LIKELY( ep->is_server && ctx ) ) {
        if( FD_UNLIKELY( !votor_rx_rl_take( dgram_rl, VOTOR_RX_DGRAM_RL_BURST, VOTOR_RX_DGRAM_RL_NS_PER_TOKEN, now ) ) ) {
          ep->metrics.dgram_rx_rl_drop_cnt++;
          break;
        }
        quic_server_datagram_rx( ctx, conn, f.dgram.data, f.dgram.sz );
        if( FD_UNLIKELY( conn->state >= FD_SLOW_CONN_STATE_CLOSING ) ) return;
      }
      break;
    }

    case FD_SLOW_FRAME_ACK: {
      if( FD_UNLIKELY( f.ack.largest_acked >= conn->tx_pktnum ) ) {
        votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
        return;
      }
      fd_slow_inflight_ack_res_t ares;
      fd_slow_inflight_ack_res_init( &ares );

      fd_slow_ack_range_iter_t rit;
      fd_slow_ack_range_iter_init( &rit, &f.ack, FD_SLOW_ACK_RANGE_MAX );

      fd_slow_inflight_ack_cursor_t cur;
      fd_slow_inflight_ack_cursor_init( &cur, &conn->inflight );

      ulong lo = 0UL, hi = 0UL;
      while( fd_slow_ack_range_iter_next( &rit, &lo, &hi ) ) {
        if( !ep->is_server && ctx ) {
          quic_client_ack_range( ctx, conn, lo, hi );
        }
        while( fd_slow_inflight_ack_range_pop(
                   &cur, &conn->inflight, ep->inflight_pool,
                   &conn->inflight_page_cnt, lo, hi, &ares, NULL ) ) {}
      }

      fd_slow_conn_ack_finish( conn, &f.ack, &ares, now );
      (void)fd_slow_conn_detect_loss( conn, ep->inflight_pool, now, NULL );
      break;
    }

    case FD_SLOW_FRAME_PADDING:
    case FD_SLOW_FRAME_PING:
      break;

    case FD_SLOW_FRAME_CRYPTO: {
      int  frame_skip = 0;
      uint err = fd_slow_tls_rx_1rtt_crypto( &conn->post_hs, (int)conn->is_server,
                                             f.crypto.off, f.crypto.data, f.crypto.sz, &frame_skip );
      if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) {
        votor_quic_ep_close_conn( ctx, ep, conn, err, 0, now );
        return;
      }
      if( frame_skip ) skip_ack = 1;
      break;
    }

    case FD_SLOW_FRAME_HANDSHAKE_DONE:
      if( FD_UNLIKELY( conn->is_server ) ) {
        votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
        return;
      }
      conn->hs_confirmed = 1U;
      break;

    case FD_SLOW_FRAME_CONN_CLOSE_QUIC:
    case FD_SLOW_FRAME_CONN_CLOSE_APP: {
      int is_app = (f.type == FD_SLOW_FRAME_CONN_CLOSE_APP);
      if( conn->state < FD_SLOW_CONN_STATE_CLOSING ) {
        conn->close_err_code = f.conn_close.err_code;
        conn->close_is_app   = is_app ? 1U : 0U;
        conn->state          = FD_SLOW_CONN_STATE_DRAINING;
        long drain = fd_slow_conn_drain_duration( conn );
        conn->drain_deadline = ( now <= LONG_MAX - drain ) ? ( now + drain ) : LONG_MAX;
        votor_quic_mark_closing( ep, conn );
      }
      votor_quic_lru_remove( ep, conn->conn_idx );
      votor_quic_sync_timers( ep, conn, now );
      return;
    }

    case FD_SLOW_FRAME_STREAM: {
      /* Votor is DATAGRAM-only (rx_max_streams_uni == 0) */
      uint err = fd_slow_conn_rx_stream_check( conn, f.stream.stream_id, f.stream.off, f.stream.sz );
      votor_quic_ep_close_conn( ctx, ep, conn, err ? err : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
      return;
    }

    default: {
      int  frame_skip = 0;
      uint err = fd_slow_conn_rx_ctrl_frame( conn, &f, now, &frame_skip );
      if( FD_UNLIKELY( err != FD_SLOW_ERR_NO_ERROR ) ) {
        votor_quic_ep_close_conn( ctx, ep, conn, err, 0, now );
        return;
      }
      if( frame_skip ) skip_ack = 1;
      break;
    }
    }
  }

  if( FD_UNLIKELY( fr < 0 || it.err ) ) {
    ep->metrics.frame_rx_err_cnt++;
    votor_quic_ep_close_conn( ctx, ep, conn, it.err ? it.err : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
    return;
  }

  if( conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
    votor_quic_lru_remove( ep, conn->conn_idx );
    votor_quic_sync_timers( ep, conn, now );
    return;
  }

  if( !skip_ack ) {
    fd_slow_conn_rx_ack_record( conn, pn, now, ack_eliciting, ep->ack_delay_ns );
  }

  if( !conn->is_server && conn->hs_confirmed && conn->hs_idx != FD_SLOW_IDX_NULL ) {
    votor_quic_release_hs( ep, conn, 0 );
  }
  votor_quic_lru_touch( ep, conn );

  if( fd_slow_conn_ctrl_pending( conn ) ) {
    votor_quic_tx_1rtt_ctrl( ctx, ep, conn, now );
  }

  votor_quic_sync_timers( ep, conn, now );
}

/* Long-Header datagram RX */

struct votor_coalesce_flush {
  fd_slow_conn_t * conn;
  int              flush_tx;
  int              sync_timers;
};

static void
votor_coalesce_flush_run( fd_votor_tile_t *             ctx,
                          votor_quic_ep_t *             ep,
                          struct votor_coalesce_flush * fl,
                          long                          now ) {
  if( !fl->conn ) return;
  fd_slow_conn_t * conn = fl->conn;
  int              ftx  = fl->flush_tx;
  int              st   = fl->sync_timers;
  fl->conn        = NULL;
  fl->flush_tx    = 0;
  fl->sync_timers = 0;
  if( ftx )     votor_quic_flush_hs_tx( ctx, ep, conn, now );
  else if( st ) votor_quic_sync_timers( ep, conn, now );
}

static void
votor_coalesce_flush_mark( fd_votor_tile_t *             ctx,
                           votor_quic_ep_t *             ep,
                           struct votor_coalesce_flush * fl,
                           fd_slow_conn_t *              conn,
                           int                           flush_tx,
                           long                          now ) {
  if( FD_UNLIKELY( fl->conn && fl->conn != conn ) ) {
    votor_coalesce_flush_run( ctx, ep, fl, now );
  }
  fl->conn        = conn;
  fl->sync_timers = 1;
  if( flush_tx ) fl->flush_tx = 1;
}

void
votor_quic_process_lh_dgram( fd_votor_tile_t * ctx,
                             votor_quic_ep_t * ep,
                             uint              src_ip4,
                             ushort            src_port,
                             uint              dst_ip4,
                             ushort            dst_port,
                             uchar const *     dgram,
                             ulong             dgram_sz,
                             long              now ) {
  int                         retry_sent_this_dgram = 0;
  int                         counted_dgram_rx      = 0;
  struct votor_coalesce_flush fl                    = { 0 };
  uchar const *               one_rtt_pkt           = NULL;
  ulong                       one_rtt_sz            = 0UL;

  fd_slow_coalesce_t cit;
  fd_slow_coalesce_init( &cit, dgram, dgram_sz, FD_SLOW_CID_SZ );
  uchar const * pkt    = NULL;
  ulong         pkt_sz = 0UL;
  uint          ptype  = 0U;
  int           cres   = 0;

  while( (cres = fd_slow_coalesce_next( &cit, &pkt, &pkt_sz, &ptype )) > 0 ) {
    if( ptype == FD_SLOW_PKT_ONE_RTT ) {
      one_rtt_pkt = pkt;
      one_rtt_sz  = pkt_sz;
      break;
    }

    if( ptype == FD_SLOW_PKT_RETRY ) {
      if( ep->is_server ) continue;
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
        votor_coalesce_flush_mark( ctx, ep, &fl, conn, 1, now );
      } else if( rrc < 0 ) {
        ep->metrics.conn_err_retry_fail_cnt++;
      }
      continue;
    }

    if( ptype == FD_SLOW_PKT_INITIAL ) {
      fd_slow_initial_pkt_t ipkt;
      if( !fd_slow_parse_initial( &ipkt, pkt, pkt_sz ) ) {
        ep->metrics.pkt_quic_hdr_err_cnt++;
        continue;
      }

      fd_slow_conn_t * conn = NULL;
      if( ipkt.dcid_len == FD_SLOW_CID_SZ ) {
        conn = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, FD_LOAD( ulong, ipkt.dcid ) );
      }
      if( !conn && ep->is_server ) {
        uint cidx = fd_slow_odcid_map_query_idx( &ep->odcid_map, src_ip4, src_port, ipkt.dcid, ipkt.dcid_len );
        if( cidx != FD_SLOW_IDX_NULL ) conn = &ep->conn_pool[ cidx ];
      }

      if( conn ) {
        if( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) {
          ep->metrics.pkt_wrong_src_cnt++;
          continue;
        }
        if( conn->hs_idx == FD_SLOW_IDX_NULL ) {
          ep->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_INITIAL ]++;
          continue;
        }
        fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
        uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
        if( pkt_sz > sizeof(work) ) { ep->metrics.pkt_oversz_cnt++; continue; }
        fd_memcpy( work, pkt, pkt_sz );
        ulong err_code = 0UL, err_ftype = 0UL;
        int rc = fd_slow_hs_rx_initial( conn, hs, &ipkt, work, pkt_sz, dgram_sz,
                                        &counted_dgram_rx, ep->inflight_pool, now,
                                        &err_code, &err_ftype );
        if( rc == FD_SLOW_RX_OK ) {
          votor_coalesce_flush_mark( ctx, ep, &fl, conn, 1, now );
        } else if( rc == FD_SLOW_RX_CLOSED ) {
          votor_quic_mark_closing( ep, conn );
          if( fl.conn == conn ) fl.flush_tx = 0;
          votor_coalesce_flush_mark( ctx, ep, &fl, conn, 0, now );
        } else if( rc == FD_SLOW_RX_DROP_DECRYPT ) {
          ep->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_INITIAL ]++;
        } else if( rc == FD_SLOW_RX_DROP_DUP ) {
          ep->metrics.pkt_dup_cnt++;
        } else if( rc == FD_SLOW_RX_DROP_STATE ) {
          ep->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_INITIAL ]++;
        } else if( rc == FD_SLOW_RX_DROP_HDR ) {
          ep->metrics.pkt_quic_hdr_err_cnt++;
        } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
          if( fl.conn == conn ) { fl.conn = NULL; fl.flush_tx = 0; fl.sync_timers = 0; }
          votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0, now );
        } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
          if( fl.conn == conn ) { fl.conn = NULL; fl.flush_tx = 0; fl.sync_timers = 0; }
          votor_quic_ep_close_conn( ctx, ep, conn, err_code ? err_code : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
        }
        continue;
      }

      if( !ep->is_server ) {
        ep->metrics.pkt_no_conn_cnt[ FD_SLOW_ENC_INITIAL ]++;
        continue;
      }
      if( dgram_sz < FD_SLOW_MTU_MIN ) {
        ep->metrics.pkt_undersz_cnt++;
        continue;
      }

      int           addr_validated = 0;
      uchar         tok_odcid[ FD_SLOW_CID_SZ_MAX ];
      ulong         tok_odcid_len  = 0UL;
      ulong         opt_rscid      = 0UL;
      uchar const * retry_tok      = NULL;
      ulong         retry_tok_len  = 0UL;

      if( ipkt.token_len > 0UL ) {
        if( ipkt.dcid_len != FD_SLOW_CID_SZ ) {
          ep->metrics.conn_err_retry_fail_cnt++;
          break;
        }
        ulong pkt_dcid = FD_LOAD( ulong, ipkt.dcid );
        int trc = fd_slow_retry_token_check(
            ep->retry, pkt + ipkt.token_off, ipkt.token_len,
            src_ip4, src_port, pkt_dcid, now, ep->retry_ttl_ns,
            tok_odcid, &tok_odcid_len, &opt_rscid );
        if( trc == FD_SLOW_RETRY_OK ) {
          addr_validated = 1;
          retry_tok      = pkt + ipkt.token_off;
          retry_tok_len  = ipkt.token_len;
        } else if( trc == FD_SLOW_RETRY_ERR_EXPIRED ) {
          ep->metrics.conn_err_retry_expired_cnt++;
          break;
        } else if( trc == FD_SLOW_RETRY_ERR_REPLAY ) {
          ep->metrics.conn_err_retry_replay_cnt++;
          break;
        } else {
          ep->metrics.conn_err_retry_fail_cnt++;
          break;
        }
      } else if( ep->retry_enabled ||
                 (!ep->req_client_cert && ep->conn_free_head == FD_SLOW_IDX_NULL && ep->lru_tail != FD_SLOW_IDX_NULL) ) {
        if( !retry_sent_this_dgram ) {
          ulong rscid = fd_chacha_rng_ulong( ep->rng );
          if( !rscid ) rscid = 1UL;
          uchar rscid_b[ FD_SLOW_CID_SZ ];
          FD_STORE( ulong, rscid_b, rscid );
          uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
          ulong tsz = fd_slow_retry_token_mint(
              ep->retry, tok, src_ip4, src_port, rscid, ipkt.dcid, ipkt.dcid_len,
              now, ep->retry_ttl_ns );
          if( tsz ) {
            uchar fallback[ FD_SLOW_UDP_PAYLOAD_MAX ];
            ulong buf_max   = FD_SLOW_UDP_PAYLOAD_MAX;
            int   is_dcache = 0;
            uchar * tx_buf  = votor_quic_tx_buf_acquire( ctx, ep, fallback, &buf_max, &is_dcache );
            if( tx_buf ) {
              ulong rsz = fd_slow_enc_retry_pkt(
                  tx_buf, buf_max, ipkt.dcid, ipkt.dcid_len,
                  ipkt.scid, ipkt.scid_len, rscid_b, FD_SLOW_CID_SZ, tok, tsz );
              if( rsz ) {
                votor_quic_tx_buf_commit( ctx, ep, src_ip4, src_port, dst_ip4, dst_port, tx_buf, rsz, is_dcache );
                ep->metrics.conn_retry_cnt++;
                retry_sent_this_dgram = 1;
              }
            }
          }
        }
        break;
      }

      /* Bound concurrent server handshakes from non-gossip IPs before
         allocating handshake state or invoking quic_sign. */
      int is_offlist = !peer_ip_allowlist_contains( ctx, src_ip4 );
      if( FD_UNLIKELY( is_offlist && ep->offlist_hs_cnt >= QUIC_SERVER_OFFLIST_HS_MAX ) ) {
        ep->metrics.hs_err_peer_limit_cnt++;
        continue;
      }

      /* O(1) read-only admission pre-check before Initial HKDF/AEAD */
      int pre = fd_slow_ip_guard_evict_victim( ep->ip_guard, src_ip4, addr_validated, now, NULL );
      if( FD_UNLIKELY( pre < 0 ) ) {
        if( pre == FD_SLOW_IP_GUARD_ERR_POOL_FULL ) ep->metrics.hs_err_pool_full_cnt++;
        else                                        ep->metrics.hs_err_peer_limit_cnt++;
        continue;
      }
      if( FD_UNLIKELY( ep->conn_free_head == FD_SLOW_IDX_NULL &&
                       pre == FD_SLOW_IP_GUARD_OK &&
                       (ep->req_client_cert || !addr_validated || ep->lru_tail == FD_SLOW_IDX_NULL) ) ) {
        ep->metrics.conn_err_no_slots_cnt++;
        continue;
      }

      /* Trial-decrypt before allocating conn/hs, committing Bloom, or evicting any victim */
      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
      if( pkt_sz > sizeof(work) ) { ep->metrics.pkt_oversz_cnt++; continue; }
      fd_memcpy( work, pkt, pkt_sz );
      ulong         pn         = 0UL;
      uchar const * payload    = NULL;
      ulong         payload_sz = 0UL;
      if( !fd_slow_hs_server_trial_initial( &ipkt, work, pkt_sz, &pn, &payload, &payload_sz ) ) {
        ep->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_INITIAL ]++;
        continue;
      }

      if( FD_UNLIKELY( fl.conn ) ) votor_coalesce_flush_run( ctx, ep, &fl, now );

      uint hs_idx      = FD_SLOW_IP_GUARD_IDX_NULL;
      uint evicted_idx = FD_SLOW_IP_GUARD_IDX_NULL;
      int  admit = fd_slow_ip_guard_admit( ep->ip_guard, src_ip4, addr_validated, now, &hs_idx, &evicted_idx );
      if( admit != FD_SLOW_IP_GUARD_OK ) {
        if( admit == FD_SLOW_IP_GUARD_ERR_POOL_FULL ) ep->metrics.hs_err_pool_full_cnt++;
        else                                          ep->metrics.hs_err_peer_limit_cnt++;
        continue;
      }

      if( evicted_idx != FD_SLOW_IP_GUARD_IDX_NULL ) {
        fd_slow_hs_t * vhs = &ep->hs_pool[ evicted_idx ];
        if( vhs->active && vhs->conn_idx < ep->limits.conn_cnt ) {
          ep->metrics.hs_evicted_cnt++;
          votor_quic_finalize_conn( ctx, ep, &ep->conn_pool[ vhs->conn_idx ], 1 /* skip ip_guard release */ );
        }
      }

      if( ep->conn_free_head == FD_SLOW_IDX_NULL ) {
        if( !ep->req_client_cert && addr_validated && ep->lru_tail != FD_SLOW_IDX_NULL ) {
          uint victim_idx = ep->lru_tail;
          votor_quic_finalize_conn( ctx, ep, &ep->conn_pool[ victim_idx ], 0 );
          ep->metrics.conn_lru_evicted_cnt++;
        }
        if( FD_UNLIKELY( ep->conn_free_head == FD_SLOW_IDX_NULL ) ) {
          fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
          ep->metrics.conn_err_no_slots_cnt++;
          continue;
        }
      }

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
        ep->metrics.conn_err_no_slots_cnt++;
        continue;
      }

      fd_slow_conn_init(
          conn, cidx, our_cid, src_ip4, src_port, dst_ip4, dst_port, 1 /* is_server */,
          0UL, 0UL, 0UL, ep->max_dgram_frame_sz, ep->idle_timeout_ns, now );
      conn->in_cid_map = 1U;
      fd_memset( &ep->meta_pool[ cidx ], 0, sizeof(votor_conn_meta_t) );
      ep->meta_pool[ cidx ].lru_prev = FD_SLOW_IDX_NULL;
      ep->meta_pool[ cidx ].lru_next = FD_SLOW_IDX_NULL;
      votor_rx_rl_init( &ep->meta_pool[ cidx ].dgram_rl, VOTOR_RX_DGRAM_RL_BURST, now );
      votor_rx_rl_init( &ep->meta_pool[ cidx ].pkt_rl,   VOTOR_RX_PKT_RL_BURST,   now );

      fd_slow_hs_t * hs = &ep->hs_pool[ hs_idx ];
      uchar const * odcid_p   = addr_validated ? tok_odcid     : ipkt.dcid;
      ulong         odcid_len = addr_validated ? tok_odcid_len : ipkt.dcid_len;
      if( fd_slow_hs_server_init(
              conn, hs, ep->tls, hs_idx, &ipkt, odcid_p, odcid_len,
              opt_rscid, addr_validated, dgram_sz, ep->ack_delay_ns, now ) < 0 ) {
        fd_slow_cid_map_remove( &ep->cid_map, cidx, our_cid );
        conn->in_cid_map = 0U;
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
        fd_slow_conn_fini( conn, ep->inflight_pool );
        conn->free_next    = ep->conn_free_head;
        ep->conn_free_head = cidx;
        ep->conn_free_cnt++;
        fd_slow_ip_guard_release( ep->ip_guard, hs_idx );
        ep->metrics.hs_err_pool_full_cnt++;
        continue;
      }

      /* Commit Retry Bloom bits only after ip_guard, offlist, trial_initial,
         and conn/hs admission all succeeded. */
      ep->metrics.conn_created_cnt++;
      if( retry_tok ) {
        fd_slow_retry_token_commit( ep->retry, retry_tok, retry_tok_len );
      }
      if( is_offlist ) {
        ep->meta_pool[ cidx ].hs_offlist = 1U;
        ep->offlist_hs_cnt++;
      }
      ep->metrics.hs_active_cnt++;
      counted_dgram_rx = 1;

      ulong err_code = 0UL, err_ftype = 0UL;
      int rc = fd_slow_hs_rx_frames( conn, hs, FD_SLOW_ENC_INITIAL, pn, payload, payload_sz,
                                     ep->inflight_pool, now, &err_code, &err_ftype );
      if( rc == FD_SLOW_RX_OK ) {
        votor_coalesce_flush_mark( ctx, ep, &fl, conn, 1, now );
      } else if( rc == FD_SLOW_RX_CLOSED ) {
        votor_quic_mark_closing( ep, conn );
        if( fl.conn == conn ) fl.flush_tx = 0;
        votor_coalesce_flush_mark( ctx, ep, &fl, conn, 0, now );
      } else {
        if( fl.conn == conn ) { fl.conn = NULL; fl.flush_tx = 0; fl.sync_timers = 0; }
        votor_quic_ep_close_conn( ctx, ep, conn, err_code ? err_code : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
      }
      continue;
    }

    if( ptype == FD_SLOW_PKT_HANDSHAKE ) {
      fd_slow_handshake_pkt_t hpkt;
      if( !fd_slow_parse_handshake( &hpkt, pkt, pkt_sz ) ) {
        ep->metrics.pkt_quic_hdr_err_cnt++;
        continue;
      }
      if( hpkt.dcid_len != FD_SLOW_CID_SZ ) {
        ep->metrics.pkt_no_conn_cnt[ FD_SLOW_ENC_HANDSHAKE ]++;
        continue;
      }
      fd_slow_conn_t * conn = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, FD_LOAD( ulong, hpkt.dcid ) );
      if( !conn ) {
        ep->metrics.pkt_no_conn_cnt[ FD_SLOW_ENC_HANDSHAKE ]++;
        continue;
      }
      if( conn->hs_idx == FD_SLOW_IDX_NULL ) {
        ep->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_HANDSHAKE ]++;
        continue;
      }
      if( conn->peer_ip4 != src_ip4 || conn->peer_port != src_port ) {
        ep->metrics.pkt_wrong_src_cnt++;
        continue;
      }
      fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
      int was_val = (int)hs->addr_validated;

      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
      if( pkt_sz > sizeof(work) ) { ep->metrics.pkt_oversz_cnt++; continue; }
      fd_memcpy( work, pkt, pkt_sz );
      ulong err_code = 0UL, err_ftype = 0UL;
      int rc = fd_slow_hs_rx_handshake( conn, hs, &hpkt, work, pkt_sz,
                                        ep->inflight_pool, now, &err_code, &err_ftype );
      if( ep->is_server && !was_val && hs->addr_validated ) {
        fd_slow_ip_guard_mark_verified( ep->ip_guard, conn->hs_idx, now );
      }
      if( rc == FD_SLOW_RX_OK ) {
        votor_coalesce_flush_mark( ctx, ep, &fl, conn, 1, now );
      } else if( rc == FD_SLOW_RX_CLOSED ) {
        votor_quic_mark_closing( ep, conn );
        if( fl.conn == conn ) fl.flush_tx = 0;
        votor_coalesce_flush_mark( ctx, ep, &fl, conn, 0, now );
      } else if( rc == FD_SLOW_RX_DROP_DECRYPT ) {
        ep->metrics.pkt_decrypt_fail_cnt[ FD_SLOW_ENC_HANDSHAKE ]++;
      } else if( rc == FD_SLOW_RX_DROP_DUP ) {
        ep->metrics.pkt_dup_cnt++;
      } else if( rc == FD_SLOW_RX_DROP_STATE ) {
        ep->metrics.pkt_no_key_cnt[ FD_SLOW_ENC_HANDSHAKE ]++;
      } else if( rc == FD_SLOW_RX_DROP_HDR ) {
        ep->metrics.pkt_quic_hdr_err_cnt++;
      } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
        if( fl.conn == conn ) { fl.conn = NULL; fl.flush_tx = 0; fl.sync_timers = 0; }
        votor_quic_ep_close_conn( ctx, ep, conn, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0, now );
      } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
        if( fl.conn == conn ) { fl.conn = NULL; fl.flush_tx = 0; fl.sync_timers = 0; }
        votor_quic_ep_close_conn( ctx, ep, conn, err_code ? err_code : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
      }
      continue;
    }
  }

  votor_coalesce_flush_run( ctx, ep, &fl, now );

  if( one_rtt_pkt ) {
    if( FD_LIKELY( one_rtt_sz <= FD_SLOW_UDP_PAYLOAD_MAX ) ) {
      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX + FD_SLOW_BUF_PAD ];
      fd_memcpy( work, one_rtt_pkt, one_rtt_sz );
      fd_memset( work + one_rtt_sz, 0, FD_SLOW_BUF_PAD );
      votor_quic_rx_1rtt( ctx, ep, src_ip4, src_port, work, one_rtt_sz, now );
    } else {
      ep->metrics.pkt_oversz_cnt++;
    }
  }

  if( FD_UNLIKELY( cres < 0 ) ) {
    ep->metrics.pkt_quic_hdr_err_cnt++;
  }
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
  if( !ep || ep->is_server ) return NULL;
  if( ep->hs_free_head == FD_SLOW_IDX_NULL ) { ep->metrics.hs_err_pool_full_cnt++; return NULL; }
  if( ep->conn_free_head == FD_SLOW_IDX_NULL ) { ep->metrics.conn_err_no_slots_cnt++; return NULL; }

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
    ep->metrics.conn_err_no_slots_cnt++;
    return NULL;
  }

  uchar odcid[ FD_SLOW_CID_SZ ];
  for( ulong i=0UL; i<FD_SLOW_CID_SZ; i++ ) odcid[ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );

  fd_slow_conn_init(
      conn, cidx, our_cid, peer_ip4, peer_port, self_ip4, self_port, 0 /* is_server */,
      0UL, 0UL, 0UL, ep->max_dgram_frame_sz, ep->idle_timeout_ns, now );
  if( ep->keepalive_ns > 0L ) fd_slow_conn_set_keepalive( conn, ep->keepalive_ns, now );
  conn->in_cid_map = 1U;
  fd_memset( &ep->meta_pool[ cidx ], 0, sizeof(votor_conn_meta_t) );
  ep->meta_pool[ cidx ].lru_prev = FD_SLOW_IDX_NULL;
  ep->meta_pool[ cidx ].lru_next = FD_SLOW_IDX_NULL;
  votor_rx_rl_init( &ep->meta_pool[ cidx ].dgram_rl, VOTOR_RX_DGRAM_RL_BURST, now );
  votor_rx_rl_init( &ep->meta_pool[ cidx ].pkt_rl,   VOTOR_RX_PKT_RL_BURST,   now );

  if( fd_slow_hs_client_init( conn, hs, ep->tls, hidx, odcid, opt_pin_pubkey, ep->ack_delay_ns, now ) < 0 ) {
    fd_slow_cid_map_remove( &ep->cid_map, cidx, our_cid );
    conn->in_cid_map = 0U;
    fd_slow_conn_fini( conn, ep->inflight_pool );
    conn->free_next    = ep->conn_free_head;
    ep->conn_free_head = cidx;
    ep->conn_free_cnt++;
    hs->free_next      = ep->hs_free_head;
    ep->hs_free_head   = hidx;
    return NULL;
  }
  ep->metrics.conn_created_cnt++;
  ep->metrics.hs_active_cnt++;

  votor_quic_flush_hs_tx( ctx, ep, conn, now );
  return conn;
}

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
  if( FD_LIKELY( sz <= FD_SLOW_QOS_SLOT_MTU &&
                 fd_slow_qos_classify( buf, sz, (int)ep->is_server ) == FD_SLOW_QOS_TIER_1RTT ) ) {
    votor_quic_rx_1rtt( ctx, ep, src_ip4, src_port, buf, sz, now );
    return FD_SLOW_QOS_TIER_1RTT;
  }
  return fd_slow_qos_ingest( ep->qos, src_ip4, src_port, dst_ip4, dst_port, buf, sz, now );
}

ulong
votor_quic_ep_service_lh( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          ulong             max_pkts,
                          long              now ) {
  ulong done = 0UL;
  while( done < max_pkts ) {
    fd_slow_qos_slot_t const * sl = NULL;
    uint tier = FD_SLOW_QOS_TIER_DROP;
    if( ep->is_server ) {
      sl = fd_slow_qos_peek_lh( ep->qos );
      if( sl ) tier = (uint)sl->tier;
    } else {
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
    if( FD_UNLIKELY( sz > sizeof(tmp) ) ) {
      fd_slow_qos_consume_lh( ep->qos, tier );
      ep->metrics.pkt_oversz_cnt++;
      done++;
      continue;
    }
    fd_memcpy( tmp, sl->buf, sz );
    fd_slow_qos_consume_lh( ep->qos, tier );

    votor_quic_process_lh_dgram( ctx, ep, sip, sp, dip, dp, tmp, sz, now );
    done++;
  }
  return done;
}

uint
votor_quic_ep_service_timers( fd_votor_tile_t * ctx,
                              votor_quic_ep_t * ep,
                              long              now ) {
  if( ep->is_server &&
      ((ep->retry_rotate_ns > 0L && now >= ep->last_retry_rotate_ts + ep->retry_rotate_ns) ||
       fd_slow_retry_needs_rotate_at( ep->retry, now )) ) {
    uchar rsec[ FD_SLOW_RETRY_SECRET_SZ ], riv[ FD_SLOW_RETRY_IV_SZ ];
    for( ulong i=0UL; i<sizeof(rsec); i++ ) rsec[ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
    for( ulong i=0UL; i<sizeof(riv);  i++ ) riv [ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
    fd_slow_retry_rotate_at( ep->retry, rsec, riv, (uint)fd_chacha_rng_ulong( ep->rng ),
                             fd_chacha_rng_ulong( ep->rng ), fd_chacha_rng_ulong( ep->rng ), now );
    fd_memzero_explicit( rsec, sizeof(rsec) );
    fd_memzero_explicit( riv,  sizeof(riv)  );
    ep->last_retry_rotate_ts = now;
  }

  uint budget = ep->timer_budget_per_tick;
  uint fired  = 0U;
  fd_wheel_timer_t * t;
  while( fired < budget && (t = fd_wheel_pop_expired( &ep->wheel, now )) != NULL ) {
    fired++;
    uint slot_idx = (uint)( t - ep->timer_pool );
    uint cidx     = slot_idx / FD_SLOW_TIMER_PER_CONN;
    uint kind     = slot_idx % FD_SLOW_TIMER_PER_CONN;
    if( cidx >= ep->limits.conn_cnt ) continue;
    fd_slow_conn_t * conn = &ep->conn_pool[ cidx ];
    if( kind == FD_SLOW_TIMER_PTO_LOSS )      conn->timer_pto_armed  = 0U;
    else if( kind == FD_SLOW_TIMER_ACK )      conn->timer_ack_armed  = 0U;
    else                                      conn->timer_idle_armed = 0U;

    if( conn->state == FD_SLOW_CONN_STATE_INVALID ) continue;

    if( kind == FD_SLOW_TIMER_IDLE ) {
      if( conn->state == FD_SLOW_CONN_STATE_CLOSING || conn->state == FD_SLOW_CONN_STATE_DRAINING ) {
        if( now >= conn->drain_deadline ) {
          votor_quic_finalize_conn( ctx, ep, conn, 0 );
        } else {
          votor_quic_sync_timers( ep, conn, now );
        }
      } else {
        int expired = (now >= conn->idle_deadline);
        if( !expired && conn->state == FD_SLOW_CONN_STATE_HANDSHAKING &&
            conn->hs_idx != FD_SLOW_IDX_NULL && ep->hs_ttl_ns > 0L ) {
          fd_slow_hs_t * hs = &ep->hs_pool[ conn->hs_idx ];
          if( hs->birthtime <= LONG_MAX - ep->hs_ttl_ns && now >= hs->birthtime + ep->hs_ttl_ns ) {
            expired = 1;
          }
        }
        if( expired ) {
          ep->metrics.conn_timeout_cnt++;
          votor_quic_finalize_conn( ctx, ep, conn, 0 );
        } else {
          if( fd_slow_conn_on_keepalive( conn, now ) ) {
            votor_quic_tx_1rtt_ctrl( ctx, ep, conn, now );
          }
          votor_quic_sync_timers( ep, conn, now );
        }
      }
    } else if( kind == FD_SLOW_TIMER_ACK ) {
      if( conn->state == FD_SLOW_CONN_STATE_ACTIVE && conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE ) {
        votor_quic_tx_1rtt_ctrl( ctx, ep, conn, now );
      }
      votor_quic_sync_timers( ep, conn, now );
    } else if( kind == FD_SLOW_TIMER_PTO_LOSS ) {
      fd_slow_hs_t * hs = (conn->hs_idx != FD_SLOW_IDX_NULL) ? &ep->hs_pool[ conn->hs_idx ] : NULL;
      ulong retx_by_lvl[ FD_SLOW_ENC_CNT ];
      fd_slow_conn_on_pto_ex( conn, hs, ep->inflight_pool, now, retx_by_lvl );
      for( uint lvl=0U; lvl<FD_SLOW_ENC_CNT; lvl++ ) {
        ep->metrics.pkt_retx_by_lvl_cnt[ lvl ] += retx_by_lvl[ lvl ];
      }
      if( FD_UNLIKELY( conn->cc.pto_cnt > FD_SLOW_PTO_CNT_MAX ) ) {
        ep->metrics.conn_timeout_cnt++;
        votor_quic_finalize_conn( ctx, ep, conn, 0 );
      } else {
        votor_quic_flush_hs_tx( ctx, ep, conn, now );
      }
    }
  }
  return fired;
}

int
votor_quic_ep_send_dgram( fd_votor_tile_t * ctx,
                          votor_quic_ep_t * ep,
                          fd_slow_conn_t *  conn,
                          uchar const *     data,
                          ulong             sz,
                          ulong *           opt_out_pn,
                          long              now ) {
  if( FD_UNLIKELY( !ep || !conn || (sz && !data) ) ) return -1;
  if( FD_UNLIKELY( conn->state != FD_SLOW_CONN_STATE_ACTIVE ) ) return -2;
  if( FD_UNLIKELY( sz > FD_SLOW_UDP_PAYLOAD_MAX ) ) return -1;
  if( FD_UNLIKELY( conn->tx_max_dgram_sz == 0UL || sz + 1UL > conn->tx_max_dgram_sz ) ) return -1;

  ulong max_pkt = conn->peer_max_udp_payload < FD_SLOW_UDP_PAYLOAD_MAX
                  ? conn->peer_max_udp_payload : FD_SLOW_UDP_PAYLOAD_MAX;
  if( FD_UNLIKELY( !fd_slow_cc_can_send( &conn->cc, sz + 64UL ) ) ) return -4;

  ulong pn_save = conn->tx_pktnum;
  fd_slow_inflight_t * ele = fd_slow_inflight_insert(
      &conn->inflight, ep->inflight_pool,
      &conn->inflight_page_cnt, ep->limits.max_inflight_pages_per_conn,
      pn_save, now, 0U, FD_SLOW_INFLIGHT_TYPE_DGRAM,
      FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING );
  if( FD_UNLIKELY( !ele ) ) return -5;

  uchar   fallback[ FD_SLOW_UDP_PAYLOAD_MAX ];
  ulong   buf_max   = max_pkt;
  int     is_dcache = 0;
  uchar * tx_buf    = votor_quic_tx_buf_acquire( ctx, ep, fallback, &buf_max, &is_dcache );
  if( FD_UNLIKELY( !tx_buf ) ) {
    fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return -5;
  }

  fd_slow_tx_pkt_t pkt;
  if( FD_UNLIKELY( !fd_slow_tx_1rtt_begin( &pkt, tx_buf, buf_max, conn, now ) ) ) {
    fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return fd_slow_key_conf_limit_reached( &conn->tx_key ) ? -6 : -2;
  }

  int sent_ack = 0;
  if( conn->ack_rx.ack_needed != FD_SLOW_ACK_NONE && fd_slow_tx_pkt_rem( &pkt ) > sz + 48UL ) {
    if( fd_slow_tx_pkt_ack( &pkt, &conn->ack_rx, now, 3U, 8U ) > 0UL ) sent_ack = 1;
  }

  ulong fsz = fd_slow_tx_pkt_dgram( &pkt, data, sz, 0 );
  if( FD_UNLIKELY( !fsz ) ) {
    fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return -1;
  }

  ulong pkt_sz = fd_slow_tx_1rtt_finish( &pkt );
  if( FD_UNLIKELY( !pkt_sz ) ) {
    fd_slow_inflight_remove( &conn->inflight, ep->inflight_pool, &conn->inflight_page_cnt, pn_save, pn_save + 1UL );
    return -2;
  }

  /* Commit ACK state only once the packet is sealed */
  if( sent_ack ) {
    fd_slow_ack_on_ack_sent( &conn->ack_rx );
    if( conn->key_phase_updated && !conn->key_phase_ack_sent ) conn->key_phase_ack_sent = 1U;
  }

  ele->pkt_bytes = (ushort)pkt_sz;
  fd_slow_cc_on_sent( &conn->cc, pkt_sz );
  fd_slow_conn_on_1rtt_tx( conn, now );
  conn->last_ae_tx_ts = now;
  if( opt_out_pn ) *opt_out_pn = pkt.pktnum;

  votor_quic_tx_buf_commit( ctx, ep, conn->peer_ip4, conn->peer_port, conn->self_ip4, conn->self_port, tx_buf, pkt_sz, is_dcache );
  votor_quic_lru_touch( ep, conn );
  votor_quic_sync_timers( ep, conn, now );
  return 0;
}
