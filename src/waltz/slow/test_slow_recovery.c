#include "test_slow_harness.h"
#include "../../util/fd_util.h"
#include "../../util/tmpl/fd_unit_test.c"

/* Deterministic Impaired-Network Simulator *****************************/

#define REC_DIR_C2S        (0U)
#define REC_DIR_S2C        (1U)

#define REC_PTYPE_INITIAL  (0U)
#define REC_PTYPE_RETRY    (1U)
#define REC_PTYPE_HS       (2U)
#define REC_PTYPE_1RTT     (3U)

#define REC_WIRE_Q_CAP     (2048UL)
#define REC_STREAM_MAX     (8UL)
#define REC_STREAM_CAP     (1024UL)
#define REC_DGRAM_MAX      (16UL)
#define REC_DGRAM_CAP      (128UL)
#define REC_TX_LOG_CAP     (512UL)

/* Sideband metadata attached to each emitted packet by the simulator so
   deterministic impairment rules can match exact packet classes without
   guessing from encrypted wire bytes. */

struct rec_pkt_meta {
  uint dir;
  uint ptype;
  uint ord;          /* 0-based ordinal per (dir, ptype) */
  uint ack_only : 1;
  uint has_hs_done : 1;
  long sent_ts;
};

typedef struct rec_pkt_meta rec_pkt_meta_t;

struct rec_wire_ev {
  long            deliver_ts;
  ulong           seq;
  slow_test_pkt_t pkt;
  rec_pkt_meta_t  meta;
};

typedef struct rec_wire_ev rec_wire_ev_t;

/* Reliable 1-RTT client->server stream state tracked by the simulator */

struct rec_tx_stream {
  ulong sid;
  uchar data[ REC_STREAM_CAP ];
  ulong len;
  ulong next_off;
  uint  active : 1;
  uint  fin_sent : 1;
  uint  acked : 1;
  /* Pending lost ranges to retransmit (simple bounding range per stream) */
  ulong retx_lo;
  ulong retx_hi;
  uint  retx_fin : 1;
  uint  has_retx : 1;
  /* Contiguous ACKed prefix + total ACKed tracking */
  uchar ack_map[ REC_STREAM_CAP ];
  uint  fin_acked : 1;
};

typedef struct rec_tx_stream rec_tx_stream_t;

struct rec_rx_stream {
  ulong sid;
  uchar data[ REC_STREAM_CAP ];
  uchar seen[ REC_STREAM_CAP ];
  ulong fin_len;
  uint  active : 1;
  uint  got_fin : 1;
  uint  complete : 1;
  ulong dup_bytes;
};

typedef struct rec_rx_stream rec_rx_stream_t;

struct rec_sim;
typedef struct rec_sim rec_sim_t;

/* Impairment filter callback: returns 0 to drop, or >= 1 for number of
   copies to enqueue.  May populate out_delays[0..ret-1] (ns >= 0). */

typedef uint
(* rec_impair_fn)( rec_sim_t *             sim,
                   rec_pkt_meta_t const *  meta,
                   slow_test_pkt_t const * pkt,
                   long                    out_delays[ 4 ],
                   void *                  ctx );

struct rec_sim {
  slow_test_owned_ep_t cli;
  slow_test_owned_ep_t srv;

  uint   sip;
  ushort sport;
  uint   cip;
  ushort cport;

  long   now;
  ulong  hs_tx_mtu;          /* if > 0, cap Handshake TX buf_max to force multi-pkt flights */
  int    pto_abort_enabled;  /* mirror fd_quic_tile/fd_votor_tile pto_cnt > PTO_CNT_MAX abort */
  int    keep_tx_log;

  /* Wire priority queue */
  rec_wire_ev_t * wire;
  ulong           wire_cnt;
  ulong           wire_seq;
  uint            ord_cnt[ 2 ][ 4 ];

  /* Impairment hook */
  rec_impair_fn   impair_fn;
  void *          impair_ctx;
  long            default_lat_ns;

  /* Reliable stream & datagram tracking */
  rec_tx_stream_t tx_streams[ REC_STREAM_MAX ];
  ulong           tx_stream_cnt;
  rec_rx_stream_t rx_streams[ REC_STREAM_MAX ];
  ulong           rx_stream_cnt;

  ulong           c2s_dgram_rx_mask;
  ulong           s2c_dgram_rx_mask;

  /* Counters & TX timestamp log for PTO backoff verification */
  ulong           cli_timer_fires;
  ulong           srv_timer_fires;
  ulong           cli_pto_fires;
  ulong           srv_pto_fires;
  ulong           total_pkts_emitted;
  ulong           total_pkts_dropped;
  ulong           total_pkts_delivered;
  ulong           max_unval_tx_excess; /* >0 if server ever exceeded 3x budget */

  rec_pkt_meta_t  tx_log[ REC_TX_LOG_CAP ];
  ulong           tx_log_cnt;
};

/* Helper: classify packet type from wire first byte */

static uint
rec_wire_ptype( uchar const * buf,
                ulong         sz ) {
  if( !sz ) return REC_PTYPE_1RTT;
  if( !(buf[ 0 ] & 0x80U) ) return REC_PTYPE_1RTT;
  uint lt = (uint)((buf[ 0 ] >> 4) & 3U);
  if( lt == 0U ) return REC_PTYPE_INITIAL;
  if( lt == 2U ) return REC_PTYPE_HS;
  if( lt == 3U ) return REC_PTYPE_RETRY;
  return REC_PTYPE_1RTT;
}

static void
rec_wire_push( rec_sim_t *             sim,
               long                    deliver_ts,
               slow_test_pkt_t const * pkt,
               rec_pkt_meta_t const *  meta ) {
  FD_TEST( sim->wire_cnt < REC_WIRE_Q_CAP );
  rec_wire_ev_t * ev = &sim->wire[ sim->wire_cnt++ ];
  ev->deliver_ts = deliver_ts;
  ev->seq        = sim->wire_seq++;
  ev->pkt        = *pkt;
  ev->meta       = *meta;
}

static int
rec_wire_pop_earliest( rec_sim_t *     sim,
                       rec_wire_ev_t * out ) {
  if( !sim->wire_cnt ) return 0;
  ulong best = 0UL;
  for( ulong i=1UL; i<sim->wire_cnt; i++ ) {
    if( sim->wire[ i ].deliver_ts < sim->wire[ best ].deliver_ts ||
        (sim->wire[ i ].deliver_ts == sim->wire[ best ].deliver_ts &&
         sim->wire[ i ].seq < sim->wire[ best ].seq) ) {
      best = i;
    }
  }
  *out = sim->wire[ best ];
  sim->wire[ best ] = sim->wire[ --sim->wire_cnt ];
  return 1;
}

static long
rec_wire_next_ts( rec_sim_t const * sim ) {
  if( !sim->wire_cnt ) return LONG_MAX;
  long best = sim->wire[ 0 ].deliver_ts;
  for( ulong i=1UL; i<sim->wire_cnt; i++ ) {
    if( sim->wire[ i ].deliver_ts < best ) best = sim->wire[ i ].deliver_ts;
  }
  return best;
}

static void
rec_enqueue_wire_pkt( rec_sim_t *   sim,
                      uint          dir,
                      uint          self_ip4,
                      ushort        self_port,
                      uint          peer_ip4,
                      ushort        peer_port,
                      uchar const * buf,
                      ulong         sz,
                      int           ack_only,
                      int           has_hs_done ) {
  if( !sz ) return;

  uint ptype = rec_wire_ptype( buf, sz );
  rec_pkt_meta_t meta = {
    .dir         = dir,
    .ptype       = ptype,
    .ord         = sim->ord_cnt[ dir ][ ptype ]++,
    .ack_only    = ack_only ? 1U : 0U,
    .has_hs_done = has_hs_done ? 1U : 0U,
    .sent_ts     = sim->now
  };

  sim->total_pkts_emitted++;
  if( sim->keep_tx_log && sim->tx_log_cnt < REC_TX_LOG_CAP ) {
    sim->tx_log[ sim->tx_log_cnt++ ] = meta;
  }

  /* Verify server RFC 9000 §8.1 3x anti-amplification budget on every TX */
  if( dir == REC_DIR_S2C ) {
    for( uint i=0U; i<sim->srv.ep.cfg.handshake_cnt; i++ ) {
      fd_slow_hs_t const * shs = &sim->srv.ep.hs_pool[ i ];
      if( shs->active && !shs->addr_validated ) {
        if( shs->tx_bytes_unval > 3UL * shs->rx_bytes_unval ) {
          sim->max_unval_tx_excess = shs->tx_bytes_unval - 3UL * shs->rx_bytes_unval;
        }
      }
    }
  }

  slow_test_pkt_t pkt;
  pkt.src_ip4  = self_ip4;
  pkt.src_port = self_port;
  pkt.dst_ip4  = peer_ip4;
  pkt.dst_port = peer_port;
  pkt.sz       = sz;
  fd_memcpy( pkt.buf, buf, sz );

  long delays[ 4 ] = {
    sim->default_lat_ns, sim->default_lat_ns, sim->default_lat_ns, sim->default_lat_ns
  };
  uint copies = 1U;
  if( sim->impair_fn ) {
    copies = sim->impair_fn( sim, &meta, &pkt, delays, sim->impair_ctx );
    if( copies > 4U ) copies = 4U;
  }
  if( copies == 0U ) {
    sim->total_pkts_dropped++;
    return;
  }
  for( uint c=0U; c<copies; c++ ) {
    long d = delays[ c ] >= 0L ? delays[ c ] : 0L;
    rec_wire_push( sim, sim->now + d, &pkt, &meta );
  }
}

/* Stream helpers *****************************************************/

static rec_tx_stream_t *
rec_find_tx_stream( rec_sim_t * sim,
                    ulong       sid ) {
  for( ulong i=0UL; i<sim->tx_stream_cnt; i++ ) {
    if( sim->tx_streams[ i ].active && sim->tx_streams[ i ].sid == sid ) {
      return &sim->tx_streams[ i ];
    }
  }
  return NULL;
}

static rec_rx_stream_t *
rec_find_or_add_rx_stream( rec_sim_t * sim,
                           ulong       sid ) {
  for( ulong i=0UL; i<sim->rx_stream_cnt; i++ ) {
    if( sim->rx_streams[ i ].active && sim->rx_streams[ i ].sid == sid ) {
      return &sim->rx_streams[ i ];
    }
  }
  if( sim->rx_stream_cnt >= REC_STREAM_MAX ) return NULL;
  rec_rx_stream_t * rs = &sim->rx_streams[ sim->rx_stream_cnt++ ];
  fd_memset( rs, 0, sizeof(*rs) );
  rs->sid    = sid;
  rs->active = 1U;
  return rs;
}

static void
rec_tx_stream_mark_acked( rec_tx_stream_t * ts,
                          ulong             off,
                          ulong             sz,
                          int               fin ) {
  if( !ts ) return;
  for( ulong i=0UL; i<sz && off + i < ts->len; i++ ) ts->ack_map[ off + i ] = 1U;
  if( fin ) ts->fin_acked = 1U;
  int all = (int)ts->fin_acked;
  for( ulong i=0UL; i<ts->len && all; i++ ) {
    if( !ts->ack_map[ i ] ) all = 0;
  }
  if( all ) {
    ts->acked    = 1U;
    ts->has_retx = 0U;
  }
}

static void
rec_tx_stream_mark_lost( rec_tx_stream_t * ts,
                         ulong             off,
                         ulong             sz,
                         int               fin ) {
  if( !ts || ts->acked ) return;
  ulong lo = off;
  ulong hi = off + sz;
  if( hi > ts->len ) hi = ts->len;
  while( lo < hi && ts->ack_map[ lo ] ) lo++;
  while( hi > lo && ts->ack_map[ hi - 1UL ] ) hi--;
  int need_fin = fin && !ts->fin_acked;
  if( lo >= hi && !need_fin ) return;
  if( !ts->has_retx ) {
    ts->retx_lo  = lo;
    ts->retx_hi  = hi;
    ts->retx_fin = need_fin ? 1U : 0U;
    ts->has_retx = 1U;
  } else {
    if( lo < hi ) {
      if( ts->retx_lo == ts->retx_hi || lo < ts->retx_lo ) ts->retx_lo = lo;
      if( hi > ts->retx_hi ) ts->retx_hi = hi;
    }
    if( need_fin ) ts->retx_fin = 1U;
  }
}

/* Simulator hooks wired onto test_slow_harness.h endpoints ***********/

static void
rec_flush_client_streams( rec_sim_t *      sim,
                          fd_slow_conn_t * cc ) {
  if( !cc || cc->state != FD_SLOW_CONN_STATE_ACTIVE ) return;
  for( ulong i=0UL; i<sim->tx_stream_cnt; i++ ) {
    rec_tx_stream_t * ts = &sim->tx_streams[ i ];
    if( !ts->active || ts->acked ) continue;
    /* Retransmit lost ranges first */
    while( ts->has_retx ) {
      ulong lo  = ts->retx_lo;
      ulong hi  = ts->retx_hi;
      ulong rem = hi - lo;
      ulong ch  = rem > 180UL ? 180UL : rem;
      int   fin = (lo + ch == hi) ? (int)ts->retx_fin : 0;
      int rc = slow_test_ep_send_stream_frame_ex(
          &sim->cli.ep, cc, ts->sid, lo, ts->data + lo, ch, fin, 1, NULL, sim->now );
      if( rc != SLOW_TEST_SEND_OK ) return;
      ts->retx_lo += ch;
      if( ts->retx_lo >= ts->retx_hi ) {
        ts->has_retx = 0U;
        ts->retx_fin = 0U;
      }
    }
    /* Send fresh chunks */
    while( ts->next_off < ts->len || !ts->fin_sent ) {
      ulong rem = ts->len - ts->next_off;
      ulong ch  = rem > 180UL ? 180UL : rem;
      int   fin = (ts->next_off + ch == ts->len) ? 1 : 0;
      int rc = slow_test_ep_send_stream_frame_ex(
          &sim->cli.ep, cc, ts->sid, ts->next_off, ts->data + ts->next_off,
          ch, fin, 0, NULL, sim->now );
      if( rc != SLOW_TEST_SEND_OK ) return;
      ts->next_off += ch;
      if( fin ) ts->fin_sent = 1U;
    }
  }
}

static void
rec_on_tx_pkt( void *           ctx,
               slow_test_ep_t * ep,
               uint             self_ip4,
               ushort           self_port,
               uint             peer_ip4,
               ushort           peer_port,
               uchar const *    buf,
               ulong            sz,
               int              ack_only,
               int              has_hs_done ) {
  rec_sim_t * sim = (rec_sim_t *)ctx;
  uint dir = ep->cfg.is_server ? REC_DIR_S2C : REC_DIR_C2S;
  rec_enqueue_wire_pkt( sim, dir, self_ip4, self_port, peer_ip4, peer_port,
                        buf, sz, ack_only, has_hs_done );
}

static void
rec_on_stream_rx( void *           ctx,
                  slow_test_ep_t * ep,
                  fd_slow_conn_t * conn,
                  ulong            sid,
                  ulong            off,
                  uchar const *    data,
                  ulong            sz,
                  int              fin ) {
  (void)ep;
  (void)conn;
  rec_sim_t * sim = (rec_sim_t *)ctx;
  rec_rx_stream_t * rs = rec_find_or_add_rx_stream( sim, sid );
  if( !rs || off + sz > REC_STREAM_CAP ) return;
  for( ulong i=0UL; i<sz; i++ ) {
    ulong p = off + i;
    if( rs->seen[ p ] ) {
      FD_TEST( rs->data[ p ] == data[ i ] );
      rs->dup_bytes++;
    } else {
      rs->data[ p ] = data[ i ];
      rs->seen[ p ] = 1U;
    }
  }
  if( fin ) {
    rs->got_fin = 1U;
    rs->fin_len = off + sz;
  }
  if( rs->got_fin && !rs->complete ) {
    int ok = 1;
    for( ulong i=0UL; i<rs->fin_len; i++ ) {
      if( !rs->seen[ i ] ) {
        ok = 0;
        break;
      }
    }
    if( ok ) rs->complete = 1U;
  }
}

static void
rec_on_dgram_rx( void *           ctx,
                 slow_test_ep_t * ep,
                 fd_slow_conn_t * conn,
                 uchar const *    data,
                 ulong            sz ) {
  (void)conn;
  rec_sim_t * sim = (rec_sim_t *)ctx;
  if( sz >= 1UL && data[ 0 ] < 64U ) {
    if( ep->cfg.is_server ) sim->c2s_dgram_rx_mask |= (1UL << data[ 0 ]);
    else                    sim->s2c_dgram_rx_mask |= (1UL << data[ 0 ]);
  }
}

static void
rec_on_1rtt_acked( void *                     ctx,
                   slow_test_ep_t *           ep,
                   fd_slow_conn_t *           conn,
                   fd_slow_inflight_t const * ele ) {
  (void)ep;
  (void)conn;
  if( ele->type != FD_SLOW_INFLIGHT_TYPE_STREAM ) return;
  rec_sim_t * sim = (rec_sim_t *)ctx;
  rec_tx_stream_t * ts = rec_find_tx_stream( sim, ele->stream.stream_id );
  rec_tx_stream_mark_acked( ts, ele->stream.off, ele->stream.sz, (int)ele->stream.fin );
}

static void
rec_on_1rtt_lost( void *                     ctx,
                  slow_test_ep_t *           ep,
                  fd_slow_conn_t *           conn,
                  fd_slow_inflight_t const * ele ) {
  (void)ep;
  (void)conn;
  if( ele->type != FD_SLOW_INFLIGHT_TYPE_STREAM ) return;
  rec_sim_t * sim = (rec_sim_t *)ctx;
  rec_tx_stream_t * ts = rec_find_tx_stream( sim, ele->stream.stream_id );
  rec_tx_stream_mark_lost( ts, ele->stream.off, ele->stream.sz, (int)ele->stream.fin );
}

static void
rec_on_post_flush( void *           ctx,
                   slow_test_ep_t * ep,
                   fd_slow_conn_t * conn,
                   long             now ) {
  (void)ep;
  (void)now;
  rec_sim_t * sim = (rec_sim_t *)ctx;
  if( conn->state == FD_SLOW_CONN_STATE_ACTIVE ) {
    rec_flush_client_streams( sim, conn );
  }
}

static void
rec_on_timer_fire( void *           ctx,
                   slow_test_ep_t * ep,
                   uint             kind ) {
  rec_sim_t * sim = (rec_sim_t *)ctx;
  if( !ep->cfg.is_server ) {
    sim->cli_timer_fires++;
    if( kind == FD_SLOW_TIMER_PTO_LOSS ) sim->cli_pto_fires++;
  } else {
    sim->srv_timer_fires++;
    if( kind == FD_SLOW_TIMER_PTO_LOSS ) sim->srv_pto_fires++;
  }
}

static void
rec_sim_sync_opts( rec_sim_t * sim ) {
  sim->cli.ep.hs_tx_mtu         = sim->hs_tx_mtu;
  sim->srv.ep.hs_tx_mtu         = sim->hs_tx_mtu;
  sim->cli.ep.pto_abort_enabled = sim->pto_abort_enabled;
  sim->srv.ep.pto_abort_enabled = sim->pto_abort_enabled;
}

static void
rec_deliver_wire_ev( rec_sim_t *           sim,
                     rec_wire_ev_t const * ev ) {
  rec_sim_sync_opts( sim );
  slow_test_ep_t * ep = (ev->meta.dir == REC_DIR_C2S) ? &sim->srv.ep : &sim->cli.ep;
  sim->total_pkts_delivered++;
  uint tier = slow_test_ep_rx_pkt(
      ep, ev->pkt.src_ip4, ev->pkt.src_port,
      ev->pkt.dst_ip4, ev->pkt.dst_port, ev->pkt.buf, ev->pkt.sz, sim->now );
  if( tier != FD_SLOW_QOS_TIER_1RTT && tier != FD_SLOW_QOS_TIER_DROP ) {
    while( slow_test_ep_service_lh( ep, 16UL, sim->now ) > 0UL ) {}
  }
}

static void
rec_sim_init( rec_sim_t * sim,
              int         retry_enabled,
              int         mtls,
              uint        seed,
              long        start_ts,
              long        hs_ttl_ns ) {
  fd_memset( sim, 0, sizeof(*sim) );
  sim->wire = (rec_wire_ev_t *)calloc( REC_WIRE_Q_CAP, sizeof(rec_wire_ev_t) );
  FD_TEST( sim->wire != NULL );

  sim->sip            = slow_test_ip4( 10, 88, 0, 1 );
  sim->sport          = 8000U;
  sim->cip            = slow_test_ip4( 10, 88, 0, 2 );
  sim->cport          = (ushort)(40000U + (seed & 0x3fffU));
  sim->now            = start_ts;
  sim->default_lat_ns = 10000000L; /* 10 ms one-way (20 ms RTT) */

  slow_test_cfg_t srv_cfg = {
    .is_server                   = 1,
    .retry_enabled               = retry_enabled,
    .req_client_cert             = mtls,
    .conn_cnt                    = 16U,
    .handshake_cnt               = 8U,
    .max_hs_per_ip               = 8U,
    .max_hs_per_slash24          = 16U,
    .inflight_page_cnt           = 128U,
    .max_inflight_pages_per_conn = 64U,
    .idle_timeout_ns             = 0L,
    .retry_ttl_ns                = 60000000000L,
    .retry_rotate_ns             = 120000000000L,
    .hs_ttl_ns                   = hs_ttl_ns > 0L ? hs_ttl_ns : 30000000000L,
    .max_dgram_frame_sz          = 1200UL
  };
  slow_test_cfg_t cli_cfg = {
    .is_server                   = 0,
    .has_client_cert             = mtls,
    .conn_cnt                    = 16U,
    .handshake_cnt               = 8U,
    .inflight_page_cnt           = 128U,
    .max_inflight_pages_per_conn = 64U,
    .idle_timeout_ns             = 0L,
    .hs_ttl_ns                   = hs_ttl_ns > 0L ? hs_ttl_ns : 30000000000L,
    .max_dgram_frame_sz          = 1200UL
  };
  slow_test_owned_ep_create( &sim->srv, &srv_cfg, seed * 2U + 1U, start_ts );
  slow_test_owned_ep_create( &sim->cli, &cli_cfg, seed * 2U + 2U, start_ts );

  sim->srv.ep.hook_ctx      = sim;
  sim->srv.ep.on_tx_pkt     = rec_on_tx_pkt;
  sim->srv.ep.on_stream_rx  = rec_on_stream_rx;
  sim->srv.ep.on_dgram_rx   = rec_on_dgram_rx;
  sim->srv.ep.on_timer_fire = rec_on_timer_fire;

  sim->cli.ep.hook_ctx      = sim;
  sim->cli.ep.on_tx_pkt     = rec_on_tx_pkt;
  sim->cli.ep.on_dgram_rx   = rec_on_dgram_rx;
  sim->cli.ep.on_1rtt_acked = rec_on_1rtt_acked;
  sim->cli.ep.on_1rtt_lost  = rec_on_1rtt_lost;
  sim->cli.ep.on_post_flush = rec_on_post_flush;
  sim->cli.ep.on_timer_fire = rec_on_timer_fire;
}

static void
rec_sim_fini( rec_sim_t * sim ) {
  slow_test_owned_ep_destroy( &sim->cli );
  slow_test_owned_ep_destroy( &sim->srv );
  free( sim->wire );
  fd_memset( sim, 0, sizeof(*sim) );
}

static fd_slow_conn_t *
rec_sim_connect( rec_sim_t * sim ) {
  rec_sim_sync_opts( sim );
  fd_slow_conn_t * conn = slow_test_ep_connect(
      &sim->cli.ep, sim->sip, sim->sport, sim->cip, sim->cport, NULL, sim->now );
  FD_TEST( conn != NULL );
  return conn;
}

static void
rec_emit_2pkt_ch( rec_sim_t *      sim,
                  fd_slow_conn_t * conn,
                  fd_slow_hs_t *   hs ) {
  slow_test_ep_t * ep = &sim->cli.ep;
  ulong ch_len = (ulong)hs->tls.tx[ 0 ].len;
  FD_TEST( ch_len > 32UL );
  ulong mid       = ch_len / 2UL;
  ulong offs[ 2 ] = { 0UL, mid };
  ulong szs [ 2 ] = { mid, ch_len - mid };

  for( uint k=0U; k<2U; k++ ) {
    uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
    fd_slow_tx_pkt_t pkt;
    FD_TEST( fd_slow_tx_pkt_begin( &pkt, buf, FD_SLOW_MTU_MIN, conn, hs, FD_SLOW_ENC_INITIAL ) );
    FD_TEST( fd_slow_tx_pkt_crypto( &pkt, offs[ k ], hs->tls.tx[ 0 ].buf + offs[ k ], szs[ k ] ) > 0UL );
    ulong enc_sz = fd_slow_tx_pkt_finish( &pkt, FD_SLOW_MTU_MIN );
    FD_TEST( enc_sz == FD_SLOW_MTU_MIN );
    hs->last_ae_tx_ts[ 0 ] = sim->now;
    fd_slow_tls_tx_advance( &hs->tls, 0U, offs[ k ], szs[ k ] );
    fd_slow_inflight_t * ele = fd_slow_inflight_insert(
        &hs->inflight[ 0 ], ep->inflight_pool,
        &hs->inflight_page_cnt[ 0 ], ep->cfg.max_inflight_pages_per_conn,
        pkt.pktnum, sim->now, (ushort)enc_sz, FD_SLOW_INFLIGHT_TYPE_CRYPTO,
        FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING );
    FD_TEST( ele != NULL );
    ele->crypto.off = (uint)offs[ k ];
    ele->crypto.sz  = (uint)szs[ k ];
    hs->inflight_bytes[ 0 ] += enc_sz;
    fd_slow_cc_on_sent( &conn->cc, enc_sz );
    slow_test_emit_tx(
        ep, conn->self_ip4, conn->self_port, conn->peer_ip4, conn->peer_port, buf, enc_sz );
  }
  slow_test_sync_timers( ep, conn, sim->now );
}

/* Split ClientHello across 2 padded-to-1200B Initial packets */

static fd_slow_conn_t *
rec_sim_connect_multipkt_ch( rec_sim_t * sim,
                             int         retry_first ) {
  rec_sim_sync_opts( sim );
  if( !retry_first ) {
    slow_test_ep_t * ep = &sim->cli.ep;
    uint cidx = ep->conn_free_head;
    FD_TEST( cidx != FD_SLOW_IDX_NULL );
    fd_slow_conn_t * conn = &ep->conn_pool[ cidx ];
    ep->conn_free_head = conn->free_next;
    ep->conn_free_cnt--;
    conn->free_next = FD_SLOW_IDX_NULL;

    uint hidx = ep->hs_free_head;
    FD_TEST( hidx != FD_SLOW_IDX_NULL );
    fd_slow_hs_t * hs = &ep->hs_pool[ hidx ];
    ep->hs_free_head = hs->free_next;
    hs->free_next = FD_SLOW_IDX_NULL;

    ulong our_cid = 0UL;
    FD_TEST( fd_slow_cid_map_alloc( &ep->cid_map, ep->rng, cidx, &our_cid ) == 0 );
    uchar odcid[ FD_SLOW_CID_SZ ];
    for( ulong i=0UL; i<FD_SLOW_CID_SZ; i++ ) odcid[ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );

    fd_slow_conn_init(
        conn, cidx, our_cid, sim->sip, sim->sport, sim->cip, sim->cport, 0,
        ep->cfg.initial_max_data, ep->cfg.initial_max_stream_data_uni,
        ep->cfg.initial_max_streams_uni, ep->cfg.max_dgram_frame_sz,
        ep->cfg.idle_timeout_ns, sim->now );
    conn->in_cid_map = 1U;
    ep->metrics.conn_created_cnt++;
    ep->metrics.conn_active_cnt++;
    FD_TEST( fd_slow_hs_client_init(
        conn, hs, ep->tls, hidx, odcid, NULL, ep->cfg.ack_delay_ns, sim->now ) == 0 );
    ep->metrics.hs_created_cnt++;
    ep->metrics.hs_active_cnt++;

    rec_emit_2pkt_ch( sim, conn, hs );
    return conn;
  }

  /* Retry=ON: do initial packet -> Retry -> then split retried ClientHello into 2 Initials */
  rec_impair_fn saved_fn  = sim->impair_fn;
  void *        saved_ctx = sim->impair_ctx;
  sim->impair_fn  = NULL;
  sim->impair_ctx = NULL;

  fd_slow_conn_t * conn = rec_sim_connect( sim );
  /* Deliver Client Initial #0 to server -> server sends Retry */
  rec_wire_ev_t ev;
  FD_TEST( rec_wire_pop_earliest( sim, &ev ) );
  sim->now = ev.deliver_ts;
  sim->wire_cnt = 0UL; /* drop the rest of the ClientHello */
  rec_deliver_wire_ev( sim, &ev );
  /* Pop Retry packet and apply manually without auto-flushing, then emit 2-pkt CH */
  FD_TEST( rec_wire_pop_earliest( sim, &ev ) );
  FD_TEST( ev.meta.ptype == REC_PTYPE_RETRY );
  sim->now = ev.deliver_ts;
  fd_slow_hs_t * hs = &sim->cli.ep.hs_pool[ conn->hs_idx ];
  FD_TEST( fd_slow_hs_rx_client_retry( conn, hs, ev.pkt.buf, ev.pkt.sz, sim->cli.ep.inflight_pool ) == 0 );
  sim->cli.ep.metrics.conn_retry_cnt++;

  /* Restore impairment hook BEFORE emitting the 2 retried ClientHello packets */
  sim->impair_fn  = saved_fn;
  sim->impair_ctx = saved_ctx;
  sim->ord_cnt[ REC_DIR_C2S ][ REC_PTYPE_INITIAL ] = 0U;

  rec_emit_2pkt_ch( sim, conn, hs );
  return conn;
}

static void
rec_queue_client_stream( rec_sim_t *      sim,
                         fd_slow_conn_t * cc,
                         uchar const *    data,
                         ulong            len ) {
  FD_TEST( sim->tx_stream_cnt < REC_STREAM_MAX );
  FD_TEST( len <= REC_STREAM_CAP );
  ulong sid = cc->tx_next_uni_stream_id;
  FD_TEST( (sid>>2) < cc->tx_max_streams_uni );
  cc->tx_next_uni_stream_id += 4UL;
  rec_tx_stream_t * ts = &sim->tx_streams[ sim->tx_stream_cnt++ ];
  fd_memset( ts, 0, sizeof(*ts) );
  ts->sid    = sid;
  ts->len    = len;
  ts->active = 1U;
  if( len ) fd_memcpy( ts->data, data, len );
  rec_flush_client_streams( sim, cc );
}

static int
rec_send_dgram( rec_sim_t *      sim,
                uint             dir,
                fd_slow_conn_t * conn,
                uchar const *    data,
                ulong            sz ) {
  slow_test_ep_t * ep = (dir == REC_DIR_C2S) ? &sim->cli.ep : &sim->srv.ep;
  return slow_test_ep_send_dgram( ep, conn, data, sz, NULL, sim->now );
}

/* Advance event-driven simulator until quiescent or end_ts or max_steps */

static ulong
rec_sim_run_until( rec_sim_t * sim,
                   long        end_ts,
                   ulong       max_steps ) {
  rec_sim_sync_opts( sim );
  ulong steps = 0UL;
  while( steps < max_steps ) {
    long w_ts = rec_wire_next_ts( sim );
    long c_ts = fd_wheel_next_deadline( &sim->cli.ep.wheel );
    long s_ts = fd_wheel_next_deadline( &sim->srv.ep.wheel );

    long next_ts = w_ts;
    if( c_ts < next_ts ) next_ts = c_ts;
    if( s_ts < next_ts ) next_ts = s_ts;

    if( next_ts == LONG_MAX || next_ts > end_ts ) break;
    if( next_ts > sim->now ) sim->now = next_ts;

    if( w_ts <= sim->now ) {
      rec_wire_ev_t ev;
      FD_TEST( rec_wire_pop_earliest( sim, &ev ) );
      rec_deliver_wire_ev( sim, &ev );
    } else if( c_ts <= sim->now ) {
      (void)slow_test_ep_service_timers( &sim->cli.ep, sim->now );
    } else {
      (void)slow_test_ep_service_timers( &sim->srv.ep, sim->now );
    }
    steps++;
  }
  return steps;
}

/* Strict resource & RFC 9002 invariant verification */

static ulong
rec_odcid_map_used( fd_slow_odcid_map_t const * map,
                    ulong                       ele_max ) {
  fd_slow_odcid_ele_t const * ele0 = fd_slow_odcid_map_ele0_const( map );
  ulong cnt = 0UL;
  for( ulong i=0UL; i<ele_max; i++ ) {
    if( ele0[ i ].occupied ) cnt++;
  }
  return cnt;
}

static ulong
rec_cid_map_used( fd_slow_cid_map_t const * map ) {
  ulong cnt = 0UL;
  for( uint i=0U; i<map->tbl_cnt; i++ ) {
    if( map->tbl[ i ].idx != FD_SLOW_IDX_NULL ) cnt++;
  }
  return cnt;
}

static void
rec_assert_quiescent( rec_sim_t *      sim,
                      fd_slow_conn_t * cc,
                      fd_slow_conn_t * sc,
                      ulong            max_timer_fires ) {
  FD_TEST( sim->max_unval_tx_excess == 0UL );
  FD_TEST( sim->cli_timer_fires <= max_timer_fires );
  FD_TEST( sim->srv_timer_fires <= max_timer_fires );

  FD_TEST( cc != NULL && sc != NULL );
  FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( sc->state == FD_SLOW_CONN_STATE_ACTIVE );
  FD_TEST( cc->hs_confirmed == 1U );
  FD_TEST( sc->hs_confirmed == 1U );
  FD_TEST( cc->hs_idx == FD_SLOW_IDX_NULL );
  FD_TEST( sc->hs_idx == FD_SLOW_IDX_NULL );
  FD_TEST( sc->hs_done_acked == 1U );
  FD_TEST( sc->ctrl_pn == FD_SLOW_PN_NONE );

  FD_TEST( cc->cc.bytes_in_flight == 0UL );
  FD_TEST( sc->cc.bytes_in_flight == 0UL );
  FD_TEST( cc->inflight_page_cnt == 0U );
  FD_TEST( sc->inflight_page_cnt == 0U );
  FD_TEST( fd_slow_inflight_verify( &cc->inflight, sim->cli.ep.inflight_pool, 0U ) == 0 );
  FD_TEST( fd_slow_inflight_verify( &sc->inflight, sim->srv.ep.inflight_pool, 0U ) == 0 );
  FD_TEST( fd_slow_inflight_pool_used( sim->cli.ep.inflight_pool ) == 0UL );
  FD_TEST( fd_slow_inflight_pool_used( sim->srv.ep.inflight_pool ) == 0UL );

  FD_TEST( fd_slow_conn_next_pto_deadline( cc, NULL, sim->cli.ep.inflight_pool, sim->now ) == LONG_MAX );
  FD_TEST( fd_slow_conn_next_pto_deadline( sc, NULL, sim->srv.ep.inflight_pool, sim->now ) == LONG_MAX );

  FD_TEST( sim->cli.ep.metrics.hs_active_cnt == 0UL );
  FD_TEST( sim->srv.ep.metrics.hs_active_cnt == 0UL );
  FD_TEST( fd_slow_ip_guard_active_cnt( sim->srv.ep.ip_guard ) == 0U );
  FD_TEST( fd_slow_ip_guard_verify( sim->srv.ep.ip_guard ) == 0 );
  FD_TEST( rec_odcid_map_used( &sim->srv.ep.odcid_map, sim->srv.ep.odcid_ele_max ) == 0UL );
}

static void
rec_assert_all_streams_exact( rec_sim_t * sim,
                              int         check_zero_dup ) {
  FD_TEST( sim->rx_stream_cnt == sim->tx_stream_cnt );
  for( ulong i=0UL; i<sim->tx_stream_cnt; i++ ) {
    rec_tx_stream_t const * ts = &sim->tx_streams[ i ];
    FD_TEST( ts->acked == 1U );
    rec_rx_stream_t const * rs = NULL;
    for( ulong j=0UL; j<sim->rx_stream_cnt; j++ ) {
      if( sim->rx_streams[ j ].sid == ts->sid ) {
        rs = &sim->rx_streams[ j ];
        break;
      }
    }
    FD_TEST( rs != NULL );
    FD_TEST( rs->complete == 1U );
    FD_TEST( rs->fin_len == ts->len );
    FD_TEST( memcmp( rs->data, ts->data, ts->len ) == 0 );
    if( check_zero_dup ) FD_TEST( rs->dup_bytes == 0UL );
  }
}

static void
rec_assert_teardown_clean( rec_sim_t * sim ) {
  for( uint i=0U; i<sim->cli.ep.cfg.conn_cnt; i++ ) {
    if( sim->cli.ep.conn_pool[ i ].state != FD_SLOW_CONN_STATE_INVALID ) {
      slow_test_finalize_conn( &sim->cli.ep, &sim->cli.ep.conn_pool[ i ], 0 );
    }
  }
  for( uint i=0U; i<sim->srv.ep.cfg.conn_cnt; i++ ) {
    if( sim->srv.ep.conn_pool[ i ].state != FD_SLOW_CONN_STATE_INVALID ) {
      slow_test_finalize_conn( &sim->srv.ep, &sim->srv.ep.conn_pool[ i ], 0 );
    }
  }
  FD_TEST( fd_wheel_is_empty( &sim->cli.ep.wheel ) );
  FD_TEST( fd_wheel_is_empty( &sim->srv.ep.wheel ) );
  FD_TEST( sim->cli.ep.conn_free_cnt == sim->cli.ep.cfg.conn_cnt );
  FD_TEST( sim->srv.ep.conn_free_cnt == sim->srv.ep.cfg.conn_cnt );
  FD_TEST( sim->cli.ep.metrics.hs_active_cnt == 0UL );
  FD_TEST( sim->srv.ep.metrics.hs_active_cnt == 0UL );
  FD_TEST( fd_slow_inflight_pool_used( sim->cli.ep.inflight_pool ) == 0UL );
  FD_TEST( fd_slow_inflight_pool_used( sim->srv.ep.inflight_pool ) == 0UL );
  FD_TEST( fd_slow_ip_guard_active_cnt( sim->srv.ep.ip_guard ) == 0U );
  FD_TEST( fd_slow_ip_guard_verify( sim->srv.ep.ip_guard ) == 0 );
  FD_TEST( rec_odcid_map_used( &sim->srv.ep.odcid_map, sim->srv.ep.odcid_ele_max ) == 0UL );
  FD_TEST( rec_cid_map_used( &sim->cli.ep.cid_map ) == 0UL );
  FD_TEST( rec_cid_map_used( &sim->srv.ep.cid_map ) == 0UL );
}

/* ====================================================================
   1. Deterministic Handshake Drop / Dup / Reorder Matrix
   ==================================================================== */

struct drop_rule_ctx {
  uint  dir;
  uint  ptype;
  ulong drop_ord_mask;
  int   only_ack_only;
  int   only_hs_done;
  ulong dropped;
};

static uint
impair_drop_rule( rec_sim_t *             sim,
                  rec_pkt_meta_t const *  meta,
                  slow_test_pkt_t const * pkt,
                  long                    out_delays[ 4 ],
                  void *                  ctx_ ) {
  (void)pkt;
  struct drop_rule_ctx * c = (struct drop_rule_ctx *)ctx_;
  out_delays[ 0 ] = sim->default_lat_ns;
  if( meta->dir == c->dir && meta->ptype == c->ptype ) {
    if( c->only_ack_only && !meta->ack_only ) return 1U;
    if( c->only_hs_done && !meta->has_hs_done ) return 1U;
    ulong bit = c->only_ack_only || c->only_hs_done ? c->dropped : (ulong)meta->ord;
    if( bit < 64UL && (c->drop_ord_mask & (1UL << bit)) ) {
      c->dropped++;
      return 0U;
    }
  }
  return 1U;
}

/* A ClientHello with a hybrid key share takes two Initial packets.  Each
   one lacking a token is answered with a Retry. */
#define REC_CH_PKT_CNT (2UL)

/* Scenario 1: Drop first one and two ClientHello flights -> verify PTO backoff + recovery */

FD_UNIT_TEST( rec_drop_client_initial ) {
  for( int retry=0; retry<=1; retry++ ) {
    for( int mtls=0; mtls<=1; mtls++ ) {
      for( ulong flights=1UL; flights<=2UL; flights++ ) {
        rec_sim_t sim;
        rec_sim_init( &sim, retry, mtls, 100U + (uint)(retry*8 + mtls*4 + (int)flights),
                      10000000000L, 30000000000L );
        sim.keep_tx_log = 1;

        struct drop_rule_ctx rule = { .dir = REC_DIR_C2S, .ptype = REC_PTYPE_INITIAL, .drop_ord_mask = fd_ulong_mask_lsb( (int)(flights*REC_CH_PKT_CNT) ) };
        sim.impair_fn  = impair_drop_rule;
        sim.impair_ctx = &rule;

        fd_slow_conn_t * cc = rec_sim_connect( &sim );
        rec_sim_run_until( &sim, sim.now + 15000000000L, 5000UL );

        fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
        rec_assert_quiescent( &sim, cc, sc, 64UL );
        FD_TEST( rule.dropped == flights*REC_CH_PKT_CNT );
        if( mtls ) {
          FD_TEST( sc->has_peer_pubkey == 1U );
          FD_TEST( memcmp( sc->peer_pubkey, sim.cli.ep.cfg.identity_pubkey, 32UL ) == 0 );
        }

        /* Verify exponential PTO backoff between ClientHello flights */
        long init_ts[ 3UL*REC_CH_PKT_CNT ];
        ulong init_n = 0UL;
        for( ulong i=0UL; i<sim.tx_log_cnt && init_n < 3UL*REC_CH_PKT_CNT; i++ ) {
          if( sim.tx_log[ i ].dir == REC_DIR_C2S && sim.tx_log[ i ].ptype == REC_PTYPE_INITIAL &&
              !sim.tx_log[ i ].ack_only ) {
            init_ts[ init_n++ ] = sim.tx_log[ i ].sent_ts;
          }
        }
        FD_TEST( init_n >= (flights+1UL)*REC_CH_PKT_CNT );
        for( ulong i=0UL; i<=flights; i++ ) FD_TEST( init_ts[ 2UL*i ] == init_ts[ 2UL*i+1UL ] );
        long dt0 = init_ts[ 2 ] - init_ts[ 0 ];
        FD_TEST( dt0 >= 950000000L && dt0 <= 1050000000L ); /* ~999 ms */
        if( flights == 2UL ) {
          long dt1 = init_ts[ 4 ] - init_ts[ 2 ];
          FD_TEST( dt1 >= 1950000000L && dt1 <= 2050000000L ); /* ~1998 ms = 2x */
        }

        rec_assert_teardown_clean( &sim );
        rec_sim_fini( &sim );
      }
    }
  }
}

/* Scenario 2: Drop Server Retries for one and two ClientHello flights -> fresh Retry + recovery */

FD_UNIT_TEST( rec_drop_server_retry ) {
  for( int mtls=0; mtls<=1; mtls++ ) {
    for( ulong flights=1UL; flights<=2UL; flights++ ) {
      rec_sim_t sim;
      rec_sim_init( &sim, 1, mtls, 200U + (uint)(mtls*4 + (int)flights), 10000000000L, 30000000000L );

      struct drop_rule_ctx rule = { .dir = REC_DIR_S2C, .ptype = REC_PTYPE_RETRY, .drop_ord_mask = fd_ulong_mask_lsb( (int)(flights*REC_CH_PKT_CNT) ) };
      sim.impair_fn  = impair_drop_rule;
      sim.impair_ctx = &rule;

      fd_slow_conn_t * cc = rec_sim_connect( &sim );
      rec_sim_run_until( &sim, sim.now + 15000000000L, 5000UL );

      fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
      rec_assert_quiescent( &sim, cc, sc, 64UL );
      FD_TEST( rule.dropped == flights*REC_CH_PKT_CNT );
      FD_TEST( sim.srv.ep.metrics.conn_retry_cnt == (flights+1UL)*REC_CH_PKT_CNT );
      FD_TEST( sim.cli.ep.metrics.conn_retry_cnt == 1UL );

      rec_assert_teardown_clean( &sim );
      rec_sim_fini( &sim );
    }
  }
}

/* Scenario 3: Duplicate Client Initial (pre-Retry and post-Retry) */

static uint
impair_dup_client_initial( rec_sim_t *             sim,
                           rec_pkt_meta_t const *  meta,
                           slow_test_pkt_t const * pkt,
                           long                    out_delays[ 4 ],
                           void *                  ctx_ ) {
  (void)pkt;
  (void)ctx_;
  if( meta->dir == REC_DIR_C2S && meta->ptype == REC_PTYPE_INITIAL ) {
    out_delays[ 0 ] = sim->default_lat_ns;
    out_delays[ 1 ] = sim->default_lat_ns + 2000000L; /* +2 ms */
    out_delays[ 2 ] = sim->default_lat_ns + 5000000L; /* +5 ms */
    return 3U;
  }
  out_delays[ 0 ] = sim->default_lat_ns;
  return 1U;
}

FD_UNIT_TEST( rec_dup_client_initial ) {
  for( int retry=0; retry<=1; retry++ ) {
    for( int mtls=0; mtls<=1; mtls++ ) {
      rec_sim_t sim;
      rec_sim_init( &sim, retry, mtls, 300U + (uint)(retry*2 + mtls), 10000000000L, 30000000000L );
      sim.impair_fn = impair_dup_client_initial;

      fd_slow_conn_t * cc = rec_sim_connect( &sim );
      rec_sim_run_until( &sim, sim.now + 5000000000L, 5000UL );

      fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
      rec_assert_quiescent( &sim, cc, sc, 64UL );
      FD_TEST( sim.srv.ep.metrics.conn_created_cnt == 1UL );
      FD_TEST( sim.srv.ep.metrics.pkt_dup_cnt >= 2UL );
      if( retry ) {
        FD_TEST( sim.srv.ep.metrics.conn_retry_cnt == 3UL*REC_CH_PKT_CNT ); /* 3 copies of each pre-Retry Initial */
        FD_TEST( sim.cli.ep.metrics.conn_retry_cnt == 1UL ); /* client ignores dup Retries */
        FD_TEST( sim.srv.ep.metrics.conn_err_retry_replay_cnt == 0UL ); /* odcid_map caught post-Retry dups */
      }

      rec_assert_teardown_clean( &sim );
      rec_sim_fini( &sim );
    }
  }
}

/* Scenario 4: Drop Server Initial (ServerHello) while Server Handshake arrives first */

static uint
impair_drop_srv_init_hs_first( rec_sim_t *             sim,
                               rec_pkt_meta_t const *  meta,
                               slow_test_pkt_t const * pkt,
                               long                    out_delays[ 4 ],
                               void *                  ctx_ ) {
  (void)pkt;
  ulong * drop_cnt = (ulong *)ctx_;
  if( meta->dir == REC_DIR_S2C && meta->ptype == REC_PTYPE_INITIAL && meta->ord < *drop_cnt ) {
    return 0U; /* drop Server Initial (ServerHello) */
  }
  /* Deliver Server Handshake early so it arrives before any retransmitted ServerHello */
  if( meta->dir == REC_DIR_S2C && meta->ptype == REC_PTYPE_HS ) {
    out_delays[ 0 ] = 2000000L;
    return 1U;
  }
  out_delays[ 0 ] = sim->default_lat_ns;
  return 1U;
}

FD_UNIT_TEST( rec_drop_server_initial_hs_first ) {
  for( int retry=0; retry<=1; retry++ ) {
    for( int mtls=0; mtls<=1; mtls++ ) {
      for( int multi=0; multi<=1; multi++ ) {
        rec_sim_t sim;
        rec_sim_init( &sim, retry, mtls, 400U + (uint)(retry*4 + mtls*2 + multi),
                      10000000000L, 30000000000L );
        if( multi ) sim.hs_tx_mtu = 220UL; /* 3-4 Server Handshake packets */

        ulong drop_n = 1UL;
        sim.impair_fn  = impair_drop_srv_init_hs_first;
        sim.impair_ctx = &drop_n;

        fd_slow_conn_t * cc = rec_sim_connect( &sim );
        rec_sim_run_until( &sim, sim.now + 15000000000L, 5000UL );

        fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
        rec_assert_quiescent( &sim, cc, sc, 80UL );

        rec_assert_teardown_clean( &sim );
        rec_sim_fini( &sim );
      }
    }
  }
}

/* Scenario 5: Drop each individual packet (0, 1, last, all) of multi-packet Server Handshake flight */

FD_UNIT_TEST( rec_drop_server_hs_flight_matrix ) {
  for( int retry=0; retry<=1; retry++ ) {
    for( int mtls=0; mtls<=1; mtls++ ) {
      /* Measure baseline Server Handshake flight count at hs_tx_mtu = 200 */
      uint flight_cnt = 0U;
      {
        rec_sim_t probe;
        rec_sim_init( &probe, retry, mtls, 500U, 10000000000L, 30000000000L );
        probe.hs_tx_mtu = 200UL;
        rec_sim_connect( &probe );
        rec_sim_run_until( &probe, probe.now + 2000000000L, 1000UL );
        /* First flight is all S2C HS packets before client Finished ACK */
        flight_cnt = probe.ord_cnt[ REC_DIR_S2C ][ REC_PTYPE_HS ];
        if( flight_cnt > 1U ) flight_cnt--; /* exclude trailing Server HS ACK for Client Finished */
        FD_TEST( flight_cnt >= 3U );
        rec_sim_fini( &probe );
      }

      ulong masks[ 5 ] = {
        1UL << 0,                       /* drop pkt 0 */
        1UL << 1,                       /* drop pkt 1 */
        1UL << (flight_cnt - 1U),       /* drop last pkt */
        (1UL << flight_cnt) - 1UL,      /* drop ALL pkts */
        (1UL << 0) | (1UL << (flight_cnt - 1U)) /* drop pkt 0 + last */
      };

      for( uint m=0U; m<5U; m++ ) {
        rec_sim_t sim;
        rec_sim_init( &sim, retry, mtls, 510U + (uint)(retry*16 + mtls*8 + (int)m),
                      10000000000L, 30000000000L );
        sim.hs_tx_mtu = 200UL;

        struct drop_rule_ctx rule = {
          .dir = REC_DIR_S2C, .ptype = REC_PTYPE_HS, .drop_ord_mask = masks[ m ]
        };
        sim.impair_fn  = impair_drop_rule;
        sim.impair_ctx = &rule;

        fd_slow_conn_t * cc = rec_sim_connect( &sim );
        rec_sim_run_until( &sim, sim.now + 15000000000L, 5000UL );

        fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
        rec_assert_quiescent( &sim, cc, sc, 80UL );
        FD_TEST( rule.dropped >= 1UL );

        rec_assert_teardown_clean( &sim );
        rec_sim_fini( &sim );
      }
    }
  }
}

/* Scenario 6: Reverse / reorder multi-packet Server Handshake flight (Fin before Cert/EE) */

static uint
impair_reverse_srv_hs( rec_sim_t *             sim,
                       rec_pkt_meta_t const *  meta,
                       slow_test_pkt_t const * pkt,
                       long                    out_delays[ 4 ],
                       void *                  ctx_ ) {
  (void)pkt;
  (void)ctx_;
  if( meta->dir == REC_DIR_S2C && meta->ptype == REC_PTYPE_HS && meta->ord < 6U ) {
    /* Reverse arrival order: ord 0 arrives last (+35ms), ord 3 arrives first (+20ms),
       all AFTER ServerHello (+10ms) so HS keys are installed first. */
    out_delays[ 0 ] = 40000000L - (long)meta->ord * 4000000L;
    return 1U;
  }
  out_delays[ 0 ] = sim->default_lat_ns;
  return 1U;
}

FD_UNIT_TEST( rec_reverse_server_hs_flight ) {
  for( int retry=0; retry<=1; retry++ ) {
    for( int mtls=0; mtls<=1; mtls++ ) {
      rec_sim_t sim;
      rec_sim_init( &sim, retry, mtls, 600U + (uint)(retry*2 + mtls), 10000000000L, 30000000000L );
      sim.hs_tx_mtu = 190UL; /* 4 packets: EE, Cert, CV, Fin reversed */
      sim.impair_fn = impair_reverse_srv_hs;

      fd_slow_conn_t * cc = rec_sim_connect( &sim );
      rec_sim_run_until( &sim, sim.now + 5000000000L, 5000UL );

      fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
      rec_assert_quiescent( &sim, cc, sc, 64UL );

      rec_assert_teardown_clean( &sim );
      rec_sim_fini( &sim );
    }
  }
}

/* Scenario 7: Multi-packet ClientHello (reorder pkt 2 before pkt 1, drop pkt 1, drop pkt 2, dup) */

struct mp_ch_ctx {
  int mode; /* 0=reorder, 1=drop pkt0, 2=drop pkt1, 3=dup both */
};

static uint
impair_mp_ch( rec_sim_t *             sim,
              rec_pkt_meta_t const *  meta,
              slow_test_pkt_t const * pkt,
              long                    out_delays[ 4 ],
              void *                  ctx_ ) {
  (void)pkt;
  struct mp_ch_ctx * c = (struct mp_ch_ctx *)ctx_;
  out_delays[ 0 ] = sim->default_lat_ns;
  if( meta->dir == REC_DIR_C2S && meta->ptype == REC_PTYPE_INITIAL ) {
    if( c->mode == 0 ) {
      if( meta->ord == 0U ) out_delays[ 0 ] = 30000000L; /* pkt 1 delayed */
      if( meta->ord == 1U ) out_delays[ 0 ] = 10000000L; /* pkt 2 arrives FIRST */
      return 1U;
    } else if( c->mode == 1 ) {
      if( meta->ord == 0U ) return 0U; /* drop pkt 1 */
      return 1U;
    } else if( c->mode == 2 ) {
      if( meta->ord == 1U ) return 0U; /* drop pkt 2 */
      return 1U;
    } else if( c->mode == 3 && meta->ord < 2U ) {
      out_delays[ 0 ] = (meta->ord == 0U) ? 25000000L : 10000000L;
      out_delays[ 1 ] = out_delays[ 0 ] + 5000000L;
      return 2U;
    }
  }
  return 1U;
}

FD_UNIT_TEST( rec_multipkt_client_hello ) {
  for( int retry=0; retry<=1; retry++ ) {
    for( int mtls=0; mtls<=1; mtls++ ) {
      for( int mode=0; mode<4; mode++ ) {
        rec_sim_t sim;
        rec_sim_init( &sim, retry, mtls, 700U + (uint)(retry*16 + mtls*8 + mode),
                      10000000000L, 30000000000L );

        struct mp_ch_ctx ctx = { .mode = mode };
        sim.impair_fn  = impair_mp_ch;
        sim.impair_ctx = &ctx;

        fd_slow_conn_t * cc = rec_sim_connect_multipkt_ch( &sim, retry );
        rec_sim_run_until( &sim, sim.now + 15000000000L, 5000UL );

        fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
        rec_assert_quiescent( &sim, cc, sc, 80UL );
        FD_TEST( sim.srv.ep.metrics.conn_created_cnt == 1UL );

        rec_assert_teardown_clean( &sim );
        rec_sim_fini( &sim );
      }
    }
  }
}

/* Scenario 8: Drop Client Handshake(Finished) (and mTLS ClientCert / CV / Finished) */

FD_UNIT_TEST( rec_drop_client_hs_finished_and_mtls ) {
  for( int retry=0; retry<=1; retry++ ) {
    for( int mtls=0; mtls<=1; mtls++ ) {
      /* With mTLS + hs_tx_mtu=200, client sends 3+ Handshake packets (Cert, CV, Fin).
         Without mTLS, client sends 1 Handshake packet (Finished). */
      ulong masks[ 4 ] = { 0x1UL, 0x2UL, 0x4UL, 0x7UL };
      uint  ncases     = mtls ? 4U : 1U;
      for( uint k=0U; k<ncases; k++ ) {
        rec_sim_t sim;
        rec_sim_init( &sim, retry, mtls, 800U + (uint)(retry*16 + mtls*8 + (int)k),
                      10000000000L, 30000000000L );
        if( mtls ) sim.hs_tx_mtu = 200UL;

        struct drop_rule_ctx rule = {
          .dir = REC_DIR_C2S, .ptype = REC_PTYPE_HS, .drop_ord_mask = masks[ k ]
        };
        sim.impair_fn  = impair_drop_rule;
        sim.impair_ctx = &rule;

        fd_slow_conn_t * cc = rec_sim_connect( &sim );
        rec_sim_run_until( &sim, sim.now + 15000000000L, 5000UL );

        fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
        rec_assert_quiescent( &sim, cc, sc, 80UL );
        FD_TEST( rule.dropped >= 1UL );
        if( mtls ) FD_TEST( sc->has_peer_pubkey == 1U );

        rec_assert_teardown_clean( &sim );
        rec_sim_fini( &sim );
      }
    }
  }
}

/* Scenario 9: Reorder Client Handshake(Finished) + 1-RTT(STREAM) (1-RTT arrives before Finished) */

static uint
impair_1rtt_before_finished( rec_sim_t *             sim,
                             rec_pkt_meta_t const *  meta,
                             slow_test_pkt_t const * pkt,
                             long                    out_delays[ 4 ],
                             void *                  ctx_ ) {
  (void)pkt;
  (void)ctx_;
  if( meta->dir == REC_DIR_C2S && meta->ptype == REC_PTYPE_HS ) {
    out_delays[ 0 ] = 40000000L; /* delay Finished */
    return 1U;
  }
  if( meta->dir == REC_DIR_C2S && meta->ptype == REC_PTYPE_1RTT && meta->ord == 0U ) {
    out_delays[ 0 ] = 5000000L;  /* 1-RTT STREAM arrives before Finished */
    return 1U;
  }
  out_delays[ 0 ] = sim->default_lat_ns;
  return 1U;
}

FD_UNIT_TEST( rec_reorder_finished_and_1rtt_stream ) {
  for( int retry=0; retry<=1; retry++ ) {
    for( int mtls=0; mtls<=1; mtls++ ) {
      rec_sim_t sim;
      rec_sim_init( &sim, retry, mtls, 900U + (uint)(retry*2 + mtls), 10000000000L, 30000000000L );
      sim.impair_fn = impair_1rtt_before_finished;

      fd_slow_conn_t * cc = rec_sim_connect( &sim );
      /* Step until client transitions to ACTIVE with Finished still in flight */
      while( cc->state != FD_SLOW_CONN_STATE_ACTIVE ) {
        FD_TEST( rec_sim_run_until( &sim, sim.now + 10000000000L, 1UL ) == 1UL );
      }
      /* Immediately send 1-RTT STREAM while Finished is still in flight on the wire */
      uchar payload[ 128 ];
      for( ulong i=0UL; i<sizeof(payload); i++ ) payload[ i ] = (uchar)(0xa0U ^ i);
      rec_queue_client_stream( &sim, cc, payload, sizeof(payload) );

      rec_sim_run_until( &sim, sim.now + 15000000000L, 5000UL );

      fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
      rec_assert_quiescent( &sim, cc, sc, 80UL );
      FD_TEST( sim.srv.ep.metrics.pkt_no_key_cnt[ FD_SLOW_ENC_APP ] >= 1UL );
      rec_assert_all_streams_exact( &sim, 1 );

      rec_assert_teardown_clean( &sim );
      rec_sim_fini( &sim );
    }
  }
}

/* Scenario 10: Drop Server HANDSHAKE_DONE (1x, 2x, 3x) -> inline ctrl_pn PTO */

FD_UNIT_TEST( rec_drop_handshake_done ) {
  for( int retry=0; retry<=1; retry++ ) {
    for( int mtls=0; mtls<=1; mtls++ ) {
      for( uint drops=1U; drops<=3U; drops++ ) {
        rec_sim_t sim;
        rec_sim_init( &sim, retry, mtls, 1000U + (uint)(retry*8 + mtls*4 + (int)drops),
                      10000000000L, 30000000000L );

        struct drop_rule_ctx rule = {
          .dir           = REC_DIR_S2C,
          .ptype         = REC_PTYPE_1RTT,
          .drop_ord_mask = (1UL << drops) - 1UL,
          .only_hs_done  = 1
        };
        sim.impair_fn  = impair_drop_rule;
        sim.impair_ctx = &rule;

        fd_slow_conn_t * cc = rec_sim_connect( &sim );
        rec_sim_run_until( &sim, sim.now + 15000000000L, 5000UL );

        fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
        rec_assert_quiescent( &sim, cc, sc, 80UL );
        FD_TEST( rule.dropped == (ulong)drops );
        FD_TEST( sc->hs_done_acked == 1U );
        FD_TEST( sc->ctrl_pn == FD_SLOW_PN_NONE );
        FD_TEST( sc->inflight_page_cnt == 0U );

        rec_assert_teardown_clean( &sim );
        rec_sim_fini( &sim );
      }
    }
  }
}

/* Scenario 11: Drop ACKs only (client ACKs dropped, server ACKs dropped) across Initial/HS/1-RTT */

FD_UNIT_TEST( rec_drop_acks_only ) {
  for( int retry=0; retry<=1; retry++ ) {
    for( uint dir=0U; dir<=1U; dir++ ) {
      for( uint ptype=0U; ptype<=3U; ptype++ ) {
        if( ptype == REC_PTYPE_RETRY ) continue;
        rec_sim_t sim;
        rec_sim_init( &sim, retry, 1, 1100U + (uint)(retry*16 + (int)dir*8 + (int)ptype),
                      10000000000L, 30000000000L );

        struct drop_rule_ctx rule = {
          .dir           = dir,
          .ptype         = ptype,
          .drop_ord_mask = 0x3UL, /* drop first 2 ACK-only packets of this level */
          .only_ack_only = 1
        };
        sim.impair_fn  = impair_drop_rule;
        sim.impair_ctx = &rule;

        fd_slow_conn_t * cc = rec_sim_connect( &sim );
        rec_sim_run_until( &sim, sim.now + 10000000000L, 5000UL );
        FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );

        /* Also exercise 1-RTT STREAM with ACK-only drops */
        uchar msg[ 96 ];
        for( ulong i=0UL; i<sizeof(msg); i++ ) msg[ i ] = (uchar)(0x55U + i);
        rec_queue_client_stream( &sim, cc, msg, sizeof(msg) );
        rec_sim_run_until( &sim, sim.now + 10000000000L, 5000UL );

        fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
        rec_assert_quiescent( &sim, cc, sc, 100UL );
        rec_assert_all_streams_exact( &sim, 1 );

        rec_assert_teardown_clean( &sim );
        rec_sim_fini( &sim );
      }
    }
  }
}

/* Scenario 12: 2x / 3x duplicate EVERY packet across the entire connection */

static uint
impair_dup_all( rec_sim_t *             sim,
                rec_pkt_meta_t const *  meta,
                slow_test_pkt_t const * pkt,
                long                    out_delays[ 4 ],
                void *                  ctx_ ) {
  (void)meta;
  (void)pkt;
  uint n = *(uint *)ctx_;
  for( uint i=0U; i<n; i++ ) {
    out_delays[ i ] = sim->default_lat_ns + (long)i * 1500000L;
  }
  return n;
}

FD_UNIT_TEST( rec_dup_every_packet ) {
  for( int retry=0; retry<=1; retry++ ) {
    for( int mtls=0; mtls<=1; mtls++ ) {
      for( uint copies=2U; copies<=3U; copies++ ) {
        rec_sim_t sim;
        rec_sim_init( &sim, retry, mtls, 1200U + (uint)(retry*8 + mtls*4 + (int)copies),
                      10000000000L, 30000000000L );
        sim.hs_tx_mtu  = 220UL;
        sim.impair_fn  = impair_dup_all;
        sim.impair_ctx = &copies;

        fd_slow_conn_t * cc = rec_sim_connect( &sim );
        rec_sim_run_until( &sim, sim.now + 5000000000L, 5000UL );
        fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
        FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE && sc->state == FD_SLOW_CONN_STATE_ACTIVE );

        /* Send 3 streams + bidirectional datagrams under 2x/3x duplication */
        for( ulong s=0UL; s<3UL; s++ ) {
          uchar buf[ 300 ];
          for( ulong i=0UL; i<sizeof(buf); i++ ) buf[ i ] = (uchar)((s * 37UL + i) & 0xffUL);
          rec_queue_client_stream( &sim, cc, buf, sizeof(buf) );
        }
        uchar dg[ 32 ];
        dg[ 0 ] = 1U;
        fd_memset( dg + 1, 0xcd, 31UL );
        FD_TEST( rec_send_dgram( &sim, REC_DIR_C2S, cc, dg, sizeof(dg) ) == SLOW_TEST_SEND_OK );
        dg[ 0 ] = 2U;
        FD_TEST( rec_send_dgram( &sim, REC_DIR_S2C, sc, dg, sizeof(dg) ) == SLOW_TEST_SEND_OK );

        rec_sim_run_until( &sim, sim.now + 5000000000L, 5000UL );

        rec_assert_quiescent( &sim, cc, sc, 128UL );
        rec_assert_all_streams_exact( &sim, 1 /* no duplicate stream bytes */ );
        FD_TEST( sim.cli.ep.metrics.pkt_dup_cnt > 0UL );
        FD_TEST( sim.srv.ep.metrics.pkt_dup_cnt > 0UL );
        FD_TEST( sim.srv.ep.rec.dgram_rx_cnt == 1UL );
        FD_TEST( sim.cli.ep.rec.dgram_rx_cnt == 1UL );

        rec_assert_teardown_clean( &sim );
        rec_sim_fini( &sim );
      }
    }
  }
}

/* ====================================================================
   2. RFC 9002 PTO & Loss-Timer Spec Audits
   ==================================================================== */

/* Audit 1: Packet-threshold loss (>=3 higher PNs ACKed) + Time-threshold loss (1.125*RTT) */

FD_UNIT_TEST( rec_rfc9002_pkt_and_time_loss_threshold ) {
  /* Subcase A: Packet-threshold loss in 1-RTT retransmits IMMEDIATELY on ACK without waiting for PTO/timer */
  {
    rec_sim_t sim;
    rec_sim_init( &sim, 0, 0, 1300U, 10000000000L, 30000000000L );
    sim.default_lat_ns = 50000000L; /* 50 ms one-way => 100 ms RTT, loss_delay = 112.5 ms */

    fd_slow_conn_t * cc = rec_sim_connect( &sim );
    rec_sim_run_until( &sim, sim.now + 5000000000L, 5000UL );
    fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
    rec_assert_quiescent( &sim, cc, sc, 64UL );

    /* Drop ONLY the very next C2S 1-RTT packet (stream 0) while letting streams 1..3 through */
    uint next_ord = sim.ord_cnt[ REC_DIR_C2S ][ REC_PTYPE_1RTT ];
    struct drop_rule_ctx rule = {
      .dir           = REC_DIR_C2S,
      .ptype         = REC_PTYPE_1RTT,
      .drop_ord_mask = 1UL << next_ord
    };
    sim.impair_fn  = impair_drop_rule;
    sim.impair_ctx = &rule;
    ulong pto_before = sim.cli_pto_fires;

    long send_ts = sim.now;
    for( ulong s=0UL; s<4UL; s++ ) {
      uchar buf[ 40 ];
      fd_memset( buf, (int)(0x30U + s), sizeof(buf) );
      rec_queue_client_stream( &sim, cc, buf, sizeof(buf) );
    }
    /* Packet-threshold loss retransmits stream 0 on OOO ACK before loss_delay or PTO */
    rec_sim_run_until( &sim, send_ts + 110000000L, 2000UL );
    FD_TEST( sim.cli_pto_fires == pto_before );
    FD_TEST( sim.tx_streams[ 0 ].has_retx == 0U );
    FD_TEST( cc->cc.pto_cnt == 0U );

    /* Finish delivery */
    rec_sim_run_until( &sim, sim.now + 2000000000L, 2000UL );
    rec_assert_quiescent( &sim, cc, sc, 100UL );
    rec_assert_all_streams_exact( &sim, 1 );
    rec_assert_teardown_clean( &sim );
    rec_sim_fini( &sim );
  }

  /* Subcase B: Time-threshold loss (only 1 higher PN ACKed) fires at 1.125*RTT,
     suppresses PTO, and never spins at 2 us. */
  {
    rec_sim_t sim;
    rec_sim_init( &sim, 0, 0, 1301U, 10000000000L, 30000000000L );
    sim.default_lat_ns = 20000000L; /* 20 ms one-way => 40 ms RTT, loss_delay = 45 ms, PTO >= 65 ms */

    fd_slow_conn_t * cc = rec_sim_connect( &sim );
    rec_sim_run_until( &sim, sim.now + 5000000000L, 5000UL );
    fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
    rec_assert_quiescent( &sim, cc, sc, 64UL );

    uint next_ord = sim.ord_cnt[ REC_DIR_C2S ][ REC_PTYPE_1RTT ];
    struct drop_rule_ctx rule = {
      .dir           = REC_DIR_C2S,
      .ptype         = REC_PTYPE_1RTT,
      .drop_ord_mask = 1UL << next_ord
    };
    sim.impair_fn  = impair_drop_rule;
    sim.impair_ctx = &rule;
    sim.keep_tx_log = 1;
    sim.tx_log_cnt  = 0UL;

    long send_ts = sim.now;
    ulong pto_before = sim.cli_pto_fires;
    uchar m0[ 40 ];
    fd_memset( m0, 0xaa, sizeof(m0) );
    uchar m1[ 40 ];
    fd_memset( m1, 0xbb, sizeof(m1) );
    rec_queue_client_stream( &sim, cc, m0, sizeof(m0) ); /* dropped */
    rec_queue_client_stream( &sim, cc, m1, sizeof(m1) ); /* delivered & ACKed -> gap of 1 < 3 */

    long expected_loss_delay = fd_slow_loss_delay( &cc->rtt );
    long expected_pto        = fd_slow_pto_ns( &cc->rtt, cc->peer_max_ack_delay_ns, 1, 0U );
    FD_TEST( expected_loss_delay < expected_pto );

    rec_sim_run_until( &sim, send_ts + 2000000000L, 2000UL );

    /* Loss timer fires once without spinning, and PTO count stays zero */
    FD_TEST( sim.cli_pto_fires == pto_before + 1UL );
    FD_TEST( cc->cc.pto_cnt == 0U );

    /* Find the retransmission timestamp of m0 (3rd C2S 1-RTT packet in tx_log) */
    long retx_ts = 0L;
    ulong c2s_1rtt = 0UL;
    for( ulong i=0UL; i<sim.tx_log_cnt; i++ ) {
      if( sim.tx_log[ i ].dir == REC_DIR_C2S && sim.tx_log[ i ].ptype == REC_PTYPE_1RTT &&
          !sim.tx_log[ i ].ack_only ) {
        c2s_1rtt++;
        if( c2s_1rtt == 3UL ) {
          retx_ts = sim.tx_log[ i ].sent_ts;
          break;
        }
      }
    }
    FD_TEST( retx_ts > send_ts );
    long elapsed = retx_ts - send_ts;
    FD_TEST( elapsed >= expected_loss_delay - 2000000L );
    FD_TEST( elapsed <  expected_pto );

    rec_assert_quiescent( &sim, cc, sc, 100UL );
    rec_assert_all_streams_exact( &sim, 1 );
    rec_assert_teardown_clean( &sim );
    rec_sim_fini( &sim );
  }
}

/* Audit 2: PTO exponential backoff measurement + clean abort after FD_SLOW_PTO_CNT_MAX */

static uint
impair_blackhole_all( rec_sim_t *             sim,
                      rec_pkt_meta_t const *  meta,
                      slow_test_pkt_t const * pkt,
                      long                    out_delays[ 4 ],
                      void *                  ctx_ ) {
  (void)sim;
  (void)meta;
  (void)pkt;
  (void)out_delays;
  (void)ctx_;
  return 0U;
}

FD_UNIT_TEST( rec_rfc9002_pto_exponential_backoff_and_abort ) {
  /* Subcase A: Blackhole on Initial verifies exponential PTO backoff and abort */
  {
    rec_sim_t sim;
    /* Large hs_ttl (1000s) so PTO_CNT_MAX aborts before hs_ttl */
    rec_sim_init( &sim, 0, 0, 1400U, 10000000000L, 1000000000000L );
    sim.pto_abort_enabled = 1;
    sim.keep_tx_log       = 1;
    sim.impair_fn         = impair_blackhole_all;

    fd_slow_conn_t * cc = rec_sim_connect( &sim );
    (void)cc;

    /* Sum of 999ms * (1 + 2 + 4 + 8 + 16 + 32 + 64 + 128 + 256) = ~511 s */
    rec_sim_run_until( &sim, sim.now + 700000000000L, 5000UL );

    /* Connection MUST have aborted cleanly after FD_SLOW_PTO_CNT_MAX (8) retries */
    FD_TEST( sim.cli.ep.metrics.conn_timeout_cnt == 1UL );
    FD_TEST( sim.cli.ep.metrics.conn_active_cnt  == 0UL );
    FD_TEST( sim.cli.ep.metrics.hs_active_cnt    == 0UL );

    /* ClientHello flight plus FD_SLOW_PTO_CNT_MAX PTO retransmits before abort */
    FD_TEST( sim.tx_log_cnt == ((ulong)FD_SLOW_PTO_CNT_MAX + 1UL)*REC_CH_PKT_CNT );

    long base_pto = fd_slow_pto_ns( &((fd_slow_rtt_t){ .smoothed_rtt = FD_SLOW_INITIAL_RTT_NS,
                                                       .rttvar = FD_SLOW_INITIAL_RTT_NS / 2L }),
                                    0L, 0, 0U ); /* 999 ms */
    for( uint k=0U; k<FD_SLOW_PTO_CNT_MAX; k++ ) {
      long actual   = sim.tx_log[ (k + 1UL)*REC_CH_PKT_CNT ].sent_ts - sim.tx_log[ k*REC_CH_PKT_CNT ].sent_ts;
      long expected = base_pto << k;
      /* Within wheel L3 bucket granularity (~8.4 ms) + small rounding margin */
      FD_TEST( actual >= expected - 2000000L );
      FD_TEST( actual <= expected + 20000000L );
    }

    rec_assert_teardown_clean( &sim );
    rec_sim_fini( &sim );
  }

  /* Subcase B: Blackhole on 1-RTT -> exact exponential backoff + clean abort + 0 leaks */
  {
    rec_sim_t sim;
    rec_sim_init( &sim, 0, 0, 1401U, 10000000000L, 30000000000L );
    sim.pto_abort_enabled = 1;
    sim.default_lat_ns    = 10000000L; /* 20 ms RTT */

    fd_slow_conn_t * cc = rec_sim_connect( &sim );
    rec_sim_run_until( &sim, sim.now + 5000000000L, 5000UL );
    fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
    rec_assert_quiescent( &sim, cc, sc, 64UL );

    long base_pto = fd_slow_pto_ns( &cc->rtt, cc->peer_max_ack_delay_ns, 1, 0U );
    sim.keep_tx_log = 1;
    sim.tx_log_cnt  = 0UL;
    sim.impair_fn   = impair_blackhole_all;

    uchar msg[ 32 ];
    fd_memset( msg, 0x77, sizeof(msg) );
    rec_queue_client_stream( &sim, cc, msg, sizeof(msg) );

    rec_sim_run_until( &sim, sim.now + 60000000000L, 5000UL );

    FD_TEST( sim.cli.ep.metrics.conn_timeout_cnt == 1UL );
    FD_TEST( sim.cli.ep.metrics.conn_active_cnt  == 0UL );
    FD_TEST( sim.tx_log_cnt == (ulong)FD_SLOW_PTO_CNT_MAX + 1UL );

    for( uint k=0U; k<FD_SLOW_PTO_CNT_MAX; k++ ) {
      long actual   = sim.tx_log[ k + 1U ].sent_ts - sim.tx_log[ k ].sent_ts;
      long expected = base_pto << k;
      FD_TEST( actual >= expected - 2000000L );
      FD_TEST( actual <= expected + 20000000L );
    }

    rec_assert_teardown_clean( &sim );
    rec_sim_fini( &sim );
  }
}

/* Audit 3: Per-PN-space PTO independence, RFC 9002 §6.2.1 & §6.2.2.1 anti-deadlock */

FD_UNIT_TEST( rec_rfc9002_per_space_independence_and_anti_deadlock ) {
  /* Subcase A (RFC 9002 Section 6.2.2.1): client with no packets in flight
     arms Initial anti-deadlock PTO to unblock an amp-blocked server. */
  {
    rec_sim_t sim;
    rec_sim_init( &sim, 0, 1, 1500U, 10000000000L, 30000000000L );
    sim.hs_tx_mtu = 200UL;

    fd_slow_conn_t * cc = rec_sim_connect( &sim );
    /* Deliver ClientHello to server */
    rec_wire_ev_t ev;
    for( ulong i=0UL; i<REC_CH_PKT_CNT; i++ ) {
      FD_TEST( rec_wire_pop_earliest( &sim, &ev ) );
      sim.now = ev.deliver_ts;
      rec_deliver_wire_ev( &sim, &ev );
    }

    /* Drop ServerHello and server Handshake flight */
    fd_slow_conn_t * sc  = sim.srv.ep.rec.last_conn;
    fd_slow_hs_t *   shs = &sim.srv.ep.hs_pool[ sc->hs_idx ];
    FD_TEST( sc != NULL && shs->active && !shs->addr_validated );
    sim.wire_cnt = 0UL;

    /* Exhaust unvalidated server 3x amplification budget */
    shs->tx_bytes_unval = 3UL * shs->rx_bytes_unval;
    FD_TEST( fd_slow_hs_tx_budget( shs ) == 0UL );
    slow_test_sync_timers( &sim.srv.ep, sc, sim.now );

    /* RFC 9002 Section 6.2.1: amp-blocked server does not arm PTO */
    FD_TEST( fd_slow_conn_next_pto_deadline( sc, shs, sim.srv.ep.inflight_pool, sim.now ) == LONG_MAX );

    /* Simulate client Initial ACK so client has zero packets in flight */
    fd_slow_hs_t * chs = &sim.cli.ep.hs_pool[ cc->hs_idx ];
    fd_slow_inflight_remove_all(
        &chs->inflight[ 0 ], sim.cli.ep.inflight_pool, &chs->inflight_page_cnt[ 0 ] );
    cc->cc.bytes_in_flight  = 0UL;
    chs->inflight_bytes[ 0 ] = 0UL;
    chs->largest_acked_pn[ 0 ] = 0UL;
    slow_test_sync_timers( &sim.cli.ep, cc, sim.now );

    /* RFC 9002 Section 6.2.2.1: client arms Initial anti-deadlock PTO */
    long cli_pto = fd_slow_conn_next_pto_deadline( cc, chs, sim.cli.ep.inflight_pool, sim.now );
    FD_TEST( cli_pto != LONG_MAX && cli_pto > sim.now );

    /* Client anti-deadlock Initial PTO unblocks server and completes handshake */
    rec_sim_run_until( &sim, sim.now + 15000000000L, 5000UL );
    rec_assert_quiescent( &sim, cc, sc, 80UL );

    rec_assert_teardown_clean( &sim );
    rec_sim_fini( &sim );
  }

  /* Subcase B (RFC 9002 Section 6.2.2.1): after discarding Initial keys
     with nothing in flight, client arms Handshake anti-deadlock PTO. */
  {
    rec_sim_t sim;
    rec_sim_init( &sim, 0, 1, 1501U, 10000000000L, 30000000000L );
    sim.hs_tx_mtu = 200UL;

    fd_slow_conn_t * cc = rec_sim_connect( &sim );
    /* Deliver ClientHello -> Server emits ServerHello + 3-4 HS packets */
    rec_wire_ev_t ev;
    for( ulong i=0UL; i<REC_CH_PKT_CNT; i++ ) {
      FD_TEST( rec_wire_pop_earliest( &sim, &ev ) );
      sim.now = ev.deliver_ts;
      rec_deliver_wire_ev( &sim, &ev );
    }

    fd_slow_conn_t * sc  = sim.srv.ep.rec.last_conn;
    fd_slow_hs_t *   shs = &sim.srv.ep.hs_pool[ sc->hs_idx ];

    /* Deliver ONLY ServerHello (2 Initials) + Handshake pkt 0 to client; drop remaining Server HS pkts */
    int delivered_sh = 0;
    int delivered_hs0 = 0;
    while( rec_wire_pop_earliest( &sim, &ev ) ) {
      sim.now = ev.deliver_ts;
      if( ev.meta.dir == REC_DIR_S2C && ev.meta.ptype == REC_PTYPE_INITIAL && !ev.meta.ack_only ) {
        delivered_sh = 1;
        rec_deliver_wire_ev( &sim, &ev );
      } else if( ev.meta.dir == REC_DIR_S2C && ev.meta.ptype == REC_PTYPE_HS && !delivered_hs0 ) {
        delivered_hs0 = 1;
        rec_deliver_wire_ev( &sim, &ev );
      }
      /* Drop remaining server Handshake packets and client ACKs */
    }
    FD_TEST( delivered_sh && delivered_hs0 );

    fd_slow_hs_t * chs = &sim.cli.ep.hs_pool[ cc->hs_idx ];
    FD_TEST( chs->init_discarded == 1U );
    FD_TEST( chs->has_hs_keys == 1U );
    FD_TEST( chs->tls.tx[ 1 ].len == 0U );
    FD_TEST( chs->inflight_page_cnt[ 1 ] == 0U );
    FD_TEST( cc->cc.bytes_in_flight == 0UL );

    /* Force server to anti-amplification limit (0 budget, unvalidated) */
    FD_TEST( !shs->addr_validated );
    shs->tx_bytes_unval = 3UL * shs->rx_bytes_unval;
    FD_TEST( fd_slow_hs_tx_budget( shs ) == 0UL );
    slow_test_sync_timers( &sim.srv.ep, sc, sim.now );
    FD_TEST( fd_slow_conn_next_pto_deadline( sc, shs, sim.srv.ep.inflight_pool, sim.now ) == LONG_MAX );

    /* Client arms Handshake anti-deadlock PTO */
    long cli_pto = fd_slow_conn_next_pto_deadline( cc, chs, sim.cli.ep.inflight_pool, sim.now );
    FD_TEST( cli_pto != LONG_MAX && cli_pto > sim.now );

    /* Client Handshake PING validates address and completes the handshake */
    rec_sim_run_until( &sim, sim.now + 15000000000L, 5000UL );
    rec_assert_quiescent( &sim, cc, sc, 80UL );

    rec_assert_teardown_clean( &sim );
    rec_sim_fini( &sim );
  }

  /* Subcase C (RFC 9002 Section 6.2.1): 1-RTT PTO confirmation gate and
     client PTO backoff preservation on Initial ACK. */
  {
    void * pool_mem = aligned_alloc( fd_slow_inflight_pool_align(), fd_slow_inflight_pool_footprint( 16UL ) );
    FD_TEST( pool_mem != NULL );
    fd_slow_inflight_page_t * pool =
        fd_slow_inflight_pool_join( fd_slow_inflight_pool_new( pool_mem, 16UL ) );
    FD_TEST( pool != NULL );

    long t0 = 1000000000L;
    fd_slow_conn_t conn;
    fd_slow_conn_init( &conn, 0U, 0x1111UL, 0x0a000001U, 8000U, 0x0a000002U, 40000U,
                       0, 65536UL, 65536UL, 16UL, 0UL, 0L, t0 );
    conn.state        = FD_SLOW_CONN_STATE_ACTIVE;
    conn.hs_confirmed = 0U;
    uchar ae = FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING;
    FD_TEST( fd_slow_inflight_insert( &conn.inflight, pool, &conn.inflight_page_cnt, 8U,
                                      0UL, t0, 200U, FD_SLOW_INFLIGHT_TYPE_STREAM, ae ) != NULL );
    conn.tx_pktnum     = 1UL;
    conn.last_ae_tx_ts = t0;

    /* 1-RTT PTO stays disarmed until handshake confirmation */
    FD_TEST( fd_slow_conn_next_pto_deadline( &conn, NULL, pool, t0 ) == LONG_MAX );
    FD_TEST( fd_slow_conn_on_pto( &conn, NULL, pool, t0 + 10000000000L ) == 0UL );
    FD_TEST( conn.send_ping == 0U );

    /* Arm 1-RTT PTO once handshake is confirmed */
    conn.hs_confirmed = 1U;
    FD_TEST( fd_slow_conn_next_pto_deadline( &conn, NULL, pool, t0 ) != LONG_MAX );

    /* Client receiving Initial ACK MUST NOT reset cc.pto_cnt */
    fd_slow_hs_t hs;
    uchar odcid[ 8 ] = { 1,2,3,4,5,6,7,8 };
    fd_slow_hs_init( &hs, 0U, 0U, odcid, 8UL, 1, t0 );
    conn.hs_confirmed = 0U;
    conn.state        = FD_SLOW_CONN_STATE_HANDSHAKING;
    FD_TEST( fd_slow_inflight_insert( &hs.inflight[ 0 ], pool, &hs.inflight_page_cnt[ 0 ], 8U,
                                      0UL, t0, 1200U, FD_SLOW_INFLIGHT_TYPE_CRYPTO, ae ) != NULL );
    hs.tx_pn[ 0 ]          = 1UL;
    hs.inflight_bytes[ 0 ] = 1200UL;
    conn.cc.bytes_in_flight = 1200UL;
    conn.cc.pto_cnt        = 3U;

    fd_slow_ack_range_t r0 = { .lo = 0UL, .hi = 0UL };
    uchar ack_buf[ 32 ];
    ulong ack_sz = fd_slow_enc_ack( ack_buf, sizeof(ack_buf), &r0, 1UL, 0UL );
    FD_TEST( ack_sz > 0UL );
    ulong err_c = 0UL;
    ulong err_f = 0UL;
    FD_TEST( fd_slow_hs_rx_frames( &conn, &hs, FD_SLOW_ENC_INITIAL, 0UL,
                                   ack_buf, ack_sz, pool, t0 + 10000000L, &err_c, &err_f ) == FD_SLOW_RX_OK );
    FD_TEST( conn.cc.pto_cnt == 3U );

    /* Receiving Handshake ACK DOES reset cc.pto_cnt */
    FD_TEST( fd_slow_inflight_insert( &hs.inflight[ 1 ], pool, &hs.inflight_page_cnt[ 1 ], 8U,
                                      0UL, t0 + 20000000L, 200U, FD_SLOW_INFLIGHT_TYPE_CRYPTO, ae ) != NULL );
    hs.tx_pn[ 1 ]          = 1UL;
    hs.inflight_bytes[ 1 ] = 200UL;
    conn.cc.bytes_in_flight = 200UL;
    FD_TEST( fd_slow_hs_rx_frames( &conn, &hs, FD_SLOW_ENC_HANDSHAKE, 0UL,
                                   ack_buf, ack_sz, pool, t0 + 30000000L, &err_c, &err_f ) == FD_SLOW_RX_OK );
    FD_TEST( conn.cc.pto_cnt == 0U );

    fd_slow_hs_fini( &hs, pool, &conn.cc );
    fd_slow_conn_fini( &conn, pool );
    fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( pool ) );
    free( pool_mem );
  }
}

/* Audit 3b: Packet-threshold loss on ACK covering non-inflight ACK-only PNs */

FD_UNIT_TEST( rec_hs_pkt_loss_on_non_inflight_ack ) {
  {
    void * pool_mem = aligned_alloc( fd_slow_inflight_pool_align(), fd_slow_inflight_pool_footprint( 16UL ) );
    FD_TEST( pool_mem != NULL );
    fd_slow_inflight_page_t * pool =
        fd_slow_inflight_pool_join( fd_slow_inflight_pool_new( pool_mem, 16UL ) );
    FD_TEST( pool != NULL );

    long t0 = 1000000000L;
    fd_slow_conn_t conn;
    fd_slow_conn_init( &conn, 0U, 0x4444UL, 0x0a000001U, 40000U, 0x0a000002U, 8000U,
                       1, 65536UL, 65536UL, 16UL, 0UL, 0L, t0 );
    fd_slow_hs_t hs;
    uchar odcid[ 8 ] = { 9,8,7,6,5,4,3,2 };
    fd_slow_hs_init( &hs, 0U, 0U, odcid, 8UL, 1, t0 );
    hs.tls.tx[ 1 ].len      = 200U;
    hs.tls.tx[ 1 ].sent_off = 100U;
    uchar ae = FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING;
    fd_slow_inflight_t * ele = fd_slow_inflight_insert(
        &hs.inflight[ 1 ], pool, &hs.inflight_page_cnt[ 1 ], 8U,
        0UL, t0, 140U, FD_SLOW_INFLIGHT_TYPE_CRYPTO, ae );
    FD_TEST( ele != NULL );
    ele->crypto.off = 0U;
    ele->crypto.sz  = 100U;
    hs.tx_pn[ 1 ]          = 4UL; /* PNs 1, 2, 3 were ACK-only (not in inflight) */
    hs.inflight_bytes[ 1 ] = 140UL;
    conn.cc.bytes_in_flight = 140UL;

    /* ACK covering non-inflight PNs 1..3 triggers packet-threshold loss on PN 0 */
    fd_slow_ack_range_t r13 = { .lo = 1UL, .hi = 3UL };
    uchar ack_buf[ 32 ];
    ulong ack_sz = fd_slow_enc_ack( ack_buf, sizeof(ack_buf), &r13, 1UL, 0UL );
    FD_TEST( ack_sz > 0UL );
    ulong err_c = 0UL;
    ulong err_f = 0UL;
    FD_TEST( fd_slow_hs_rx_frames( &conn, &hs, FD_SLOW_ENC_HANDSHAKE, 0UL,
                                   ack_buf, ack_sz, pool, t0 + 1000000L, &err_c, &err_f ) == FD_SLOW_RX_OK );
    FD_TEST( hs.inflight_page_cnt[ 1 ] == 0U );
    FD_TEST( hs.inflight_bytes[ 1 ]    == 0UL );
    FD_TEST( conn.cc.bytes_in_flight   == 0UL );
    FD_TEST( hs.tls.tx[ 1 ].retx_lo    == 0U );
    FD_TEST( hs.tls.tx[ 1 ].retx_hi    == 100U );

    fd_slow_hs_fini( &hs, pool, &conn.cc );
    fd_slow_conn_fini( &conn, pool );
    fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( pool ) );
    free( pool_mem );
  }
}

/* Audit 4: Zero spurious CRYPTO retransmission of already-ACKed or unsent bytes */

FD_UNIT_TEST( rec_no_spurious_crypto_retx ) {
  /* Subcase A: Unit test fd_slow_tls_tx_mark_acked / mark_lost / sent_off clamp */
  {
    fd_slow_tls_hs_t ths;
    fd_memset( &ths, 0, sizeof(ths) );
    ths.tx[ 1 ].len      = 600U;
    ths.tx[ 1 ].sent_off = 450U; /* [450, 600) is unsent */

    /* OOO ACK [150, 300) and [300, 450) -> coalesced to [150, 450) */
    fd_slow_tls_tx_mark_acked( &ths, 1U, 300UL, 150UL );
    fd_slow_tls_tx_mark_acked( &ths, 1U, 150UL, 150UL );
    FD_TEST( ths.tx[ 1 ].acked_end == 0U );
    FD_TEST( ths.tx[ 1 ].ack_ooo_cnt == 1U );

    /* Marking a wider range lost clamps to sent_off and skips ACKed bytes */
    fd_slow_tls_tx_mark_lost( &ths, 1U, 0UL, 600UL );
    FD_TEST( ths.tx[ 1 ].retx_lo == 0U );
    FD_TEST( ths.tx[ 1 ].retx_hi == 150U );

    /* ACKing the leading gap advances acked_end and clears pending retx */
    fd_slow_tls_tx_mark_acked( &ths, 1U, 0UL, 150UL );
    FD_TEST( ths.tx[ 1 ].acked_end   == 450U );
    FD_TEST( ths.tx[ 1 ].ack_ooo_cnt == 0U );
    FD_TEST( ths.tx[ 1 ].retx_lo     == 0U );
    FD_TEST( ths.tx[ 1 ].retx_hi     == 0U );

    /* Late loss report on already-ACKed bytes is a no-op */
    fd_slow_tls_tx_mark_lost( &ths, 1U, 0UL, 150UL );
    FD_TEST( ths.tx[ 1 ].retx_lo == 0U && ths.tx[ 1 ].retx_hi == 0U );

    /* Overflow guard: off + sz wraparound clamps cleanly to len / sent_off */
    fd_memset( &ths, 0, sizeof(ths) );
    ths.tx[ 1 ].len      = 600U;
    ths.tx[ 1 ].sent_off = 450U;
    fd_slow_tls_tx_mark_lost( &ths, 1U, 100UL, ULONG_MAX );
    FD_TEST( ths.tx[ 1 ].retx_lo == 100U && ths.tx[ 1 ].retx_hi == 450U );
    fd_slow_tls_tx_mark_acked( &ths, 1U, 200UL, ULONG_MAX );
    FD_TEST( ths.tx[ 1 ].ack_ooo_cnt == 1U );
    FD_TEST( ths.tx[ 1 ].ack_ooo_lo[ 0 ] == 200U && ths.tx[ 1 ].ack_ooo_hi[ 0 ] == 600U );
    FD_TEST( ths.tx[ 1 ].retx_lo == 100U && ths.tx[ 1 ].retx_hi == 200U );
  }

  /* Subcase B: Dropping the first flight and ACKing its PTO retransmit does not
     trigger a spurious third ClientHello.  The first ACK covers one of the two
     packets and declares the first flight lost, which resends the other. */
  {
    rec_sim_t sim;
    rec_sim_init( &sim, 0, 0, 1550U, 10000000000L, 30000000000L );
    sim.keep_tx_log = 1;

    struct drop_rule_ctx rule = { .dir = REC_DIR_C2S, .ptype = REC_PTYPE_INITIAL, .drop_ord_mask = fd_ulong_mask_lsb( (int)REC_CH_PKT_CNT ) };
    sim.impair_fn  = impair_drop_rule;
    sim.impair_ctx = &rule;

    fd_slow_conn_t * cc = rec_sim_connect( &sim );
    rec_sim_run_until( &sim, sim.now + 10000000000L, 5000UL );
    fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
    rec_assert_quiescent( &sim, cc, sc, 64UL );

    ulong cli_ch_pkts = 0UL;
    for( ulong i=0UL; i<sim.tx_log_cnt; i++ ) {
      if( sim.tx_log[ i ].dir == REC_DIR_C2S && sim.tx_log[ i ].ptype == REC_PTYPE_INITIAL &&
          !sim.tx_log[ i ].ack_only ) {
        cli_ch_pkts++;
      }
    }
    FD_TEST( cli_ch_pkts == 2UL*REC_CH_PKT_CNT + 1UL );
    rec_assert_teardown_clean( &sim );
    rec_sim_fini( &sim );
  }
}

/* Audit 5: Natural (unforced) server anti-amplification exhaustion + client anti-deadlock */

struct nat_amp_ctx {
  ulong srv_init_seen;
  ulong srv_hs_seen;
  int   dropped_cli_hs_ack;
};

static uint
impair_nat_amp( rec_sim_t *             sim,
                rec_pkt_meta_t const *  meta,
                slow_test_pkt_t const * pkt,
                long                    out_delays[ 4 ],
                void *                  ctx_ ) {
  (void)pkt;
  struct nat_amp_ctx * c = (struct nat_amp_ctx *)ctx_;
  out_delays[ 0 ] = sim->default_lat_ns;

  /* Drop early server emissions and the client Handshake ACK to exhaust budget */
  if( meta->dir == REC_DIR_S2C && meta->ptype == REC_PTYPE_INITIAL ) {
    ulong idx = c->srv_init_seen++;
    if( idx < 2UL ) return 0U; /* drop first 2 ServerHellos */
  }
  if( meta->dir == REC_DIR_S2C && meta->ptype == REC_PTYPE_HS ) {
    ulong idx = c->srv_hs_seen++;
    /* Drop first 2 flights + tail of 3rd flight so client gets only 1 HS pkt */
    if( idx < 6UL || idx == 7UL || idx == 8UL ) return 0U;
  }
  if( meta->dir == REC_DIR_C2S && meta->ptype == REC_PTYPE_HS && meta->ack_only && !c->dropped_cli_hs_ack ) {
    c->dropped_cli_hs_ack = 1;
    return 0U;
  }
  return 1U;
}

FD_UNIT_TEST( rec_natural_server_amp_deadlock_recovery ) {
  rec_sim_t sim;
  rec_sim_init( &sim, 0, 1, 1560U, 10000000000L, 60000000000L );
  sim.hs_tx_mtu = 200UL;

  struct nat_amp_ctx ctx = { 0 };
  sim.impair_fn  = impair_nat_amp;
  sim.impair_ctx = &ctx;

  fd_slow_conn_t * cc = rec_sim_connect( &sim );
  rec_sim_run_until( &sim, sim.now + 30000000000L, 5000UL );

  fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
  rec_assert_quiescent( &sim, cc, sc, 128UL );
  FD_TEST( sc->has_peer_pubkey == 1U );

  rec_assert_teardown_clean( &sim );
  rec_sim_fini( &sim );
}

/* Audit 6: 1-RTT Key Update under drop/dup/reorder */

struct ku_impair_ctx {
  fd_rng_t * rng;
  int        active;
};

static uint
impair_ku_chaos( rec_sim_t *             sim,
                 rec_pkt_meta_t const *  meta,
                 slow_test_pkt_t const * pkt,
                 long                    out_delays[ 4 ],
                 void *                  ctx_ ) {
  (void)sim;
  (void)meta;
  (void)pkt;
  struct ku_impair_ctx * c = (struct ku_impair_ctx *)ctx_;
  if( !c->active ) {
    out_delays[ 0 ] = 10000000L;
    return 1U;
  }
  if( fd_rng_uint_roll( c->rng, 100U ) < 20U ) return 0U;
  out_delays[ 0 ] = 5000000L + (long)fd_rng_ulong_roll( c->rng, 45000000L );
  if( fd_rng_uint_roll( c->rng, 100U ) < 20U ) {
    out_delays[ 1 ] = 5000000L + (long)fd_rng_ulong_roll( c->rng, 45000000L );
    return 2U;
  }
  return 1U;
}

FD_UNIT_TEST( rec_key_update_under_impairment ) {
  /* 1-RTT Key Update mid-transfer under 20% drop + 20% dup + heavy reordering */
  {
    fd_rng_t _rng[ 1 ];
    fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0x9002cafeU, 0UL ) );

    rec_sim_t sim;
    rec_sim_init( &sim, 1, 1, 1600U, 10000000000L, 60000000000L );
    struct ku_impair_ctx kctx = { .rng = rng, .active = 0 };
    sim.impair_fn  = impair_ku_chaos;
    sim.impair_ctx = &kctx;

    fd_slow_conn_t * cc = rec_sim_connect( &sim );
    rec_sim_run_until( &sim, sim.now + 5000000000L, 5000UL );
    fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
    rec_assert_quiescent( &sim, cc, sc, 64UL );

    kctx.active = 1;
    /* Queue 2 streams in key phase 0 */
    for( ulong s=0UL; s<2UL; s++ ) {
      uchar buf[ 300 ];
      for( ulong i=0UL; i<sizeof(buf); i++ ) buf[ i ] = (uchar)(0x10U + s * 23U + i);
      rec_queue_client_stream( &sim, cc, buf, sizeof(buf) );
    }
    /* Initiate 1-RTT Key Update while phase-0 packets are in flight */
    FD_TEST( fd_slow_conn_initiate_key_update( cc, sim.now ) == 0 );
    sim.cli.ep.metrics.key_update_tx_cnt++;
    /* Queue 2 more streams in key phase 1 */
    for( ulong s=2UL; s<4UL; s++ ) {
      uchar buf[ 300 ];
      for( ulong i=0UL; i<sizeof(buf); i++ ) buf[ i ] = (uchar)(0x10U + s * 23U + i);
      rec_queue_client_stream( &sim, cc, buf, sizeof(buf) );
    }

    rec_sim_run_until( &sim, sim.now + 120000000000L, 40000UL );
    FD_TEST( cc->key_phase == 1U && sc->key_phase == 1U );
    FD_TEST( cc->has_rx_prev == 0U && sc->has_rx_prev == 0U ); /* rx_prev discarded cleanly */
    FD_TEST( sim.cli.ep.metrics.key_update_err_cnt == 0UL );
    FD_TEST( sim.srv.ep.metrics.key_update_err_cnt == 0UL );
    rec_assert_quiescent( &sim, cc, sc, 400UL );
    rec_assert_all_streams_exact( &sim, 0 );

    rec_assert_teardown_clean( &sim );
    rec_sim_fini( &sim );
    fd_rng_delete( fd_rng_leave( rng ) );
  }
}

/* ====================================================================
   3. Randomized Impaired-Network Chaos Runs (200 Deterministic Seeds)
   ==================================================================== */

struct chaos_ctx {
  fd_rng_t * rng;
  uint       drop_pct;
  uint       dup_pct;
  long       min_lat_ns;
  long       jitter_ns;
  int        allow_impair;
};

static uint
impair_chaos( rec_sim_t *             sim,
              rec_pkt_meta_t const *  meta,
              slow_test_pkt_t const * pkt,
              long                    out_delays[ 4 ],
              void *                  ctx_ ) {
  (void)sim;
  (void)meta;
  (void)pkt;
  struct chaos_ctx * c = (struct chaos_ctx *)ctx_;
  if( !c->allow_impair ) {
    out_delays[ 0 ] = c->min_lat_ns;
    return 1U;
  }
  uint r_drop = fd_rng_uint_roll( c->rng, 100U );
  if( r_drop < c->drop_pct ) return 0U;

  long d0 = c->min_lat_ns + (long)fd_rng_ulong_roll( c->rng, (ulong)c->jitter_ns );
  out_delays[ 0 ] = d0;

  uint r_dup = fd_rng_uint_roll( c->rng, 100U );
  if( r_dup < c->dup_pct ) {
    long d1 = c->min_lat_ns + (long)fd_rng_ulong_roll( c->rng, (ulong)c->jitter_ns );
    out_delays[ 1 ] = d1;
    return 2U;
  }
  return 1U;
}

FD_UNIT_TEST( rec_chaos_impaired_network ) {
  ulong total_seeds       = 200UL;
  ulong total_emitted     = 0UL;
  ulong total_dropped     = 0UL;
  ulong total_delivered   = 0UL;
  ulong max_timers_seen   = 0UL;

  for( ulong seed=1UL; seed<=total_seeds; seed++ ) {
    int  retry    = (int)((seed - 1UL) & 1UL);
    int  mtls     = (int)(((seed - 1UL) >> 1) & 1UL);
    uint drop_pct = 15U + (uint)((seed * 7UL) % 16U); /* 15% .. 30% */
    uint dup_pct  = 15U + (uint)((seed * 5UL) % 11U); /* 15% .. 25% */

    fd_rng_t _rng[ 1 ];
    fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, (uint)(seed * 2654435761UL), 0UL ) );

    rec_sim_t sim;
    rec_sim_init( &sim, retry, mtls, (uint)(2000UL + seed), 10000000000L, 180000000000L );
    sim.hs_tx_mtu = ((seed & 4UL) ? 210UL : 0UL); /* half of seeds use multi-pkt HS flights */

    struct chaos_ctx cctx = {
      .rng          = rng,
      .drop_pct     = drop_pct,
      .dup_pct      = dup_pct,
      .min_lat_ns   = 5000000L,  /* 5 ms min latency */
      .jitter_ns    = 60000000L, /* +0..60 ms jitter => heavy reordering */
      .allow_impair = 1
    };
    sim.impair_fn  = impair_chaos;
    sim.impair_ctx = &cctx;

    fd_slow_conn_t * cc = rec_sim_connect( &sim );

    /* Phase 1: Complete handshake under heavy impairment */
    rec_sim_run_until( &sim, sim.now + 120000000000L, 20000UL );
    fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
    FD_TEST( cc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( sc != NULL && sc->state == FD_SLOW_CONN_STATE_ACTIVE );
    FD_TEST( cc->hs_confirmed == 1U && sc->hs_confirmed == 1U );

    /* Phase 2: Send 4 multi-chunk streams (client->server) + bidirectional datagrams under chaos */
    for( ulong s=0UL; s<4UL; s++ ) {
      ulong slen = 120UL + (ulong)fd_rng_uint_roll( rng, 320U );
      uchar sbuf[ 512 ];
      for( ulong i=0UL; i<slen; i++ ) sbuf[ i ] = (uchar)((seed * 31UL + s * 17UL + i) & 0xffUL);
      rec_queue_client_stream( &sim, cc, sbuf, slen );
    }

    /* Send 6 datagrams each way so with <=30% drop at least 1 lands in each direction */
    for( uint d=0U; d<6U; d++ ) {
      uchar dg[ 40 ];
      dg[ 0 ] = (uchar)d;
      for( ulong i=1UL; i<sizeof(dg); i++ ) dg[ i ] = (uchar)(seed + d + i);
      (void)rec_send_dgram( &sim, REC_DIR_C2S, cc, dg, sizeof(dg) );
      (void)rec_send_dgram( &sim, REC_DIR_S2C, sc, dg, sizeof(dg) );
    }

    /* Run until all streams are ACKed and delivered under chaos */
    rec_sim_run_until( &sim, sim.now + 180000000000L, 40000UL );

    /* Verify all streams are acknowledged before checking quiescence */
    int all_acked = 1;
    for( ulong s=0UL; s<sim.tx_stream_cnt; s++ ) {
      if( !sim.tx_streams[ s ].acked ) all_acked = 0;
    }
    FD_TEST( all_acked );
    FD_TEST( sim.c2s_dgram_rx_mask != 0UL );
    FD_TEST( sim.s2c_dgram_rx_mask != 0UL );

    /* Assert bounded timer fires and exact quiescence */
    rec_assert_quiescent( &sim, cc, sc, 400UL );
    rec_assert_all_streams_exact( &sim, 0 );

    if( mtls ) {
      FD_TEST( sc->has_peer_pubkey == 1U );
      FD_TEST( memcmp( sc->peer_pubkey, sim.cli.ep.cfg.identity_pubkey, 32UL ) == 0 );
    }

    total_emitted   += sim.total_pkts_emitted;
    total_dropped   += sim.total_pkts_dropped;
    total_delivered += sim.total_pkts_delivered;
    if( sim.cli_timer_fires > max_timers_seen ) max_timers_seen = sim.cli_timer_fires;
    if( sim.srv_timer_fires > max_timers_seen ) max_timers_seen = sim.srv_timer_fires;

    rec_assert_teardown_clean( &sim );
    rec_sim_fini( &sim );
    fd_rng_delete( fd_rng_leave( rng ) );
  }

  FD_LOG_NOTICE(( "chaos_summary: seeds=%lu emitted=%lu dropped=%lu delivered=%lu max_timers_per_ep=%lu",
                  total_seeds, total_emitted, total_dropped, total_delivered, max_timers_seen ));
}

FD_UNIT_TEST( rec_ctrl_retx_pending_and_tls_retx_rem ) {
  FD_TEST( sizeof(fd_slow_conn_t) == 896UL );

  /* 1. fd_slow_tls_tx_retx_rem tracks pending CRYPTO retx bytes and
        strictly decreases on fd_slow_tls_tx_advance (including clear). */
  {
    fd_slow_tls_hs_t ths;
    fd_memset( &ths, 0, sizeof(ths) );
    ths.tx[ FD_SLOW_ENC_HANDSHAKE ].len      = 400U;
    ths.tx[ FD_SLOW_ENC_HANDSHAKE ].sent_off = 400U;
    FD_TEST( fd_slow_tls_tx_retx_rem( &ths, FD_SLOW_ENC_INITIAL   ) == 0UL );
    FD_TEST( fd_slow_tls_tx_retx_rem( &ths, FD_SLOW_ENC_HANDSHAKE ) == 0UL );
    FD_TEST( fd_slow_tls_tx_retx_rem( &ths, FD_SLOW_ENC_APP       ) == 0UL );

    fd_slow_tls_tx_mark_lost( &ths, FD_SLOW_ENC_HANDSHAKE, 50UL, 250UL );
    FD_TEST( fd_slow_tls_tx_retx_rem( &ths, FD_SLOW_ENC_HANDSHAKE ) == 250UL );

    fd_slow_tls_tx_advance( &ths, FD_SLOW_ENC_HANDSHAKE, 50UL, 100UL );
    FD_TEST( fd_slow_tls_tx_retx_rem( &ths, FD_SLOW_ENC_HANDSHAKE ) == 150UL );

    fd_slow_tls_tx_advance( &ths, FD_SLOW_ENC_HANDSHAKE, 150UL, 150UL );
    FD_TEST( fd_slow_tls_tx_retx_rem( &ths, FD_SLOW_ENC_HANDSHAKE ) == 0UL );
  }

  /* 2. conn->ctrl_retx_pending tracks 1-RTT control retransmissions:
        0 on first TX, 1 on ACK-loss/PTO, preserved when cwnd-blocked
        ACK-only is sent, cleared on actual ctrl TX or ACK of ctrl_pn,
        and 0 on bare PING PTO probes. */
  {
    rec_sim_t sim;
    rec_sim_init( &sim, 0, 0, 1777U, 10000000000L, 60000000000L );
    fd_slow_conn_t * cc = rec_sim_connect( &sim );
    rec_sim_run_until( &sim, sim.now + 5000000000L, 5000UL );
    fd_slow_conn_t * sc = sim.srv.ep.rec.last_conn;
    rec_assert_quiescent( &sim, cc, sc, 64UL );

    long  now = sim.now;
    uchar tx_buf[ FD_SLOW_UDP_PAYLOAD_MAX ];

    /* Simulate first-time HANDSHAKE_DONE TX: ctrl_retx_pending stays 0 */
    sc->hs_done_acked     = 0U;
    sc->hs_done_queued    = 1U;
    sc->ctrl_retx_pending = 0U;
    ulong sz0 = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), sim.srv.ep.inflight_pool, 8U, now );
    FD_TEST( sz0 > 0UL && sc->ctrl_retx_pending == 0U && sc->ctrl_has_hs_done == 1U );

    /* ACK-triggered packet-threshold loss sets ctrl_retx_pending = 1 */
    ulong ctrl_pn = sc->ctrl_pn;
    sc->tx_pktnum        = ctrl_pn + FD_SLOW_INFLIGHT_PKT_THRESHOLD + 1UL;
    sc->largest_acked_pn = ctrl_pn + FD_SLOW_INFLIGHT_PKT_THRESHOLD;
    FD_TEST( fd_slow_conn_detect_ctrl_loss( sc, now + 1000000L ) == 1UL );
    FD_TEST( sc->hs_done_queued == 1U && sc->ctrl_retx_pending == 1U );

    /* While cwnd-blocked, an ACK-only 1-RTT packet MUST NOT clear ctrl_retx_pending */
    ulong saved_bif = sc->cc.bytes_in_flight;
    sc->cc.bytes_in_flight = sc->cc.cwnd;
    sc->pto_probe_budget   = 0U;
    fd_slow_ack_recv( &sc->ack_rx, sc->ack_rx.largest_rx_pn + 1UL, now + 2000000L, 1, 0L );
    sc->ack_rx.ack_needed = FD_SLOW_ACK_IMMEDIATE;
    ulong sz_ack = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), sim.srv.ep.inflight_pool, 8U, now + 2000000L );
    FD_TEST( sz_ack > 0UL );
    FD_TEST( sc->hs_done_queued == 1U && sc->ctrl_retx_pending == 1U );

    /* Restore cwnd -> actual retransmission clears ctrl_retx_pending to 0 */
    sc->cc.bytes_in_flight = saved_bif;
    ulong sz1 = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), sim.srv.ep.inflight_pool, 8U, now + 3000000L );
    FD_TEST( sz1 > 0UL && sc->hs_done_queued == 0U && sc->ctrl_retx_pending == 0U );

    /* PTO re-queues HANDSHAKE_DONE with ctrl_retx_pending = 1 */
    long pto_dl = fd_slow_conn_next_pto_deadline( sc, NULL, sim.srv.ep.inflight_pool, now + 3000000L );
    FD_TEST( pto_dl != LONG_MAX );
    FD_TEST( fd_slow_conn_on_pto( sc, NULL, sim.srv.ep.inflight_pool, pto_dl ) == 1UL );
    FD_TEST( sc->hs_done_queued == 1U && sc->ctrl_retx_pending == 1U );

    /* Late ACK for ctrl_pn arriving before retx clears ctrl_retx_pending */
    fd_slow_frame_ack_t ack;
    fd_memset( &ack, 0, sizeof(ack) );
    ack.largest_acked = sc->ctrl_pn;
    ack.first_range   = 0UL;
    FD_TEST( fd_slow_conn_on_ack( sc, &ack, sim.srv.ep.inflight_pool, pto_dl + 1000L, NULL ) == 0 );
    FD_TEST( sc->hs_done_acked == 1U && sc->ctrl_retx_pending == 0U );

    /* Bare 1-RTT PING PTO probe leaves ctrl_retx_pending == 0 */
    sc->send_ping = 1U;
    ulong sz_p = fd_slow_tx_1rtt_ctrl( sc, tx_buf, sizeof(tx_buf), sim.srv.ep.inflight_pool, 8U, pto_dl + 2000L );
    FD_TEST( sz_p > 0UL && sc->ctrl_retx_pending == 0U );
    long ping_pto = fd_slow_conn_next_pto_deadline( sc, NULL, sim.srv.ep.inflight_pool, pto_dl + 2000L );
    FD_TEST( ping_pto != LONG_MAX );
    FD_TEST( fd_slow_conn_on_pto( sc, NULL, sim.srv.ep.inflight_pool, ping_pto ) == 1UL );
    FD_TEST( sc->send_ping == 1U && sc->ctrl_retx_pending == 0U );

    rec_sim_fini( &sim );
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_unit_tests( argc, argv );
  fd_halt();
  return 0;
}
