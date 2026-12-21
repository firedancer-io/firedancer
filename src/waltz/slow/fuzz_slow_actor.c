#include "test_slow_harness.h"
#define FUZZ_SLOW_CUSTOM_INIT
#include "fuzz_slow_common.h"

#define ACTOR_NUM_CLIENTS  (3U)
#define ACTOR_NUM_EPS      (1U + ACTOR_NUM_CLIENTS) /* 0=server, 1..3=clients */
#define ACTOR_MAX_OPS      (96U)

/* Static workspaces reused across fuzz iterations */
static uchar g_ep_mem[ ACTOR_NUM_EPS ][ 512UL << 10 ] __attribute__((aligned(4096)));

static fd_tls_test_sign_ctx_t g_ep_sign[ ACTOR_NUM_EPS ];
static int                    g_sign_ready = 0;

int
LLVMFuzzerInitialize( int *    pargc,
                      char *** pargv ) {
  fuzz_slow_boot( pargc, pargv );

  for( uint i=0U; i<ACTOR_NUM_EPS; i++ ) {
    fd_rng_t _rng[ 1 ];
    fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0xA1000001U + i * 0x1111U, 0UL ) );
    fd_tls_test_sign_ctx( &g_ep_sign[ i ], rng );
    fd_rng_delete( fd_rng_leave( rng ) );
  }
  g_sign_ready = 1;
  return 0;
}

/* Actor Endpoint Wrapper *********************************************/

struct actor_ep {
  slow_test_ep_t ep;
  uint           ep_idx;
  uint           ip4;
  ushort         base_port;
  ushort         next_port_off;
  ulong          connect_ok_cnt;
  ulong          last_stream_id;
  int            has_last_stream;
};

typedef struct actor_ep actor_ep_t;

static uint
route_dst_ep( actor_ep_t const eps[ ACTOR_NUM_EPS ],
              uint             dst_ip4 ) {
  for( uint i=0U; i<ACTOR_NUM_EPS; i++ ) {
    if( eps[ i ].ip4 == dst_ip4 ) return i;
  }
  return UINT_MAX;
}

static void
verify_all_invariants( actor_ep_t const eps[ ACTOR_NUM_EPS ] ) {
  for( uint i=0U; i<ACTOR_NUM_EPS; i++ ) fuzz_slow_verify_ep_invariants( &eps[ i ].ep );
}

static fd_slow_conn_t *
pick_conn( actor_ep_t * aep,
           uchar        hint,
           int          require_active ) {
  uint n = aep->ep.cfg.conn_cnt;
  for( uint k=0U; k<n; k++ ) {
    uint idx = ( (uint)hint + k ) % n;
    fd_slow_conn_t * c = &aep->ep.conn_pool[ idx ];
    if( require_active ) {
      if( c->state == FD_SLOW_CONN_STATE_ACTIVE ) return c;
    } else {
      if( c->state != FD_SLOW_CONN_STATE_INVALID ) return c;
    }
  }
  return NULL;
}

static void
inject_spoofed_initial_flood( actor_ep_t * srv,
                              uchar        ctrl,
                              uchar        cnt_byte,
                              long         now ) {
  uint count = 1U + (uint)(cnt_byte & 7U);
  int  valid_aead = (ctrl & 1U) != 0U;

  for( uint i=0U; i<count; i++ ) {
    uint sip;
    if( (ctrl & 6U) == 0U ) {
      sip = slow_test_ip4( 203, 0, 113, 10 );
    } else if( (ctrl & 6U) == 2U ) {
      sip = slow_test_ip4( 203, 0, 113, (uchar)(10U + i) );
    } else {
      sip = slow_test_ip4( 198, 51, (uchar)(100U + i), (uchar)(1U + ctrl) );
    }
    ushort sport = (ushort)(20000U + ((uint)ctrl << 4) + i);

    uchar pkt[ FD_SLOW_MTU_MIN ];
    if( !valid_aead ) {
      fd_memset( pkt, (int)(0xaaU ^ i ^ ctrl), sizeof(pkt) );
      pkt[ 0 ] = 0xc0U;
      FD_STORE( uint, pkt + 1, fd_uint_bswap( FD_SLOW_QUIC_V1 ) );
      pkt[ 5 ] = 8U;
      pkt[ 14 ] = 8U;
      (void)slow_test_ep_rx_pkt( &srv->ep, sip, sport, srv->ip4, srv->base_port, pkt, sizeof(pkt), now );
    } else {
      uchar dcid[ 8 ];
      uchar scid[ 8 ];
      ulong dv = 0xf00d000000000000UL | ((ulong)ctrl << 8) | (ulong)i;
      ulong sv = 0xbaad000000000000UL | ((ulong)i << 8) | (ulong)ctrl;
      FD_STORE( ulong, dcid, dv );
      FD_STORE( ulong, scid, sv );

      uchar init_sec[ FD_SLOW_SECRET_SZ ];
      uchar cli_sec [ FD_SLOW_SECRET_SZ ];
      uchar ipk     [ FD_SLOW_KEY_SZ    ];
      uchar iiv     [ FD_SLOW_IV_SZ     ];
      uchar ihp     [ FD_SLOW_KEY_SZ    ];
      fd_slow_initial_secret( init_sec, dcid, 8UL );
      fd_slow_initial_client_secret( cli_sec, init_sec );
      fd_slow_key_derive( ipk, iiv, ihp, cli_sec );

      ulong fsz  = 1UL;
      ulong pad  = 1150UL;
      ulong qlen = 1UL + fsz + pad + FD_SLOW_TAG_SZ;
      ulong hdr_sz = fd_slow_enc_initial_hdr( pkt, sizeof(pkt), dcid, 8UL, scid, 8UL, NULL, 0UL, qlen, 0UL, 1U );
      if( hdr_sz && hdr_sz + fsz + pad + FD_SLOW_TAG_SZ <= sizeof(pkt) ) {
        pkt[ hdr_sz ] = 0x01U;
        fd_memset( pkt + hdr_sz + 1UL, 0, pad );
        ulong enc_sz = fd_slow_pkt_encrypt( pkt, hdr_sz + fsz + pad, pkt, sizeof(pkt), hdr_sz, 0UL, ihp, ipk, iiv );
        if( enc_sz ) {
          (void)slow_test_ep_rx_pkt( &srv->ep, sip, sport, srv->ip4, srv->base_port, pkt, enc_sz, now );
        }
      }
    }
  }
}

enum {
  ACT_OP_CONNECT          = 0,
  ACT_OP_DELIVER_ONE      = 1,
  ACT_OP_DELIVER_BURST    = 2,
  ACT_OP_SEND_UNI_STREAM  = 3,
  ACT_OP_SEND_DGRAM       = 4,
  ACT_OP_SERVICE          = 5,
  ACT_OP_ADVANCE_CLOCK    = 6,
  ACT_OP_DROP_PKT         = 7,
  ACT_OP_DUP_PKT          = 8,
  ACT_OP_REORDER_PKT      = 9,
  ACT_OP_BITFLIP_PKT      = 10,
  ACT_OP_SPOOF_SRC_PKT    = 11,
  ACT_OP_KEY_UPDATE       = 12,
  ACT_OP_CLOSE_CONN       = 13,
  ACT_OP_FLOOD_INITIAL    = 14,
  ACT_OP_TOGGLE_RETRY     = 15,
  ACT_OP_ROTATE_RETRY     = 16,
  ACT_OP_SWAP_IDENTITY    = 17,
  ACT_OP_CNT              = 18
};

static void
deliver_one_pkt( actor_ep_t         eps[ ACTOR_NUM_EPS ],
                 slow_test_tx_q_t * net,
                 ulong              idx,
                 long               now ) {
  slow_test_pkt_t p;
  if( !slow_test_tx_q_take_at( net, idx, &p ) ) return;
  uint dst_ep = route_dst_ep( eps, p.dst_ip4 );
  if( dst_ep == UINT_MAX ) return;
  (void)slow_test_ep_rx_pkt(
      &eps[ dst_ep ].ep,
      p.src_ip4, p.src_port, p.dst_ip4, p.dst_port,
      p.buf, p.sz, now );
}

static void
bootstrap_handshake( actor_ep_t         eps[ ACTOR_NUM_EPS ],
                     slow_test_tx_q_t * net,
                     long *             now,
                     long *             max_now ) {
  actor_ep_t * srv = &eps[ 0 ];
  actor_ep_t * cli = &eps[ 1 ];
  ushort sport = (ushort)(cli->base_port + cli->next_port_off++);
  fd_slow_conn_t * c = slow_test_ep_connect(
      &cli->ep, srv->ip4, srv->base_port, cli->ip4, sport,
      g_ep_sign[ 0 ].public_key, *now );
  if( c ) cli->connect_ok_cnt++;

  for( uint r=0U; r<12U; r++ ) {
    ulong lim = net->cnt;
    if( !lim ) break;
    for( ulong i=0UL; i<lim; i++ ) deliver_one_pkt( eps, net, 0UL, *now );
    slow_test_ep_service( &srv->ep, *now );
    *now += 1000000L;
    if( *now > *max_now ) *max_now = *now;
    slow_test_ep_service( &cli->ep, *now );
    *now += 1000000L;
    if( *now > *max_now ) *max_now = *now;
  }
  verify_all_invariants( eps );
}

/* Main Fuzzer Entrypoint *********************************************/

int
LLVMFuzzerTestOneInput( uchar const * data,
                        ulong         size ) {
  if( FD_UNLIKELY( !g_sign_ready || size < 6UL ) ) return 0;

  fuzz_cur_t cur = { .data = data, .sz = size, .off = 0UL };
  uchar cfg0  = fuzz_cur_u8( &cur );
  uchar cfg1  = fuzz_cur_u8( &cur );
  uchar seed0 = fuzz_cur_u8( &cur );
  uchar seed1 = fuzz_cur_u8( &cur );

  int retry_enabled = (int)(cfg0 & 1U);
  int srv_req_mtls  = (int)((cfg0 >> 2) & 1U);
  int enable_dgram  = (int)((cfg0 >> 3) & 1U);
  int small_fc      = (int)((cfg0 >> 4) & 1U);
  int do_bootstrap  = (int)((cfg0 >> 7) & 1U);

  slow_test_tx_q_t net;
  slow_test_tx_q_init( &net );

  uint ep_ips[ ACTOR_NUM_EPS ] = {
    slow_test_ip4( 10, 0, 0, 1 ),
    slow_test_ip4( 10, 1, 0, 10 ),
    (cfg1 & 1U) ? slow_test_ip4( 10, 1, 0, 10 ) : slow_test_ip4( 10, 1, 0, 11 ),
    slow_test_ip4( 10, 2, 0, 20 )
  };
  net.filter_ip_cnt = ACTOR_NUM_EPS;
  for( uint i=0U; i<ACTOR_NUM_EPS; i++ ) net.filter_ips[ i ] = ep_ips[ i ];

  long now     = 10000000000L;
  long max_now = now;

  actor_ep_t eps[ ACTOR_NUM_EPS ];
  fd_memset( eps, 0, sizeof(eps) );

  for( uint i=0U; i<ACTOR_NUM_EPS; i++ ) {
    eps[ i ].ep_idx    = i;
    eps[ i ].ip4       = ep_ips[ i ];
    eps[ i ].base_port = (i == 0U) ? 8000U : (ushort)(40000U + i * 1000U);

    int cli_has_cert = (i == 3U && (cfg1 & 2U)) ? 0 : (srv_req_mtls || (cfg1 & 4U));

    slow_test_cfg_t cfg = {
      .is_server                   = (i == 0U),
      .retry_enabled               = (i == 0U) ? retry_enabled : 0,
      .conn_cnt                    = (i == 0U) ? 8U : 6U,
      .handshake_cnt               = (i == 0U) ? 6U : 4U,
      .max_hs_per_ip               = (i == 0U) ? 2U : 4U,
      .max_hs_per_slash24          = 4U,
      .inflight_page_cnt           = (i == 0U) ? 32U : 24U,
      .max_inflight_pages_per_conn = 8U,
      .rx_hs_ring_cnt              = (i == 0U) ? 32UL : 16UL,
      .rx_init_ring_cnt            = (i == 0U) ? 32UL : 16UL,
      .idle_timeout_ns             = 2000000000L,
      .ack_delay_ns                =   15000000L,
      .retry_ttl_ns                =  500000000L,
      .retry_rotate_ns             = 1000000000L,
      .hs_ttl_ns                   =  800000000L,
      .per_ip_evict_min_age_ns     =   50000000L,
      .unverified_ttl_ns           =  150000000L,
      .max_long_hdr_per_tick       = 16UL,
      .timer_budget_per_tick       = 32U,
      .signer                      = fd_tls_test_sign( &g_ep_sign[ i ] ),
      .has_client_cert             = (i != 0U) && cli_has_cert,
      .req_client_cert             = (i == 0U) && srv_req_mtls,
      .initial_max_data            = small_fc ? 1024UL : 65536UL,
      .initial_max_stream_data_uni = small_fc ?  256UL :  4096UL,
      .initial_max_streams_uni     = small_fc ?    4UL :    32UL,
      .max_dgram_frame_sz          = enable_dgram ? 1200UL : 0UL
    };
    fd_memcpy( cfg.identity_pubkey, g_ep_sign[ i ].public_key, 32UL );
    for( ulong k=0UL; k<32UL; k++ ) {
      cfg.seed[ k ] = (uchar)(seed0 ^ (seed1 + (uchar)i * 37U + (uchar)k * 11U));
    }

    FD_TEST( slow_test_ep_footprint( &cfg ) <= sizeof(g_ep_mem[ i ]) );
    slow_test_ep_init_mem( &eps[ i ].ep, g_ep_mem[ i ], sizeof(g_ep_mem[ i ]), &cfg, &net, now );
  }

  verify_all_invariants( eps );

  if( do_bootstrap ) {
    bootstrap_handshake( eps, &net, &now, &max_now );
  }

  for( uint op_i=0U; op_i<ACTOR_MAX_OPS && fuzz_cur_rem( &cur ) >= 2UL; op_i++ ) {
    uchar op   = fuzz_cur_u8( &cur ) % ACT_OP_CNT;
    uchar arg0 = fuzz_cur_u8( &cur );

    switch( op ) {
    case ACT_OP_CONNECT: {
      uint ci = 1U + (uint)(arg0 % ACTOR_NUM_CLIENTS);
      actor_ep_t * cli = &eps[ ci ];
      ushort sport = (ushort)(cli->base_port + cli->next_port_off++);
      uchar wrong_pk[ 32 ];
      fd_memset( wrong_pk, 0x5c, 32UL );
      uchar const * pin = NULL;
      uint pin_mode = (arg0 >> 2) % 3U;
      if( pin_mode == 1U ) pin = g_ep_sign[ 0 ].public_key;
      else if( pin_mode == 2U ) pin = wrong_pk;

      fd_slow_conn_t * c = slow_test_ep_connect(
          &cli->ep, eps[ 0 ].ip4, eps[ 0 ].base_port, cli->ip4, sport, pin, now );
      if( c ) cli->connect_ok_cnt++;
      break;
    }

    case ACT_OP_DELIVER_ONE:
      deliver_one_pkt( eps, &net, (ulong)arg0, now );
      break;

    case ACT_OP_DELIVER_BURST: {
      uint burst = 1U + (uint)(arg0 & 7U);
      for( uint k=0U; k<burst && net.cnt; k++ ) deliver_one_pkt( eps, &net, 0UL, now );
      break;
    }

    case ACT_OP_SEND_UNI_STREAM: {
      uint ei = (uint)(arg0 % ACTOR_NUM_EPS);
      fd_slow_conn_t * c = pick_conn( &eps[ ei ], arg0 >> 2, 1 );
      if( c ) {
        ulong sz = (ulong)(fuzz_cur_u8( &cur ) & 0xffU);
        uchar payload[ 256 ];
        for( ulong k=0UL; k<sz; k++ ) payload[ k ] = (uchar)(k ^ arg0 ^ op_i);
        int fin = (arg0 & 0x40U) != 0U;
        if( (arg0 & 0x80U) && eps[ ei ].has_last_stream ) {
          ulong off = (ulong)(fuzz_cur_u8( &cur ) & 0x7fU);
          (void)slow_test_ep_send_stream_frame(
              &eps[ ei ].ep, c, eps[ ei ].last_stream_id, off, payload, sz, fin, NULL, now );
        } else {
          ulong sid = 0UL;
          if( slow_test_ep_send_uni_stream( &eps[ ei ].ep, c, &sid, payload, sz, fin, NULL, now ) == SLOW_TEST_SEND_OK ) {
            eps[ ei ].last_stream_id  = sid;
            eps[ ei ].has_last_stream = !fin;
          }
        }
      }
      break;
    }

    case ACT_OP_SEND_DGRAM: {
      uint ei = (uint)(arg0 % ACTOR_NUM_EPS);
      fd_slow_conn_t * c = pick_conn( &eps[ ei ], arg0 >> 2, 1 );
      if( c ) {
        ulong sz = (ulong)(fuzz_cur_u16( &cur ) % 1280U);
        uchar payload[ 1280 ];
        for( ulong k=0UL; k<sz; k++ ) payload[ k ] = (uchar)(0xa5U ^ k ^ arg0);
        (void)slow_test_ep_send_dgram( &eps[ ei ].ep, c, payload, sz, NULL, now );
      }
      break;
    }

    case ACT_OP_SERVICE: {
      uint mode = arg0 & 3U;
      if( mode == 0U ) {
        for( uint i=0U; i<ACTOR_NUM_EPS; i++ ) slow_test_ep_service( &eps[ i ].ep, now );
      } else if( mode == 1U ) {
        uint ei = (uint)((arg0 >> 2) % ACTOR_NUM_EPS);
        slow_test_ep_service( &eps[ ei ].ep, now );
      } else if( mode == 2U ) {
        uint ei = (uint)((arg0 >> 2) % ACTOR_NUM_EPS);
        (void)slow_test_ep_service_timers( &eps[ ei ].ep, now );
      } else {
        uint ei = (uint)((arg0 >> 2) % ACTOR_NUM_EPS);
        (void)slow_test_ep_service_lh( &eps[ ei ].ep, 1UL + (ulong)(arg0 >> 4), now );
      }
      break;
    }

    case ACT_OP_ADVANCE_CLOCK: {
      uint scale = arg0 & 3U;
      ulong mag  = (ulong)(1U + (arg0 >> 2));
      if( scale == 0U ) {
        now += (long)(mag * 1000000UL);
      } else if( scale == 1U ) {
        now += (long)(mag * 25000000UL);
      } else if( scale == 2U ) {
        now += (long)(mag * 500000000UL);
      } else {
        long delta = (long)(mag * 5000000UL);
        if( now > delta + 1000000L ) now -= delta;
      }
      if( now > max_now ) max_now = now;
      break;
    }

    case ACT_OP_DROP_PKT: {
      slow_test_pkt_t dropped;
      (void)slow_test_tx_q_take_at( &net, (ulong)arg0, &dropped );
      break;
    }

    case ACT_OP_DUP_PKT: {
      if( net.cnt && net.cnt < SLOW_TEST_TX_Q_CAP ) {
        ulong idx = (ulong)arg0 % net.cnt;
        net.pkts[ net.cnt++ ] = net.pkts[ idx ];
      }
      break;
    }

    case ACT_OP_REORDER_PKT: {
      if( net.cnt >= 2UL ) {
        ulong i = (ulong)(arg0 & 0x0fU) % net.cnt;
        ulong j = (ulong)(arg0 >> 4)    % net.cnt;
        if( i != j ) {
          slow_test_pkt_t tmp = net.pkts[ i ];
          net.pkts[ i ]  = net.pkts[ j ];
          net.pkts[ j ]  = tmp;
        }
      }
      break;
    }

    case ACT_OP_BITFLIP_PKT: {
      if( net.cnt ) {
        slow_test_pkt_t * p = &net.pkts[ (ulong)arg0 % net.cnt ];
        if( p->sz ) {
          uchar pos_b = fuzz_cur_u8( &cur );
          if( (arg0 & 0x80U) && p->sz > 1UL ) {
            p->sz = 1UL + ((ulong)pos_b % (p->sz - 1UL));
          } else {
            ulong off = (ulong)pos_b % p->sz;
            p->buf[ off ] ^= (uchar)(1U << (arg0 & 7U));
          }
        }
      }
      break;
    }

    case ACT_OP_SPOOF_SRC_PKT: {
      if( net.cnt ) {
        slow_test_pkt_t * p = &net.pkts[ (ulong)arg0 % net.cnt ];
        if( arg0 & 1U ) p->src_ip4  ^= 0x01000000U;
        else            p->src_port  = (ushort)(p->src_port ^ 1U);
      }
      break;
    }

    case ACT_OP_KEY_UPDATE: {
      uint ei = (uint)(arg0 % ACTOR_NUM_EPS);
      fd_slow_conn_t * c = pick_conn( &eps[ ei ], arg0 >> 2, 1 );
      if( c ) {
        if( arg0 & 0x80U ) {
          c->tx_key.aead_cnt = (arg0 & 0x40U) ? FD_SLOW_AEAD_CONF_LIMIT : (FD_SLOW_AEAD_CONF_LIMIT - 1UL);
        } else {
          (void)slow_test_ep_key_update( &eps[ ei ].ep, c, now );
        }
      }
      break;
    }

    case ACT_OP_CLOSE_CONN: {
      uint ei = (uint)(arg0 % ACTOR_NUM_EPS);
      fd_slow_conn_t * c = pick_conn( &eps[ ei ], arg0 >> 2, 0 );
      if( c ) {
        slow_test_ep_close_conn( &eps[ ei ].ep, c, (ulong)(arg0 >> 3), (int)(arg0 & 1U), now );
      }
      break;
    }

    case ACT_OP_FLOOD_INITIAL: {
      uchar cnt_b = fuzz_cur_u8( &cur );
      inject_spoofed_initial_flood( &eps[ 0 ], arg0, cnt_b, now );
      break;
    }

    case ACT_OP_TOGGLE_RETRY:
      eps[ 0 ].ep.cfg.retry_enabled = (int)(arg0 & 1U);
      break;

    case ACT_OP_ROTATE_RETRY: {
      uchar sec[ FD_SLOW_RETRY_SECRET_SZ ];
      uchar ivm[ FD_SLOW_RETRY_IV_SZ ];
      for( ulong k=0UL; k<sizeof(sec); k++ ) sec[ k ] = (uchar)(arg0 ^ (uchar)(k * 17U + op_i));
      for( ulong k=0UL; k<sizeof(ivm); k++ ) ivm[ k ] = (uchar)(arg0 ^ (uchar)(k * 29U + op_i));
      fd_slow_retry_rotate_at(
          eps[ 0 ].ep.retry, sec, ivm,
          0x1000U + op_i,
          0x0123456789abcdefUL ^ (ulong)arg0,
          0xfedcba9876543210UL ^ (ulong)op_i,
          now );
      eps[ 0 ].ep.last_retry_rotate_ts = now;
      break;
    }

    case ACT_OP_SWAP_IDENTITY: {
      uint ei = (uint)(arg0 % ACTOR_NUM_EPS);
      if( arg0 & 0x80U ) {
        slow_test_ep_set_identity_pubkey( &eps[ ei ].ep, g_ep_sign[ ei ].public_key );
      } else {
        uchar alt_pk[ 32 ];
        fd_memset( alt_pk, (int)(0x40U + ei), 32UL );
        slow_test_ep_set_identity_pubkey( &eps[ ei ].ep, alt_pk );
      }
      break;
    }

    default:
      break;
    }

    for( uint i=0U; i<ACTOR_NUM_EPS; i++ ) (void)slow_test_ep_next_wakeup( &eps[ i ].ep );
    verify_all_invariants( eps );
  }

  now = max_now;
  if( cfg1 & 0x80U ) {
    for( uint i=0U; i<ACTOR_NUM_EPS; i++ ) {
      for( uint k=0U; k<eps[ i ].ep.cfg.conn_cnt; k++ ) {
        fd_slow_conn_t * c = &eps[ i ].ep.conn_pool[ k ];
        if( c->state != FD_SLOW_CONN_STATE_INVALID && c->state < FD_SLOW_CONN_STATE_CLOSING ) {
          slow_test_ep_close_conn( &eps[ i ].ep, c, 0UL, 1, now );
        }
      }
    }
    verify_all_invariants( eps );
  }

  for( uint t=0U; t<24U; t++ ) {
    int any_left = 0;
    for( uint i=0U; i<ACTOR_NUM_EPS; i++ ) {
      if( eps[ i ].ep.metrics.conn_active_cnt > 0UL ||
          !fd_wheel_is_empty( &eps[ i ].ep.wheel ) ||
          fd_slow_qos_has_pending_lh( eps[ i ].ep.qos ) ) {
        any_left = 1;
      }
    }
    if( !any_left ) break;
    now += 1000000000L;
    for( uint i=0U; i<ACTOR_NUM_EPS; i++ ) slow_test_ep_service( &eps[ i ].ep, now );
    verify_all_invariants( eps );
  }

  for( uint i=0U; i<ACTOR_NUM_EPS; i++ ) {
    slow_test_ep_t const * ep = &eps[ i ].ep;
    FD_TEST( ep->metrics.conn_active_cnt == 0UL );
    FD_TEST( ep->metrics.hs_active_cnt   == 0UL );
    FD_TEST( ep->conn_free_cnt           == ep->cfg.conn_cnt );
    FD_TEST( fd_wheel_is_empty( &ep->wheel ) );
    FD_TEST( fd_slow_inflight_pool_free( ep->inflight_pool ) == (ulong)ep->cfg.inflight_page_cnt );
    FD_TEST( fd_slow_ip_guard_active_cnt( ep->ip_guard ) == 0U );
    FD_TEST( fd_slow_ip_guard_verify( ep->ip_guard ) == 0 );
    if( i == 0U ) {
      FD_TEST( ep->rec.conn_new_cnt == ep->rec.conn_final_cnt );
    } else {
      FD_TEST( eps[ i ].connect_ok_cnt == ep->rec.conn_final_cnt );
    }

    slow_test_ep_fini( &eps[ i ].ep );
  }

  FD_FUZZ_MUST_BE_COVERED;
  return 0;
}
