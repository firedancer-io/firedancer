#include "test_slow_harness.h"
#define FUZZ_SLOW_CUSTOM_INIT
#include "fuzz_slow_common.h"

/* Static workspace reused across fuzz iterations */
static uchar g_slow_mem[ 1UL << 20 ] __attribute__((aligned(4096)));

static fd_tls_test_sign_ctx_t g_test_sign[ 1 ];
static int                    g_test_sign_ready = 0;

int
LLVMFuzzerInitialize( int *    pargc,
                      char *** pargv ) {
  fuzz_slow_boot( pargc, pargv );

  fd_rng_t _rng[ 1 ];
  fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0x51071234U, 0UL ) );
  fd_tls_test_sign_ctx( g_test_sign, rng );
  fd_rng_delete( fd_rng_leave( rng ) );
  g_test_sign_ready = 1;
  return 0;
}

/* Valid-AEAD Packet & Structured Frame Builders **********************/

static ulong
build_structured_frame( uchar *      out,
                        ulong        out_max,
                        fuzz_cur_t * cur,
                        uchar        ftype_sel,
                        uint         enc_level,
                        ulong        max_tx_pn ) {
  uchar raw_buf[ 256 ];
  ulong raw_want = (ulong)( fuzz_cur_u8( cur ) & 0x7fU );
  ulong raw_sz   = 0UL;
  uchar const * raw = fuzz_cur_slice( cur, raw_want, &raw_sz );
  if( raw_sz > sizeof(raw_buf) ) raw_sz = sizeof(raw_buf);
  if( raw_sz ) fd_memcpy( raw_buf, raw, raw_sz );

  switch( ftype_sel % 14U ) {
  case 0U: {
    ulong off = (ulong)fuzz_cur_u16( cur );
    if( (fuzz_cur_u8( cur ) & 3U) != 0U ) off &= 0xfffU;
    return fd_slow_enc_crypto( out, out_max, off, raw_buf, raw_sz );
  }
  case 1U: {
    fd_slow_ack_range_t ranges[ 4 ];
    ulong la = max_tx_pn ? (fuzz_cur_u8( cur ) % max_tx_pn) : (ulong)fuzz_cur_u8( cur );
    ulong lo0 = la > (ulong)(fuzz_cur_u8( cur ) & 3U) ? (la - (ulong)(fuzz_cur_u8( cur ) & 3U)) : 0UL;
    ranges[ 0 ].lo = lo0;
    ranges[ 0 ].hi = la;
    uint rcnt = 1U;
    if( lo0 >= 2UL && (fuzz_cur_u8( cur ) & 1U) ) {
      ranges[ 1 ].hi = lo0 - 2UL;
      ranges[ 1 ].lo = 0UL;
      rcnt = 2U;
    }
    ulong delay = (ulong)(fuzz_cur_u8( cur ) & 0x3fU);
    return fd_slow_enc_ack( out, out_max, ranges, rcnt, delay );
  }
  case 2U: {
    ulong sid = (ulong)fuzz_cur_u8( cur );
    ulong off = (ulong)(fuzz_cur_u16( cur ) & 0x1fffU);
    int   fin = (int)(fuzz_cur_u8( cur ) & 1U);
    int   wl  = (int)(fuzz_cur_u8( cur ) & 1U);
    return fd_slow_enc_stream( out, out_max, sid, off, raw_buf, raw_sz, fin, wl );
  }
  case 3U: {
    int wl = (int)(fuzz_cur_u8( cur ) & 1U);
    return fd_slow_enc_dgram( out, out_max, raw_buf, raw_sz, wl );
  }
  case 4U: {
    if( out_max < 16UL ) return 0UL;
    uchar tls_msg[ 64 ];
    uchar mtype = (fuzz_cur_u8( cur ) & 1U) ? 4U : 24U;
    ulong body_sz = raw_sz < 40UL ? raw_sz : 40UL;
    tls_msg[ 0 ] = mtype;
    tls_msg[ 1 ] = 0U;
    tls_msg[ 2 ] = 0U;
    tls_msg[ 3 ] = (uchar)body_sz;
    if( body_sz ) fd_memcpy( tls_msg + 4UL, raw_buf, body_sz );
    ulong off = (ulong)(fuzz_cur_u8( cur ) & 0x1fU);
    return fd_slow_enc_crypto( out, out_max, off, tls_msg, 4UL + body_sz );
  }
  case 5U:
    return fd_slow_enc_ping( out, out_max );
  case 6U:
    return fd_slow_enc_hs_done( out, out_max );
  case 7U: {
    uchar pdata[ 8 ];
    for( uint i=0U; i<8U; i++ ) pdata[ i ] = i < raw_sz ? raw_buf[ i ] : (uchar)i;
    if( fuzz_cur_u8( cur ) & 1U ) return fd_slow_enc_path_challenge( out, out_max, pdata );
    return fd_slow_enc_path_response( out, out_max, pdata );
  }
  case 8U:
    return fd_slow_enc_max_data( out, out_max, (ulong)fuzz_cur_u16( cur ) * 64UL );
  case 9U:
    return fd_slow_enc_max_streams( out, out_max, (int)(fuzz_cur_u8( cur ) & 1U), (ulong)fuzz_cur_u16( cur ) );
  case 10U: {
    ulong seq = (ulong)(1U + (fuzz_cur_u8( cur ) & 7U));
    ulong rpt = (ulong)(fuzz_cur_u8( cur ) % (seq + 1UL));
    uchar cid[ 8 ];
    uchar srt[ 16 ];
    for( uint i=0U; i<8U;  i++ ) cid[ i ] = (uchar)(i + seq);
    for( uint i=0U; i<16U; i++ ) srt[ i ] = (uchar)(0xa0U + i);
    return fd_slow_enc_new_cid( out, out_max, seq, rpt, cid, 8UL, srt );
  }
  case 11U:
    return fd_slow_enc_retire_cid( out, out_max, (ulong)(fuzz_cur_u8( cur ) & 3U) );
  case 12U: {
    uchar sub = fuzz_cur_u8( cur ) % 3U;
    if( sub == 0U ) return fd_slow_enc_reset_stream( out, out_max, (ulong)fuzz_cur_u8( cur ), 0UL, (ulong)fuzz_cur_u16( cur ) );
    if( sub == 1U ) return fd_slow_enc_stop_sending( out, out_max, (ulong)fuzz_cur_u8( cur ), 0UL );
    if( enc_level == FD_SLOW_ENC_APP && out_max >= 2UL + raw_sz && raw_sz > 0UL ) {
      ulong n = 0UL;
      out[ n++ ] = 0x07U;
      ulong vn = fd_slow_varint_enc( out + n, out_max - n, raw_sz );
      if( !vn || n + vn + raw_sz > out_max ) return 0UL;
      n += vn;
      fd_memcpy( out + n, raw_buf, raw_sz );
      return n + raw_sz;
    }
    return fd_slow_enc_ping( out, out_max );
  }
  default: {
    if( fuzz_cur_u8( cur ) & 1U ) {
      return fd_slow_enc_conn_close_app( out, out_max, (ulong)fuzz_cur_u16( cur ), raw_buf, raw_sz < 16UL ? raw_sz : 16UL );
    }
    return fd_slow_enc_conn_close_quic( out, out_max, (ulong)(fuzz_cur_u8( cur ) & 0x1fU), 0UL, raw_buf, raw_sz < 16UL ? raw_sz : 16UL );
  }
  }
}

static ulong
build_frames( uchar *      out,
              ulong        out_max,
              fuzz_cur_t * cur,
              uchar        fmode,
              uint         enc_level,
              ulong        max_tx_pn,
              int          allow_second ) {
  if( fmode & 1U ) {
    ulong sz = build_structured_frame( out, out_max, cur, (uchar)(fmode >> 1), enc_level, max_tx_pn );
    if( allow_second && (fmode & 2U) && fuzz_cur_rem( cur ) >= 2UL && sz + 32UL < out_max ) {
      uchar f2 = fuzz_cur_u8( cur );
      sz += build_structured_frame( out + sz, out_max - sz, cur, f2, enc_level, max_tx_pn );
    }
    return sz;
  }
  ulong want = (ulong)(fuzz_cur_u8( cur ) & 0x7fU);
  ulong got  = 0UL;
  uchar const * sl = fuzz_cur_slice( cur, want, &got );
  if( got > out_max ) got = out_max;
  if( got ) fd_memcpy( out, sl, got );
  return got;
}

static ulong
craft_initial_pkt( uchar *       out,
                   ulong         out_max,
                   uchar const * dcid,
                   ulong         dcid_len,
                   uchar const * scid,
                   ulong         scid_len,
                   uchar const * token,
                   ulong         token_len,
                   ulong         pn,
                   uint          pn_len,
                   uchar const * frames,
                   ulong         frames_sz,
                   ulong         min_total_sz,
                   int           as_client,
                   uchar         res_bits,
                   int           corrupt_aead ) {
  if( pn_len < 1U || pn_len > 4U ) pn_len = 1U;
  if( min_total_sz > out_max ) min_total_sz = out_max;

  ulong pad = 0UL;
  if( (ulong)pn_len + frames_sz < 4UL ) pad = 4UL - (ulong)pn_len - frames_sz;

  ulong qlen = (ulong)pn_len + frames_sz + pad + FD_SLOW_TAG_SZ;
  ulong est_hdr = 1UL + 4UL + 1UL + dcid_len + 1UL + scid_len +
                  fd_slow_varint_sz( token_len ) + token_len +
                  fd_slow_varint_sz( qlen ) + (ulong)pn_len;
  if( est_hdr + frames_sz + pad + FD_SLOW_TAG_SZ < min_total_sz ) {
    ulong need = min_total_sz - (est_hdr + frames_sz + pad + FD_SLOW_TAG_SZ);
    pad += need;
    qlen = (ulong)pn_len + frames_sz + pad + FD_SLOW_TAG_SZ;
    ulong est_hdr2 = 1UL + 4UL + 1UL + dcid_len + 1UL + scid_len +
                     fd_slow_varint_sz( token_len ) + token_len +
                     fd_slow_varint_sz( qlen ) + (ulong)pn_len;
    if( est_hdr2 > est_hdr && pad >= (est_hdr2 - est_hdr) ) {
      pad -= (est_hdr2 - est_hdr);
      qlen = (ulong)pn_len + frames_sz + pad + FD_SLOW_TAG_SZ;
    }
  }

  ulong hdr_sz = fd_slow_enc_initial_hdr(
      out, out_max, dcid, dcid_len, scid, scid_len, token, token_len, qlen, pn, pn_len );
  if( !hdr_sz || hdr_sz + frames_sz + pad + FD_SLOW_TAG_SZ > out_max ) return 0UL;

  if( res_bits ) out[ 0 ] = (uchar)( out[ 0 ] | (res_bits & 0x0cU) );
  if( frames_sz ) fd_memcpy( out + hdr_sz, frames, frames_sz );
  if( pad ) fd_memset( out + hdr_sz + frames_sz, 0, pad );

  uchar init_sec[ FD_SLOW_SECRET_SZ ];
  uchar dir_sec [ FD_SLOW_SECRET_SZ ];
  uchar pkt_key [ FD_SLOW_KEY_SZ ];
  uchar pkt_iv  [ FD_SLOW_IV_SZ  ];
  uchar hp_key  [ FD_SLOW_KEY_SZ ];
  fd_slow_initial_secret( init_sec, dcid, dcid_len );
  if( as_client ) fd_slow_initial_client_secret( dir_sec, init_sec );
  else            fd_slow_initial_server_secret( dir_sec, init_sec );
  fd_slow_key_derive( pkt_key, pkt_iv, hp_key, dir_sec );

  ulong enc_sz = fd_slow_pkt_encrypt(
      out, hdr_sz + frames_sz + pad, out, out_max, hdr_sz, pn, hp_key, pkt_key, pkt_iv );
  if( enc_sz && corrupt_aead ) out[ enc_sz - 1UL ] ^= 0x01U;
  return enc_sz;
}

static ulong
craft_handshake_pkt( uchar *       out,
                     ulong         out_max,
                     uchar const * dcid,
                     ulong         dcid_len,
                     uchar const * scid,
                     ulong         scid_len,
                     ulong         pn,
                     uint          pn_len,
                     uchar const * frames,
                     ulong         frames_sz,
                     uchar const   hp_key [ FD_SLOW_KEY_SZ ],
                     uchar const   pkt_key[ FD_SLOW_KEY_SZ ],
                     uchar const   pkt_iv [ FD_SLOW_IV_SZ  ],
                     uchar         res_bits,
                     int           corrupt_aead ) {
  if( pn_len < 1U || pn_len > 4U ) pn_len = 1U;
  ulong pad  = ((ulong)pn_len + frames_sz < 4UL) ? (4UL - (ulong)pn_len - frames_sz) : 0UL;
  ulong qlen = (ulong)pn_len + frames_sz + pad + FD_SLOW_TAG_SZ;

  ulong hdr_sz = fd_slow_enc_handshake_hdr(
      out, out_max, dcid, dcid_len, scid, scid_len, qlen, pn, pn_len );
  if( !hdr_sz || hdr_sz + frames_sz + pad + FD_SLOW_TAG_SZ > out_max ) return 0UL;

  if( res_bits ) out[ 0 ] = (uchar)( out[ 0 ] | (res_bits & 0x0cU) );
  if( frames_sz ) fd_memcpy( out + hdr_sz, frames, frames_sz );
  if( pad ) fd_memset( out + hdr_sz + frames_sz, 0, pad );

  ulong enc_sz = fd_slow_pkt_encrypt(
      out, hdr_sz + frames_sz + pad, out, out_max, hdr_sz, pn, hp_key, pkt_key, pkt_iv );
  if( enc_sz && corrupt_aead ) out[ enc_sz - 1UL ] ^= 0x80U;
  return enc_sz;
}

static ulong
craft_1rtt_pkt( uchar *       out,
                ulong         out_max,
                uchar const * dcid,
                ulong         dcid_len,
                ulong         pn,
                uint          pn_len,
                int           key_phase,
                int           spin,
                uchar const * frames,
                ulong         frames_sz,
                uchar const   hp_key [ FD_SLOW_KEY_SZ ],
                uchar const   pkt_key[ FD_SLOW_KEY_SZ ],
                uchar const   pkt_iv [ FD_SLOW_IV_SZ  ],
                uchar         res_bits,
                int           corrupt_aead ) {
  if( pn_len < 1U || pn_len > 4U ) pn_len = 1U;
  ulong pad = ((ulong)pn_len + frames_sz < 4UL) ? (4UL - (ulong)pn_len - frames_sz) : 0UL;

  ulong hdr_sz = fd_slow_enc_1rtt_hdr(
      out, out_max, dcid, dcid_len, pn, pn_len, key_phase, spin );
  if( !hdr_sz || hdr_sz + frames_sz + pad + FD_SLOW_TAG_SZ > out_max ) return 0UL;

  if( res_bits ) out[ 0 ] = (uchar)( out[ 0 ] | (res_bits & 0x18U) );
  if( frames_sz ) fd_memcpy( out + hdr_sz, frames, frames_sz );
  if( pad ) fd_memset( out + hdr_sz + frames_sz, 0, pad );

  ulong enc_sz = fd_slow_pkt_encrypt(
      out, hdr_sz + frames_sz + pad, out, out_max, hdr_sz, pn, hp_key, pkt_key, pkt_iv );
  if( enc_sz && corrupt_aead ) out[ enc_sz - 1UL ] ^= 0x40U;
  return enc_sz;
}

/* Pre-seeding helpers for Modes 2 & 3 ********************************/

static fd_slow_conn_t *
seed_conn_base( slow_test_ep_t * ep,
                ulong            our_cid,
                uint             peer_ip4,
                ushort           peer_port,
                uint             self_ip4,
                ushort           self_port,
                long             now ) {
  FD_TEST( ep->conn_free_head != FD_SLOW_IDX_NULL );
  uint idx = ep->conn_free_head;
  fd_slow_conn_t * conn = &ep->conn_pool[ idx ];
  ep->conn_free_head = conn->free_next;
  ep->conn_free_cnt--;
  conn->free_next = FD_SLOW_IDX_NULL;

  (void)our_cid;
  ulong alloc_cid = 0UL;
  FD_TEST( fd_slow_cid_map_alloc( &ep->cid_map, ep->rng, idx, &alloc_cid ) == 0 );

  fd_slow_conn_init(
      conn, idx, alloc_cid,
      peer_ip4, peer_port, self_ip4, self_port, ep->cfg.is_server,
      ep->cfg.initial_max_data,
      ep->cfg.initial_max_stream_data_uni,
      ep->cfg.initial_max_streams_uni,
      ep->cfg.max_dgram_frame_sz,
      ep->cfg.idle_timeout_ns,
      now );
  conn->in_cid_map   = 1U;
  conn->peer_cid.len = (uchar)FD_SLOW_CID_SZ;
  ulong pcid = 0x1122334455667788UL;
  FD_STORE( ulong, conn->peer_cid.buf, pcid );

  conn->tx_max_data                 = 65536UL;
  conn->tx_max_streams_uni          = 32UL;
  conn->tx_init_max_stream_data_uni = 4096UL;
  conn->tx_max_dgram_sz             = ep->cfg.max_dgram_frame_sz;

  ep->metrics.conn_created_cnt++;
  ep->metrics.conn_active_cnt++;

  slow_test_arm_timer( ep, conn, FD_SLOW_TIMER_IDLE, conn->idle_deadline );
  return conn;
}

static void
seed_hs_for_conn( slow_test_ep_t * ep,
                  fd_slow_conn_t * conn,
                  uchar const      odcid[ FD_SLOW_CID_SZ ],
                  uchar const      hs_rx_sec[ FD_SLOW_SECRET_SZ ],
                  uchar const      hs_tx_sec[ FD_SLOW_SECRET_SZ ],
                  int              verified,
                  long             now ) {
  uint hs_idx = FD_SLOW_IDX_NULL;
  if( ep->cfg.is_server ) {
    uint ev = FD_SLOW_IP_GUARD_IDX_NULL;
    FD_TEST( fd_slow_ip_guard_admit( ep->ip_guard, conn->peer_ip4, verified, now, &hs_idx, &ev ) == FD_SLOW_IP_GUARD_OK );
    FD_TEST( ev == FD_SLOW_IP_GUARD_IDX_NULL );
  } else {
    FD_TEST( ep->hs_free_head != FD_SLOW_IDX_NULL );
    hs_idx = ep->hs_free_head;
    ep->hs_free_head = ep->hs_pool[ hs_idx ].free_next;
    ep->hs_pool[ hs_idx ].free_next = FD_SLOW_IDX_NULL;
  }

  conn->hs_idx = hs_idx;
  fd_slow_hs_t * hs = &ep->hs_pool[ hs_idx ];
  fd_slow_hs_init( hs, hs_idx, conn->conn_idx, odcid, FD_SLOW_CID_SZ, verified, now );
  hs->has_peer_scid  = 1U;
  hs->rx_bytes_unval = 2400UL;
  fd_slow_hs_derive_init_keys( hs, odcid, FD_SLOW_CID_SZ, ep->cfg.is_server );
  fd_slow_hs_set_hs_keys( hs, hs_rx_sec, hs_tx_sec );
  if( ep->cfg.is_server ) {
    FD_TEST( fd_slow_odcid_map_insert_hs( &ep->odcid_map, conn, hs ) == 0 );
  }

  ep->metrics.hs_created_cnt++;
  ep->metrics.hs_active_cnt++;

  fd_slow_tp_t tp;
  fd_slow_tp_build( &tp, conn, hs, ep->cfg.ack_delay_ns );
  FD_TEST( fd_slow_tls_hs_init( &hs->tls, ep->tls, ep->cfg.is_server, &tp, NULL ) == 0 );

  for( uint lvl=0U; lvl<2U; lvl++ ) {
    for( ulong p=0UL; p<2UL; p++ ) {
      fd_slow_inflight_t * ele = fd_slow_inflight_insert(
          &hs->inflight[ lvl ], ep->inflight_pool,
          &hs->inflight_page_cnt[ lvl ], ep->cfg.max_inflight_pages_per_conn,
          hs->tx_pn[ lvl ]++, now, 128U, FD_SLOW_INFLIGHT_TYPE_CRYPTO,
          FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING );
      FD_TEST( ele != NULL );
      ele->crypto.off = (uint)(p * 32UL);
      ele->crypto.sz  = 32U;
      hs->inflight_bytes[ lvl ] += 128UL;
      hs->last_ae_tx_ts[ lvl ]   = now;
      fd_slow_cc_on_sent( &conn->cc, 128UL );
    }
  }
}

/* Mode 0: Raw UDP datagrams ******************************************/

static void
run_mode_raw( slow_test_ep_t * ep,
              fuzz_cur_t *     cur,
              uint             self_ip,
              ushort           self_port,
              long *           now ) {
  if( !ep->cfg.is_server ) {
    uint srv_ip = slow_test_ip4( 10, 0, 0, 1 );
    (void)slow_test_ep_connect( ep, srv_ip, 8000U, self_ip, self_port, NULL, *now );
    fuzz_slow_verify_ep_invariants( ep );
  }

  for( uint step=0U; step<16U && fuzz_cur_rem( cur ) >= 3UL; step++ ) {
    uchar  flags   = fuzz_cur_u8( cur );
    ulong  want_sz = (ulong)fuzz_cur_u16( cur ) % (FD_SLOW_UDP_PAYLOAD_MAX + 64UL);
    ulong  pkt_sz  = 0UL;
    uchar const * pkt = fuzz_cur_slice( cur, want_sz, &pkt_sz );

    uint   sip   = (flags & 1U) ? slow_test_ip4( 10, 0, (uchar)(flags >> 4), (uchar)(1U + (flags & 7U)) )
                                : slow_test_ip4( 10, 0, 0, 1 );
    ushort sport = (flags & 2U) ? (ushort)(8000U + (flags & 15U)) : 8000U;

    (void)slow_test_ep_rx_pkt( ep, sip, sport, self_ip, self_port, pkt, pkt_sz, *now );
    if( flags & 4U ) {
      *now += (long)( (ulong)(flags & 0x38U) * 1000000L );
      slow_test_ep_service( ep, *now );
    }
    fuzz_slow_verify_ep_invariants( ep );
  }

  slow_test_ep_service( ep, *now );
  fuzz_slow_verify_ep_invariants( ep );
}

/* Mode 1: Valid-AEAD Initial + Retry + IP-guard + Coalesced **********/

static void
run_mode_initial_retry( slow_test_ep_t * ep,
                        fuzz_cur_t *     cur,
                        uint             self_ip,
                        ushort           self_port,
                        long *           now ) {
  fd_slow_conn_t * cli_conn = NULL;
  if( !ep->cfg.is_server ) {
    uint srv_ip = slow_test_ip4( 10, 0, 0, 1 );
    cli_conn = slow_test_ep_connect( ep, srv_ip, 8000U, self_ip, self_port, NULL, *now );
    FD_TEST( cli_conn != NULL );
    fuzz_slow_verify_ep_invariants( ep );
  }

  uchar saved_tok[ FD_SLOW_RETRY_TOKEN_SZ ];
  int   has_saved_tok = 0;
  uint  saved_tok_ip  = 0U;
  ushort saved_tok_port = 0U;
  ulong saved_tok_rscid = 0UL;

  for( uint step=0U; step<14U && fuzz_cur_rem( cur ) >= 4UL; step++ ) {
    uchar ctrl  = fuzz_cur_u8( cur );
    uchar sub   = fuzz_cur_u8( cur );
    uchar fmode = fuzz_cur_u8( cur );

    uchar frames[ 384 ];
    ulong frames_sz = build_frames( frames, sizeof(frames), cur, fmode, FD_SLOW_ENC_INITIAL, 2UL, 0 );

    uchar dgram[ FD_SLOW_UDP_PAYLOAD_MAX ];
    ulong dgram_sz = 0UL;

    if( ep->cfg.is_server ) {
      uint   sip   = slow_test_ip4( 203, 0, (uchar)(ctrl & 1U ? 113U : (114U + (ctrl & 3U))),
                               (uchar)(10U + ((ctrl >> 2) & 3U)) );
      ushort sport = (ushort)(40000U + (step & 7U));
      uchar  dcid[ 8 ];
      uchar  scid[ 8 ];
      ulong  dcid_u64 = 0xdeadbeef00000000UL | (ulong)(sub & 0x0fU);
      ulong  scid_u64 = 0xcafebabe00000000UL | (ulong)(ctrl & 0x0fU);
      FD_STORE( ulong, dcid, dcid_u64 );
      FD_STORE( ulong, scid, scid_u64 );

      uchar tok_buf[ FD_SLOW_RETRY_TOKEN_SZ ];
      uchar const * tok_p = NULL;
      ulong tok_len       = 0UL;

      uint tok_mode = (sub >> 4) & 3U;
      if( tok_mode == 1U ) {
        ulong rscid = 0x55aa000000000001UL | ((ulong)step << 8) | (ulong)ctrl;
        FD_STORE( ulong, dcid, rscid );
        ulong msz = fd_slow_retry_token_mint(
            ep->retry, tok_buf, sip, sport, rscid, scid, 8UL, *now, ep->cfg.retry_ttl_ns );
        if( msz ) {
          tok_p   = tok_buf;
          tok_len = msz;
          fd_memcpy( saved_tok, tok_buf, msz );
          has_saved_tok   = 1;
          saved_tok_ip    = sip;
          saved_tok_port  = sport;
          saved_tok_rscid = rscid;
        }
      } else if( tok_mode == 2U && has_saved_tok ) {
        fd_memcpy( tok_buf, saved_tok, FD_SLOW_RETRY_TOKEN_SZ );
        if( sub & 0x40U ) tok_buf[ 20 ] ^= 0x01U;
        if( !(sub & 0x80U) ) {
          sip   = saved_tok_ip;
          sport = saved_tok_port;
        }
        FD_STORE( ulong, dcid, saved_tok_rscid );
        tok_p   = tok_buf;
        tok_len = FD_SLOW_RETRY_TOKEN_SZ;
      } else if( tok_mode == 3U ) {
        ulong rscid = 0x66bb000000000001UL | (ulong)step;
        FD_STORE( ulong, dcid, rscid );
        long past = (*now > ep->cfg.retry_ttl_ns + 1000000L) ? (*now - ep->cfg.retry_ttl_ns - 1000000L) : 1L;
        ulong msz = fd_slow_retry_token_mint(
            ep->retry, tok_buf, sip, sport, rscid, scid, 8UL, past, ep->cfg.retry_ttl_ns );
        if( msz ) {
          tok_p   = tok_buf;
          tok_len = msz;
        }
      }

      ulong min_sz   = (ctrl & 0x40U) ? 0UL : FD_SLOW_MTU_MIN;
      uchar res_bits = ((ctrl & 0x80U) && (sub & 0x08U)) ? 0x04U : 0U;
      int   bad_aead = (ctrl & 0x20U) && (sub & 0x04U);

      dgram_sz = craft_initial_pkt(
          dgram, sizeof(dgram), dcid, 8UL, scid, 8UL, tok_p, tok_len,
          (ulong)(sub & 3U), 1U + (ctrl & 1U),
          frames, frames_sz, min_sz, 1, res_bits, bad_aead );

      if( dgram_sz && dgram_sz + 80UL <= sizeof(dgram) && (ctrl & 0x10U) ) {
        uchar p2_frames[ 16 ];
        ulong p2_fsz = fd_slow_enc_ping( p2_frames, sizeof(p2_frames) );
        ulong p2_sz = craft_initial_pkt(
            dgram + dgram_sz, sizeof(dgram) - dgram_sz,
            dcid, 8UL, scid, 8UL, NULL, 0UL,
            1UL + (ulong)(sub & 3U), 1U, p2_frames, p2_fsz, 0UL, 1, 0U, 0 );
        dgram_sz += p2_sz;
      }

      if( dgram_sz ) {
        (void)slow_test_ep_rx_pkt( ep, sip, sport, self_ip, self_port, dgram, dgram_sz, *now );
      }
    } else if( cli_conn && cli_conn->state == FD_SLOW_CONN_STATE_HANDSHAKING &&
               cli_conn->hs_idx != FD_SLOW_IDX_NULL ) {
      fd_slow_hs_t const * hs = &ep->hs_pool[ cli_conn->hs_idx ];
      uint   sip   = cli_conn->peer_ip4;
      ushort sport = cli_conn->peer_port;
      uchar  our_cid_b[ 8 ];
      FD_STORE( ulong, our_cid_b, cli_conn->our_cid );
      uchar  srv_scid[ 8 ];
      FD_STORE( ulong, srv_scid, 0x9988776655443322UL ^ (ulong)(sub & 1U) );

      if( (ctrl & 3U) == 0U ) {
        uchar rtok[ 32 ];
        ulong rtok_len = 1UL + (ulong)(sub & 31U);
        for( ulong i=0UL; i<rtok_len; i++ ) rtok[ i ] = (uchar)(i ^ ctrl);
        dgram_sz = fd_slow_enc_retry_pkt(
            dgram, sizeof(dgram), hs->odcid.buf, hs->odcid.len,
            our_cid_b, 8UL, srv_scid, 8UL, rtok, rtok_len );
        if( dgram_sz && (ctrl & 4U) ) dgram[ dgram_sz - 1UL ] ^= 0x01U;
      } else {
        uchar const * key_dcid = hs->has_rscid ? hs->rscid.buf : hs->odcid.buf;
        ulong         key_dlen = hs->has_rscid ? (ulong)hs->rscid.len : (ulong)hs->odcid.len;
        uchar init_sec[ FD_SLOW_SECRET_SZ ];
        uchar srv_sec [ FD_SLOW_SECRET_SZ ];
        uchar pkt_key [ FD_SLOW_KEY_SZ ];
        uchar pkt_iv  [ FD_SLOW_IV_SZ  ];
        uchar hp_key  [ FD_SLOW_KEY_SZ ];
        fd_slow_initial_secret( init_sec, key_dcid, key_dlen );
        fd_slow_initial_server_secret( srv_sec, init_sec );
        fd_slow_key_derive( pkt_key, pkt_iv, hp_key, srv_sec );

        ulong pn     = (ulong)(sub & 7U);
        uint  pn_len = 1U + (ctrl & 1U);
        ulong pad    = ((ulong)pn_len + frames_sz < 4UL) ? (4UL - (ulong)pn_len - frames_sz) : 0UL;
        ulong qlen   = (ulong)pn_len + frames_sz + pad + FD_SLOW_TAG_SZ;
        ulong hdr_sz = fd_slow_enc_initial_hdr(
            dgram, sizeof(dgram), our_cid_b, 8UL, srv_scid, 8UL, NULL, 0UL, qlen, pn, pn_len );
        if( hdr_sz && hdr_sz + frames_sz + pad + FD_SLOW_TAG_SZ <= sizeof(dgram) ) {
          if( (ctrl & 0x80U) && (sub & 0x08U) ) dgram[ 0 ] |= 0x04U;
          if( frames_sz ) fd_memcpy( dgram + hdr_sz, frames, frames_sz );
          if( pad ) fd_memset( dgram + hdr_sz + frames_sz, 0, pad );
          dgram_sz = fd_slow_pkt_encrypt(
              dgram, hdr_sz + frames_sz + pad, dgram, sizeof(dgram), hdr_sz, pn, hp_key, pkt_key, pkt_iv );
        }
      }

      if( dgram_sz ) {
        (void)slow_test_ep_rx_pkt( ep, sip, sport, self_ip, self_port, dgram, dgram_sz, *now );
      }
    }

    *now += (long)( (ulong)(1U + (ctrl & 7U)) * 15000000L );
    slow_test_ep_service( ep, *now );
    fuzz_slow_verify_ep_invariants( ep );
  }
}

/* Mode 2: Pre-seeded HANDSHAKING conn (Initial + Handshake AEAD) *****/

static void
run_mode_handshake( slow_test_ep_t * ep,
                    fuzz_cur_t *     cur,
                    uint             self_ip,
                    ushort           self_port,
                    long *           now ) {
  uint   peer_ip   = slow_test_ip4( 10, 1, 0, 2 );
  ushort peer_port = 51000U;
  ulong  our_cid   = 0x0102030405060708UL;
  uchar  odcid[ 8 ] = { 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8 };
  uchar  hs_rx_sec[ FD_SLOW_SECRET_SZ ];
  uchar  hs_tx_sec[ FD_SLOW_SECRET_SZ ];
  for( ulong i=0UL; i<FD_SLOW_SECRET_SZ; i++ ) {
    hs_rx_sec[ i ] = (uchar)(0x30U + i);
    hs_tx_sec[ i ] = (uchar)(0x70U + i);
  }
  uchar hs_hp_key [ FD_SLOW_KEY_SZ ];
  uchar hs_pkt_key[ FD_SLOW_KEY_SZ ];
  uchar hs_iv     [ FD_SLOW_IV_SZ  ];
  fd_slow_key_derive( hs_pkt_key, hs_iv, hs_hp_key, hs_rx_sec );

  fd_slow_conn_t * conn = seed_conn_base( ep, our_cid, peer_ip, peer_port, self_ip, self_port, *now );
  seed_hs_for_conn( ep, conn, odcid, hs_rx_sec, hs_tx_sec, (fuzz_cur_u8( cur ) & 1U), *now );
  fuzz_slow_verify_ep_invariants( ep );

  uchar our_cid_b[ 8 ];
  FD_STORE( ulong, our_cid_b, conn->our_cid );

  ulong next_init_pn = 0UL;
  ulong next_hs_pn   = 0UL;

  for( uint step=0U; step<16U && fuzz_cur_rem( cur ) >= 3UL; step++ ) {
    uchar ctrl  = fuzz_cur_u8( cur );
    uchar fmode = fuzz_cur_u8( cur );
    int   is_hs = (ctrl & 1U) != 0U;
    uint  elvl  = is_hs ? FD_SLOW_ENC_HANDSHAKE : FD_SLOW_ENC_INITIAL;

    uchar frames[ 384 ];
    ulong frames_sz = build_frames( frames, sizeof(frames), cur, fmode, elvl, 2UL, 0 );

    uchar dgram[ FD_SLOW_UDP_PAYLOAD_MAX ];
    ulong dgram_sz = 0UL;
    uchar res_bits = ((ctrl & 0x80U) && (fmode & 0x40U)) ? 0x04U : 0U;
    int   bad_aead = ((ctrl & 0x40U) && (fmode & 0x20U));
    uint  pn_len   = 1U + ((ctrl >> 1) & 3U);

    if( is_hs ) {
      ulong pn = (ctrl & 0x08U) ? (ulong)(fmode & 3U) : next_hs_pn++;
      dgram_sz = craft_handshake_pkt(
          dgram, sizeof(dgram), our_cid_b, 8UL, conn->peer_cid.buf, conn->peer_cid.len,
          pn, pn_len, frames, frames_sz, hs_hp_key, hs_pkt_key, hs_iv, res_bits, bad_aead );
    } else {
      ulong pn = (ctrl & 0x08U) ? (ulong)(fmode & 3U) : next_init_pn++;
      uchar const * dcid_p = (ctrl & 0x10U) ? odcid : our_cid_b;
      uchar init_sec[ FD_SLOW_SECRET_SZ ];
      uchar dir_sec [ FD_SLOW_SECRET_SZ ];
      uchar ipk[ FD_SLOW_KEY_SZ ];
      uchar iiv[ FD_SLOW_IV_SZ  ];
      uchar ihp[ FD_SLOW_KEY_SZ ];
      fd_slow_initial_secret( init_sec, odcid, 8UL );
      if( ep->cfg.is_server ) fd_slow_initial_client_secret( dir_sec, init_sec );
      else                    fd_slow_initial_server_secret( dir_sec, init_sec );
      fd_slow_key_derive( ipk, iiv, ihp, dir_sec );

      ulong pad = ((ulong)pn_len + frames_sz < 4UL) ? (4UL - (ulong)pn_len - frames_sz) : 0UL;
      ulong min_tot = ep->cfg.is_server ? FD_SLOW_MTU_MIN : 0UL;
      ulong qlen = (ulong)pn_len + frames_sz + pad + FD_SLOW_TAG_SZ;
      ulong est_hdr = 1UL + 4UL + 1UL + 8UL + 1UL + conn->peer_cid.len + 1UL + fd_slow_varint_sz( qlen ) + (ulong)pn_len;
      if( est_hdr + frames_sz + pad + FD_SLOW_TAG_SZ < min_tot ) {
        pad += min_tot - (est_hdr + frames_sz + pad + FD_SLOW_TAG_SZ);
        qlen = (ulong)pn_len + frames_sz + pad + FD_SLOW_TAG_SZ;
      }
      ulong hdr_sz = fd_slow_enc_initial_hdr(
          dgram, sizeof(dgram), dcid_p, 8UL, conn->peer_cid.buf, conn->peer_cid.len,
          NULL, 0UL, qlen, pn, pn_len );
      if( hdr_sz && hdr_sz + frames_sz + pad + FD_SLOW_TAG_SZ <= sizeof(dgram) ) {
        if( res_bits ) dgram[ 0 ] |= (res_bits & 0x0cU);
        if( frames_sz ) fd_memcpy( dgram + hdr_sz, frames, frames_sz );
        if( pad ) fd_memset( dgram + hdr_sz + frames_sz, 0, pad );
        dgram_sz = fd_slow_pkt_encrypt(
            dgram, hdr_sz + frames_sz + pad, dgram, sizeof(dgram), hdr_sz, pn, ihp, ipk, iiv );
        if( dgram_sz && bad_aead ) dgram[ dgram_sz - 1UL ] ^= 0x01U;
      }
    }

    uint   sip   = (ctrl & 0x20U) ? (peer_ip ^ 0x01000000U) : peer_ip;
    ushort sport = peer_port;
    if( dgram_sz ) {
      (void)slow_test_ep_rx_pkt( ep, sip, sport, self_ip, self_port, dgram, dgram_sz, *now );
    }
    *now += 10000000L;
    slow_test_ep_service( ep, *now );
    fuzz_slow_verify_ep_invariants( ep );
  }
}

/* Mode 3: Pre-seeded ACTIVE 1-RTT conn (frames, post-HS, Key Update) */

static void
run_mode_1rtt( slow_test_ep_t * ep,
               fuzz_cur_t *     cur,
               uint             self_ip,
               ushort           self_port,
               long *           now ) {
  uint   peer_ip   = slow_test_ip4( 10, 2, 0, 2 );
  ushort peer_port = 52000U;
  ulong  our_cid   = 0x1020304050607080UL;

  uchar app_rx_sec[ FD_SLOW_SECRET_SZ ];
  uchar app_tx_sec[ FD_SLOW_SECRET_SZ ];
  for( ulong i=0UL; i<FD_SLOW_SECRET_SZ; i++ ) {
    app_rx_sec[ i ] = (uchar)(0x11U + i * 3U);
    app_tx_sec[ i ] = (uchar)(0x99U - i * 2U);
  }

  uchar dummy_k [ FD_SLOW_KEY_SZ ];
  uchar dummy_iv[ FD_SLOW_IV_SZ  ];
  uchar hp_key  [ FD_SLOW_KEY_SZ ];
  fd_slow_key_derive( dummy_k, dummy_iv, hp_key, app_rx_sec );

  fd_slow_conn_t * conn = seed_conn_base( ep, our_cid, peer_ip, peer_port, self_ip, self_port, *now );
  conn->state                = FD_SLOW_CONN_STATE_ACTIVE;
  conn->hs_confirmed         = (uint)(fuzz_cur_u8( cur ) & 1U);
  conn->established_notified = 1U;
  fd_slow_conn_set_app_keys( conn, app_rx_sec, app_tx_sec );

  static uchar const seed_types[ 4 ] = {
    FD_SLOW_INFLIGHT_TYPE_HS_DONE,
    FD_SLOW_INFLIGHT_TYPE_STREAM,
    FD_SLOW_INFLIGHT_TYPE_DGRAM,
    FD_SLOW_INFLIGHT_TYPE_CONN_QUOTA
  };
  for( uint i=0U; i<4U; i++ ) {
    fd_slow_inflight_t * ele = fd_slow_inflight_insert(
        &conn->inflight, ep->inflight_pool,
        &conn->inflight_page_cnt, ep->cfg.max_inflight_pages_per_conn,
        conn->tx_pktnum++, *now, 100U, seed_types[ i ],
        FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING );
    FD_TEST( ele != NULL );
    conn->last_ae_tx_ts = *now;
    fd_slow_cc_on_sent( &conn->cc, 100UL );
  }
  fuzz_slow_verify_ep_invariants( ep );

  uchar our_cid_b[ 8 ];
  FD_STORE( ulong, our_cid_b, conn->our_cid );

  ulong next_rx_pn = 0UL;

  for( uint step=0U; step<24U && fuzz_cur_rem( cur ) >= 3UL; step++ ) {
    uchar ctrl  = fuzz_cur_u8( cur );
    uchar fmode = fuzz_cur_u8( cur );

    if( conn->state == FD_SLOW_CONN_STATE_ACTIVE ) {
      if( (ctrl & 0x0fU) == 0x0eU ) {
        (void)slow_test_ep_key_update( ep, conn, *now );
        fuzz_slow_verify_ep_invariants( ep );
      } else if( (ctrl & 0x0fU) == 0x0dU ) {
        uchar msg[ 32 ] = { 0 };
        ulong sid = 0UL;
        (void)slow_test_ep_send_uni_stream( ep, conn, &sid, msg, 1UL + (fmode & 31U), fmode & 1, NULL, *now );
        fuzz_slow_verify_ep_invariants( ep );
      } else if( (ctrl & 0x0fU) == 0x0cU ) {
        uchar msg[ 32 ] = { 0 };
        (void)slow_test_ep_send_dgram( ep, conn, msg, 1UL + (fmode & 31U), NULL, *now );
        fuzz_slow_verify_ep_invariants( ep );
      }
    }

    if( conn->state != FD_SLOW_CONN_STATE_ACTIVE ) break;

    uchar frames[ 512 ];
    ulong frames_sz = build_frames( frames, sizeof(frames), cur, fmode, FD_SLOW_ENC_APP, conn->tx_pktnum, 1 );

    uchar const * use_key = conn->rx_key.pkt;
    uchar const * use_iv  = conn->rx_key.iv;
    int           use_kp  = (int)conn->key_phase;
    int           bad_aead = 0;

    uint kp_sel = (ctrl >> 4) & 3U;
    if( kp_sel == 1U ) {
      use_key = conn->rx_next_pkt;
      use_iv  = conn->rx_next_iv;
      use_kp  = (int)(conn->key_phase ^ 1U);
    } else if( kp_sel == 2U && conn->has_rx_prev ) {
      use_key = conn->rx_prev_pkt;
      use_iv  = conn->rx_prev_iv;
      use_kp  = (int)(conn->key_phase ^ 1U);
    } else if( kp_sel == 3U && (fmode & 0x80U) ) {
      bad_aead = 1;
    }

    ulong pn;
    if( kp_sel == 2U && conn->has_rx_prev && conn->key_phase_first_rx_pn != FD_SLOW_PN_NONE && conn->key_phase_first_rx_pn > 0UL ) {
      pn = conn->key_phase_first_rx_pn - 1UL;
    } else if( (ctrl & 0x40U) && next_rx_pn > 0UL ) {
      pn = next_rx_pn - 1UL;
    } else {
      pn = next_rx_pn;
      next_rx_pn += 1UL + (ulong)(ctrl & 3U);
    }

    uint  pn_len   = 1U + ((ctrl >> 2) & 3U);
    uchar res_bits = ((ctrl & 0x80U) && (fmode & 0x40U) && (step > 4U)) ? 0x08U : 0U;

    uchar dgram[ FD_SLOW_UDP_PAYLOAD_MAX ];
    ulong dgram_sz = craft_1rtt_pkt(
        dgram, sizeof(dgram), our_cid_b, 8UL, pn, pn_len, use_kp, (int)(ctrl & 1U),
        frames, frames_sz, hp_key, use_key, use_iv, res_bits, bad_aead );

    uint   sip   = ((ctrl & 0x0fU) == 0x0bU) ? (peer_ip ^ 1U) : peer_ip;
    ushort sport = peer_port;

    if( dgram_sz ) {
      (void)slow_test_ep_rx_pkt( ep, sip, sport, self_ip, self_port, dgram, dgram_sz, *now );
    }

    if( ctrl & 0x02U ) {
      *now += (long)( (ulong)(1U + (fmode & 7U)) * 10000000L );
      slow_test_ep_service( ep, *now );
    }
    fuzz_slow_verify_ep_invariants( ep );
  }
}

/* Main Fuzzer Entrypoint *********************************************/

int
LLVMFuzzerTestOneInput( uchar const * data,
                        ulong         size ) {
  if( FD_UNLIKELY( !g_test_sign_ready || size < 4UL ) ) return 0;

  fuzz_cur_t cur = { .data = data, .sz = size, .off = 0UL };
  uchar cfg0  = fuzz_cur_u8( &cur );
  uchar cfg1  = fuzz_cur_u8( &cur );
  uchar seed0 = fuzz_cur_u8( &cur );
  uchar seed1 = fuzz_cur_u8( &cur );

  uint mode          = (uint)(cfg0 & 3U);
  int  is_server     = (int)((cfg0 >> 2) & 1U);
  int  retry_enabled = (int)((cfg0 >> 3) & 1U);
  int  use_mtls      = (int)((cfg0 >> 5) & 1U);
  int  enable_dgram  = (int)((cfg0 >> 6) & 1U);

  slow_test_cfg_t cfg = {
    .is_server                   = is_server,
    .retry_enabled               = retry_enabled,
    .conn_cnt                    = 6U,
    .handshake_cnt               = 4U,
    .max_hs_per_ip               = 2U,
    .max_hs_per_slash24          = 3U,
    .inflight_page_cnt           = 32U,
    .max_inflight_pages_per_conn = 8U,
    .rx_hs_ring_cnt              = 16UL,
    .rx_init_ring_cnt            = 16UL,
    .idle_timeout_ns             = 400000000L,
    .ack_delay_ns                =  10000000L,
    .retry_ttl_ns                = 200000000L,
    .retry_rotate_ns             = 500000000L,
    .hs_ttl_ns                   = 200000000L,
    .per_ip_evict_min_age_ns     =  20000000L,
    .unverified_ttl_ns           =  50000000L,
    .max_long_hdr_per_tick       = 16UL,
    .timer_budget_per_tick       = 64U,
    .signer                      = fd_tls_test_sign( g_test_sign ),
    .has_client_cert             = use_mtls,
    .req_client_cert             = use_mtls,
    .initial_max_data            = (cfg1 & 1U) ? 2048UL : 65536UL,
    .initial_max_stream_data_uni = (cfg1 & 2U) ? 512UL  : 4096UL,
    .initial_max_streams_uni     = (cfg1 & 4U) ? 4UL    : 32UL,
    .max_dgram_frame_sz          = enable_dgram ? 1200UL : 0UL
  };
  fd_memcpy( cfg.identity_pubkey, g_test_sign->public_key, 32UL );
  for( ulong i=0UL; i<32UL; i++ ) cfg.seed[ i ] = (uchar)(seed0 ^ (seed1 + (uchar)i * 13U));

  long now = 1000000000L;
  slow_test_ep_t ep;
  FD_TEST( slow_test_ep_footprint( &cfg ) <= sizeof(g_slow_mem) );
  slow_test_ep_init_mem( &ep, g_slow_mem, sizeof(g_slow_mem), &cfg, NULL, now );
  fuzz_slow_verify_ep_invariants( &ep );

  uint   self_ip   = slow_test_ip4( 10, 0, 0, 100 );
  ushort self_port = 9000U;

  switch( mode ) {
  case 0U:
    run_mode_raw( &ep, &cur, self_ip, self_port, &now );
    break;
  case 1U:
    run_mode_initial_retry( &ep, &cur, self_ip, self_port, &now );
    break;
  case 2U:
    run_mode_handshake( &ep, &cur, self_ip, self_port, &now );
    break;
  default:
    run_mode_1rtt( &ep, &cur, self_ip, self_port, &now );
    break;
  }

  for( uint t=0U; t<16U && (ep.metrics.conn_active_cnt > 0UL || !fd_wheel_is_empty( &ep.wheel )); t++ ) {
    now += 1000000000L;
    slow_test_ep_service( &ep, now );
    fuzz_slow_verify_ep_invariants( &ep );
  }

  FD_TEST( ep.metrics.conn_active_cnt == 0UL );
  FD_TEST( ep.metrics.hs_active_cnt   == 0UL );
  FD_TEST( ep.conn_free_cnt           == ep.cfg.conn_cnt );
  FD_TEST( fd_wheel_is_empty( &ep.wheel ) );
  FD_TEST( fd_slow_inflight_pool_free( ep.inflight_pool ) == (ulong)ep.cfg.inflight_page_cnt );
  FD_TEST( fd_slow_ip_guard_active_cnt( ep.ip_guard ) == 0U );
  FD_TEST( fd_slow_ip_guard_verify( ep.ip_guard ) == 0 );

  slow_test_ep_fini( &ep );

  FD_FUZZ_MUST_BE_COVERED;
  return 0;
}
