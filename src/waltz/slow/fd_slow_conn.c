#include "fd_slow_conn.h"
#include "fd_slow_crypto.h"
#include "../../ballet/siphash13/fd_siphash13.h"

/* Direct-Mapped Keyed DCID Table *************************************/

void
fd_slow_cid_map_init( fd_slow_cid_map_t *   map,
                      fd_slow_cid_entry_t * tbl,
                      uint                  tbl_cnt,
                      fd_chacha_rng_t *     rng ) {
  FD_CHECK_CRIT( map && tbl && tbl_cnt && fd_uint_is_pow2( tbl_cnt ) && rng, "invalid cid map" );
  map->tbl      = tbl;
  map->tbl_cnt  = tbl_cnt;
  map->tbl_mask = tbl_cnt - 1U;
#if FD_HAS_AESNI
  for( ulong r=0UL; r<5UL; r++ ) {
    map->aes_k[ r ][ 0 ] = fd_chacha_rng_ulong( rng );
    map->aes_k[ r ][ 1 ] = fd_chacha_rng_ulong( rng );
  }
#else
  map->sip_k0 = fd_chacha_rng_ulong( rng );
  map->sip_k1 = fd_chacha_rng_ulong( rng );
#endif
  for( uint i=0U; i<tbl_cnt; i++ ) {
    tbl[ i ].idx = FD_SLOW_IDX_NULL;
    tbl[ i ].tag = 0U;
  }
}

void
fd_slow_cid_map_fini( fd_slow_cid_map_t * map ) {
  if( FD_UNLIKELY( !map ) ) return;
  fd_memzero_explicit( map, sizeof(fd_slow_cid_map_t) );
}

int
fd_slow_cid_map_alloc( fd_slow_cid_map_t * map,
                       fd_chacha_rng_t *   rng,
                       uint                conn_idx,
                       ulong *             out_cid ) {
  if( FD_UNLIKELY( !map || !rng || !out_cid || conn_idx == FD_SLOW_IDX_NULL ) ) return -1;
  ulong mask = (ulong)map->tbl_mask;
  for( uint tries=0U; tries<FD_SLOW_CID_ALLOC_MAX_TRIES; tries++ ) {
    ulong cid = fd_chacha_rng_ulong( rng );
    if( FD_UNLIKELY( !cid ) ) continue;
    ulong                 h = fd_slow_cid_hash( map, cid );
    fd_slow_cid_entry_t * e = &map->tbl[ h & mask ];
    if( FD_LIKELY( e->idx == FD_SLOW_IDX_NULL ) ) {
      e->idx   = conn_idx;
      e->tag   = (uint)( h >> 32 );
      *out_cid = cid;
      return 0;
    }
  }
  return -1;
}

void
fd_slow_cid_map_remove( fd_slow_cid_map_t * map,
                        uint                conn_idx,
                        ulong               cid ) {
  if( FD_UNLIKELY( !map || conn_idx == FD_SLOW_IDX_NULL ) ) return;
  ulong                 h = fd_slow_cid_hash( map, cid );
  fd_slow_cid_entry_t * e = &map->tbl[ h & (ulong)map->tbl_mask ];
  if( FD_LIKELY( e->idx == conn_idx && e->tag == (uint)( h >> 32 ) ) ) {
    e->idx = FD_SLOW_IDX_NULL;
    e->tag = 0U;
  }
}

/* SipHash-1-3 ODCID Map (fd_map_slot) ********************************/

#define MAP_NAME              fd_slow_odcid_map
#define MAP_ELE_T             fd_slow_odcid_ele_t
#define MAP_KEY_T             fd_slow_odcid_key_t
#define MAP_KEY               key
#define MAP_KEY_EQ(k0,k1)     (memcmp( (k0), (k1), FD_SLOW_ODCID_KEY_SZ ) == 0)
#define MAP_KEY_HASH(k,s)     fd_siphash13_hash( (k), FD_SLOW_ODCID_KEY_SZ, (s), (s) ^ 0x9e3779b97f4a7c15UL )
#define MAP_MEMOIZE           1
#define MAP_MEMO              memo
#define MAP_KEY_EQ_IS_SLOW    1
#define MAP_ELE_IS_FREE(e)    (!(e)->occupied)
#define MAP_ELE_FREE(c,e)     do { (e)->occupied = 0U; } while(0)
#define MAP_ELE_MOVE(c,d,s)   do { *(d) = *(s); (s)->occupied = 0U; } while(0)
#define MAP_CTX_MAX           (8UL)
#define MAP_IMPL_STYLE        2
#include "../../util/tmpl/fd_map_slot.c"

fd_slow_odcid_map_t *
fd_slow_odcid_map_init( fd_slow_odcid_map_t * map,
                        void *                shmem,
                        ulong                 ele_max,
                        ulong                 probe_max,
                        ulong                 seed ) {
  fd_slow_odcid_ele_t * ele0 = fd_slow_odcid_map_new( shmem, ele_max, 1 );
  if( FD_UNLIKELY( !ele0 ) ) return NULL;
  fd_slow_odcid_map_t * join = fd_slow_odcid_map_join( map, ele0, ele_max, probe_max, seed );
  if( FD_UNLIKELY( !join ) ) {
    fd_slow_odcid_map_delete( ele0 );
    return NULL;
  }
  return join;
}

void
fd_slow_odcid_map_fini( fd_slow_odcid_map_t * map ) {
  if( FD_UNLIKELY( !map ) ) return;
  fd_slow_odcid_ele_t * ele0 = fd_slow_odcid_map_ele0( map );
  if( ele0 ) {
    fd_slow_odcid_map_leave( map );
    fd_slow_odcid_map_delete( ele0 );
  }
  fd_memzero_explicit( map, sizeof(fd_slow_odcid_map_t) );
}

/* Handshake lifecycle & key management *******************************/

void
fd_slow_hs_init( fd_slow_hs_t * hs,
                 uint           hs_idx,
                 uint           conn_idx,
                 uchar const *  odcid,
                 ulong          odcid_len,
                 int            addr_validated,
                 long           now ) {
  fd_memset( hs, 0, sizeof(fd_slow_hs_t) );
  hs->hs_idx         = hs_idx;
  hs->conn_idx       = conn_idx;
  hs->free_next      = FD_SLOW_IDX_NULL;
  hs->active         = 1U;
  hs->addr_validated = addr_validated ? 1U : 0U;
  hs->birthtime      = now;

  hs->odcid.len = (uchar)odcid_len;
  if( odcid && odcid_len ) fd_memcpy( hs->odcid.buf, odcid, odcid_len );

  for( uint lvl=0U; lvl<2U; lvl++ ) {
    hs->tx_pn[ lvl ]             = 0UL;
    hs->largest_acked_pn[ lvl ]  = FD_SLOW_PN_NONE;
    hs->last_ae_tx_ts[ lvl ]     = -1L;
    fd_slow_ack_init( &hs->ack_rx[ lvl ] );
    fd_slow_inflight_list_new( &hs->inflight[ lvl ] );
    hs->inflight_page_cnt[ lvl ] = 0U;
    hs->inflight_bytes[ lvl ]    = 0UL;
  }
}

void
fd_slow_hs_derive_init_keys( fd_slow_hs_t * hs,
                             uchar const *  dcid,
                             ulong          dcid_len,
                             int            is_server ) {
  uchar init_sec[ FD_SLOW_SECRET_SZ ];
  uchar cli_sec [ FD_SLOW_SECRET_SZ ];
  uchar srv_sec [ FD_SLOW_SECRET_SZ ];

  fd_slow_initial_secret( init_sec, dcid, dcid_len );
  fd_slow_initial_client_secret( cli_sec, init_sec );
  fd_slow_initial_server_secret( srv_sec, init_sec );

  if( is_server ) {
    fd_slow_key_init( &hs->init_rx, cli_sec );
    fd_slow_key_init( &hs->init_tx, srv_sec );
  } else {
    fd_slow_key_init( &hs->init_rx, srv_sec );
    fd_slow_key_init( &hs->init_tx, cli_sec );
  }

  fd_slow_key_zero( init_sec, sizeof(init_sec) );
  fd_slow_key_zero( cli_sec,  sizeof(cli_sec)  );
  fd_slow_key_zero( srv_sec,  sizeof(srv_sec)  );

  hs->has_init_keys  = 1U;
  hs->init_discarded = 0U;
}

void
fd_slow_hs_set_hs_keys( fd_slow_hs_t * hs,
                        uchar const    rx_secret[ FD_SLOW_SECRET_SZ ],
                        uchar const    tx_secret[ FD_SLOW_SECRET_SZ ] ) {
  fd_slow_key_init( &hs->hs_rx, rx_secret );
  fd_slow_key_init( &hs->hs_tx, tx_secret );
  hs->has_hs_keys  = 1U;
  hs->hs_discarded = 0U;
}

static inline void
slow_hs_release_cc_bytes( fd_slow_hs_t * hs,
                          uint           lvl,
                          fd_slow_cc_t * cc ) {
  if( cc ) {
    ulong b = hs->inflight_bytes[ lvl ];
    cc->bytes_in_flight = ( cc->bytes_in_flight > b ) ? ( cc->bytes_in_flight - b ) : 0UL;
    cc->pto_cnt = 0U; /* RFC 9002 §6.4 */
  }
  hs->inflight_bytes[ lvl ] = 0UL;
}

void
fd_slow_hs_discard_init_keys( fd_slow_hs_t *            hs,
                              fd_slow_inflight_page_t * inflight_pool,
                              fd_slow_cc_t *            cc ) {
  if( hs->init_discarded ) return;
  fd_slow_key_fini( &hs->init_rx );
  fd_slow_key_fini( &hs->init_tx );
  hs->has_init_keys       = 0U;
  hs->init_discarded      = 1U;
  hs->send_init_ping      = 0U;
  hs->last_ae_tx_ts[ 0 ]  = -1L;
  if( inflight_pool ) {
    fd_slow_inflight_remove_all( &hs->inflight[ 0 ], inflight_pool, &hs->inflight_page_cnt[ 0 ] );
  }
  slow_hs_release_cc_bytes( hs, 0U, cc );
  fd_slow_ack_on_ack_sent( &hs->ack_rx[ 0 ] );
}

void
fd_slow_hs_discard_hs_keys( fd_slow_hs_t *            hs,
                            fd_slow_inflight_page_t * inflight_pool,
                            fd_slow_cc_t *            cc ) {
  if( hs->hs_discarded ) return;
  fd_slow_key_fini( &hs->hs_rx );
  fd_slow_key_fini( &hs->hs_tx );
  hs->has_hs_keys         = 0U;
  hs->hs_discarded        = 1U;
  hs->send_hs_ping        = 0U;
  hs->last_ae_tx_ts[ 1 ]  = -1L;
  if( inflight_pool ) {
    fd_slow_inflight_remove_all( &hs->inflight[ 1 ], inflight_pool, &hs->inflight_page_cnt[ 1 ] );
  }
  slow_hs_release_cc_bytes( hs, 1U, cc );
  fd_slow_ack_on_ack_sent( &hs->ack_rx[ 1 ] );
}

void
fd_slow_hs_fini( fd_slow_hs_t *            hs,
                 fd_slow_inflight_page_t * inflight_pool,
                 fd_slow_cc_t *            cc ) {
  if( FD_UNLIKELY( !hs ) ) return;
  uint hs_idx = hs->hs_idx;
  fd_slow_hs_discard_init_keys( hs, inflight_pool, cc );
  fd_slow_hs_discard_hs_keys( hs, inflight_pool, cc );
  fd_slow_tls_hs_fini( &hs->tls );
  fd_memzero_explicit( hs, sizeof(fd_slow_hs_t) );
  hs->hs_idx         = hs_idx;
  hs->conn_idx       = FD_SLOW_IDX_NULL;
  hs->free_next      = FD_SLOW_IDX_NULL;
}

/* Transport parameter construction & peer validation *****************/

void
fd_slow_tp_build( fd_slow_tp_t *         tp,
                  fd_slow_conn_t const * conn,
                  fd_slow_hs_t const *   hs,
                  long                   ack_delay_ns ) {
  fd_slow_tp_init_defaults( tp );

  if( ack_delay_ns <= 0L )            ack_delay_ns = 25000000L;
  if( ack_delay_ns > 16383000000L )   ack_delay_ns = 16383000000L;

  tp->present_mask = FD_SLOW_TP_BIT_MAX_IDLE_TIMEOUT |
                     FD_SLOW_TP_BIT_MAX_UDP_PAYLOAD_SIZE |
                     FD_SLOW_TP_BIT_INIT_MAX_DATA |
                     FD_SLOW_TP_BIT_INIT_MAX_STREAM_UNI |
                     FD_SLOW_TP_BIT_INIT_MAX_STREAMS_UNI |
                     FD_SLOW_TP_BIT_ACK_DELAY_EXPONENT |
                     FD_SLOW_TP_BIT_MAX_ACK_DELAY |
                     FD_SLOW_TP_BIT_DISABLE_ACTIVE_MIGRATION |
                     FD_SLOW_TP_BIT_ACTIVE_CID_LIMIT |
                     FD_SLOW_TP_BIT_INIT_SCID;

  tp->max_idle_timeout            = conn->idle_timeout_ns > 0L ? (ulong)(conn->idle_timeout_ns / 1000000L) : 0UL;
  tp->max_udp_payload_size        = FD_SLOW_UDP_PAYLOAD_MAX;
  tp->initial_max_data            = conn->rx_max_data;
  tp->initial_max_stream_data_uni = conn->rx_init_max_stream_data_uni;
  tp->initial_max_streams_uni     = conn->rx_max_streams_uni;
  tp->ack_delay_exponent          = FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT;
  tp->max_ack_delay               = (ulong)(ack_delay_ns / 1000000L);
  tp->disable_active_migration    = 1U;
  tp->active_connection_id_limit  = 2UL;

  tp->init_scid.len = (uchar)FD_SLOW_CID_SZ;
  FD_STORE( ulong, tp->init_scid.buf, conn->our_cid );

  if( conn->rx_max_dgram_sz > 0UL ) {
    tp->present_mask |= FD_SLOW_TP_BIT_MAX_DATAGRAM_FRAME_SIZE;
    tp->max_datagram_frame_size = conn->rx_max_dgram_sz;
  }

  if( conn->is_server && hs ) {
    tp->present_mask |= FD_SLOW_TP_BIT_ORIG_DCID;
    tp->orig_dcid = hs->odcid;
    if( hs->has_rscid ) {
      tp->present_mask |= FD_SLOW_TP_BIT_RETRY_SCID;
      tp->retry_scid = hs->rscid;
    }
  }
}

static uint
slow_hs_apply_peer_tp( fd_slow_conn_t *     conn,
                       fd_slow_hs_t *       hs,
                       fd_slow_tp_t const * tp ) {
  /* RFC 9000 §7.3: initial_source_connection_id MUST match peer's Initial SCID */
  if( FD_UNLIKELY( !(tp->present_mask & FD_SLOW_TP_BIT_INIT_SCID) ) ) {
    return FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
  }
  if( FD_UNLIKELY( tp->init_scid.len != conn->peer_cid.len ||
                   (tp->init_scid.len &&
                    memcmp( tp->init_scid.buf, conn->peer_cid.buf, tp->init_scid.len ) != 0) ) ) {
    return FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
  }

  if( !conn->is_server ) {
    if( FD_UNLIKELY( !(tp->present_mask & FD_SLOW_TP_BIT_ORIG_DCID) ) ) {
      return FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
    }
    if( FD_UNLIKELY( tp->orig_dcid.len != hs->odcid.len ||
                     (tp->orig_dcid.len &&
                      memcmp( tp->orig_dcid.buf, hs->odcid.buf, tp->orig_dcid.len ) != 0) ) ) {
      return FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
    }
    if( hs->retry_received ) {
      if( FD_UNLIKELY( !(tp->present_mask & FD_SLOW_TP_BIT_RETRY_SCID) ) ) {
        return FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      }
      if( FD_UNLIKELY( tp->retry_scid.len != hs->rscid.len ||
                       (tp->retry_scid.len &&
                        memcmp( tp->retry_scid.buf, hs->rscid.buf, tp->retry_scid.len ) != 0) ) ) {
        return FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      }
    } else {
      if( FD_UNLIKELY( tp->present_mask & FD_SLOW_TP_BIT_RETRY_SCID ) ) {
        return FD_SLOW_ERR_TRANSPORT_PARAMETER_ERROR;
      }
    }
  }

  conn->peer_ack_delay_exp            = (uint)tp->ack_delay_exponent;
  conn->peer_max_ack_delay_ns         = (long)tp->max_ack_delay * 1000000L;
  ulong max_udp                       = tp->max_udp_payload_size;
  if( max_udp > FD_SLOW_UDP_PAYLOAD_MAX ) max_udp = FD_SLOW_UDP_PAYLOAD_MAX;
  conn->peer_max_udp_payload          = max_udp;

  conn->tx_max_data                   = tp->initial_max_data;
  conn->tx_max_streams_uni            = tp->initial_max_streams_uni;
  conn->tx_init_max_stream_data_uni   = tp->initial_max_stream_data_uni;
  conn->tx_max_dgram_sz               = tp->max_datagram_frame_size;

  if( tp->max_idle_timeout > 0UL ) {
    ulong peer_ns_u = ( tp->max_idle_timeout <= (ulong)LONG_MAX / 1000000UL )
                      ? ( tp->max_idle_timeout * 1000000UL )
                      : (ulong)LONG_MAX;
    conn->peer_idle_timeout_ns = (long)peer_ns_u;
  } else {
    conn->peer_idle_timeout_ns = 0L;
  }

  hs->peer_tp_applied = 1U;
  return FD_SLOW_ERR_NO_ERROR;
}

/* NSS SSLKEYLOGFILE drain ********************************************/

static char *
slow_keylog_hex( char *        dst,
                 uchar const * src,
                 ulong         sz ) {
  static char const hex[] = "0123456789abcdef";
  for( ulong i=0UL; i<sz; i++ ) {
    uchar b = src[ i ];
    dst[ 2UL*i       ] = hex[ b >> 4 ];
    dst[ 2UL*i + 1UL ] = hex[ b & 0xfU ];
  }
  return dst + 2UL*sz;
}

static char *
slow_keylog_line( char *        dst,
                  char const *  label,
                  ulong         label_sz,
                  uchar const * client_random,
                  uchar const * secret ) {
  fd_memcpy( dst, label, label_sz );
  char * p = dst + label_sz;
  p        = slow_keylog_hex( p, client_random, 32UL );
  *p++     = ' ';
  p        = slow_keylog_hex( p, secret, FD_SLOW_SECRET_SZ );
  *p++     = '\n';
  return p;
}

ulong
fd_slow_hs_keylog_drain( fd_slow_conn_t const * conn,
                         fd_slow_hs_t *         hs,
                         char *                 dst,
                         ulong                  dst_max ) {
  if( FD_UNLIKELY( !conn || !hs ) ) return 0UL;
  uint hs_rdy  = hs->keylog_hs_ready;
  uint app_rdy = hs->keylog_app_ready;
  if( FD_LIKELY( !(hs_rdy | app_rdy) ) ) return 0UL;

  ulong need = ( hs_rdy  ? 324UL : 0UL ) + ( app_rdy ? 308UL : 0UL );
  if( FD_UNLIKELY( !dst || dst_max < need ) ) return 0UL;

  uchar const * cr = hs->tls.estate.base.client_random;
  char *        p  = dst;

  if( hs_rdy ) {
    uchar const * cli_sec = conn->is_server ? hs->tls.hs_rx_secret : hs->tls.hs_tx_secret;
    uchar const * srv_sec = conn->is_server ? hs->tls.hs_tx_secret : hs->tls.hs_rx_secret;
    p = slow_keylog_line( p, "CLIENT_HANDSHAKE_TRAFFIC_SECRET ", 32UL, cr, cli_sec );
    p = slow_keylog_line( p, "SERVER_HANDSHAKE_TRAFFIC_SECRET ", 32UL, cr, srv_sec );
    fd_slow_key_zero( hs->tls.hs_rx_secret, FD_SLOW_SECRET_SZ );
    fd_slow_key_zero( hs->tls.hs_tx_secret, FD_SLOW_SECRET_SZ );
    hs->keylog_hs_ready = 0U;
  }

  if( app_rdy ) {
    uchar const * cli_sec = conn->is_server ? hs->tls.app_rx_secret : hs->tls.app_tx_secret;
    uchar const * srv_sec = conn->is_server ? hs->tls.app_tx_secret : hs->tls.app_rx_secret;
    p = slow_keylog_line( p, "CLIENT_TRAFFIC_SECRET_0 ", 24UL, cr, cli_sec );
    p = slow_keylog_line( p, "SERVER_TRAFFIC_SECRET_0 ", 24UL, cr, srv_sec );
    fd_slow_key_zero( hs->tls.app_rx_secret, FD_SLOW_SECRET_SZ );
    fd_slow_key_zero( hs->tls.app_tx_secret, FD_SLOW_SECRET_SZ );
    hs->keylog_app_ready = 0U;
  }

  return (ulong)(p - dst);
}

static uint
slow_hs_sync_tls( fd_slow_conn_t * conn,
                  fd_slow_hs_t *   hs,
                  long             now ) {
  /* Validate & apply peer transport parameters BEFORE installing keys / completing */
  if( hs->tls.has_peer_tp && !hs->peer_tp_applied ) {
    uint tp_rc = slow_hs_apply_peer_tp( conn, hs, &hs->tls.peer_tp );
    if( FD_UNLIKELY( tp_rc != FD_SLOW_ERR_NO_ERROR ) ) {
      fd_slow_key_zero( hs->tls.hs_rx_secret,  FD_SLOW_SECRET_SZ );
      fd_slow_key_zero( hs->tls.hs_tx_secret,  FD_SLOW_SECRET_SZ );
      fd_slow_key_zero( hs->tls.app_rx_secret, FD_SLOW_SECRET_SZ );
      fd_slow_key_zero( hs->tls.app_tx_secret, FD_SLOW_SECRET_SZ );
      hs->tls.has_hs_secrets  = 0U;
      hs->tls.has_app_secrets = 0U;
      hs->keylog_hs_ready     = 0U;
      hs->keylog_app_ready    = 0U;
      hs->tls.hs_failed       = 1U;
      hs->tls.err_code        = tp_rc;
      return tp_rc;
    }
  }

  /* Install derived Handshake keys; retain staging secrets only for keylog */
  if( hs->tls.has_hs_secrets ) {
    fd_slow_hs_set_hs_keys( hs, hs->tls.hs_rx_secret, hs->tls.hs_tx_secret );
    if( FD_UNLIKELY( hs->tls.slow_tls && hs->tls.slow_tls->keylog_enabled ) ) {
      hs->keylog_hs_ready = 1U;
    } else {
      fd_slow_key_zero( hs->tls.hs_rx_secret, FD_SLOW_SECRET_SZ );
      fd_slow_key_zero( hs->tls.hs_tx_secret, FD_SLOW_SECRET_SZ );
    }
    hs->tls.has_hs_secrets = 0U;
  }

  /* Install derived 1-RTT keys; retain staging secrets only for keylog */
  if( hs->tls.has_app_secrets ) {
    fd_slow_conn_set_app_keys( conn, hs->tls.app_rx_secret, hs->tls.app_tx_secret );
    if( FD_UNLIKELY( hs->tls.slow_tls && hs->tls.slow_tls->keylog_enabled ) ) {
      hs->keylog_app_ready = 1U;
    } else {
      fd_slow_key_zero( hs->tls.app_rx_secret, FD_SLOW_SECRET_SZ );
      fd_slow_key_zero( hs->tls.app_tx_secret, FD_SLOW_SECRET_SZ );
    }
    hs->tls.has_app_secrets = 0U;
  }

  /* Transition conn to ACTIVE on TLS completion (latch guard: never resurrect CLOSING/DRAINING) */
  if( hs->tls.hs_complete && conn->state == FD_SLOW_CONN_STATE_HANDSHAKING ) {
    conn->state           = FD_SLOW_CONN_STATE_ACTIVE;
    conn->has_peer_pubkey = fd_slow_tls_hs_peer_pubkey( &hs->tls, conn->peer_pubkey ) ? 1U : 0U;
    conn->last_rx_ts      = now;
    if( conn->is_server ) {
      conn->hs_confirmed   = 1U;
      conn->hs_done_queued = 1U;
    } else {
      fd_slow_conn_refresh_keepalive( conn, now );
    }
  }

  return FD_SLOW_ERR_NO_ERROR;
}

/* Caller-driven Handshake Init & RX **********************************/

int
fd_slow_hs_client_init( fd_slow_conn_t *      conn,
                        fd_slow_hs_t *        hs,
                        fd_slow_tls_t const * tls,
                        uint                  hs_idx,
                        uchar const           odcid[ FD_SLOW_CID_SZ ],
                        uchar const *         opt_pin_pubkey,
                        long                  ack_delay_ns,
                        long                  now ) {
  if( FD_UNLIKELY( !conn || !hs || !tls || !odcid ) ) return -1;

  conn->peer_cid.len = (uchar)FD_SLOW_CID_SZ;
  fd_memcpy( conn->peer_cid.buf, odcid, FD_SLOW_CID_SZ );
  conn->hs_idx = hs_idx;

  fd_slow_hs_init( hs, hs_idx, conn->conn_idx, odcid, FD_SLOW_CID_SZ, 1, now );
  fd_slow_hs_derive_init_keys( hs, odcid, FD_SLOW_CID_SZ, 0 );

  fd_slow_tp_t self_tp;
  fd_slow_tp_build( &self_tp, conn, hs, ack_delay_ns );
  if( FD_UNLIKELY( fd_slow_tls_hs_init( &hs->tls, tls, 0, &self_tp, opt_pin_pubkey ) < 0 ) ) {
    fd_slow_hs_fini( hs, NULL, NULL );
    conn->hs_idx = FD_SLOW_IDX_NULL;
    return -1;
  }
  return 0;
}

int
fd_slow_hs_server_trial_initial( fd_slow_initial_pkt_t const * ipkt,
                                 uchar *                       work,
                                 ulong                         pkt_sz,
                                 ulong *                       out_pn,
                                 uchar const **                out_payload,
                                 ulong *                       out_payload_sz ) {
  if( FD_UNLIKELY( !ipkt || !work || !pkt_sz ) ) return 0;

  uchar init_sec[ FD_SLOW_SECRET_SZ ];
  uchar cli_sec [ FD_SLOW_SECRET_SZ ];
  fd_slow_key_t trial_rx;

  fd_slow_initial_secret( init_sec, ipkt->dcid, ipkt->dcid_len );
  fd_slow_initial_client_secret( cli_sec, init_sec );
  fd_slow_key_init( &trial_rx, cli_sec );
  fd_slow_key_zero( init_sec, sizeof(init_sec) );
  fd_slow_key_zero( cli_sec,  sizeof(cli_sec)  );

  ulong hdr_sz = fd_slow_pkt_decrypt_hdr( work, pkt_sz, ipkt->pktnum_off, trial_rx.hp );
  ulong pn     = FD_SLOW_PN_NONE;
  ulong dec_sz = 0UL;
  if( hdr_sz ) {
    uint  pn_len   = (uint)fd_slow_h0_pktnum_len( work[ 0 ] ) + 1U;
    ulong trunc_pn = fd_slow_pn_read( work + ipkt->pktnum_off, pn_len );
    pn = fd_slow_pn_decode( FD_SLOW_PN_NONE, trunc_pn, pn_len * 8U );
    if( pn != FD_SLOW_PN_NONE ) {
      dec_sz = fd_slow_pkt_decrypt_key( work, pkt_sz, ipkt->pktnum_off, pn, &trial_rx );
    }
  }
  fd_slow_key_fini( &trial_rx );

  if( FD_UNLIKELY( !dec_sz || !fd_slow_h0_reserved_bits_ok( work[ 0 ] ) ) ) {
    return 0;
  }

  if( out_pn         ) *out_pn         = pn;
  if( out_payload    ) *out_payload    = work + hdr_sz;
  if( out_payload_sz ) *out_payload_sz = dec_sz - hdr_sz;
  return 1;
}

int
fd_slow_hs_server_init( fd_slow_conn_t *              conn,
                        fd_slow_hs_t *                hs,
                        fd_slow_tls_t const *         tls,
                        uint                          hs_idx,
                        fd_slow_initial_pkt_t const * ipkt,
                        uchar const *                 odcid,
                        ulong                         odcid_len,
                        ulong                         opt_rscid,
                        int                           addr_validated,
                        ulong                         dgram_sz,
                        long                          ack_delay_ns,
                        long                          now ) {
  if( FD_UNLIKELY( !conn || !hs || !tls || !ipkt || dgram_sz < FD_SLOW_MTU_MIN ) ) return -1;

  conn->peer_cid.len = ipkt->scid_len;
  if( ipkt->scid_len ) fd_memcpy( conn->peer_cid.buf, ipkt->scid, ipkt->scid_len );
  conn->hs_idx = hs_idx;

  fd_slow_hs_init( hs, hs_idx, conn->conn_idx, odcid, odcid_len, addr_validated, now );
  hs->has_peer_scid  = 1U;
  hs->rx_bytes_unval = dgram_sz;

  if( addr_validated && opt_rscid ) {
    hs->has_rscid = 1U;
    hs->rscid.len = (uchar)FD_SLOW_CID_SZ;
    FD_STORE( ulong, hs->rscid.buf, opt_rscid );
  }

  /* Initial keys always derive from this Initial packet's DCID (RFC 9001 §5.2) */
  fd_slow_hs_derive_init_keys( hs, ipkt->dcid, ipkt->dcid_len, 1 );

  fd_slow_tp_t self_tp;
  fd_slow_tp_build( &self_tp, conn, hs, ack_delay_ns );
  if( FD_UNLIKELY( fd_slow_tls_hs_init( &hs->tls, tls, 1, &self_tp, NULL ) < 0 ) ) {
    fd_slow_hs_fini( hs, NULL, NULL );
    conn->hs_idx = FD_SLOW_IDX_NULL;
    return -1;
  }
  return 0;
}

/* slow_peer_addr_validated returns 1 once peer address validation
   completes per RFC 9002 Section 6.2.2.1. */

static inline int
slow_peer_addr_validated( fd_slow_conn_t const * conn,
                          fd_slow_hs_t const *   hs ) {
  if( !conn || conn->is_server || conn->hs_confirmed ) return 1;
  if( !hs ) return 1;
  if( hs->largest_acked_pn[ FD_SLOW_ENC_HANDSHAKE ] != FD_SLOW_PN_NONE ) return 1;
  return 0;
}

/* slow_hs_server_amp_blocked returns 1 if unvalidated server TX is
   blocked by RFC 9002 Section 6.2.1 anti-amplification. */

static inline int
slow_hs_server_amp_blocked( fd_slow_conn_t const * conn,
                            fd_slow_hs_t const *   hs ) {
  return conn && hs && conn->is_server && !hs->addr_validated &&
         fd_slow_hs_tx_budget( hs ) < FD_SLOW_HS_AMP_MIN_PKT_SZ;
}

/* slow_hs_detect_loss_level pops lost packets from one Initial/Handshake
   encryption level, marks lost CRYPTO ranges, and updates CC state. */

static ulong
slow_hs_detect_loss_level( fd_slow_conn_t *          conn,
                           fd_slow_hs_t *            hs,
                           uint                      enc_level,
                           fd_slow_inflight_page_t * inflight_pool,
                           long                      now,
                           long                      loss_delay ) {
  if( !inflight_pool || hs->largest_acked_pn[ enc_level ] == FD_SLOW_PN_NONE ) {
    return 0UL;
  }

  ulong retx_cnt = 0UL;
  fd_slow_inflight_loss_res_t lres;
  fd_slow_inflight_loss_res_init( &lres );
  fd_slow_inflight_t lost_ele;
  while( fd_slow_inflight_loss_pop(
      &hs->inflight[ enc_level ], inflight_pool, &hs->inflight_page_cnt[ enc_level ],
      hs->largest_acked_pn[ enc_level ], now, loss_delay, &lres, &lost_ele ) ) {
    if( lost_ele.type == FD_SLOW_INFLIGHT_TYPE_CRYPTO ) {
      fd_slow_tls_tx_mark_lost( &hs->tls, enc_level, lost_ele.crypto.off, lost_ele.crypto.sz );
    }
    retx_cnt++;
  }
  if( lres.lost_cnt > 0UL ) {
    hs->inflight_bytes[ enc_level ] =
        ( hs->inflight_bytes[ enc_level ] > lres.lost_bytes )
        ? ( hs->inflight_bytes[ enc_level ] - lres.lost_bytes )
        : 0UL;
    fd_slow_cc_on_lost( &conn->cc, lres.lost_bytes, lres.largest_lost_sent_ts, now );
    if( lres.pc_earliest_ts < lres.pc_latest_ts ) {
      (void)fd_slow_cc_on_persistent_congestion(
          &conn->cc, &conn->rtt, conn->peer_max_ack_delay_ns,
          lres.pc_earliest_ts, lres.pc_latest_ts );
    }
  }
  return retx_cnt;
}

static int
slow_hs_handle_ack( fd_slow_conn_t *            conn,
                    fd_slow_hs_t *              hs,
                    uint                        enc_level,
                    fd_slow_frame_ack_t const * ack,
                    fd_slow_inflight_page_t *   inflight_pool,
                    long                        now ) {
  /* RFC 9000 §13.1: peer MUST NOT acknowledge an unsent packet number */
  if( FD_UNLIKELY( ack->largest_acked >= hs->tx_pn[ enc_level ] ) ) {
    return -1;
  }

  fd_slow_inflight_ack_res_t res;
  fd_slow_inflight_ack_res_init( &res );

  if( inflight_pool ) {
    fd_slow_inflight_ack_cursor_t cur;
    fd_slow_inflight_ack_cursor_init( &cur, &hs->inflight[ enc_level ] );
    fd_slow_ack_range_iter_t it;
    fd_slow_ack_range_iter_init( &it, ack, FD_SLOW_FRAME_ACK_RANGE_MAX );

    ulong lo = 0UL;
    ulong hi = 0UL;
    while( fd_slow_ack_range_iter_next( &it, &lo, &hi ) ) {
      fd_slow_inflight_t acked_ele;
      while( fd_slow_inflight_ack_range_pop(
          &cur, &hs->inflight[ enc_level ], inflight_pool,
          &hs->inflight_page_cnt[ enc_level ], lo, hi, &res, &acked_ele ) ) {
        if( acked_ele.type == FD_SLOW_INFLIGHT_TYPE_CRYPTO ) {
          fd_slow_tls_tx_mark_acked( &hs->tls, enc_level,
                                     acked_ele.crypto.off, acked_ele.crypto.sz );
        }
      }
    }
  }

  if( hs->largest_acked_pn[ enc_level ] == FD_SLOW_PN_NONE ||
      ack->largest_acked > hs->largest_acked_pn[ enc_level ] ) {
    hs->largest_acked_pn[ enc_level ] = ack->largest_acked;
  }

  if( res.acked_cnt > 0UL ) {
    if( res.ack_eliciting_cnt > 0UL && res.largest_acked_pn == ack->largest_acked ) {
      long latest_rtt = now - res.largest_acked_sent_ts;
      fd_slow_rtt_update( &conn->rtt, latest_rtt, 0L,
                          conn->peer_max_ack_delay_ns, (int)conn->hs_confirmed, now );
    }

    hs->inflight_bytes[ enc_level ] =
        ( hs->inflight_bytes[ enc_level ] > res.acked_bytes )
        ? ( hs->inflight_bytes[ enc_level ] - res.acked_bytes )
        : 0UL;
    uint saved_pto_cnt = conn->cc.pto_cnt;
    fd_slow_cc_on_acked( &conn->cc, res.acked_bytes, res.largest_acked_sent_ts, 0 );
    /* RFC 9002 Section 6.2.1: preserve client PTO backoff until address validated */
    if( !conn->is_server && enc_level == FD_SLOW_ENC_INITIAL &&
        !slow_peer_addr_validated( conn, hs ) ) {
      conn->cc.pto_cnt = saved_pto_cnt;
    }
  }

  (void)slow_hs_detect_loss_level(
      conn, hs, enc_level, inflight_pool, now, fd_slow_loss_delay( &conn->rtt ) );

  return 0;
}

int
fd_slow_hs_rx_frames( fd_slow_conn_t *          conn,
                      fd_slow_hs_t *            hs,
                      uint                      enc_level,
                      ulong                     pn,
                      uchar const *             payload,
                      ulong                     payload_sz,
                      fd_slow_inflight_page_t * inflight_pool,
                      long                      now,
                      ulong *                   out_err_code,
                      ulong *                   out_frame_type ) {
  if( out_err_code   ) *out_err_code   = FD_SLOW_ERR_NO_ERROR;
  if( out_frame_type ) *out_frame_type = 0UL;
  if( FD_UNLIKELY( !conn || !hs || enc_level >= 2U ) ) return FD_SLOW_RX_DROP_STATE;

  fd_slow_frame_iter_t it;
  fd_slow_frame_iter_init( &it, payload, payload_sz, enc_level, (uint)FD_SLOW_FRAME_CNT_MAX );

  int ack_eliciting = 0;
  int skip_ack      = 0;
  fd_slow_frame_t f;
  int rc;

  while( (rc = fd_slow_frame_iter_next( &it, &f )) > 0 ) {
    if( fd_slow_frame_is_ack_eliciting( f.type ) ) ack_eliciting = 1;

    switch( f.type ) {
    case FD_SLOW_FRAME_PADDING:
    case FD_SLOW_FRAME_PING:
      break;

    case FD_SLOW_FRAME_ACK:
      if( FD_UNLIKELY( slow_hs_handle_ack( conn, hs, enc_level, &f.ack, inflight_pool, now ) < 0 ) ) {
        if( out_err_code   ) *out_err_code   = FD_SLOW_ERR_PROTOCOL_VIOLATION;
        if( out_frame_type ) *out_frame_type = FD_SLOW_FRAME_ACK;
        return FD_SLOW_RX_ERR_PROTOCOL;
      }
      break;

    case FD_SLOW_FRAME_CRYPTO: {
      int tls_rc = fd_slow_tls_hs_rx( &hs->tls, enc_level, f.crypto.off, f.crypto.data, f.crypto.sz );
      if( FD_UNLIKELY( tls_rc < 0 ) ) {
        hs->keylog_hs_ready  = 0U;
        hs->keylog_app_ready = 0U;
        uint cerr = hs->tls.err_code ? hs->tls.err_code : (FD_SLOW_ERR_CRYPTO_BASE + FD_TLS_ALERT_HANDSHAKE_FAILURE);
        if( out_err_code   ) *out_err_code   = cerr;
        if( out_frame_type ) *out_frame_type = FD_SLOW_FRAME_CRYPTO;
        return FD_SLOW_RX_ERR_PROTOCOL;
      }
      if( FD_UNLIKELY( tls_rc == FD_SLOW_TLS_RX_SKIP_ACK ) ) {
        skip_ack = 1;
        break;
      }
      uint sync_err = slow_hs_sync_tls( conn, hs, now );
      if( FD_UNLIKELY( sync_err != FD_SLOW_ERR_NO_ERROR ) ) {
        if( out_err_code   ) *out_err_code   = sync_err;
        if( out_frame_type ) *out_frame_type = FD_SLOW_FRAME_CRYPTO;
        return FD_SLOW_RX_ERR_PROTOCOL;
      }
      break;
    }

    case FD_SLOW_FRAME_CONN_CLOSE_QUIC:
    case FD_SLOW_FRAME_CONN_CLOSE_APP: {
      int is_app = (f.type == FD_SLOW_FRAME_CONN_CLOSE_APP);
      if( conn->state < FD_SLOW_CONN_STATE_CLOSING ) {
        conn->close_err_code = f.conn_close.err_code;
        conn->close_is_app   = is_app ? 1U : 0U;
        conn->state          = FD_SLOW_CONN_STATE_DRAINING;
        long drain = fd_slow_conn_drain_duration( conn );
        conn->drain_deadline = ( now <= LONG_MAX - drain ) ? ( now + drain ) : LONG_MAX;
      }
      return FD_SLOW_RX_CLOSED;
    }

    default:
      if( out_err_code   ) *out_err_code   = FD_SLOW_ERR_PROTOCOL_VIOLATION;
      if( out_frame_type ) *out_frame_type = f.type;
      return FD_SLOW_RX_ERR_PROTOCOL;
    }
  }

  if( FD_UNLIKELY( rc < 0 ) ) {
    if( out_err_code   ) *out_err_code   = it.err ? it.err : FD_SLOW_ERR_PROTOCOL_VIOLATION;
    if( out_frame_type ) *out_frame_type = 0UL;
    return FD_SLOW_RX_ERR_PROTOCOL;
  }

  if( FD_LIKELY( !skip_ack ) ) {
    fd_slow_ack_recv( &hs->ack_rx[ enc_level ], pn, now, ack_eliciting, 0L );
  }
  conn->last_rx_ts = now;
  return FD_SLOW_RX_OK;
}

int
fd_slow_hs_rx_initial( fd_slow_conn_t *              conn,
                       fd_slow_hs_t *                hs,
                       fd_slow_initial_pkt_t const * ipkt,
                       uchar *                       work,
                       ulong                         pkt_sz,
                       ulong                         dgram_sz,
                       int *                         inout_counted_dgram_rx,
                       fd_slow_inflight_page_t *     inflight_pool,
                       long                          now,
                       ulong *                       out_err_code,
                       ulong *                       out_frame_type ) {
  if( out_err_code   ) *out_err_code   = FD_SLOW_ERR_NO_ERROR;
  if( out_frame_type ) *out_frame_type = 0UL;

  if( FD_UNLIKELY( !conn || !hs || !ipkt || !work ||
                   !hs->has_init_keys || hs->init_discarded ||
                   conn->state >= FD_SLOW_CONN_STATE_CLOSING ) ) {
    return FD_SLOW_RX_DROP_STATE;
  }
  if( conn->is_server && conn->state != FD_SLOW_CONN_STATE_HANDSHAKING ) {
    return FD_SLOW_RX_DROP_STATE;
  }
  /* RFC 9000 §14.1: server MUST discard Initial packets in datagrams < 1200 B */
  if( FD_UNLIKELY( conn->is_server && dgram_sz < FD_SLOW_MTU_MIN ) ) {
    return FD_SLOW_RX_DROP_HDR;
  }

  /* RFC 9000 §7.2: discard Initials with changed peer SCID */
  if( hs->has_peer_scid &&
      (ipkt->scid_len != conn->peer_cid.len ||
       (ipkt->scid_len && memcmp( ipkt->scid, conn->peer_cid.buf, ipkt->scid_len ) != 0)) ) {
    return FD_SLOW_RX_DROP_HDR;
  }

  ulong hdr_sz = fd_slow_pkt_decrypt_hdr( work, pkt_sz, ipkt->pktnum_off, hs->init_rx.hp );
  if( FD_UNLIKELY( !hdr_sz ) ) return FD_SLOW_RX_DROP_DECRYPT;

  uint  pn_len   = (uint)fd_slow_h0_pktnum_len( work[ 0 ] ) + 1U;
  ulong trunc_pn = fd_slow_pn_read( work + ipkt->pktnum_off, pn_len );
  ulong pn       = fd_slow_pn_decode( hs->ack_rx[ 0 ].largest_rx_pn, trunc_pn, pn_len * 8U );
  if( FD_UNLIKELY( pn == FD_SLOW_PN_NONE ) ) return FD_SLOW_RX_DROP_DECRYPT;

  if( FD_UNLIKELY( fd_slow_ack_is_dup( &hs->ack_rx[ 0 ], pn ) ) ) {
    return FD_SLOW_RX_DROP_DUP;
  }

  ulong dec_sz = fd_slow_pkt_decrypt_key( work, pkt_sz, ipkt->pktnum_off, pn, &hs->init_rx );
  if( FD_UNLIKELY( !dec_sz ) ) {
    conn->rx_aead_fail_cnt++;
    if( FD_UNLIKELY( fd_slow_key_intg_limit_reached( conn->rx_aead_fail_cnt ) ) ) {
      if( out_err_code ) *out_err_code = FD_SLOW_ERR_AEAD_LIMIT_REACHED;
      return FD_SLOW_RX_ERR_AEAD_LIMIT;
    }
    return FD_SLOW_RX_DROP_DECRYPT;
  }

  /* Account unvalidated server RX bytes ONLY AFTER AEAD authentication succeeds */
  if( conn->is_server && inout_counted_dgram_rx && !*inout_counted_dgram_rx ) {
    hs->rx_bytes_unval += dgram_sz;
    *inout_counted_dgram_rx = 1;
  }

  if( FD_UNLIKELY( !fd_slow_h0_reserved_bits_ok( work[ 0 ] ) ) ) {
    if( out_err_code ) *out_err_code = FD_SLOW_ERR_PROTOCOL_VIOLATION;
    return FD_SLOW_RX_ERR_PROTOCOL;
  }

  /* Client latches server's SCID on first authenticated Server Initial (RFC 9000 §7.2) */
  if( !conn->is_server && !hs->has_peer_scid ) {
    conn->peer_cid.len = ipkt->scid_len;
    if( ipkt->scid_len ) fd_memcpy( conn->peer_cid.buf, ipkt->scid, ipkt->scid_len );
    hs->has_peer_scid = 1U;
  }

  return fd_slow_hs_rx_frames(
      conn, hs, FD_SLOW_ENC_INITIAL, pn, work + hdr_sz, dec_sz - hdr_sz,
      inflight_pool, now, out_err_code, out_frame_type );
}

int
fd_slow_hs_rx_handshake( fd_slow_conn_t *                conn,
                         fd_slow_hs_t *                  hs,
                         fd_slow_handshake_pkt_t const * hpkt,
                         uchar *                         work,
                         ulong                           pkt_sz,
                         fd_slow_inflight_page_t *       inflight_pool,
                         long                            now,
                         ulong *                         out_err_code,
                         ulong *                         out_frame_type ) {
  if( out_err_code   ) *out_err_code   = FD_SLOW_ERR_NO_ERROR;
  if( out_frame_type ) *out_frame_type = 0UL;

  if( FD_UNLIKELY( !conn || !hs || !hpkt || !work ||
                   !hs->has_hs_keys || hs->hs_discarded ||
                   conn->state >= FD_SLOW_CONN_STATE_CLOSING ) ) {
    return FD_SLOW_RX_DROP_STATE;
  }

  ulong hdr_sz = fd_slow_pkt_decrypt_hdr( work, pkt_sz, hpkt->pktnum_off, hs->hs_rx.hp );
  if( FD_UNLIKELY( !hdr_sz ) ) return FD_SLOW_RX_DROP_DECRYPT;

  uint  pn_len   = (uint)fd_slow_h0_pktnum_len( work[ 0 ] ) + 1U;
  ulong trunc_pn = fd_slow_pn_read( work + hpkt->pktnum_off, pn_len );
  ulong pn       = fd_slow_pn_decode( hs->ack_rx[ 1 ].largest_rx_pn, trunc_pn, pn_len * 8U );
  if( FD_UNLIKELY( pn == FD_SLOW_PN_NONE ) ) return FD_SLOW_RX_DROP_DECRYPT;

  if( FD_UNLIKELY( fd_slow_ack_is_dup( &hs->ack_rx[ 1 ], pn ) ) ) {
    return FD_SLOW_RX_DROP_DUP;
  }

  ulong dec_sz = fd_slow_pkt_decrypt_key( work, pkt_sz, hpkt->pktnum_off, pn, &hs->hs_rx );
  if( FD_UNLIKELY( !dec_sz ) ) {
    conn->rx_aead_fail_cnt++;
    if( FD_UNLIKELY( fd_slow_key_intg_limit_reached( conn->rx_aead_fail_cnt ) ) ) {
      if( out_err_code ) *out_err_code = FD_SLOW_ERR_AEAD_LIMIT_REACHED;
      return FD_SLOW_RX_ERR_AEAD_LIMIT;
    }
    return FD_SLOW_RX_DROP_DECRYPT;
  }

  if( FD_UNLIKELY( !fd_slow_h0_reserved_bits_ok( work[ 0 ] ) ) ) {
    if( out_err_code ) *out_err_code = FD_SLOW_ERR_PROTOCOL_VIOLATION;
    return FD_SLOW_RX_ERR_PROTOCOL;
  }

  /* Server receiving authenticated Handshake validates peer address &
     discards Initial keys (RFC 9000 §8.1, RFC 9001 §4.9.1) */
  if( conn->is_server ) {
    hs->addr_validated = 1U;
    if( !hs->init_discarded ) {
      fd_slow_hs_discard_init_keys( hs, inflight_pool, &conn->cc );
    }
  }

  return fd_slow_hs_rx_frames(
      conn, hs, FD_SLOW_ENC_HANDSHAKE, pn, work + hdr_sz, dec_sz - hdr_sz,
      inflight_pool, now, out_err_code, out_frame_type );
}

int
fd_slow_hs_rx_client_retry( fd_slow_conn_t *          conn,
                            fd_slow_hs_t *            hs,
                            uchar const *             pkt_buf,
                            ulong                     pkt_sz,
                            fd_slow_inflight_page_t * inflight_pool ) {
  if( FD_UNLIKELY( !conn || !hs || conn->is_server ||
                   conn->state != FD_SLOW_CONN_STATE_HANDSHAKING ) ) {
    return -1;
  }

  /* RFC 9000 §17.2.5.2: silently ignore duplicate or late Retry */
  if( FD_UNLIKELY( hs->retry_received || hs->has_hs_keys ||
                   hs->ack_rx[ 0 ].largest_rx_pn != FD_SLOW_PN_NONE ) ) {
    return 1;
  }

  uchar         rscid[ FD_SLOW_CID_SZ_MAX ];
  ulong         rscid_len = 0UL;
  uchar const * tok       = NULL;
  ulong         tok_sz    = 0UL;
  int vrc = fd_slow_retry_pkt_client_verify(
      pkt_buf, pkt_sz, hs->odcid.buf, hs->odcid.len,
      rscid, &rscid_len, &tok, &tok_sz );
  if( FD_UNLIKELY( vrc != FD_SLOW_RETRY_OK || tok_sz > FD_SLOW_RETRY_TOKEN_CAP ) ) {
    return -1;
  }

  hs->retry_received = 1U;
  hs->has_rscid      = 1U;
  hs->rscid.len      = (uchar)rscid_len;
  if( rscid_len ) fd_memcpy( hs->rscid.buf, rscid, rscid_len );

  conn->peer_cid.len = (uchar)rscid_len;
  if( rscid_len ) fd_memcpy( conn->peer_cid.buf, rscid, rscid_len );

  hs->retry_token_len = (uint)(tok_sz & 0x3ffU);
  fd_memcpy( hs->retry_token, tok, tok_sz );

  /* Release unacked pre-Retry Initial bytes & re-derive Initial keys from RSCID */
  if( inflight_pool ) {
    fd_slow_inflight_remove_all( &hs->inflight[ 0 ], inflight_pool, &hs->inflight_page_cnt[ 0 ] );
  }
  conn->cc.bytes_in_flight = ( conn->cc.bytes_in_flight > hs->inflight_bytes[ 0 ] )
                             ? ( conn->cc.bytes_in_flight - hs->inflight_bytes[ 0 ] )
                             : 0UL;
  hs->inflight_bytes[ 0 ] = 0UL;
  hs->last_ae_tx_ts[ 0 ]  = -1L;
  hs->send_init_ping      = 0U;
  conn->cc.pto_cnt        = 0U;
  fd_slow_hs_derive_init_keys( hs, rscid, rscid_len, 0 );
  fd_slow_tls_tx_reset_for_retry( &hs->tls );

  return 0;
}

/* Connection lifecycle & 1-RTT key rotation **************************/

void
fd_slow_conn_init( fd_slow_conn_t * conn,
                   uint             conn_idx,
                   ulong            our_cid,
                   uint             peer_ip4,
                   ushort           peer_port,
                   uint             self_ip4,
                   ushort           self_port,
                   int              is_server,
                   ulong            rx_max_data,
                   ulong            rx_max_stream_data_uni,
                   ulong            rx_max_streams_uni,
                   ulong            rx_max_dgram_sz,
                   long             idle_timeout_ns,
                   long             now ) {
  uint gen = conn->conn_gen;
  fd_memset( conn, 0, sizeof(fd_slow_conn_t) );

  conn->conn_idx    = conn_idx;
  conn->conn_gen    = gen;
  conn->hs_idx      = FD_SLOW_IDX_NULL;
  conn->free_next   = FD_SLOW_IDX_NULL;

  conn->our_cid     = our_cid;
  conn->peer_ip4    = peer_ip4;
  conn->peer_port   = peer_port;
  conn->self_ip4    = self_ip4;
  conn->self_port   = self_port;

  conn->state       = FD_SLOW_CONN_STATE_HANDSHAKING;
  conn->is_server   = is_server ? 1U : 0U;

  conn->peer_cid_base    = 0UL;
  conn->cid_active_mask  = 1U;
  conn->cid_retire_mask  = 0U;
  conn->cid_ctrl_mask    = 0U;
  conn->peer_cid_cur_off = 0U;
  conn->peer_cid_rpt_off = 0U;

  conn->tx_pktnum        = 0UL;
  conn->largest_acked_pn = FD_SLOW_PN_NONE;
  conn->ctrl_pn          = FD_SLOW_PN_NONE;
  conn->ctrl_sent_ts     = -1L;
  conn->last_ae_tx_ts    = -1L;
  fd_slow_ack_init( &conn->ack_rx );
  fd_slow_rtt_init( &conn->rtt );
  fd_slow_cc_init( &conn->cc, FD_SLOW_MTU_MIN );
  fd_slow_inflight_list_new( &conn->inflight );
  conn->inflight_page_cnt = 0U;

  conn->peer_ack_delay_exp    = (uint)FD_SLOW_TP_DEFAULT_ACK_DELAY_EXPONENT;
  conn->peer_max_ack_delay_ns = (long)FD_SLOW_TP_DEFAULT_MAX_ACK_DELAY * 1000000L;
  conn->peer_max_udp_payload  = FD_SLOW_MTU_MIN;

  conn->rx_max_data                 = rx_max_data;
  conn->rx_data_consumed            = 0UL;
  conn->rx_init_max_stream_data_uni = rx_max_stream_data_uni;
  conn->rx_max_streams_uni          = rx_max_streams_uni;
  conn->rx_max_dgram_sz             = rx_max_dgram_sz;

  conn->tx_next_uni_stream_id = is_server ? 3UL : 2UL;

  conn->idle_timeout_ns      = ( idle_timeout_ns > 0L ) ? idle_timeout_ns : 0L;
  conn->peer_idle_timeout_ns = 0L;
  conn->keepalive_ns         = 0L;
  conn->last_rx_ts           = now;
  conn->idle_deadline        = ( conn->idle_timeout_ns > 0L && now <= LONG_MAX - conn->idle_timeout_ns )
                               ? ( now + conn->idle_timeout_ns )
                               : LONG_MAX;
  conn->keepalive_deadline   = LONG_MAX;
  conn->drain_deadline       = LONG_MAX;
  conn->rx_prev_discard_ts   = LONG_MAX;
}

void
fd_slow_conn_fini( fd_slow_conn_t *          conn,
                   fd_slow_inflight_page_t * inflight_pool ) {
  if( FD_UNLIKELY( !conn ) ) return;
  uint idx = conn->conn_idx;
  uint gen = conn->conn_gen + 1U;
  if( inflight_pool ) {
    fd_slow_inflight_remove_all( &conn->inflight, inflight_pool, &conn->inflight_page_cnt );
  }
  fd_slow_key_fini( &conn->tx_key );
  fd_slow_key_fini( &conn->rx_key );
  fd_memzero_explicit( conn, sizeof(fd_slow_conn_t) );
  conn->conn_idx  = idx;
  conn->conn_gen  = gen;
  conn->hs_idx    = FD_SLOW_IDX_NULL;
  conn->free_next = FD_SLOW_IDX_NULL;
  conn->state     = FD_SLOW_CONN_STATE_INVALID;
}

void
fd_slow_conn_set_app_keys( fd_slow_conn_t * conn,
                           uchar const      rx_secret[ FD_SLOW_SECRET_SZ ],
                           uchar const      tx_secret[ FD_SLOW_SECRET_SZ ] ) {
  fd_memcpy( conn->rx_secret, rx_secret, FD_SLOW_SECRET_SZ );
  fd_memcpy( conn->tx_secret, tx_secret, FD_SLOW_SECRET_SZ );

  fd_slow_key_init( &conn->rx_key, rx_secret );
  fd_slow_key_init( &conn->tx_key, tx_secret );

  /* Pre-derive next RX key for trial decryption on peer key update */
  fd_slow_secret_update( conn->rx_secret_next, conn->rx_secret );
  fd_slow_key_derive_update( conn->rx_next_pkt, conn->rx_next_iv, conn->rx_secret_next );

  conn->has_app_keys          = 1U;
  conn->has_rx_prev           = 0U;
  conn->key_phase             = 0U;
  conn->key_update_in_flight  = 0U;
  conn->key_phase_updated     = 0U;
  conn->key_phase_ack_sent    = 0U;
  conn->key_phase_first_tx_pn = 0UL;
  conn->key_phase_first_rx_pn = 0UL;
}

static inline void
slow_conn_arm_rx_prev_discard( fd_slow_conn_t * conn,
                               long             now ) {
  long pto   = fd_slow_pto_ns( &conn->rtt, conn->peer_max_ack_delay_ns, 1, 0U );
  long grace = ( pto <= LONG_MAX / 3L ) ? ( 3L * pto ) : ( 3000000000L );
  conn->rx_prev_discard_ts = ( now <= LONG_MAX - grace ) ? ( now + grace ) : LONG_MAX;
}

int
fd_slow_conn_initiate_key_update( fd_slow_conn_t * conn,
                                  long             now ) {
  (void)now;
  if( FD_UNLIKELY( !conn || !conn->has_app_keys ) ) return -1;
  if( FD_UNLIKELY( conn->key_update_in_flight ) )   return -1;

  fd_memcpy( conn->rx_prev_pkt, conn->rx_key.pkt, FD_SLOW_KEY_SZ );
  fd_memcpy( conn->rx_prev_iv,  conn->rx_key.iv,  FD_SLOW_IV_SZ  );
  conn->has_rx_prev        = 1U;
  /* RFC 9001 §6.5: defer 3*PTO discard timer until we authenticate the
     first packet encrypted with the new key phase. */
  conn->rx_prev_discard_ts = LONG_MAX;

  /* Rotate RX key (preserving HP key) and pre-derive next RX key */
  fd_memcpy( conn->rx_secret, conn->rx_secret_next, FD_SLOW_SECRET_SZ );
  fd_slow_key_update_pkt( &conn->rx_key, conn->rx_secret, NULL );
  fd_slow_secret_update( conn->rx_secret_next, conn->rx_secret );
  fd_slow_key_derive_update( conn->rx_next_pkt, conn->rx_next_iv, conn->rx_secret_next );

  /* Rotate TX key (preserving HP key) */
  uchar next_tx[ FD_SLOW_SECRET_SZ ];
  fd_slow_secret_update( next_tx, conn->tx_secret );
  fd_memcpy( conn->tx_secret, next_tx, FD_SLOW_SECRET_SZ );
  fd_slow_key_zero( next_tx, sizeof(next_tx) );
  fd_slow_key_update_pkt( &conn->tx_key, conn->tx_secret, NULL );

  conn->key_phase             = (conn->key_phase ^ 1U) & 1U;
  conn->key_update_in_flight  = 1U;
  conn->key_phase_updated     = 1U;
  conn->key_phase_ack_sent    = 0U;
  conn->key_phase_first_tx_pn = conn->tx_pktnum;
  conn->key_phase_first_rx_pn = FD_SLOW_PN_NONE;
  return 0;
}

void
fd_slow_conn_commit_peer_key_update( fd_slow_conn_t * conn,
                                     ulong            triggering_rx_pn,
                                     long             now ) {
  fd_memcpy( conn->rx_prev_pkt, conn->rx_key.pkt, FD_SLOW_KEY_SZ );
  fd_memcpy( conn->rx_prev_iv,  conn->rx_key.iv,  FD_SLOW_IV_SZ  );
  conn->has_rx_prev = 1U;
  slow_conn_arm_rx_prev_discard( conn, now );

  /* Promote rx_secret_next -> rx_secret and pre-derive next generation */
  fd_memcpy( conn->rx_secret, conn->rx_secret_next, FD_SLOW_SECRET_SZ );
  fd_slow_key_update_pkt( &conn->rx_key, conn->rx_secret, NULL );
  fd_slow_secret_update( conn->rx_secret_next, conn->rx_secret );
  fd_slow_key_derive_update( conn->rx_next_pkt, conn->rx_next_iv, conn->rx_secret_next );

  /* Rotate TX key immediately so our ACK of this packet uses the new phase */
  uchar next_tx[ FD_SLOW_SECRET_SZ ];
  fd_slow_secret_update( next_tx, conn->tx_secret );
  fd_memcpy( conn->tx_secret, next_tx, FD_SLOW_SECRET_SZ );
  fd_slow_key_zero( next_tx, sizeof(next_tx) );
  fd_slow_key_update_pkt( &conn->tx_key, conn->tx_secret, NULL );

  conn->key_phase             = (conn->key_phase ^ 1U) & 1U;
  conn->key_update_in_flight  = 1U;
  conn->key_phase_updated     = 1U;
  conn->key_phase_ack_sent    = 0U;
  conn->key_phase_first_tx_pn = conn->tx_pktnum;
  conn->key_phase_first_rx_pn = triggering_rx_pn;
}

void
fd_slow_conn_discard_prev_rx_key( fd_slow_conn_t * conn ) {
  if( !conn->has_rx_prev ) return;
  fd_slow_key_zero( conn->rx_prev_pkt, sizeof(conn->rx_prev_pkt) );
  fd_slow_key_zero( conn->rx_prev_iv,  sizeof(conn->rx_prev_iv)  );
  conn->has_rx_prev        = 0U;
  conn->rx_prev_discard_ts = LONG_MAX;
}

/* 1-RTT RX & Control Frame Helpers ***********************************/

int
fd_slow_conn_rx_1rtt( fd_slow_conn_t * conn,
                      uchar *          buf,
                      ulong            sz,
                      long             now,
                      ulong *          out_pn,
                      uchar const **   out_payload,
                      ulong *          out_payload_sz ) {
  if( FD_UNLIKELY( !conn || !buf ) ) return FD_SLOW_RX_DROP_HDR;

  if( FD_UNLIKELY( conn->state == FD_SLOW_CONN_STATE_INVALID ||
                   conn->state >= FD_SLOW_CONN_STATE_CLOSING ) ) {
    return FD_SLOW_RX_DROP_STATE;
  }

  /* RFC 9001 §5.7: server MUST NOT process 1-RTT before TLS handshake completes */
  if( FD_UNLIKELY( !conn->has_app_keys ||
                   (conn->is_server && conn->state != FD_SLOW_CONN_STATE_ACTIVE) ) ) {
    return FD_SLOW_RX_DROP_STATE;
  }

  ulong pktnum_off = 0UL;
  if( FD_UNLIKELY( !fd_slow_parse_1rtt( buf, sz, FD_SLOW_CID_SZ, &pktnum_off ) ) ) {
    return FD_SLOW_RX_DROP_HDR;
  }

  ulong hdr_sz = fd_slow_pkt_decrypt_hdr( buf, sz, pktnum_off, conn->rx_key.hp );
  if( FD_UNLIKELY( !hdr_sz ) ) return FD_SLOW_RX_DROP_DECRYPT;

  uint  pn_len   = (uint)fd_slow_h0_pktnum_len( buf[ 0 ] ) + 1U;
  ulong trunc_pn = fd_slow_pn_read( buf + pktnum_off, pn_len );
  ulong pn       = fd_slow_pn_decode( conn->ack_rx.largest_rx_pn, trunc_pn, pn_len * 8U );
  if( FD_UNLIKELY( pn == FD_SLOW_PN_NONE ) ) return FD_SLOW_RX_DROP_DECRYPT;

  /* Anti-replay dedup BEFORE AEAD */
  if( FD_UNLIKELY( fd_slow_ack_is_dup( &conn->ack_rx, pn ) ) ) {
    return FD_SLOW_RX_DROP_DUP;
  }

  uint  rx_kp           = (uint)fd_slow_h0_key_phase( buf[ 0 ] );
  ulong dec_sz          = 0UL;
  int   peer_key_update = 0;
  int   matched_cur_kp  = 0;

  if( FD_LIKELY( rx_kp == conn->key_phase ) ) {
    dec_sz = fd_slow_pkt_decrypt_key( buf, sz, pktnum_off, pn, &conn->rx_key );
    if( dec_sz ) matched_cur_kp = 1;
  } else if( conn->has_rx_prev &&
             (conn->key_phase_first_rx_pn == FD_SLOW_PN_NONE ||
              pn < conn->key_phase_first_rx_pn) ) {
    /* Reordered or in-flight packet from previous key phase (RFC 9001 §6) */
    dec_sz = fd_slow_pkt_decrypt( buf, sz, pktnum_off, pn,
                                  conn->rx_prev_pkt, conn->rx_prev_iv );
  } else {
    /* Non-clobbering trial decrypt with pre-derived next RX key (RFC 9001 §6) */
    dec_sz = fd_slow_pkt_decrypt( buf, sz, pktnum_off, pn,
                                  conn->rx_next_pkt, conn->rx_next_iv );
    if( dec_sz ) peer_key_update = 1;
  }

  if( FD_UNLIKELY( !dec_sz ) ) {
    conn->rx_aead_fail_cnt++;
    if( FD_UNLIKELY( fd_slow_key_intg_limit_reached( conn->rx_aead_fail_cnt ) ) ) {
      return FD_SLOW_RX_ERR_AEAD_LIMIT;
    }
    return FD_SLOW_RX_DROP_DECRYPT;
  }

  /* Post-AEAD reserved-bit check BEFORE committing any key phase transition (RFC 9000 §17.3) */
  if( FD_UNLIKELY( !fd_slow_h0_reserved_bits_ok( buf[ 0 ] ) ) ) {
    return FD_SLOW_RX_ERR_PROTOCOL;
  }

  if( FD_UNLIKELY( matched_cur_kp &&
                   conn->key_phase_first_rx_pn == FD_SLOW_PN_NONE ) ) {
    conn->key_phase_first_rx_pn = pn;
    if( conn->has_rx_prev && conn->rx_prev_discard_ts == LONG_MAX ) {
      slow_conn_arm_rx_prev_discard( conn, now );
    }
  }

  /* RFC 9001 §6.2: reject consecutive peer key updates before sending an ACK in new phase */
  if( FD_UNLIKELY( peer_key_update ) ) {
    if( conn->key_phase_updated && !conn->key_phase_ack_sent ) {
      return FD_SLOW_RX_ERR_KEY_UPDATE;
    }
    fd_slow_conn_commit_peer_key_update( conn, pn, now );
  }

  if( out_pn         ) *out_pn         = pn;
  if( out_payload    ) *out_payload    = buf + hdr_sz;
  if( out_payload_sz ) *out_payload_sz = dec_sz - hdr_sz;
  return peer_key_update ? FD_SLOW_RX_OK_KEY_UPDATE : FD_SLOW_RX_OK;
}

/* slow_conn_cid_shift advances peer_cid_base to the lowest set bit of
   (cid_active_mask | cid_retire_mask), clamped to peer_cid_rpt_off so
   peer_cid_base <= cur_rpt remains strictly invariant and unretired
   holes are never skipped. */

static inline void
slow_conn_cid_shift( fd_slow_conn_t * conn ) {
  uint used = (uint)(conn->cid_active_mask | conn->cid_retire_mask);
  if( !used ) return;
  uint sh = fd_uint_min( (uint)fd_uint_find_lsb( used ), conn->peer_cid_rpt_off );
  if( !sh ) return;
  conn->peer_cid_base   += (ulong)sh;
  conn->cid_active_mask  = (uchar)(conn->cid_active_mask >> sh);
  conn->cid_retire_mask  = (uchar)(conn->cid_retire_mask >> sh);
  conn->cid_ctrl_mask    = (uchar)(conn->cid_ctrl_mask   >> sh);
  conn->peer_cid_cur_off = (conn->cid_active_mask && conn->peer_cid_cur_off >= sh)
                         ? ((uint)(conn->peer_cid_cur_off - sh) & 7U) : 0U;
  conn->peer_cid_rpt_off = (uint)(conn->peer_cid_rpt_off - sh) & 7U;
}

/* slow_conn_rx_new_cid handles NEW_CONNECTION_ID (RFC 9000 §19.15).
   Enforces active_connection_id_limit = 2 (RFC 9000 §5.1.1), tracks
   62-bit sequence numbers in an 8-bit sliding bitmap anchored at
   peer_cid_base, and switches CID only when retired. */

static uint
slow_conn_rx_new_cid( fd_slow_conn_t *        conn,
                      fd_slow_frame_t const * f ) {
  if( FD_UNLIKELY( !conn->peer_cid.len ||
                   f->new_cid.cid_len == 0U ||
                   f->new_cid.cid_len > FD_SLOW_CID_SZ_MAX ||
                   f->new_cid.seq > FD_SLOW_VARINT_MAX ||
                   f->new_cid.retire_prior_to > f->new_cid.seq ) ) {
    return FD_SLOW_ERR_PROTOCOL_VIOLATION;
  }

  ulong seq     = f->new_cid.seq;
  ulong cur_rpt = conn->peer_cid_base + (ulong)conn->peer_cid_rpt_off;
  ulong new_rpt = fd_ulong_max( cur_rpt, f->new_cid.retire_prior_to );

  if( seq < conn->peer_cid_base ) {
    return FD_SLOW_ERR_NO_ERROR;
  }

  ulong base    = conn->peer_cid_base;
  uchar active  = conn->cid_active_mask;
  uchar retire  = conn->cid_retire_mask;
  uint  cur_off = conn->peer_cid_cur_off;
  int   install = 0;

  if( FD_UNLIKELY( seq - base >= 8UL ) ) {
    return FD_SLOW_ERR_CONNECTION_ID_LIMIT_ERROR;
  }

  uint  off         = (uint)(seq - base);
  uchar bit         = (uchar)(1U << off);
  uint  new_rpt_off = (new_rpt > base) ? (uint)(new_rpt - base) : 0U;
  uchar retire_bits = (new_rpt_off > 0U) ? (uchar)(active & (uchar)((1U << new_rpt_off) - 1U)) : 0U;

  active = (uchar)(active & (uchar)~retire_bits);
  retire = (uchar)(retire | retire_bits);

  if( retire & bit ) {
    /* Already queued for retirement (duplicate) */
  } else if( active & bit ) {
    /* Duplicate active CID (possibly with higher retire_prior_to retiring cur_off) */
    if( !(active & (uchar)(1U << cur_off)) ) {
      install = 1;
      cur_off = off;
    }
  } else if( off < new_rpt_off ) {
    /* Out-of-order CID below retire_prior_to: queue directly for retirement */
    retire = (uchar)(retire | bit);
  } else {
    /* Brand-new active CID: enforce RFC 9000 §5.1.1 active_connection_id_limit = 2 */
    if( FD_UNLIKELY( (uint)fd_uint_popcnt( (uint)active ) >= 2U ) ) {
      return FD_SLOW_ERR_CONNECTION_ID_LIMIT_ERROR;
    }
    if( !(active & (uchar)(1U << cur_off)) ) {
      install = 1;
      cur_off = off;
    }
    active = (uchar)(active | bit);
  }

  /* Commit atomically without clobbering any in-flight ctrl_pn or cid_ctrl_mask */
  if( install ) {
    conn->peer_cid.len = (uchar)f->new_cid.cid_len;
    fd_memcpy( conn->peer_cid.buf, f->new_cid.cid, f->new_cid.cid_len );
  }
  conn->peer_cid_base    = base;
  conn->cid_active_mask  = active;
  conn->cid_retire_mask  = retire;
  conn->peer_cid_cur_off = cur_off & 7U;
  conn->peer_cid_rpt_off = new_rpt_off & 7U;
  slow_conn_cid_shift( conn );

  if( (conn->cid_retire_mask & (uchar)~conn->cid_ctrl_mask) != 0U ) {
    conn->send_retire_cid = 1U;
  }
  return FD_SLOW_ERR_NO_ERROR;
}

uint
fd_slow_conn_rx_ctrl_frame( fd_slow_conn_t *        conn,
                            fd_slow_frame_t const * f,
                            long                    now,
                            int *                   out_skip_ack ) {
  if( out_skip_ack ) *out_skip_ack = 0;

  switch( f->type ) {
  case FD_SLOW_FRAME_PADDING:
  case FD_SLOW_FRAME_PING:
  case FD_SLOW_FRAME_DATA_BLOCKED:
  case FD_SLOW_FRAME_STREAM_DATA_BLOCKED:
  case FD_SLOW_FRAME_STREAMS_BLOCKED_BIDI:
  case FD_SLOW_FRAME_STREAMS_BLOCKED_UNI:
  case FD_SLOW_FRAME_PATH_RESPONSE:
  case FD_SLOW_FRAME_MAX_STREAMS_BIDI:
  case FD_SLOW_FRAME_MAX_STREAM_DATA:
    return FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_CRYPTO:
    return fd_slow_tls_rx_1rtt_crypto(
        &conn->post_hs, (int)conn->is_server,
        f->crypto.off, f->crypto.data, f->crypto.sz, out_skip_ack );

  case FD_SLOW_FRAME_NEW_TOKEN:
    if( conn->is_server ) return FD_SLOW_ERR_PROTOCOL_VIOLATION;
    return FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_MAX_DATA:
    if( f->max_data.max_data > conn->tx_max_data ) {
      conn->tx_max_data = f->max_data.max_data;
    }
    return FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_MAX_STREAMS_UNI:
    if( f->max_streams.max_streams > conn->tx_max_streams_uni ) {
      conn->tx_max_streams_uni = f->max_streams.max_streams;
    }
    return FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_RESET_STREAM: {
    uint is_srv = (uint)( f->reset_stream.stream_id & 1UL );
    uint is_uni = (uint)( (f->reset_stream.stream_id >> 1) & 1UL );
    if( is_uni && (is_srv == conn->is_server) ) {
      return FD_SLOW_ERR_STREAM_STATE_ERROR;
    }
    return FD_SLOW_ERR_NO_ERROR;
  }

  case FD_SLOW_FRAME_STOP_SENDING: {
    uint is_srv = (uint)( f->stop_sending.stream_id & 1UL );
    uint is_uni = (uint)( (f->stop_sending.stream_id >> 1) & 1UL );
    if( is_uni && (is_srv != conn->is_server) ) {
      return FD_SLOW_ERR_STREAM_STATE_ERROR;
    }
    return FD_SLOW_ERR_NO_ERROR;
  }

  case FD_SLOW_FRAME_NEW_CID:
    return slow_conn_rx_new_cid( conn, f );

  case FD_SLOW_FRAME_RETIRE_CID:
    if( FD_UNLIKELY( f->retire_cid.seq >= 1UL ) ) {
      return FD_SLOW_ERR_PROTOCOL_VIOLATION;
    }
    return FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_PATH_CHALLENGE:
    fd_memcpy( conn->path_response_data, f->path.data, 8UL );
    conn->send_path_response = 1U;
    return FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_HANDSHAKE_DONE:
    if( conn->is_server ) return FD_SLOW_ERR_PROTOCOL_VIOLATION;
    conn->hs_confirmed = 1U;
    return FD_SLOW_ERR_NO_ERROR;

  case FD_SLOW_FRAME_CONN_CLOSE_QUIC:
  case FD_SLOW_FRAME_CONN_CLOSE_APP: {
    int is_app = (f->type == FD_SLOW_FRAME_CONN_CLOSE_APP);
    if( conn->state < FD_SLOW_CONN_STATE_CLOSING ) {
      conn->close_err_code = f->conn_close.err_code;
      conn->close_is_app   = is_app ? 1U : 0U;
      conn->state          = FD_SLOW_CONN_STATE_DRAINING;
      long drain = fd_slow_conn_drain_duration( conn );
      conn->drain_deadline = ( now <= LONG_MAX - drain ) ? ( now + drain ) : LONG_MAX;
    }
    return FD_SLOW_ERR_NO_ERROR;
  }

  default:
    return FD_SLOW_ERR_FRAME_ENCODING_ERROR;
  }
}

/* 1-RTT ACK, Loss, and PTO Helpers ***********************************/

static inline int
slow_ack_contains_pn( fd_slow_frame_ack_t const * ack,
                      ulong                       pn ) {
  if( pn > ack->largest_acked ) return 0;
  ulong first_lo = ack->largest_acked - ack->first_range;
  if( pn >= first_lo ) return 1;
  if( !ack->range_cnt ) return 0;

  fd_slow_ack_range_iter_t it;
  fd_slow_ack_range_iter_init( &it, ack, FD_SLOW_FRAME_ACK_RANGE_MAX );
  ulong lo = 0UL;
  ulong hi = 0UL;
  while( fd_slow_ack_range_iter_next( &it, &lo, &hi ) ) {
    if( pn >= lo && pn <= hi ) return 1;
    if( hi < pn ) return 0;
  }
  return 0;
}

static inline void
slow_conn_ack_ctrl( fd_slow_conn_t *             conn,
                    fd_slow_frame_ack_t const *  ack,
                    fd_slow_inflight_ack_res_t * res ) {
  ulong pn = conn->ctrl_pn;
  if( FD_LIKELY( pn == FD_SLOW_PN_NONE ) ) return;
  if( !slow_ack_contains_pn( ack, pn ) ) return;

  if( conn->ctrl_has_hs_done ) {
    conn->hs_done_acked  = 1U;
    conn->hs_done_queued = 0U;
  }
  if( conn->cid_ctrl_mask ) {
    conn->cid_retire_mask = (uchar)(conn->cid_retire_mask & (uchar)~conn->cid_ctrl_mask);
    conn->cid_ctrl_mask   = 0U;
    slow_conn_cid_shift( conn );
  }
  conn->send_retire_cid  = (conn->cid_retire_mask != 0U) ? 1U : 0U;
  conn->ctrl_pn          = FD_SLOW_PN_NONE;
  conn->ctrl_has_hs_done = 0U;

  res->acked_cnt++;
  res->ack_eliciting_cnt++;
  if( res->largest_acked_pn == ULONG_MAX || pn > res->largest_acked_pn ) {
    res->largest_acked_pn      = pn;
    res->largest_acked_sent_ts = conn->ctrl_sent_ts;
  }
}

void
fd_slow_conn_ack_finish( fd_slow_conn_t *             conn,
                         fd_slow_frame_ack_t const *  ack,
                         fd_slow_inflight_ack_res_t * res,
                         long                         now ) {
  if( conn->largest_acked_pn == FD_SLOW_PN_NONE || ack->largest_acked > conn->largest_acked_pn ) {
    conn->largest_acked_pn = ack->largest_acked;
  }

  fd_slow_inflight_ack_res_t tmp_res;
  if( !res ) {
    fd_slow_inflight_ack_res_init( &tmp_res );
    res = &tmp_res;
  }

  slow_conn_ack_ctrl( conn, ack, res );

  /* RFC 9001 §6.2: ACK of a packet sent in current key phase completes key update */
  if( FD_UNLIKELY( conn->key_update_in_flight &&
                   ack->largest_acked >= conn->key_phase_first_tx_pn &&
                   ack->largest_acked <  conn->tx_pktnum ) ) {
    conn->key_update_in_flight = 0U;
  }

  if( res->acked_cnt == 0UL ) return;

  /* RFC 9001 §4.1.2: ACK of a 1-RTT packet confirms handshake on client */
  if( !conn->is_server && !conn->hs_confirmed ) {
    conn->hs_confirmed = 1U;
  }

  if( res->ack_eliciting_cnt > 0UL && res->largest_acked_pn == ack->largest_acked ) {
    long latest_rtt = now - res->largest_acked_sent_ts;
    uint exp = conn->peer_ack_delay_exp <= 20U ? conn->peer_ack_delay_exp : 20U;
    ulong us = ( ack->ack_delay <= (ULONG_MAX >> exp) ) ? ( ack->ack_delay << exp ) : ULONG_MAX;
    long ack_delay_ns = ( us <= (ulong)LONG_MAX / 1000UL ) ? (long)( us * 1000UL ) : LONG_MAX;
    fd_slow_rtt_update( &conn->rtt, latest_rtt, ack_delay_ns,
                        conn->peer_max_ack_delay_ns, (int)conn->hs_confirmed, now );
  }

  fd_slow_cc_on_acked( &conn->cc, res->acked_bytes, res->largest_acked_sent_ts, 0 );
}

int
fd_slow_conn_on_ack( fd_slow_conn_t *             conn,
                     fd_slow_frame_ack_t const *  ack,
                     fd_slow_inflight_page_t *    inflight_pool,
                     long                         now,
                     fd_slow_inflight_ack_res_t * out_res ) {
  if( FD_UNLIKELY( !conn || !ack || ack->largest_acked >= conn->tx_pktnum ) ) {
    return -1;
  }

  fd_slow_inflight_ack_res_t res;
  fd_slow_inflight_ack_res_init( &res );

  if( inflight_pool ) {
    fd_slow_inflight_ack_cursor_t cur;
    fd_slow_inflight_ack_cursor_init( &cur, &conn->inflight );
    fd_slow_ack_range_iter_t it;
    fd_slow_ack_range_iter_init( &it, ack, FD_SLOW_FRAME_ACK_RANGE_MAX );

    ulong lo = 0UL;
    ulong hi = 0UL;
    while( fd_slow_ack_range_iter_next( &it, &lo, &hi ) ) {
      while( fd_slow_inflight_ack_range_pop(
          &cur, &conn->inflight, inflight_pool, &conn->inflight_page_cnt,
          lo, hi, &res, NULL ) ) {}
    }
  }

  fd_slow_conn_ack_finish( conn, ack, &res, now );
  if( out_res ) *out_res = res;
  return 0;
}

void
fd_slow_conn_loss_finish( fd_slow_conn_t *                    conn,
                          fd_slow_inflight_loss_res_t const * lres,
                          long                                now ) {
  if( !lres || lres->lost_cnt == 0UL ) return;
  fd_slow_cc_on_lost( &conn->cc, lres->lost_bytes, lres->largest_lost_sent_ts, now );
  if( lres->pc_earliest_ts < lres->pc_latest_ts ) {
    (void)fd_slow_cc_on_persistent_congestion(
        &conn->cc, &conn->rtt, conn->peer_max_ack_delay_ns,
        lres->pc_earliest_ts, lres->pc_latest_ts );
  }
}

ulong
fd_slow_conn_detect_ctrl_loss( fd_slow_conn_t * conn,
                               long             now ) {
  ulong pn = conn->ctrl_pn;
  ulong la = conn->largest_acked_pn;
  if( FD_LIKELY( pn == FD_SLOW_PN_NONE || la == FD_SLOW_PN_NONE || pn >= la ) ) return 0UL;
  long loss_delay = fd_slow_loss_delay( &conn->rtt );
  if( loss_delay < 0L ) loss_delay = 0L;
  int pkt_lost  = (la - pn) >= FD_SLOW_INFLIGHT_PKT_THRESHOLD;
  int time_lost = (now >= conn->ctrl_sent_ts) &&
                  (((ulong)now - (ulong)conn->ctrl_sent_ts) >= (ulong)loss_delay);
  if( !(pkt_lost || time_lost) ) return 0UL;
  if( conn->ctrl_has_hs_done && !conn->hs_done_acked ) {
    conn->hs_done_queued = 1U;
  }
  if( conn->cid_retire_mask != 0U ) {
    conn->send_retire_cid = 1U;
  }
  conn->ctrl_pn          = FD_SLOW_PN_NONE;
  conn->ctrl_has_hs_done = 0U;
  conn->cid_ctrl_mask    = 0U;
  return 1UL;
}

ulong
fd_slow_conn_detect_loss( fd_slow_conn_t *              conn,
                          fd_slow_inflight_page_t *     inflight_pool,
                          long                          now,
                          fd_slow_inflight_loss_res_t * out_res ) {
  fd_slow_inflight_loss_res_t lres;
  fd_slow_inflight_loss_res_init( &lres );

  if( conn && conn->largest_acked_pn != FD_SLOW_PN_NONE ) {
    long loss_delay = fd_slow_loss_delay( &conn->rtt );
    if( inflight_pool ) {
      while( fd_slow_inflight_loss_pop(
          &conn->inflight, inflight_pool, &conn->inflight_page_cnt,
          conn->largest_acked_pn, now, loss_delay, &lres, NULL ) ) {}
      fd_slow_conn_loss_finish( conn, &lres, now );
    }

    lres.lost_cnt += fd_slow_conn_detect_ctrl_loss( conn, now );
  }

  if( out_res ) *out_res = lres;
  return lres.lost_cnt;
}

/* Per-PN-space RFC 9002 time-loss and PTO deadline helper shared by
   scheduling (fd_slow_conn_next_pto_deadline) and firing
   (slow_hs_on_pto_ex / fd_slow_conn_on_pto_ex). */

struct slow_space_deadlines {
  long loss_dl; /* LONG_MAX unless head->pktnum < largest_acked */
  long pto_dl;  /* LONG_MAX unless ack-eliciting frame is in flight */
};

static inline struct slow_space_deadlines
slow_space_deadlines_calc( fd_slow_inflight_list_t const * list,
                           fd_slow_inflight_page_t const * pool,
                           ulong                           largest_acked,
                           long                            last_ae_tx_ts,
                           ulong                           inline_pn,
                           long                            inline_sent_ts,
                           long                            loss_delay,
                           long                            pto_ns ) {
  struct slow_space_deadlines d = { LONG_MAX, LONG_MAX };
  int  has_inflight = 0;
  long anchor       = last_ae_tx_ts;

  if( pool && !fd_slow_inflight_list_is_empty( list, pool ) ) {
    has_inflight = 1;
    long ld = fd_slow_inflight_next_loss_ts( list, pool, largest_acked, loss_delay );
    if( ld < d.loss_dl ) d.loss_dl = ld;
  }

  if( inline_pn != FD_SLOW_PN_NONE ) {
    has_inflight = 1;
    if( largest_acked != FD_SLOW_PN_NONE && inline_pn < largest_acked ) {
      long ld = (loss_delay <= 0L) ? inline_sent_ts
              : ((inline_sent_ts <= LONG_MAX - loss_delay) ? (inline_sent_ts + loss_delay) : LONG_MAX);
      if( ld < d.loss_dl ) d.loss_dl = ld;
    }
    if( inline_sent_ts > anchor ) anchor = inline_sent_ts;
  }

  if( has_inflight && anchor >= 0L ) {
    d.pto_dl = (anchor <= LONG_MAX - pto_ns) ? (anchor + pto_ns) : LONG_MAX;
  }

  return d;
}

static inline int
slow_hs_has_loss_dl( fd_slow_hs_t const *            hs,
                     fd_slow_inflight_page_t const * inflight_pool,
                     long                            loss_delay ) {
  if( !hs || !inflight_pool ) return 0;
  for( uint lvl=0U; lvl<2U; lvl++ ) {
    if( (lvl == 0U && hs->init_discarded) || (lvl == 1U && hs->hs_discarded) ) continue;
    if( fd_slow_inflight_next_loss_ts( &hs->inflight[ lvl ], inflight_pool,
                                       hs->largest_acked_pn[ lvl ], loss_delay ) != LONG_MAX ) {
      return 1;
    }
  }
  return 0;
}

static ulong
slow_hs_detect_loss( fd_slow_conn_t *          conn,
                     fd_slow_hs_t *            hs,
                     fd_slow_inflight_page_t * inflight_pool,
                     long                      now,
                     long                      loss_delay,
                     ulong *                   opt_retx_by_lvl ) {
  ulong retx_cnt = 0UL;
  for( uint lvl=0U; lvl<2U; lvl++ ) {
    if( (lvl == 0U && hs->init_discarded) || (lvl == 1U && hs->hs_discarded) ) continue;
    ulong n = slow_hs_detect_loss_level( conn, hs, lvl, inflight_pool, now, loss_delay );
    if( opt_retx_by_lvl ) opt_retx_by_lvl[ lvl ] += n;
    retx_cnt += n;
  }
  return retx_cnt;
}

/* slow_hs_anti_deadlock_pto returns the encryption level for an RFC 9002
   Section 6.2.2.1 client anti-deadlock PTO and writes its deadline, or -1. */

static inline int
slow_hs_anti_deadlock_pto( fd_slow_conn_t const *          conn,
                           fd_slow_hs_t const *            hs,
                           fd_slow_inflight_page_t const * inflight_pool,
                           long                            pto_hs,
                           long *                          out_dl ) {
  if( out_dl ) *out_dl = LONG_MAX;
  if( !conn || !hs || !inflight_pool ) return -1;
  if( slow_peer_addr_validated( conn, hs ) ) return -1;

  if( (!hs->init_discarded && !fd_slow_inflight_list_is_empty( &hs->inflight[ 0 ], inflight_pool )) ||
      (!hs->hs_discarded   && !fd_slow_inflight_list_is_empty( &hs->inflight[ 1 ], inflight_pool )) ) {
    return -1;
  }

  uint lvl;
  if( hs->has_hs_keys && !hs->hs_discarded ) {
    lvl = FD_SLOW_ENC_HANDSHAKE;
  } else if( hs->has_init_keys && !hs->init_discarded ) {
    lvl = FD_SLOW_ENC_INITIAL;
  } else {
    return -1;
  }

  long anchor = hs->last_ae_tx_ts[ lvl ];
  if( anchor < 0L ) anchor = hs->last_ae_tx_ts[ FD_SLOW_ENC_INITIAL ];
  if( anchor < 0L ) anchor = hs->birthtime;
  long dl = (anchor <= LONG_MAX - pto_hs) ? (anchor + pto_hs) : LONG_MAX;
  if( out_dl ) *out_dl = dl;
  return (int)lvl;
}

/* slow_hs_queue_pto_probe marks unacked CRYPTO bytes lost or queues a
   PING probe at lvl. */

static inline void
slow_hs_queue_pto_probe( fd_slow_hs_t * hs,
                         uint           lvl ) {
  int had_pending = fd_slow_tls_tx_has_pending( &hs->tls, lvl );
  if( hs->tls.tx[ lvl ].sent_off > hs->tls.tx[ lvl ].acked_end ) {
    fd_slow_tls_tx_mark_lost( &hs->tls, lvl,
                              (ulong)hs->tls.tx[ lvl ].acked_end,
                              (ulong)(hs->tls.tx[ lvl ].sent_off - hs->tls.tx[ lvl ].acked_end) );
  }
  if( !had_pending && !fd_slow_tls_tx_has_pending( &hs->tls, lvl ) ) {
    if( lvl == FD_SLOW_ENC_INITIAL ) hs->send_init_ping = 1U;
    else                             hs->send_hs_ping   = 1U;
  }
}

static ulong
slow_hs_on_pto_ex( fd_slow_conn_t *          conn,
                   fd_slow_hs_t *            hs,
                   fd_slow_inflight_page_t * inflight_pool,
                   long                      now,
                   int *                     out_pto_fired,
                   ulong *                   opt_retx_by_lvl ) {
  if( out_pto_fired ) *out_pto_fired = 0;
  if( !conn || !hs || !inflight_pool ) return 0UL;

  long loss_delay  = fd_slow_loss_delay( &conn->rtt );
  int  has_loss_dl = slow_hs_has_loss_dl( hs, inflight_pool, loss_delay );
  ulong retx_cnt   = slow_hs_detect_loss( conn, hs, inflight_pool, now, loss_delay, opt_retx_by_lvl );

  /* RFC 9002 §6.2.1: any active time-loss deadline suppresses PTO */
  if( has_loss_dl ) return retx_cnt;

  /* RFC 9002 §6.2.1: server blocked by anti-amplification MUST NOT fire PTO */
  if( slow_hs_server_amp_blocked( conn, hs ) ) return retx_cnt;

  long pto_hs = fd_slow_pto_ns( &conn->rtt, 0L, 0, conn->cc.pto_cnt );
  int  any_inflight = 0;
  for( uint lvl=0U; lvl<2U; lvl++ ) {
    if( (lvl == 0U && hs->init_discarded) || (lvl == 1U && hs->hs_discarded) ) continue;

    struct slow_space_deadlines d = slow_space_deadlines_calc(
        &hs->inflight[ lvl ], inflight_pool, hs->largest_acked_pn[ lvl ],
        hs->last_ae_tx_ts[ lvl ], FD_SLOW_PN_NONE, -1L, loss_delay, pto_hs );
    if( d.pto_dl != LONG_MAX ) any_inflight = 1;
    if( d.pto_dl != LONG_MAX && now >= d.pto_dl ) {
      slow_hs_queue_pto_probe( hs, lvl );
      if( opt_retx_by_lvl ) opt_retx_by_lvl[ lvl ]++;
      retx_cnt++;
      hs->last_ae_tx_ts[ lvl ] = now;
      if( out_pto_fired ) *out_pto_fired = 1;
    }
  }

  /* RFC 9002 §6.2.2.1: client anti-amplification deadlock avoidance */
  if( !any_inflight ) {
    long ad_dl  = LONG_MAX;
    int  ad_lvl = slow_hs_anti_deadlock_pto( conn, hs, inflight_pool, pto_hs, &ad_dl );
    if( ad_lvl >= 0 && ad_dl != LONG_MAX && now >= ad_dl ) {
      slow_hs_queue_pto_probe( hs, (uint)ad_lvl );
      if( opt_retx_by_lvl ) opt_retx_by_lvl[ ad_lvl ]++;
      retx_cnt++;
      hs->last_ae_tx_ts[ ad_lvl ] = now;
      if( out_pto_fired ) *out_pto_fired = 1;
    }
  }

  return retx_cnt;
}

ulong
fd_slow_conn_on_pto_ex( fd_slow_conn_t *          conn,
                        fd_slow_hs_t *            hs,
                        fd_slow_inflight_page_t * inflight_pool,
                        long                      now,
                        ulong                     opt_retx_by_lvl[ FD_SLOW_ENC_CNT ] ) {
  if( opt_retx_by_lvl ) {
    opt_retx_by_lvl[ FD_SLOW_ENC_INITIAL   ] = 0UL;
    opt_retx_by_lvl[ FD_SLOW_ENC_HANDSHAKE ] = 0UL;
    opt_retx_by_lvl[ FD_SLOW_ENC_APP       ] = 0UL;
  }
  if( !conn || conn->state >= FD_SLOW_CONN_STATE_CLOSING ) return 0UL;

  if( conn->has_rx_prev && conn->rx_prev_discard_ts != LONG_MAX &&
      now >= conn->rx_prev_discard_ts ) {
    fd_slow_conn_discard_prev_rx_key( conn );
  }

  long  loss_delay = fd_slow_loss_delay( &conn->rtt );
  long  pto_app    = fd_slow_pto_ns( &conn->rtt, conn->peer_max_ack_delay_ns, 1, conn->cc.pto_cnt );
  struct slow_space_deadlines d1 = slow_space_deadlines_calc(
      &conn->inflight, inflight_pool, conn->largest_acked_pn,
      conn->last_ae_tx_ts, conn->ctrl_pn, conn->ctrl_sent_ts, loss_delay, pto_app );

  /* RFC 9002 §6.2.1: mirror next_pto_deadline precedence; when any PN
     space holds a time-loss deadline, fire loss detection only and
     suppress PTO across all PN spaces. */
  int has_loss_dl = (d1.loss_dl != LONG_MAX) ||
                    slow_hs_has_loss_dl( hs, inflight_pool, loss_delay );

  ulong retx_cnt = 0UL;
  if( has_loss_dl ) {
    if( hs && inflight_pool ) {
      retx_cnt += slow_hs_detect_loss( conn, hs, inflight_pool, now, loss_delay, opt_retx_by_lvl );
    }
    ulong app_retx = fd_slow_conn_detect_loss( conn, inflight_pool, now, NULL );
    if( opt_retx_by_lvl ) opt_retx_by_lvl[ FD_SLOW_ENC_APP ] += app_retx;
    retx_cnt += app_retx;
    return retx_cnt;
  }

  int triggered_pto = 0;
  if( hs ) {
    int hs_pto = 0;
    retx_cnt += slow_hs_on_pto_ex( conn, hs, inflight_pool, now, &hs_pto, opt_retx_by_lvl );
    if( hs_pto ) triggered_pto = 1;
  }

  /* RFC 9002 §6.2.1: do not fire 1-RTT PTO until handshake is confirmed */
  if( conn->hs_confirmed && d1.pto_dl != LONG_MAX && now >= d1.pto_dl ) {
    if( conn->is_server && !conn->hs_done_acked ) conn->hs_done_queued  = 1U;
    if( conn->cid_retire_mask != 0U             ) conn->send_retire_cid = 1U;
    if( !conn->hs_done_queued && !conn->send_retire_cid ) conn->send_ping = 1U;
    conn->last_ae_tx_ts = now;
    if( opt_retx_by_lvl ) opt_retx_by_lvl[ FD_SLOW_ENC_APP ]++;
    retx_cnt++;
    triggered_pto = 1;
  }

  if( triggered_pto ) {
    fd_slow_cc_on_pto( &conn->cc );
  }

  return retx_cnt;
}

ulong
fd_slow_conn_on_pto( fd_slow_conn_t *          conn,
                     fd_slow_hs_t *            hs,
                     fd_slow_inflight_page_t * inflight_pool,
                     long                      now ) {
  return fd_slow_conn_on_pto_ex( conn, hs, inflight_pool, now, NULL );
}

static __attribute__((noinline)) long
slow_conn_next_pto_deadline_slow( fd_slow_conn_t const *          conn,
                                  fd_slow_hs_t const *            hs,
                                  fd_slow_inflight_page_t const * inflight_pool,
                                  long                            now ) {
  long discard_dl    = conn->has_rx_prev ? conn->rx_prev_discard_ts : LONG_MAX;
  long loss_earliest = LONG_MAX;
  long pto_earliest  = LONG_MAX;
  long loss_delay    = fd_slow_loss_delay( &conn->rtt );

  if( hs && inflight_pool ) {
    long pto_hs      = fd_slow_pto_ns( &conn->rtt, 0L, 0, conn->cc.pto_cnt );
    int  amp_blocked = slow_hs_server_amp_blocked( conn, hs );
    for( uint lvl=0U; lvl<2U; lvl++ ) {
      if( (lvl == 0U && hs->init_discarded) || (lvl == 1U && hs->hs_discarded) ) continue;
      struct slow_space_deadlines d = slow_space_deadlines_calc(
          &hs->inflight[ lvl ], inflight_pool, hs->largest_acked_pn[ lvl ],
          hs->last_ae_tx_ts[ lvl ], FD_SLOW_PN_NONE, -1L, loss_delay, pto_hs );
      if( d.loss_dl < loss_earliest ) loss_earliest = d.loss_dl;
      if( !amp_blocked && d.pto_dl < pto_earliest ) pto_earliest = d.pto_dl;
    }
    if( !amp_blocked && pto_earliest == LONG_MAX ) {
      long ad_dl = LONG_MAX;
      if( slow_hs_anti_deadlock_pto( conn, hs, inflight_pool, pto_hs, &ad_dl ) >= 0 &&
          ad_dl < pto_earliest ) {
        pto_earliest = ad_dl;
      }
    }
  }

  long  pto_app    = fd_slow_pto_ns( &conn->rtt, conn->peer_max_ack_delay_ns, 1, conn->cc.pto_cnt );
  struct slow_space_deadlines d1 = slow_space_deadlines_calc(
      &conn->inflight, inflight_pool, conn->largest_acked_pn,
      conn->last_ae_tx_ts, conn->ctrl_pn, conn->ctrl_sent_ts, loss_delay, pto_app );
  if( d1.loss_dl < loss_earliest ) loss_earliest = d1.loss_dl;
  /* RFC 9002 §6.2.1: do not arm 1-RTT PTO until handshake is confirmed */
  if( conn->hs_confirmed && d1.pto_dl < pto_earliest ) pto_earliest = d1.pto_dl;

  (void)now;
  /* RFC 9002 §6.2.1: any active time-loss deadline suppresses PTO.
     rx_prev key discard is independent of recovery deadlines. */
  long recovery_dl = (loss_earliest != LONG_MAX) ? loss_earliest : pto_earliest;
  return (discard_dl < recovery_dl) ? discard_dl : recovery_dl;
}

long
fd_slow_conn_next_pto_deadline( fd_slow_conn_t const *          conn,
                                fd_slow_hs_t const *            hs,
                                fd_slow_inflight_page_t const * inflight_pool,
                                long                            now ) {
  if( !conn || conn->state >= FD_SLOW_CONN_STATE_CLOSING ) return LONG_MAX;
  if( FD_LIKELY( !hs && conn->ctrl_pn == FD_SLOW_PN_NONE &&
                 conn->inflight_page_cnt == 0U &&
                 (!conn->has_rx_prev || conn->rx_prev_discard_ts == LONG_MAX) ) ) {
    return LONG_MAX;
  }
  return slow_conn_next_pto_deadline_slow( conn, hs, inflight_pool, now );
}

long
fd_slow_conn_drain_duration( fd_slow_conn_t const * conn ) {
  long mad = conn->peer_max_ack_delay_ns;
  if( mad > FD_SLOW_DRAIN_MAX_ACK_DELAY_NS ) mad = FD_SLOW_DRAIN_MAX_ACK_DELAY_NS;
  long pto = fd_slow_pto_ns( &conn->rtt, mad, 1, 0U );
  long d   = ( pto <= LONG_MAX / 3L ) ? ( 3L * pto ) : FD_SLOW_MAX_DRAIN_NS;
  if( d < FD_SLOW_MIN_DRAIN_NS ) d = FD_SLOW_MIN_DRAIN_NS;
  if( d > FD_SLOW_MAX_DRAIN_NS ) d = FD_SLOW_MAX_DRAIN_NS;
  return d;
}

void
fd_slow_conn_enter_closing( fd_slow_conn_t * conn,
                            ulong            err_code,
                            int              is_app,
                            long             now ) {
  if( !conn || conn->state >= FD_SLOW_CONN_STATE_CLOSING ) return;
  conn->close_err_code   = err_code;
  conn->close_is_app     = is_app ? 1U : 0U;
  conn->state            = FD_SLOW_CONN_STATE_CLOSING;
  long drain = fd_slow_conn_drain_duration( conn );
  conn->drain_deadline = ( now <= LONG_MAX - drain ) ? ( now + drain ) : LONG_MAX;
}
