#include "fd_slow_udp.h"

#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#include <firedancer/ballet/ed25519/fd_ed25519.h>
#include <firedancer/ballet/sha512/fd_sha512.h>
#include <firedancer/util/net/fd_ip4.h>
#include <firedancer/util/net/fd_pcapng.h>
#include <firedancer/util/net/fd_udp.h>
#include <firedancer/waltz/slow/fd_slow_conn.h>
#include <firedancer/waltz/slow/fd_slow_ip_guard.h>
#include <firedancer/waltz/slow/fd_slow_qos.h>
#include <firedancer/waltz/slow/fd_slow_retry.h>
#include <firedancer/waltz/slow/fd_slow_timer.h>
#include <firedancer/waltz/slow/fd_slow_tx.h>
#include <firedancer/waltz/slow/fd_wheel.h>

FD_STATIC_ASSERT( FD_SLOW_UDP_CONN_INVALID     == FD_SLOW_CONN_STATE_INVALID,     state );
FD_STATIC_ASSERT( FD_SLOW_UDP_CONN_HANDSHAKING == FD_SLOW_CONN_STATE_HANDSHAKING, state );
FD_STATIC_ASSERT( FD_SLOW_UDP_CONN_ACTIVE      == FD_SLOW_CONN_STATE_ACTIVE,      state );
FD_STATIC_ASSERT( FD_SLOW_UDP_CONN_CLOSING     == FD_SLOW_CONN_STATE_CLOSING,     state );
FD_STATIC_ASSERT( FD_SLOW_UDP_CONN_DRAINING    == FD_SLOW_CONN_STATE_DRAINING,    state );
FD_STATIC_ASSERT( FD_SLOW_UDP_IDX_NULL         == FD_SLOW_IDX_NULL,               idx   );

#define ACK_DELAY_NS   (    25000000L)
#define RETRY_TTL_NS   ( 30000000000L)
#define HS_TTL_NS      (  5000000000L)
#define QOS_RING_CNT   (         64UL)
#define MAX_DATA       (FD_SLOW_VARINT_MAX)
#define MAX_STREAM_UNI (    1UL << 20)
#define MAX_STREAMS    (FD_SLOW_STATIC_STREAMS_MAX)

union slow_sa {
  struct sockaddr    sa;
  struct sockaddr_in in;
};

struct __attribute__((aligned(128))) slow_signer {
  fd_sha512_t sha512[ 1 ];
  uchar       pub [ 32 ];
  uchar       priv[ 32 ];
};

struct fd_slow_udp {
  int                       is_server;
  int                       retry_on;
  int                       sock_fd;
  int                       inited;
  uint                      local_ip4;
  uint                      conn_cnt;
  uint                      hs_cnt;
  uint                      max_inf;
  ushort                    local_port;
  ushort                    pcap_id;
  long                      idle_ns;
  FILE *                    pcap;
  fd_slow_udp_stream_rx_fn  stream_rx_fn;
  void *                    stream_rx_ctx;
  fd_slow_udp_tx_fn         tx_fn;
  void *                    tx_ctx;
  fd_slow_udp_metrics_t     m;

  fd_slow_conn_t *          conn_pool;
  fd_slow_hs_t *            hs_pool;
  fd_slow_inflight_page_t * inf_pool;
  fd_wheel_timer_t *        timer_pool;
  fd_slow_cid_entry_t *     cid_tbl;
  void *                    odcid_mem;
  fd_slow_ip_guard_t *      ip_guard;
  fd_slow_qos_t *           qos;

  fd_slow_cid_map_t         cid_map;
  fd_slow_odcid_map_t *     odcid_map;
  fd_wheel_t                wheel;
  fd_chacha_rng_t           rng[ 1 ];
  fd_slow_tls_t             tls[ 1 ];
  fd_slow_retry_t           retry[ 1 ];
  struct slow_signer        signer;
};

static void *
zalloc_aligned( ulong align,
                ulong sz ) {
  void * p = NULL;
  if( posix_memalign( &p, fd_ulong_max( align, sizeof(void *) ), sz ? sz : 1UL ) != 0 ) return NULL;
  fd_memset( p, 0, sz );
  return p;
}

static void
slow_sign( void *        _ctx,
           uchar *       sig,
           uchar const * msg ) {
  struct slow_signer * s = (struct slow_signer *)_ctx;
  fd_ed25519_sign( sig, msg, 130UL, s->pub, s->priv, s->sha512 );
}

static void
pcap_udp( fd_slow_udp_t * ep,
          long            now,
          uint            sip,
          ushort          sp,
          uint            dip,
          ushort          dp,
          uchar const *   buf,
          ulong           sz ) {
  if( FD_LIKELY( !ep->pcap ) || sz > FD_SLOW_UDP_PAYLOAD_MAX ) return;
  uchar frame[ sizeof(fd_ip4_hdr_t) + sizeof(fd_udp_hdr_t) + FD_SLOW_UDP_PAYLOAD_MAX ];
  fd_ip4_hdr_t ip = {0};
  ip.verihl      = FD_IP4_VERIHL( 4U, 5U );
  ip.net_tot_len = fd_ushort_bswap( (ushort)(sizeof(ip) + sizeof(fd_udp_hdr_t) + sz) );
  ip.net_id      = fd_ushort_bswap( ep->pcap_id++ );
  ip.ttl         = 64U;
  ip.protocol    = FD_IP4_HDR_PROTOCOL_UDP;
  ip.saddr       = sip;
  ip.daddr       = dip;
  ip.check       = fd_ip4_hdr_check_fast( &ip );
  fd_udp_hdr_t udp = {
    .net_sport = fd_ushort_bswap( sp ),
    .net_dport = fd_ushort_bswap( dp ),
    .net_len   = fd_ushort_bswap( (ushort)(sizeof(udp) + sz) ),
    .check     = 0U
  };
  fd_memcpy( frame, &ip, sizeof(ip) );
  fd_memcpy( frame + sizeof(ip), &udp, sizeof(udp) );
  if( sz ) fd_memcpy( frame + sizeof(ip) + sizeof(udp), buf, sz );
  fd_pcapng_fwrite_pkt( now, frame, sizeof(ip) + sizeof(udp) + sz, ep->pcap );
}

static void
drain_keylog( fd_slow_udp_t * ep,
              fd_slow_hs_t *  hs ) {
  if( FD_LIKELY( !ep->pcap || !hs ) ) return;
  char  kbuf[ FD_SLOW_KEYLOG_FMT_MAX ];
  ulong ksz = fd_slow_hs_keylog_drain( hs, kbuf, sizeof(kbuf) );
  if( ksz ) {
    fd_pcapng_fwrite_tls_key_log( (uchar const *)kbuf, (uint)ksz, ep->pcap );
    fflush( ep->pcap );
  }
}

static void
emit_tx( fd_slow_udp_t * ep,
         uint            sip,
         ushort          sp,
         uint            dip,
         ushort          dp,
         uchar const *   buf,
         ulong           sz,
         long            now ) {
  if( !sz ) return;
  ep->m.pkt_tx_cnt++;
  ep->m.pkt_tx_bytes += sz;
  pcap_udp( ep, now, sip, sp, dip, dp, buf, sz );
  if( ep->tx_fn ) {
    ep->tx_fn( ep->tx_ctx, sip, sp, dip, dp, buf, sz );
    return;
  }
  if( ep->sock_fd >= 0 ) {
    union slow_sa dst = {0};
    dst.in.sin_family      = AF_INET;
    dst.in.sin_addr.s_addr = dip;
    dst.in.sin_port        = fd_ushort_bswap( dp );
    (void)sendto( ep->sock_fd, buf, sz, 0, &dst.sa, (socklen_t)sizeof(dst.in) );
  }
}

static void
sync_timers( fd_slow_udp_t *  ep,
             fd_slow_conn_t * c ) {
  if( c->state == FD_SLOW_CONN_STATE_INVALID ) {
    fd_slow_timer_disarm_all( &ep->wheel, c );
    return;
  }
  fd_slow_hs_t const * hs = c->hs_idx != FD_SLOW_IDX_NULL ? &ep->hs_pool[ c->hs_idx ] : NULL;
  fd_slow_timer_sync( &ep->wheel, c, hs, ep->inf_pool );
}

static void
release_hs( fd_slow_udp_t *  ep,
            fd_slow_conn_t * c ) {
  if( c->hs_idx == FD_SLOW_IDX_NULL ) return;
  uint           hidx = c->hs_idx;
  fd_slow_hs_t * hs   = &ep->hs_pool[ hidx ];
  drain_keylog( ep, hs );
  if( ep->is_server ) fd_slow_odcid_map_ele_remove( ep->odcid_map, &hs->odcid_key, NULL, ep->hs_pool );
  fd_slow_hs_fini( hs, ep->inf_pool, &c->cc );
  hs->conn_idx = FD_SLOW_IDX_NULL;
  c->hs_idx    = FD_SLOW_IDX_NULL;
  if( ep->is_server ) fd_slow_ip_guard_release( ep->ip_guard, hidx );
}

static void
finalize_conn( fd_slow_udp_t *  ep,
               fd_slow_conn_t * c,
               int              count_close ) {
  if( c->state == FD_SLOW_CONN_STATE_INVALID ) return;
  fd_slow_timer_disarm_all( &ep->wheel, c );
  release_hs( ep, c );
  fd_slow_cid_map_remove( &ep->cid_map, c->conn_idx, c->our_cid );
  if( count_close ) {
    ep->m.conn_closed_cnt++;
    if( ep->m.conn_active_cnt ) ep->m.conn_active_cnt--;
  }
  fd_slow_conn_fini( c, ep->inf_pool );
}

static void
close_conn( fd_slow_udp_t *  ep,
            fd_slow_conn_t * c,
            ulong            err,
            int              is_app,
            long             now ) {
  if( !c ||
      c->state == FD_SLOW_CONN_STATE_INVALID ||
      c->state >= FD_SLOW_CONN_STATE_CLOSING ) {
    return;
  }
  fd_slow_hs_t * hs = c->hs_idx != FD_SLOW_IDX_NULL ? &ep->hs_pool[ c->hs_idx ] : NULL;
  uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  ulong sz = fd_slow_tx_conn_close( c, hs, buf, sizeof(buf), err, 0UL, is_app, NULL );
  if( sz ) emit_tx( ep, c->self_ip4, c->self_port, c->peer_ip4, c->peer_port, buf, sz, now );
  fd_slow_conn_enter_closing( c, err, now );
  sync_timers( ep, c );
}

static void
tx_1rtt_ctrl( fd_slow_udp_t *  ep,
              fd_slow_conn_t * c,
              long             now ) {
  if( c->state != FD_SLOW_CONN_STATE_ACTIVE ) return;
  uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  ulong sz = fd_slow_tx_1rtt_ctrl( c, buf, sizeof(buf), ep->inf_pool, ep->max_inf, now, NULL );
  if( sz ) emit_tx( ep, c->self_ip4, c->self_port, c->peer_ip4, c->peer_port, buf, sz, now );
  if( fd_slow_conn_tx_exhausted( c ) ) close_conn( ep, c, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0, now );
}

static void
flush_hs_tx( fd_slow_udp_t *  ep,
             fd_slow_conn_t * c,
             long             now ) {
  if( c->hs_idx != FD_SLOW_IDX_NULL &&
      (c->state == FD_SLOW_CONN_STATE_HANDSHAKING || c->state == FD_SLOW_CONN_STATE_ACTIVE) ) {
    fd_slow_hs_t * hs = &ep->hs_pool[ c->hs_idx ];
    drain_keylog( ep, hs );
    uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
    ulong used = 0UL;
    for( uint i=0U; i<16U; i++ ) {
      ulong rem = FD_SLOW_MTU_MIN - used;
      ulong sz  = 0UL;
      if( rem >= FD_SLOW_HS_AMP_MIN_PKT_SZ ) {
        sz = fd_slow_hs_tx_pkt( c, hs, buf + used, rem, ep->inf_pool, ep->max_inf, now, NULL );
      }
      if( !sz ) {
        if( !used ) break;
        emit_tx( ep, c->self_ip4, c->self_port, c->peer_ip4, c->peer_port, buf, used, now );
        used = 0UL;
        sz = fd_slow_hs_tx_pkt( c, hs, buf, FD_SLOW_MTU_MIN, ep->inf_pool, ep->max_inf, now, NULL );
        if( !sz ) break;
      }
      used += sz;
      if( !c->is_server ) {
        emit_tx( ep, c->self_ip4, c->self_port, c->peer_ip4, c->peer_port, buf, used, now );
        used = 0UL;
      }
    }
    if( used ) {
      emit_tx( ep, c->self_ip4, c->self_port, c->peer_ip4, c->peer_port, buf, used, now );
    }
    if( fd_slow_hs_is_done( c, hs ) ) release_hs( ep, c );
  }
  if( c->state == FD_SLOW_CONN_STATE_ACTIVE && fd_slow_conn_ctrl_pending( c ) ) {
    tx_1rtt_ctrl( ep, c, now );
  }
  sync_timers( ep, c );
}

static void
on_hs_rx( fd_slow_udp_t *  ep,
          fd_slow_conn_t * c,
          int              rc,
          ulong            ec,
          long             now ) {
  if( rc == FD_SLOW_RX_OK )          flush_hs_tx( ep, c, now );
  else if( rc == FD_SLOW_RX_CLOSED ) sync_timers( ep, c );
  else if( rc == FD_SLOW_RX_ERR_PROTOCOL || rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
    ulong err = rc == FD_SLOW_RX_ERR_AEAD_LIMIT ? FD_SLOW_ERR_AEAD_LIMIT_REACHED
                                                : (ec ? ec : FD_SLOW_ERR_PROTOCOL_VIOLATION);
    close_conn( ep, c, err, 0, now );
  }
}

static fd_slow_conn_t *
alloc_conn( fd_slow_udp_t * ep,
            uint            sip,
            ushort          sp,
            uint            dip,
            ushort          dp,
            int             is_srv,
            long            now ) {
  for( uint i=0U; i<ep->conn_cnt; i++ ) {
    fd_slow_conn_t * c = &ep->conn_pool[ i ];
    if( c->state != FD_SLOW_CONN_STATE_INVALID ) continue;
    ulong our_cid = 0UL;
    if( fd_slow_cid_map_alloc( &ep->cid_map, ep->rng, i, &our_cid ) < 0 ) return NULL;
    fd_slow_conn_cfg_t cfg = {
      .is_server              = is_srv,
      .rx_max_data            = MAX_DATA,
      .rx_max_stream_data_uni = MAX_STREAM_UNI,
      .rx_max_streams_uni     = MAX_STREAMS,
      .rx_max_dgram_sz        = 0UL,
      .idle_timeout_ns        = ep->idle_ns,
      .hs_ttl_ns              = HS_TTL_NS,
    };
    fd_slow_conn_init( c, our_cid, sip, sp, dip, dp, &cfg, now );
    return c;
  }
  return NULL;
}

static void
rx_1rtt( fd_slow_udp_t * ep,
         uint            sip,
         ushort          sp,
         uchar const *   buf,
         ulong           sz,
         long            now ) {
  if( sz < 1UL + FD_SLOW_CID_SZ + 1UL + FD_SLOW_TAG_SZ || sz > FD_SLOW_UDP_PAYLOAD_MAX ) return;
  ulong            dcid = FD_LOAD( ulong, buf + 1UL );
  fd_slow_conn_t * c    = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, dcid );
  if( !c || c->peer_ip4 != sip || c->peer_port != sp ) return;

  uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
  fd_memcpy( work, buf, sz );
  fd_slow_rx_pkt_t rx_pkt;
  fd_slow_rx_err_t err = {0};
  int rc = fd_slow_conn_rx_1rtt( c, work, sz, now, &rx_pkt, &err );
  if( rc < 0 ) {
    if( rc == FD_SLOW_RX_ERR_KEY_UPDATE || rc == FD_SLOW_RX_ERR_AEAD_LIMIT || rc == FD_SLOW_RX_ERR_PROTOCOL ) {
      close_conn( ep, c, err.code ? err.code : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
    }
    return;
  }
  fd_slow_frame_iter_t it;
  fd_slow_frame_t      f;
  fd_slow_frame_iter_init( &it, rx_pkt.payload, rx_pkt.payload_sz, FD_SLOW_ENC_APP, 0U );
  int fr   = 0;
  int ae   = 0;
  int skip = 0;
  while( (fr = fd_slow_frame_iter_next( &it, &f )) > 0 ) {
    if( fd_slow_frame_is_ack_eliciting( f.type ) ) ae = 1;
    if( f.type == FD_SLOW_FRAME_STREAM ) {
      int peer_init = (int)(f.stream.stream_id & 1UL) == (int)!c->is_server;
      if( !(f.stream.stream_id & 2UL) ) {
        close_conn( ep, c, FD_SLOW_ERR_STREAM_LIMIT_ERROR, 0, now );
        return;
      }
      if( !peer_init ) {
        close_conn( ep, c, FD_SLOW_ERR_STREAM_STATE_ERROR, 0, now );
        return;
      }
      if( (f.stream.stream_id >> 2) >= c->rx_max_streams_uni ) {
        close_conn( ep, c, FD_SLOW_ERR_STREAM_LIMIT_ERROR, 0, now );
        return;
      }
      if( f.stream.off > c->rx_init_max_stream_data_uni ||
          f.stream.sz  > c->rx_init_max_stream_data_uni - f.stream.off ) {
        close_conn( ep, c, FD_SLOW_ERR_FLOW_CONTROL_ERROR, 0, now );
        return;
      }
      ep->m.stream_rx_cnt++;
      ep->m.stream_rx_bytes += f.stream.sz;
      if( ep->stream_rx_fn ) {
        ep->stream_rx_fn( ep->stream_rx_ctx, c->conn_idx, f.stream.stream_id,
                          f.stream.off, f.stream.data, f.stream.sz, (int)f.stream.fin );
      }
    } else if( f.type == FD_SLOW_FRAME_ACK ) {
      if( fd_slow_conn_on_ack( c, &f.ack, ep->inf_pool, now ) < 0 ) {
        close_conn( ep, c, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
        return;
      }
      (void)fd_slow_conn_detect_loss( c, ep->inf_pool, now );
    } else {
      int  fskip = 0;
      uint ferr  = fd_slow_conn_rx_ctrl_frame( c, &f, now, &fskip );
      if( ferr != FD_SLOW_ERR_NO_ERROR ) {
        close_conn( ep, c, ferr, 0, now );
        return;
      }
      if( fskip ) skip = 1;
    }
  }
  if( fr < 0 || it.err ) {
    close_conn( ep, c, it.err ? it.err : FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
    return;
  }
  if( c->state == FD_SLOW_CONN_STATE_DRAINING ) {
    sync_timers( ep, c );
    return;
  }
  if( !skip ) fd_slow_conn_rx_ack_record( c, rx_pkt.pn, now, ae, ACK_DELAY_NS );
  if( !c->is_server && c->hs_confirmed && c->hs_idx != FD_SLOW_IDX_NULL ) {
    release_hs( ep, c );
  }
  if( fd_slow_conn_ctrl_pending( c ) ) {
    tx_1rtt_ctrl( ep, c, now );
  }
  sync_timers( ep, c );
}

static void
process_lh( fd_slow_udp_t * ep,
            uint            sip,
            ushort          sp,
            uint            dip,
            ushort          dp,
            uchar const *   dg,
            ulong           dg_sz,
            long            now ) {
  int   retry_sent   = 0;
  ulong dgram_credit = dg_sz;
  fd_slow_coalesce_t cit;
  fd_slow_coalesce_init( &cit, dg, dg_sz, FD_SLOW_CID_SZ );
  ulong pkt_off = 0UL;
  ulong pkt_sz  = 0UL;
  uint  ptype   = 0U;

  while( fd_slow_coalesce_next( &cit, &pkt_off, &pkt_sz, &ptype ) > 0 ) {
    uchar const * pkt = dg + pkt_off;
    if( ptype == FD_SLOW_PKT_ONE_RTT ) {
      rx_1rtt( ep, sip, sp, pkt, pkt_sz, now );
      break;
    }
    if( ptype == FD_SLOW_PKT_RETRY ) {
      fd_slow_long_pkt_t rp;
      if( ep->is_server ||
          !fd_slow_parse_retry( &rp, pkt, pkt_sz ) ||
          rp.dcid.len != FD_SLOW_CID_SZ ) {
        continue;
      }
      ulong            dcid = FD_LOAD( ulong, rp.dcid.buf );
      fd_slow_conn_t * c    = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, dcid );
      if( !c || c->hs_idx == FD_SLOW_IDX_NULL || c->peer_ip4 != sip || c->peer_port != sp ) {
        continue;
      }
      int rrc = fd_slow_hs_rx_client_retry( c, &ep->hs_pool[ c->hs_idx ], pkt, pkt_sz,
                                            ep->inf_pool );
      if( rrc == 0 ) {
        ep->m.conn_retry_cnt++;
        flush_hs_tx( ep, c, now );
      } else if( rrc < 0 ) {
        ep->m.conn_err_retry_fail_cnt++;
      }
      continue;
    }
    if( ptype == FD_SLOW_PKT_INITIAL ) {
      fd_slow_long_pkt_t ipkt;
      if( !fd_slow_parse_initial( &ipkt, pkt, pkt_sz ) || pkt_sz > FD_SLOW_UDP_PAYLOAD_MAX ) {
        continue;
      }
      fd_slow_conn_t * c = NULL;
      if( ipkt.dcid.len == FD_SLOW_CID_SZ ) {
        ulong dcid = FD_LOAD( ulong, ipkt.dcid.buf );
        c = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, dcid );
      }
      if( !c && ep->is_server ) {
        fd_slow_odcid_key_t key = fd_slow_odcid_key( sip, sp, ipkt.dcid.buf, ipkt.dcid.len );
        fd_slow_hs_t *      hs  = fd_slow_odcid_map_ele_query( ep->odcid_map, &key, NULL, ep->hs_pool );
        if( hs ) c = &ep->conn_pool[ hs->conn_idx ];
      }
      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
      fd_memcpy( work, pkt, pkt_sz );
      fd_slow_rx_err_t err = {0};
      if( c ) {
        if( c->peer_ip4 != sip || c->peer_port != sp || c->hs_idx == FD_SLOW_IDX_NULL ) continue;
        int rc = fd_slow_hs_rx_initial( c, &ep->hs_pool[ c->hs_idx ], &ipkt, work,
                                        &dgram_credit, ep->inf_pool, now, &err );
        on_hs_rx( ep, c, rc, err.code, now );
        continue;
      }
      if( !ep->is_server || dg_sz < FD_SLOW_MTU_MIN ) continue;

      int           aval      = 0;
      fd_slow_cid_t tok_odcid = {0};
      uchar const * retry_tok = NULL;
      if( ipkt.token_len > 0U ) {
        if( ipkt.dcid.len != FD_SLOW_CID_SZ ) {
          ep->m.conn_err_retry_fail_cnt++;
          return;
        }
        fd_slow_retry_bind_t bind = {
          .ip4   = sip,
          .port  = sp,
          .rscid = FD_LOAD( ulong, ipkt.dcid.buf ),
        };
        int trc = fd_slow_retry_token_check( ep->retry, pkt + ipkt.token_off, ipkt.token_len,
                                             &bind, now, RETRY_TTL_NS, &tok_odcid );
        if( trc == FD_SLOW_RETRY_OK ) {
          aval      = 1;
          retry_tok = pkt + ipkt.token_off;
        } else {
          ep->m.conn_err_retry_fail_cnt++;
          return;
        }
      } else if( ep->retry_on ) {
        if( !retry_sent ) {
          ulong rscid = fd_chacha_rng_ulong( ep->rng );
          if( !rscid ) rscid = 1UL;
          uchar rscid_b[ FD_SLOW_CID_SZ ];
          FD_STORE( ulong, rscid_b, rscid );
          fd_slow_retry_bind_t bind = { .ip4 = sip, .port = sp, .rscid = rscid };
          uchar tok[ FD_SLOW_RETRY_TOKEN_SZ ];
          ulong tsz = fd_slow_retry_token_mint( ep->retry, tok, &bind,
                                                ipkt.dcid.buf, ipkt.dcid.len,
                                                now, RETRY_TTL_NS );
          uchar rb[ 512 ];
          ulong rs = tsz ? fd_slow_enc_retry_pkt( rb, sizeof(rb), &ipkt,
                                                  rscid_b, FD_SLOW_CID_SZ, tok, tsz ) : 0UL;
          if( rs ) {
            emit_tx( ep, dip, dp, sip, sp, rb, rs, now );
            ep->m.conn_retry_cnt++;
            retry_sent = 1;
          }
        }
        return;
      }
      uint hs_victim = FD_SLOW_IP_GUARD_IDX_NULL;
      if( fd_slow_ip_guard_evict_victim( ep->ip_guard, sip, aval, now, &hs_victim ) < 0 ) {
        ep->m.hs_err_alloc_fail_cnt++;
        continue;
      }
      fd_slow_rx_pkt_t rx_pkt;
      if( !fd_slow_hs_server_trial_initial( &ipkt, work, &rx_pkt ) ) continue;
      if( hs_victim != FD_SLOW_IP_GUARD_IDX_NULL &&
          ep->hs_pool[ hs_victim ].conn_idx < ep->conn_cnt ) {
        finalize_conn( ep, &ep->conn_pool[ ep->hs_pool[ hs_victim ].conn_idx ], 1 );
      }
      uint hidx = FD_SLOW_IP_GUARD_IDX_NULL;
      if( fd_slow_ip_guard_admit( ep->ip_guard, sip, aval, now, &hidx, NULL ) < 0 ) {
        ep->m.hs_err_alloc_fail_cnt++;
        continue;
      }
      c = alloc_conn( ep, sip, sp, dip, dp, 1, now );
      if( !c ) {
        fd_slow_ip_guard_release( ep->ip_guard, hidx );
        ep->m.hs_err_alloc_fail_cnt++;
        continue;
      }
      fd_slow_hs_t * hs = &ep->hs_pool[ hidx ];
      if( fd_slow_hs_server_init( c, hs, ep->tls, &ipkt,
                                  aval ? &tok_odcid : NULL,
                                  dg_sz, ACK_DELAY_NS, now ) < 0 ) {
        fd_slow_hs_fini( hs, ep->inf_pool, &c->cc );
        hs->conn_idx = FD_SLOW_IDX_NULL;
        fd_slow_ip_guard_release( ep->ip_guard, hidx );
        finalize_conn( ep, c, 0 );
        ep->m.hs_err_alloc_fail_cnt++;
        continue;
      }
      c->hs_idx = hidx;
      fd_slow_odcid_map_ele_insert( ep->odcid_map, hs, ep->hs_pool );
      if( retry_tok ) fd_slow_retry_token_commit( ep->retry, retry_tok );
      ep->m.conn_created_cnt++;
      ep->m.conn_active_cnt++;
      ep->m.hs_created_cnt++;
      dgram_credit = 0UL;
      int rc = fd_slow_hs_rx_frames( c, hs, FD_SLOW_ENC_INITIAL, &rx_pkt,
                                     ep->inf_pool, now, &err );
      on_hs_rx( ep, c, rc, err.code, now );
    } else if( ptype == FD_SLOW_PKT_HANDSHAKE ) {
      fd_slow_long_pkt_t hpkt;
      if( !fd_slow_parse_handshake( &hpkt, pkt, pkt_sz ) ||
          hpkt.dcid.len != FD_SLOW_CID_SZ ||
          pkt_sz > FD_SLOW_UDP_PAYLOAD_MAX ) {
        continue;
      }
      ulong            dcid = FD_LOAD( ulong, hpkt.dcid.buf );
      fd_slow_conn_t * c    = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, dcid );
      if( !c || c->hs_idx == FD_SLOW_IDX_NULL || c->peer_ip4 != sip || c->peer_port != sp ) {
        continue;
      }
      fd_slow_hs_t * hs      = &ep->hs_pool[ c->hs_idx ];
      int            was_val = (int)hs->addr_validated;
      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
      fd_memcpy( work, pkt, pkt_sz );
      fd_slow_rx_err_t err = {0};
      int rc = fd_slow_hs_rx_handshake( c, hs, &hpkt, work, ep->inf_pool, now, &err );
      if( ep->is_server && !was_val && hs->addr_validated ) {
        fd_slow_ip_guard_mark_verified( ep->ip_guard, c->hs_idx, now );
      }
      on_hs_rx( ep, c, rc, err.code, now );
    }
  }
}

fd_slow_udp_t *
fd_slow_udp_create( fd_slow_udp_cfg_t const * cfg,
                    long                      now ) {
  if( !cfg ) return NULL;
  fd_slow_udp_t * ep = (fd_slow_udp_t *)zalloc_aligned( alignof(fd_slow_udp_t), sizeof(*ep) );
  if( !ep ) return NULL;
  ep->sock_fd       = -1;
  ep->is_server     = cfg->role == FD_SLOW_UDP_ROLE_SERVER;
  ep->retry_on      = cfg->retry != 0;
  ep->conn_cnt      = cfg->conn_cnt          ? cfg->conn_cnt          : 16U;
  ep->hs_cnt        = cfg->handshake_cnt     ? cfg->handshake_cnt     : 16U;
  uint inf_pages    = cfg->inflight_page_cnt ? cfg->inflight_page_cnt : 256U;
  ep->max_inf       = fd_uint_min( inf_pages, 128U );
  ep->idle_ns       = cfg->idle_timeout_ns > 0L ? cfg->idle_timeout_ns : 10000000000L;
  ep->stream_rx_fn  = cfg->stream_rx_fn;
  ep->stream_rx_ctx = cfg->stream_rx_ctx;
  ep->tx_fn         = cfg->tx_fn;
  ep->tx_ctx        = cfg->tx_ctx;
  ep->local_ip4     = cfg->bind_ip4 ? cfg->bind_ip4 : FD_IP4_ADDR( 127, 0, 0, 1 );
  ep->local_port    = cfg->bind_port;

  if( !ep->tx_fn ) {
    int fd = socket( AF_INET, SOCK_DGRAM, IPPROTO_UDP );
    int fl = fd >= 0 ? fcntl( fd, F_GETFL, 0 ) : -1;
    union slow_sa sa = {0};
    sa.in.sin_family      = AF_INET;
    sa.in.sin_addr.s_addr = ep->local_ip4;
    sa.in.sin_port        = fd_ushort_bswap( ep->local_port );
    socklen_t slen = (socklen_t)sizeof(sa.in);
    if( fd < 0 || fl < 0 || fcntl( fd, F_SETFL, fl | O_NONBLOCK ) < 0 ||
        bind( fd, &sa.sa, slen ) < 0 || getsockname( fd, &sa.sa, &slen ) < 0 ) {
      if( fd >= 0 ) close( fd );
      free( ep );
      return NULL;
    }
    ep->sock_fd    = fd;
    ep->local_ip4  = sa.in.sin_addr.s_addr;
    ep->local_port = fd_ushort_bswap( sa.in.sin_port );
  }
  if( cfg->pcap_path && cfg->pcap_path[ 0 ] ) {
    ep->pcap = fopen( cfg->pcap_path, "wb" );
    if( ep->pcap ) {
      fd_pcapng_shb_opts_t shb = {0};
      fd_pcapng_shb_defaults( &shb );
      fd_pcapng_fwrite_shb( &shb, ep->pcap );
      fd_pcapng_idb_opts_t idb = {0};
      idb.tsresol = FD_PCAPNG_TSRESOL_NS;
      fd_pcapng_fwrite_idb( FD_PCAPNG_LINKTYPE_RAW, &idb, ep->pcap );
      fflush( ep->pcap );
    }
  }

  uint  cid_cnt   = (uint)fd_ulong_pow2_up( fd_ulong_max( (ulong)ep->conn_cnt * 2UL, 8UL ) );
  ulong od_chains = fd_slow_odcid_map_chain_cnt_est( ep->hs_cnt );
  ulong conn_sz   = (ulong)ep->conn_cnt * sizeof(fd_slow_conn_t);
  ulong hs_sz     = (ulong)ep->hs_cnt * sizeof(fd_slow_hs_t);
  ulong timer_sz  = (ulong)ep->conn_cnt * FD_SLOW_TIMER_PER_CONN * sizeof(fd_wheel_timer_t);
  ulong cid_sz    = (ulong)cid_cnt * sizeof(fd_slow_cid_entry_t);

  ep->conn_pool  = (fd_slow_conn_t *)zalloc_aligned( alignof(fd_slow_conn_t), conn_sz );
  ep->hs_pool    = (fd_slow_hs_t *)zalloc_aligned( alignof(fd_slow_hs_t), hs_sz );
  void * inf_m   = zalloc_aligned( fd_slow_inflight_pool_align(),
                                   fd_slow_inflight_pool_footprint( inf_pages ) );
  ep->timer_pool = (fd_wheel_timer_t *)zalloc_aligned( alignof(fd_wheel_timer_t), timer_sz );
  ep->cid_tbl    = (fd_slow_cid_entry_t *)zalloc_aligned( alignof(fd_slow_cid_entry_t), cid_sz );
  ep->odcid_mem  = zalloc_aligned( fd_slow_odcid_map_align(),
                                   fd_slow_odcid_map_footprint( od_chains ) );
  void * ipg_m   = zalloc_aligned( fd_slow_ip_guard_align(),
                                   fd_slow_ip_guard_footprint( ep->hs_cnt ) );
  void * qos_m   = zalloc_aligned( fd_slow_qos_align(),
                                   fd_slow_qos_footprint( QOS_RING_CNT, QOS_RING_CNT ) );
  if( !ep->conn_pool || !ep->hs_pool || !inf_m || !ep->timer_pool ||
      !ep->cid_tbl || !ep->odcid_mem || !ipg_m || !qos_m ) {
    free( inf_m );
    free( ipg_m );
    free( qos_m );
    fd_slow_udp_destroy( ep );
    return NULL;
  }

  ulong s = cfg->seed ? cfg->seed : 0x172046447c516741UL;
  uchar seed32[ 32 ];
  for( ulong i=0UL; i<4UL; i++ ) {
    s = fd_ulong_hash( s + i );
    FD_STORE( ulong, seed32 + i*8UL, s );
  }
  fd_chacha_rng_join( fd_chacha_rng_new( ep->rng, FD_CHACHA_RNG_MODE_SHIFT ) );
  fd_chacha_rng_init( ep->rng, seed32, FD_CHACHA_RNG_ALGO_CHACHA20 );

  fd_sha512_join( fd_sha512_new( ep->signer.sha512 ) );
  for( ulong i=0UL; i<32UL; i++ ) ep->signer.priv[ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
  fd_ed25519_public_from_private( ep->signer.pub, ep->signer.priv, ep->signer.sha512 );

  uchar alpn[ 32 ];
  char const * alpn_str = cfg->alpn ? cfg->alpn : "solana-tpu";
  ulong        alpn_sz  = fd_slow_alpn_from_cstr( alpn, sizeof(alpn), alpn_str );
  fd_slow_tls_cfg_t tcfg = {
    .rng            = ep->rng,
    .signer         = { &ep->signer, slow_sign },
    .alpn           = alpn,
    .alpn_sz        = alpn_sz,
    .has_cert       = 1U,
    .keylog_enabled = ep->pcap ? 1U : 0U
  };
  fd_memcpy( tcfg.cert_public_key, ep->signer.pub, 32UL );
  if( FD_UNLIKELY( !fd_slow_tls_init( ep->tls, &tcfg ) ) ) {
    free( inf_m );
    free( ipg_m );
    free( qos_m );
    fd_slow_udp_destroy( ep );
    return NULL;
  }

  fd_slow_retry_secret_t rsec;
  fd_slow_retry_secret_gen( &rsec, ep->rng );
  fd_slow_retry_init( ep->retry, &rsec, now );
  fd_memzero_explicit( &rsec, sizeof(rsec) );

  fd_wheel_init( &ep->wheel, ep->timer_pool, now );
  ep->inf_pool = fd_slow_inflight_pool_join( fd_slow_inflight_pool_new( inf_m, inf_pages ) );
  fd_slow_cid_map_init( &ep->cid_map, ep->cid_tbl, cid_cnt );
  ep->odcid_map = fd_slow_odcid_map_join(
      fd_slow_odcid_map_new( ep->odcid_mem, od_chains, fd_chacha_rng_ulong( ep->rng ) ) );
  fd_slow_ip_guard_cfg_t icfg = fd_slow_ip_guard_cfg_default( ep->hs_cnt );
  icfg.max_hs_per_ip = ep->hs_cnt;
  ep->ip_guard = fd_slow_ip_guard_new( ipg_m, &icfg,
                                       fd_chacha_rng_ulong( ep->rng ),
                                       fd_chacha_rng_ulong( ep->rng ) );
  ep->qos = fd_slow_qos_new( qos_m, QOS_RING_CNT, QOS_RING_CNT, ep->is_server );
  for( uint i=0U; i<ep->conn_cnt; i++ ) {
    ep->conn_pool[ i ].conn_idx = i;
    ep->conn_pool[ i ].hs_idx   = FD_SLOW_IDX_NULL;
  }
  for( uint i=0U; i<ep->hs_cnt; i++ ) {
    ep->hs_pool[ i ].conn_idx = FD_SLOW_IDX_NULL;
  }
  ep->inited = 1;
  return ep;
}

void
fd_slow_udp_destroy( fd_slow_udp_t * ep ) {
  if( !ep ) return;
  if( ep->inited ) {
    for( uint i=0U; i<ep->conn_cnt; i++ ) finalize_conn( ep, &ep->conn_pool[ i ], 1 );
    fd_wheel_fini( &ep->wheel );
    if( ep->odcid_map ) fd_slow_odcid_map_delete( fd_slow_odcid_map_leave( ep->odcid_map ) );
    fd_slow_retry_fini( ep->retry );
    fd_slow_tls_fini( ep->tls );
    fd_chacha_rng_delete( fd_chacha_rng_leave( ep->rng ) );
    fd_memzero_explicit( ep->signer.priv, sizeof(ep->signer.priv) );
    free( fd_slow_inflight_pool_delete( fd_slow_inflight_pool_leave( ep->inf_pool ) ) );
    free( fd_slow_ip_guard_delete( ep->ip_guard ) );
    free( fd_slow_qos_delete( ep->qos ) );
  }
  free( ep->conn_pool );
  free( ep->hs_pool );
  free( ep->timer_pool );
  free( ep->cid_tbl );
  free( ep->odcid_mem );
  if( ep->sock_fd >= 0 ) close( ep->sock_fd );
  if( ep->pcap ) {
    fflush( ep->pcap );
    fclose( ep->pcap );
  }
  free( ep );
}

ushort
fd_slow_udp_local_port( fd_slow_udp_t const * ep ) {
  return ep ? ep->local_port : 0U;
}

uint
fd_slow_udp_local_ip4( fd_slow_udp_t const * ep ) {
  return ep ? ep->local_ip4 : 0U;
}

void
fd_slow_udp_identity_pubkey( fd_slow_udp_t const * ep,
                             uchar                 out_pubkey[ 32 ] ) {
  if( ep && out_pubkey ) fd_memcpy( out_pubkey, ep->signer.pub, 32UL );
}

void
fd_slow_udp_metrics( fd_slow_udp_t const *   ep,
                     fd_slow_udp_metrics_t * out ) {
  if( ep && out ) *out = ep->m;
}

uint
fd_slow_udp_conn_state( fd_slow_udp_t const * ep,
                        uint                  conn_idx ) {
  if( !ep || conn_idx >= ep->conn_cnt ) return FD_SLOW_UDP_CONN_INVALID;
  return (uint)ep->conn_pool[ conn_idx ].state;
}

void
fd_slow_udp_close_conn( fd_slow_udp_t * ep,
                        uint            conn_idx,
                        ulong           err_code,
                        int             is_app,
                        long            now ) {
  if( !ep || conn_idx >= ep->conn_cnt ) return;
  close_conn( ep, &ep->conn_pool[ conn_idx ], err_code, is_app, now );
}

static void
drain_lh( fd_slow_udp_t * ep,
          long            now ) {
  for( ulong d=0UL; d<64UL; d++ ) {
    fd_slow_qos_slot_t const * sl = ep->is_server
                                  ? fd_slow_qos_peek_lh( ep->qos )
                                  : fd_slow_qos_peek_tier( ep->qos, FD_SLOW_QOS_TIER_INITIAL );
    if( !sl && !ep->is_server ) sl = fd_slow_qos_peek_tier( ep->qos, FD_SLOW_QOS_TIER_HANDSHAKE );
    if( !sl ) break;
    uint   sip  = sl->src_ip4;
    uint   dip  = sl->dst_ip4;
    uint   tier = (uint)sl->tier;
    ushort sp   = sl->src_port;
    ushort dp   = sl->dst_port;
    ulong  sz   = fd_ulong_min( (ulong)sl->sz, FD_SLOW_UDP_PAYLOAD_MAX );
    uchar  tmp[ FD_SLOW_UDP_PAYLOAD_MAX ];
    fd_memcpy( tmp, sl->buf, sz );
    fd_slow_qos_consume_lh( ep->qos, tier );
    process_lh( ep, sip, sp, dip, dp, tmp, sz, now );
  }
}

void
fd_slow_udp_rx_pkt( fd_slow_udp_t * ep,
                    uint            src_ip4,
                    ushort          src_port,
                    uint            dst_ip4,
                    ushort          dst_port,
                    uchar const *   buf,
                    ulong           sz,
                    long            now ) {
  if( !ep || !buf || !sz ) return;
  ep->m.pkt_rx_cnt++;
  ep->m.pkt_rx_bytes += sz;
  pcap_udp( ep, now, src_ip4, src_port, dst_ip4, dst_port, buf, sz );
  if( fd_slow_qos_ingest( ep->qos, src_ip4, src_port, dst_ip4, dst_port,
                          buf, sz, now ) == FD_SLOW_QOS_TIER_1RTT ) {
    if( FD_UNLIKELY( fd_slow_qos_has_pending_lh( ep->qos ) ) ) drain_lh( ep, now );
    rx_1rtt( ep, src_ip4, src_port, buf, sz, now );
  }
}

void
fd_slow_udp_service( fd_slow_udp_t * ep,
                     long            now ) {
  if( !ep ) return;
  if( ep->sock_fd >= 0 ) {
    uchar rx[ FD_SLOW_UDP_PAYLOAD_MAX ];
    for( uint i=0U; i<64U; i++ ) {
      union slow_sa peer;
      socklen_t     sl = (socklen_t)sizeof(peer.in);
      long n = (long)recvfrom( ep->sock_fd, rx, sizeof(rx), 0, &peer.sa, &sl );
      if( n <= 0L ) break;
      fd_slow_udp_rx_pkt( ep, peer.in.sin_addr.s_addr, fd_ushort_bswap( peer.in.sin_port ),
                          ep->local_ip4, ep->local_port, rx, (ulong)n, now );
    }
  }
  drain_lh( ep, now );
  fd_wheel_timer_t * t;
  for( uint f=0U; f<64U && (t = fd_wheel_pop_expired( &ep->wheel, now )) != NULL; f++ ) {
    uint ci = fd_slow_timer_conn_idx( &ep->wheel, t );
    if( ci >= ep->conn_cnt ) continue;
    fd_slow_conn_t * c = &ep->conn_pool[ ci ];
    uint k = fd_slow_timer_fired( &ep->wheel, c, t );
    if( c->state == FD_SLOW_CONN_STATE_INVALID ) continue;
    if( k == FD_SLOW_TIMER_EXPIRE ) {
      if( now >= c->expire_deadline ) {
        finalize_conn( ep, c, 1 );
      } else {
        if( fd_slow_conn_on_keepalive( c, now ) ) tx_1rtt_ctrl( ep, c, now );
        sync_timers( ep, c );
      }
    } else if( k == FD_SLOW_TIMER_ACK ) {
      if( c->state == FD_SLOW_CONN_STATE_ACTIVE && c->ack_rx.ack_needed != FD_SLOW_ACK_NONE ) {
        tx_1rtt_ctrl( ep, c, now );
      }
      sync_timers( ep, c );
    } else {
      fd_slow_hs_t * hs = c->hs_idx != FD_SLOW_IDX_NULL ? &ep->hs_pool[ c->hs_idx ] : NULL;
      (void)fd_slow_conn_on_pto( c, hs, ep->inf_pool, now );
      flush_hs_tx( ep, c, now );
    }
  }
}

uint
fd_slow_udp_connect( fd_slow_udp_t * ep,
                     uint            peer_ip4,
                     ushort          peer_port,
                     long            now ) {
  if( !ep || ep->is_server ) return FD_SLOW_UDP_IDX_NULL;
  uint hidx = FD_SLOW_IDX_NULL;
  for( uint i=0U; i<ep->hs_cnt; i++ ) {
    if( ep->hs_pool[ i ].conn_idx == FD_SLOW_IDX_NULL ) {
      hidx = i;
      break;
    }
  }
  if( hidx == FD_SLOW_IDX_NULL ) return FD_SLOW_UDP_IDX_NULL;
  fd_slow_conn_t * c = alloc_conn( ep, peer_ip4, peer_port,
                                   ep->local_ip4, ep->local_port, 0, now );
  if( !c ) return FD_SLOW_UDP_IDX_NULL;
  uchar odcid[ FD_SLOW_CID_SZ ];
  for( ulong i=0UL; i<FD_SLOW_CID_SZ; i++ ) odcid[ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
  if( fd_slow_hs_client_init( c, &ep->hs_pool[ hidx ], ep->tls,
                              odcid, NULL, ACK_DELAY_NS, now ) < 0 ) {
    fd_slow_hs_fini( &ep->hs_pool[ hidx ], ep->inf_pool, &c->cc );
    ep->hs_pool[ hidx ].conn_idx = FD_SLOW_IDX_NULL;
    finalize_conn( ep, c, 0 );
    return FD_SLOW_UDP_IDX_NULL;
  }
  c->hs_idx = hidx;
  ep->m.conn_created_cnt++;
  ep->m.conn_active_cnt++;
  ep->m.hs_created_cnt++;
  flush_hs_tx( ep, c, now );
  return c->conn_idx;
}

int
fd_slow_udp_send_uni_stream( fd_slow_udp_t * ep,
                             uint            conn_idx,
                             uchar const *   data,
                             ulong           data_sz,
                             int             fin,
                             long            now ) {
  if( !ep || conn_idx >= ep->conn_cnt || (data_sz && !data) ) return -1;
  fd_slow_conn_t * c = &ep->conn_pool[ conn_idx ];
  if( c->state != FD_SLOW_CONN_STATE_ACTIVE ) return -2;
  ulong sid = c->tx_next_uni_stream_id;
  if( (sid >> 2) >= c->tx_max_streams_uni || data_sz > c->tx_init_max_stream_data_uni ||
      c->tx_data_sent > c->tx_max_data || data_sz > c->tx_max_data - c->tx_data_sent ) {
    return -3;
  }
  if( !fd_slow_cc_can_send( &c->cc, data_sz + 64UL ) ) return -4;

  ulong pn = c->tx_pktnum;
  fd_slow_inflight_t * ele = fd_slow_inflight_insert( &c->inflight, ep->inf_pool,
                                                      &c->inflight_page_cnt, ep->max_inf,
                                                      pn, now, 0U,
                                                      FD_SLOW_INFLIGHT_TYPE_STREAM );
  if( !ele ) return -5;
  uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  fd_slow_tx_pkt_t pkt;
  ulong max_pkt = fd_ulong_min( c->peer_max_udp_payload, FD_SLOW_UDP_PAYLOAD_MAX );
  ulong pkt_sz  = 0UL;
  if( fd_slow_tx_1rtt_begin( &pkt, buf, max_pkt, c ) &&
      fd_slow_tx_pkt_stream( &pkt, sid, 0UL, data, data_sz, fin, 0 ) ) {
    pkt_sz = fd_slow_tx_1rtt_finish( &pkt, c, 0, now );
  }
  if( !pkt_sz ) {
    fd_slow_inflight_remove( &c->inflight, ep->inf_pool, &c->inflight_page_cnt, pn, pn + 1UL );
    return -6;
  }
  ele->pkt_bytes = (ushort)pkt_sz;
  c->tx_next_uni_stream_id += 4UL;
  c->tx_data_sent          += data_sz;
  fd_slow_cc_on_sent( &c->cc, pkt_sz );
  emit_tx( ep, c->self_ip4, c->self_port, c->peer_ip4, c->peer_port, buf, pkt_sz, now );
  sync_timers( ep, c );
  return 0;
}
