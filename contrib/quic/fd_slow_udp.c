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
#include <firedancer/waltz/slow/fd_slow_tx.h>
#include <firedancer/waltz/slow/fd_wheel.h>

FD_STATIC_ASSERT( FD_SLOW_UDP_CONN_INVALID     == FD_SLOW_CONN_STATE_INVALID,     state );
FD_STATIC_ASSERT( FD_SLOW_UDP_CONN_HANDSHAKING == FD_SLOW_CONN_STATE_HANDSHAKING, state );
FD_STATIC_ASSERT( FD_SLOW_UDP_CONN_ACTIVE      == FD_SLOW_CONN_STATE_ACTIVE,      state );
FD_STATIC_ASSERT( FD_SLOW_UDP_CONN_CLOSING     == FD_SLOW_CONN_STATE_CLOSING,     state );
FD_STATIC_ASSERT( FD_SLOW_UDP_CONN_DRAINING    == FD_SLOW_CONN_STATE_DRAINING,    state );
FD_STATIC_ASSERT( FD_SLOW_UDP_CONN_DEAD        == FD_SLOW_CONN_STATE_DEAD,        state );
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
  fd_slow_odcid_map_t       odcid_map;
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
drain_keylog( fd_slow_udp_t *        ep,
              fd_slow_conn_t const * c,
              fd_slow_hs_t *         hs ) {
  if( FD_LIKELY( !ep->pcap || !hs ) ) return;
  char  kbuf[ FD_SLOW_KEYLOG_FMT_MAX ];
  ulong ksz = fd_slow_hs_keylog_drain( c, hs, kbuf, sizeof(kbuf) );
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
arm_timer( fd_slow_udp_t *  ep,
           fd_slow_conn_t * c,
           uint             kind,
           long             dl ) {
  fd_wheel_timer_t * t = &ep->timer_pool[ (ulong)c->conn_idx * FD_SLOW_TIMER_PER_CONN + kind ];
  uint armed = kind == FD_SLOW_TIMER_PTO_LOSS ? c->timer_pto_armed :
               kind == FD_SLOW_TIMER_ACK      ? c->timer_ack_armed : c->timer_idle_armed;
  if( armed && dl != LONG_MAX &&
      (t->deadline == dl || (kind == FD_SLOW_TIMER_IDLE && t->deadline <= dl)) ) {
    return;
  }
  if( armed ) fd_wheel_remove( &ep->wheel, t );
  if( dl != LONG_MAX ) {
    t->deadline = dl;
    fd_wheel_insert( &ep->wheel, t );
  }
  if( kind == FD_SLOW_TIMER_PTO_LOSS ) c->timer_pto_armed  = (dl != LONG_MAX) ? 1U : 0U;
  else if( kind == FD_SLOW_TIMER_ACK ) c->timer_ack_armed  = (dl != LONG_MAX) ? 1U : 0U;
  else                                 c->timer_idle_armed = (dl != LONG_MAX) ? 1U : 0U;
}

static void
sync_timers( fd_slow_udp_t *  ep,
             fd_slow_conn_t * c,
             long             now ) {
  if( c->state == FD_SLOW_CONN_STATE_INVALID || c->state == FD_SLOW_CONN_STATE_DEAD ) {
    for( uint k=0U; k<FD_SLOW_TIMER_PER_CONN; k++ ) arm_timer( ep, c, k, LONG_MAX );
    return;
  }
  if( c->state == FD_SLOW_CONN_STATE_CLOSING || c->state == FD_SLOW_CONN_STATE_DRAINING ) {
    arm_timer( ep, c, FD_SLOW_TIMER_PTO_LOSS, LONG_MAX );
    arm_timer( ep, c, FD_SLOW_TIMER_ACK,      LONG_MAX );
    arm_timer( ep, c, FD_SLOW_TIMER_IDLE,     c->drain_deadline );
    return;
  }
  fd_slow_hs_t * hs = c->hs_idx != FD_SLOW_IDX_NULL ? &ep->hs_pool[ c->hs_idx ] : NULL;
  arm_timer( ep, c, FD_SLOW_TIMER_IDLE, fd_slow_conn_next_idle_deadline( c, hs, HS_TTL_NS ) );
  long adl = (c->state == FD_SLOW_CONN_STATE_ACTIVE && c->ack_rx.ack_needed != FD_SLOW_ACK_NONE)
           ? (c->ack_rx.ack_needed == FD_SLOW_ACK_IMMEDIATE ? now : c->ack_rx.ack_deadline)
           : LONG_MAX;
  arm_timer( ep, c, FD_SLOW_TIMER_ACK, adl );
  arm_timer( ep, c, FD_SLOW_TIMER_PTO_LOSS,
             fd_slow_conn_next_pto_deadline( c, hs, ep->inf_pool, now ) );
}

static void
release_hs( fd_slow_udp_t *  ep,
            fd_slow_conn_t * c,
            int              skip_ipg ) {
  if( c->hs_idx == FD_SLOW_IDX_NULL ) return;
  uint           hidx = c->hs_idx;
  fd_slow_hs_t * hs   = &ep->hs_pool[ hidx ];
  drain_keylog( ep, c, hs );
  if( ep->is_server ) fd_slow_odcid_map_remove_hs( &ep->odcid_map, c, hs );
  fd_slow_hs_fini( hs, ep->inf_pool, &c->cc );
  c->hs_idx = FD_SLOW_IDX_NULL;
  if( ep->is_server && !skip_ipg ) fd_slow_ip_guard_release( ep->ip_guard, hidx );
}

static void
finalize_conn( fd_slow_udp_t *  ep,
               fd_slow_conn_t * c,
               int              skip_ipg,
               int              count_close ) {
  if( c->state == FD_SLOW_CONN_STATE_INVALID ) return;
  for( uint k=0U; k<FD_SLOW_TIMER_PER_CONN; k++ ) arm_timer( ep, c, k, LONG_MAX );
  release_hs( ep, c, skip_ipg );
  if( c->in_cid_map ) {
    fd_slow_cid_map_remove( &ep->cid_map, c->conn_idx, c->our_cid );
    c->in_cid_map = 0U;
  }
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
  fd_slow_conn_enter_closing( c, err, is_app, now );
  sync_timers( ep, c, now );
}

static void
tx_1rtt_ctrl( fd_slow_udp_t *  ep,
              fd_slow_conn_t * c,
              long             now ) {
  if( c->state != FD_SLOW_CONN_STATE_ACTIVE ) return;
  uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  ulong sz = fd_slow_tx_1rtt_ctrl( c, buf, sizeof(buf), ep->inf_pool, ep->max_inf, now );
  if( sz ) emit_tx( ep, c->self_ip4, c->self_port, c->peer_ip4, c->peer_port, buf, sz, now );
}

static void
flush_hs_tx( fd_slow_udp_t *  ep,
             fd_slow_conn_t * c,
             long             now ) {
  if( c->hs_idx != FD_SLOW_IDX_NULL &&
      (c->state == FD_SLOW_CONN_STATE_HANDSHAKING || c->state == FD_SLOW_CONN_STATE_ACTIVE) ) {
    fd_slow_hs_t * hs = &ep->hs_pool[ c->hs_idx ];
    drain_keylog( ep, c, hs );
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
    if( c->state == FD_SLOW_CONN_STATE_ACTIVE && c->hs_confirmed &&
        !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_INITIAL ) &&
        !fd_slow_tls_tx_has_pending( &hs->tls, FD_SLOW_ENC_HANDSHAKE ) ) {
      release_hs( ep, c, 0 );
    }
  }
  if( c->state == FD_SLOW_CONN_STATE_ACTIVE && fd_slow_conn_ctrl_pending( c ) ) {
    tx_1rtt_ctrl( ep, c, now );
  }
  sync_timers( ep, c, now );
}

static void
on_hs_rx( fd_slow_udp_t *  ep,
          fd_slow_conn_t * c,
          int              rc,
          ulong            ec,
          long             now ) {
  if( rc == FD_SLOW_RX_OK )          flush_hs_tx( ep, c, now );
  else if( rc == FD_SLOW_RX_CLOSED ) sync_timers( ep, c, now );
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
    fd_slow_conn_init( c, i, our_cid, sip, sp, dip, dp, is_srv,
                       MAX_DATA, MAX_STREAM_UNI, MAX_STREAMS, 0UL, ep->idle_ns, now );
    c->in_cid_map = 1U;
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
  ulong         pn    = 0UL;
  ulong         pl_sz = 0UL;
  uchar const * pl    = NULL;
  int rc = fd_slow_conn_rx_1rtt( c, work, sz, now, &pn, &pl, &pl_sz );
  if( rc < 0 ) {
    if( rc == FD_SLOW_RX_ERR_KEY_UPDATE ) {
      close_conn( ep, c, FD_SLOW_ERR_KEY_UPDATE_ERROR, 0, now );
    } else if( rc == FD_SLOW_RX_ERR_AEAD_LIMIT ) {
      close_conn( ep, c, FD_SLOW_ERR_AEAD_LIMIT_REACHED, 0, now );
    } else if( rc == FD_SLOW_RX_ERR_PROTOCOL ) {
      close_conn( ep, c, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
    }
    return;
  }
  fd_slow_frame_iter_t it;
  fd_slow_frame_t      f;
  fd_slow_frame_iter_init( &it, pl, pl_sz, FD_SLOW_ENC_APP, 0U );
  int fr   = 0;
  int ae   = 0;
  int skip = 0;
  while( (fr = fd_slow_frame_iter_next( &it, &f )) > 0 ) {
    if( fd_slow_frame_is_ack_eliciting( f.type ) ) ae = 1;
    if( f.type == FD_SLOW_FRAME_STREAM ) {
      uint err = fd_slow_conn_rx_stream_check( c, f.stream.stream_id, f.stream.off,
                                               f.stream.sz );
      if( err != FD_SLOW_ERR_NO_ERROR ) {
        close_conn( ep, c, err, 0, now );
        return;
      }
      ep->m.stream_rx_cnt++;
      ep->m.stream_rx_bytes += f.stream.sz;
      if( ep->stream_rx_fn ) {
        ep->stream_rx_fn( ep->stream_rx_ctx, c->conn_idx, f.stream.stream_id,
                          f.stream.off, f.stream.data, f.stream.sz, (int)f.stream.fin );
      }
    } else if( f.type == FD_SLOW_FRAME_ACK ) {
      if( fd_slow_conn_on_ack( c, &f.ack, ep->inf_pool, now, NULL ) < 0 ) {
        close_conn( ep, c, FD_SLOW_ERR_PROTOCOL_VIOLATION, 0, now );
        return;
      }
      (void)fd_slow_conn_detect_loss( c, ep->inf_pool, now, NULL );
    } else {
      int  fskip = 0;
      uint err   = fd_slow_conn_rx_ctrl_frame( c, &f, now, &fskip );
      if( err != FD_SLOW_ERR_NO_ERROR ) {
        close_conn( ep, c, err, 0, now );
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
    sync_timers( ep, c, now );
    return;
  }
  if( !skip ) fd_slow_conn_rx_ack_record( c, pn, now, ae, ACK_DELAY_NS );
  if( !c->is_server && c->hs_confirmed && c->hs_idx != FD_SLOW_IDX_NULL ) {
    release_hs( ep, c, 0 );
  }
  if( fd_slow_conn_ctrl_pending( c ) ) {
    tx_1rtt_ctrl( ep, c, now );
  }
  sync_timers( ep, c, now );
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
  int retry_sent = 0;
  int counted_rx = 0;
  fd_slow_coalesce_t cit;
  fd_slow_coalesce_init( &cit, dg, dg_sz, FD_SLOW_CID_SZ );
  uchar const * pkt    = NULL;
  ulong         pkt_sz = 0UL;
  uint          ptype  = 0U;

  while( fd_slow_coalesce_next( &cit, &pkt, &pkt_sz, &ptype ) > 0 ) {
    if( ptype == FD_SLOW_PKT_ONE_RTT ) {
      rx_1rtt( ep, sip, sp, pkt, pkt_sz, now );
      break;
    }
    if( ptype == FD_SLOW_PKT_RETRY ) {
      fd_slow_retry_pkt_t rp;
      if( ep->is_server ||
          !fd_slow_parse_retry( &rp, pkt, pkt_sz ) ||
          rp.dcid_len != FD_SLOW_CID_SZ ) {
        continue;
      }
      ulong            dcid = FD_LOAD( ulong, rp.dcid );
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
      fd_slow_initial_pkt_t ipkt;
      if( !fd_slow_parse_initial( &ipkt, pkt, pkt_sz ) || pkt_sz > FD_SLOW_UDP_PAYLOAD_MAX ) {
        continue;
      }
      fd_slow_conn_t * c = NULL;
      if( ipkt.dcid_len == FD_SLOW_CID_SZ ) {
        ulong dcid = FD_LOAD( ulong, ipkt.dcid );
        c = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, dcid );
      }
      if( !c && ep->is_server ) {
        uint ci = fd_slow_odcid_map_query_idx( &ep->odcid_map, sip, sp,
                                               ipkt.dcid, ipkt.dcid_len );
        if( ci != FD_SLOW_IDX_NULL ) c = &ep->conn_pool[ ci ];
      }
      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
      fd_memcpy( work, pkt, pkt_sz );
      ulong ec = 0UL;
      ulong ft = 0UL;
      if( c ) {
        if( c->peer_ip4 != sip || c->peer_port != sp || c->hs_idx == FD_SLOW_IDX_NULL ) continue;
        int rc = fd_slow_hs_rx_initial( c, &ep->hs_pool[ c->hs_idx ], &ipkt, work, pkt_sz, dg_sz,
                                        &counted_rx, ep->inf_pool, now, &ec, &ft );
        on_hs_rx( ep, c, rc, ec, now );
        continue;
      }
      if( !ep->is_server || dg_sz < FD_SLOW_MTU_MIN ) continue;

      int   aval      = 0;
      uchar tok_odcid[ FD_SLOW_CID_SZ_MAX ];
      ulong tok_len   = 0UL;
      ulong opt_rscid = 0UL;
      if( ipkt.token_len > 0U ) {
        if( ipkt.dcid_len != FD_SLOW_CID_SZ ) {
          ep->m.conn_err_retry_fail_cnt++;
          return;
        }
        int trc = fd_slow_retry_token_verify( ep->retry, pkt + ipkt.token_off, ipkt.token_len,
                                              sip, sp, FD_LOAD( ulong, ipkt.dcid ), now,
                                              RETRY_TTL_NS, tok_odcid, &tok_len, &opt_rscid );
        if( trc == FD_SLOW_RETRY_OK ) {
          aval = 1;
        } else {
          ep->m.conn_err_retry_fail_cnt++;
          if( trc == FD_SLOW_RETRY_ERR_EXPIRED ) {
            uchar cb[ FD_SLOW_UDP_PAYLOAD_MAX ];
            ulong scid = fd_chacha_rng_ulong( ep->rng );
            ulong cs   = fd_slow_tx_invalid_token( cb, sizeof(cb), &ipkt, scid );
            if( cs ) emit_tx( ep, dip, dp, sip, sp, cb, cs, now );
          }
          return;
        }
      } else if( ep->retry_on ) {
        if( !retry_sent ) {
          ulong rscid = fd_chacha_rng_ulong( ep->rng );
          if( !rscid ) rscid = 1UL;
          uchar rb[ 512 ];
          ulong rs = fd_slow_retry_pkt_create( ep->retry, rb, sizeof(rb), sip, sp,
                                               ipkt.scid, ipkt.scid_len,
                                               ipkt.dcid, ipkt.dcid_len,
                                               rscid, now, RETRY_TTL_NS );
          if( rs ) {
            emit_tx( ep, dip, dp, sip, sp, rb, rs, now );
            ep->m.conn_retry_cnt++;
            retry_sent = 1;
          }
        }
        return;
      }
      ulong         pn    = 0UL;
      ulong         pl_sz = 0UL;
      uchar const * pl    = NULL;
      if( !fd_slow_hs_server_trial_initial( &ipkt, work, pkt_sz, &pn, &pl, &pl_sz ) ) continue;
      uint hidx  = FD_SLOW_IP_GUARD_IDX_NULL;
      uint evict = FD_SLOW_IP_GUARD_IDX_NULL;
      if( fd_slow_ip_guard_admit( ep->ip_guard, sip, aval, now,
                                  &hidx, &evict ) != FD_SLOW_IP_GUARD_OK ) {
        ep->m.hs_err_alloc_fail_cnt++;
        continue;
      }
      if( evict != FD_SLOW_IP_GUARD_IDX_NULL &&
          ep->hs_pool[ evict ].active &&
          ep->hs_pool[ evict ].conn_idx < ep->conn_cnt ) {
        finalize_conn( ep, &ep->conn_pool[ ep->hs_pool[ evict ].conn_idx ], 1, 1 );
      }
      c = alloc_conn( ep, sip, sp, dip, dp, 1, now );
      if( !c ) {
        fd_slow_ip_guard_release( ep->ip_guard, hidx );
        ep->m.hs_err_alloc_fail_cnt++;
        continue;
      }
      fd_slow_hs_t * hs = &ep->hs_pool[ hidx ];
      if( fd_slow_hs_server_init( c, hs, ep->tls, hidx, &ipkt,
                                  aval ? tok_odcid : ipkt.dcid, aval ? tok_len : ipkt.dcid_len,
                                  opt_rscid, aval, dg_sz, ACK_DELAY_NS, now ) < 0 ||
          fd_slow_odcid_map_insert_hs( &ep->odcid_map, c, hs ) < 0 ) {
        int had_hs = (c->hs_idx != FD_SLOW_IDX_NULL);
        finalize_conn( ep, c, 0, 0 );
        if( !had_hs ) fd_slow_ip_guard_release( ep->ip_guard, hidx );
        ep->m.hs_err_alloc_fail_cnt++;
        continue;
      }
      ep->m.conn_created_cnt++;
      ep->m.conn_active_cnt++;
      ep->m.hs_created_cnt++;
      counted_rx = 1;
      int rc = fd_slow_hs_rx_frames( c, hs, FD_SLOW_ENC_INITIAL, pn, pl, pl_sz,
                                     ep->inf_pool, now, &ec, &ft );
      on_hs_rx( ep, c, rc, ec, now );
    } else if( ptype == FD_SLOW_PKT_HANDSHAKE ) {
      fd_slow_handshake_pkt_t hpkt;
      if( !fd_slow_parse_handshake( &hpkt, pkt, pkt_sz ) ||
          hpkt.dcid_len != FD_SLOW_CID_SZ ||
          pkt_sz > FD_SLOW_UDP_PAYLOAD_MAX ) {
        continue;
      }
      ulong            dcid = FD_LOAD( ulong, hpkt.dcid );
      fd_slow_conn_t * c    = fd_slow_cid_map_query( &ep->cid_map, ep->conn_pool, dcid );
      if( !c || c->hs_idx == FD_SLOW_IDX_NULL || c->peer_ip4 != sip || c->peer_port != sp ) {
        continue;
      }
      fd_slow_hs_t * hs      = &ep->hs_pool[ c->hs_idx ];
      int            was_val = (int)hs->addr_validated;
      uchar work[ FD_SLOW_UDP_PAYLOAD_MAX ];
      fd_memcpy( work, pkt, pkt_sz );
      ulong ec = 0UL;
      ulong ft = 0UL;
      int rc = fd_slow_hs_rx_handshake( c, hs, &hpkt, work, pkt_sz, ep->inf_pool, now, &ec, &ft );
      if( ep->is_server && !was_val && hs->addr_validated ) {
        fd_slow_ip_guard_mark_verified( ep->ip_guard, c->hs_idx, now );
      }
      on_hs_rx( ep, c, rc, ec, now );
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

  uint  cid_cnt  = (uint)fd_ulong_pow2_up( fd_ulong_max( (ulong)ep->conn_cnt * 2UL, 8UL ) );
  ulong od_max   = fd_slow_odcid_map_ele_max_est( ep->hs_cnt );
  ulong conn_sz  = (ulong)ep->conn_cnt * sizeof(fd_slow_conn_t);
  ulong hs_sz    = (ulong)ep->hs_cnt * sizeof(fd_slow_hs_t);
  ulong timer_sz = (ulong)ep->conn_cnt * FD_SLOW_TIMER_PER_CONN * sizeof(fd_wheel_timer_t);
  ulong cid_sz   = (ulong)cid_cnt * sizeof(fd_slow_cid_entry_t);

  ep->conn_pool  = (fd_slow_conn_t *)zalloc_aligned( alignof(fd_slow_conn_t), conn_sz );
  ep->hs_pool    = (fd_slow_hs_t *)zalloc_aligned( alignof(fd_slow_hs_t), hs_sz );
  void * inf_m   = zalloc_aligned( fd_slow_inflight_pool_align(),
                                   fd_slow_inflight_pool_footprint( inf_pages ) );
  ep->timer_pool = (fd_wheel_timer_t *)zalloc_aligned( alignof(fd_wheel_timer_t), timer_sz );
  ep->cid_tbl    = (fd_slow_cid_entry_t *)zalloc_aligned( alignof(fd_slow_cid_entry_t), cid_sz );
  ep->odcid_mem  = zalloc_aligned( fd_slow_odcid_map_align(),
                                   fd_slow_odcid_map_footprint( od_max ) );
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
  fd_slow_tls_init( ep->tls, &tcfg );

  uchar rsec[ FD_SLOW_RETRY_SECRET_SZ ];
  uchar riv [ FD_SLOW_RETRY_IV_SZ ];
  for( ulong i=0UL; i<sizeof(rsec); i++ ) rsec[ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
  for( ulong i=0UL; i<sizeof(riv);  i++ ) riv [ i ] = (uchar)fd_chacha_rng_ulong( ep->rng );
  fd_slow_retry_init( ep->retry, rsec, riv, (uint)fd_chacha_rng_ulong( ep->rng ),
                      fd_chacha_rng_ulong( ep->rng ), fd_chacha_rng_ulong( ep->rng ) );
  fd_memzero_explicit( rsec, sizeof(rsec) );
  fd_memzero_explicit( riv, sizeof(riv) );

  fd_wheel_new( &ep->wheel, ep->timer_pool, now );
  ep->inf_pool = fd_slow_inflight_pool_join( fd_slow_inflight_pool_new( inf_m, inf_pages ) );
  fd_slow_cid_map_init( &ep->cid_map, ep->cid_tbl, cid_cnt, ep->rng );
  fd_slow_odcid_map_init( &ep->odcid_map, ep->odcid_mem, od_max,
                          fd_slow_odcid_map_probe_max_default( od_max ),
                          fd_chacha_rng_ulong( ep->rng ) );
  fd_slow_ip_guard_cfg_t icfg = fd_slow_ip_guard_cfg_default( ep->hs_cnt );
  icfg.max_hs_per_ip = ep->hs_cnt;
  ep->ip_guard = fd_slow_ip_guard_new( ipg_m, &icfg,
                                       fd_chacha_rng_ulong( ep->rng ),
                                       fd_chacha_rng_ulong( ep->rng ) );
  ep->qos = fd_slow_qos_new( qos_m, QOS_RING_CNT, QOS_RING_CNT, 64UL, ep->is_server );
  for( uint i=0U; i<ep->conn_cnt; i++ ) {
    ep->conn_pool[ i ].conn_idx = i;
    ep->conn_pool[ i ].hs_idx   = FD_SLOW_IDX_NULL;
  }
  for( uint i=0U; i<ep->hs_cnt; i++ ) {
    ep->hs_pool[ i ].hs_idx   = i;
    ep->hs_pool[ i ].conn_idx = FD_SLOW_IDX_NULL;
  }
  ep->inited = 1;
  return ep;
}

void
fd_slow_udp_destroy( fd_slow_udp_t * ep ) {
  if( !ep ) return;
  if( ep->inited ) {
    for( uint i=0U; i<ep->conn_cnt; i++ ) finalize_conn( ep, &ep->conn_pool[ i ], 0, 1 );
    fd_wheel_delete( &ep->wheel );
    fd_slow_cid_map_fini( &ep->cid_map );
    fd_slow_odcid_map_fini( &ep->odcid_map );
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
    uint slot = (uint)(t - ep->timer_pool);
    uint ci   = slot / FD_SLOW_TIMER_PER_CONN;
    uint k    = slot % FD_SLOW_TIMER_PER_CONN;
    if( ci >= ep->conn_cnt ) continue;
    fd_slow_conn_t * c = &ep->conn_pool[ ci ];
    if( k == FD_SLOW_TIMER_PTO_LOSS ) c->timer_pto_armed  = 0U;
    else if( k == FD_SLOW_TIMER_ACK ) c->timer_ack_armed  = 0U;
    else                              c->timer_idle_armed = 0U;
    if( c->state == FD_SLOW_CONN_STATE_INVALID ) continue;
    if( k == FD_SLOW_TIMER_IDLE ) {
      if( c->state == FD_SLOW_CONN_STATE_CLOSING || c->state == FD_SLOW_CONN_STATE_DRAINING ) {
        if( now >= c->drain_deadline ) finalize_conn( ep, c, 0, 1 );
        else                           sync_timers( ep, c, now );
      } else {
        int exp = now >= c->idle_deadline ||
                  (c->state == FD_SLOW_CONN_STATE_HANDSHAKING &&
                   c->hs_idx != FD_SLOW_IDX_NULL &&
                   now >= ep->hs_pool[ c->hs_idx ].birthtime + HS_TTL_NS);
        if( exp ) {
          finalize_conn( ep, c, 0, 1 );
        } else {
          if( fd_slow_conn_on_keepalive( c, now ) ) tx_1rtt_ctrl( ep, c, now );
          sync_timers( ep, c, now );
        }
      }
    } else if( k == FD_SLOW_TIMER_ACK ) {
      if( c->state == FD_SLOW_CONN_STATE_ACTIVE && c->ack_rx.ack_needed != FD_SLOW_ACK_NONE ) {
        tx_1rtt_ctrl( ep, c, now );
      }
      sync_timers( ep, c, now );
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
    if( !ep->hs_pool[ i ].active ) {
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
  if( fd_slow_hs_client_init( c, &ep->hs_pool[ hidx ], ep->tls, hidx,
                              odcid, NULL, ACK_DELAY_NS, now ) < 0 ) {
    finalize_conn( ep, c, 0, 0 );
    return FD_SLOW_UDP_IDX_NULL;
  }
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

  ulong pn    = c->tx_pktnum;
  uchar flags = (uchar)(FD_SLOW_INFLIGHT_FLAG_IN_FLIGHT | FD_SLOW_INFLIGHT_FLAG_ACK_ELICITING);
  fd_slow_inflight_t * ele = fd_slow_inflight_insert( &c->inflight, ep->inf_pool,
                                                      &c->inflight_page_cnt, ep->max_inf,
                                                      pn, now, 0U,
                                                      FD_SLOW_INFLIGHT_TYPE_STREAM, flags );
  if( !ele ) return -5;
  uchar buf[ FD_SLOW_UDP_PAYLOAD_MAX ];
  fd_slow_tx_pkt_t pkt;
  ulong max_pkt = fd_ulong_min( c->peer_max_udp_payload, FD_SLOW_UDP_PAYLOAD_MAX );
  ulong pkt_sz  = 0UL;
  if( fd_slow_tx_1rtt_begin( &pkt, buf, max_pkt, c, now ) &&
      fd_slow_tx_pkt_stream( &pkt, sid, 0UL, data, data_sz, fin, 0 ) ) {
    pkt_sz = fd_slow_tx_1rtt_finish( &pkt );
  }
  if( !pkt_sz ) {
    fd_slow_inflight_remove( &c->inflight, ep->inf_pool, &c->inflight_page_cnt, pn, pn + 1UL );
    return -6;
  }
  ele->pkt_bytes        = (ushort)pkt_sz;
  ele->stream.stream_id = sid;
  ele->stream.sz        = (ushort)data_sz;
  ele->stream.fin       = fin ? 1U : 0U;
  c->tx_next_uni_stream_id += 4UL;
  c->tx_data_sent          += data_sz;
  fd_slow_cc_on_sent( &c->cc, pkt_sz );
  fd_slow_conn_on_1rtt_tx( c, now );
  c->last_ae_tx_ts = now;
  emit_tx( ep, c->self_ip4, c->self_port, c->peer_ip4, c->peer_port, buf, pkt_sz, now );
  sync_timers( ep, c, now );
  return 0;
}
